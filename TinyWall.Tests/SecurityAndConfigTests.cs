using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using pylorak.Utilities;

namespace pylorak.TinyWall.Tests
{
    [TestClass]
    public class SecurityAndConfigTests
    {
        [TestMethod]
        public void ControllerSettings_LegacyPtBrLanguage_AutomaticallyMigratesToPtPt()
        {
            // IJsonOnDeserialized must automatically migrate pt-BR -> pt-PT and coalesce null dictionaries
            // without requiring callers to invoke NormalizeLanguage() manually.
            byte[] legacyJson = Encoding.UTF8.GetBytes("{\"Language\":\"pt-BR\",\"UiTheme\":\"dark\",\"ConnFormColumnWidths\":null}");
            var deserialized = SerializationHelper.Deserialize(legacyJson, new ControllerSettings());
            Assert.AreEqual("pt-PT", deserialized.Language);
            Assert.IsNotNull(deserialized.ConnFormColumnWidths);

            // Imported .tws ConfigContainer files must also trigger IJsonOnDeserialized on nested ControllerSettings
            byte[] importedTws = Encoding.UTF8.GetBytes("{\"Controller\":{\"Language\":\"PT-br\"}}");
            var container = SerializationHelper.Deserialize(importedTws, new ConfigContainer());
            Assert.AreEqual("pt-PT", container.Controller.Language);

            var existingPt = new ControllerSettings { Language = "pt-PT" };
            existingPt.NormalizeLanguage();
            Assert.AreEqual("pt-PT", existingPt.Language);

            var autoLang = new ControllerSettings { Language = "auto" };
            autoLang.NormalizeLanguage();
            Assert.AreEqual("auto", autoLang.Language);
        }

        [TestMethod]
        public void PasswordLock_Tw370VerificationAndRateLimiting_EnforcesCooldownAndPreservesUnlockedState()
        {
            string originalPath = PasswordLock.PasswordFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "TinyWallTests_Pwd_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string tempPwdFile = Path.Combine(tempDir, "pwd");

            try
            {
                PasswordLock.PasswordFilePath = tempPwdFile;
                PasswordLock.ResetRateLimit();

                byte[] salt = Encoding.UTF8.GetBytes("16ByteTestSalt!!");
                var pbkdf2 = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, 200_000, salt, "S3cureP@ssphrase!");
                File.WriteAllText(tempPwdFile, pbkdf2.ToString(Pbkdf2.StorageFormat.Tw370), Encoding.UTF8);

                PasswordLock.Locked = true;
                Assert.IsTrue(PasswordLock.Locked);

                // Correct passphrase unlocks
                Assert.IsTrue(PasswordLock.Unlock("S3cureP@ssphrase!"));
                Assert.IsFalse(PasswordLock.Locked);

                // Adversarial check: failed Unlock call on an already-unlocked session must NOT re-lock it
                Assert.IsFalse(PasswordLock.Unlock("WrongAttemptWhileUnlocked"));
                Assert.IsFalse(PasswordLock.Locked);

                PasswordLock.ResetRateLimit();
                PasswordLock.Locked = true;

                // Trigger 5 consecutive failed attempts to activate exponential backoff cooldown
                for (int i = 0; i < 5; ++i)
                {
                    Assert.IsFalse(PasswordLock.Unlock("WrongPassword_" + i));
                }

                Assert.IsTrue(PasswordLock.IsInCooldown);
                Assert.AreEqual(5, PasswordLock.FailedAttempts);

                // During active cooldown, even the VALID password must be rejected
                Assert.IsFalse(PasswordLock.Unlock("S3cureP@ssphrase!"));
                Assert.IsTrue(PasswordLock.Locked);

                // Resetting rate limit allows valid password to succeed immediately
                PasswordLock.ResetRateLimit();
                Assert.IsFalse(PasswordLock.IsInCooldown);
                Assert.IsTrue(PasswordLock.Unlock("S3cureP@ssphrase!"));
                Assert.IsFalse(PasswordLock.Locked);

                // If running elevated (always true in GitHub Actions Windows CI), also verify SetPass ACL creation
                // and transparent migration from legacy pre-hashed Tw352 format to Tw370
                if (Utils.RunningAsAdmin())
                {
                    string legacyClientSha256 = Hasher.HashString("LegacyPass123!");
                    var legacyHasher = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, 200_000, salt, legacyClientSha256);
                    File.WriteAllText(tempPwdFile, legacyHasher.ToString(Pbkdf2.StorageFormat.Tw352), Encoding.UTF8);

                    PasswordLock.Locked = true;
                    Assert.IsTrue(PasswordLock.Unlock("LegacyPass123!"));
                    Assert.IsFalse(PasswordLock.Locked);

                    string upgradedOnDisk = File.ReadAllText(tempPwdFile, Encoding.UTF8).Trim();
                    Assert.IsTrue(upgradedOnDisk.StartsWith("Rfc2898-TWv370;SHA-256;", StringComparison.Ordinal));
                    Assert.IsTrue(PasswordLock.Unlock("LegacyPass123!"));
                }
            }
            finally
            {
                PasswordLock.ResetRateLimit();
                PasswordLock.PasswordFilePath = originalPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void ServerConfiguration_DpapiStorageAndLegacyMigration_ProtectsAndFailsClosedOnTamper()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "TinyWallTests_Cfg_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string dpapiFile = Path.Combine(tempDir, "config_dpapi");
            string legacyFile = Path.Combine(tempDir, "config_legacy");

            try
            {
                var cfg = new ServerConfiguration
                {
                    ActiveProfileName = "Default",
                    EnableBootTimeFiltering = true,
                    LockHostsFile = false,
                    StartupMode = FirewallMode.AllowOutgoing
                };
                cfg.ActiveProfile.AllowLocalSubnet = true;

                cfg.Save(dpapiFile);

                byte[] rawBytes = File.ReadAllBytes(dpapiFile);
                Assert.IsTrue(rawBytes.Length > 16);
                Assert.AreEqual("TWDP01", Encoding.ASCII.GetString(rawBytes, 0, 6));

                var loaded = ServerConfiguration.Load(dpapiFile);
                Assert.AreEqual("Default", loaded.ActiveProfileName);
                Assert.IsTrue(loaded.EnableBootTimeFiltering);
                Assert.IsFalse(loaded.LockHostsFile);
                Assert.AreEqual(FirewallMode.AllowOutgoing, loaded.StartupMode);
                Assert.IsTrue(loaded.ActiveProfile.AllowLocalSubnet);

                // Adversarial tamper check: corrupting a DPAPI payload with "TWDP01" header must fail closed
                rawBytes[rawBytes.Length - 1] ^= 0xFF;
                File.WriteAllBytes(dpapiFile, rawBytes);
                Assert.ThrowsException<CryptographicException>(() => ServerConfiguration.Load(dpapiFile));

                // Verify transparent migration from pre-3.7.0 AES-obfuscated configuration
                string legacyKey = Hasher.HashString(@";n~3+i=wV;eg6Q@f").Substring(0, 16);
                const string legacyIv = @"0!.&3x=GGu%>$G&5";
                SerializationHelper.SerializeToEncryptedFile(cfg, legacyFile, legacyKey, legacyIv);

                byte[] beforeMigration = File.ReadAllBytes(legacyFile);
                Assert.AreNotEqual("TWDP01", Encoding.ASCII.GetString(beforeMigration, 0, Math.Min(6, beforeMigration.Length)));

                var migrated = ServerConfiguration.Load(legacyFile);
                Assert.IsTrue(migrated.EnableBootTimeFiltering);
                Assert.AreEqual(FirewallMode.AllowOutgoing, migrated.StartupMode);

                byte[] afterMigration = File.ReadAllBytes(legacyFile);
                Assert.AreEqual("TWDP01", Encoding.ASCII.GetString(afterMigration, 0, 6));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void UpdateDescriptor_EcdsaP256SignatureAndValidation_RejectsTamperingAndDowngrades()
        {
            UpdateDescriptor.GenerateSigningKeyPair(out string publicKeyBase64, out string privateKeyBase64);
            Assert.AreEqual(publicKeyBase64, UpdateDescriptor.DerivePublicKeyFromPrivateKey(privateKeyBase64));

            var descriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "TinyWall_x86",
                        ComponentVersion = "3.7.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "https://github.com/njardim/TinyWall/releases/download/v3.7.0/TinyWall_x86.msi"
                    },
                    new UpdateModule
                    {
                        Component = "Database",
                        ComponentVersion = "2026-12-07T00:00:00Z",
                        DownloadHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        UpdateURL = "https://github.com/njardim/TinyWall/releases/download/v3.7.0/database.def"
                    }
                }
            };

            descriptor.Sign(privateKeyBase64);
            Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.Signature));
            Assert.IsTrue(descriptor.VerifySignature(publicKeyBase64));

            // Also verify 65-byte SEC1 uncompressed public key format (0x04 || X || Y)
            byte[] rawPub = Convert.FromBase64String(publicKeyBase64);
            byte[] sec1Pub = new byte[65];
            sec1Pub[0] = 0x04;
            Buffer.BlockCopy(rawPub, 0, sec1Pub, 1, 64);
            Assert.IsTrue(descriptor.VerifySignature(Convert.ToBase64String(sec1Pub)));

            // Full JSON round-trip through UpdateChecker.ValidateAndParseDescriptor
            byte[] jsonBytes = SerializationHelper.Serialize(descriptor);
            var validated = UpdateChecker.ValidateAndParseDescriptor(jsonBytes, publicKeyBase64);
            Assert.AreEqual("3.7.0", validated.GetModule("TinyWall_x86")?.ComponentVersion);

            // Fail-closed when no public key is provided
            Assert.ThrowsException<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(jsonBytes, null));
            Assert.ThrowsException<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(jsonBytes, "   "));

            // Fail-closed when signed with a different keypair
            UpdateDescriptor.GenerateSigningKeyPair(out string wrongPubKey, out _);
            Assert.ThrowsException<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(jsonBytes, wrongPubKey));

            // Fail-closed on any field mutation (hash, version, or URL)
            descriptor.Modules[0].DownloadHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            byte[] tamperedBytes = SerializationHelper.Serialize(descriptor);
            Assert.IsFalse(descriptor.VerifySignature(publicKeyBase64));
            Assert.ThrowsException<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(tamperedBytes, publicKeyBase64));

            // Reject non-HTTPS URLs during signing/canonicalization
            var insecureDescriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "TinyWall_x86",
                        ComponentVersion = "3.7.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "http://evil.example.com/TinyWall_x86.msi"
                    }
                }
            };
            Assert.ThrowsException<CryptographicException>(() => insecureDescriptor.Sign(privateKeyBase64));

            // Reject duplicate Component names (case-insensitive) to prevent module shadowing ambiguity
            var duplicateComponentDescriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "Database",
                        ComponentVersion = "2026-12-07T00:00:00Z",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "https://github.com/njardim/TinyWall/releases/download/v3.7.0/database.def"
                    },
                    new UpdateModule
                    {
                        Component = "database",
                        ComponentVersion = "2026-12-08T00:00:00Z",
                        DownloadHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        UpdateURL = "https://github.com/njardim/TinyWall/releases/download/v3.7.0/database2.def"
                    }
                }
            };
            Assert.ThrowsException<CryptographicException>(() => duplicateComponentDescriptor.Sign(privateKeyBase64));

            // Multi-round keypair generation sanity check (exercises 32-byte big-endian coordinate padding)
            for (int round = 0; round < 16; ++round)
            {
                UpdateDescriptor.GenerateSigningKeyPair(out string pubRound, out string privRound);
                Assert.AreEqual(64, Convert.FromBase64String(pubRound).Length);
                Assert.AreEqual(96, Convert.FromBase64String(privRound).Length);
                Assert.AreEqual(pubRound, UpdateDescriptor.DerivePublicKeyFromPrivateKey(privRound));
            }
        }

        [TestMethod]
        public void FilesystemProtection_IsAdminProtectedFile_BlocksUserWritableUpdatePublicKey()
        {
            string originalPubPath = UpdateChecker.PublicKeyFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "TinyWallTests_Acl_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string pubFile = Path.Combine(tempDir, "update.pub");

            try
            {
                UpdateDescriptor.GenerateSigningKeyPair(out string pubKeyBase64, out _);
                File.WriteAllText(pubFile, pubKeyBase64, Encoding.UTF8);

                // Explicitly grant BuiltinUsersSid WriteData to simulate a pre-created user-writable file in ProgramData
                var fi = new FileInfo(pubFile);
                var acl = fi.GetAccessControl();
                var usersSid = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);
                acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    usersSid,
                    System.Security.AccessControl.FileSystemRights.WriteData,
                    System.Security.AccessControl.AccessControlType.Allow));
                fi.SetAccessControl(acl);

                Assert.IsFalse(FilesystemProtection.IsAdminProtectedFile(pubFile));

                UpdateChecker.PublicKeyFilePath = pubFile;
                if (string.IsNullOrWhiteSpace(UpdateChecker.BUILTIN_PUBLIC_KEY_BASE64))
                {
                    Assert.IsNull(UpdateChecker.GetConfiguredPublicKey());
                }

                if (Utils.RunningAsAdmin())
                {
                    FilesystemProtection.EnsureFile(pubFile, UserAccess.ReadOnly);
                    Assert.IsTrue(FilesystemProtection.IsAdminProtectedFile(pubFile));
                    if (string.IsNullOrWhiteSpace(UpdateChecker.BUILTIN_PUBLIC_KEY_BASE64))
                    {
                        Assert.AreEqual(pubKeyBase64, UpdateChecker.GetConfiguredPublicKey());
                    }
                }
            }
            finally
            {
                UpdateChecker.PublicKeyFilePath = originalPubPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }
}
