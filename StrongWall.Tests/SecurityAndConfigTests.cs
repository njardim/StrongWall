using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using pylorak.Utilities;

namespace StrongWall.Tests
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

            // Imported .sws ConfigContainer files must also trigger IJsonOnDeserialized on nested ControllerSettings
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
            string tempDir = Path.Combine(Path.GetTempPath(), "StrongWallTests_Pwd_" + Guid.NewGuid().ToString("N"));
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
            string tempDir = Path.Combine(Path.GetTempPath(), "StrongWallTests_Cfg_" + Guid.NewGuid().ToString("N"));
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
                Assert.AreEqual("SWDP01", Encoding.ASCII.GetString(rawBytes, 0, 6));

                var loaded = ServerConfiguration.Load(dpapiFile);
                Assert.AreEqual("Default", loaded.ActiveProfileName);
                Assert.IsTrue(loaded.EnableBootTimeFiltering);
                Assert.IsFalse(loaded.LockHostsFile);
                Assert.AreEqual(FirewallMode.AllowOutgoing, loaded.StartupMode);
                Assert.IsTrue(loaded.ActiveProfile.AllowLocalSubnet);

                // Adversarial tamper check: corrupting a DPAPI payload with "SWDP01" header must fail closed
                rawBytes[rawBytes.Length - 1] ^= 0xFF;
                File.WriteAllBytes(dpapiFile, rawBytes);
                Assert.ThrowsException<CryptographicException>(() => ServerConfiguration.Load(dpapiFile));

                // Verify transparent migration from pre-3.7.0 AES-obfuscated configuration
                string legacyKey = Hasher.HashString(@";n~3+i=wV;eg6Q@f").Substring(0, 16);
                const string legacyIv = @"0!.&3x=GGu%>$G&5";
                SerializationHelper.SerializeToEncryptedFile(cfg, legacyFile, legacyKey, legacyIv);

                byte[] beforeMigration = File.ReadAllBytes(legacyFile);
                Assert.AreNotEqual("SWDP01", Encoding.ASCII.GetString(beforeMigration, 0, Math.Min(6, beforeMigration.Length)));

                var migrated = ServerConfiguration.Load(legacyFile);
                Assert.IsTrue(migrated.EnableBootTimeFiltering);
                Assert.AreEqual(FirewallMode.AllowOutgoing, migrated.StartupMode);

                byte[] afterMigration = File.ReadAllBytes(legacyFile);
                Assert.AreEqual("SWDP01", Encoding.ASCII.GetString(afterMigration, 0, 6));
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
                        Component = "StrongWall_x86",
                        ComponentVersion = "1.0.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/StrongWall_x86.msi"
                    },
                    new UpdateModule
                    {
                        Component = "Database",
                        ComponentVersion = "2026-12-07T00:00:00Z",
                        DownloadHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/database.def"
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
            Assert.AreEqual("1.0.0", validated.GetModule("StrongWall_x86")?.ComponentVersion);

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
                        Component = "StrongWall_x86",
                        ComponentVersion = "1.0.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "http://evil.example.com/StrongWall_x86.msi"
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
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/database.def"
                    },
                    new UpdateModule
                    {
                        Component = "database",
                        ComponentVersion = "2026-12-08T00:00:00Z",
                        DownloadHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/database2.def"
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
            string tempDir = Path.Combine(Path.GetTempPath(), "StrongWallTests_Acl_" + Guid.NewGuid().ToString("N"));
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

        [TestMethod]
        public void LegacyTinyWallConfigs_XmlPre30AndJsonV3_ImportAndNormalizeCleanly()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "StrongWallTests_LegacyTws_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string xmlTwsPath = Path.Combine(tempDir, "legacy_pre30.tws");
            string xxeTwsPath = Path.Combine(tempDir, "malicious_xxe.tws");
            string jsonTwsPath = Path.Combine(tempDir, "legacy_v3.tws");

            try
            {
                var sourceContainer = new ConfigContainer();
                sourceContainer.Controller.Language = "pt-BR";
                sourceContainer.Service.ActiveProfileName = "Default";
                sourceContainer.Service.ActiveProfile.SpecialExceptions.Add("TinyWall");
                sourceContainer.Service.ActiveProfile.SpecialExceptions.Add("StrongWall");
                sourceContainer.Service.ActiveProfile.SpecialExceptions.Add("Windows Update");
                sourceContainer.Service.ActiveProfile.AppExceptions.Add(
                    new FirewallExceptionV3(
                        GlobalSubject.Instance,
                        new TcpUdpPolicy(unrestricted: false) { AllowedRemoteTcpConnectPorts = "443" }));

                Type[] knownTypes =
                {
                    typeof(BlockListSettings),
                    typeof(ServerProfileConfiguration),
                    typeof(ServerConfiguration),
                    typeof(ExceptionSubject),
                    typeof(GlobalSubject),
                    typeof(ExecutableSubject),
                    typeof(ServiceSubject),
                    typeof(AppContainerSubject),
                    typeof(ExceptionPolicy),
                    typeof(HardBlockPolicy),
                    typeof(UnrestrictedPolicy),
                    typeof(TcpUdpPolicy),
                    typeof(RuleListPolicy),
                    typeof(RuleDef),
                    typeof(System.Collections.Generic.List<RuleDef>),
                    typeof(FirewallExceptionV3)
                };

                string serializedXml;
                using (var ms = new MemoryStream())
                {
                    var dcs = new System.Runtime.Serialization.DataContractSerializer(typeof(ConfigContainer), knownTypes);
                    dcs.WriteObject(ms, sourceContainer);
                    serializedXml = Encoding.UTF8.GetString(ms.ToArray());
                }

                // Rewrite the DataContract namespace from "StrongWall" back to pre-3.0 "TinyWall"
                string legacyTinyWallXml = serializedXml
                    .Replace("=\"StrongWall\"", "=\"TinyWall\"")
                    .Replace("http://schemas.datacontract.org/2004/07/StrongWall", "http://schemas.datacontract.org/2004/07/TinyWall");
                File.WriteAllText(xmlTwsPath, legacyTinyWallXml, Encoding.UTF8);

                var importedXml = SerializationHelper.DeserializeFromFile(xmlTwsPath, new ConfigContainer(), readOnlySource: true);
                importedXml.Service.Normalize();
                importedXml.Controller.NormalizeLanguage();

                Assert.AreEqual("pt-PT", importedXml.Controller.Language);
                Assert.AreEqual("Default", importedXml.Service.ActiveProfileName);
                Assert.IsFalse(importedXml.Service.ActiveProfile.HasSpecialException("TinyWall"));
                Assert.IsFalse(importedXml.Service.ActiveProfile.HasSpecialException("StrongWall"));
                Assert.IsTrue(importedXml.Service.ActiveProfile.HasSpecialException("Windows Update"));
                Assert.AreEqual(1, importedXml.Service.ActiveProfile.AppExceptions.Count);
                Assert.AreEqual(SubjectType.Global, importedXml.Service.ActiveProfile.AppExceptions[0].Subject.SubjectType);
                Assert.AreEqual("443", ((TcpUdpPolicy)importedXml.Service.ActiveProfile.AppExceptions[0].Policy).AllowedRemoteTcpConnectPorts);

                // Adversarial check: DTD / XXE declarations in legacy XML files must be rejected
                string dtdXml = "<!DOCTYPE ConfigContainer [<!ENTITY xxe \"boom\">]>\n" + legacyTinyWallXml;
                File.WriteAllText(xxeTwsPath, dtdXml, Encoding.UTF8);
                // DataContractSerializer.ReadObject wraps reader-level XmlExceptions (here: "DTD is prohibited")
                // into a SerializationException, so assert on the wrapper AND on the XmlException root cause.
                var dtdRejection = Assert.ThrowsException<System.Runtime.Serialization.SerializationException>(() =>
                    SerializationHelper.DeserializeFromFile(xxeTwsPath, new ConfigContainer(), readOnlySource: true));
                Assert.IsInstanceOfType(dtdRejection.InnerException, typeof(System.Xml.XmlException));

                // TinyWall v3.x JSON .tws export containing legacy "TinyWall" special exception and "pt-BR" culture
                string legacyV3Json =
                    "{\"Service\":{\"ActiveProfileName\":\"Default\",\"Profiles\":[{\"ProfileName\":\"Default\",\"SpecialExceptions\":[\"TinyWall\",\"StrongWall\",\"DNS\"]}]}," +
                    "\"Controller\":{\"Language\":\"pt-BR\"}}";
                File.WriteAllText(jsonTwsPath, legacyV3Json, Encoding.UTF8);

                var importedJson = SerializationHelper.DeserializeFromFile(jsonTwsPath, new ConfigContainer(), readOnlySource: true);
                importedJson.Service.Normalize();
                importedJson.Controller.NormalizeLanguage();

                Assert.AreEqual("pt-PT", importedJson.Controller.Language);
                Assert.IsFalse(importedJson.Service.ActiveProfile.HasSpecialException("TinyWall"));
                Assert.IsFalse(importedJson.Service.ActiveProfile.HasSpecialException("StrongWall"));
                Assert.IsTrue(importedJson.Service.ActiveProfile.HasSpecialException("DNS"));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void DevelToolCli_CreateUpdate_FailsClosedWithoutSigningKeyAndProducesVerifiedSignatureWithKey()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "StrongWallTests_CreateUpd_" + Guid.NewGuid().ToString("N"));
            string projectDir = Path.Combine(tempDir, "MsiSetup");
            string releaseBinDir = Path.Combine(projectDir, @"bin\Release");
            string appDataDir = Path.Combine(projectDir, @"Sources\CommonAppData\StrongWall");
            string progFilesDir = Path.Combine(projectDir, @"Sources\ProgramFiles\StrongWall");
            string outputDir = Path.Combine(tempDir, "out");
            string keyFile = Path.Combine(tempDir, "update_priv.key");

            Directory.CreateDirectory(releaseBinDir);
            Directory.CreateDirectory(appDataDir);
            Directory.CreateDirectory(progFilesDir);
            Directory.CreateDirectory(outputDir);

            string? prevEnvKey = Environment.GetEnvironmentVariable(DevelToolCli.UPDATE_SIGNING_KEY_ENV_VAR);
            try
            {
                Environment.SetEnvironmentVariable(DevelToolCli.UPDATE_SIGNING_KEY_ENV_VAR, null);

                File.WriteAllText(Path.Combine(releaseBinDir, "StrongWall_x86.msi"), "dummy-x86-msi-payload", Encoding.UTF8);
                File.WriteAllText(Path.Combine(releaseBinDir, "StrongWall_x64.msi"), "dummy-x64-msi-payload", Encoding.UTF8);
                File.WriteAllText(Path.Combine(releaseBinDir, "StrongWall_arm64.msi"), "dummy-arm64-msi-payload", Encoding.UTF8);
                File.WriteAllText(Path.Combine(appDataDir, "hosts.custom"), "0.0.0.0 malware.example\r\n", Encoding.UTF8);
                File.WriteAllText(Path.Combine(appDataDir, "profiles.json"), "{\"KnownApplications\":[]}", Encoding.UTF8);
                File.Copy(typeof(DevelToolCli).Assembly.Location, Path.Combine(progFilesDir, "StrongWall.exe"), overwrite: true);

                const string releaseUrl = "https://github.com/njardim/StrongWall/releases/download/v1.0.0";

                // Without /sign-key-file or STRONGWALL_UPDATE_SIGNING_KEY, CreateUpdate must fail closed
                Assert.ThrowsException<CryptographicException>(() =>
                    DevelToolCli.CreateUpdate(releaseUrl, projectDir, outputDir, signKeyFile: null));
                Assert.IsFalse(File.Exists(Path.Combine(outputDir, "update.json")));

                // With a valid ECDSA P-256 private key, CreateUpdate produces a signed update.json verifiable by UpdateChecker
                UpdateDescriptor.GenerateSigningKeyPair(out string publicKeyBase64, out string privateKeyBase64);
                File.WriteAllText(keyFile, privateKeyBase64, Encoding.UTF8);

                DevelToolCli.CreateUpdate(releaseUrl, projectDir, outputDir, signKeyFile: keyFile);

                string updateJsonPath = Path.Combine(outputDir, "update.json");
                string templateJsonPath = Path.Combine(outputDir, "update_template.json");
                Assert.IsTrue(File.Exists(updateJsonPath));
                Assert.IsTrue(File.Exists(templateJsonPath));
                Assert.IsTrue(File.Exists(Path.Combine(outputDir, "StrongWall_x64.msi")));

                var validated = UpdateChecker.ValidateAndParseDescriptor(File.ReadAllBytes(updateJsonPath), publicKeyBase64);
                Assert.AreEqual(5, validated.Modules.Length);
                Assert.IsNotNull(validated.GetModule("StrongWall_x86"));
                Assert.IsNotNull(validated.GetModule("StrongWall_x64"));
                Assert.IsNotNull(validated.GetModule("StrongWall_arm64"));
                Assert.IsNotNull(validated.GetModule("Database"));
                Assert.IsNotNull(validated.GetModule("HostsFile"));

                var template = SerializationHelper.Deserialize(File.ReadAllBytes(templateJsonPath), new UpdateDescriptor());
                Assert.IsNull(template.Signature);
                Assert.AreEqual("[HOSTS_SHA256_PLACEHOLDER]", template.GetModule(UpdateDescriptor.MODULE_NAME_HOSTS)?.DownloadHash);
            }
            finally
            {
                Environment.SetEnvironmentVariable(DevelToolCli.UPDATE_SIGNING_KEY_ENV_VAR, prevEnvKey);
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void DatabaseCreator_AllBundledProfiles_CompileAndDeserializeCleanly()
        {
            string?[] roots =
            {
                AppContext.BaseDirectory,
                Path.GetDirectoryName(typeof(SecurityAndConfigTests).Assembly.Location),
                Directory.GetCurrentDirectory()
            };

            string? dbSourceDir = null;
            foreach (string? root in roots)
            {
                string? probe = root;
                while (!string.IsNullOrEmpty(probe))
                {
                    string candidate = Path.Combine(probe, "StrongWall", "Database");
                    if (Directory.Exists(candidate))
                    {
                        dbSourceDir = candidate;
                        break;
                    }
                    probe = Path.GetDirectoryName(probe);
                }
                if (dbSourceDir is not null)
                    break;
            }

            Assert.IsNotNull(dbSourceDir, "Could not locate StrongWall/Database folder relative to test assembly.");

            string tempOut = Path.Combine(Path.GetTempPath(), "StrongWallTests_Db_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempOut);
            try
            {
                DevelToolCli.CreateDatabase(dbSourceDir!, tempOut);
                string compiledPath = Path.Combine(tempOut, "profiles.json");
                Assert.IsTrue(File.Exists(compiledPath));

                var db = SerializationHelper.DeserializeFromFile(compiledPath, new DatabaseClasses.AppDatabase());
                Assert.IsTrue(db.KnownApplications.Count >= 29, $"Expected at least 29 profiles, got {db.KnownApplications.Count}.");

                Assert.IsNotNull(db.GetApplicationByName("Microsoft Edge"));
                Assert.IsNotNull(db.GetApplicationByName("Microsoft OneDrive"));
                Assert.IsNotNull(db.GetApplicationByName("Microsoft Teams"));
                Assert.IsNotNull(db.GetApplicationByName("Visual Studio Code"));
                Assert.IsNotNull(db.GetApplicationByName("WSL_2"));
                Assert.IsNull(db.GetApplicationByName("Internet Explorer"));
                Assert.IsNull(db.GetApplicationByName("Skype"));

                foreach (var app in db.KnownApplications)
                {
                    Assert.IsFalse(string.IsNullOrWhiteSpace(app.Name));
                    Assert.IsTrue(
                        (app.Components.Count > 0) || app.HasFlag("TWSRV:FLAG"),
                        $"Profile '{app.Name}' has neither components nor TWSRV:FLAG.");
                }
            }
            finally
            {
                try { Directory.Delete(tempOut, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void AutoLearnSessionQueue_EnforcesFifoFilteringDeduplicationAndInstantModeExitWipe()
        {
            const string selfPath = @"C:\Program Files\StrongWall\StrongWall.exe";

            // Filtered events: local socket bind (5158), loopback, unspecified remote IP, System, svchost.exe, and StrongWall itself
            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_LOCAL_BIND,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    RemoteIp = "93.184.216.34",
                    RemotePort = 443
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    RemoteIp = "127.0.0.1",
                    RemotePort = 8080
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    RemoteIp = "::ffff:127.0.0.1",
                    RemotePort = 8080
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.UDP,
                    RemoteIp = "::",
                    RemotePort = 53
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = "System",
                    Protocol = Protocol.TCP,
                    RemoteIp = "1.1.1.1",
                    RemotePort = 443
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Windows\System32\svchost.exe",
                    Protocol = Protocol.UDP,
                    RemoteIp = "1.1.1.1",
                    RemotePort = 53
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = selfPath,
                    Protocol = Protocol.TCP,
                    RemoteIp = "140.82.121.4",
                    RemotePort = 443
                },
                selfPath,
                out _));

            // Valid outbound connections create accurate candidates
            Assert.IsTrue(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Apps\FirstApp.exe",
                    ProcessId = 1010,
                    Protocol = Protocol.TCP,
                    Direction = RuleDirection.Out,
                    RemoteIp = "93.184.216.34",
                    RemotePort = 443
                },
                selfPath,
                out AutoLearnCandidate? c1));
            Assert.IsNotNull(c1);
            Assert.AreEqual("93.184.216.34:443", c1!.FormatConnectionTarget(null));
            Assert.AreEqual("example.com:443", c1.FormatConnectionTarget("example.com"));
            Assert.AreEqual("TCP", AutoLearnCandidate.FormatProtocolName(c1.Protocol));

            Assert.IsTrue(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Apps\SecondApp.exe",
                    ProcessId = 2020,
                    Protocol = Protocol.UDP,
                    Direction = RuleDirection.Out,
                    RemoteIp = "2606:4700:4700::1111",
                    RemotePort = 53
                },
                selfPath,
                out AutoLearnCandidate? c2));
            Assert.IsNotNull(c2);
            Assert.AreEqual("[2606:4700:4700::1111]:53", c2!.FormatConnectionTarget(null));

            Assert.IsTrue(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_LISTEN,
                    AppPath = @"C:\Apps\ThirdServer.exe",
                    ProcessId = 3030,
                    Protocol = Protocol.TCP,
                    LocalIp = "0.0.0.0",
                    LocalPort = 8443
                },
                selfPath,
                out AutoLearnCandidate? c3));
            Assert.IsNotNull(c3);
            Assert.IsTrue(c3!.IsListen);
            Assert.AreEqual("0.0.0.0:8443", c3.FormatConnectionTarget(null));

            var queue = new AutoLearnSessionQueue();
            Assert.IsFalse(queue.IsActive);
            Assert.IsFalse(queue.TryEnqueue(c1));

            queue.SetActive(true);
            Assert.IsTrue(queue.IsActive);
            Assert.IsTrue(queue.TryEnqueue(c1));
            // Duplicate executable path in the same session (even with different casing) is suppressed
            Assert.IsFalse(queue.TryEnqueue(new AutoLearnCandidate
            {
                AppPath = @"c:\apps\firstapp.exe",
                Protocol = Protocol.TCP,
                RemoteIp = "1.1.1.1",
                RemotePort = 80
            }));
            Assert.IsTrue(queue.TryEnqueue(c2));
            Assert.IsTrue(queue.TryEnqueue(c3));
            Assert.AreEqual(3, queue.CountPending());

            // Strict FIFO dequeue
            AutoLearnCandidate[] firstPop = queue.DequeueBatch(1, null, out int remainingAfterFirstPop);
            Assert.AreEqual(1, firstPop.Length);
            Assert.AreEqual(@"C:\Apps\FirstApp.exe", firstPop[0].AppPath);
            Assert.AreEqual(2, remainingAfterFirstPop);
            Assert.AreEqual(2, queue.CountPending());

            // Instant wipe when user disables AutoLearn even while items remain queued
            queue.SetActive(false);
            Assert.IsFalse(queue.IsActive);
            Assert.AreEqual(0, queue.CountPending());
            Assert.AreEqual(0, queue.DequeueBatch(10, null, out _).Length);
            Assert.IsFalse(queue.TryEnqueue(c2));
        }

        [TestMethod]
        public void AutoLearnSessionQueue_RoutesPromptsToTheOwningSessionAndSharesSessionlessOnes()
        {
            AutoLearnCandidate Make(string path) => new()
            {
                AppPath = path,
                Protocol = Protocol.TCP,
                Direction = RuleDirection.Out,
                RemoteIp = "93.184.216.34",
                RemotePort = 443
            };

            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\UserOneApp.exe"), ownerSessionId: 1));
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\UserTwoApp.exe"), ownerSessionId: 2));
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\SomeService.exe"), ownerSessionId: 0));
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\ExitedProcess.exe"), ownerSessionId: null));

            // Session 2's controller only sees its own prompt plus session-less ones, never session 1's.
            Assert.AreEqual(3, queue.CountPending(2));
            Assert.AreEqual(3, queue.CountPending(1));
            Assert.AreEqual(4, queue.CountPending());

            AutoLearnCandidate[] forTwo = queue.DequeueBatch(32, 2, out int remainingForTwo);
            CollectionAssert.AreEqual(
                new[] { @"C:\Apps\UserTwoApp.exe", @"C:\Apps\SomeService.exe", @"C:\Apps\ExitedProcess.exe" },
                Array.ConvertAll(forTwo, c => c.AppPath));
            Assert.AreEqual(0, remainingForTwo);

            // Session 1's prompt was not consumed by session 2's controller.
            Assert.AreEqual(1, queue.CountPending(1));
            AutoLearnCandidate[] forOne = queue.DequeueBatch(1, 1, out int remainingForOne);
            Assert.AreEqual(1, forOne.Length);
            Assert.AreEqual(@"C:\Apps\UserOneApp.exe", forOne[0].AppPath);
            Assert.AreEqual(0, remainingForOne);
            Assert.AreEqual(0, queue.CountPending());
        }

        [TestMethod]
        public void TwMessageReadAutoLearnPrompts_RoundTripsThroughPolymorphicJsonConverter()
        {
            var candidate = new AutoLearnCandidate
            {
                AppPath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
                ProcessId = 4242,
                Protocol = Protocol.TCP,
                Direction = RuleDirection.Out,
                RemoteIp = "34.107.221.82",
                RemotePort = 443,
                LocalIp = "192.168.1.50",
                LocalPort = 54123,
                IsListen = false,
                Timestamp = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc)
            };

            TwMessage msg = TwMessageReadAutoLearnPrompts.CreateRequest().CreateResponse(new[] { candidate }, 7);
            byte[] utf8Json = SerializationHelper.Serialize(msg);
            TwMessage roundTripped = SerializationHelper.Deserialize<TwMessage>(utf8Json, TwMessageComError.Instance);

            Assert.AreEqual(MessageType.READ_AUTOLEARN_PROMPTS, roundTripped.Type);
            var typed = roundTripped as TwMessageReadAutoLearnPrompts;
            Assert.IsNotNull(typed);
            Assert.AreEqual(1, typed!.Candidates.Length);
            Assert.AreEqual(candidate.AppPath, typed.Candidates[0].AppPath);
            Assert.AreEqual(443, typed.Candidates[0].RemotePort);
            Assert.AreEqual(Protocol.TCP, typed.Candidates[0].Protocol);
            Assert.AreEqual(7, typed.PendingCount);
        }
    }
}
