using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization.Metadata;

namespace pylorak.TinyWall
{
    [DataContract(Namespace = "TinyWall")]
    public class UpdateModule
    {
        [DataMember, AllowNull]
        public string Component;
        [DataMember]
        public string? ComponentVersion;
        [DataMember]
        public string? DownloadHash;
        [DataMember]
        public string? UpdateURL;
    }

    [DataContract(Namespace = "TinyWall")]
    public class UpdateDescriptor : ISerializable<UpdateDescriptor>
    {
        private const int P256_COORD_BYTES = 32;
        private const int P256_PUBLIC_KEY_RAW_BYTES = P256_COORD_BYTES * 2;       // Q.X (32) || Q.Y (32)
        private const int P256_PUBLIC_KEY_SEC1_BYTES = P256_PUBLIC_KEY_RAW_BYTES + 1; // 0x04 || Q.X || Q.Y
        private const int P256_PRIVATE_KEY_RAW_BYTES = P256_COORD_BYTES * 3;      // Q.X (32) || Q.Y (32) || D (32)
        public const string EXPECTED_MAGIC_WORD = "TinyWall Update Descriptor";

        public static readonly string ISTALLER_ARCH_SUFFIX = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X86 => "x86",
            Architecture.X64 => "x86",   // Selects the 32-bit installer even on x64. This is intentional as long as Win32 is supported.
            Architecture.Arm64 => "arm64",
            _ => throw new PlatformNotSupportedException()
        };
        public static readonly string MODULE_NAME_MAINBIN = "TinyWall_" + ISTALLER_ARCH_SUFFIX;
        public const string MODULE_NAME_HOSTS = "HostsFile";
        public const string MODULE_NAME_DATABASE = "Database";

        [DataMember]
        public string MagicWord = EXPECTED_MAGIC_WORD;
        [DataMember]
        public UpdateModule[] Modules = Array.Empty<UpdateModule>();
        [DataMember(EmitDefaultValue = false)]
        public string? Signature;

        public JsonTypeInfo<UpdateDescriptor> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.UpdateDescriptor;
        }

        public UpdateModule? GetModule(string moduleName)
        {
            if (Modules is null)
                return null;

            for (int i = 0; i < Modules.Length; ++i)
            {
                if (string.Equals(Modules[i]?.Component, moduleName, StringComparison.OrdinalIgnoreCase))
                    return Modules[i];
            }

            return null;
        }

        private static bool ContainsControlCharacters(string value)
        {
            for (int i = 0; i < value.Length; ++i)
            {
                if (char.IsControl(value[i]))
                    return true;
            }
            return false;
        }

        private static void AppendCanonicalField(StringBuilder sb, string? fieldValue, string fieldName)
        {
            if (string.IsNullOrEmpty(fieldValue) || ContainsControlCharacters(fieldValue))
                throw new CryptographicException($"Invalid or empty update descriptor field: {fieldName}.");

            sb.Append(fieldValue!.Length.ToString(CultureInfo.InvariantCulture));
            sb.Append(':');
            sb.Append(fieldValue);
            sb.Append(';');
        }

        private static void CopyCoordinatePadded(byte[]? coord, byte[] destination, int destinationOffset)
        {
            if ((coord is null) || (coord.Length == 0) || (coord.Length > P256_COORD_BYTES))
                throw new CryptographicException("Unexpected P-256 key parameter lengths.");

            Array.Clear(destination, destinationOffset, P256_COORD_BYTES);
            Buffer.BlockCopy(coord, 0, destination, destinationOffset + (P256_COORD_BYTES - coord.Length), coord.Length);
        }

        public byte[] GetCanonicalSigningBytes()
        {
            if (!string.Equals(MagicWord, EXPECTED_MAGIC_WORD, StringComparison.Ordinal))
                throw new CryptographicException("Invalid update descriptor magic word.");
            if ((Modules is null) || (Modules.Length == 0))
                throw new CryptographicException("Update descriptor contains no modules.");

            var sortedModules = new UpdateModule[Modules.Length];
            for (int i = 0; i < Modules.Length; ++i)
            {
                sortedModules[i] = Modules[i] ?? throw new CryptographicException("Null module entry in update descriptor.");
                if (string.IsNullOrEmpty(sortedModules[i].Component))
                    throw new CryptographicException("Module entry is missing Component identifier.");
            }

            Array.Sort(sortedModules, (a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Component, b.Component));

            var sb = new StringBuilder(512);
            sb.Append("TW-UPD-SIG-V1|");
            AppendCanonicalField(sb, MagicWord, nameof(MagicWord));
            sb.Append(sortedModules.Length.ToString(CultureInfo.InvariantCulture));
            sb.Append('|');

            for (int i = 0; i < sortedModules.Length; ++i)
            {
                var m = sortedModules[i];
                if ((i > 0) && string.Equals(sortedModules[i - 1].Component, m.Component, StringComparison.OrdinalIgnoreCase))
                {
                    throw new CryptographicException($"Duplicate module component '{m.Component}' in update descriptor.");
                }

                if (!Uri.TryCreate(m.UpdateURL, UriKind.Absolute, out Uri? uri)
                    || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    throw new CryptographicException($"Module '{m.Component}' does not specify a valid HTTPS UpdateURL.");
                }

                AppendCanonicalField(sb, m.Component, nameof(m.Component));
                AppendCanonicalField(sb, m.ComponentVersion, nameof(m.ComponentVersion));
                AppendCanonicalField(sb, m.DownloadHash?.ToLowerInvariant(), nameof(m.DownloadHash));
                AppendCanonicalField(sb, m.UpdateURL, nameof(m.UpdateURL));
            }

            return Encoding.UTF8.GetBytes(sb.ToString());
        }

        public static void GenerateSigningKeyPair(out string publicKeyBase64, out string privateKeyBase64)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters p = ecdsa.ExportParameters(true);

            byte[] pub = new byte[P256_PUBLIC_KEY_RAW_BYTES];
            byte[] priv = new byte[P256_PRIVATE_KEY_RAW_BYTES];

            try
            {
                CopyCoordinatePadded(p.Q.X, pub, 0);
                CopyCoordinatePadded(p.Q.Y, pub, P256_COORD_BYTES);

                Buffer.BlockCopy(pub, 0, priv, 0, P256_PUBLIC_KEY_RAW_BYTES);
                CopyCoordinatePadded(p.D, priv, P256_PUBLIC_KEY_RAW_BYTES);

                publicKeyBase64 = Convert.ToBase64String(pub);
                privateKeyBase64 = Convert.ToBase64String(priv);
            }
            finally
            {
                Array.Clear(priv, 0, priv.Length);
                if (p.D is not null)
                    Array.Clear(p.D, 0, p.D.Length);
            }
        }

        public static string DerivePublicKeyFromPrivateKey(string privateKeyBase64)
        {
            if (string.IsNullOrWhiteSpace(privateKeyBase64))
                throw new ArgumentException("Private key must not be empty.", nameof(privateKeyBase64));

            byte[] raw = Convert.FromBase64String(privateKeyBase64.Trim());
            try
            {
                if (raw.Length != P256_PRIVATE_KEY_RAW_BYTES)
                    throw new CryptographicException("Invalid P-256 private key length.");

                byte[] pub = new byte[P256_PUBLIC_KEY_RAW_BYTES];
                Buffer.BlockCopy(raw, 0, pub, 0, P256_PUBLIC_KEY_RAW_BYTES);
                return Convert.ToBase64String(pub);
            }
            finally
            {
                Array.Clear(raw, 0, raw.Length);
            }
        }

        public void Sign(string privateKeyBase64)
        {
            if (string.IsNullOrWhiteSpace(privateKeyBase64))
                throw new ArgumentException("Private key must not be empty.", nameof(privateKeyBase64));

            byte[] raw = Convert.FromBase64String(privateKeyBase64.Trim());
            byte[] d = new byte[P256_COORD_BYTES];
            try
            {
                if (raw.Length != P256_PRIVATE_KEY_RAW_BYTES)
                    throw new CryptographicException("Invalid P-256 private key length.");

                byte[] qx = new byte[P256_COORD_BYTES];
                byte[] qy = new byte[P256_COORD_BYTES];
                Buffer.BlockCopy(raw, 0, qx, 0, P256_COORD_BYTES);
                Buffer.BlockCopy(raw, P256_COORD_BYTES, qy, 0, P256_COORD_BYTES);
                Buffer.BlockCopy(raw, P256_PUBLIC_KEY_RAW_BYTES, d, 0, P256_COORD_BYTES);

                var ecParams = new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = qx, Y = qy },
                    D = d
                };
                ecParams.Validate();

                using var ecdsa = ECDsa.Create(ecParams);
                byte[] payload = GetCanonicalSigningBytes();
                byte[] sig = ecdsa.SignData(payload, HashAlgorithmName.SHA256);
                Signature = Convert.ToBase64String(sig);
            }
            finally
            {
                Array.Clear(raw, 0, raw.Length);
                Array.Clear(d, 0, d.Length);
            }
        }

        public bool VerifySignature(string publicKeyBase64)
        {
            if (string.IsNullOrWhiteSpace(publicKeyBase64) || string.IsNullOrWhiteSpace(Signature))
                return false;

            try
            {
                byte[] pubRaw = Convert.FromBase64String(publicKeyBase64.Trim());
                int offset = 0;
                if ((pubRaw.Length == P256_PUBLIC_KEY_SEC1_BYTES) && (pubRaw[0] == 0x04))
                    offset = 1;
                else if (pubRaw.Length != P256_PUBLIC_KEY_RAW_BYTES)
                    return false;

                byte[] qx = new byte[P256_COORD_BYTES];
                byte[] qy = new byte[P256_COORD_BYTES];
                Buffer.BlockCopy(pubRaw, offset, qx, 0, P256_COORD_BYTES);
                Buffer.BlockCopy(pubRaw, offset + P256_COORD_BYTES, qy, 0, P256_COORD_BYTES);

                var ecParams = new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = qx, Y = qy }
                };
                ecParams.Validate();

                byte[] sigBytes = Convert.FromBase64String(Signature!.Trim());
                byte[] payload = GetCanonicalSigningBytes();

                using var ecdsa = ECDsa.Create(ecParams);
                return ecdsa.VerifyData(payload, sigBytes, HashAlgorithmName.SHA256);
            }
            catch
            {
                return false;
            }
        }
    }

    public class ServerState : ISerializable<ServerState>
    {
        public bool HasPassword = false;
        public bool Locked = false;
        public UpdateDescriptor? Update = null;
        public FirewallMode Mode = FirewallMode.Unknown;
        public List<MessageType> ClientNotifs = new();

        public JsonTypeInfo<ServerState> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ServerState;
        }
    }
}
