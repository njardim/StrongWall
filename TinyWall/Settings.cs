using pylorak.Utilities;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace pylorak.TinyWall
{
    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/PKSoft")]
    public sealed class ControllerSettings : ISerializable<ControllerSettings>, IJsonOnDeserialized
    {
        // UI Customization
        [DataMember(EmitDefaultValue = false)]
        public string Language = "auto";
        [DataMember(EmitDefaultValue = false)]
        public string UiTheme = "auto";

        // Connections window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState ConnFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point ConnFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size ConnFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> ConnFormColumnWidths = new();
        [DataMember(EmitDefaultValue = false)]
        public bool ConnFormShowConnections = true;
        [DataMember(EmitDefaultValue = false)]
        public bool ConnFormShowOpenPorts = false;
        [DataMember(EmitDefaultValue = false)]
        public bool ConnFormShowBlocked = false;

        // Processes window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState ProcessesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point ProcessesFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size ProcessesFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> ProcessesFormColumnWidths = new();

        // Services window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState ServicesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point ServicesFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size ServicesFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> ServicesFormColumnWidths = new();

        // UwpPackages window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState UwpPackagesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point UwpPackagesFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size UwpPackagesFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> UwpPackagesFormColumnWidths = new();

        // Manage window
        [DataMember(EmitDefaultValue = false)]
        public bool AskForExceptionDetails = false;
        [DataMember(EmitDefaultValue = false)]
        public int SettingsTabIndex;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point SettingsFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size SettingsFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> SettingsFormAppListColumnWidths = new();

        // Hotkeys
        [DataMember(EmitDefaultValue = false)]
        public bool EnableGlobalHotkeys = true;

        internal void NormalizeLanguage()
        {
            if (string.Equals(Language, "pt-BR", StringComparison.OrdinalIgnoreCase))
                Language = "pt-PT";
        }

        private void OnDeserializedCore()
        {
            ConnFormColumnWidths ??= new Dictionary<string, int>();
            ProcessesFormColumnWidths ??= new Dictionary<string, int>();
            ServicesFormColumnWidths ??= new Dictionary<string, int>();
            UwpPackagesFormColumnWidths ??= new Dictionary<string, int>();
            SettingsFormAppListColumnWidths ??= new Dictionary<string, int>();
            NormalizeLanguage();
        }

        void IJsonOnDeserialized.OnDeserialized() => OnDeserializedCore();

        [OnDeserialized]
        private void OnDeserialized(StreamingContext sc) => OnDeserializedCore();

        internal static string FilePath => Path.Combine(AppPaths.UserDataPath, "ControllerConfig");

        internal void Save()
        {
            try
            {
                NormalizeLanguage();
                SerializationHelper.SerializeToFile(this, FilePath);
            }
            catch { }
        }

        internal static ControllerSettings Load()
        {
            try
            {
                var loaded = SerializationHelper.DeserializeFromFile(FilePath, new ControllerSettings());
                loaded.NormalizeLanguage();
                return loaded;
            }
            catch { }

            return new ControllerSettings();
        }

        public JsonTypeInfo<ControllerSettings> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ControllerSettings;
        }
    }

    public static class PasswordLock
    {
        private const Pbkdf2.HashFunction PBKDF2_ALGO = Pbkdf2.HashFunction.SHA_256;
        private const int PBKDF2_SALT_LEN = 16;
        private const int PBKDF2_ITERATIONS = 200_000;
        private const int MAX_FREE_FAILED_ATTEMPTS = 5;
        private const int MAX_BACKOFF_SECONDS = 30;

        internal static string PasswordFilePath { get; set; } = Path.Combine(AppPaths.AppDataPath, "pwd");

        private static readonly object _SyncRoot = new();
        private static bool _Locked;
        private static int _FailedAttempts;
        private static DateTime _CooldownUntilUtc = DateTime.MinValue;

        internal static int FailedAttempts
        {
            get { lock (_SyncRoot) { return _FailedAttempts; } }
        }

        internal static bool IsInCooldown
        {
            get { lock (_SyncRoot) { return DateTime.UtcNow < _CooldownUntilUtc; } }
        }

        internal static void ResetRateLimit()
        {
            lock (_SyncRoot)
            {
                _FailedAttempts = 0;
                _CooldownUntilUtc = DateTime.MinValue;
            }
        }

        internal static bool Locked
        {
            get
            {
                lock (_SyncRoot)
                {
                    return _Locked && HasPassword;
                }
            }
            set
            {
                lock (_SyncRoot)
                {
                    if (value && HasPassword)
                        _Locked = true;
                }
            }
        }

        internal static void SetPass(string password)
        {
            lock (_SyncRoot)
            {
                _FailedAttempts = 0;
                _CooldownUntilUtc = DateTime.MinValue;

                if (string.IsNullOrEmpty(password))
                {
                    // If we have no password, delete password explicitly
                    if (File.Exists(PasswordFilePath))
                        File.Delete(PasswordFilePath);
                    _Locked = false;
                }
                else
                {
                    using var rng = RandomNumberGenerator.Create();
                    byte[] salt = new byte[PBKDF2_SALT_LEN];
                    rng.GetBytes(salt);

                    var hasher = new Pbkdf2(PBKDF2_ALGO, PBKDF2_ITERATIONS, salt, password);
                    FilesystemProtection.EnsureFile(PasswordFilePath, UserAccess.None);
                    using var fileUpdater = new AtomicFileUpdater(PasswordFilePath);
                    using (var pwdStream = FilesystemProtection.CreateProtectedFile(fileUpdater.TemporaryFilePath, FileShare.None, UserAccess.None, System.Security.AccessControl.FileSystemRights.WriteData))
                    {
                        using var pwdTextStream = new StreamWriter(pwdStream, Encoding.UTF8);
                        pwdTextStream.Write(hasher.ToString(Pbkdf2.StorageFormat.Tw370));
                    }
                    fileUpdater.Commit();
                }
            }
        }

        private static void RegisterFailedAttemptLocked()
        {
            _FailedAttempts++;
            if (_FailedAttempts >= MAX_FREE_FAILED_ATTEMPTS)
            {
                int exponent = Math.Min(_FailedAttempts - MAX_FREE_FAILED_ATTEMPTS + 1, 5);
                int delaySeconds = Math.Min(1 << exponent, MAX_BACKOFF_SECONDS);
                _CooldownUntilUtc = DateTime.UtcNow.AddSeconds(delaySeconds);
            }
        }

        internal static bool Unlock(string password)
        {
            lock (_SyncRoot)
            {
                if (!HasPassword)
                {
                    _Locked = false;
                    _FailedAttempts = 0;
                    _CooldownUntilUtc = DateTime.MinValue;
                    return true;
                }

                if (DateTime.UtcNow < _CooldownUntilUtc)
                {
                    return false;
                }

                if (password is null)
                {
                    RegisterFailedAttemptLocked();
                    return false;
                }

                try
                {
                    var storedHash = File.ReadAllText(PasswordFilePath, Encoding.UTF8).Trim();
                    bool hashNeedsUpgrade = false;
                    bool isPreHashedFormat = false;
                    Pbkdf2 hasher;

                    if (storedHash.StartsWith("Rfc2898-TWv370;", StringComparison.Ordinal))
                    {
                        hasher = Pbkdf2.Parse(storedHash, Pbkdf2.StorageFormat.Tw370);
                    }
                    else if (storedHash.StartsWith("Rfc2898-TWv352;", StringComparison.Ordinal))
                    {
                        hasher = Pbkdf2.Parse(storedHash, Pbkdf2.StorageFormat.Tw352);
                        hashNeedsUpgrade = true;
                        isPreHashedFormat = true;
                    }
                    else
                    {
                        hasher = Pbkdf2.Parse(storedHash, Pbkdf2.StorageFormat.Legacy);
                        hashNeedsUpgrade = true;
                        isPreHashedFormat = true;
                    }

                    bool matched;
                    if (!isPreHashedFormat)
                    {
                        matched = hasher.IsHashOf(password);
                    }
                    else
                    {
                        // Pre-3.7.0 clients pre-hashed the user's passphrase with unsalted SHA-256 hex before PBKDF2.
                        string legacyClientSha256 = Hasher.HashString(password);
                        matched = hasher.IsHashOf(legacyClientSha256);
                    }

                    if (!matched)
                    {
                        RegisterFailedAttemptLocked();
                        return false;
                    }

                    _Locked = false;
                    _FailedAttempts = 0;
                    _CooldownUntilUtc = DateTime.MinValue;

                    // Upgrade stored hash to Tw370 (or newer parameters) automatically upon successful unlock
                    hashNeedsUpgrade = hashNeedsUpgrade ||
                        (PBKDF2_ITERATIONS != hasher.Iterations) ||
                        (PBKDF2_ALGO != hasher.Algorithm);

                    if (hashNeedsUpgrade)
                    {
                        try { SetPass(password); } catch { }
                    }

                    return true;
                }
                catch
                {
                    RegisterFailedAttemptLocked();
                    return false;
                }
            }
        }

        internal static bool HasPassword
        {
            get
            {
                lock (_SyncRoot)
                {
                    if (!File.Exists(PasswordFilePath))
                        return false;

                    var fi = new FileInfo(PasswordFilePath);
                    return (fi.Length != 0);
                }
            }
        }
    }

    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/PKSoft")]
    public sealed class ConfigContainer : ISerializable<ConfigContainer>
    {
        [DataMember(EmitDefaultValue = false)]
        public ServerConfiguration Service;
        [DataMember(EmitDefaultValue = false)]
        public ControllerSettings Controller;

        public ConfigContainer()
        {
            Service = new ServerConfiguration();
            Controller = new ControllerSettings();
        }

        public ConfigContainer(ServerConfiguration server, ControllerSettings client)
        {
            Service = server;
            Controller = client;
        }

        public JsonTypeInfo<ConfigContainer> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ConfigContainer;
        }
    }

    internal static class ActiveConfig
    {
        [AllowNull]
        internal static ServerConfiguration Service = null;
        [AllowNull]
        internal static ControllerSettings Controller = null;
    }
}
