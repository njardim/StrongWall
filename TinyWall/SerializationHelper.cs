using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.Serialization;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using pylorak.Utilities;

namespace pylorak.TinyWall
{
    public interface ISerializable<T>
    {
        public JsonTypeInfo<T> GetJsonTypeInfo();
    }

    [JsonSourceGenerationOptions(
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        GenerationMode = JsonSourceGenerationMode.Default,
        IgnoreReadOnlyFields = false,
        IgnoreReadOnlyProperties = false,
        IncludeFields = true,
        PropertyNamingPolicy = JsonKnownNamingPolicy.Unspecified,
        WriteIndented = true
        )]
    [JsonSerializable(typeof(TwMessage))]
    [JsonSerializable(typeof(TwMessageGetSettings))]
    [JsonSerializable(typeof(TwMessagePutSettings))]
    [JsonSerializable(typeof(TwMessageComError))]
    [JsonSerializable(typeof(TwMessageError))]
    [JsonSerializable(typeof(TwMessageLocked))]
    [JsonSerializable(typeof(TwMessageGetProcessPath))]
    [JsonSerializable(typeof(TwMessageReadFwLog))]
    [JsonSerializable(typeof(TwMessageIsLocked))]
    [JsonSerializable(typeof(TwMessageUnlock))]
    [JsonSerializable(typeof(TwMessageModeSwitch))]
    [JsonSerializable(typeof(TwMessageSetPassword))]
    [JsonSerializable(typeof(TwMessageSimple))]
    [JsonSerializable(typeof(TwMessageAddTempException))]
    [JsonSerializable(typeof(TwMessageQueueWildcardScan))]
    [JsonSerializable(typeof(TwMessageDisplayPowerEvent))]
    [JsonSerializable(typeof(GlobalSubject))]
    [JsonSerializable(typeof(AppContainerSubject))]
    [JsonSerializable(typeof(ExecutableSubject))]
    [JsonSerializable(typeof(ServiceSubject))]
    [JsonSerializable(typeof(HardBlockPolicy))]
    [JsonSerializable(typeof(UnrestrictedPolicy))]
    [JsonSerializable(typeof(TcpUdpPolicy))]
    [JsonSerializable(typeof(RuleListPolicy))]
    [JsonSerializable(typeof(FirewallExceptionV3))]
    [JsonSerializable(typeof(ServerConfiguration))]
    [JsonSerializable(typeof(ControllerSettings))]
    [JsonSerializable(typeof(UpdateDescriptor))]
    [JsonSerializable(typeof(ConfigContainer))]
    [JsonSerializable(typeof(ServerState))]
    [JsonSerializable(typeof(DatabaseClasses.SubjectIdentity))]
    [JsonSerializable(typeof(DatabaseClasses.Application))]
    [JsonSerializable(typeof(DatabaseClasses.AppDatabase))]
    internal partial class SourceGenerationContext : JsonSerializerContext
    {
    }

    public static class SerializationHelper
    {
        public static byte[] Serialize<T>(T obj) where T : ISerializable<T>
        {
            return JsonSerializer.SerializeToUtf8Bytes(obj, obj.GetJsonTypeInfo());
        }

        public static void Serialize<T>(Stream stream, T obj) where T : ISerializable<T>
        {
            JsonSerializer.Serialize(stream, obj, obj.GetJsonTypeInfo());
        }

        public static T Deserialize<T>(byte[] utf8bytes, T defInstance) where T : ISerializable<T>
        {
            return JsonSerializer.Deserialize(utf8bytes, defInstance.GetJsonTypeInfo()) ?? throw new NullResultExceptions(nameof(JsonSerializer.Deserialize));
        }

        public static T Deserialize<T>(Stream stream, T defInstance) where T : ISerializable<T>
        {
            return JsonSerializer.Deserialize(stream, defInstance.GetJsonTypeInfo()) ?? throw new NullResultExceptions(nameof(JsonSerializer.Deserialize));
        }

        public static void SerializeToPipe<T>(PipeStream pipe, T obj) where T : ISerializable<T>
        {
            // Pipe might be message-based, so we want to make sure the whole serialized object
            // gets written to the pipe in a single write. To ensure this, we serialize to a
            // byte-array first.

            var utf8Bytes = Serialize(obj);
            //string dbg = System.Text.Encoding.UTF8.GetString(utf8Bytes);
            pipe.Write(utf8Bytes, 0, utf8Bytes.Length);
            pipe.Flush();
        }

        // 16 MiB cap prevents local IPC clients from exhausting memory in the SYSTEM service.
        private const int MAX_PIPE_MESSAGE_BYTES = 16 * 1024 * 1024;

        public static T DeserializeFromPipe<T>(PipeStream pipe, int timeout_ms, T defInstance) where T : ISerializable<T>
        {
            bool pipeClosed = false;
            Exception? readError = null;
            var buf = new byte[4 * 1024];

            using var memoryStream = new MemoryStream();
            var readDone = new System.Threading.ManualResetEventSlim(false);

            do
            {
                int len = 0;
                readDone.Reset();
                pipe.BeginRead(buf, 0, buf.Length, delegate (IAsyncResult r)
                {
                    try
                    {
                        len = pipe.EndRead(r);
                        if (len == 0)
                            pipeClosed = true;
                    }
                    catch (Exception ex)
                    {
                        readError = ex;
                    }
                    finally
                    {
                        try { readDone.Set(); } catch { }
                    }
                }, null);

                if (!readDone.Wait(timeout_ms))
                    throw new TimeoutException("Timeout while waiting for answer from service.");

                if (readError is not null)
                    throw new IOException("Pipe read failed.", readError);

                if (pipeClosed)
                    throw new IOException("Pipe closed.");

                if (memoryStream.Length + len > MAX_PIPE_MESSAGE_BYTES)
                    throw new InvalidDataException($"IPC message exceeded maximum allowed size of {MAX_PIPE_MESSAGE_BYTES} bytes.");

                memoryStream.Write(buf, 0, len);
                timeout_ms = 1000;
            } while (!pipe.IsMessageComplete);

            readDone.Dispose();
            memoryStream.Flush();
            memoryStream.Position = 0;

            return Deserialize(memoryStream, defInstance);
        }

        public static T DeserializeFromFile<T>(string filepath, T defInstance, bool readOnlySource = false) where T : ISerializable<T>
        {
            try
            {
                using var stream = new FileStream(filepath, FileMode.Open, FileAccess.Read);
                return Deserialize(stream, defInstance);
            }
            catch
            {
                // Try loading from old serialization format, and save in new format if allowed
                var xmlPath = filepath.EndsWith(".json") ? Path.ChangeExtension(filepath, ".xml") : filepath;
                var ret = LoadFromXMLFile<T>(xmlPath);
                if (!readOnlySource) SerializeToFile(ret, filepath);
                return ret;
            }
        }

        public static void SerializeToFile<T>(T obj, string filepath) where T : ISerializable<T>
        {
            using var fileUpdater = new AtomicFileUpdater(filepath);
            using (var stream = new FileStream(fileUpdater.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                Serialize(stream, obj);
            }
            fileUpdater.Commit();
        }

        // 6-byte magic header ("TWDP01") identifying machine-bound Windows DPAPI configuration files.
        private static readonly byte[] DPAPI_MAGIC = new byte[] { (byte)'T', (byte)'W', (byte)'D', (byte)'P', (byte)'0', (byte)'1' };

        private static bool HasDpapiHeader(byte[] data)
        {
            if (data.Length <= DPAPI_MAGIC.Length)
                return false;

            for (int i = 0; i < DPAPI_MAGIC.Length; ++i)
            {
                if (data[i] != DPAPI_MAGIC[i])
                    return false;
            }
            return true;
        }

        public static void SerializeToDpapiFile<T>(T obj, string filePath, byte[] entropy) where T : ISerializable<T>
        {
            byte[] plainBytes = Serialize(obj);
            byte[] protectedBytes = ProtectedData.Protect(plainBytes, entropy, DataProtectionScope.LocalMachine);

            using var fileUpdater = new AtomicFileUpdater(filePath);
            using (var fs = new FileStream(fileUpdater.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(DPAPI_MAGIC, 0, DPAPI_MAGIC.Length);
                fs.Write(protectedBytes, 0, protectedBytes.Length);
            }
            fileUpdater.Commit();
        }

        public static T DeserializeFromDpapiFile<T>(string filePath, byte[] entropy, string legacyKey, string legacyIv, T defInst) where T : ISerializable<T>
        {
            byte[] fileBytes = File.ReadAllBytes(filePath);
            if (HasDpapiHeader(fileBytes))
            {
                byte[] protectedBytes = new byte[fileBytes.Length - DPAPI_MAGIC.Length];
                Buffer.BlockCopy(fileBytes, DPAPI_MAGIC.Length, protectedBytes, 0, protectedBytes.Length);
                byte[] plainBytes = ProtectedData.Unprotect(protectedBytes, entropy, DataProtectionScope.LocalMachine);
                return Deserialize(plainBytes, defInst);
            }

            // Automatically migrate legacy AES-obfuscated (or pre-3.0 XML) server configuration to machine-bound DPAPI
            T migrated = DeserializeFromEncryptedFile(filePath, legacyKey, legacyIv, defInst);
            try
            {
                SerializeToDpapiFile(migrated, filePath, entropy);
            }
            catch
            {
                // Ignore if source is on a read-only path; caller still receives deserialized config
            }
            return migrated;
        }

        public static T DeserializeFromEncryptedFile<T>(string filepath, string key, string iv, T defInst) where T : ISerializable<T>
        {
            try
            {
                // Construct encryptor
                using var symmetricKey = new AesCryptoServiceProvider();
                symmetricKey.Mode = CipherMode.CBC;
                symmetricKey.Key = Encoding.ASCII.GetBytes(key);
                symmetricKey.IV = Encoding.ASCII.GetBytes(iv);

                // Decrypt
                using var fs = new FileStream(filepath, FileMode.Open, FileAccess.Read);
                using var cryptoStream = new CryptoStream(fs, symmetricKey.CreateDecryptor(), CryptoStreamMode.Read);
                return Deserialize<T>(cryptoStream, defInst);
            }
            catch
            {
                // Try loading from old serialization format, and save in new format if allowed
                var xmlPath = filepath.EndsWith(".json") ? Path.ChangeExtension(filepath, ".xml") : filepath;
                var ret = LoadFromEncryptedXMLFile<T>(xmlPath, key, iv);
                SerializeToEncryptedFile(ret, filepath, key, iv);
                return ret;
            }
        }

        public static void SerializeToEncryptedFile<T>(T obj, string filePath, string key, string iv) where T : ISerializable<T>
        {
            // Construct encryptor
            using var symmetricKey = new AesCryptoServiceProvider();
            symmetricKey.Mode = CipherMode.CBC;
            symmetricKey.Key = Encoding.ASCII.GetBytes(key);
            symmetricKey.IV = Encoding.ASCII.GetBytes(iv);

            // Encrypt
            using var fileUpdater = new AtomicFileUpdater(filePath);
            using (var fs = new FileStream(fileUpdater.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                using var cryptoStream = new CryptoStream(fs, symmetricKey.CreateEncryptor(), CryptoStreamMode.Write);
                Serialize(cryptoStream, obj);
            }
            fileUpdater.Commit();
        }

        [Obsolete("XML serializer kept around for importing pre-3.0 configs.")]
        private static readonly Type[] KnownDataContractTypes =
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
            typeof(List<RuleDef>),
            typeof(FirewallExceptionV3),

            typeof(UpdateModule),
            typeof(UpdateDescriptor),
        };

        [Obsolete("XML serializer kept around for importing pre-3.0 configs.")]
        public static T DeserializeDC<T>(Stream stream)
        {
            var serializer = new DataContractSerializer(typeof(T), KnownDataContractTypes);
            return ((T?)serializer.ReadObject(stream)) ?? throw new NullResultExceptions("DataContractSerializer.ReadObject()");
        }

        [Obsolete("XML serializer kept around for importing pre-3.0 configs.")]
        public static T LoadFromEncryptedXMLFile<T>(string filepath, string key, string iv)
        {
            // Construct encryptor
            using var symmetricKey = new AesCryptoServiceProvider();
            symmetricKey.Mode = CipherMode.CBC;
            symmetricKey.Key = Encoding.ASCII.GetBytes(key);
            symmetricKey.IV = Encoding.ASCII.GetBytes(iv);

            // Decrypt
            using var fs = new FileStream(filepath, FileMode.Open, FileAccess.Read);
            using var cryptoStream = new CryptoStream(fs, symmetricKey.CreateDecryptor(), CryptoStreamMode.Read);
            return DeserializeDC<T>(cryptoStream);
        }

        [Obsolete("XML serializer kept around for importing pre-3.0 configs.")]
        public static T LoadFromXMLFile<T>(string filepath)
        {
            using var stream = new FileStream(filepath, FileMode.Open, FileAccess.Read);
            return DeserializeDC<T>(stream);
        }
    }
}
