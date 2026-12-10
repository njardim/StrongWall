using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Win32.SafeHandles;
using pylorak.Utilities;

namespace StrongWall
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
    [JsonSerializable(typeof(TwMessageReadAutoLearnPrompts))]
    [JsonSerializable(typeof(AutoLearnCandidate))]
    [JsonSerializable(typeof(AutoLearnCandidate[]))]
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
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CancelIoEx(SafePipeHandle hFile, IntPtr lpOverlapped);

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
            bool callbackPending = false;

            try
            {
                do
                {
                    int len = 0;
                    readDone.Reset();
                    callbackPending = true;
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
                            try
                            {
                                readDone.Set();
                            }
                            catch (ObjectDisposedException)
                            {
                            }
                        }
                    }, null);

                    if (!readDone.Wait(timeout_ms))
                    {
                        try
                        {
                            if (!pipe.SafePipeHandle.IsInvalid && !pipe.SafePipeHandle.IsClosed)
                            {
                                _ = CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero);
                            }
                        }
                        catch
                        {
                        }

                        // Wait briefly for the aborted overlapped read callback to complete EndRead and release buf/readDone.
                        callbackPending = !readDone.Wait(2000);
                        throw new TimeoutException("Timeout while waiting for answer from service.");
                    }

                    callbackPending = false;

                    if (readError is not null)
                        throw new IOException("Pipe read failed.", readError);

                    if (pipeClosed)
                        throw new IOException("Pipe closed.");

                    if (memoryStream.Length + len > MAX_PIPE_MESSAGE_BYTES)
                        throw new InvalidDataException($"IPC message exceeded maximum allowed size of {MAX_PIPE_MESSAGE_BYTES} bytes.");

                    memoryStream.Write(buf, 0, len);
                    timeout_ms = 1000;
                } while (!pipe.IsMessageComplete);

                memoryStream.Flush();
                memoryStream.Position = 0;

                return Deserialize(memoryStream, defInstance);
            }
            finally
            {
                if (!callbackPending)
                {
                    readDone.Dispose();
                }
            }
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
                var xmlPath = filepath.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? Path.ChangeExtension(filepath, ".xml") : filepath;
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

        // 6-byte magic header ("SWDP01") identifying machine-bound Windows DPAPI configuration files.
        private static readonly byte[] DPAPI_MAGIC = new byte[] { (byte)'S', (byte)'W', (byte)'D', (byte)'P', (byte)'0', (byte)'1' };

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

            // Automatically migrate legacy AES-obfuscated JSON server configuration to machine-bound DPAPI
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
            using var symmetricKey = new AesCryptoServiceProvider();
            symmetricKey.Mode = CipherMode.CBC;
            symmetricKey.Key = Encoding.ASCII.GetBytes(key);
            symmetricKey.IV = Encoding.ASCII.GetBytes(iv);

            using var fs = new FileStream(filepath, FileMode.Open, FileAccess.Read);
            using var cryptoStream = new CryptoStream(fs, symmetricKey.CreateDecryptor(), CryptoStreamMode.Read);
            return Deserialize<T>(cryptoStream, defInst);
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

#nullable disable
        // Transparently maps pre-3.0 TinyWall XML DataContract namespaces ("TinyWall") to "StrongWall"
        // so legacy .tws XML exports continue to import seamlessly after the StrongWall migration.
        private sealed class LegacyNamespaceXmlReader : XmlReader
        {
            private const string LegacyNamespace = "TinyWall";
            private const string LegacyDataContractNamespace = "http://schemas.datacontract.org/2004/07/TinyWall";
            private readonly XmlReader _inner;
            private readonly string _strongWallNs;

            internal LegacyNamespaceXmlReader(XmlReader inner)
            {
                _inner = inner;
                _strongWallNs = inner.NameTable.Add("StrongWall");
            }

            private string MapNs(string ns)
            {
                if (string.Equals(ns, LegacyNamespace, StringComparison.Ordinal) ||
                    string.Equals(ns, LegacyDataContractNamespace, StringComparison.Ordinal))
                {
                    return _strongWallNs;
                }
                return ns;
            }

            private bool _inXmlnsAttribute;

            private bool IsXmlnsAttribute()
            {
                return _inner.NodeType == XmlNodeType.Attribute &&
                    (string.Equals(_inner.Prefix, "xmlns", StringComparison.Ordinal) ||
                     string.Equals(_inner.Name, "xmlns", StringComparison.Ordinal));
            }

            public override int AttributeCount => _inner.AttributeCount;
            public override string BaseURI => _inner.BaseURI;
            public override int Depth => _inner.Depth;
            public override bool EOF => _inner.EOF;
            public override bool HasValue => _inner.HasValue;
            public override bool IsEmptyElement => _inner.IsEmptyElement;
            public override string LocalName => _inner.LocalName;
            public override XmlNameTable NameTable => _inner.NameTable;
            public override string NamespaceURI => MapNs(_inner.NamespaceURI);
            public override XmlNodeType NodeType => _inner.NodeType;
            public override string Prefix => _inner.Prefix;
            public override ReadState ReadState => _inner.ReadState;
            public override string Value => (_inXmlnsAttribute || IsXmlnsAttribute()) ? MapNs(_inner.Value) : _inner.Value;

            public override void Close() => _inner.Close();

            public override string GetAttribute(int i)
            {
                string val = _inner.GetAttribute(i);
                return val is null ? null : MapNs(val);
            }

            public override string GetAttribute(string name)
            {
                string val = _inner.GetAttribute(name);
                if (val is not null && (string.Equals(name, "xmlns", StringComparison.Ordinal) || name.StartsWith("xmlns:", StringComparison.Ordinal)))
                    return MapNs(val);
                return val;
            }

            public override string GetAttribute(string name, string namespaceURI)
            {
                string val = _inner.GetAttribute(name, namespaceURI);
                if (val is not null && string.Equals(namespaceURI, "http://www.w3.org/2000/xmlns/", StringComparison.Ordinal))
                    return MapNs(val);
                return val;
            }

            public override string LookupNamespace(string prefix) => MapNs(_inner.LookupNamespace(prefix));

            public override bool MoveToAttribute(string name)
            {
                bool ok = _inner.MoveToAttribute(name);
                _inXmlnsAttribute = ok && IsXmlnsAttribute();
                return ok;
            }

            public override bool MoveToAttribute(string name, string ns)
            {
                bool ok = _inner.MoveToAttribute(name, ns);
                _inXmlnsAttribute = ok && IsXmlnsAttribute();
                return ok;
            }

            public override void MoveToAttribute(int i)
            {
                _inner.MoveToAttribute(i);
                _inXmlnsAttribute = IsXmlnsAttribute();
            }

            public override bool MoveToElement()
            {
                _inXmlnsAttribute = false;
                return _inner.MoveToElement();
            }

            public override bool MoveToFirstAttribute()
            {
                bool ok = _inner.MoveToFirstAttribute();
                _inXmlnsAttribute = ok && IsXmlnsAttribute();
                return ok;
            }

            public override bool MoveToNextAttribute()
            {
                bool ok = _inner.MoveToNextAttribute();
                _inXmlnsAttribute = ok && IsXmlnsAttribute();
                return ok;
            }

            public override bool Read()
            {
                _inXmlnsAttribute = false;
                return _inner.Read();
            }

            public override bool ReadAttributeValue() => _inner.ReadAttributeValue();
            public override void ResolveEntity() => _inner.ResolveEntity();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                    _inner.Dispose();
                base.Dispose(disposing);
            }
        }
#nullable restore

        [Obsolete("XML serializer kept around for importing pre-3.0 configs.")]
        public static T DeserializeDC<T>(Stream stream)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            using var xmlReader = XmlReader.Create(stream, settings);
            using var legacyReader = new LegacyNamespaceXmlReader(xmlReader);
            var serializer = new DataContractSerializer(typeof(T), KnownDataContractTypes);
            return ((T?)serializer.ReadObject(legacyReader)) ?? throw new NullResultExceptions("DataContractSerializer.ReadObject()");
        }

        [Obsolete("XML serializer kept around for importing pre-3.0 configs.")]
        public static T LoadFromXMLFile<T>(string filepath)
        {
            using var stream = new FileStream(filepath, FileMode.Open, FileAccess.Read);
            return DeserializeDC<T>(stream);
        }
    }
}
