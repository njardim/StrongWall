using System;
using System.Collections.Generic;
using System.Runtime.Serialization;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace pylorak.TinyWall.DatabaseClasses
{
    [DataContract(Namespace = "TinyWall")]
    public class Application : ISerializable<Application>, IJsonOnDeserialized
    {
        // Application name
        [DataMember(EmitDefaultValue = false)]
        public string Name { get; set; } = string.Empty;

        [JsonIgnore]
        public string LocalizedName
        {
            get
            {
                try
                {
                    string ret = Resources.Exceptions.ResourceManager.GetString(Name);
                    return string.IsNullOrEmpty(ret) ? Name : ret;
                }
                catch
                {
                    return Name;
                }
            }
        }

        // Executables that belong to this application
        [DataMember(EmitDefaultValue = false)]
        public List<SubjectIdentity> Components { get; set; } = new List<SubjectIdentity>();

        public override string ToString()
        {
            return this.Name;
        }

        [DataMember(Name = "Flags", EmitDefaultValue = false)]
        public Dictionary<string, string?>? Flags { get; set; } = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        public bool HasFlag(string flag)
        {
            if (Flags == null)
                return false;

            return Flags.ContainsKey(flag.ToUpperInvariant());
        }

        private void OnDeserializedCore()
        {
            Components ??= new List<SubjectIdentity>();
            Flags = (Flags is null)
                ? new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string?>(Flags, StringComparer.OrdinalIgnoreCase);
        }

        void IJsonOnDeserialized.OnDeserialized() => OnDeserializedCore();

        [OnDeserialized]
        internal void OnDeserializedMethod(StreamingContext context) => OnDeserializedCore();

        public JsonTypeInfo<Application> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.Application;
        }
    }
}
