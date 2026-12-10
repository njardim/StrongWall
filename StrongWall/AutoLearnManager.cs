using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.Serialization;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace StrongWall
{
    [DataContract(Namespace = "StrongWall")]
    public sealed class AutoLearnCandidate : ISerializable<AutoLearnCandidate>
    {
        [DataMember]
        public string AppPath { get; set; } = string.Empty;

        [DataMember]
        public uint ProcessId { get; set; }

        [DataMember]
        public Protocol Protocol { get; set; } = Protocol.Any;

        [DataMember]
        public RuleDirection Direction { get; set; } = RuleDirection.Out;

        [DataMember]
        public string RemoteIp { get; set; } = string.Empty;

        [DataMember]
        public int RemotePort { get; set; }

        [DataMember]
        public string LocalIp { get; set; } = string.Empty;

        [DataMember]
        public int LocalPort { get; set; }

        [DataMember]
        public bool IsListen { get; set; }

        [DataMember]
        public DateTime Timestamp { get; set; }

        [JsonConstructor]
        public AutoLearnCandidate()
        {
        }

        public JsonTypeInfo<AutoLearnCandidate> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.AutoLearnCandidate;
        }

        public string TargetIp
        {
            get
            {
                if (!IsListen && !string.IsNullOrWhiteSpace(RemoteIp) && !string.Equals(RemoteIp, "::", StringComparison.Ordinal))
                    return RemoteIp;
                if (!string.IsNullOrWhiteSpace(LocalIp))
                    return LocalIp;
                return RemoteIp ?? string.Empty;
            }
        }

        public int TargetPort
        {
            get
            {
                if (!IsListen && (RemotePort > 0))
                    return RemotePort;
                return LocalPort > 0 ? LocalPort : RemotePort;
            }
        }

        public static string FormatProtocolName(Protocol protocol)
        {
            return Enum.IsDefined(typeof(Protocol), protocol)
                ? protocol.ToString()
                : ((int)protocol).ToString(CultureInfo.InvariantCulture);
        }

        public string FormatConnectionTarget(string? resolvedDomain)
        {
            string hostPart = !string.IsNullOrWhiteSpace(resolvedDomain)
                ? resolvedDomain!
                : FormatHostForEndpoint(TargetIp);

            int port = TargetPort;
            return port > 0
                ? string.Concat(hostPart, ":", port.ToString(CultureInfo.InvariantCulture))
                : hostPart;
        }

        private static string FormatHostForEndpoint(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip))
                return "0.0.0.0";

            return (ip.IndexOf(':') >= 0) && !ip.StartsWith("[", StringComparison.Ordinal)
                ? string.Concat("[", ip, "]")
                : ip;
        }
    }

    internal sealed class AutoLearnSessionQueue
    {
        internal const int MaxPendingCandidates = 512;

        private readonly object _sync = new();
        private readonly Queue<AutoLearnCandidate> _queue = new();
        private readonly HashSet<string> _seenAppPaths = new(StringComparer.OrdinalIgnoreCase);
        private bool _isActive;

        internal bool IsActive
        {
            get
            {
                lock (_sync)
                {
                    return _isActive;
                }
            }
        }

        internal int PendingCount
        {
            get
            {
                lock (_sync)
                {
                    return _queue.Count;
                }
            }
        }

        internal void SetActive(bool active)
        {
            lock (_sync)
            {
                _isActive = active;
                _queue.Clear();
                _seenAppPaths.Clear();
            }
        }

        internal static bool IsIgnoredAddress(string? ipText, bool treatUnspecifiedAsIgnored)
        {
            if (string.IsNullOrWhiteSpace(ipText))
                return treatUnspecifiedAsIgnored;

            if (!IPAddress.TryParse(ipText, out IPAddress? addr))
                return false;

            if (IPAddress.IsLoopback(addr))
                return true;

            if (addr.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(addr.MapToIPv4()))
                return true;

            if (treatUnspecifiedAsIgnored && (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any)))
                return true;

            return false;
        }

        internal static bool TryCreateCandidate(
            FirewallLogWatcher.LogEntry? entry,
            string? selfExecutablePath,
            out AutoLearnCandidate? candidate)
        {
            candidate = null;
            if (entry is null)
                return false;

            // Ignore local socket bind notifications (5158/5159) and raw packet drops (5152);
            // real network access generates 5156/5157 (connection) or 5154/5155 (listen) with full endpoint metadata.
            bool isListen;
            switch (entry.Event)
            {
                case FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION:
                case FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION:
                    isListen = false;
                    break;
                case FirewallLogWatcher.EventLogEvent.ALLOWED_LISTEN:
                case FirewallLogWatcher.EventLogEvent.BLOCKED_LISTEN:
                    isListen = true;
                    break;
                default:
                    return false;
            }

            string? appPath = entry.AppPath;
            if (Utils.IsNullOrEmpty(appPath))
                return false;

            if (string.Equals(appPath, "System", StringComparison.OrdinalIgnoreCase))
                return false;

            string fileName = Path.GetFileName(appPath);
            if (string.IsNullOrEmpty(fileName)
                || string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(selfExecutablePath)
                && string.Equals(appPath, selfExecutablePath, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (isListen)
            {
                // Ignore listeners bound strictly to loopback (e.g. 127.0.0.1 / ::1 IPC sockets).
                if (IsIgnoredAddress(entry.LocalIp, treatUnspecifiedAsIgnored: false))
                    return false;
            }
            else
            {
                // Ignore loopback or unspecified remote addresses.
                if (IsIgnoredAddress(entry.RemoteIp, treatUnspecifiedAsIgnored: true))
                    return false;
            }

            candidate = new AutoLearnCandidate
            {
                AppPath = appPath,
                ProcessId = entry.ProcessId,
                Protocol = entry.Protocol,
                Direction = isListen ? RuleDirection.In : entry.Direction,
                RemoteIp = entry.RemoteIp ?? string.Empty,
                RemotePort = entry.RemotePort,
                LocalIp = entry.LocalIp ?? string.Empty,
                LocalPort = entry.LocalPort,
                IsListen = isListen,
                Timestamp = entry.Timestamp
            };
            return true;
        }

        internal bool TryEnqueue(AutoLearnCandidate candidate)
        {
            if ((candidate is null) || Utils.IsNullOrEmpty(candidate.AppPath))
                return false;

            lock (_sync)
            {
                if (!_isActive)
                    return false;

                if (_seenAppPaths.Contains(candidate.AppPath))
                    return false;

                if (_queue.Count >= MaxPendingCandidates)
                    return false;

                _seenAppPaths.Add(candidate.AppPath);
                _queue.Enqueue(candidate);
                return true;
            }
        }

        internal AutoLearnCandidate[] DequeueBatch(int maxCount)
        {
            if (maxCount <= 0)
                return Array.Empty<AutoLearnCandidate>();

            lock (_sync)
            {
                if (!_isActive || (_queue.Count == 0))
                    return Array.Empty<AutoLearnCandidate>();

                int count = Math.Min(maxCount, _queue.Count);
                var result = new AutoLearnCandidate[count];
                for (int i = 0; i < count; ++i)
                {
                    result[i] = _queue.Dequeue();
                }
                return result;
            }
        }
    }
}
