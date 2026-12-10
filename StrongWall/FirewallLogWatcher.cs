using System;
using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using Microsoft.Samples;
using pylorak.Utilities;
using pylorak.Windows;

namespace StrongWall
{
    internal class FirewallLogWatcher : Disposable
    {
        public enum EventLogEvent
        {
            ALLOWED_LISTEN = 5154,
            ALLOWED_CONNECTION = 5156,
            ALLOWED_LOCAL_BIND = 5158,
            BLOCKED_LISTEN = 5155,
            BLOCKED_CONNECTION = 5157,
            BLOCKED_PACKET = 5152,
            BLOCKED_LOCAL_BIND = 5159
        }

        internal class LogEntry
        {
            public DateTime Timestamp;
            public EventLogEvent Event;
            public uint ProcessId;
            public Protocol Protocol;
            public RuleDirection Direction;
            public string? LocalIp;
            public string? RemoteIp;
            public int LocalPort;
            public int RemotePort;
            public string? AppPath;
        }

        private readonly EventLogWatcher LogWatcher;
        private readonly object _policyLock = new();
        private bool _auditPolicyModified;
        private bool _hasSavedPacketPolicy;
        private bool _hasSavedConnectionPolicy;
        private NativeMethods.AuditingInformationEnum _savedPacketPolicy;
        private NativeMethods.AuditingInformationEnum _savedConnectionPolicy;

        public delegate void NewLogEntryDelegate(FirewallLogWatcher sender, LogEntry entry);
        public event NewLogEntryDelegate? NewLogEntry;

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            if (disposing)
            {
                lock (_policyLock)
                {
                    try
                    {
                        LogWatcher.Enabled = false;
                    }
                    catch
                    {
                    }
                    LogWatcher.Dispose();
                    DisableLoggingLocked();
                }
            }

            base.Dispose(disposing);
        }

        internal FirewallLogWatcher()
        {
            // Create event notifier
            EventLogQuery evquery = new("Security", PathType.LogName, "*[System[(EventID=5154 or EventID=5155 or EventID=5157 or EventID=5159 or EventID=5156 or EventID=5158)]]");
            LogWatcher = new EventLogWatcher(evquery) { Enabled = false };
            LogWatcher.EventRecordWritten += new EventHandler<EventRecordWrittenEventArgs>(LogWatcher_EventRecordWritten);
        }

        internal bool Enabled
        {
            get
            {
                lock (_policyLock)
                {
                    return LogWatcher.Enabled;
                }
            }

            set
            {
                lock (_policyLock)
                {
                    if (value != LogWatcher.Enabled)
                    {
                        if (value)
                            EnableLoggingLocked();
                        else
                            DisableLoggingLocked();

                        LogWatcher.Enabled = value;
                    }
                }
            }
        }

        private static LogEntry ParseLogEntry(EventRecordWrittenEventArgs e)
        {
            var entry = new LogEntry
            {
                Timestamp = DateTime.Now,
                Event = (EventLogEvent)e.EventRecord.Id
            };

            switch (e.EventRecord.Id)
            {
                case 5154:
                case 5155:
                case 5158:
                case 5159:
                    entry.ProcessId = (uint)(ulong)e.EventRecord.Properties[0].Value;
                    entry.AppPath = (string)e.EventRecord.Properties[1].Value;
                    entry.LocalIp = (string)e.EventRecord.Properties[2].Value;
                    entry.LocalPort = int.Parse((string)e.EventRecord.Properties[3].Value);
                    entry.Protocol = (Protocol)(uint)e.EventRecord.Properties[4].Value;
                    entry.RemoteIp = string.Empty;
                    entry.RemotePort = 0;
                    break;
                case 5156:
                case 5157:
                default:
                    entry.ProcessId = (uint)(ulong)e.EventRecord.Properties[0].Value;
                    entry.AppPath = (string)e.EventRecord.Properties[1].Value;
                    entry.Protocol = (Protocol)(uint)e.EventRecord.Properties[7].Value;
                    switch ((string)e.EventRecord.Properties[2].Value)
                    {
                        case "%%14592":
                            entry.Direction = RuleDirection.In;
                            entry.RemoteIp = (string)e.EventRecord.Properties[3].Value;
                            entry.RemotePort = int.Parse((string)e.EventRecord.Properties[4].Value);
                            entry.LocalIp = (string)e.EventRecord.Properties[5].Value;
                            entry.LocalPort = int.Parse((string)e.EventRecord.Properties[6].Value);
                            break;
                        case "%%14593":
                            entry.Direction = RuleDirection.Out;
                            entry.LocalIp = (string)e.EventRecord.Properties[3].Value;
                            entry.LocalPort = int.Parse((string)e.EventRecord.Properties[4].Value);
                            entry.RemoteIp = (string)e.EventRecord.Properties[5].Value;
                            entry.RemotePort = int.Parse((string)e.EventRecord.Properties[6].Value);
                            break;
                        default:
                            entry.Direction = RuleDirection.Invalid;
                            break;
                    }
                    break;
            }

            // Convert path to Win32 format
            entry.AppPath = PathMapper.Instance.ConvertPathIgnoreErrors(entry.AppPath, PathFormat.Win32);

            // Correct casing of app path
            entry.AppPath = Utils.GetExactPath(entry.AppPath);

            // Replace invalid IP strings with the "unspecified address" IPv6 specifier
            if (string.IsNullOrEmpty(entry.RemoteIp))
                entry.RemoteIp = "::";
            if (string.IsNullOrEmpty(entry.LocalIp))
                entry.LocalIp = "::";

            return entry;
        }

        void LogWatcher_EventRecordWritten(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                NewLogEntry?.Invoke(this, ParseLogEntry(e));
            }
            catch { }
            finally
            {
                e.EventRecord?.Dispose();
            }
        }

        private static class NativeMethods
        {
            [Flags]
            internal enum AuditingInformationEnum : uint
            {
                POLICY_AUDIT_EVENT_UNCHANGED = 0,
                POLICY_AUDIT_EVENT_SUCCESS = 1,
                POLICY_AUDIT_EVENT_FAILURE = 2,
                POLICY_AUDIT_EVENT_NONE = 4,
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct AUDIT_POLICY_INFORMATION
            {
                internal Guid AuditSubCategoryGuid;
                internal AuditingInformationEnum AuditingInformation;
                internal Guid AuditCategoryGuid;
            }

            [DllImport("advapi32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.U1)]
            internal static extern bool AuditSetSystemPolicy([In] ref AUDIT_POLICY_INFORMATION pAuditPolicy, uint policyCount);

            [DllImport("advapi32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.U1)]
            internal static extern bool AuditQuerySystemPolicy([In] ref Guid pSubCategoryGuids, uint policyCount, out IntPtr ppAuditPolicy);

            [DllImport("advapi32", SetLastError = false)]
            internal static extern void AuditFree(IntPtr buffer);
        }

        private static readonly Guid PACKET_LOGGING_AUDIT_SUBCAT = new("{0CCE9225-69AE-11D9-BED3-505054503030}");
        private static readonly Guid CONNECTION_LOGGING_AUDIT_SUBCAT = new("{0CCE9226-69AE-11D9-BED3-505054503030}");

        private static bool TryQueryAuditSystemPolicy(Guid subCategoryGuid, out NativeMethods.AuditingInformationEnum auditingInfo)
        {
            auditingInfo = NativeMethods.AuditingInformationEnum.POLICY_AUDIT_EVENT_NONE;
            Guid queryGuid = subCategoryGuid;
            if (!NativeMethods.AuditQuerySystemPolicy(ref queryGuid, 1, out IntPtr pPolicy) || pPolicy == IntPtr.Zero)
                return false;

            try
            {
                var info = Marshal.PtrToStructure<NativeMethods.AUDIT_POLICY_INFORMATION>(pPolicy);
                auditingInfo = info.AuditingInformation;
                return true;
            }
            finally
            {
                NativeMethods.AuditFree(pPolicy);
            }
        }

        private static void AuditSetSystemPolicy(Guid guid, bool success, bool failure)
        {
            var pol = new NativeMethods.AUDIT_POLICY_INFORMATION
            {
                AuditCategoryGuid = guid,
                AuditSubCategoryGuid = guid
            };
            if (success || failure)
            {
                if (success)
                    pol.AuditingInformation |= NativeMethods.AuditingInformationEnum.POLICY_AUDIT_EVENT_SUCCESS;
                if (failure)
                    pol.AuditingInformation |= NativeMethods.AuditingInformationEnum.POLICY_AUDIT_EVENT_FAILURE;
            }
            else
                pol.AuditingInformation = NativeMethods.AuditingInformationEnum.POLICY_AUDIT_EVENT_NONE;

            if (!NativeMethods.AuditSetSystemPolicy(ref pol, 1))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        private static void RestoreSavedAuditPolicy(Guid guid, bool hasSavedPolicy, NativeMethods.AuditingInformationEnum savedPolicy)
        {
            if (!hasSavedPolicy)
            {
                AuditSetSystemPolicy(guid, false, false);
                return;
            }

            bool wantSuccess = (savedPolicy & NativeMethods.AuditingInformationEnum.POLICY_AUDIT_EVENT_SUCCESS) != 0;
            bool wantFailure = (savedPolicy & NativeMethods.AuditingInformationEnum.POLICY_AUDIT_EVENT_FAILURE) != 0;

            if (wantSuccess && wantFailure)
            {
                AuditSetSystemPolicy(guid, true, true);
            }
            else if (!wantSuccess && !wantFailure)
            {
                AuditSetSystemPolicy(guid, false, false);
            }
            else
            {
                // Clear first so the flag that was temporarily enabled during Learning Mode does not remain active.
                AuditSetSystemPolicy(guid, false, false);
                AuditSetSystemPolicy(guid, wantSuccess, wantFailure);
            }
        }

        private void EnableLoggingLocked()
        {
            try
            {
                Privilege.RunWithPrivilege(Privilege.Security, true, delegate (object? state)
                {
                    if (!_auditPolicyModified)
                    {
                        _hasSavedPacketPolicy = TryQueryAuditSystemPolicy(PACKET_LOGGING_AUDIT_SUBCAT, out _savedPacketPolicy);
                        _hasSavedConnectionPolicy = TryQueryAuditSystemPolicy(CONNECTION_LOGGING_AUDIT_SUBCAT, out _savedConnectionPolicy);
                    }

                    AuditSetSystemPolicy(PACKET_LOGGING_AUDIT_SUBCAT, true, true);
                    AuditSetSystemPolicy(CONNECTION_LOGGING_AUDIT_SUBCAT, true, true);
                    _auditPolicyModified = true;
                }, null);
            }
            catch { }
        }

        private void DisableLoggingLocked()
        {
            if (!_auditPolicyModified)
                return;

            try
            {
                Privilege.RunWithPrivilege(Privilege.Security, true, delegate (object? state)
                {
                    RestoreSavedAuditPolicy(PACKET_LOGGING_AUDIT_SUBCAT, _hasSavedPacketPolicy, _savedPacketPolicy);
                    RestoreSavedAuditPolicy(CONNECTION_LOGGING_AUDIT_SUBCAT, _hasSavedConnectionPolicy, _savedConnectionPolicy);
                    _auditPolicyModified = false;
                }, null);
            }
            catch { }
        }
    }
}
