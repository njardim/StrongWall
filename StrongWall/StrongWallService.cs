using pylorak.Utilities;
using pylorak.Windows;
using pylorak.Windows.Services;
using pylorak.Windows.WFP;
using pylorak.Windows.WFP.Interop;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Management;
using System.Net;
using System.Text;
using System.Threading;

namespace StrongWall
{
    public sealed class StrongWallServer : IDisposable
    {
        private enum FilterWeights : ulong
        {
            Blocklist = 9000000,
            RawSocketPermit = 8000000,
            RawSocketBlock = 7000000,
            UserBlock = 6000000,
            UserPermit = 5000000,
            DefaultPermit = 4000000,
            DefaultBlock = 3000000,
        }

        private static readonly Guid STRONGWALL_PROVIDER_KEY = new("{9C4F72E1-5B8A-4D3E-8F19-3A7C6E2D9B45}");
        private static readonly Guid DEFAULT_MODE_RULE_ID = new("{4F7D8C11-9D31-42B7-8F5D-0E2A3B4C5D6E}");
        private static readonly Guid MALWARE_PORTS_RULE_ID = new("{8C19A6D4-2B8F-49E3-B1C0-7A5E9D3F1C2B}");

        private readonly struct InstalledWfpFilter
        {
            public readonly Guid FilterKey;
            public readonly ulong FilterId;
            public readonly FilterGroup Category;

            public InstalledWfpFilter(Guid filterKey, ulong filterId, FilterGroup category)
            {
                FilterKey = filterKey;
                FilterId = filterId;
                Category = category;
            }
        }

        private bool WfpInfrastructureReady = false;
        private Dictionary<string, InstalledWfpFilter> ActiveWfpFilters = new(StringComparer.Ordinal);
        private Dictionary<string, InstalledWfpFilter>? PendingWfpFilters = null;
        private Dictionary<string, int>? PendingFingerprintOccurrences = null;
        private List<KeyValuePair<string, InstalledWfpFilter>>? PendingDynamicFilters = null;

        private readonly BlockingCollection<TwRequest> Q = new(50);
        private readonly PipeServerEndpoint ServerPipe;
        private readonly Timer MinuteTimer;

        private readonly CircularBuffer<FirewallLogEntry> FirewallLogEntries = new(500);
        private readonly FileLocker FileLocker = new();
        private readonly HostsFileManager HostsFileManager = new();
        private readonly TransactionalDictionary<ulong, FilterGroup> FilterGrouping = new();
        private DateTime LastControllerCommandTime = DateTime.Now;
        private DateTime LastRuleReloadTime = DateTime.Now;

        // Context needed for learning mode
        private readonly FirewallLogWatcher LogWatcher = new();
        private readonly AutoLearnSessionQueue AutoLearnQueue = new();

        // Lock object to synchronize child inheritance processing from multiple threads
        private readonly object InheritanceGuard = new();

        // Contains all executables with an active user-configurable exception.
        // Used to avoid auto-creating firewall rules for executables that already have a user-defined rule.
        private readonly HashSet<string> UserSubjectExes = new(StringComparer.OrdinalIgnoreCase);

        // A list of all exceptions with enabled child inheritance, indexed by their executable.
        // Used for fast lookup of "If processes of this executable have child inheritance, give me all its templates".
        private readonly Dictionary<string, List<FirewallExceptionV3>> ChildInheritanceTemplates = new(StringComparer.OrdinalIgnoreCase);

        // A map of child->parent executables that have been temporarily auto-whitelisted due to inheritance.
        // Used to avoid creating duplicate firewall rules for processes we have already handled.
        private readonly Dictionary<string, HashSet<string>> ChildInheritanceTriggeredRelations = new(StringComparer.OrdinalIgnoreCase);

        // Lock object to synchronize wildcard processing from multiple threads
        private readonly object WildcardGuard = new();

        // A list of all exceptions with an enabled wildcard pattern, indexed by the filename (without path).
        // Used for fast lookup of all active wildcards that might apply to a specific filename.
        private readonly Dictionary<string, List<FirewallExceptionV3>> WildcardTemplates = new(StringComparer.OrdinalIgnoreCase);

        // A list of executable paths that don't need reevaluation against active wildcard patterns.
        // Used to avoid expensive wildcard scanning on every drop event for paths we have already processed recently.
        private readonly Dictionary<string, long> WildcardScanCache = new(StringComparer.OrdinalIgnoreCase);

        private readonly ThreadThrottler FirewallThreadThrottler = new(Thread.CurrentThread, ThreadPriority.Highest, false);
        private StringBuilder? ProcessStartWatcher_Sbuilder;

        private bool RunService = false;
        private bool DisplayCurrentlyOn = true;
        private readonly ServerState VisibleState = new();

        private readonly ManagementEventWatcher ProcessStartWatcher = new(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
        private readonly EventMerger RuleReloadEventMerger = new(1000);
        private readonly Engine WfpEngine = new("StrongWall Session", "", FWPM_SESSION_FLAGS.None, 5000);
        private NetEventSubscription? WfpNetEventSubscription = null;

        private HashSet<IpAddrMask> LocalSubnetAddreses = new();
        private HashSet<IpAddrMask> GatewayAddresses = new();
        private HashSet<IpAddrMask> DnsAddresses = new();
        private readonly FilterConditionList LocalSubnetFilterConditions = new();
        private readonly FilterConditionList GatewayFilterConditions = new();
        private readonly FilterConditionList DnsFilterConditions = new();

        private bool FirewallModeBlockAllOrDisabled => (VisibleState.Mode == FirewallMode.BlockAll) || (VisibleState.Mode == FirewallMode.Disabled);

        private void CreateDefaultRules(List<RuleDef> rules)
        {
            using var timer = new HierarchicalStopwatch("CreateDefaultRules()");

            var ModeId = DEFAULT_MODE_RULE_ID;

            // Rules specific to the selected firewall mode
            switch (VisibleState.Mode)
            {
                case FirewallMode.AllowOutgoing:
                    {
                        // Block everything
                        var def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Block everything", GlobalSubject.Instance, RuleAction.Block, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultBlock);
                        rules.Add(def);

                        // Allow outgoing
                        def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Allow outbound", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.Out, Protocol.Any, (ulong)FilterWeights.DefaultPermit);
                        rules.Add(def);
                        break;
                    }
                case FirewallMode.BlockAll:
                    {
                        // Block all
                        var def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Block everything", GlobalSubject.Instance, RuleAction.Block, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultBlock);
                        rules.Add(def);
                        break;
                    }
                case FirewallMode.Learning:
                    {
                        // Add rule to explicitly allow everything
                        var def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Allow everything", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultPermit);
                        rules.Add(def);
                        break;
                    }
                case FirewallMode.Disabled:
                    {
                        // Add rule to explicitly allow everything
                        var def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Allow everything", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultPermit);
                        rules.Add(def);
                        break;
                    }
                case FirewallMode.Normal:
                    {
                        // Block all by default
                        var def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Block everything", GlobalSubject.Instance, RuleAction.Block, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultBlock);
                        rules.Add(def);
                        break;
                    }
            }

            // Do we want to let local traffic through?
            // If enabled, local subnet will be allowed even in BlockAll mode. This is intended.
            if (ActiveConfig.Service.ActiveProfile.AllowLocalSubnet)
            {
                var def = new RuleDef(ModeId, FilterGroup.DefaultAction, "Allow local subnet", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultPermit)
                {
                    RemoteAddresses = RuleDef.LOCALSUBNET_ID
                };
                rules.Add(def);
            }

            if (!FirewallModeBlockAllOrDisabled)
            {
                // Do we want to block known malware ports?
                if (ActiveConfig.Service.Blocklists.EnableBlocklists && ActiveConfig.Service.Blocklists.EnablePortBlocklist)
                {
                    var exceptions = new List<FirewallExceptionV3>();
                    exceptions.AddRange(CollectExceptionsForAppByName("Malware Ports"));
                    foreach (var ex in exceptions)
                    {
                        if (ex.Id == Guid.Empty)
                            ex.RegenerateId();
                        int startIdx = rules.Count;
                        GetRulesForException(FilterGroup.Blocklist, ex, rules, (ulong)FilterWeights.DefaultPermit, (ulong)FilterWeights.Blocklist);
                        for (int idx = startIdx; idx < rules.Count; ++idx)
                            rules[idx].ExceptionId = MALWARE_PORTS_RULE_ID;
                    }
                }

                // Initialize the collection with our own binary
                var userExceptions = new List<FirewallExceptionV3>
                    {
                        new(
                            new ExecutableSubject(ProcessManager.ExecutablePath),
                            new TcpUdpPolicy()
                            {
                                AllowedRemoteTcpConnectPorts = "443"
                            }
                        )
                    };

                // Collect all special exceptions
                ActiveConfig.Service.ActiveProfile.SpecialExceptions.RemoveAll(s =>
                    string.Equals(s, "StrongWall", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, "TinyWall", StringComparison.OrdinalIgnoreCase));
                foreach (string appName in ActiveConfig.Service.ActiveProfile.SpecialExceptions)
                    userExceptions.AddRange(CollectExceptionsForAppByName(appName));

                // Collect all application exceptions
                userExceptions.AddRange(ActiveConfig.Service.ActiveProfile.AppExceptions);

                TranslateExceptionsToRules(userExceptions, rules, false);
            }
        }

        private enum ParentChainStepResult
        {
            ContinueWalking,
            AlreadyProcessedStop,
            MatchedStop
        }

        private static Dictionary<uint, ProcessSnapshotEntry> BuildProcessSnapshotMap()
        {
            var procTree = new Dictionary<uint, ProcessSnapshotEntry>();
            foreach (var p in ProcessManager.CreateToolhelp32SnapshotExtended())
                procTree[p.ProcessId] = p;
            return procTree;
        }

        private ParentChainStepResult EvaluateParentForChildInheritance(
            string childPath,
            string parentPath,
            out List<FirewallExceptionV3>? matchedTemplates)
        {
            matchedTemplates = null;
            if (string.IsNullOrEmpty(parentPath))
                return ParentChainStepResult.ContinueWalking;

            if (ChildInheritanceTriggeredRelations.TryGetValue(childPath, out var parentList)
                && parentList.Contains(parentPath))
            {
                return ParentChainStepResult.AlreadyProcessedStop;
            }

            if (!ChildInheritanceTemplates.TryGetValue(parentPath, out List<FirewallExceptionV3>? exList))
                return ParentChainStepResult.ContinueWalking;

            if (parentList is null)
            {
                parentList = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                ChildInheritanceTriggeredRelations.Add(childPath, parentList);
            }
            parentList.Add(parentPath);
            matchedTemplates = exList;
            return ParentChainStepResult.MatchedStop;
        }

        private bool TryFindInheritedTemplatesInSnapshot(
            Dictionary<uint, ProcessSnapshotEntry> procTree,
            ProcessSnapshotEntry startEntry,
            string childPath,
            HashSet<uint> pidsChecked,
            [NotNullWhen(true)] out List<FirewallExceptionV3>? matchedTemplates)
        {
            matchedTemplates = null;
            pidsChecked.Clear();

            for (var parentEntry = startEntry; ;)
            {
                long childCreationTime = parentEntry.CreationTime;
                if (!procTree.TryGetValue(parentEntry.ParentProcessId, out var nextParent))
                    return false;

                parentEntry = nextParent;
                if ((parentEntry.CreationTime > childCreationTime) || (parentEntry.ProcessId == 0))
                    return false;

                if (!pidsChecked.Add(parentEntry.ProcessId))
                    return false;

                switch (EvaluateParentForChildInheritance(childPath, parentEntry.ImagePath, out matchedTemplates))
                {
                    case ParentChainStepResult.ContinueWalking:
                        continue;
                    case ParentChainStepResult.AlreadyProcessedStop:
                        return false;
                    case ParentChainStepResult.MatchedStop:
                        return matchedTemplates is not null;
                }
            }
        }

        private void CreateInheritedRulesForRunningProcesses(List<RuleDef> rules)
        {
            using var timer = new HierarchicalStopwatch("CreateInheritedRulesForRunningProcesses()");

            if (!FirewallModeBlockAllOrDisabled && (ChildInheritanceTemplates.Count != 0))
            {
                var procTree = BuildProcessSnapshotMap();
                var pidsChecked = new HashSet<uint>();

                foreach (var pair in procTree)
                {
                    string procPath = pair.Value.ImagePath;

                    // Skip if we have no path or if a user-defined rule already exists for this path
                    if (string.IsNullOrEmpty(procPath) || UserSubjectExes.Contains(procPath))
                        continue;

                    if (TryFindInheritedTemplatesInSnapshot(procTree, pair.Value, procPath, pidsChecked, out var exList))
                    {
                        var subj = new ExecutableSubject(procPath);
                        foreach (var userEx in exList)
                            GetRulesForException(FilterGroup.User, new FirewallExceptionV3(subj, userEx.Policy), rules, (ulong)FilterWeights.UserPermit, (ulong)FilterWeights.UserBlock);
                    }
                }
            }
        }

        private void InstallRules(List<RuleDef> rules, bool startNewWfpTransaction, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            using var timer = new HierarchicalStopwatch("InstallRules()");

            #region Block internet during display power-save
            bool displayBlockActive = ActiveConfig.Service.ActiveProfile.DisplayOffBlock && !DisplayCurrentlyOn;
            if (displayBlockActive)
            {
                timer.NewSubTask("Adjusting rules due to display power-save");

                // Modify all allow-rules to only allow local subnet
                foreach (var r in rules)
                {
                    if (r.Action == RuleAction.Allow)
                    {
                        r.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                    }
                }
            }
            #endregion

            timer.NewSubTask("Mapping paths to NT format");
            foreach (RuleDef r in rules)
            {
                if (!Utils.IsNullOrEmpty(r.Application))
                    r.Application = PathMapper.Instance.ConvertPathIgnoreErrors(r.Application, PathFormat.NativeNt);
            }

            timer.NewSubTask("Creating WFP filters");
            var stagedDynamicFilters = startNewWfpTransaction
                ? new List<KeyValuePair<string, InstalledWfpFilter>>(rules.Count * 2)
                : null;
            PendingDynamicFilters = stagedDynamicFilters;
            try
            {
                using var trx = startNewWfpTransaction ? WfpEngine.BeginTransaction() : null;
                foreach (RuleDef r in rules)
                {
                    try
                    {
                        ConstructFilter(r, fltCatTrx);
                    }
                    catch { }
                }
                trx?.Commit();

                if (stagedDynamicFilters is not null)
                {
                    foreach (var item in stagedDynamicFilters)
                        ActiveWfpFilters[item.Key] = item.Value;
                }
            }
            finally
            {
                PendingDynamicFilters = null;
            }
        }

        private void ExecuteFullWfpRebuild(List<RuleDef> rules)
        {
            using var fltCatTrx = FilterGrouping.CreateTransaction(true);
            using var wfpTrx = WfpEngine.BeginTransaction();

            var nextFilters = new Dictionary<string, InstalledWfpFilter>(ActiveWfpFilters.Count + 64, StringComparer.Ordinal);
            var occurrences = new Dictionary<string, int>(ActiveWfpFilters.Count + 64, StringComparer.Ordinal);
            WfpInfrastructureReady = false;
            ActiveWfpFilters.Clear();
            PendingWfpFilters = nextFilters;
            PendingFingerprintOccurrences = occurrences;

            try
            {
                // Remove all existing WFP objects
                DeleteWfpObjects(WfpEngine, true);

                // Install provider
                var provider = new FWPM_PROVIDER0();
                provider.displayData.name = "Karoly Pados";
                provider.displayData.description = "StrongWall Provider";
                provider.serviceName = StrongWallService.SERVICE_NAME;
                provider.flags = FWPM_PROVIDER_FLAGS.FWPM_PROVIDER_FLAG_PERSISTENT;
                provider.providerKey = STRONGWALL_PROVIDER_KEY;
                var providerKey = WfpEngine.RegisterProvider(ref provider);
                Debug.Assert(STRONGWALL_PROVIDER_KEY == providerKey);

                // Install sublayers
                var layerKeys = (LayerKeyEnum[])Enum.GetValues(typeof(LayerKeyEnum));
                foreach (var layer in layerKeys)
                {
                    var slKey = GetSublayerKey(layer);
                    using var wfpSublayer = new Sublayer($"StrongWall Sublayer for {layer}");
                    wfpSublayer.Weight = ushort.MaxValue >> 4;
                    wfpSublayer.SublayerKey = slKey;
                    wfpSublayer.ProviderKey = STRONGWALL_PROVIDER_KEY;
                    wfpSublayer.Flags = FWPM_SUBLAYER_FLAGS.FWPM_SUBLAYER_FLAG_PERSISTENT;
                    WfpEngine.RegisterSublayer(wfpSublayer);
                }

                InstallDesiredWfpFilters(rules, fltCatTrx.Dictionary);

                wfpTrx.Commit();
                fltCatTrx.Commit();
                ActiveWfpFilters = nextFilters;
                WfpInfrastructureReady = true;
            }
            finally
            {
                PendingWfpFilters = null;
                PendingFingerprintOccurrences = null;
            }
        }

        private void ExecuteIncrementalWfpSync(List<RuleDef> rules)
        {
            using var fltCatTrx = FilterGrouping.CreateTransaction(true);
            using var wfpTrx = WfpEngine.BeginTransaction();

            var nextFilters = new Dictionary<string, InstalledWfpFilter>(ActiveWfpFilters.Count + 32, StringComparer.Ordinal);
            var occurrences = new Dictionary<string, int>(ActiveWfpFilters.Count + 32, StringComparer.Ordinal);
            PendingWfpFilters = nextFilters;
            PendingFingerprintOccurrences = occurrences;

            try
            {
                InstallDesiredWfpFilters(rules, fltCatTrx.Dictionary);

                // Unregister any previously active filters (including expired temporary/inherited filters)
                // that are no longer part of the desired ruleset.
                foreach (var kvp in ActiveWfpFilters)
                {
                    if (!nextFilters.ContainsKey(kvp.Key))
                    {
                        try
                        {
                            WfpEngine.UnregisterFilter(kvp.Value.FilterKey);
                        }
                        catch (WfpException wfpEx) when (wfpEx.ErrorCode == 0x80320003u) // FWP_E_FILTER_NOT_FOUND
                        {
                        }
                    }
                }

                wfpTrx.Commit();
                fltCatTrx.Commit();
                ActiveWfpFilters = nextFilters;
            }
            finally
            {
                PendingWfpFilters = null;
                PendingFingerprintOccurrences = null;
            }
        }

        private void InstallDesiredWfpFilters(List<RuleDef> rules, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            if (VisibleState.Mode != FirewallMode.Disabled)
            {
                bool enableWsl2 = (VisibleState.Mode != FirewallMode.BlockAll) && ActiveConfig.Service.ActiveProfile.HasSpecialException("WSL_2");
                InstallWsl2Filters(enableWsl2, fltCatTrx);
                InstallPortScanProtection(fltCatTrx);
                InstallRawSocketBlocks(fltCatTrx);

                if (ActiveConfig.Service.EnableBootTimeFiltering)
                {
                    InstallBootTimeFilters(fltCatTrx);
                }
            }

            InstallRules(rules, false, fltCatTrx);
        }

        private void InstallFirewallRules()
        {
            using var timer = new HierarchicalStopwatch("InstallFirewallRules()");
            LastRuleReloadTime = DateTime.Now;
            PathMapper.Instance.RebuildCache();

            var rules = new List<RuleDef>();
            bool processMonitoringRequired = false;
            lock (InheritanceGuard)
            lock (WildcardGuard)
            {
                UserSubjectExes.Clear();
                WildcardTemplates.Clear();
                WildcardScanCache.Clear();
                ChildInheritanceTemplates.Clear();
                ChildInheritanceTriggeredRelations.Clear();
                CreateDefaultRules(rules);
                CreateInheritedRulesForRunningProcesses(rules);
                processMonitoringRequired = ChildInheritanceTemplates.Count > 0;
            }

            timer.NewSubTask("WFP transaction sync");
            if (!WfpInfrastructureReady)
            {
                ExecuteFullWfpRebuild(rules);
            }
            else
            {
                // Clone rules before incremental attempt because InstallRules normalizes paths/remote addresses in-place;
                // if incremental sync falls back to a full rebuild, we want clean unmutated rules.
                try
                {
                    ExecuteIncrementalWfpSync(rules.ConvertAll(r => r.ShallowCopy()));
                }
                catch (Exception ex)
                {
                    Utils.LogException(ex, Utils.LOG_ID_SERVICE);
                    WfpInfrastructureReady = false;
                    ExecuteFullWfpRebuild(rules);
                }
            }

            // We only subscribe to events here to make sure events get generated only after
            // firewall rules have been installed at least once.
            // This avoids incorrect filter category association in netevents by making sure
            // FilterCategories is set up correctly according to the firewall settings.
            try { WfpNetEventSubscription ??= WfpEngine.SubscribeNetEvent(WfpNetEventCallback); }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }

            // Start/stop process monitoring
            try
            {
                if (processMonitoringRequired && !FirewallModeBlockAllOrDisabled)
                    ProcessStartWatcher.Start();
                else
                    ProcessStartWatcher.Stop();
            }
            catch (Exception exception)
            {
                Utils.LogException(exception, Utils.LOG_ID_SERVICE);
            }
        }

        private enum LayerKeyEnum
        {
            FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
            FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
            FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
            FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_LISTEN_V6,
            FWPM_LAYER_ALE_AUTH_LISTEN_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
            FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        }

        private static Guid GetSublayerKey(LayerKeyEnum layer)
        {
            return layer switch
            {
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6 => WfpSublayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 => WfpSublayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6 => WfpSublayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4 => WfpSublayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD => WfpSublayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD => WfpSublayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                _ => throw new ArgumentException("Invalid or not support layerEnum."),
            };
        }

        private static Guid GetLayerKey(LayerKeyEnum layer)
        {
            return layer switch
            {
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6 => LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 => LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6 => LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4 => LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6 => LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4 => LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V6 => LayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V4 => LayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD => LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD => LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6 => LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4 => LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                _ => throw new ArgumentException("Invalid or not support layerEnum."),
            };
        }

        private static unsafe string ComputeFilterFingerprint(Filter f, FilterGroup category, FilterFlags flags)
        {
            using var ms = new MemoryStream(256);
            using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

            bw.Write(f.LayerKey.ToByteArray());
            bw.Write(f.SublayerKey.ToByteArray());
            bw.Write((uint)flags);
            bw.Write((uint)f.Action);
            bw.Write(f.CalloutKey.ToByteArray());
            bw.Write(f.Weight);
            bw.Write((int)category);

            var conds = f.Conditions;
            bw.Write(conds.Count);
            for (int i = 0; i < conds.Count; ++i)
            {
                var c = conds[i];
                bw.Write(c.FieldKey.ToByteArray());
                bw.Write((int)c.MatchType);

                var cv = c.ConditionValue;
                bw.Write((uint)cv.type);
                switch (cv.type)
                {
                    case FWP_DATA_TYPE.FWP_EMPTY:
                        break;
                    case FWP_DATA_TYPE.FWP_UINT8:
                        bw.Write(cv.value.uint8);
                        break;
                    case FWP_DATA_TYPE.FWP_UINT16:
                        bw.Write(cv.value.uint16);
                        break;
                    case FWP_DATA_TYPE.FWP_UINT32:
                        bw.Write(cv.value.uint32);
                        break;
                    case FWP_DATA_TYPE.FWP_UINT64:
                        if (cv.value.uint64 != IntPtr.Zero)
                            bw.Write(System.Runtime.InteropServices.Marshal.ReadInt64(cv.value.uint64));
                        break;
                    case FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE:
                        if (cv.value.byteArray16 != IntPtr.Zero)
                        {
                            byte* p16 = (byte*)cv.value.byteArray16.ToPointer();
                            for (int b = 0; b < 16; ++b)
                                bw.Write(p16[b]);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_V4_ADDR_MASK:
                        if (cv.value.v4AddrMask != IntPtr.Zero)
                        {
                            var v4 = (FWP_V4_ADDR_AND_MASK*)cv.value.v4AddrMask.ToPointer();
                            bw.Write(v4->addr);
                            bw.Write(v4->mask);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_V6_ADDR_MASK:
                        if (cv.value.v6AddrMask != IntPtr.Zero)
                        {
                            var v6 = (FWP_V6_ADDR_AND_MASK*)cv.value.v6AddrMask.ToPointer();
                            for (int b = 0; b < 16; ++b)
                                bw.Write(v6->addr[b]);
                            bw.Write(v6->prefixLength);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_RANGE_TYPE:
                        if (cv.value.rangeValue != IntPtr.Zero)
                        {
                            var rng = (FWP_RANGE0*)cv.value.rangeValue.ToPointer();
                            bw.Write((uint)rng->valueLow.type);
                            bw.Write(rng->valueLow.value.uint32);
                            bw.Write((uint)rng->valueHigh.type);
                            bw.Write(rng->valueHigh.value.uint32);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE:
                    case FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE:
                        if (cv.value.byteBlob != IntPtr.Zero)
                        {
                            var blob = (FWP_BYTE_BLOB*)cv.value.byteBlob.ToPointer();
                            bw.Write(blob->size);
                            if ((blob->data != IntPtr.Zero) && (blob->size > 0))
                            {
                                byte* pb = (byte*)blob->data.ToPointer();
                                for (uint b = 0; b < blob->size; ++b)
                                    bw.Write(pb[b]);
                            }
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_SID:
                        if (cv.value.sid != IntPtr.Zero)
                        {
                            byte subCount = System.Runtime.InteropServices.Marshal.ReadByte(cv.value.sid, 1);
                            int sidLen = 8 + (4 * subCount);
                            bw.Write(sidLen);
                            byte* ps = (byte*)cv.value.sid.ToPointer();
                            for (int b = 0; b < sidLen; ++b)
                                bw.Write(ps[b]);
                        }
                        break;
                    default:
                        bw.Write(cv.value.uint64.ToInt64());
                        break;
                }
            }

            bw.Flush();
            ms.Position = 0;
            return Hasher.HashStream(ms);
        }

        private void InstallWfpFilter(
            Filter f,
            FilterGroup category,
            Dictionary<ulong, FilterGroup> fltCatTrx,
            FilterFlags flags = FilterFlags.FWPM_FILTER_FLAG_PERSISTENT)
        {
            Debug.Assert(category != FilterGroup.Invalid);
            Debug.Assert(category != FilterGroup.ExternalApp);

            try
            {
                f.Flags = flags;

                if ((PendingWfpFilters is not null) && (PendingFingerprintOccurrences is not null))
                {
                    string baseFp = ComputeFilterFingerprint(f, category, flags);
                    int occ = PendingFingerprintOccurrences.TryGetValue(baseFp, out int count) ? count : 0;
                    PendingFingerprintOccurrences[baseFp] = occ + 1;
                    string key = string.Concat(baseFp, "#", occ.ToString(System.Globalization.CultureInfo.InvariantCulture));

                    if (ActiveWfpFilters.TryGetValue(key, out InstalledWfpFilter existing))
                    {
                        PendingWfpFilters[key] = existing;
                        fltCatTrx[existing.FilterId] = existing.Category;
                        return;
                    }

                    f.FilterKey = Guid.NewGuid();
                    WfpEngine.RegisterFilter(f);
                    var installed = new InstalledWfpFilter(f.FilterKey, f.FilterId, category);
                    PendingWfpFilters[key] = installed;
                    fltCatTrx[f.FilterId] = category;
                }
                else
                {
                    // Dynamic out-of-band filter insertion (e.g., temporary child-process or wildcard exception)
                    f.FilterKey = Guid.NewGuid();
                    WfpEngine.RegisterFilter(f);
                    fltCatTrx[f.FilterId] = category;
                    var installed = new InstalledWfpFilter(f.FilterKey, f.FilterId, category);
                    string dynKey = "dyn:" + f.FilterKey.ToString("N");
                    if (PendingDynamicFilters is not null)
                        PendingDynamicFilters.Add(new KeyValuePair<string, InstalledWfpFilter>(dynKey, installed));
                    else
                        ActiveWfpFilters[dynKey] = installed;
                }
            }
            catch { }
        }

        private void InstallBootTimeFilters(Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            // Boot-time filters are active only before BFE starts; in Disabled or Learning mode traffic is allowed.
            if ((VisibleState.Mode == FirewallMode.Disabled) || (VisibleState.Mode == FirewallMode.Learning))
                return;

            // Kernel rule: FWPM_FILTER_FLAG_BOOTTIME must be placed in FWPM_SUBLAYER_UNIVERSAL (Guid.Empty)
            // and must never reference user-mode ALE_APP_ID / ALE_PACKAGE_ID / ALE_USER_ID conditions.
            void RegisterBootFilter(
                string name,
                LayerKeyEnum layer,
                FilterActions action,
                ulong weight,
                FilterConditionList conditions,
                FilterGroup group)
            {
                using var f = new Filter(name, "StrongWall Boot-Time Protection", STRONGWALL_PROVIDER_KEY, action, weight, conditions);
                f.LayerKey = GetLayerKey(layer);
                f.SublayerKey = Guid.Empty;
                InstallWfpFilter(f, group, fltCatTrx, FilterFlags.FWPM_FILTER_FLAG_BOOTTIME);
            }

            // 1. Default Boot-Time blocks for non-loopback traffic
            LayerKeyEnum[] inboundLayers = new[]
            {
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
            };
            foreach (var layer in inboundLayers)
            {
                var conds = new FilterConditionList();
                conds.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));
                RegisterBootFilter("Boot-time inbound block", layer, FilterActions.FWP_ACTION_BLOCK, (ulong)FilterWeights.DefaultBlock, conds, FilterGroup.DefaultAction);
            }

            if (VisibleState.Mode != FirewallMode.AllowOutgoing)
            {
                LayerKeyEnum[] outboundLayers = new[]
                {
                    LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6
                };
                foreach (var layer in outboundLayers)
                {
                    var conds = new FilterConditionList();
                    conds.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));
                    RegisterBootFilter("Boot-time outbound block", layer, FilterActions.FWP_ACTION_BLOCK, (ulong)FilterWeights.DefaultBlock, conds, FilterGroup.DefaultAction);
                }
            }

            // 2. If AllowLocalSubnet is active, permit local subnet traffic during boot as well
            if (ActiveConfig.Service.ActiveProfile.AllowLocalSubnet)
            {
                LayerKeyEnum[] allAleLayers = new[]
                {
                    LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
                };
                foreach (var layer in allAleLayers)
                {
                    bool isV6 = LayerIsV6Stack(layer);
                    var conds = new FilterConditionList();
                    foreach (var filter in LocalSubnetFilterConditions)
                    {
                        var ipCond = (IpFilterCondition)filter;
                        if (ipCond.IsIPv6 == isV6)
                            conds.Add(ipCond);
                    }
                    if (conds.Count > 0)
                    {
                        conds.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));
                        RegisterBootFilter("Boot-time allow local subnet", layer, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, conds, FilterGroup.DefaultAction);
                    }
                    else
                    {
                        conds.Dispose();
                    }
                }
            }

            // 3. In Normal and AllowOutgoing modes, permit essential early-boot DHCPv4, DHCPv6, and IPv6 NDP/SLAAC
            if (VisibleState.Mode != FirewallMode.BlockAll)
            {
                // DHCPv4 outbound (UDP 68 -> 67) & inbound (UDP 67 -> 68)
                {
                    var dhcp4Out = new FilterConditionList();
                    dhcp4Out.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp4Out.Add(new PortFilterCondition(68, RemoteOrLocal.Local));
                    dhcp4Out.Add(new PortFilterCondition(67, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv4 out", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp4Out, FilterGroup.DefaultAction);

                    var dhcp4In = new FilterConditionList();
                    dhcp4In.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp4In.Add(new PortFilterCondition(68, RemoteOrLocal.Local));
                    dhcp4In.Add(new PortFilterCondition(67, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv4 in", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp4In, FilterGroup.DefaultAction);
                }

                // DHCPv6 outbound & inbound (UDP 546 <-> 547)
                {
                    var dhcp6Out = new FilterConditionList();
                    dhcp6Out.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp6Out.Add(new PortFilterCondition(546, RemoteOrLocal.Local));
                    dhcp6Out.Add(new PortFilterCondition(547, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv6 out", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp6Out, FilterGroup.DefaultAction);

                    var dhcp6In = new FilterConditionList();
                    dhcp6In.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp6In.Add(new PortFilterCondition(546, RemoteOrLocal.Local));
                    dhcp6In.Add(new PortFilterCondition(547, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv6 in", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp6In, FilterGroup.DefaultAction);
                }

                // IPv6 Neighbor Discovery / Router Discovery (ICMPv6 types 133..136)
                ushort[] ndpTypes = new ushort[] { 133, 134, 135, 136 };
                foreach (var layer in new[] { LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 })
                {
                    var ndpConds = new FilterConditionList();
                    ndpConds.Add(new ProtocolFilterCondition((byte)Protocol.ICMPv6));
                    foreach (ushort icmpType in ndpTypes)
                        ndpConds.Add(new IcmpTypeFilterCondition(icmpType));
                    RegisterBootFilter("Boot-time IPv6 NDP", layer, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, ndpConds, FilterGroup.DefaultAction);
                }
            }
        }

        private void ConstructFilter(RuleDef r, LayerKeyEnum layer, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            // Local helper methods

            bool addCommonIpFilterCondition(IpFilterCondition cond, FilterConditionList coll)
            {
                if (cond.IsIPv6 == LayerIsV6Stack(layer))
                {
                    coll.Add(cond);
                    return true;
                }
                return false;
            }
            bool addIpFilterCondition(IpAddrMask peerAddr, RemoteOrLocal peerType, FilterConditionList coll)
            {
                if (peerAddr.IsIPv6 == LayerIsV6Stack(layer))
                {
                    coll.Add(new IpFilterCondition(peerAddr.Address, (byte)peerAddr.PrefixLen, peerType));
                    return true;
                }
                return false;
            }
            (ushort, ushort) parseUInt16Range(ReadOnlySpan<char> str)
            {
                if (-1 != str.IndexOf('-'))
                {
                    ReadOnlySpan<char> min, max;
                    using (var enumerator = str.Split('-'))
                    {
                        enumerator.MoveNext(); min = enumerator.Current;
                        enumerator.MoveNext(); max = enumerator.Current;
                    }
                    return (min.DecimalToUInt16(), max.DecimalToUInt16());
                }
                else
                {
                    var port = str.DecimalToUInt16();
                    return (port, port);
                }
            }

            // ---------------------------------------

            using var conditions = new FilterConditionList();

            // Application identity
            if (!Utils.IsNullOrEmpty(r.AppContainerSid))
            {
                System.Diagnostics.Debug.Assert(!r.AppContainerSid.Equals("*"));

                // Skip filter if OS is not supported
                if (!pylorak.Windows.VersionInfo.Win81OrNewer)
                    return;

                if (!LayerIsIcmpError(layer))
                    conditions.Add(new PackageIdFilterCondition(r.AppContainerSid));
                else
                    return;
            }
            else
            {
                if (!Utils.IsNullOrEmpty(r.ServiceName))
                {
                    System.Diagnostics.Debug.Assert(!r.ServiceName.Equals("*"));
                    if (!LayerIsIcmpError(layer))
                        conditions.Add(new ServiceNameFilterCondition(r.ServiceName));
                    else
                        return;
                }

                if (!Utils.IsNullOrEmpty(r.Application))
                {
                    System.Diagnostics.Debug.Assert(!r.Application.Equals("*"));

                    if (!LayerIsIcmpError(layer))
                        conditions.Add(new AppIdFilterCondition(r.Application, false, true));
                    else
                        return;
                }
            }

            // Remote IP address
            if (!Utils.IsNullOrEmpty(r.RemoteAddresses))
            {
                System.Diagnostics.Debug.Assert(!r.RemoteAddresses.Equals("*"));

                bool validAddressFound = false;
                foreach (var ipStr in r.RemoteAddresses.AsSpan().Split(',', SpanSplitOptions.RemoveEmptyEntries))
                {
                    try
                    {
                        if (ipStr.Equals(RuleDef.LOCALSUBNET_ID, StringComparison.Ordinal))
                        {
                            foreach (var filter in LocalSubnetFilterConditions)
                                validAddressFound |= addCommonIpFilterCondition((IpFilterCondition)filter, conditions);
                        }
                        else if (ipStr.Equals("DefaultGateway", StringComparison.Ordinal))
                        {
                            foreach (var filter in GatewayFilterConditions)
                                validAddressFound |= addCommonIpFilterCondition((IpFilterCondition)filter, conditions);
                        }
                        else if (ipStr.Equals("DNS", StringComparison.Ordinal))
                        {
                            foreach (var filter in DnsFilterConditions)
                                validAddressFound |= addCommonIpFilterCondition((IpFilterCondition)filter, conditions);
                        }
                        else
                        {
                            validAddressFound |= addIpFilterCondition(IpAddrMask.Parse(ipStr), RemoteOrLocal.Remote, conditions);
                        }
                    }
                    catch
                    {
                        // Ignore failed IP condition and process next one
                    }
                }

                if (!validAddressFound)
                {
                    // Break. We don't want to add this filter to this layer.
                    return;
                }
            }

            // Local IP address
            if (!Utils.IsNullOrEmpty(r.LocalAddresses))
            {
                System.Diagnostics.Debug.Assert(!r.LocalAddresses.Equals("*"));

                bool validLocalAddressFound = false;
                foreach (var ipStr in r.LocalAddresses.AsSpan().Split(',', SpanSplitOptions.RemoveEmptyEntries))
                {
                    try
                    {
                        if (ipStr.Equals(RuleDef.LOCALSUBNET_ID, StringComparison.Ordinal))
                        {
                            foreach (var addr in LocalSubnetAddreses)
                                validLocalAddressFound |= addIpFilterCondition(addr, RemoteOrLocal.Local, conditions);
                        }
                        else if (ipStr.Equals("DefaultGateway", StringComparison.Ordinal))
                        {
                            foreach (var addr in GatewayAddresses)
                                validLocalAddressFound |= addIpFilterCondition(addr, RemoteOrLocal.Local, conditions);
                        }
                        else if (ipStr.Equals("DNS", StringComparison.Ordinal))
                        {
                            foreach (var addr in DnsAddresses)
                                validLocalAddressFound |= addIpFilterCondition(addr, RemoteOrLocal.Local, conditions);
                        }
                        else
                        {
                            validLocalAddressFound |= addIpFilterCondition(IpAddrMask.Parse(ipStr), RemoteOrLocal.Local, conditions);
                        }
                    }
                    catch
                    {
                        // Ignore failed IP condition and process next one
                    }
                }

                if (!validLocalAddressFound)
                {
                    // Break. We don't want to add this filter to this layer.
                    return;
                }
            }

            // We never want to affect loopback traffic
            conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));

            // Protocol
            if (r.Protocol != Protocol.Any)
            {
                if (LayerIsAleAuthConnect(layer) || LayerIsAleAuthRecvAccept(layer))
                {
                    if (r.Protocol == Protocol.TcpUdp)
                    {
                        conditions.Add(new ProtocolFilterCondition((byte)Protocol.TCP));
                        conditions.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    }
                    else
                        conditions.Add(new ProtocolFilterCondition((byte)r.Protocol));
                }
            }

            // Ports
            if (!Utils.IsNullOrEmpty(r.LocalPorts))
            {
                System.Diagnostics.Debug.Assert(!r.LocalPorts.Equals("*"));
                foreach (var p in r.LocalPorts.AsSpan().Split(',', SpanSplitOptions.RemoveEmptyEntries))
                {
                    (var minPort, var maxPort) = parseUInt16Range(p);
                    conditions.Add(new PortFilterCondition(minPort, maxPort, RemoteOrLocal.Local));
                }
            }
            if (!Utils.IsNullOrEmpty(r.RemotePorts))
            {
                System.Diagnostics.Debug.Assert(!r.RemotePorts.Equals("*"));
                foreach (var p in r.RemotePorts.AsSpan().Split(',', SpanSplitOptions.RemoveEmptyEntries))
                {
                    (var minPort, var maxPort) = parseUInt16Range(p);
                    conditions.Add(new PortFilterCondition(minPort, maxPort, RemoteOrLocal.Remote));
                }
            }

            // ICMP
            if (!Utils.IsNullOrEmpty(r.IcmpTypesAndCodes))
            {
                System.Diagnostics.Debug.Assert(!r.IcmpTypesAndCodes.Equals("*"));
                foreach (var e in r.IcmpTypesAndCodes.AsSpan().Split(',', SpanSplitOptions.RemoveEmptyEntries))
                {
                    using var tc = e.Split(':');
                    tc.MoveNext(); var icmpType = tc.Current;

                    if (LayerIsIcmpError(layer))
                    {
                        // ICMP Type
                        if ((icmpType.Length != 0) && icmpType.TryDecimalToUInt16(out ushort icmpTypeVal))
                            conditions.Add(new IcmpErrorTypeFilterCondition(icmpTypeVal));

                        // ICMP Code
                        if (tc.MoveNext())
                        {
                            var icmpCode = tc.Current;
                            if ((icmpCode.Length != 0) && !icmpCode.Equals("*", StringComparison.Ordinal) && icmpCode.TryDecimalToUInt16(out ushort icmpCodeVal))
                                conditions.Add(new IcmpErrorCodeFilterCondition(icmpCodeVal));
                        }
                    }
                    else
                    {
                        // ICMP Type - note different condition key
                        if ((icmpType.Length != 0) && icmpType.TryDecimalToUInt16(out ushort icmpTypeVal))
                            conditions.Add(new IcmpTypeFilterCondition(icmpTypeVal));

                        // Matching on ICMP Code not possible
                    }
                }
            }

            // Create and install filter
            using var f = new Filter(
                r.ExceptionId.ToString(),
                r.Name,
                STRONGWALL_PROVIDER_KEY,
                (r.Action == RuleAction.Allow) ? FilterActions.FWP_ACTION_PERMIT : FilterActions.FWP_ACTION_BLOCK,
                r.Weight,
                conditions
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);

            InstallWfpFilter(f, r.Category, fltCatTrx);
        }

        private void InstallRawSocketBlocks(Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            InstallRawSocketBlocks(LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, fltCatTrx);
            InstallRawSocketBlocks(LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, fltCatTrx);
        }

        private void InstallRawSocketBlocks(LayerKeyEnum layer, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            using var f = new Filter(
                "Raw socket block",
                string.Empty,
                STRONGWALL_PROVIDER_KEY,
                FilterActions.FWP_ACTION_BLOCK,
                (ulong)FilterWeights.RawSocketBlock
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            f.Conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_RAW_ENDPOINT, FieldMatchType.FWP_MATCH_FLAGS_ANY_SET));

            InstallWfpFilter(f, FilterGroup.RawSocket, fltCatTrx);
        }

        private void InstallWsl2Filters(bool permit, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            const string ifAlias = "vEthernet (WSL)";
            try
            {
                if (LocalInterfaceCondition.InterfaceAliasExists(ifAlias))
                {
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6);
                }
            }
            catch { }
        }

        private void InstallWsl2Filters(Dictionary<ulong, FilterGroup> fltCatTrx, bool permit, string ifAlias, LayerKeyEnum layer)
        {
            FilterActions action = permit ? FilterActions.FWP_ACTION_PERMIT : FilterActions.FWP_ACTION_BLOCK;
            ulong weight = (ulong)(permit ? FilterWeights.UserPermit : FilterWeights.UserBlock);

            using var f = new Filter(
                "Allow/Block WSL2",
                string.Empty,
                STRONGWALL_PROVIDER_KEY,
                action,
                weight
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            f.Conditions.Add(new LocalInterfaceCondition(ifAlias));

            InstallWfpFilter(f, FilterGroup.User, fltCatTrx);
        }

        private void InstallRawSocketPermit(RuleDef rule, LayerKeyEnum layer, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            Debug.Assert(rule.RawSocketPermit);

            if (Utils.IsNullOrEmpty(rule.Application) && Utils.IsNullOrEmpty(rule.ServiceName))
                return;

            using var conditions = new FilterConditionList();
            if (!Utils.IsNullOrEmpty(rule.Application))
                conditions.Add(new AppIdFilterCondition(rule.Application, false, true));
            if (!Utils.IsNullOrEmpty(rule.ServiceName))
                conditions.Add(new ServiceNameFilterCondition(rule.ServiceName));

            using var f = new Filter(
                "Raw socket permit",
                string.Empty,
                STRONGWALL_PROVIDER_KEY,
                FilterActions.FWP_ACTION_PERMIT,
                (ulong)FilterWeights.RawSocketPermit,
                conditions
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);

            InstallWfpFilter(f, FilterGroup.User, fltCatTrx);
        }

        private void InstallPortScanProtection(Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            InstallPortScanProtection(LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, BuiltinCallouts.FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP, fltCatTrx);
            InstallPortScanProtection(LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, BuiltinCallouts.FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP, fltCatTrx);
        }

        private void InstallPortScanProtection(LayerKeyEnum layer, Guid callout, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            using var f = new Filter(
                "Port Scanning Protection",
                string.Empty,
                STRONGWALL_PROVIDER_KEY,
                FilterActions.FWP_ACTION_CALLOUT_TERMINATING,
                (ulong)FilterWeights.Blocklist
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            f.CalloutKey = callout;

            // Don't affect loopback traffic
            f.Conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK | ConditionFlags.FWP_CONDITION_FLAG_IS_IPSEC_SECURED, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));

            InstallWfpFilter(f, FilterGroup.PortScan, fltCatTrx);
        }

        private static bool LayerIsAleAuthConnect(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        }

        private static bool LayerIsAleAuthRecvAccept(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        }

        private static bool LayerIsIcmpError(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4) ||
                (layer == LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4);
        }

        private static bool LayerIsV6Stack(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6);
        }

        private void ConstructFilter(RuleDef r, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            // Also, relevant info:
            // https://networkengineering.stackexchange.com/questions/58903/how-to-handle-icmp-in-ipv6-or-icmpv6-in-ipv4

            if ((r.Direction & RuleDirection.Out) != 0)
            {
                ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6, fltCatTrx);
                ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4, fltCatTrx);

                if ((r.Protocol == Protocol.Any) || (r.Protocol == Protocol.ICMPv6))
                    ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, fltCatTrx);
                if ((r.Protocol == Protocol.Any) || (r.Protocol == Protocol.ICMPv4))
                    ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, fltCatTrx);
            }
            if ((r.Direction & RuleDirection.In) != 0)
            {
                ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, fltCatTrx);
                ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, fltCatTrx);

                if ((r.Protocol == Protocol.Any) || (r.Protocol == Protocol.ICMPv6))
                    ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6, fltCatTrx);
                if ((r.Protocol == Protocol.Any) || (r.Protocol == Protocol.ICMPv4))
                    ConstructFilter(r, LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4, fltCatTrx);
            }

            if (r.RawSocketPermit)
            {
                InstallRawSocketPermit(r, LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, fltCatTrx);
                InstallRawSocketPermit(r, LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, fltCatTrx);
            }
        }

        private static List<FirewallExceptionV3> CollectExceptionsForAppByName(string name)
        {
            var exceptions = new List<FirewallExceptionV3>();

            try
            {
                // Retrieve database entry for appName
                DatabaseClasses.Application? app = GlobalInstances.AppDatabase.GetApplicationByName(name);
                if (app is null)
                    return exceptions;

                // Create rules
                foreach (DatabaseClasses.SubjectIdentity id in app.Components)
                {
                    try
                    {
                        List<ExceptionSubject> foundSubjects = id.SearchForFile();
                        foreach (var subject in foundSubjects)
                        {
                            exceptions.Add(id.InstantiateException(subject));
                        }
                    }
                    catch { }
                }
            }
            catch { }

            return exceptions;
        }

        private static void GetRulesForException(FilterGroup category, FirewallExceptionV3 ex, List<RuleDef> results, ulong permitWeight, ulong blockWeight)
        {
            if (ex.Id == Guid.Empty)
            {
                // Do not let the service crash if a rule cannot be constructed 
#if DEBUG
                throw new InvalidOperationException("Firewall exception specification must have an ID.");
#else
                ex.RegenerateId();
                GlobalInstances.ServerChangeset = Guid.NewGuid();
#endif
            }

            switch (ex.Policy.PolicyType)
            {
                case PolicyType.HardBlock:
                    {
                        var def = new RuleDef(ex.Id, category, "Block", ex.Subject, RuleAction.Block, RuleDirection.InOut, Protocol.Any, blockWeight);
                        results.Add(def);
                        break;
                    }
                case PolicyType.Unrestricted:
                    {
                        var pol = (UnrestrictedPolicy)ex.Policy;

                        var def = new RuleDef(ex.Id, category, "Full access", ex.Subject, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, permitWeight);
                        if (pol.LocalNetworkOnly)
                            def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                        def.RawSocketPermit = true; // Also allows promiscuous socket mode
                        results.Add(def);
                        break;
                    }
                case PolicyType.TcpUdpOnly:
                    {
                        var pol = (TcpUdpPolicy)ex.Policy;

                        // Incoming
                        if (!string.IsNullOrEmpty(pol.AllowedLocalTcpListenerPorts) && (pol.AllowedLocalTcpListenerPorts == pol.AllowedLocalUdpListenerPorts))
                        {
                            var def = new RuleDef(ex.Id, category, "TCP/UDP Listen Ports", ex.Subject, RuleAction.Allow, RuleDirection.In, Protocol.TcpUdp, permitWeight);
                            if (!string.Equals(pol.AllowedLocalTcpListenerPorts, "*"))
                                def.LocalPorts = pol.AllowedLocalTcpListenerPorts;
                            if (pol.LocalNetworkOnly)
                                def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                            results.Add(def);
                        }
                        else
                        {
                            if (!string.IsNullOrEmpty(pol.AllowedLocalTcpListenerPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "TCP Listen Ports", ex.Subject, RuleAction.Allow, RuleDirection.In, Protocol.TCP, permitWeight);
                                if (!string.Equals(pol.AllowedLocalTcpListenerPorts, "*"))
                                    def.LocalPorts = pol.AllowedLocalTcpListenerPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                            if (!string.IsNullOrEmpty(pol.AllowedLocalUdpListenerPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "UDP Listen Ports", ex.Subject, RuleAction.Allow, RuleDirection.In, Protocol.UDP, permitWeight);
                                if (!string.Equals(pol.AllowedLocalUdpListenerPorts, "*"))
                                    def.LocalPorts = pol.AllowedLocalUdpListenerPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                        }

                        // Outgoing
                        if (!string.IsNullOrEmpty(pol.AllowedRemoteTcpConnectPorts) && (pol.AllowedRemoteTcpConnectPorts == pol.AllowedRemoteUdpConnectPorts))
                        {
                            var def = new RuleDef(ex.Id, category, "TCP/UDP Outbound Ports", ex.Subject, RuleAction.Allow, RuleDirection.Out, Protocol.TcpUdp, permitWeight);
                            if (!string.Equals(pol.AllowedRemoteTcpConnectPorts, "*"))
                                def.RemotePorts = pol.AllowedRemoteTcpConnectPorts;
                            if (pol.LocalNetworkOnly)
                                def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                            results.Add(def);
                        }
                        else
                        {
                            if (!string.IsNullOrEmpty(pol.AllowedRemoteTcpConnectPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "TCP Outbound Ports", ex.Subject, RuleAction.Allow, RuleDirection.Out, Protocol.TCP, permitWeight);
                                if (!string.Equals(pol.AllowedRemoteTcpConnectPorts, "*"))
                                    def.RemotePorts = pol.AllowedRemoteTcpConnectPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                            if (!string.IsNullOrEmpty(pol.AllowedRemoteUdpConnectPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "UDP Outbound Ports", ex.Subject, RuleAction.Allow, RuleDirection.Out, Protocol.UDP, permitWeight);
                                if (!string.Equals(pol.AllowedRemoteUdpConnectPorts, "*"))
                                    def.RemotePorts = pol.AllowedRemoteUdpConnectPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                        }
                        break;
                    }
                case PolicyType.RuleList:
                    {
                        // The RuleDefs returned can get modified by the caller.
                        // To avoid changing the original templates we return copies of rules.

                        var pol = (RuleListPolicy)ex.Policy;
                        foreach (var rule in pol.Rules)
                        {
                            var ruleCopy = rule.ShallowCopy();
                            ruleCopy.Category = category;
                            ruleCopy.SetSubject(ex.Subject);
                            ruleCopy.ExceptionId = ex.Id;
                            ruleCopy.Weight = (rule.Action == RuleAction.Allow) ? permitWeight : blockWeight;
                            results.Add(ruleCopy);
                        }
                        break;
                    }
            }
        }

        private static string ConfigSavePath
        {
            get
            {
                return Path.Combine(AppPaths.AppDataPath, "config");
            }
        }

        private static void SaveServerConfig()
        {
            ActiveConfig.Service.Save(ConfigSavePath);
#if !DEBUG
            FilesystemProtection.EnsureFile(ConfigSavePath, UserAccess.None);
#endif
        }

        private static ServerConfiguration LoadServerConfig()
        {
            try
            {
                return ServerConfiguration.Load(ConfigSavePath);
            }
            catch { }

            // Load from file failed, prepare default config instead
            var ret = new ServerConfiguration { ActiveProfileName = Resources.Messages.Default };

            // Allow recommended exceptions
            DatabaseClasses.AppDatabase db = GlobalInstances.AppDatabase;
            foreach (DatabaseClasses.Application app in db.KnownApplications)
            {
                if (app.HasFlag("TWUI:Special") && app.HasFlag("TWUI:Recommended"))
                {
                    ret.ActiveProfile.SpecialExceptions.Add(app.Name);
                }
            }

            return ret;
        }

        // This method completely reinitializes the firewall.
        private void InitFirewall()
        {
            using var timer = new HierarchicalStopwatch("InitFirewall()");
            LoadDatabase();
            ActiveConfig.Service = LoadServerConfig();
            VisibleState.Mode = ActiveConfig.Service.StartupMode;
            AutoLearnQueue.SetActive(VisibleState.Mode == FirewallMode.Learning);
            SyncLogWatcherWithMode();
            GlobalInstances.ServerChangeset = Guid.NewGuid();

            if (PruneExpiredRules())
                SaveServerConfig();

            ReapplySettings();
            InstallFirewallRules();
        }


        // The Security-log watcher (and the system audit policy it enables) must only run in Learning mode.
        // MODE_SWITCH manages it explicitly; every other path that sets the mode calls this to stay consistent.
        private void SyncLogWatcherWithMode()
        {
            bool learning = (VisibleState.Mode == FirewallMode.Learning);
            try
            {
                LogWatcher.Enabled = learning;
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                if (learning)
                    AutoLearnQueue.SetActive(false);
            }
        }

        // Reloads the application database and rebuilds the WFP rules from it, WITHOUT touching the current
        // firewall mode, the loaded configuration or the pending Learning-mode prompts. Used after a database
        // update; a full InitFirewall() would silently drop the user out of a temporary mode such as Learning.
        private void ReloadDatabaseAndRules()
        {
            using var timer = new HierarchicalStopwatch("ReloadDatabaseAndRules()");
            LoadDatabase();
            GlobalInstances.ServerChangeset = Guid.NewGuid();
            InstallFirewallRules();
        }

        // This method reapplies all firewall settings.
        private void ReapplySettings()
        {
            using var timer = new HierarchicalStopwatch("ReapplySettings()");
            HostsFileManager.LockSystemHostsFile = ActiveConfig.Service.LockHostsFile;
            if (ActiveConfig.Service.Blocklists.EnableBlocklists
                && ActiveConfig.Service.Blocklists.EnableHostsBlocklist)
                HostsFileManager.EnableCustomHostsFile();
            else
                HostsFileManager.DisableCustomHostsFile();
        }

        private static void LoadDatabase()
        {
            using var timer = new HierarchicalStopwatch("LoadDatabase()");

            try
            {
                GlobalInstances.AppDatabase = DatabaseClasses.AppDatabase.Load();
            }
            catch
            {
                GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
            }
        }

        private DateTime? LastUpdateCheck_ = null;
        private const string LastUpdateCheck_FILENAME = "updatecheck";
        private DateTime LastUpdateCheck
        {
            get
            {
                if (!LastUpdateCheck_.HasValue)
                {
                    try
                    {
                        string filePath = Path.Combine(AppPaths.AppDataPath, LastUpdateCheck_FILENAME);
                        if (File.Exists(filePath))
                        {
                            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                            using var sr = new StreamReader(fs, Encoding.UTF8);
                            LastUpdateCheck_ = DateTime.Parse(sr.ReadLine());
                        }
                    }
                    catch { }
                }

                if (!LastUpdateCheck_.HasValue)
                    LastUpdateCheck_ = DateTime.MinValue;
                if (LastUpdateCheck_.Value > DateTime.Now)
                    LastUpdateCheck_ = DateTime.MinValue;

                return LastUpdateCheck_.Value;
            }

            set
            {
                LastUpdateCheck_ = value;

                try
                {
                    string filePath = Path.Combine(AppPaths.AppDataPath, LastUpdateCheck_FILENAME);
                    using var afu = new AtomicFileUpdater(filePath);
                    using (var fs = new FileStream(afu.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        using var sw = new StreamWriter(fs, Encoding.UTF8);
                        sw.WriteLine(value.ToString("O"));
                    }
                    afu.Commit();
                }
                catch { }
            }
        }

        private void UpdaterMethod()
        {
            // This is an automatic update check in the background.
            // If we fail (for whatever reason, no internet, server down etc.), do it silently.
            UpdateDescriptor? update = null;
            try { update = UpdateChecker.GetDescriptor(); }
            catch { return; }
            if (update is null)
                return;

            VisibleState.Update = update;
            GlobalInstances.ServerChangeset = Guid.NewGuid();

            try
            {
                var hostsUpdate = update.GetModule(UpdateDescriptor.MODULE_NAME_HOSTS);
                if (hostsUpdate is not null)
                {
                    if (!string.Equals(hostsUpdate.DownloadHash, HostsFileManager.GetCustomHostsHash(), StringComparison.OrdinalIgnoreCase))
                        GetCompressedUpdate(hostsUpdate, HostsUpdateInstall);
                }
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }

            try
            {
                var databaseUpdate = update.GetModule(UpdateDescriptor.MODULE_NAME_DATABASE);
                if (databaseUpdate is not null)
                {
                    if (!string.Equals(databaseUpdate.DownloadHash, Hasher.HashFile(DatabaseClasses.AppDatabase.DBPath), StringComparison.OrdinalIgnoreCase))
                        GetCompressedUpdate(databaseUpdate, DatabaseUpdateInstall);
                }
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
        }

        private static void GetCompressedUpdate(UpdateModule module, Action<Stream> installMethod)
        {
            if (!Utils.TryParseHttpsUri(module.UpdateURL, out Uri? updateUri))
            {
                throw new InvalidDataException("Refusing update module download over non-HTTPS URI.");
            }

            var compressedData = UpdateChecker.DownloadBytesHttps(
                updateUri,
                UpdateChecker.MAX_COMPRESSED_MODULE_BYTES,
                TimeSpan.FromSeconds(60));

            using var compressedStream = new MemoryStream(compressedData, false);
            using var decompressedStream = new MemoryStream();
            Utils.DecompressDeflate(compressedStream, decompressedStream);
            decompressedStream.Position = 0;

            if (!Utils.IsNullOrEmpty(module.DownloadHash)
                && Hasher.HashStream(decompressedStream).Equals(module.DownloadHash, StringComparison.OrdinalIgnoreCase))
            {
#if !DEBUG  // don't install anything during debug
                decompressedStream.Position = 0;
                installMethod(decompressedStream);
#endif
            }
        }

        private void HostsUpdateInstall(Stream sourceStream)
        {
            HostsFileManager.UpdateCustomHostsSelfCopy(sourceStream);
        }
        private void DatabaseUpdateInstall(Stream newDbStream)
        {
            using var unlock = FileLocker.UnlockTemporarily(DatabaseClasses.AppDatabase.DBPath);
            using (var afu = new AtomicFileUpdater(DatabaseClasses.AppDatabase.DBPath))
            {
                using (var tempFileStream = new FileStream(afu.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    newDbStream.CopyTo(tempFileStream);
                }
                afu.Commit();
            }
#if !DEBUG
            FilesystemProtection.EnsureFile(DatabaseClasses.AppDatabase.DBPath, UserAccess.ReadOnly);
#endif
            NotifyController(MessageType.DATABASE_UPDATED);
            ReloadDatabaseAndRules();
        }

        private void NotifyController(MessageType msg)
        {
            VisibleState.ClientNotifs.Add(msg);
            GlobalInstances.ServerChangeset = Guid.NewGuid();
        }

        internal void TimerCallback(Object state)
        {
            Q.TryAdd(new TwRequest(TwMessageSimple.CreateRequest(MessageType.MINUTE_TIMER)));
        }

        private static bool HasSystemRebooted()
        {
            try
            {
                const string ATOM_NAME = "StrongWall-NoMachineReboot";
                bool rebooted = !GlobalAtomTable.Exists(ATOM_NAME);
                if (rebooted)
                    GlobalAtomTable.Add(ATOM_NAME);
                return rebooted;
            }
            catch
            {
                return true;
            }
        }

        private static bool PruneExpiredRules()
        {
            bool system_rebooted = HasSystemRebooted();
            bool config_changed = false;

            List<FirewallExceptionV3> exs = ActiveConfig.Service.ActiveProfile.AppExceptions;
            for (int i = exs.Count - 1; i >= 0; --i)
            {
                // Timer values above zero are the number of minutes to stay active

                if (system_rebooted && (exs[i].Timer == AppExceptionTimer.Until_Reboot))
                {
                    exs.RemoveAt(i);
                    config_changed = true;
                }
                else if (((int)exs[i].Timer > 0) && (exs[i].CreationDate.AddMinutes((double)exs[i].Timer) <= DateTime.Now))
                {
                    exs.RemoveAt(i);
                    config_changed = true;
                }
            }

            if (config_changed)
            {
                GlobalInstances.ServerChangeset = Guid.NewGuid();
                ActiveConfig.Service.ActiveProfile.AppExceptions = exs;
            }

            return config_changed;
        }

        private TwMessage ProcessCmd(TwRequest request)
        {
            TwMessage req = request.Request;
            switch (req.Type)
            {
                case MessageType.READ_FW_LOG:
                    {
                        var args = (TwMessageReadFwLog)req;
                        FirewallLogEntry[] entries;
                        lock (FirewallLogEntries)
                        {
                            entries = FirewallLogEntries.ToArray();
                        }
                        return args.CreateResponse(entries);
                    }
                case MessageType.READ_AUTOLEARN_PROMPTS:
                    {
                        var args = (TwMessageReadAutoLearnPrompts)req;
                        if (VisibleState.Mode != FirewallMode.Learning)
                            return args.CreateResponse(Array.Empty<AutoLearnCandidate>(), 0);

                        // Only prompts belonging to the caller's own session (or to no interactive session) are
                        // considered, so concurrent controllers in different sessions do not consume each other's prompts.
                        if (PasswordLock.Locked)
                        {
                            // Do not release candidate details while locked, but report how many are waiting so the
                            // controller can ask the user to unlock instead of silently showing nothing.
                            return args.CreateResponse(Array.Empty<AutoLearnCandidate>(), AutoLearnQueue.CountPending(request.CallerSessionId));
                        }

                        AutoLearnCandidate[] batch = AutoLearnQueue.DequeueBatch(32, request.CallerSessionId, out int remaining);
                        return args.CreateResponse(batch, remaining);
                    }
                case MessageType.IS_LOCKED:
                    {
                        var args = (TwMessageIsLocked)req;
                        return args.CreateResponse(PasswordLock.Locked);
                    }
                case MessageType.MODE_SWITCH:
                    {
                        var args = (TwMessageModeSwitch)req;
                        FirewallMode newMode = args.Mode;
                        bool enableLearning = (FirewallMode.Learning == newMode);

                        if (!enableLearning)
                        {
                            // Immediately stop queueing and purge any pending AutoLearn prompts before switching modes.
                            AutoLearnQueue.SetActive(false);
                        }

                        try
                        {
                            LogWatcher.Enabled = enableLearning;
                        }
                        catch (Exception e)
                        {
                            AutoLearnQueue.SetActive(false);
                            Utils.Log("Cannot enter auto-learn mode. Is the 'eventlog' service running? For details see next log entry.", Utils.LOG_ID_SERVICE);
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            return TwMessageError.Instance;
                        }

                        if (enableLearning && (VisibleState.Mode != FirewallMode.Learning))
                        {
                            AutoLearnQueue.SetActive(true);
                        }

                        bool save_needed = false;
                        VisibleState.Mode = newMode;
                        if ((ActiveConfig.Service.StartupMode != VisibleState.Mode) &&
                            (VisibleState.Mode != FirewallMode.Disabled) &&
                            (VisibleState.Mode != FirewallMode.Learning))
                        {
                            ActiveConfig.Service.StartupMode = VisibleState.Mode;
                            save_needed = true;
                        }
                        if (save_needed)
                            SaveServerConfig();

                        InstallFirewallRules();
                        return args.CreateResponse(VisibleState.Mode);
                    }
                case MessageType.PUT_SETTINGS:
                    {
                        var args = (TwMessagePutSettings)req;

                        bool warning = (args.Changeset != GlobalInstances.ServerChangeset);
                        if (!warning)
                        {
                            try
                            {
                                GlobalInstances.ServerChangeset = Guid.NewGuid();
                                ActiveConfig.Service = args.Config;
                                SaveServerConfig();
                                ReapplySettings();
                                InstallFirewallRules();
                            }
                            catch (Exception e)
                            {
                                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            }
                        }
                        VisibleState.HasPassword = PasswordLock.HasPassword;
                        VisibleState.Locked = PasswordLock.Locked;
                        return args.CreateResponse(GlobalInstances.ServerChangeset, ActiveConfig.Service, VisibleState, warning);
                    }
                case MessageType.ADD_TEMPORARY_EXCEPTION:
                    {
                        try
                        {
                            var args = (TwMessageAddTempException)req;
                            if (FirewallModeBlockAllOrDisabled)
                                return args.CreateResponse();

                            using var fltCatTrx = FilterGrouping.CreateTransaction(false);
                            var rules = new List<RuleDef>();
                            TranslateExceptionsToRules(args.Exceptions, rules, true);
                            InstallRules(rules, true, fltCatTrx.Dictionary);
                            fltCatTrx.Commit();
                            return args.CreateResponse();
                        }
                        finally
                        {
                            FirewallThreadThrottler.Release();
                        }
                    }
                case MessageType.QUEUE_WILDCARD_SCAN:
                    {
                        var args = (TwMessageQueueWildcardScan)req;
                        var appPath = args.AppPath;

                        if (FirewallModeBlockAllOrDisabled || UserSubjectExes.Contains(appPath))
                            return args.CreateResponse();

                        var dynamicRules = new List<RuleDef>();

                        if (CreateWildcardException(appPath, out var wildcardExceptions))
                        {
                            TranslateExceptionsToRules(wildcardExceptions, dynamicRules, false);
                        }
                        else if (TryCreateInheritedExceptionsForDroppedApp(appPath, out var inheritedExceptions))
                        {
                            TranslateExceptionsToRules(inheritedExceptions, dynamicRules, true);
                        }

                        if (dynamicRules.Count > 0)
                        {
                            using var fltCatTrx = FilterGrouping.CreateTransaction(false);
                            InstallRules(dynamicRules, true, fltCatTrx.Dictionary);
                            fltCatTrx.Commit();
                        }

                        return args.CreateResponse();
                    }
                case MessageType.GET_SETTINGS:
                    {
                        var args = (TwMessageGetSettings)req;

                        // If our changeset is different from the client's, send new settings
                        if (args.Changeset != GlobalInstances.ServerChangeset)
                        {
                            VisibleState.HasPassword = PasswordLock.HasPassword;
                            VisibleState.Locked = PasswordLock.Locked;

                            var ret = args.CreateResponse(GlobalInstances.ServerChangeset, ActiveConfig.Service, Utils.DeepClone(VisibleState));
                            VisibleState.ClientNotifs.Clear();
                            return ret;
                        }
                        else
                        {
                            // Our changeset is the same, so do not send settings again
                            return args.CreateResponse(GlobalInstances.ServerChangeset);
                        }
                    }
                case MessageType.REINIT:
                    {
                        var args = (TwMessageSimple)req;
                        InitFirewall();
                        return args.CreateResponse();
                    }
                case MessageType.RELOAD_WFP_FILTERS:
                    {
                        var args = (TwMessageSimple)req;
                        InstallFirewallRules();
                        return args.CreateResponse();
                    }
                case MessageType.UNLOCK:
                    {
                        var args = (TwMessageUnlock)req;
                        using var unlock = FileLocker.UnlockTemporarily(PasswordLock.PasswordFilePath);
                        bool success = PasswordLock.Unlock(args.Password);
                        if (success)
                        {
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                            return args.CreateResponse();
                        }
                        else
                        {
                            return TwMessageError.Instance;
                        }
                    }
                case MessageType.LOCK:
                    {
                        var args = (TwMessageSimple)req;
                        PasswordLock.Locked = true;
                        GlobalInstances.ServerChangeset = Guid.NewGuid();
                        return args.CreateResponse();
                    }
                case MessageType.GET_PROCESS_PATH:
                    {
                        var args = (TwMessageGetProcessPath)req;
                        string path = Utils.GetPathOfProcess(args.Pid);
                        if (string.IsNullOrEmpty(path))
                            return TwMessageError.Instance;
                        else
                            return args.CreateResponse(path);
                    }
                case MessageType.SET_PASSPHRASE:
                    {
                        var args = (TwMessageSetPassword)req;
                        using var unlock = FileLocker.UnlockTemporarily(PasswordLock.PasswordFilePath);
                        try
                        {
                            PasswordLock.SetPass(args.Password);
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                            return args.CreateResponse();
                        }
                        catch
                        {
                            return TwMessageError.Instance;
                        }
                    }
                case MessageType.STOP_SERVICE:
                    {
                        if (!request.CallerIsAdmin)
                            return TwMessageError.Instance;

                        var args = (TwMessageSimple)req;
                        RunService = false;
                        return args.CreateResponse();
                    }
                case MessageType.MINUTE_TIMER:
                    {
                        var args = (TwMessageSimple)req;
                        bool save_needed = false;
                        bool rule_reload_needed = false;

                        // Event collection might have been disabled by external process or user after we started up,
                        // so re-enable it if that is the case.
                        if (!WfpEngine.CollectNetEvents)
                            WfpEngine.CollectNetEvents = true;

                        // Check for inactivity and lock directly on consumer thread (avoiding self-deadlock on Q)
                        if (PasswordLock.HasPassword && !PasswordLock.Locked && (DateTime.Now - LastControllerCommandTime > TimeSpan.FromMinutes(10)))
                        {
                            PasswordLock.Locked = true;
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                        }

                        if (PruneExpiredRules())
                        {
                            save_needed = true;
                            rule_reload_needed = true;
                        }

                        // Periodically reload all rules.
                        // This is needed to clear out temprary rules added due to child-process rule inheritance.
                        if (DateTime.Now - LastRuleReloadTime > TimeSpan.FromMinutes(30))
                        {
                            rule_reload_needed = true;
                        }

                        if (save_needed)
                        {
                            SaveServerConfig();
                        }
                        if (rule_reload_needed)
                        {
                            InstallFirewallRules();
                        }

                        // Prune old wildcard cache entries
                        lock(WildcardGuard)
                        {
                            var now = Stopwatch.GetTimestamp();
                            var ticksInMinute = Stopwatch.Frequency * 60;
                            var keysToRemove = new List<string>(WildcardScanCache.Count);
                            foreach (var entry in WildcardScanCache)
                            {
                                if ((now - entry.Value) >= ticksInMinute)
                                    keysToRemove.Add(entry.Key);
                            }
                            foreach (var k in keysToRemove)
                                WildcardScanCache.Remove(k);
                        }

                        // Check for updates once every 2 days
                        if (ActiveConfig.Service.AutoUpdateCheck && (DateTime.Now - LastUpdateCheck >= TimeSpan.FromDays(2)))
                        {
                            LastUpdateCheck = DateTime.Now;
                            UpdaterMethod();
                        }

                        return args.CreateResponse();
                    }
                case MessageType.REENUMERATE_ADDRESSES:
                    {
                        var args = (TwMessageSimple)req;
                        if (ReenumerateAdresses())  // returns true if anything changed
                            InstallFirewallRules();
                        return args.CreateResponse();
                    }
                case MessageType.DISPLAY_POWER_EVENT:
                    {
                        var args = (TwMessageDisplayPowerEvent)req;
                        if (args.PowerOn != DisplayCurrentlyOn)
                        {
                            DisplayCurrentlyOn = args.PowerOn;
                            InstallFirewallRules();
                        }
                        return args.CreateResponse(args.PowerOn);
                    }
                default:
                    {
                        return TwMessageError.Instance;
                    }
            }
        }

        private bool ReenumerateAdresses()
        {
            using var timer = new HierarchicalStopwatch("NIC enumeration");
            var newLocalSubnetAddreses = new HashSet<IpAddrMask>();
            // Use direct P/Invoke to GetAdaptersAddresses instead of
            // NetworkInterface.GetAllNetworkInterfaces() to avoid native memory leak
            // in iphlpapi!GetPerAdapterInfo -> DNSAPI!Dns_AllocZero (~15KB per call).
            if (!NetworkAdapterEnumerator.EnumerateActiveAdapters(
                out var unicastList, out var newGatewayAddresses, out var newDnsAddresses))
            {
                return false;
            }

            foreach (var entry in unicastList)
            {
                if (entry.IsLoopback || entry.IsLinkLocal)
                    continue;

                newLocalSubnetAddreses.Add(entry.Subnet);
            }

            newLocalSubnetAddreses.Add(new IpAddrMask(IPAddress.Parse("255.255.255.255")));
            newLocalSubnetAddreses.Add(IpAddrMask.LinkLocal);
            newLocalSubnetAddreses.Add(IpAddrMask.IPv6LinkLocal);
            newLocalSubnetAddreses.Add(IpAddrMask.LinkLocalMulticast);
            newLocalSubnetAddreses.Add(IpAddrMask.AdminScopedMulticast);
            newLocalSubnetAddreses.Add(IpAddrMask.IPv6LinkLocalMulticast);

            bool ipConfigurationChanged =
                !LocalSubnetAddreses.SetEquals(newLocalSubnetAddreses) ||
                !GatewayAddresses.SetEquals(newGatewayAddresses) ||
                !DnsAddresses.SetEquals(newDnsAddresses);

            if (ipConfigurationChanged)
            {
                LocalSubnetAddreses = newLocalSubnetAddreses;
                GatewayAddresses = newGatewayAddresses;
                DnsAddresses = newDnsAddresses;

                LocalSubnetFilterConditions.Clear();
                GatewayFilterConditions.Clear();
                DnsFilterConditions.Clear();

                foreach (var addr in LocalSubnetAddreses)
                    LocalSubnetFilterConditions.Add(new IpFilterCondition(addr.Address, (byte)addr.PrefixLen, RemoteOrLocal.Remote));
                foreach (var addr in GatewayAddresses)
                    GatewayFilterConditions.Add(new IpFilterCondition(addr.Address, (byte)addr.PrefixLen, RemoteOrLocal.Remote));
                foreach (var addr in DnsAddresses)
                    DnsFilterConditions.Add(new IpFilterCondition(addr.Address, (byte)addr.PrefixLen, RemoteOrLocal.Remote));
            }

            return ipConfigurationChanged;
        }

        internal static void DeleteWfpObjects(Engine wfp, bool removeLayersAndProvider)
        {
            // WARNING! This method is super-slow if not executed inside a WFP transaction!

            // We swallow exceptions from unregistering sublayers and provider, because they cause no harm
            // if left over and it is better for the applicaiton to be able to continue.
            // We do throw however if unregistering a filter fails, because leftover filters might
            // influence machine operation, so their removal must not fail silently.

            using var timer = new HierarchicalStopwatch("DeleteWfpObjects()");
            var layerKeys = (LayerKeyEnum[])Enum.GetValues(typeof(LayerKeyEnum));
            foreach (var layer in layerKeys)
            {
                Guid layerKey = GetLayerKey(layer);
                Guid subLayerKey = GetSublayerKey(layer);

                // Remove filters in the sublayer
                foreach (var filterKey in wfp.EnumerateFilterKeys(STRONGWALL_PROVIDER_KEY, layerKey))
                    wfp.UnregisterFilter(filterKey);

                // Remove sublayer
                if (removeLayersAndProvider)
                    try { wfp.UnregisterSublayer(subLayerKey); } catch { }
            }

            // Remove provider
            if (removeLayersAndProvider)
                try { wfp.UnregisterProvider(STRONGWALL_PROVIDER_KEY); } catch { }
        }

        public StrongWallServer()
        {
            // Make sure the very-first command is a REINIT
            Q.Add(new TwRequest(TwMessageSimple.CreateRequest(MessageType.REINIT)));

            // Fire up file protections as soon as possible
#if !DEBUG
            FilesystemProtection.EnsureFolder(AppPaths.AppDataPath, UserAccess.ReadOnly);
            if (File.Exists(ConfigSavePath))
                FilesystemProtection.EnsureFile(ConfigSavePath, UserAccess.None);
            string customHostsPath = Path.Combine(AppPaths.AppDataPath, "hosts.custom");
            if (File.Exists(customHostsPath))
                FilesystemProtection.EnsureFile(customHostsPath, UserAccess.None);
#endif
            FilesystemProtection.EnsureFolder(AppPaths.PrivateTemp, UserAccess.None);
            FilesystemProtection.EnsureFile(DatabaseClasses.AppDatabase.DBPath, UserAccess.ReadOnly);
            FilesystemProtection.EnsureFile(PasswordLock.PasswordFilePath, UserAccess.None);
            FileLocker.Lock(DatabaseClasses.AppDatabase.DBPath, FileAccess.Read, FileShare.Read);
            FileLocker.Lock(PasswordLock.PasswordFilePath, FileAccess.Read, FileShare.None);

            // Lock configuration if we have a password
            if (PasswordLock.HasPassword)
                PasswordLock.Locked = true;

            LogWatcher.NewLogEntry += (sender, entry) => AutoLearnLogEntry(entry);
            MinuteTimer = new Timer(new TimerCallback(TimerCallback), null, Timeout.Infinite, Timeout.Infinite);

            // Discover network configuration
            ReenumerateAdresses();

            // Fire up pipe
            ServerPipe = new PipeServerEndpoint(new PipeDataReceived(PipeServerDataReceived), "StrongWallController");
        }

        // Entry point for thread that actually issues commands to Windows Firewall.
        // Only one thread (this one) is allowed to issue them.
        public void Run(ServiceBase service)
        {
            AppPaths.EmptyFolder(AppPaths.PrivateTemp, false);

            using var timer = new HierarchicalStopwatch("Service Run()");
            using var WinDefFirewall = new WindowsFirewall();
            using var NetworkInterfaceWatcher = new IpInterfaceWatcher();
            using var DisplayOffSubscription = SafeHandlePowerSettingNotification.Create(service.ServiceHandle, PowerSetting.GUID_CONSOLE_DISPLAY_STATE, DeviceNotifFlags.DEVICE_NOTIFY_SERVICE_HANDLE);
            using var DeviceNotification = SafeHandleDeviceNotification.Create(service.ServiceHandle, DeviceInterfaceClass.GUID_DEVINTERFACE_VOLUME, DeviceNotifFlags.DEVICE_NOTIFY_SERVICE_HANDLE);
            using var MountPointsWatcher = new RegistryWatcher(@"HKEY_LOCAL_MACHINE\SYSTEM\MountedDevices", true);

            WfpEngine.CollectNetEvents = true;
            using var NetEventCollection = new CallbackOnDispose(() => { try { WfpEngine.CollectNetEvents = false; } catch { } });
            WfpEngine.EventMatchAnyKeywords = InboundEventMatchKeyword.FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST | InboundEventMatchKeyword.FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST;

            ProcessStartWatcher.EventArrived += ProcessStartWatcher_EventArrived;
            NetworkInterfaceWatcher.InterfaceChanged += (sender, args) =>
            {
                Q.Add(new TwRequest(TwMessageSimple.CreateRequest(MessageType.REENUMERATE_ADDRESSES)));
            };
            RuleReloadEventMerger.Event += (sender, args) =>
            {
                Q.Add(new TwRequest(TwMessageSimple.CreateRequest(MessageType.RELOAD_WFP_FILTERS)));
            };
            MountPointsWatcher.RegistryChanged += (sender, args) =>
            {
                RuleReloadEventMerger.Pulse();
            };
            MountPointsWatcher.Enabled = true;
            service.FinishStateChange();
#if !DEBUG
            // Basic software health checks
            StrongWallDoctor.EnsureHealth(Utils.LOG_ID_SERVICE);
#endif

            MinuteTimer.Change(60000, 60000);
            RunService = true;
            while (RunService)
            {
                timer.NewSubTask("Message wait");
                var req = Q.Take();

                timer.NewSubTask($"Message {req.Request.Type}");
                try
                {
                    req.Response = ProcessCmd(req);
                }
                catch (Exception e)
                {
                    Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    req.Response = TwMessageError.Instance;
                }
            }

            WfpNetEventSubscription?.Dispose();
            WfpNetEventSubscription = null;
        }

        private void ProcessStartWatcher_EventArrived(object sender, EventArrivedEventArgs e)
        {
            try
            {
                using var throttler = new ThreadThrottler(Thread.CurrentThread, ThreadPriority.Highest, true);
                uint pid = (uint)(e.NewEvent["ProcessID"]);
                string path = ProcessManager.GetProcessPath(pid, ref ProcessStartWatcher_Sbuilder);

                // Skip if we have no path
                if (string.IsNullOrEmpty(path))
                    return;

                List<FirewallExceptionV3>? newExceptions = null;

                lock (InheritanceGuard)
                {
                    // Skip if we have a user-defined rule for this path
                    if (UserSubjectExes.Contains(path))
                        return;

                    // This list will hold parents that we already checked for a process.
                    // Used to avoid infinite loop when parent-PID info is unreliable.
                    var pidsChecked = new HashSet<uint>();

                    // Start walking up the process tree
                    for (var parentPid = pid; ;)
                    {
                        if (!ProcessManager.GetParentProcess(parentPid, ref parentPid) || (parentPid == 0))
                            break;

                        if (!pidsChecked.Add(parentPid))
                            break;

                        string parentPath = ProcessManager.GetProcessPath(parentPid, ref ProcessStartWatcher_Sbuilder);
                        switch (EvaluateParentForChildInheritance(path, parentPath, out var exList))
                        {
                            case ParentChainStepResult.ContinueWalking:
                                continue;
                            case ParentChainStepResult.AlreadyProcessedStop:
                                parentPid = 0;
                                break;
                            case ParentChainStepResult.MatchedStop:
                                if (exList is not null)
                                {
                                    newExceptions ??= new List<FirewallExceptionV3>();
                                    var subj = new ExecutableSubject(path);
                                    foreach (var userEx in exList)
                                        newExceptions.Add(new FirewallExceptionV3(subj, userEx.Policy));
                                }
                                parentPid = 0;
                                break;
                        }

                        if (parentPid == 0)
                            break;
                    }
                }

                if (newExceptions != null)
                {
                    FirewallThreadThrottler.Request();
                    Q.Add(new TwRequest(TwMessageAddTempException.CreateRequest(newExceptions.ToArray())));
                }
            }
            finally
            {
                e.NewEvent.Dispose();
            }
        }

        private bool CreateWildcardException(string executablePath, [NotNullWhen(true)] out List<FirewallExceptionV3>? createdExceptions)
        {
            createdExceptions = null;
            bool? sigVerifyCache = null;
            FirewallExceptionV3? bestMatch = null;

            // Get list of all templates that might not match the executable, but at least apply to the same filename
            string exeFileName = Path.GetFileName(executablePath);
            if (!WildcardTemplates.TryGetValue(exeFileName, out var possibleTemplates))
                return false;

            // Find the templates that actually match the executable
            foreach (var template in possibleTemplates)
            {
                Debug.Assert(template.WildcardPattern != null);
                Debug.Assert(template.Subject is ExecutableSubject);

                if (WildcardValidation.Success != WildcardPathMatcher.CheckPatternWithFile(template.WildcardPattern, executablePath, ref sigVerifyCache))
                    continue;

                if (bestMatch == null)
                {
                    // First match
                    bestMatch = template;
                }
                else
                {
                    // We have multiple matches, reduce back to one

                    var patternComparison = WildcardPathMatcher.ComparePatterns(bestMatch.WildcardPattern!, template.WildcardPattern!);
                    if (patternComparison > 0)
                        bestMatch = template;
                    else if ((patternComparison == 0) && (template.CreationDate > bestMatch.CreationDate))
                        bestMatch = template;
                }
            }

            if (bestMatch == null)
                return false;

            // Clone exception with selected wildcard and point it to the new executable
            FirewallExceptionV3 concreteException = Utils.DeepClone(bestMatch);
            concreteException.Subject = new ExecutableSubject(executablePath);
            concreteException.CreationDate = DateTime.Now;
            concreteException.RegenerateId();
            createdExceptions = new List<FirewallExceptionV3> { concreteException };
            ActiveConfig.Service.ActiveProfile.AddExceptions(createdExceptions);

            // Remove the old exception if its app cannot be found anymore.
            // The app likely received an update.
            string originalFilePath = (bestMatch.Subject as ExecutableSubject)!.ExecutablePath;
            if (!File.Exists(originalFilePath))
            {
                ActiveConfig.Service.ActiveProfile.AppExceptions.Remove(bestMatch);
                lock (WildcardGuard)
                {
                    possibleTemplates.Remove(bestMatch);
                    if (possibleTemplates.Count == 0)
                        WildcardTemplates.Remove(exeFileName);
                }
            }

            // Save modified config
            GlobalInstances.ServerChangeset = Guid.NewGuid();
            SaveServerConfig();
            return true;
        }

        private void TranslateExceptionsToRules(IEnumerable<FirewallExceptionV3> inExceptions, List<RuleDef> outRules, bool areTemporaryException)
        {
            // Preprocessing
            if (!areTemporaryException)
            {
                lock (InheritanceGuard)
                lock (WildcardGuard)
                {
                    foreach (FirewallExceptionV3 ex in inExceptions)
                    {
                        if (ex.Subject is ExecutableSubject exeSubj)
                        {
                            string exePath = exeSubj.ExecutablePath;
                            UserSubjectExes.Add(exePath);

                            if (ex.ChildProcessesInherit)
                            {
                                // We might have multiple rules with the same exePath, so we maintain a list of exceptions
                                if (!ChildInheritanceTemplates.TryGetValue(exePath, out List<FirewallExceptionV3>? inheritedRules))
                                {
                                    inheritedRules = new List<FirewallExceptionV3>();
                                    ChildInheritanceTemplates.Add(exePath, inheritedRules);
                                }
                                inheritedRules.Add(ex);
                            }

                            if ((ex.WildcardPattern is not null)
                                && (WildcardValidation.Success == WildcardPathMatcher.IsPatternSyntaxValid(ex.WildcardPattern)))
                            {
                                string exeName = Path.GetFileName(exePath);
                                Debug.Assert(!Utils.IsNullOrEmpty(exeName));

                                if (!WildcardTemplates.TryGetValue(exeName, out var exeWildcardTemplates))
                                    WildcardTemplates.Add(exeName, new() { ex });
                                else
                                    exeWildcardTemplates.Add(ex);
                            }
                        } // if ExecutableSubject
                    } // foreach exception
                } // lock
            } // if not isTemporaryException

            // Convert exceptions to rules,
            // pulled out from loop above to decrease time spent in lock
            foreach (var ex in inExceptions)
            {
                GetRulesForException(FilterGroup.User, ex, outRules, (ulong)FilterWeights.UserPermit, (ulong)FilterWeights.UserBlock);
            }
        }

        private void WfpNetEventCallback(NetEventData data)
        {
            var filterGrouping = FilterGrouping.Snapshot;

            FirewallLogEvent eventType;
            if (data.EventType == FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
                eventType = FirewallLogEvent.ClassifyDrop;
            else if (data.EventType == FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW)
                eventType = FirewallLogEvent.ClassifyAllow;
            else
                return;

            var entry = new FirewallLogEntry
            {
                Timestamp = data.timeStamp,
                Event = eventType,
                PackageId = data.packageId,
                RemoteIp = data.remoteAddr,
                LocalIp = data.localAddr
            };

            string? appPath = Utils.IsNullOrEmpty(data.appId)
                ? null
                : PathMapper.Instance.ConvertPathIgnoreErrors(data.appId, PathFormat.Win32);
            appPath ??= "System";

            entry.AppPath = appPath;
            if (data.remotePort.HasValue)
                entry.RemotePort = data.remotePort.Value;
            if (data.direction.HasValue)
                entry.Direction = data.direction == FwpmDirection.FWP_DIRECTION_OUT ? RuleDirection.Out : RuleDirection.In;
            if (data.ipProtocol.HasValue)
                entry.Protocol = (Protocol)data.ipProtocol;
            if (data.localPort.HasValue)
                entry.LocalPort = data.localPort.Value;

            if (data.filterId.HasValue)
            {
                if (filterGrouping.TryGetValue(data.filterId.Value, out FilterGroup cat))
                    entry.FilterGroup = cat;
                else
                    entry.FilterGroup = FilterGroup.ExternalApp;
            }

            lock (FirewallLogEntries)
            {
                FirewallLogEntries.Enqueue(entry);
            }

            if (eventType == FirewallLogEvent.ClassifyDrop)
            {
                bool doDropScan = false;
                lock (InheritanceGuard)
                lock (WildcardGuard)
                {
                    bool scanCandidate = Utils.IsPathFullyQualifiedLocal(appPath)
                        && !UserSubjectExes.Contains(appPath)
                        && (WildcardTemplates.ContainsKey(Path.GetFileName(appPath)) || (ChildInheritanceTemplates.Count > 0));
                    if (scanCandidate)
                    {
                        doDropScan = !WildcardScanCache.ContainsKey(appPath);
                        WildcardScanCache[appPath] = Stopwatch.GetTimestamp();
                    }
                }
                if (doDropScan)
                {
                    Q.TryAdd(new TwRequest(TwMessageQueueWildcardScan.CreateRequest(appPath)), 0);
                }
            }
        }

        private bool TryCreateInheritedExceptionsForDroppedApp(string appPath, [NotNullWhen(true)] out List<FirewallExceptionV3>? inheritedExceptions)
        {
            inheritedExceptions = null;

            lock (InheritanceGuard)
            {
                if (FirewallModeBlockAllOrDisabled || (ChildInheritanceTemplates.Count == 0) || UserSubjectExes.Contains(appPath))
                    return false;

                var procTree = BuildProcessSnapshotMap();
                var pidsChecked = new HashSet<uint>();
                foreach (var pair in procTree)
                {
                    if (!string.Equals(pair.Value.ImagePath, appPath, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (TryFindInheritedTemplatesInSnapshot(procTree, pair.Value, appPath, pidsChecked, out var exList))
                    {
                        inheritedExceptions ??= new List<FirewallExceptionV3>();
                        var subj = new ExecutableSubject(appPath);
                        foreach (var userEx in exList)
                            inheritedExceptions.Add(new FirewallExceptionV3(subj, userEx.Policy));
                    }
                }
            }

            return (inheritedExceptions is not null) && (inheritedExceptions.Count > 0);
        }

        private void AutoLearnLogEntry(FirewallLogWatcher.LogEntry entry)
        {
            if (!AutoLearnQueue.IsActive)
                return;

            if (!AutoLearnSessionQueue.TryCreateCandidate(entry, ProcessManager.ExecutablePath, out AutoLearnCandidate? candidate)
                || (candidate is null))
            {
                return;
            }

            lock (InheritanceGuard)
            {
                if (UserSubjectExes.Contains(candidate.AppPath))
                    return;
            }

            _ = AutoLearnQueue.TryEnqueue(candidate, TryGetProcessSessionId(candidate.ProcessId));
        }

        // Session of the process that generated a Learning-mode prompt, so that the prompt is delivered to the
        // controller of the user who ran the program. Null if the process already exited or cannot be queried;
        // such prompts are delivered to any session's controller.
        private static uint? TryGetProcessSessionId(uint pid)
        {
            if ((pid == 0) || (pid == 4))
                return null;

            try
            {
                if (Utils.SafeNativeMethods.ProcessIdToSessionId(pid, out uint sessionId))
                    return sessionId;
            }
            catch
            {
            }
            return null;
        }

        // Entry point for thread that listens to commands from the controller application.
        private TwMessage PipeServerDataReceived(TwMessage reqMsg, bool callerIsAdmin, uint? callerSessionId)
        {
            if (((int)reqMsg.Type > 4095)
                || (reqMsg.Type == MessageType.REINIT)
                || (reqMsg.Type == MessageType.MINUTE_TIMER)
                || (reqMsg.Type == MessageType.REENUMERATE_ADDRESSES)
                || (reqMsg.Type == MessageType.DATABASE_UPDATED))
            {
                // Internal-only messages cannot be accepted from external IPC clients
                return TwMessageError.Instance;
            }
            if ((reqMsg.Type == MessageType.STOP_SERVICE) && !callerIsAdmin)
            {
                // Stopping the firewall service requires administrative privileges
                return TwMessageError.Instance;
            }
            if (((int)reqMsg.Type > 2047) && PasswordLock.Locked)
            {
                // Notify that we need to be unlocked first
                return TwMessageLocked.Instance;
            }
            else
            {
                // Only reset the auto-lock inactivity timer on interactive/mutating or unlock requests,
                // not on periodic background status polling (GET_SETTINGS, READ_FW_LOG, IS_LOCKED, GET_PROCESS_PATH).
                if (((int)reqMsg.Type > 2047) || (reqMsg.Type == MessageType.UNLOCK))
                {
                    LastControllerCommandTime = DateTime.Now;
                }

                // Process and wait for response
                var req = new TwRequest(reqMsg, callerIsAdmin) { CallerSessionId = callerSessionId };
                Q.Add(req);

                // Send response back to pipe
                return req.Response;
            }
        }

        public void RequestStop()
        {
            var req = new TwRequest(TwMessageSimple.CreateRequest(MessageType.STOP_SERVICE), true);
            Q.Add(req);
            req.WaitResponse();
        }

        public void DisplayPowerEvent(bool turnOn)
        {
            Q.TryAdd(new TwRequest(TwMessageDisplayPowerEvent.CreateRequest(turnOn)), 250);
        }

        public void MountedVolumesChangedEvent()
        {
            RuleReloadEventMerger.Pulse();
        }

        public void Dispose()
        {
            using var timer = new HierarchicalStopwatch("StrongWallService.Dispose()");
            ServerPipe?.Dispose();
            ProcessStartWatcher.EventArrived -= ProcessStartWatcher_EventArrived;
            try { ProcessStartWatcher.Stop(); } catch { }
            ProcessStartWatcher.Dispose();

            if (MinuteTimer != null)
            {
                using WaitHandle wh = new AutoResetEvent(false);
                MinuteTimer.Dispose(wh);
                wh.WaitOne();
            }

            AutoLearnQueue.SetActive(false);

            RuleReloadEventMerger.Dispose();
            LocalSubnetFilterConditions.Dispose();
            GatewayFilterConditions.Dispose();
            DnsFilterConditions.Dispose();
            LogWatcher.Dispose();
            HostsFileManager.Dispose();
            FileLocker.UnlockAll();

            FirewallThreadThrottler.Dispose();
            Q.Dispose();
            WfpEngine.Dispose();

#if !DEBUG
            // Basic software health checks
            StrongWallDoctor.EnsureHealth(Utils.LOG_ID_SERVICE);
#else
            try
            {
                using var wfp = new Engine("StrongWall Cleanup Session", "", FWPM_SESSION_FLAGS.None, 5000);
                using var trx = wfp.BeginTransaction();
                DeleteWfpObjects(wfp, true);
                trx.Commit();
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
#endif
            PathMapper.Instance.Dispose();
        }
    }


    internal sealed class StrongWallService : ServiceBase
    {
        internal readonly static string[] ServiceDependencies = new string[]
        {
            "Schedule",
            "Winmgmt",
            "BFE"
        };

        internal const string SERVICE_NAME = "StrongWall";
        internal const string SERVICE_DISPLAY_NAME = "StrongWall Service";

        private StrongWallServer? Server;
        private Thread? FirewallWorkerThread;
#if !DEBUG
        private bool IsComputerShuttingDown;
#endif
        internal StrongWallService()
            : base()
        {
            this.AcceptedControls = ServiceAcceptedControl.SERVICE_ACCEPT_SHUTDOWN;
            this.AcceptedControls |= ServiceAcceptedControl.SERVICE_ACCEPT_POWEREVENT;
#if DEBUG
            this.AcceptedControls |= ServiceAcceptedControl.SERVICE_ACCEPT_STOP;
#endif
        }

        public override string ServiceName
        {
            get { return SERVICE_NAME; }
        }

        private void FirewallWorkerMethod()
        {
            try
            {
                using (Server = new StrongWallServer())
                {
                    Server.Run(this);
                }
            }
            finally
            {
#if !DEBUG
                Thread.MemoryBarrier();
                if (!IsComputerShuttingDown)    // cannot set service state if a shutdown is already in progress
                {
                    SetServiceStateReached(ServiceState.Stopped);
                }
                Process.GetCurrentProcess().Kill();
#endif
            }
        }

        // Entry point for Windows service.
        protected override void OnStart(string[] args)
        {
            // Initialization on a new thread prevents stalling the SCM
            FirewallWorkerThread = new Thread(new ThreadStart(FirewallWorkerMethod)) { Name = "ServiceMain" };
            FirewallWorkerThread.Start();
        }

        private void StopServer()
        {
            Thread.MemoryBarrier();
            Server?.RequestStop();
            FirewallWorkerThread?.Join(10000);
            FinishStateChange();
        }

        // Executed when service is stopped manually.
        protected override void OnStop()
        {
            StopServer();
        }

        // Executed on computer shutdown.
        protected override void OnShutdown()
        {
#if !DEBUG
            IsComputerShuttingDown = true;
#endif
            StartStateChange(ServiceState.StopPending);
        }

        protected override void OnDeviceEvent(DeviceEventData data)
        {
            if ((data.Event == DeviceEventType.DeviceArrival) || (data.Event == DeviceEventType.DeviceRemoveComplete))
            {
                bool pathMapperRebuildNeeded = false;

                if (data.DeviceType == DeviceBroadcastHdrDevType.DBT_DEVTYP_DEVICEINTERFACE)
                {
                    if (data.Class == DeviceInterfaceClass.GUID_DEVINTERFACE_VOLUME)
                    {
                        pathMapperRebuildNeeded = true;
                    }
                }
                else if (data.DeviceType == DeviceBroadcastHdrDevType.DBT_DEVTYP_VOLUME)
                {
                    pathMapperRebuildNeeded = true;
                }

                if (pathMapperRebuildNeeded)
                {
                    Server?.MountedVolumesChangedEvent();
                }
            }
        }

        protected override void OnPowerEvent(PowerEventData data)
        {
            if (data.Event == PowerEventType.PowerSettingChange)
            {
                if (data.Setting == PowerSetting.GUID_CONSOLE_DISPLAY_STATE)
                {
                    if (data.PayloadInt == 0)
                        Server?.DisplayPowerEvent(false);
                    else if (data.PayloadInt == 1)
                        Server?.DisplayPowerEvent(true);
                    else
                    {
                        // Dimming event... ignore
                    }
                }
            }
        }
    }
}
