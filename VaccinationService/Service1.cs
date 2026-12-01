using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Timers;
using VaccinationCommon;

namespace VaccinationService
{
    public partial class VaccineController : ServiceBase
    {
        private sealed class TrackedGoat
        {
            public GoatProfile Profile { get; set; }
            public string ExecutablePath { get; set; }
            public Process Process { get; set; }
            public int ProcessId { get; set; }
            public int SessionId { get; set; }
            public bool IntentionalStop { get; set; }
            public DateTime LastAlertUtc { get; set; } = DateTime.MinValue;
            public DateTime LastKilledUtc { get; set; } = DateTime.MinValue;
            public int RapidKillCount { get; set; }
            public EventWaitHandle ShutdownEvent { get; set; }
            public string ShutdownEventName { get; set; }
        }

        private readonly object _stateLock = new object();
        private readonly Dictionary<string, TrackedGoat> _trackedGoats =
            new Dictionary<string, TrackedGoat>(StringComparer.OrdinalIgnoreCase);

        private VaccineConfig _config;
        private string _goatTemplatePath;
        private string _pipeName;

        private NamedPipeNotificationServer _pipeServer;
        private DecoyFileManager _decoyFileManager;
        private RegistryDecoyManager _registryDecoyManager;
        private MutexAndPipeDecoyManager _mutexPipeManager;
        private HoneyFileManager _honeyFileManager;
        private DummyPortListenerManager _dummyPortManager;
        private EtwProcessMonitor _etwMonitor;
        private readonly NetworkIsolationManager _networkIsolation = new NetworkIsolationManager();

        private System.Timers.Timer _healthTimer;
        private System.Timers.Timer _pauseResumeTimer;

        private volatile bool _isShuttingDown;
        private volatile bool _isPaused;
        private DateTime? _resumeAtUtc;

        public VaccineController()
            : this(null, null, null)
        {
        }

        public VaccineController(VaccineConfig customConfig, string goatTemplatePath = null, string pipeName = null)
        {
            InitializeComponent();
            CanShutdown = true;
            CanHandleSessionChangeEvent = true;

            _config = customConfig;
            _goatTemplatePath = goatTemplatePath;
            _pipeName = pipeName;
        }

        public bool IsPaused => _isPaused;
        public DateTime? ResumeAtUtc => _resumeAtUtc;

        public int ActiveGoatCount
        {
            get
            {
                lock (_stateLock)
                {
                    int alive = 0;
                    foreach (var g in _trackedGoats.Values)
                    {
                        try
                        {
                            if (g.Process != null && !g.Process.HasExited)
                                alive++;
                        }
                        catch { }
                    }
                    return alive;
                }
            }
        }

        public IReadOnlyDictionary<string, int> GetActiveGoatPids()
        {
            lock (_stateLock)
            {
                var result = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                foreach (var kv in _trackedGoats)
                {
                    try
                    {
                        if (kv.Value.Process != null && !kv.Value.Process.HasExited)
                        {
                            result[kv.Key] = kv.Value.ProcessId;
                        }
                    }
                    catch { }
                }
                return result;
            }
        }

        public void RealStart(string[] args)
        {
            _isShuttingDown = false;
            _isPaused = false;
            _resumeAtUtc = null;

            if (_config == null)
            {
                string configPath = ResolveConfigPath(args);
                _config = VaccineConfig.LoadOrCreate(configPath);
                Helper.LogDirectory = _config.LogsDirectory;
                Helper.WriteToLog($"Loaded configuration from '{configPath}' ({_config.Goats.Count(g => g.Enabled)} enabled goats).");
            }
            else
            {
                Helper.LogDirectory = _config.LogsDirectory;
            }

            string templatePath = ResolveGoatTemplatePath();
            if (string.IsNullOrEmpty(templatePath) || !File.Exists(templatePath))
            {
                string err = $"Could not locate template executable '{VaccinePaths.GoatTemplateFileName}'. Place it alongside VaccinationService.exe.";
                Helper.WriteToLog(err, "ERROR");
                throw new FileNotFoundException(err, templatePath ?? VaccinePaths.GoatTemplateFileName);
            }
            _goatTemplatePath = templatePath;

            // Create and harden the binaries directory (prevents symlink/junction write-what-where)
            bool applyAcls = !Environment.UserInteractive;
            SecurityHelpers.EnsureHardenedDirectory(_config.BinariesDirectory, applyAcls);

            // Clean up any orphaned goat processes left behind by a previous crashed run
            KillOrphanedGoatsInBinariesDir(_config.BinariesDirectory);

            // Start real-time ETW TerminateProcess monitor (elevated/LocalSystem only; gracefully skips otherwise)
            if (_config.EnableEtwKillerMonitor)
            {
                _etwMonitor = new EtwProcessMonitor();
                _etwMonitor.Start();
            }

            // Start bidirectional IPC Named Pipe server
            _pipeServer = new NamedPipeNotificationServer(
                _pipeName ?? VaccinePaths.PipeName,
                BuildHelloEvent,
                HandleIpcCommand);
            _pipeServer.Start();

            // Deploy decoy registry keys (benign software keys only)
            if (_config.EnableDecoyRegistryKeys && _config.DecoyRegistryKeys != null && _config.DecoyRegistryKeys.Count > 0)
            {
                _registryDecoyManager = new RegistryDecoyManager();
                _registryDecoyManager.Deploy(_config.DecoyRegistryKeys);
            }

            // Deploy decoy mutexes & tripwire named pipes
            if ((_config.EnableDecoyMutexes && _config.DecoyMutexes != null && _config.DecoyMutexes.Count > 0) ||
                (_config.EnableDecoyPipes && _config.DecoyPipes != null && _config.DecoyPipes.Count > 0))
            {
                _mutexPipeManager = new MutexAndPipeDecoyManager(OnDecoyPipeProbed, _config.AlertCooldownSeconds);
                if (_config.EnableDecoyMutexes)
                    _mutexPipeManager.DeployMutexes(_config.DecoyMutexes);
                if (_config.EnableDecoyPipes)
                    _mutexPipeManager.DeployPipes(_config.DecoyPipes);
            }

            int attributionDelayMs = _config.AttributionDelayMs ?? 3000;

            // Deploy and watch decoy sentinel files & directories
            if (_config.EnableDecoyFiles &&
                ((_config.DecoyFiles != null && _config.DecoyFiles.Count > 0) ||
                 (_config.DecoyDirectories != null && _config.DecoyDirectories.Count > 0)))
            {
                _decoyFileManager = new DecoyFileManager(OnDecoyFileTampered, attributionDelayMs);
                _decoyFileManager.Deploy(_config.DecoyFiles, _config.DecoyDirectories);
            }

            // Deploy and monitor ransomware honey-files
            if (_config.EnableHoneyFiles &&
                _config.HoneyFileDirectories != null && _config.HoneyFileDirectories.Count > 0 &&
                _config.HoneyFileNames != null && _config.HoneyFileNames.Count > 0)
            {
                _honeyFileManager = new HoneyFileManager(OnHoneyFileTampered, _config.AlertCooldownSeconds, attributionDelayMs);
                _honeyFileManager.Deploy(_config.HoneyFileDirectories, _config.HoneyFileNames, _config.EnableHoneyFileSacl);
            }

            // Start loopback-only dummy sandbox/proxy TCP port listeners
            if (_config.EnableDummyPorts && _config.DummyPorts != null && _config.DummyPorts.Count > 0)
            {
                _dummyPortManager = new DummyPortListenerManager(OnDecoyPortProbed, _config.AlertCooldownSeconds);
                _dummyPortManager.Start(_config.DummyPorts);
            }

            // Deploy and start each enabled goat profile
            StartAllEnabledGoats();

            // Start periodic health-check & heartbeat timer
            _healthTimer = new System.Timers.Timer(_config.HealthCheckIntervalMs)
            {
                AutoReset = true
            };
            _healthTimer.Elapsed += OnHealthTimerElapsed;
            _healthTimer.Start();

            Helper.WriteToLog($"VaccinationService started with {ActiveGoatCount} active decoy process(es).");
        }

        private NotificationEvent BuildHelloEvent()
        {
            var hello = NotificationEvent.Create(
                NotificationEventTypes.ServiceHello,
                _isPaused ? "Connected to Vaccination Service (Paused / Gaming Mode)." : "Connected to Vaccination Service.");
            hello.ActiveGoatCount = ActiveGoatCount;
            hello.IsPaused = _isPaused;
            hello.ResumeAtUtc = _resumeAtUtc?.ToString("o");
            hello.IsNetworkIsolated = _networkIsolation.IsIsolated;
            return hello;
        }

        private void HandleIpcCommand(IpcCommand cmd)
        {
            if (_isShuttingDown || cmd == null) return;

            if (string.Equals(cmd.Command, IpcCommandTypes.Pause, StringComparison.OrdinalIgnoreCase))
            {
                PauseProtection(cmd.DurationMinutes);
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.Resume, StringComparison.OrdinalIgnoreCase))
            {
                ResumeProtection();
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.Status, StringComparison.OrdinalIgnoreCase))
            {
                var hb = NotificationEvent.Create(NotificationEventTypes.Heartbeat);
                hb.ActiveGoatCount = ActiveGoatCount;
                hb.IsPaused = _isPaused;
                hb.ResumeAtUtc = _resumeAtUtc?.ToString("o");
                _pipeServer?.Broadcast(hb);
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.SuspendAndDump, StringComparison.OrdinalIgnoreCase))
            {
                Task.Run(() =>
                {
                    var result = ProcessForensicsService.SuspendAndDumpProcess(cmd.TargetPid, VaccinePaths.DefaultDumpsPath);
                    Helper.WriteToLog($"IPC SuspendAndDump PID {cmd.TargetPid}: {result.Item3}", result.Item1 ? "INFO" : "WARN");

                    var evt = NotificationEvent.Create(NotificationEventTypes.ActionResult, result.Item3);
                    evt.RequestId = cmd.RequestId;
                    evt.ActorPid = cmd.TargetPid;
                    evt.ActionSucceeded = result.Item1;
                    evt.DumpFilePath = result.Item2;
                    _pipeServer?.Broadcast(evt);
                });
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.TerminateProcess, StringComparison.OrdinalIgnoreCase))
            {
                Task.Run(() =>
                {
                    var result = ProcessForensicsService.TerminateProcessByPid(cmd.TargetPid);
                    Helper.WriteToLog($"IPC TerminateProcess PID {cmd.TargetPid}: {result.Item2}", result.Item1 ? "INFO" : "WARN");

                    var evt = NotificationEvent.Create(NotificationEventTypes.ActionResult, result.Item2);
                    evt.RequestId = cmd.RequestId;
                    evt.ActorPid = cmd.TargetPid;
                    evt.ActionSucceeded = result.Item1;
                    _pipeServer?.Broadcast(evt);
                });
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.InspectProcess, StringComparison.OrdinalIgnoreCase))
            {
                Task.Run(() =>
                {
                    var forensicInfo = ProcessForensicsService.InspectProcess(cmd.TargetPid, cmd.TargetImagePath);
                    Helper.WriteToLog($"IPC InspectProcess PID {cmd.TargetPid} ({forensicInfo.ProcessName}): {forensicInfo.RiskIndicators.Count} risk note(s).");

                    var evt = NotificationEvent.Create(NotificationEventTypes.ProcessInfoResult, $"Forensic report for PID {cmd.TargetPid}");
                    evt.RequestId = cmd.RequestId;
                    evt.ActorPid = cmd.TargetPid;
                    evt.ActionSucceeded = true;
                    evt.ProcessInfo = forensicInfo;
                    _pipeServer?.Broadcast(evt);
                });
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.IsolateNetwork, StringComparison.OrdinalIgnoreCase))
            {
                Task.Run(() =>
                {
                    var result = _networkIsolation.Isolate();
                    var evt = NotificationEvent.Create(NotificationEventTypes.NetworkIsolationChanged, result.Item2);
                    evt.RequestId = cmd.RequestId;
                    evt.ActionSucceeded = result.Item1;
                    evt.IsNetworkIsolated = _networkIsolation.IsIsolated;
                    _pipeServer?.Broadcast(evt);
                });
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.RestoreNetwork, StringComparison.OrdinalIgnoreCase))
            {
                Task.Run(() =>
                {
                    var result = _networkIsolation.Restore();
                    var evt = NotificationEvent.Create(NotificationEventTypes.NetworkIsolationChanged, result.Item2);
                    evt.RequestId = cmd.RequestId;
                    evt.ActionSucceeded = result.Item1;
                    evt.IsNetworkIsolated = _networkIsolation.IsIsolated;
                    _pipeServer?.Broadcast(evt);
                });
            }
            else if (string.Equals(cmd.Command, IpcCommandTypes.RestoreDecoyFile, StringComparison.OrdinalIgnoreCase))
            {
                Task.Run(() =>
                {
                    var result = _decoyFileManager != null
                        ? _decoyFileManager.RestoreFile(cmd.TargetImagePath)
                        : Tuple.Create(false, "Decoy file manager is not active.");
                    var evt = NotificationEvent.Create(NotificationEventTypes.ActionResult, result.Item2);
                    evt.RequestId = cmd.RequestId;
                    evt.ActionSucceeded = result.Item1;
                    evt.FilePath = cmd.TargetImagePath;
                    _pipeServer?.Broadcast(evt);
                });
            }
        }

        /// <summary>
        /// Gaming / Anti-Cheat Mode: cleanly stops all decoy processes without firing kill alerts
        /// so anti-cheat engines or DRM systems don't flag analysis tools. Honey-files stay active.
        /// </summary>
        public void PauseProtection(int durationMinutes)
        {
            if (_isShuttingDown) return;

            lock (_stateLock)
            {
                CancelPauseTimerNoLock();
                _isPaused = true;
                _resumeAtUtc = durationMinutes > 0
                    ? DateTime.UtcNow.AddMinutes(durationMinutes)
                    : (DateTime?)null;

                if (durationMinutes > 0)
                {
                    _pauseResumeTimer = new System.Timers.Timer(durationMinutes * 60.0 * 1000.0)
                    {
                        AutoReset = false
                    };
                    _pauseResumeTimer.Elapsed += (s, e) => ResumeProtection();
                    _pauseResumeTimer.Start();
                }
            }

            string durationText = durationMinutes > 0 ? $"for {durationMinutes} minute(s)" : "indefinitely";
            Helper.WriteToLog($"Entering Gaming / Anti-Cheat Pause Mode ({durationText}). Stopping decoy processes cleanly...");

            StopAllGoatsCleanly(deleteBinaries: false);

            var pausedEvt = NotificationEvent.Create(
                NotificationEventTypes.ServicePaused,
                $"Decoy processes paused {durationText} (Gaming / Anti-Cheat Mode).");
            pausedEvt.ActiveGoatCount = ActiveGoatCount;
            pausedEvt.IsPaused = true;
            pausedEvt.ResumeAtUtc = _resumeAtUtc?.ToString("o");
            _pipeServer?.Broadcast(pausedEvt);
        }

        /// <summary>
        /// Exits Gaming / Anti-Cheat Mode and relaunches all enabled decoy processes.
        /// </summary>
        public void ResumeProtection()
        {
            if (_isShuttingDown) return;

            bool wasPaused;
            lock (_stateLock)
            {
                wasPaused = _isPaused;
                CancelPauseTimerNoLock();
                _isPaused = false;
                _resumeAtUtc = null;
            }

            if (!wasPaused && ActiveGoatCount > 0)
                return;

            Helper.WriteToLog("Resuming VaccinationService protection — relaunching decoy processes...");
            StartAllEnabledGoats();

            var resumedEvt = NotificationEvent.Create(
                NotificationEventTypes.ServiceResumed,
                $"Protection resumed with {ActiveGoatCount} active decoy process(es).");
            resumedEvt.ActiveGoatCount = ActiveGoatCount;
            resumedEvt.IsPaused = false;
            _pipeServer?.Broadcast(resumedEvt);
        }

        private void CancelPauseTimerNoLock()
        {
            if (_pauseResumeTimer != null)
            {
                try
                {
                    _pauseResumeTimer.Stop();
                    _pauseResumeTimer.Dispose();
                }
                catch { }
                _pauseResumeTimer = null;
            }
        }

        private void StartAllEnabledGoats()
        {
            if (_config?.Goats == null) return;
            int launched = 0;
            foreach (var profile in _config.Goats)
            {
                if (profile == null || !profile.Enabled) continue;
                try
                {
                    if (!Environment.UserInteractive && launched > 0 && launched % 10 == 0)
                    {
                        try { RequestAdditionalTime(30000); } catch { }
                    }
                    DeployAndStartGoat(profile);
                    launched++;
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to deploy/start goat '{profile.ExecutableName}': {ex.Message}", "ERROR");
                }
            }
        }

        private static bool HasCustomVersionMetadata(GoatProfile profile)
        {
            return profile != null && (
                !string.IsNullOrWhiteSpace(profile.FileDescription) ||
                !string.IsNullOrWhiteSpace(profile.ProductName) ||
                !string.IsNullOrWhiteSpace(profile.CompanyName) ||
                !string.IsNullOrWhiteSpace(profile.FileVersion) ||
                !string.IsNullOrWhiteSpace(profile.ProductVersion) ||
                !string.IsNullOrWhiteSpace(profile.LegalCopyright));
        }

        private void DeployAndStartGoat(GoatProfile profile)
        {
            string exeName = SecurityHelpers.ValidateExecutableName(profile.ExecutableName);
            string subdir = SecurityHelpers.ValidateSubdirectoryName(profile.Subdirectory);

            string targetDir = string.IsNullOrEmpty(subdir)
                ? _config.BinariesDirectory
                : Path.Combine(_config.BinariesDirectory, subdir);

            SecurityHelpers.EnsureNoReparsePointsInPath(targetDir);
            if (!Directory.Exists(targetDir))
            {
                Directory.CreateDirectory(targetDir);
            }

            string targetExePath = Path.Combine(targetDir, exeName);
            SecurityHelpers.EnsureNoReparsePointsInPath(targetExePath);

            // Copy fresh template binary and stamp PE VersionInfo + distinct PE Icon
            File.Copy(_goatTemplatePath, targetExePath, overwrite: true);

            if (HasCustomVersionMetadata(profile))
            {
                try
                {
                    VersionResourceWriter.StampVersionInfo(targetExePath, profile);
                    Helper.WriteToLog($"Stamped PE file metadata for '{exeName}' ({profile.ProductName} {profile.FileVersion}).");
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Warning: Could not stamp PE VersionInfo on '{exeName}': {ex.Message}", "WARN");
                }
            }

            if (!string.IsNullOrWhiteSpace(profile.IconAccentHex))
            {
                try
                {
                    IconResourceWriter.StampIcon(targetExePath, profile.IconAccentHex, exeName);
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Warning: Could not stamp PE icon on '{exeName}': {ex.Message}", "WARN");
                }
            }

            StartGoatProcess(profile, targetExePath);
        }

        private void StartGoatProcess(GoatProfile profile, string targetExePath)
        {
            string exeName = SecurityHelpers.ValidateExecutableName(profile.ExecutableName);

            string shutdownEventName = $"Local\\VacGoatStop_{Guid.NewGuid():N}";
            EventWaitHandle shutdownEvent = null;
            try
            {
                shutdownEvent = new EventWaitHandle(false, EventResetMode.ManualReset, shutdownEventName);
            }
            catch
            {
                shutdownEventName = null;
            }

            var envVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [VaccinePaths.EnvWindowTitle] = string.IsNullOrWhiteSpace(profile.WindowTitle)
                    ? Path.GetFileNameWithoutExtension(exeName)
                    : profile.WindowTitle,
                [VaccinePaths.EnvWindowClass] = string.IsNullOrWhiteSpace(profile.WindowClass)
                    ? Path.GetFileNameWithoutExtension(exeName) + "MainWindowClass"
                    : profile.WindowClass,
                [VaccinePaths.EnvProcessLabel] = exeName
            };

            if (!string.IsNullOrEmpty(shutdownEventName))
            {
                envVars[VaccinePaths.EnvShutdownEvent] = shutdownEventName;
            }

            Process proc = UserSessionLauncher.LaunchGoat(targetExePath, envVars, _config.LaunchInUserSession);
            int pid = proc.Id;
            int sessionId = -1;
            try { sessionId = proc.SessionId; } catch { }

            TrackedGoat tracked;
            lock (_stateLock)
            {
                if (_trackedGoats.TryGetValue(exeName, out TrackedGoat existing))
                {
                    tracked = existing;
                    tracked.ShutdownEvent?.Dispose();
                }
                else
                {
                    tracked = new TrackedGoat();
                    _trackedGoats[exeName] = tracked;
                }

                tracked.Profile = profile;
                tracked.ExecutablePath = targetExePath;
                tracked.Process = proc;
                tracked.ProcessId = pid;
                tracked.SessionId = sessionId;
                tracked.IntentionalStop = false;
                tracked.ShutdownEvent = shutdownEvent;
                tracked.ShutdownEventName = shutdownEventName;
            }

            proc.EnableRaisingEvents = true;
            proc.Exited += (sender, e) => HandleGoatExited(exeName, proc, pid);

            Helper.WriteToLog(
                $"Started decoy '{exeName}' (PID {pid}, Session {sessionId}, Path='{targetExePath}', WindowTitle='{envVars[VaccinePaths.EnvWindowTitle]}', WindowClass='{envVars[VaccinePaths.EnvWindowClass]}').");

            if (proc.HasExited)
            {
                HandleGoatExited(exeName, proc, pid);
            }
        }

        private void HandleGoatExited(string exeName, Process exitedProcess, int pid)
        {
            if (_isShuttingDown || _isPaused) return;

            TrackedGoat tracked;
            bool shouldAlert = false;
            int respawnDelayMs = _config.RespawnDelayMs;
            string windowTitle = null;

            lock (_stateLock)
            {
                if (!_trackedGoats.TryGetValue(exeName, out tracked))
                    return;

                if (tracked.IntentionalStop || !ReferenceEquals(tracked.Process, exitedProcess))
                    return;

                tracked.Process = null;
                windowTitle = tracked.Profile?.WindowTitle;

                DateTime now = DateTime.UtcNow;
                if ((now - tracked.LastKilledUtc).TotalSeconds < 60)
                {
                    tracked.RapidKillCount++;
                }
                else
                {
                    tracked.RapidKillCount = 1;
                }
                tracked.LastKilledUtc = now;

                if (tracked.RapidKillCount > 1)
                {
                    int multiplier = Math.Min(1 << Math.Min(tracked.RapidKillCount - 1, 4), 15);
                    respawnDelayMs = Math.Min(_config.RespawnDelayMs * multiplier, 30000);
                }

                if ((now - tracked.LastAlertUtc).TotalSeconds >= _config.AlertCooldownSeconds)
                {
                    tracked.LastAlertUtc = now;
                    shouldAlert = true;
                }
            }

            int? exitCode = null;
            try { exitCode = exitedProcess.ExitCode; } catch { }

            int attributionDelayMs = _config.AttributionDelayMs ?? 3000;

            Task.Run(async () =>
            {
                try
                {
                    // Wait before gathering Sysmon/ETW attribution data and notifying the user
                    // so Sysmon has time to flush the ProcessAccess event to the Operational log.
                    if (attributionDelayMs > 0)
                    {
                        await Task.Delay(attributionDelayMs).ConfigureAwait(false);
                    }

                    if (_isShuttingDown || _isPaused) return;

                    ActorAttribution actor = KillerInvestigator.InvestigateDetailed(pid, exeName, _etwMonitor);
                    string suspectedKiller = actor?.Summary;
                    string killerNote = string.IsNullOrEmpty(suspectedKiller) ? "" : $" Suspected killer: {suspectedKiller}.";

                    Helper.WriteToLog(
                        $"ALERT: Decoy process '{exeName}' (PID {pid}) was terminated unexpectedly! ExitCode={exitCode}.{killerNote}",
                        "ALERT");

                    if (shouldAlert)
                    {
                        var evt = NotificationEvent.Create(
                            NotificationEventTypes.GoatKilled,
                            $"Decoy process '{exeName}' (PID {pid}) was killed unexpectedly.{killerNote}");
                        evt.ProcessName = exeName;
                        evt.TargetName = exeName;
                        evt.WindowTitle = windowTitle;
                        evt.ProcessId = pid;
                        evt.ExitCode = exitCode;
                        evt.SuspectedKiller = suspectedKiller;
                        evt.ActorPid = actor?.Pid;
                        evt.ActorName = actor?.ProcessName;
                        evt.ActorPath = actor?.ImagePath;
                        evt.Respawned = _config.AutoRespawnKilledGoats;
                        evt.ActiveGoatCount = ActiveGoatCount;

                        _pipeServer?.Broadcast(evt);
                    }

                    if (_config.AutoRespawnKilledGoats && !_isShuttingDown && !_isPaused)
                    {
                        await Task.Delay(respawnDelayMs).ConfigureAwait(false);
                        if (_isShuttingDown || _isPaused) return;

                        Helper.WriteToLog($"Respawning decoy '{exeName}' after {respawnDelayMs}ms delay...");
                        if (!File.Exists(tracked.ExecutablePath))
                        {
                            DeployAndStartGoat(tracked.Profile);
                        }
                        else
                        {
                            SecurityHelpers.EnsureNoReparsePointsInPath(tracked.ExecutablePath);
                            StartGoatProcess(tracked.Profile, tracked.ExecutablePath);
                        }

                        int? newPid = null;
                        lock (_stateLock)
                        {
                            if (_trackedGoats.TryGetValue(exeName, out TrackedGoat current))
                            {
                                newPid = current.ProcessId;
                            }
                        }

                        var respawnEvt = NotificationEvent.Create(
                            NotificationEventTypes.GoatRespawned,
                            $"Decoy '{exeName}' respawned (PID {newPid}).");
                        respawnEvt.ProcessName = exeName;
                        respawnEvt.NewProcessId = newPid;
                        respawnEvt.ActiveGoatCount = ActiveGoatCount;
                        _pipeServer?.Broadcast(respawnEvt);
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Error handling exit/respawn for decoy '{exeName}' (PID {pid}): {ex.Message}", "ERROR");
                }
            });
        }

        private void OnDecoyFileTampered(string filePath, string action, ActorAttribution culprit)
        {
            if (_isShuttingDown) return;

            string culpritNote = culprit == null ? "" : $" Suspected actor: {culprit.Summary}.";
            var evt = NotificationEvent.Create(
                NotificationEventTypes.DecoyFileTampered,
                $"Decoy file '{filePath}' was {action}.{culpritNote}");
            evt.FilePath = filePath;
            evt.TargetName = filePath;
            evt.SuspectedKiller = culprit?.Summary;
            evt.ActorPid = culprit?.Pid;
            evt.ActorName = culprit?.ProcessName;
            evt.ActorPath = culprit?.ImagePath;
            evt.ActiveGoatCount = ActiveGoatCount;
            _pipeServer?.Broadcast(evt);
        }

        private void OnHoneyFileTampered(string filePath, string action, ActorAttribution culprit)
        {
            if (_isShuttingDown) return;

            string culpritNote = culprit == null ? "" : $" Culprit: {culprit.Summary}.";
            var evt = NotificationEvent.Create(
                NotificationEventTypes.HoneyFileTampered,
                $"Ransomware honey-file '{Path.GetFileName(filePath)}' was {action}!{culpritNote}");
            evt.FilePath = filePath;
            evt.TargetName = Path.GetFileName(filePath);
            evt.SuspectedKiller = culprit?.Summary;
            evt.ActorPid = culprit?.Pid;
            evt.ActorName = culprit?.ProcessName;
            evt.ActorPath = culprit?.ImagePath;
            evt.ActiveGoatCount = ActiveGoatCount;
            _pipeServer?.Broadcast(evt);
        }

        private void OnDecoyPipeProbed(string pipeName, ActorAttribution caller)
        {
            if (_isShuttingDown) return;

            string callerSummary = caller?.Summary ?? "local process";
            var evt = NotificationEvent.Create(
                NotificationEventTypes.DecoyPipeProbed,
                $"Tripwire decoy pipe '\\\\.\\pipe\\{pipeName}' was probed by {callerSummary}.");
            evt.PipeName = pipeName;
            evt.TargetName = @"\\.\pipe\" + pipeName;
            evt.SuspectedKiller = callerSummary;
            evt.ActorPid = caller?.Pid;
            evt.ActorName = caller?.ProcessName;
            evt.ActorPath = caller?.ImagePath;
            evt.ActiveGoatCount = ActiveGoatCount;
            _pipeServer?.Broadcast(evt);
        }

        private void OnDecoyPortProbed(int port, string label, ActorAttribution caller)
        {
            if (_isShuttingDown) return;

            string callerSummary = caller?.Summary ?? "local process";
            var evt = NotificationEvent.Create(
                NotificationEventTypes.DecoyPortProbed,
                $"Loopback decoy port 127.0.0.1:{port} ({label}) was probed by {callerSummary}.");
            evt.Port = port;
            evt.TargetName = $"Port {port} ({label})";
            evt.SuspectedKiller = callerSummary;
            evt.ActorPid = caller?.Pid;
            evt.ActorName = caller?.ProcessName;
            evt.ActorPath = caller?.ImagePath;
            evt.ActiveGoatCount = ActiveGoatCount;
            _pipeServer?.Broadcast(evt);
        }

        private void OnHealthTimerElapsed(object sender, ElapsedEventArgs e)
        {
            if (_isShuttingDown) return;

            try
            {
                if (!_isPaused)
                {
                    var deadGoats = new List<KeyValuePair<string, TrackedGoat>>();
                    lock (_stateLock)
                    {
                        foreach (var kv in _trackedGoats)
                        {
                            var g = kv.Value;
                            if (g.IntentionalStop || g.Process == null) continue;
                            try
                            {
                                if (g.Process.HasExited)
                                    deadGoats.Add(kv);
                            }
                            catch
                            {
                                deadGoats.Add(kv);
                            }
                        }
                    }

                    foreach (var dead in deadGoats)
                    {
                        HandleGoatExited(dead.Key, dead.Value.Process, dead.Value.ProcessId);
                    }
                }

                // Periodically verify honey-file SHA-256 integrity
                _honeyFileManager?.VerifyIntegrity();

                // Broadcast heartbeat with current status
                var hb = NotificationEvent.Create(NotificationEventTypes.Heartbeat);
                hb.ActiveGoatCount = ActiveGoatCount;
                hb.IsPaused = _isPaused;
                hb.ResumeAtUtc = _resumeAtUtc?.ToString("o");
                hb.IsNetworkIsolated = _networkIsolation.IsIsolated;
                _pipeServer?.Broadcast(hb);
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Health check error: {ex.Message}", "WARN");
            }
        }

        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            base.OnSessionChange(changeDescription);

            if (_isShuttingDown || _isPaused || _config == null || !_config.LaunchInUserSession)
                return;

            if (changeDescription.Reason == SessionChangeReason.SessionLogon ||
                changeDescription.Reason == SessionChangeReason.ConsoleConnect)
            {
                Task.Run(async () =>
                {
                    await Task.Delay(3000).ConfigureAwait(false);
                    if (_isShuttingDown || _isPaused) return;
                    MigrateSessionZeroGoatsToUserSession();
                });
            }
        }

        private void MigrateSessionZeroGoatsToUserSession()
        {
            int activeSession = UserSessionLauncher.GetActiveConsoleSessionId();
            if (activeSession <= 0) return;

            var toMigrate = new List<TrackedGoat>();
            lock (_stateLock)
            {
                foreach (var g in _trackedGoats.Values)
                {
                    if (g.SessionId == 0 && g.Process != null && !g.Process.HasExited)
                    {
                        g.IntentionalStop = true;
                        toMigrate.Add(g);
                    }
                }
            }

            if (toMigrate.Count == 0) return;

            Helper.WriteToLog($"User logged into session {activeSession}; migrating {toMigrate.Count} Session 0 decoy(s) to interactive session.");

            foreach (var g in toMigrate)
            {
                try
                {
                    StopTrackedGoatProcess(g);
                    if (!_isShuttingDown && !_isPaused)
                    {
                        StartGoatProcess(g.Profile, g.ExecutablePath);
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to migrate decoy '{g.Profile.ExecutableName}': {ex.Message}", "WARN");
                }
            }
        }

        private void StopAllGoatsCleanly(bool deleteBinaries)
        {
            List<TrackedGoat> snapshot;
            lock (_stateLock)
            {
                snapshot = _trackedGoats.Values.ToList();
                foreach (var g in snapshot)
                {
                    g.IntentionalStop = true;
                }
                if (deleteBinaries)
                {
                    _trackedGoats.Clear();
                }
            }

            foreach (var goat in snapshot)
            {
                StopTrackedGoatProcess(goat);

                if (deleteBinaries)
                {
                    try
                    {
                        if (!string.IsNullOrEmpty(goat.ExecutablePath) && File.Exists(goat.ExecutablePath))
                        {
                            SecurityHelpers.EnsureNoReparsePointsInPath(goat.ExecutablePath);
                            DeleteFileWithRetry(goat.ExecutablePath);

                            // Clean up empty subdirectory inside BinariesDirectory
                            string parentDir = Path.GetDirectoryName(goat.ExecutablePath);
                            if (!string.IsNullOrEmpty(parentDir) &&
                                !string.Equals(
                                    Path.GetFullPath(parentDir).TrimEnd('\\'),
                                    Path.GetFullPath(_config.BinariesDirectory).TrimEnd('\\'),
                                    StringComparison.OrdinalIgnoreCase) &&
                                Directory.Exists(parentDir) &&
                                Directory.GetFileSystemEntries(parentDir).Length == 0)
                            {
                                Directory.Delete(parentDir, recursive: false);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Helper.WriteToLog($"Failed to delete decoy binary '{goat.ExecutablePath}': {ex.Message}", "WARN");
                    }
                }
            }
        }

        public void CleanUp()
        {
            if (_isShuttingDown) return;
            _isShuttingDown = true;

            Helper.WriteToLog("VaccinationService shutting down and cleaning up...");

            lock (_stateLock)
            {
                CancelPauseTimerNoLock();
            }

            try
            {
                if (_healthTimer != null)
                {
                    _healthTimer.Stop();
                    _healthTimer.Dispose();
                    _healthTimer = null;
                }
            }
            catch { }

            try
            {
                _pipeServer?.StopAndNotifyShutdown();
                _pipeServer?.Dispose();
                _pipeServer = null;
            }
            catch { }

            StopAllGoatsCleanly(deleteBinaries: true);

            if (_config != null && !string.IsNullOrEmpty(_config.BinariesDirectory))
            {
                KillOrphanedGoatsInBinariesDir(_config.BinariesDirectory);
            }

            try { _dummyPortManager?.Dispose(); _dummyPortManager = null; } catch { }
            try { _mutexPipeManager?.Dispose(); _mutexPipeManager = null; } catch { }
            try { _honeyFileManager?.Dispose(); _honeyFileManager = null; } catch { }
            try { _decoyFileManager?.Dispose(); _decoyFileManager = null; } catch { }
            try { _registryDecoyManager?.Dispose(); _registryDecoyManager = null; } catch { }
            try { _etwMonitor?.Dispose(); _etwMonitor = null; } catch { }

            Helper.WriteToLog("VaccinationService cleanup complete.");
        }

        private static void StopTrackedGoatProcess(TrackedGoat goat)
        {
            if (goat == null) return;

            try { goat.ShutdownEvent?.Set(); } catch { }

            var proc = goat.Process;
            if (proc != null)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        if (!proc.WaitForExit(500))
                        {
                            Helper.WriteToLog($"Terminating decoy '{goat.Profile?.ExecutableName}' (PID {goat.ProcessId}).");
                            proc.Kill();
                            proc.WaitForExit(3000);
                        }
                    }
                }
                catch (InvalidOperationException) { }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Error stopping PID {goat.ProcessId}: {ex.Message}", "WARN");
                }
                finally
                {
                    try { proc.Dispose(); } catch { }
                    goat.Process = null;
                }
            }

            try
            {
                goat.ShutdownEvent?.Dispose();
                goat.ShutdownEvent = null;
            }
            catch { }
        }

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static string TryGetProcessImagePath(int pid)
        {
            IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (handle == IntPtr.Zero)
                return null;

            try
            {
                var sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                return QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString() : null;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        private static void KillOrphanedGoatsInBinariesDir(string binariesDir)
        {
            if (string.IsNullOrWhiteSpace(binariesDir) || !Directory.Exists(binariesDir))
                return;

            string normalizedDir = Path.GetFullPath(binariesDir).TrimEnd('\\') + "\\";

            try
            {
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        string execPath = TryGetProcessImagePath(proc.Id);
                        if (string.IsNullOrEmpty(execPath))
                            continue;

                        if (execPath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase))
                        {
                            Helper.WriteToLog($"Cleaning up orphaned decoy process '{execPath}' (PID {proc.Id}).");
                            proc.Kill();
                            proc.WaitForExit(2000);
                        }
                    }
                    catch { }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Orphan process cleanup warning: {ex.Message}", "WARN");
            }
        }

        private static void DeleteFileWithRetry(string path)
        {
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    if (File.Exists(path))
                        File.Delete(path);
                    return;
                }
                catch (IOException) when (i < 4)
                {
                    Thread.Sleep(150);
                }
                catch (UnauthorizedAccessException) when (i < 4)
                {
                    Thread.Sleep(150);
                }
            }
        }

        private static string ResolveConfigPath(string[] args)
        {
            if (args != null)
            {
                for (int i = 0; i < args.Length - 1; i++)
                {
                    if (string.Equals(args[i], "--config", StringComparison.OrdinalIgnoreCase))
                    {
                        return args[i + 1];
                    }
                }
            }

            string localConfig = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, VaccinePaths.ConfigFileName);
            if (File.Exists(localConfig))
            {
                return localConfig;
            }

            return VaccinePaths.DefaultConfigPath;
        }

        private string ResolveGoatTemplatePath()
        {
            if (!string.IsNullOrWhiteSpace(_goatTemplatePath) && File.Exists(_goatTemplatePath))
                return _goatTemplatePath;

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] candidates =
            {
                Path.Combine(baseDir, VaccinePaths.GoatTemplateFileName),
                Path.GetFullPath(Path.Combine(baseDir, @"..\..\..\GoatExe\bin\Debug", VaccinePaths.GoatTemplateFileName)),
                Path.GetFullPath(Path.Combine(baseDir, @"..\..\..\GoatExe\bin\Release", VaccinePaths.GoatTemplateFileName))
            };

            foreach (string candidate in candidates)
            {
                if (File.Exists(candidate))
                    return candidate;
            }

            return candidates[0];
        }

        protected override void OnStart(string[] args)
        {
            Helper.WriteToLog("Vaccination Service OnStart invoked by SCM.");
            try
            {
                RequestAdditionalTime(30000);
                RealStart(args);
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"FATAL error in OnStart: {ex}", "ERROR");
                throw;
            }
        }

        protected override void OnStop()
        {
            Helper.WriteToLog("Vaccination Service OnStop invoked by SCM.");
            CleanUp();
        }

        protected override void OnShutdown()
        {
            Helper.WriteToLog("Vaccination Service OnShutdown invoked by SCM.");
            CleanUp();
            base.OnShutdown();
        }
    }
}
