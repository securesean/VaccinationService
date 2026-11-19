using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.ServiceProcess;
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
        private System.Timers.Timer _healthTimer;
        private volatile bool _isShuttingDown;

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
                        catch
                        {
                            // Process handle inaccessible or exited
                        }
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

            // Start IPC Named Pipe server so user-land notifiers can connect immediately
            _pipeServer = new NamedPipeNotificationServer(
                _pipeName ?? VaccinePaths.PipeName,
                () => ActiveGoatCount);
            _pipeServer.Start();

            // Deploy and watch decoy files
            if (_config.EnableDecoyFiles && _config.DecoyFiles != null && _config.DecoyFiles.Count > 0)
            {
                _decoyFileManager = new DecoyFileManager(OnDecoyFileTampered);
                _decoyFileManager.Deploy(_config.DecoyFiles);
            }

            // Deploy and start each enabled goat profile
            foreach (var profile in _config.Goats)
            {
                if (profile == null || !profile.Enabled) continue;

                try
                {
                    DeployAndStartGoat(profile);
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to deploy/start goat '{profile.ExecutableName}': {ex.Message}", "ERROR");
                }
            }

            // Start periodic health-check & heartbeat timer
            _healthTimer = new System.Timers.Timer(_config.HealthCheckIntervalMs)
            {
                AutoReset = true
            };
            _healthTimer.Elapsed += OnHealthTimerElapsed;
            _healthTimer.Start();

            Helper.WriteToLog($"VaccinationService started with {ActiveGoatCount} active decoy process(es).");
        }

        private void DeployAndStartGoat(GoatProfile profile)
        {
            string exeName = SecurityHelpers.ValidateExecutableName(profile.ExecutableName);
            string targetExePath = Path.Combine(_config.BinariesDirectory, exeName);

            SecurityHelpers.EnsureNoReparsePointsInPath(targetExePath);

            // Copy fresh template binary and stamp PE VersionInfo metadata
            File.Copy(_goatTemplatePath, targetExePath, overwrite: true);
            try
            {
                VersionResourceWriter.StampVersionInfo(targetExePath, profile);
                Helper.WriteToLog($"Stamped PE file metadata for '{exeName}' ({profile.ProductName} {profile.FileVersion}).");
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Warning: Could not stamp PE VersionInfo on '{exeName}': {ex.Message}", "WARN");
            }

            StartGoatProcess(profile, targetExePath);
        }

        private void StartGoatProcess(GoatProfile profile, string targetExePath)
        {
            string exeName = SecurityHelpers.ValidateExecutableName(profile.ExecutableName);

            // Optional per-process named event for graceful shutdown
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
                $"Started decoy '{exeName}' (PID {pid}, Session {sessionId}, WindowTitle='{envVars[VaccinePaths.EnvWindowTitle]}', WindowClass='{envVars[VaccinePaths.EnvWindowClass]}').");

            // Guard against ultra-fast exit before event hookup
            if (proc.HasExited)
            {
                HandleGoatExited(exeName, proc, pid);
            }
        }

        private void HandleGoatExited(string exeName, Process exitedProcess, int pid)
        {
            if (_isShuttingDown) return;

            TrackedGoat tracked;
            bool shouldAlert = false;
            int respawnDelayMs = _config.RespawnDelayMs;
            string windowTitle = null;

            lock (_stateLock)
            {
                if (!_trackedGoats.TryGetValue(exeName, out tracked))
                    return;

                // Ignore stale exit callbacks from an older instance or an intentional stop
                if (tracked.IntentionalStop || !ReferenceEquals(tracked.Process, exitedProcess))
                    return;

                // Mark null so double-firing from Exited + health timer doesn't duplicate alerts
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

                // Gentle exponential backoff if malware is killing in a tight loop (max 30s)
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

            string suspectedKiller = KillerInvestigator.Investigate(pid, exeName);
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
                evt.WindowTitle = windowTitle;
                evt.ProcessId = pid;
                evt.ExitCode = exitCode;
                evt.SuspectedKiller = suspectedKiller;
                evt.Respawned = _config.AutoRespawnKilledGoats;
                evt.ActiveGoatCount = ActiveGoatCount;

                _pipeServer?.Broadcast(evt);
            }

            if (_config.AutoRespawnKilledGoats && !_isShuttingDown)
            {
                Task.Run(async () =>
                {
                    try
                    {
                        await Task.Delay(respawnDelayMs).ConfigureAwait(false);
                        if (_isShuttingDown) return;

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
                    catch (Exception ex)
                    {
                        Helper.WriteToLog($"Failed to respawn decoy '{exeName}': {ex.Message}", "ERROR");
                    }
                });
            }
        }

        private void OnDecoyFileTampered(string filePath, string action)
        {
            if (_isShuttingDown) return;

            var evt = NotificationEvent.Create(
                NotificationEventTypes.DecoyFileTampered,
                $"Decoy file '{filePath}' was {action}.");
            evt.FilePath = filePath;
            evt.ActiveGoatCount = ActiveGoatCount;
            _pipeServer?.Broadcast(evt);
        }

        private void OnHealthTimerElapsed(object sender, ElapsedEventArgs e)
        {
            if (_isShuttingDown) return;

            try
            {
                List<KeyValuePair<string, TrackedGoat>> deadGoats = new List<KeyValuePair<string, TrackedGoat>>();
                lock (_stateLock)
                {
                    foreach (var kv in _trackedGoats)
                    {
                        var g = kv.Value;
                        if (g.IntentionalStop || g.Process == null) continue;
                        try
                        {
                            if (g.Process.HasExited)
                            {
                                deadGoats.Add(kv);
                            }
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

                // Send lightweight heartbeat so connected notifiers stay updated on active count
                var hb = NotificationEvent.Create(NotificationEventTypes.Heartbeat);
                hb.ActiveGoatCount = ActiveGoatCount;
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

            if (_isShuttingDown || _config == null || !_config.LaunchInUserSession)
                return;

            if (changeDescription.Reason == SessionChangeReason.SessionLogon ||
                changeDescription.Reason == SessionChangeReason.ConsoleConnect)
            {
                Task.Run(async () =>
                {
                    // Allow user desktop/explorer a moment to initialize
                    await Task.Delay(3000).ConfigureAwait(false);
                    if (_isShuttingDown) return;
                    MigrateSessionZeroGoatsToUserSession();
                });
            }
        }

        private void MigrateSessionZeroGoatsToUserSession()
        {
            int activeSession = UserSessionLauncher.GetActiveConsoleSessionId();
            if (activeSession <= 0) return;

            List<TrackedGoat> toMigrate = new List<TrackedGoat>();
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
                    if (!_isShuttingDown)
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

        public void CleanUp()
        {
            if (_isShuttingDown) return;
            _isShuttingDown = true;

            Helper.WriteToLog("VaccinationService shutting down and cleaning up...");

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

            List<TrackedGoat> snapshot;
            lock (_stateLock)
            {
                snapshot = _trackedGoats.Values.ToList();
                foreach (var g in snapshot)
                {
                    g.IntentionalStop = true;
                }
                _trackedGoats.Clear();
            }

            foreach (var goat in snapshot)
            {
                StopTrackedGoatProcess(goat);

                try
                {
                    if (!string.IsNullOrEmpty(goat.ExecutablePath) && File.Exists(goat.ExecutablePath))
                    {
                        SecurityHelpers.EnsureNoReparsePointsInPath(goat.ExecutablePath);
                        DeleteFileWithRetry(goat.ExecutablePath);
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to delete decoy binary '{goat.ExecutablePath}': {ex.Message}", "WARN");
                }
            }

            if (_config != null && !string.IsNullOrEmpty(_config.BinariesDirectory))
            {
                KillOrphanedGoatsInBinariesDir(_config.BinariesDirectory);
            }

            try
            {
                _decoyFileManager?.CleanUp();
                _decoyFileManager = null;
            }
            catch { }

            Helper.WriteToLog("VaccinationService cleanup complete.");
        }

        private static void StopTrackedGoatProcess(TrackedGoat goat)
        {
            if (goat == null) return;

            try
            {
                goat.ShutdownEvent?.Set();
            }
            catch { }

            var proc = goat.Process;
            if (proc != null)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        // Give graceful shutdown signal a brief window before force-killing
                        if (!proc.WaitForExit(500))
                        {
                            Helper.WriteToLog($"Terminating decoy '{goat.Profile?.ExecutableName}' (PID {goat.ProcessId}).");
                            proc.Kill();
                            proc.WaitForExit(3000);
                        }
                    }
                }
                catch (InvalidOperationException)
                {
                    // Already exited
                }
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

        private static void KillOrphanedGoatsInBinariesDir(string binariesDir)
        {
            if (string.IsNullOrWhiteSpace(binariesDir) || !Directory.Exists(binariesDir))
                return;

            string normalizedDir = Path.GetFullPath(binariesDir).TrimEnd('\\') + "\\";

            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath FROM Win32_Process"))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject mo in results)
                    {
                        try
                        {
                            string execPath = mo["ExecutablePath"] as string;
                            if (string.IsNullOrEmpty(execPath))
                                continue; // IMPORTANT: continue (not break!) when encountering system processes

                            if (execPath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase))
                            {
                                int pid = Convert.ToInt32(mo["ProcessId"]);
                                using (var proc = Process.GetProcessById(pid))
                                {
                                    Helper.WriteToLog($"Cleaning up orphaned decoy process '{execPath}' (PID {pid}).");
                                    proc.Kill();
                                    proc.WaitForExit(2000);
                                }
                            }
                        }
                        catch
                        {
                            // Process exited concurrently or inaccessible
                        }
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
            RealStart(args);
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
