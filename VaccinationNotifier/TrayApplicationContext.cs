using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using VaccinationCommon;

namespace VaccinationNotifier
{
    internal sealed class TrayApplicationContext : ApplicationContext
    {
        private readonly NotifyIcon _trayIcon;
        private readonly ToastSender _toastSender;
        private readonly ToastIconGenerator.ActionIconUris _actionIcons;
        private readonly SuppressionStore _suppressionStore;
        private readonly NotificationPipeClient _pipeClient;
        private readonly ToolStripMenuItem _statusItem;
        private readonly ToolStripMenuItem _pauseOneHourItem;
        private readonly ToolStripMenuItem _pauseIndefItem;
        private readonly ToolStripMenuItem _resumeItem;
        private readonly ToolStripMenuItem _restoreNetworkItem;
        private readonly ToolStripMenuItem _autostartItem;
        private readonly Icon _connectedIcon;
        private readonly Icon _pausedIcon;
        private readonly Icon _disconnectedIcon;
        private readonly Icon _alertIcon;
        private readonly SynchronizationContext _uiContext;

        // Tracks Info requests initiated from Toast clicks so we auto-open VirusTotal on arrival
        private readonly HashSet<string> _openVtOnInfoRequestIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public TrayApplicationContext(string pipeName)
        {
            _uiContext = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();

            _suppressionStore = new SuppressionStore();
            try
            {
                _actionIcons = ToastIconGenerator.EnsureIcons();
            }
            catch
            {
                _actionIcons = new ToastIconGenerator.ActionIconUris();
            }

            _connectedIcon = CreateShieldIcon(Color.FromArgb(34, 139, 34));
            _pausedIcon = CreateShieldIcon(Color.FromArgb(46, 109, 180));
            _disconnectedIcon = CreateShieldIcon(Color.FromArgb(204, 132, 0));
            _alertIcon = CreateShieldIcon(Color.FromArgb(200, 35, 51));

            _statusItem = new ToolStripMenuItem("Status: Waiting for Vaccination Service...") { Enabled = false };
            _pauseOneHourItem = new ToolStripMenuItem("Pause for 1 Hour (Gaming / Anti-Cheat Mode)", null, OnPauseOneHour) { Enabled = false };
            _pauseIndefItem = new ToolStripMenuItem("Pause Indefinitely", null, OnPauseIndefinitely) { Enabled = false };
            _resumeItem = new ToolStripMenuItem("Resume Protection Now", null, OnResumeProtection) { Enabled = false };
            _restoreNetworkItem = new ToolStripMenuItem("Restore Network Access (Clear Isolation)", null, OnRestoreNetwork) { Enabled = false };
            _autostartItem = new ToolStripMenuItem("Start with Windows", null, OnToggleAutostart)
            {
                Checked = AutostartManager.IsEnabled()
            };

            var menu = new ContextMenuStrip();
            menu.Items.Add(_statusItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_pauseOneHourItem);
            menu.Items.Add(_pauseIndefItem);
            menu.Items.Add(_resumeItem);
            menu.Items.Add(_restoreNetworkItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Send Test Toast Notification", null, OnSendTestToast);
            menu.Items.Add("Manage Suppression Rules...", null, OnManageSuppressions);
            menu.Items.Add("Open Memory Dumps Folder", null, OnOpenDumpsFolder);
            menu.Items.Add("Open Logs Folder", null, OnOpenLogsFolder);
            menu.Items.Add("Open Config (vaccines.json)", null, OnOpenConfig);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_autostartItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, OnExit);

            _trayIcon = new NotifyIcon
            {
                Icon = _disconnectedIcon,
                Text = "Vaccination Service Notifier (Connecting...)",
                ContextMenuStrip = menu,
                Visible = true
            };

            _toastSender = new ToastSender(_trayIcon);
            _toastSender.ToastActivated += OnToastActivated;

            _pipeClient = new NotificationPipeClient(pipeName);
            _pipeClient.ConnectionStateChanged += OnConnectionStateChanged;
            _pipeClient.EventReceived += OnNotificationEventReceived;
            _pipeClient.ServiceDisconnectedUnexpectedly += OnServiceDisconnectedUnexpectedly;
            _pipeClient.Start();
        }

        private void OnConnectionStateChanged(bool connected, int activeCount, bool isPaused, string resumeAtUtc)
        {
            PostToUi(() =>
            {
                if (!connected)
                {
                    _trayIcon.Icon = _disconnectedIcon;
                    _statusItem.Text = "Status: Disconnected (reconnecting...)";
                    _trayIcon.Text = "Vaccination Service: Disconnected";
                    _pauseOneHourItem.Enabled = false;
                    _pauseIndefItem.Enabled = false;
                    _resumeItem.Enabled = false;
                    return;
                }

                if (isPaused)
                {
                    _trayIcon.Icon = _pausedIcon;
                    string untilText = FormatLocalResumeTime(resumeAtUtc);
                    string label = string.IsNullOrEmpty(untilText) ? "Paused (Gaming Mode)" : $"Paused until {untilText}";
                    _statusItem.Text = "Status: " + label;
                    _trayIcon.Text = TrimTooltip("Vaccination Service: " + label);
                    _pauseOneHourItem.Enabled = false;
                    _pauseIndefItem.Enabled = false;
                    _resumeItem.Enabled = true;
                }
                else
                {
                    _trayIcon.Icon = _connectedIcon;
                    string statusText = activeCount > 0
                        ? $"Connected ({activeCount} decoys active)"
                        : "Connected";
                    _statusItem.Text = "Status: " + statusText;
                    _trayIcon.Text = TrimTooltip("Vaccination Service: " + statusText);
                    _pauseOneHourItem.Enabled = true;
                    _pauseIndefItem.Enabled = true;
                    _resumeItem.Enabled = false;
                }
            });
        }

        private void OnNotificationEventReceived(NotificationEvent evt)
        {
            if (evt == null) return;

            PostToUi(() =>
            {
                switch (evt.EventType)
                {
                    case NotificationEventTypes.GoatKilled:
                        HandleGoatKilledAlert(evt);
                        break;

                    case NotificationEventTypes.DecoyPortProbed:
                        HandleDecoyPortProbedAlert(evt);
                        break;

                    case NotificationEventTypes.DecoyFileTampered:
                        HandleDecoyFileTamperedAlert(evt);
                        break;

                    case NotificationEventTypes.HoneyFileTampered:
                        HandleHoneyFileTamperedAlert(evt);
                        break;

                    case NotificationEventTypes.DecoyPipeProbed:
                        HandleDecoyPipeProbedAlert(evt);
                        break;

                    case NotificationEventTypes.NetworkIsolationChanged:
                        _restoreNetworkItem.Enabled = evt.IsNetworkIsolated;
                        if (evt.IsNetworkIsolated)
                        {
                            _trayIcon.Icon = _alertIcon;
                            var restoreBtn = new List<ToastActionButton>
                            {
                                new ToastActionButton
                                {
                                    Content = "Restore Network",
                                    Arguments = EncodeToastArgs("restore_net", NotificationEventTypes.NetworkIsolationChanged, 0, "", "", ""),
                                    ImageUri = _actionIcons?.RestoreUri
                                }
                            };
                            _toastSender.ShowInteractiveToast(
                                "Emergency Network Isolation ACTIVE",
                                evt.Message ?? "Outbound/inbound non-loopback network traffic is blocked.",
                                "Click 'Restore Network' or right-click the tray icon when triage is complete.",
                                restoreBtn,
                                null,
                                isUrgent: true);
                        }
                        else
                        {
                            _trayIcon.Icon = _connectedIcon;
                            _toastSender.ShowToast(
                                "Network Access Restored",
                                evt.Message ?? "Emergency isolation firewall rules have been removed.");
                        }
                        break;

                    case NotificationEventTypes.ServiceHello:
                    case NotificationEventTypes.Heartbeat:
                        _restoreNetworkItem.Enabled = evt.IsNetworkIsolated;
                        break;

                    case NotificationEventTypes.ActionResult:
                        _toastSender.ShowToast(
                            evt.ActionSucceeded ? "VaccinationService — Action Completed" : "VaccinationService — Action Failed",
                            evt.Message ?? "Action finished.",
                            string.IsNullOrWhiteSpace(evt.DumpFilePath) ? null : "Dump saved: " + evt.DumpFilePath);
                        break;

                    case NotificationEventTypes.ProcessInfoResult:
                        ShowProcessInfoWindow(evt);
                        break;

                    case NotificationEventTypes.GoatRespawned:
                        _trayIcon.Icon = _connectedIcon;
                        _statusItem.Text = $"Status: Connected ({evt.ActiveGoatCount} decoys active)";
                        _trayIcon.Text = TrimTooltip($"Vaccination Service: {evt.ActiveGoatCount} decoys active");
                        break;

                    case NotificationEventTypes.ServicePaused:
                        _toastSender.ShowToast(
                            "Vaccination Service — Gaming / Pause Mode",
                            evt.Message ?? "Decoy processes have been paused cleanly.",
                            "Honey-file monitoring remains active. Right-click tray icon to resume.");
                        break;

                    case NotificationEventTypes.ServiceResumed:
                        _toastSender.ShowToast(
                            "Vaccination Service — Protection Resumed",
                            evt.Message ?? $"Protection resumed with {evt.ActiveGoatCount} active decoys.");
                        break;

                    case NotificationEventTypes.ServiceStopping:
                        _trayIcon.Icon = _disconnectedIcon;
                        _statusItem.Text = "Status: Service stopped cleanly";
                        _trayIcon.Text = "Vaccination Service: Stopped";
                        _pauseOneHourItem.Enabled = false;
                        _pauseIndefItem.Enabled = false;
                        _resumeItem.Enabled = false;
                        break;
                }
            });
        }

        private void HandleGoatKilledAlert(NotificationEvent evt)
        {
            string actorName = evt.ActorName ?? "";
            string targetName = evt.TargetName ?? evt.ProcessName ?? "";

            if (_suppressionStore.IsSuppressed(NotificationEventTypes.GoatKilled, actorName, targetName))
                return;

            _trayIcon.Icon = _alertIcon;
            string detail1 = $"Decoy '{evt.ProcessName}' (PID {evt.ProcessId}) was terminated!";
            string detail2 = BuildKillDetailLine(evt);

            var buttons = BuildFourResponseButtons(
                NotificationEventTypes.GoatKilled,
                evt.ActorPid ?? 0,
                actorName,
                evt.ActorPath ?? "",
                targetName);

            string launchArgs = EncodeToastArgs("info", NotificationEventTypes.GoatKilled, evt.ActorPid ?? 0, actorName, evt.ActorPath ?? "", targetName);

            _toastSender.ShowInteractiveToast(
                "Vaccination Alert: Decoy Process Killed",
                detail1,
                detail2,
                buttons,
                launchArgs,
                isUrgent: true);
        }

        private void HandleDecoyPortProbedAlert(NotificationEvent evt)
        {
            string actorName = evt.ActorName ?? "";
            string targetName = evt.TargetName ?? (evt.Port.HasValue ? $"Port {evt.Port.Value}" : "Decoy Port");

            if (_suppressionStore.IsSuppressed(NotificationEventTypes.DecoyPortProbed, actorName, targetName))
                return;

            _trayIcon.Icon = _alertIcon;
            string line1 = evt.Message ?? $"Loopback decoy port {evt.Port} was probed.";
            string line2 = string.IsNullOrWhiteSpace(evt.SuspectedKiller)
                ? "A local process probed a decoy proxy/sandbox port."
                : $"Connecting process: {evt.SuspectedKiller}";

            var buttons = BuildFourResponseButtons(
                NotificationEventTypes.DecoyPortProbed,
                evt.ActorPid ?? 0,
                actorName,
                evt.ActorPath ?? "",
                targetName);

            string launchArgs = EncodeToastArgs("info", NotificationEventTypes.DecoyPortProbed, evt.ActorPid ?? 0, actorName, evt.ActorPath ?? "", targetName);

            _toastSender.ShowInteractiveToast(
                "Vaccination Alert: Decoy Proxy/Sandbox Port Probed",
                line1,
                line2,
                buttons,
                launchArgs,
                isUrgent: true);
        }

        private void HandleDecoyPipeProbedAlert(NotificationEvent evt)
        {
            string actorName = evt.ActorName ?? "";
            string targetName = evt.TargetName ?? (string.IsNullOrWhiteSpace(evt.PipeName) ? "Decoy Pipe" : @"\\.\pipe\" + evt.PipeName);

            if (_suppressionStore.IsSuppressed(NotificationEventTypes.DecoyPipeProbed, actorName, targetName))
                return;

            _trayIcon.Icon = _alertIcon;
            string line1 = evt.Message ?? $"Tripwire decoy pipe '{targetName}' received a connection.";
            string line2 = string.IsNullOrWhiteSpace(evt.SuspectedKiller)
                ? "A local process probed a sandbox-indicator named pipe."
                : $"Connecting process: {evt.SuspectedKiller}";

            var buttons = BuildFourResponseButtons(
                NotificationEventTypes.DecoyPipeProbed,
                evt.ActorPid ?? 0,
                actorName,
                evt.ActorPath ?? "",
                targetName);

            string launchArgs = EncodeToastArgs("info", NotificationEventTypes.DecoyPipeProbed, evt.ActorPid ?? 0, actorName, evt.ActorPath ?? "", targetName);

            _toastSender.ShowInteractiveToast(
                "Vaccination Alert: Decoy Named Pipe Probed",
                line1,
                line2,
                buttons,
                launchArgs,
                isUrgent: true);
        }

        private void HandleHoneyFileTamperedAlert(NotificationEvent evt)
        {
            _trayIcon.Icon = _alertIcon;
            int actorPid = evt.ActorPid ?? 0;
            string actorName = evt.ActorName ?? "";
            string actorPath = evt.ActorPath ?? "";
            string filePath = evt.FilePath ?? "";

            string line1 = evt.Message ?? $"Canary file '{filePath}' was modified or deleted!";
            string line2 = string.IsNullOrWhiteSpace(evt.SuspectedKiller)
                ? "Inspect immediately — possible ransomware activity."
                : $"Suspected process: {evt.SuspectedKiller}";

            var buttons = new List<ToastActionButton>
            {
                new ToastActionButton
                {
                    Content = actorPid > 0 ? "Suspend" : "Info",
                    Arguments = EncodeToastArgs(actorPid > 0 ? "suspend" : "open_folder", NotificationEventTypes.HoneyFileTampered, actorPid, actorName, actorPid > 0 ? actorPath : filePath, filePath),
                    ImageUri = actorPid > 0 ? _actionIcons?.SuspendUri : _actionIcons?.InfoUri
                },
                new ToastActionButton
                {
                    Content = "Isolate Net",
                    Arguments = EncodeToastArgs("isolate", NotificationEventTypes.HoneyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.IsolateUri
                },
                new ToastActionButton
                {
                    Content = "Open Folder",
                    Arguments = EncodeToastArgs("open_folder", NotificationEventTypes.HoneyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.FolderUri
                },
                new ToastActionButton
                {
                    Content = "Shadows",
                    Arguments = EncodeToastArgs("shadows", NotificationEventTypes.HoneyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.ShadowsUri
                }
            };

            string launchArgs = actorPid > 0
                ? EncodeToastArgs("info", NotificationEventTypes.HoneyFileTampered, actorPid, actorName, actorPath, filePath)
                : EncodeToastArgs("open_folder", NotificationEventTypes.HoneyFileTampered, 0, "", "", filePath);

            _toastSender.ShowInteractiveToast(
                "URGENT: Ransomware Honey-File Tampered!",
                line1,
                line2,
                buttons,
                launchArgs,
                isUrgent: true);
        }

        private void HandleDecoyFileTamperedAlert(NotificationEvent evt)
        {
            string actorName = evt.ActorName ?? "";
            string filePath = evt.FilePath ?? evt.TargetName ?? "";

            if (_suppressionStore.IsSuppressed(NotificationEventTypes.DecoyFileTampered, actorName, filePath))
                return;

            _trayIcon.Icon = _alertIcon;
            int actorPid = evt.ActorPid ?? 0;
            string actorPath = evt.ActorPath ?? "";

            string line1 = evt.Message ?? $"Decoy sentinel file '{filePath}' was modified or deleted.";
            string line2 = string.IsNullOrWhiteSpace(evt.SuspectedKiller)
                ? "Possible malware anti-sandbox inspection or cleanup detected."
                : $"Suspected actor: {evt.SuspectedKiller}";

            var buttons = new List<ToastActionButton>
            {
                new ToastActionButton
                {
                    Content = "Restore Decoy",
                    Arguments = EncodeToastArgs("restore_decoy", NotificationEventTypes.DecoyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.RestoreUri
                },
                new ToastActionButton
                {
                    Content = "VT",
                    Arguments = EncodeToastArgs("info", NotificationEventTypes.DecoyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.InfoUri
                },
                new ToastActionButton
                {
                    Content = "Open Logs",
                    Arguments = EncodeToastArgs("open_logs", NotificationEventTypes.DecoyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.LogsUri
                },
                new ToastActionButton
                {
                    Content = "Don't Show",
                    Arguments = EncodeToastArgs("suppress", NotificationEventTypes.DecoyFileTampered, actorPid, actorName, actorPath, filePath),
                    ImageUri = _actionIcons?.SuppressUri
                }
            };

            string launchArgs = EncodeToastArgs("open_logs", NotificationEventTypes.DecoyFileTampered, actorPid, actorName, actorPath, filePath);

            _toastSender.ShowInteractiveToast(
                "Vaccination Alert: Decoy File Tampered",
                line1,
                line2,
                buttons,
                launchArgs,
                isUrgent: true);
        }

        private List<ToastActionButton> BuildFourResponseButtons(
            string eventType,
            int actorPid,
            string actorName,
            string actorPath,
            string targetName)
        {
            return new List<ToastActionButton>
            {
                new ToastActionButton
                {
                    Content = "Suspend",
                    Arguments = EncodeToastArgs("suspend", eventType, actorPid, actorName, actorPath, targetName),
                    ImageUri = _actionIcons?.SuspendUri
                },
                new ToastActionButton
                {
                    Content = "Terminate",
                    Arguments = EncodeToastArgs("terminate", eventType, actorPid, actorName, actorPath, targetName),
                    ImageUri = _actionIcons?.TerminateUri
                },
                new ToastActionButton
                {
                    Content = "Inspect",
                    Arguments = EncodeToastArgs("info", eventType, actorPid, actorName, actorPath, targetName),
                    ImageUri = _actionIcons?.InfoUri
                },
                new ToastActionButton
                {
                    Content = "Don't Show",
                    Arguments = EncodeToastArgs("suppress", eventType, actorPid, actorName, actorPath, targetName),
                    ImageUri = _actionIcons?.SuppressUri
                }
            };
        }

        private void OnToastActivated(string rawArgs)
        {
            PostToUi(() =>
            {
                var parsed = ParseToastArgs(rawArgs);
                parsed.TryGetValue("action", out string action);
                parsed.TryGetValue("eventType", out string eventType);
                parsed.TryGetValue("pid", out string pidStr);
                parsed.TryGetValue("actor", out string actorName);
                parsed.TryGetValue("path", out string actorPath);
                parsed.TryGetValue("target", out string targetName);
                int.TryParse(pidStr, out int actorPid);

                switch ((action ?? "").ToLowerInvariant())
                {
                    case "suspend":
                        if (actorPid <= 0)
                        {
                            _toastSender.ShowToast(
                                "Cannot Suspend Process",
                                "Offending process PID was not captured for this alert.",
                                "Ensure VaccinationService is running as LocalSystem with ETW or Sysmon enabled.");
                            return;
                        }
                        SendSuspendAndDump(actorPid);
                        break;

                    case "terminate":
                        if (actorPid <= 0)
                        {
                            _toastSender.ShowToast(
                                "Cannot Terminate Process",
                                "Offending process PID was not captured for this alert.",
                                "Ensure VaccinationService is running as LocalSystem with ETW or Sysmon enabled.");
                            return;
                        }
                        SendTerminateProcess(actorPid);
                        break;

                    case "info":
                        if (actorPid <= 0 && string.IsNullOrWhiteSpace(actorPath))
                        {
                            _toastSender.ShowToast(
                                "Process Info Unavailable",
                                "Offending process PID/path was not captured for this alert.",
                                "Ensure VaccinationService is running as LocalSystem with ETW or Sysmon enabled.");
                            return;
                        }
                        string reqId = Guid.NewGuid().ToString("N");
                        _openVtOnInfoRequestIds.Add(reqId);
                        bool sent = _pipeClient.SendCommand(new IpcCommand
                        {
                            Command = IpcCommandTypes.InspectProcess,
                            TargetPid = actorPid,
                            TargetImagePath = actorPath,
                            RequestId = reqId
                        });
                        if (!sent)
                        {
                            _openVtOnInfoRequestIds.Remove(reqId);
                            _toastSender.ShowToast("Service Disconnected", "Cannot inspect process while disconnected from VaccinationService.");
                        }
                        break;

                    case "suppress":
                        _suppressionStore.AddRule(eventType, actorName, targetName);
                        string actorDisplay = string.IsNullOrWhiteSpace(actorName) ? "(any actor)" : actorName;
                        _toastSender.ShowToast(
                            "Notification Suppressed",
                            $"Future '{eventType}' alerts from '{actorDisplay}' targeting '{targetName}' will not show.",
                            "Right-click tray icon -> 'Manage Suppression Rules...' to revert.");
                        break;

                    case "isolate":
                        _pipeClient.SendCommand(new IpcCommand
                        {
                            Command = IpcCommandTypes.IsolateNetwork,
                            RequestId = Guid.NewGuid().ToString("N")
                        });
                        break;

                    case "restore_net":
                        _pipeClient.SendCommand(new IpcCommand
                        {
                            Command = IpcCommandTypes.RestoreNetwork,
                            RequestId = Guid.NewGuid().ToString("N")
                        });
                        break;

                    case "open_folder":
                        try
                        {
                            string dir = !string.IsNullOrWhiteSpace(targetName) && File.Exists(targetName)
                                ? Path.GetDirectoryName(targetName)
                                : (!string.IsNullOrWhiteSpace(targetName) ? Path.GetDirectoryName(targetName) : VaccinePaths.DefaultLogsPath);
                            if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                                Process.Start("explorer.exe", dir);
                        }
                        catch { }

                        if (actorPid > 0)
                        {
                            string infoReq = Guid.NewGuid().ToString("N");
                            _openVtOnInfoRequestIds.Add(infoReq);
                            _pipeClient.SendCommand(new IpcCommand
                            {
                                Command = IpcCommandTypes.InspectProcess,
                                TargetPid = actorPid,
                                TargetImagePath = actorPath,
                                RequestId = infoReq
                            });
                        }
                        break;

                    case "shadows":
                        try
                        {
                            Process.Start(new ProcessStartInfo
                            {
                                FileName = "cmd.exe",
                                Arguments = "/k echo === Windows Volume Shadow Copies & Recovery === && vssadmin list shadows && echo. && echo Tip: Run 'Start-MpScan -ScanType QuickScan' in PowerShell for Defender.",
                                Verb = "runas",
                                UseShellExecute = true
                            });
                        }
                        catch { }
                        break;

                    case "restore_decoy":
                        _pipeClient.SendCommand(new IpcCommand
                        {
                            Command = IpcCommandTypes.RestoreDecoyFile,
                            TargetImagePath = targetName,
                            RequestId = Guid.NewGuid().ToString("N")
                        });
                        break;

                    case "restart_service":
                        try
                        {
                            Process.Start(new ProcessStartInfo
                            {
                                FileName = "powershell.exe",
                                Arguments = "-NoProfile -Command \"Start-Service -Name 'VaccinationService'\"",
                                Verb = "runas",
                                UseShellExecute = true
                            });
                        }
                        catch { }
                        break;

                    case "event_viewer":
                        try
                        {
                            Process.Start(new ProcessStartInfo("eventvwr.msc") { UseShellExecute = true });
                        }
                        catch { }
                        break;

                    case "open_logs":
                        OnOpenLogsFolder(this, EventArgs.Empty);
                        break;
                }
            });
        }

        private void ShowProcessInfoWindow(NotificationEvent evt)
        {
            if (evt?.ProcessInfo == null) return;

            bool shouldOpenVt = !string.IsNullOrWhiteSpace(evt.RequestId) && _openVtOnInfoRequestIds.Remove(evt.RequestId);
            if (shouldOpenVt && !string.IsNullOrWhiteSpace(evt.ProcessInfo.Sha256))
            {
                ProcessInfoForm.OpenVirusTotal(evt.ProcessInfo.Sha256);
            }

            var form = new ProcessInfoForm(
                evt.ProcessInfo,
                pid => SendSuspendAndDump(pid),
                pid => SendTerminateProcess(pid));
            form.Show();
            form.BringToFront();
            form.Activate();
        }

        private void SendSuspendAndDump(int pid)
        {
            bool sent = _pipeClient.SendCommand(new IpcCommand
            {
                Command = IpcCommandTypes.SuspendAndDump,
                TargetPid = pid,
                RequestId = Guid.NewGuid().ToString("N")
            });
            if (!sent)
            {
                _toastSender.ShowToast("Service Disconnected", "Cannot suspend process while disconnected from VaccinationService.");
            }
        }

        private void SendTerminateProcess(int pid)
        {
            bool sent = _pipeClient.SendCommand(new IpcCommand
            {
                Command = IpcCommandTypes.TerminateProcess,
                TargetPid = pid,
                RequestId = Guid.NewGuid().ToString("N")
            });
            if (!sent)
            {
                _toastSender.ShowToast("Service Disconnected", "Cannot terminate process while disconnected from VaccinationService.");
            }
        }

        private static string EncodeToastArgs(string action, string eventType, int pid, string actor, string path, string target)
        {
            return $"action={Uri.EscapeDataString(action ?? "")}" +
                   $"&eventType={Uri.EscapeDataString(eventType ?? "")}" +
                   $"&pid={pid}" +
                   $"&actor={Uri.EscapeDataString(actor ?? "")}" +
                   $"&path={Uri.EscapeDataString(path ?? "")}" +
                   $"&target={Uri.EscapeDataString(target ?? "")}";
        }

        private static Dictionary<string, string> ParseToastArgs(string raw)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(raw)) return dict;
            foreach (string part in raw.Split('&'))
            {
                int eq = part.IndexOf('=');
                if (eq > 0)
                {
                    string k = Uri.UnescapeDataString(part.Substring(0, eq));
                    string v = Uri.UnescapeDataString(part.Substring(eq + 1));
                    dict[k] = v;
                }
            }
            return dict;
        }

        private void OnServiceDisconnectedUnexpectedly()
        {
            PostToUi(() =>
            {
                _trayIcon.Icon = _alertIcon;
                _statusItem.Text = "Status: SERVICE LOST UNEXPECTEDLY!";
                _trayIcon.Text = "Vaccination Service: Unexpected Disconnect!";

                var buttons = new List<ToastActionButton>
                {
                    new ToastActionButton
                    {
                        Content = "Restart Service",
                        Arguments = EncodeToastArgs("restart_service", "ServiceDisconnected", 0, "", "", ""),
                        ImageUri = _actionIcons?.RestartUri
                    },
                    new ToastActionButton
                    {
                        Content = "Event Viewer",
                        Arguments = EncodeToastArgs("event_viewer", "ServiceDisconnected", 0, "", "", ""),
                        ImageUri = _actionIcons?.InfoUri
                    },
                    new ToastActionButton
                    {
                        Content = "Open Logs",
                        Arguments = EncodeToastArgs("open_logs", "ServiceDisconnected", 0, "", "", ""),
                        ImageUri = _actionIcons?.LogsUri
                    }
                };

                _toastSender.ShowInteractiveToast(
                    "Vaccination Alert: Service Stopped Unexpectedly",
                    "Lost connection to VaccinationService without a clean shutdown notice.",
                    "Check Event Viewer or logs — malware may have terminated the service.",
                    buttons,
                    EncodeToastArgs("open_logs", "ServiceDisconnected", 0, "", "", ""),
                    isUrgent: true);
            });
        }

        private void OnRestoreNetwork(object sender, EventArgs e)
        {
            _pipeClient.SendCommand(new IpcCommand
            {
                Command = IpcCommandTypes.RestoreNetwork,
                RequestId = Guid.NewGuid().ToString("N")
            });
        }

        private void OnPauseOneHour(object sender, EventArgs e)
        {
            _pipeClient.SendCommand(new IpcCommand { Command = IpcCommandTypes.Pause, DurationMinutes = 60 });
        }

        private void OnPauseIndefinitely(object sender, EventArgs e)
        {
            _pipeClient.SendCommand(new IpcCommand { Command = IpcCommandTypes.Pause, DurationMinutes = 0 });
        }

        private void OnResumeProtection(object sender, EventArgs e)
        {
            _pipeClient.SendCommand(new IpcCommand { Command = IpcCommandTypes.Resume });
        }

        private static string FormatLocalResumeTime(string isoUtc)
        {
            if (string.IsNullOrWhiteSpace(isoUtc)) return null;
            if (DateTime.TryParse(isoUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime utc))
            {
                return utc.ToLocalTime().ToString("HH:mm");
            }
            return null;
        }

        private static string BuildKillDetailLine(NotificationEvent evt)
        {
            string killer = string.IsNullOrWhiteSpace(evt.SuspectedKiller)
                ? ""
                : $"Killer: {evt.SuspectedKiller}. ";
            string exitInfo = evt.ExitCode.HasValue ? $"ExitCode: {evt.ExitCode.Value}. " : "";
            string respawn = evt.Respawned ? "Respawning decoy..." : "Auto-respawn disabled.";
            return (killer + exitInfo + respawn).Trim();
        }

        private void OnSendTestToast(object sender, EventArgs e)
        {
            // Demonstrate all 4 interactive buttons + icons using the current notifier process for safe Info testing
            int selfPid = Process.GetCurrentProcess().Id;
            string selfPath = System.Reflection.Assembly.GetExecutingAssembly().Location;
            var buttons = BuildFourResponseButtons(
                NotificationEventTypes.GoatKilled,
                selfPid,
                "VaccinationNotifier.exe",
                selfPath,
                "TestDecoy.exe");

            _toastSender.ShowInteractiveToast(
                "Vaccination Service — Interactive Test Alert",
                "All 4 response buttons (Suspend, Terminate, VT, Don't Show) are active.",
                "Click 'VT' to test the forensic investigation window & VirusTotal lookup.",
                buttons,
                EncodeToastArgs("info", NotificationEventTypes.GoatKilled, selfPid, "VaccinationNotifier.exe", selfPath, "TestDecoy.exe"));
        }

        private void OnManageSuppressions(object sender, EventArgs e)
        {
            using (var dlg = new SuppressionRulesForm(_suppressionStore))
            {
                dlg.ShowDialog();
            }
        }

        private void OnOpenDumpsFolder(object sender, EventArgs e)
        {
            try
            {
                string dumpsDir = VaccinePaths.DefaultDumpsPath;
                if (!Directory.Exists(dumpsDir))
                    Directory.CreateDirectory(dumpsDir);
                Process.Start("explorer.exe", dumpsDir);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not open dumps folder: {ex.Message}", VaccinePaths.ServiceDisplayName);
            }
        }

        private void OnOpenLogsFolder(object sender, EventArgs e)
        {
            try
            {
                string logsDir = VaccinePaths.DefaultLogsPath;
                if (!Directory.Exists(logsDir))
                    Directory.CreateDirectory(logsDir);
                Process.Start("explorer.exe", logsDir);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not open logs folder: {ex.Message}", VaccinePaths.ServiceDisplayName);
            }
        }

        private void OnOpenConfig(object sender, EventArgs e)
        {
            try
            {
                string cfgPath = VaccinePaths.DefaultConfigPath;
                if (!File.Exists(cfgPath))
                {
                    VaccineConfig.LoadOrCreate(cfgPath);
                }
                Process.Start(new ProcessStartInfo(cfgPath) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not open config: {ex.Message}", VaccinePaths.ServiceDisplayName);
            }
        }

        private void OnToggleAutostart(object sender, EventArgs e)
        {
            try
            {
                if (AutostartManager.IsEnabled())
                {
                    AutostartManager.Disable();
                    _autostartItem.Checked = false;
                }
                else
                {
                    AutostartManager.Enable();
                    _autostartItem.Checked = true;
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Failed to update startup setting: {ex.Message}", VaccinePaths.ServiceDisplayName);
            }
        }

        private void OnExit(object sender, EventArgs e)
        {
            _trayIcon.Visible = false;
            _pipeClient.Dispose();
            _trayIcon.Dispose();
            _connectedIcon.Dispose();
            _pausedIcon.Dispose();
            _disconnectedIcon.Dispose();
            _alertIcon.Dispose();
            ExitThread();
        }

        private void PostToUi(Action action)
        {
            try { _uiContext.Post(_ => action(), null); }
            catch { }
        }

        private static string TrimTooltip(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            return text.Length <= 63 ? text : text.Substring(0, 60) + "...";
        }

        private static Icon CreateShieldIcon(Color fillColor)
        {
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                Point[] shield =
                {
                    new Point(16, 2),
                    new Point(28, 7),
                    new Point(26, 20),
                    new Point(16, 30),
                    new Point(6, 20),
                    new Point(4, 7)
                };

                using (var brush = new SolidBrush(fillColor))
                using (var pen = new Pen(Color.White, 2f))
                {
                    g.FillPolygon(brush, shield);
                    g.DrawPolygon(pen, shield);
                }

                using (var crossBrush = new SolidBrush(Color.White))
                {
                    g.FillRectangle(crossBrush, 14, 10, 4, 12);
                    g.FillRectangle(crossBrush, 10, 14, 12, 4);
                }

                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (var temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    if (hIcon != IntPtr.Zero) DestroyIcon(hIcon);
                }
            }
        }

        [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);
    }
}
