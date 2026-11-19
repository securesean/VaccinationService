using System;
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
        private readonly NotificationPipeClient _pipeClient;
        private readonly ToolStripMenuItem _statusItem;
        private readonly ToolStripMenuItem _autostartItem;
        private readonly Icon _connectedIcon;
        private readonly Icon _disconnectedIcon;
        private readonly Icon _alertIcon;
        private readonly SynchronizationContext _uiContext;

        public TrayApplicationContext(string pipeName)
        {
            _uiContext = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();

            _connectedIcon = CreateShieldIcon(Color.FromArgb(34, 139, 34));
            _disconnectedIcon = CreateShieldIcon(Color.FromArgb(204, 132, 0));
            _alertIcon = CreateShieldIcon(Color.FromArgb(200, 35, 51));

            _statusItem = new ToolStripMenuItem("Status: Waiting for Vaccination Service...") { Enabled = false };
            _autostartItem = new ToolStripMenuItem("Start with Windows", null, OnToggleAutostart)
            {
                Checked = AutostartManager.IsEnabled()
            };

            var menu = new ContextMenuStrip();
            menu.Items.Add(_statusItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Send Test Toast Notification", null, OnSendTestToast);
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

            _pipeClient = new NotificationPipeClient(pipeName);
            _pipeClient.ConnectionStateChanged += OnConnectionStateChanged;
            _pipeClient.EventReceived += OnNotificationEventReceived;
            _pipeClient.ServiceDisconnectedUnexpectedly += OnServiceDisconnectedUnexpectedly;
            _pipeClient.Start();
        }

        private void OnConnectionStateChanged(bool connected, int activeCount)
        {
            PostToUi(() =>
            {
                if (connected)
                {
                    _trayIcon.Icon = _connectedIcon;
                    string statusText = activeCount > 0
                        ? $"Connected ({activeCount} decoys active)"
                        : "Connected";
                    _statusItem.Text = "Status: " + statusText;
                    _trayIcon.Text = TrimTooltip("Vaccination Service: " + statusText);
                }
                else
                {
                    _trayIcon.Icon = _disconnectedIcon;
                    _statusItem.Text = "Status: Disconnected (reconnecting...)";
                    _trayIcon.Text = "Vaccination Service: Disconnected";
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
                        _trayIcon.Icon = _alertIcon;
                        string detail1 = $"Decoy '{evt.ProcessName}' (PID {evt.ProcessId}) was terminated!";
                        string detail2 = BuildKillDetailLine(evt);
                        _toastSender.ShowToast("Vaccination Alert: Decoy Process Killed", detail1, detail2, isUrgent: true);
                        break;

                    case NotificationEventTypes.DecoyFileTampered:
                        _trayIcon.Icon = _alertIcon;
                        _toastSender.ShowToast(
                            "Vaccination Alert: Decoy File Tampered",
                            evt.Message ?? $"Decoy file '{evt.FilePath}' was modified or deleted.",
                            "Possible malware anti-sandbox inspection or cleanup detected.",
                            isUrgent: true);
                        break;

                    case NotificationEventTypes.GoatRespawned:
                        _trayIcon.Icon = _connectedIcon;
                        _statusItem.Text = $"Status: Connected ({evt.ActiveGoatCount} decoys active)";
                        _trayIcon.Text = TrimTooltip($"Vaccination Service: {evt.ActiveGoatCount} decoys active");
                        break;

                    case NotificationEventTypes.ServiceStopping:
                        _trayIcon.Icon = _disconnectedIcon;
                        _statusItem.Text = "Status: Service stopped cleanly";
                        _trayIcon.Text = "Vaccination Service: Stopped";
                        break;
                }
            });
        }

        private void OnServiceDisconnectedUnexpectedly()
        {
            PostToUi(() =>
            {
                _trayIcon.Icon = _alertIcon;
                _statusItem.Text = "Status: SERVICE LOST UNEXPECTEDLY!";
                _trayIcon.Text = "Vaccination Service: Unexpected Disconnect!";
                _toastSender.ShowToast(
                    "Vaccination Alert: Service Stopped Unexpectedly",
                    "Lost connection to VaccinationService without a clean shutdown notice.",
                    "Check Windows Services or logs — malware may have terminated the service.",
                    isUrgent: true);
            });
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
            _toastSender.ShowToast(
                "Vaccination Service — Test Alert",
                "Windows Toast notifications are active and connected to your desktop session.",
                "You will be alerted immediately if any decoy process or the service is killed.");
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
            _disconnectedIcon.Dispose();
            _alertIcon.Dispose();
            ExitThread();
        }

        private void PostToUi(Action action)
        {
            try
            {
                _uiContext.Post(_ => action(), null);
            }
            catch { }
        }

        private static string TrimTooltip(string text)
        {
            // NotifyIcon.Text has a 63-character limit in .NET Framework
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

                // Draw a small white "+" medical/vaccine cross inside the shield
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
                    NativeDestroyIcon(hIcon);
                }
            }
        }

        [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        private static void NativeDestroyIcon(IntPtr hIcon)
        {
            if (hIcon != IntPtr.Zero) DestroyIcon(hIcon);
        }
    }
}
