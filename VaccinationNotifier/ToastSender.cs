using System;
using System.Collections.Generic;
using System.Security;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;
using VaccinationCommon;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace VaccinationNotifier
{
    public sealed class ToastActionButton
    {
        public string Content { get; set; }
        public string Arguments { get; set; }
        public string ImageUri { get; set; }
    }

    /// <summary>
    /// Displays native Windows 10/11 Toast Notifications via WinRT ToastNotificationManager,
    /// supporting up to 5 interactive action buttons with icons and in-process Activated callbacks.
    /// </summary>
    public sealed class ToastSender
    {
        private readonly NotifyIcon _fallbackTrayIcon;
        private readonly object _activeToastsLock = new object();
        private readonly Queue<ToastNotification> _activeToasts = new Queue<ToastNotification>();
        private bool _aumidRegistered;

        public event Action<string> ToastActivated;

        public ToastSender(NotifyIcon fallbackTrayIcon = null)
        {
            _fallbackTrayIcon = fallbackTrayIcon;
            EnsureAppUserModelIdRegistered();
        }

        public void EnsureAppUserModelIdRegistered()
        {
            if (_aumidRegistered) return;
            try
            {
                string keyPath = $@"Software\Classes\AppUserModelId\{VaccinePaths.NotifierAppId}";
                using (var key = Registry.CurrentUser.CreateSubKey(keyPath))
                {
                    if (key != null)
                    {
                        key.SetValue("DisplayName", VaccinePaths.ServiceDisplayName, RegistryValueKind.String);
                        key.SetValue("ShowInSettings", 1, RegistryValueKind.DWord);
                    }
                }
                _aumidRegistered = true;
            }
            catch { }
        }

        public bool ShowToast(string title, string bodyLine1, string bodyLine2 = null, bool isUrgent = false)
        {
            return ShowInteractiveToast(title, bodyLine1, bodyLine2, null, null, isUrgent);
        }

        public bool ShowInteractiveToast(
            string title,
            string bodyLine1,
            string bodyLine2,
            IList<ToastActionButton> actions,
            string launchArgs = null,
            bool isUrgent = false)
        {
            EnsureAppUserModelIdRegistered();

            try
            {
                string toastXmlString = BuildToastXml(title, bodyLine1, bodyLine2, actions, launchArgs, isUrgent);

                var xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(toastXmlString);

                var toast = new ToastNotification(xmlDoc)
                {
                    Tag = "vac_" + (Environment.TickCount & 0xFFFF),
                    Group = "VaccinationAlerts"
                };

                toast.Activated += OnWinRtToastActivated;

                // Keep recent ToastNotification instances rooted so GC doesn't collect event handlers
                lock (_activeToastsLock)
                {
                    _activeToasts.Enqueue(toast);
                    while (_activeToasts.Count > 32)
                    {
                        var old = _activeToasts.Dequeue();
                        try { old.Activated -= OnWinRtToastActivated; } catch { }
                    }
                }

                ToastNotificationManager
                    .CreateToastNotifier(VaccinePaths.NotifierAppId)
                    .Show(toast);

                return true;
            }
            catch
            {
                if (_fallbackTrayIcon != null)
                {
                    try
                    {
                        string text = string.IsNullOrWhiteSpace(bodyLine2)
                            ? bodyLine1
                            : bodyLine1 + Environment.NewLine + bodyLine2;
                        _fallbackTrayIcon.ShowBalloonTip(
                            8000,
                            title ?? VaccinePaths.ServiceDisplayName,
                            text ?? "",
                            isUrgent ? ToolTipIcon.Warning : ToolTipIcon.Info);
                    }
                    catch { }
                }
                return false;
            }
        }

        public static string BuildToastXml(
            string title,
            string bodyLine1,
            string bodyLine2,
            IList<ToastActionButton> actions,
            string launchArgs,
            bool isUrgent)
        {
            var sb = new StringBuilder();
            sb.Append("<toast");
            if (isUrgent) sb.Append(" scenario=\"reminder\"");
            if (!string.IsNullOrWhiteSpace(launchArgs))
            {
                sb.Append(" launch=\"").Append(SecurityElement.Escape(launchArgs)).Append('"');
            }
            sb.Append('>');

            sb.Append("<visual><binding template=\"ToastGeneric\">");
            sb.Append("<text>").Append(SecurityElement.Escape(title ?? VaccinePaths.ServiceDisplayName)).Append("</text>");
            sb.Append("<text>").Append(SecurityElement.Escape(bodyLine1 ?? "")).Append("</text>");
            if (!string.IsNullOrWhiteSpace(bodyLine2))
            {
                sb.Append("<text>").Append(SecurityElement.Escape(bodyLine2)).Append("</text>");
            }
            sb.Append("</binding></visual>");

            if (actions != null && actions.Count > 0)
            {
                sb.Append("<actions>");
                foreach (var btn in actions)
                {
                    if (btn == null || string.IsNullOrWhiteSpace(btn.Content)) continue;
                    sb.Append("<action content=\"").Append(SecurityElement.Escape(btn.Content)).Append('"');
                    sb.Append(" arguments=\"").Append(SecurityElement.Escape(btn.Arguments ?? "")).Append('"');
                    if (!string.IsNullOrWhiteSpace(btn.ImageUri))
                    {
                        sb.Append(" imageUri=\"").Append(SecurityElement.Escape(btn.ImageUri)).Append('"');
                    }
                    sb.Append(" activationType=\"foreground\" />");
                }
                sb.Append("</actions>");
            }

            sb.Append("<audio src=\"ms-winsoundevent:Notification.Default\" />");
            sb.Append("</toast>");
            return sb.ToString();
        }

        private void OnWinRtToastActivated(ToastNotification sender, object argsObj)
        {
            try
            {
                string arguments = null;
                if (argsObj is ToastActivatedEventArgs activatedArgs)
                {
                    arguments = activatedArgs.Arguments;
                }
                if (!string.IsNullOrWhiteSpace(arguments))
                {
                    ToastActivated?.Invoke(arguments);
                }
            }
            catch { }
        }
    }
}
