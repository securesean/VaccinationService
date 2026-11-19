using System;
using System.Security;
using System.Windows.Forms;
using Microsoft.Win32;
using VaccinationCommon;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace VaccinationNotifier
{
    /// <summary>
    /// Displays native Windows 10/11 Toast Notifications via WinRT ToastNotificationManager,
    /// automatically registering an HKCU AppUserModelId (no admin required), with graceful
    /// fallback to a system tray balloon tip if WinRT toasts are unavailable.
    /// </summary>
    internal sealed class ToastSender
    {
        private readonly NotifyIcon _fallbackTrayIcon;
        private bool _aumidRegistered;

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
            catch
            {
                // Best effort
            }
        }

        public bool ShowToast(string title, string bodyLine1, string bodyLine2 = null, bool isUrgent = false)
        {
            EnsureAppUserModelIdRegistered();

            try
            {
                string scenarioAttr = isUrgent ? " scenario=\"reminder\"" : "";
                string escapedTitle = SecurityElement.Escape(title ?? VaccinePaths.ServiceDisplayName);
                string escapedLine1 = SecurityElement.Escape(bodyLine1 ?? "");
                string line2Xml = string.IsNullOrWhiteSpace(bodyLine2)
                    ? ""
                    : $"<text>{SecurityElement.Escape(bodyLine2)}</text>";

                string toastXmlString =
                    $"<toast{scenarioAttr}>" +
                    "<visual>" +
                    "<binding template=\"ToastGeneric\">" +
                    $"<text>{escapedTitle}</text>" +
                    $"<text>{escapedLine1}</text>" +
                    line2Xml +
                    "</binding>" +
                    "</visual>" +
                    "<audio src=\"ms-winsoundevent:Notification.Default\" />" +
                    "</toast>";

                var xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(toastXmlString);

                var toast = new ToastNotification(xmlDoc)
                {
                    Tag = "vac_" + (Environment.TickCount & 0xFFFF),
                    Group = "VaccinationAlerts"
                };

                ToastNotificationManager
                    .CreateToastNotifier(VaccinePaths.NotifierAppId)
                    .Show(toast);

                return true;
            }
            catch
            {
                // Fallback to WinForms NotifyIcon balloon tip if WinRT Toast fails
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
    }
}
