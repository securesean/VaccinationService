using System;
using System.Threading;
using System.Windows.Forms;
using VaccinationCommon;

namespace VaccinationNotifier
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            string pipeName = VaccinePaths.PipeName;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string arg = args[i];
                    if (string.Equals(arg, "--test-toast", StringComparison.OrdinalIgnoreCase))
                    {
                        var sender = new ToastSender();
                        bool ok = sender.ShowToast(
                            "Vaccination Service — Test Alert",
                            "Native Windows Toast notification succeeded.",
                            "AppUserModelId: " + VaccinePaths.NotifierAppId);
                        Thread.Sleep(500);
                        return ok ? 0 : 1;
                    }
                    if (string.Equals(arg, "--install-autostart", StringComparison.OrdinalIgnoreCase))
                    {
                        AutostartManager.Enable();
                        return 0;
                    }
                    if (string.Equals(arg, "--uninstall-autostart", StringComparison.OrdinalIgnoreCase))
                    {
                        AutostartManager.Disable();
                        return 0;
                    }
                    if (string.Equals(arg, "--pipe", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        pipeName = args[++i];
                    }
                }
            }

            bool createdNew;
            using (var mutex = new Mutex(true, @"Local\VaccinationNotifier_" + pipeName, out createdNew))
            {
                if (!createdNew)
                {
                    return 0; // Already running for this user session
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new TrayApplicationContext(pipeName));
            }

            return 0;
        }
    }
}
