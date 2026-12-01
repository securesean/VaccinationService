using System;
using System.ServiceProcess;
using System.Threading;
using VaccinationCommon;

namespace VaccinationService
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            ServiceCliAction action;
            try
            {
                action = ServiceInstallManager.ParseAction(args);
            }
            catch (ArgumentException ex)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                PrintUsage();
                return 1;
            }

            if (action == ServiceCliAction.Help)
            {
                PrintUsage();
                return 0;
            }

            if (action == ServiceCliAction.Install)
            {
                try
                {
                    bool skipRussian = ServiceInstallManager.HasFlag(args, "-SkipRussianKeyboard", "--skip-russian-keyboard");
                    ServiceInstallManager.Install(enableRussianKeyboard: !skipRussian);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Install failed: {ex.Message}");
                    return 1;
                }
            }

            if (action == ServiceCliAction.Uninstall)
            {
                try
                {
                    ServiceInstallManager.Uninstall();
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Uninstall failed: {ex.Message}");
                    return 1;
                }
            }

            bool runAsConsole = Environment.UserInteractive || action == ServiceCliAction.RunConsole;

            if (runAsConsole)
            {
                RunInteractive(args);
            }
            else
            {
                ServiceBase[] servicesToRun =
                {
                    new VaccineController()
                };
                ServiceBase.Run(servicesToRun);
            }

            return 0;
        }

        private static void PrintUsage()
        {
            Console.WriteLine("VaccinationService — Malware Deterrence & Canary Alerting Service");
            Console.WriteLine("Usage:");
            Console.WriteLine($"  VaccinationService.exe -Install        Copy binaries to '{VaccinePaths.InstallDirectory}' and install Windows service");
            Console.WriteLine($"  VaccinationService.exe -Uninstall      Stop/remove Windows service and delete files from '{VaccinePaths.InstallDirectory}'");
            Console.WriteLine("  VaccinationService.exe --console       Run interactively in the console");
            Console.WriteLine("  VaccinationService.exe --config <path> Use an alternate vaccines.json path");
            Console.WriteLine("  VaccinationService.exe --help          Show this help message");
        }

        private static void RunInteractive(string[] args)
        {
            Console.WriteLine("=== VaccinationService (Interactive Console Mode) ===");
            Console.WriteLine("Press Ctrl+C to stop cleanly and remove decoy processes/files.");

            var controller = new VaccineController();
            var exitEvent = new ManualResetEventSlim(false);

            Console.CancelKeyPress += (sender, e) =>
            {
                e.Cancel = true;
                exitEvent.Set();
            };

            try
            {
                controller.RealStart(args);
                exitEvent.Wait();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Fatal error: {ex}");
            }
            finally
            {
                controller.CleanUp();
                controller.Dispose();
                exitEvent.Dispose();
            }
        }
    }
}
