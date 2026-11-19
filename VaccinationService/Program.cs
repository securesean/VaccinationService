using System;
using System.ServiceProcess;
using System.Threading;

namespace VaccinationService
{
    internal static class Program
    {
        private static void Main(string[] args)
        {
            bool runAsConsole = Environment.UserInteractive;
            if (args != null)
            {
                foreach (string arg in args)
                {
                    if (string.Equals(arg, "--console", StringComparison.OrdinalIgnoreCase))
                    {
                        runAsConsole = true;
                    }
                }
            }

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
