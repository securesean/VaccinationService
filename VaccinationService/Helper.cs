using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using VaccinationCommon;

namespace VaccinationService
{
    internal static class Helper
    {
        private static readonly object _logLock = new object();
        private static string _logDirectory = VaccinePaths.DefaultLogsPath;

        public static string LogDirectory
        {
            get { return _logDirectory; }
            set
            {
                if (!string.IsNullOrWhiteSpace(value))
                {
                    _logDirectory = value;
                }
            }
        }

        internal static void WriteToLog(string message, string level = "INFO")
        {
            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff");
            int pid = Process.GetCurrentProcess().Id;
            string line = $"[{timestamp}] [{level}] [PID:{pid}] {message}";

            if (Environment.UserInteractive)
            {
                try
                {
                    Console.WriteLine(line);
                }
                catch
                {
                    // Console may not be attached
                }
            }

            lock (_logLock)
            {
                try
                {
                    if (!Directory.Exists(_logDirectory))
                    {
                        Directory.CreateDirectory(_logDirectory);
                    }

                    string fileName = $"ServiceLog_{DateTime.Now:yyyy-MM-dd}.txt";
                    string filePath = Path.Combine(_logDirectory, fileName);

                    for (int attempt = 0; attempt < 5; attempt++)
                    {
                        try
                        {
                            using (var sw = new StreamWriter(filePath, append: true))
                            {
                                sw.WriteLine(line);
                            }
                            return;
                        }
                        catch (IOException) when (attempt < 4)
                        {
                            Thread.Sleep(25);
                        }
                    }
                }
                catch
                {
                    // Avoid crashing service due to transient logging failure
                }
            }
        }
    }
}
