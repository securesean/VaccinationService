using System;
using System.IO;

namespace VaccinationCommon
{
    public static class VaccinePaths
    {
        public const string ServiceName = "VaccinationService";
        public const string ServiceDisplayName = "Vaccination Service";
        public const string PipeName = "VaccinationServicePipe";
        public const string NotifierAppId = "VaccinationService.Notifier";
        public const string GoatTemplateFileName = "GoatExe.exe";
        public const string ConfigFileName = "vaccines.json";

        // Environment variables passed to GoatExe on startup (cleared by GoatExe immediately after reading)
        public const string EnvWindowTitle = "VAC_WINDOW_TITLE";
        public const string EnvWindowClass = "VAC_WINDOW_CLASS";
        public const string EnvProcessLabel = "VAC_PROCESS_LABEL";
        public const string EnvShutdownEvent = "VAC_SHUTDOWN_EVENT";

        public static string DataRoot
        {
            get
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (string.IsNullOrEmpty(programData))
                {
                    programData = Environment.GetEnvironmentVariable("PROGRAMDATA") ?? @"C:\ProgramData";
                }
                return Path.Combine(programData, "VaccinationService");
            }
        }

        public static string DefaultBinariesPath => Path.Combine(DataRoot, "Binaries");
        public static string DefaultLogsPath => Path.Combine(DataRoot, "Logs");
        public static string DefaultConfigPath => Path.Combine(DataRoot, ConfigFileName);
    }
}
