using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace VaccinationCommon
{
    [DataContract]
    public class GoatProfile
    {
        [DataMember(Order = 1)]
        public string ExecutableName { get; set; }

        [DataMember(Order = 2)]
        public bool Enabled { get; set; } = true;

        [DataMember(Order = 3)]
        public string WindowTitle { get; set; }

        [DataMember(Order = 4)]
        public string WindowClass { get; set; }

        [DataMember(Order = 5)]
        public string FileDescription { get; set; }

        [DataMember(Order = 6)]
        public string ProductName { get; set; }

        [DataMember(Order = 7)]
        public string CompanyName { get; set; }

        [DataMember(Order = 8)]
        public string FileVersion { get; set; }

        [DataMember(Order = 9)]
        public string ProductVersion { get; set; }

        [DataMember(Order = 10)]
        public string OriginalFilename { get; set; }

        [DataMember(Order = 11)]
        public string InternalName { get; set; }

        [DataMember(Order = 12)]
        public string LegalCopyright { get; set; }
    }

    [DataContract]
    public class VaccineConfig
    {
        [DataMember(Order = 1)]
        public string BinariesDirectory { get; set; }

        [DataMember(Order = 2)]
        public string LogsDirectory { get; set; }

        [DataMember(Order = 3)]
        public bool LaunchInUserSession { get; set; } = true;

        [DataMember(Order = 4)]
        public bool AutoRespawnKilledGoats { get; set; } = true;

        [DataMember(Order = 5)]
        public int RespawnDelayMs { get; set; } = 2000;

        [DataMember(Order = 6)]
        public int HealthCheckIntervalMs { get; set; } = 15000;

        [DataMember(Order = 7)]
        public int AlertCooldownSeconds { get; set; } = 10;

        [DataMember(Order = 8)]
        public bool EnableDecoyFiles { get; set; } = true;

        [DataMember(Order = 9)]
        public List<string> DecoyFiles { get; set; } = new List<string>();

        [DataMember(Order = 10)]
        public List<GoatProfile> Goats { get; set; } = new List<GoatProfile>();

        public static VaccineConfig CreateDefault()
        {
            return new VaccineConfig
            {
                BinariesDirectory = VaccinePaths.DefaultBinariesPath,
                LogsDirectory = VaccinePaths.DefaultLogsPath,
                LaunchInUserSession = true,
                AutoRespawnKilledGoats = true,
                RespawnDelayMs = 2000,
                HealthCheckIntervalMs = 15000,
                AlertCooldownSeconds = 10,
                EnableDecoyFiles = true,
                DecoyFiles = new List<string>
                {
                    // Well-known sandbox/analysis sentinel paths (e.g. Hexacorn research)
                    @"C:\INTERNAL\__empty",
                    @"C:\a\b\c\d.txt"
                },
                Goats = new List<GoatProfile>
                {
                    new GoatProfile
                    {
                        ExecutableName = "Wireshark.exe",
                        Enabled = true,
                        WindowTitle = "The Wireshark Network Analyzer",
                        WindowClass = "Qt5QWindowIcon",
                        FileDescription = "Wireshark",
                        ProductName = "Wireshark",
                        CompanyName = "The Wireshark developer community",
                        FileVersion = "4.2.5.0",
                        ProductVersion = "4.2.5",
                        OriginalFilename = "Wireshark.exe",
                        InternalName = "Wireshark",
                        LegalCopyright = "Copyright © 1998-2024 Gerald Combs and contributors."
                    },
                    new GoatProfile
                    {
                        ExecutableName = "ollydbg.exe",
                        Enabled = true,
                        WindowTitle = "OllyDbg",
                        WindowClass = "OLLYDBG",
                        FileDescription = "OllyDbg 32-bit Assembler Level Analysing Debugger",
                        ProductName = "OllyDbg",
                        CompanyName = "Oleh Yuschuk",
                        FileVersion = "2.0.1.0",
                        ProductVersion = "2.01",
                        OriginalFilename = "ollydbg.exe",
                        InternalName = "ollydbg",
                        LegalCopyright = "Copyright © 2000-2013 Oleh Yuschuk"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "x64dbg.exe",
                        Enabled = true,
                        WindowTitle = "x64dbg",
                        WindowClass = "Qt5QWindowIcon",
                        FileDescription = "x64dbg",
                        ProductName = "x64dbg",
                        CompanyName = "x64dbg",
                        FileVersion = "0.0.1.0",
                        ProductVersion = "0.0.1",
                        OriginalFilename = "x64dbg.exe",
                        InternalName = "x64dbg",
                        LegalCopyright = "Copyright © x64dbg"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "ProcessHacker.exe",
                        Enabled = true,
                        WindowTitle = "Process Hacker",
                        WindowClass = "ProcessHacker",
                        FileDescription = "Process Hacker",
                        ProductName = "Process Hacker",
                        CompanyName = "Process Hacker",
                        FileVersion = "2.39.0.124",
                        ProductVersion = "2.39",
                        OriginalFilename = "ProcessHacker.exe",
                        InternalName = "ProcessHacker",
                        LegalCopyright = "Copyright © Process Hacker"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "Procmon.exe",
                        Enabled = true,
                        WindowTitle = "Process Monitor - Sysinternals: www.sysinternals.com",
                        WindowClass = "PROCMON_WINDOW_CLASS",
                        FileDescription = "Process Monitor",
                        ProductName = "Sysinternals Process Monitor",
                        CompanyName = "Sysinternals - www.sysinternals.com",
                        FileVersion = "3.96.0.0",
                        ProductVersion = "3.96",
                        OriginalFilename = "Procmon.exe",
                        InternalName = "Procmon",
                        LegalCopyright = "Copyright © 1996-2024 Mark Russinovich and Bryce Cogswell"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "Fiddler.exe",
                        Enabled = true,
                        WindowTitle = "Progress Telerik Fiddler Web Debugger",
                        WindowClass = "FiddlerMainForm",
                        FileDescription = "Fiddler Web Debugger",
                        ProductName = "Fiddler",
                        CompanyName = "Progress Software Corporation",
                        FileVersion = "5.0.20242.10753",
                        ProductVersion = "5.0.20242",
                        OriginalFilename = "Fiddler.exe",
                        InternalName = "Fiddler",
                        LegalCopyright = "Copyright © 2003-2024 Progress Software Corporation"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "dumpcap.exe",
                        Enabled = true,
                        WindowTitle = "Dumpcap",
                        WindowClass = "ConsoleWindowClass",
                        FileDescription = "Dumpcap",
                        ProductName = "Wireshark",
                        CompanyName = "The Wireshark developer community",
                        FileVersion = "4.2.5.0",
                        ProductVersion = "4.2.5",
                        OriginalFilename = "dumpcap.exe",
                        InternalName = "dumpcap",
                        LegalCopyright = "Copyright © 1998-2024 Gerald Combs and contributors."
                    },
                    new GoatProfile
                    {
                        ExecutableName = "ida64.exe",
                        Enabled = true,
                        WindowTitle = "IDA - Quick start",
                        WindowClass = "Qt5152QWindowIcon",
                        FileDescription = "The Interactive Disassembler",
                        ProductName = "IDA Pro",
                        CompanyName = "Hex-Rays SA",
                        FileVersion = "8.3.0.230608",
                        ProductVersion = "8.3",
                        OriginalFilename = "ida64.exe",
                        InternalName = "ida64",
                        LegalCopyright = "Copyright © 2023 Hex-Rays SA"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "HTTPDebuggerUI.exe",
                        Enabled = false,
                        WindowTitle = "HTTP Debugger Pro",
                        WindowClass = "HTTPDebuggerProWindow",
                        FileDescription = "HTTP Debugger Pro",
                        ProductName = "HTTP Debugger Pro",
                        CompanyName = "HttpDebugger.com",
                        FileVersion = "9.0.0.0",
                        ProductVersion = "9.0",
                        OriginalFilename = "HTTPDebuggerUI.exe",
                        InternalName = "HTTPDebuggerUI",
                        LegalCopyright = "Copyright © HttpDebugger.com"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "VBoxTray.exe",
                        Enabled = false,
                        WindowTitle = "VBoxTrayToolWnd",
                        WindowClass = "VBoxTrayToolWndClass",
                        FileDescription = "VirtualBox Guest Additions Tray Application",
                        ProductName = "Oracle VM VirtualBox Guest Additions",
                        CompanyName = "Oracle Corporation",
                        FileVersion = "7.0.14.161095",
                        ProductVersion = "7.0.14",
                        OriginalFilename = "VBoxTray.exe",
                        InternalName = "VBoxTray",
                        LegalCopyright = "Copyright © 2009-2024 Oracle Corporation"
                    }
                }
            };
        }

        public static VaccineConfig LoadOrCreate(string path)
        {
            if (File.Exists(path))
            {
                return Load(path);
            }

            VaccineConfig defaults = CreateDefault();
            try
            {
                Save(defaults, path);
            }
            catch
            {
                // Non-fatal if running without write permissions to ProgramData
            }
            return defaults;
        }

        public static VaccineConfig Load(string path)
        {
            string json = File.ReadAllText(path, Encoding.UTF8);
            return Deserialize(json);
        }

        public static void Save(VaccineConfig config, string path)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.WriteAllText(path, Serialize(config), Encoding.UTF8);
        }

        public static string Serialize(VaccineConfig config)
        {
            var serializer = new DataContractJsonSerializer(typeof(VaccineConfig));
            using (var ms = new MemoryStream())
            {
                using (var writer = JsonReaderWriterFactory.CreateJsonWriter(ms, Encoding.UTF8, true, true, "  "))
                {
                    serializer.WriteObject(writer, config);
                    writer.Flush();
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        public static VaccineConfig Deserialize(string json)
        {
            var serializer = new DataContractJsonSerializer(typeof(VaccineConfig));
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                var config = (VaccineConfig)serializer.ReadObject(ms);
                if (config.Goats == null) config.Goats = new List<GoatProfile>();
                if (config.DecoyFiles == null) config.DecoyFiles = new List<string>();
                if (string.IsNullOrWhiteSpace(config.BinariesDirectory)) config.BinariesDirectory = VaccinePaths.DefaultBinariesPath;
                if (string.IsNullOrWhiteSpace(config.LogsDirectory)) config.LogsDirectory = VaccinePaths.DefaultLogsPath;
                if (config.RespawnDelayMs < 250) config.RespawnDelayMs = 250;
                if (config.HealthCheckIntervalMs < 1000) config.HealthCheckIntervalMs = 1000;
                if (config.AlertCooldownSeconds < 0) config.AlertCooldownSeconds = 0;
                return config;
            }
        }
    }
}
