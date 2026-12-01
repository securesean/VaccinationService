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

        /// <summary>
        /// Optional realistic subdirectory under BinariesDirectory (e.g. "Wireshark" -> Binaries\Wireshark\Wireshark.exe).
        /// Single-segment relative name only; never writes outside BinariesDirectory.
        /// </summary>
        [DataMember(Order = 3)]
        public string Subdirectory { get; set; }

        [DataMember(Order = 4)]
        public string WindowTitle { get; set; }

        [DataMember(Order = 5)]
        public string WindowClass { get; set; }

        [DataMember(Order = 6)]
        public string FileDescription { get; set; }

        [DataMember(Order = 7)]
        public string ProductName { get; set; }

        [DataMember(Order = 8)]
        public string CompanyName { get; set; }

        [DataMember(Order = 9)]
        public string FileVersion { get; set; }

        [DataMember(Order = 10)]
        public string ProductVersion { get; set; }

        [DataMember(Order = 11)]
        public string OriginalFilename { get; set; }

        [DataMember(Order = 12)]
        public string InternalName { get; set; }

        [DataMember(Order = 13)]
        public string LegalCopyright { get; set; }

        /// <summary>
        /// Optional hex RGB color (e.g. "#1679A7") used to stamp a distinct embedded PE RT_GROUP_ICON resource.
        /// </summary>
        [DataMember(Order = 14)]
        public string IconAccentHex { get; set; }
    }

    [DataContract]
    public class DecoyRegistryEntry
    {
        [DataMember(Order = 1)]
        public string Hive { get; set; } = "HKLM";

        [DataMember(Order = 2)]
        public string SubKey { get; set; }

        [DataMember(Order = 3)]
        public string ValueName { get; set; }

        [DataMember(Order = 4)]
        public string ValueData { get; set; }
    }

    [DataContract]
    public class DummyPortEntry
    {
        [DataMember(Order = 1)]
        public int Port { get; set; }

        [DataMember(Order = 2)]
        public string Label { get; set; }

        [DataMember(Order = 3)]
        public bool Enabled { get; set; } = true;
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

        // --- Extended Sandbox / Canary Defenses ---

        [DataMember(Order = 11)]
        public bool EnableDecoyRegistryKeys { get; set; } = true;

        [DataMember(Order = 12)]
        public List<DecoyRegistryEntry> DecoyRegistryKeys { get; set; } = new List<DecoyRegistryEntry>();

        [DataMember(Order = 13)]
        public bool EnableDecoyMutexes { get; set; } = true;

        [DataMember(Order = 14)]
        public List<string> DecoyMutexes { get; set; } = new List<string>();

        [DataMember(Order = 15)]
        public bool EnableDecoyPipes { get; set; } = true;

        [DataMember(Order = 16)]
        public List<string> DecoyPipes { get; set; } = new List<string>();

        [DataMember(Order = 17)]
        public bool EnableHoneyFiles { get; set; } = true;

        [DataMember(Order = 18)]
        public bool EnableHoneyFileSacl { get; set; } = false;

        [DataMember(Order = 19)]
        public List<string> HoneyFileDirectories { get; set; } = new List<string>();

        [DataMember(Order = 20)]
        public List<string> HoneyFileNames { get; set; } = new List<string>();

        [DataMember(Order = 21)]
        public bool EnableDummyPorts { get; set; } = true;

        [DataMember(Order = 22)]
        public List<DummyPortEntry> DummyPorts { get; set; } = new List<DummyPortEntry>();

        [DataMember(Order = 23)]
        public bool EnableEtwKillerMonitor { get; set; } = false;

        /// <summary>
        /// Delay (in milliseconds) before querying Sysmon / Event Logs for offending process attribution
        /// and notifying the user, avoiding race conditions where Sysmon has not flushed the event yet.
        /// </summary>
        [DataMember(Order = 24)]
        public int? AttributionDelayMs { get; set; } = 3000;

        /// <summary>
        /// Standalone decoy directories (e.g. hypervisor guest tools, sandbox staging folders,
        /// and reverse-engineering install directories) created only if absent and cleanly removed
        /// on shutdown if still empty. Supports environment variables like %ProgramFiles%.
        /// </summary>
        [DataMember(Order = 25)]
        public List<string> DecoyDirectories { get; set; } = new List<string>();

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
                    // AV emulator & automated sandbox sentinel files (Hexacorn, Bulazel, QakBot, BitPaymer, Emotet)
                    @"C:\INTERNAL\__empty",
                    @"C:\aaa_TouchMeNot_\aaa_TouchMeNot_.txt",
                    @"C:\aaa_TouchMeNot_.txt",
                    @"C:\a\b\c\d.txt",
                    @"C:\a\foobar.bmp",
                    @"C:\a\foobar.doc",
                    @"C:\a\foobar.gif",
                    @"C:\a\foobar.txt",
                    @"C:\a\foobar.exe",
                    @"C:\take_screenshot.ps1",
                    @"C:\loaddll.exe",
                    @"C:\email.doc",
                    @"C:\email.htm",
                    @"C:\123\email.doc",
                    @"C:\123\email.docx",
                    @"C:\Symbols\aagmmc.pdb",
                    @"C:\myapp.exe",
                    @"C:\testapp.exe",

                    // Classic AV emulator mIRC & sandbox sentinel files (Bitdefender / Avast / AVG / Kaspersky emulators)
                    @"C:\Micr\mirc.ini",
                    @"C:\Micr\script.ini",
                    @"C:\mIRC\mirc.ini",
                    @"C:\mIRC\script.ini",

                    // Sandbox framework & analysis harness sentinel files (Cuckoo/CAPE, Joe Sandbox, Any.Run, iDefense, FLARE-VM)
                    @"C:\cuckoo\agent.py",
                    @"C:\cuckoo\dll\cuckoomon.dll",
                    @"C:\analysis\sample.log",
                    @"C:\sandbox\starter.cfg",
                    @"C:\sandbox\sample.exe",
                    @"C:\joesandbox\agent.cfg",
                    @"C:\anyrun\agent.cfg",
                    @"C:\hybrid-analysis\sample.cfg",
                    @"C:\Triage\agent.cfg",
                    @"C:\CWSandbox\cwsandbox.cfg",
                    @"C:\Anubis\anubis.cfg",
                    @"C:\Norman\Sandbox\norman.cfg",
                    @"C:\BusterSandboxAnalyzer\bsa.cfg",
                    @"C:\iDEFENSE\SysAnalyzer\sysanalyzer.cfg",
                    @"C:\insidetm\sandbox.cfg",
                    @"C:\FLARE\flarevm.txt",
                    @"%ProgramData%\Cuckoo\cuckoo.cfg",
                    @"%ProgramData%\Sandboxie\Sandboxie.ini"
                },
                DecoyDirectories = new List<string>
                {
                    // Hypervisor & virtualization guest tools (al-khaser, pafish, Check Point Evasions)
                    @"%ProgramFiles%\Oracle\VirtualBox Guest Additions",
                    @"%ProgramFiles%\VMware\VMware Tools",
                    @"%ProgramFiles%\Parallels\Parallels Tools",
                    @"%ProgramFiles%\qemu-ga",
                    @"%ProgramFiles%\SPICE Guest Tools",
                    @"%ProgramFiles%\Virtio-Win",
                    @"%ProgramFiles%\XenTools",

                    // Sandbox environments & analysis staging directories
                    @"%ProgramFiles%\Sandboxie",
                    @"%ProgramFiles%\Sandboxie-Plus",
                    @"C:\Sandbox",
                    @"C:\cuckoo",
                    @"C:\analysis",
                    @"C:\sample",
                    @"C:\malware",
                    @"C:\iDEFENSE\SysAnalyzer",
                    @"C:\insidetm",

                    // Reverse engineering, debugging & network analysis tool directories
                    @"%ProgramFiles%\Wireshark",
                    @"%ProgramFiles%\Fiddler",
                    @"%ProgramFiles%\Fiddler2",
                    @"%ProgramFiles%\IDA Pro",
                    @"%ProgramFiles%\Hex-Rays",
                    @"%ProgramFiles%\Ghidra",
                    @"%ProgramFiles%\x64dbg",
                    @"%ProgramFiles%\OllyDbg",
                    @"%ProgramFiles%\Immunity Inc\Immunity Debugger",
                    @"%ProgramFiles%\Process Hacker 2",
                    @"%ProgramFiles%\System Informer",
                    @"%ProgramFiles%\Sysinternals",
                    @"%ProgramFiles%\Rohitab.com\API Monitor",
                    @"%ProgramFiles%\HTTPDebuggerPro",
                    @"%ProgramFiles%\Charles",
                    @"%ProgramFiles%\BurpSuiteCommunity",
                    @"%ProgramFiles%\dnSpy",
                    @"%ProgramFiles%\Detect It Easy",
                    @"%ProgramFiles%\PE-bear",
                    @"%ProgramFiles%\Pestudio",
                    @"%ProgramFiles%\FakeNet-NG",
                    @"C:\FLARE"
                },
                EnableDecoyRegistryKeys = true,
                DecoyRegistryKeys = new List<DecoyRegistryEntry>
                {
                    // Benign software presence keys checked by malware (never hardware/Disk\Enum keys!)
                    new DecoyRegistryEntry
                    {
                        Hive = "HKLM",
                        SubKey = @"SOFTWARE\Oracle\VirtualBox Guest Additions",
                        ValueName = "Version",
                        ValueData = "7.0.14"
                    },
                    new DecoyRegistryEntry
                    {
                        Hive = "HKLM",
                        SubKey = @"SOFTWARE\VMware, Inc.\VMware Tools",
                        ValueName = "InstallPath",
                        ValueData = @"C:\ProgramData\VaccinationService\Binaries\VMwareTools\"
                    },
                    new DecoyRegistryEntry
                    {
                        Hive = "HKLM",
                        SubKey = @"SOFTWARE\Wine",
                        ValueName = "Version",
                        ValueData = "9.0"
                    }
                },
                EnableDecoyMutexes = true,
                DecoyMutexes = new List<string>
                {
                    @"Global\ProcmonExternalLoggerMutex",
                    @"Global\VBoxTrayIPC",
                    @"Global\Sandboxie_SingleInstanceMutex_Control"
                },
                EnableDecoyPipes = true,
                DecoyPipes = new List<string>
                {
                    "cuckoo",
                    "VBoxMiniRdDN"
                },
                EnableHoneyFiles = true,
                EnableHoneyFileSacl = false,
                HoneyFileDirectories = new List<string>
                {
                    "%USERPROFILE%\\Documents",
                    "%PUBLIC%\\Documents"
                },
                HoneyFileNames = new List<string>
                {
                    "!_00_canary_budget.docx",
                    "!_00_canary_statement.pdf",
                    "!_00_canary_ledger.xlsx"
                },
                EnableDummyPorts = true,
                DummyPorts = new List<DummyPortEntry>
                {
                    new DummyPortEntry { Port = 2042, Label = "Cuckoo Sandbox Agent", Enabled = true },
                    new DummyPortEntry { Port = 8888, Label = "Fiddler Proxy", Enabled = false }
                },
                EnableEtwKillerMonitor = false,
                AttributionDelayMs = 3000,
                Goats = GoatCatalog.CreateDefaultGoats()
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
                if (config.DecoyDirectories == null) config.DecoyDirectories = new List<string>();
                if (config.DecoyRegistryKeys == null) config.DecoyRegistryKeys = new List<DecoyRegistryEntry>();
                if (config.DecoyMutexes == null) config.DecoyMutexes = new List<string>();
                if (config.DecoyPipes == null) config.DecoyPipes = new List<string>();
                if (config.HoneyFileDirectories == null) config.HoneyFileDirectories = new List<string>();
                if (config.HoneyFileNames == null) config.HoneyFileNames = new List<string>();
                if (config.DummyPorts == null) config.DummyPorts = new List<DummyPortEntry>();
                if (string.IsNullOrWhiteSpace(config.BinariesDirectory)) config.BinariesDirectory = VaccinePaths.DefaultBinariesPath;
                if (string.IsNullOrWhiteSpace(config.LogsDirectory)) config.LogsDirectory = VaccinePaths.DefaultLogsPath;
                if (config.RespawnDelayMs < 250) config.RespawnDelayMs = 250;
                if (config.HealthCheckIntervalMs < 1000) config.HealthCheckIntervalMs = 1000;
                if (config.AlertCooldownSeconds < 0) config.AlertCooldownSeconds = 0;
                if (!config.AttributionDelayMs.HasValue) config.AttributionDelayMs = 3000;
                if (config.AttributionDelayMs.Value < 0) config.AttributionDelayMs = 0;
                return config;
            }
        }
    }
}
