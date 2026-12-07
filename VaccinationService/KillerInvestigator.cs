using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Threading;
using System.Xml.Linq;
using VaccinationCommon;

namespace VaccinationService
{
    public sealed class ActorAttribution
    {
        public int? Pid { get; set; }
        public string ProcessName { get; set; }
        public string ImagePath { get; set; }
        public string Source { get; set; }

        public string Summary
        {
            get
            {
                string name = !string.IsNullOrWhiteSpace(ProcessName)
                    ? ProcessName
                    : (!string.IsNullOrWhiteSpace(ImagePath) ? Path.GetFileName(ImagePath) : "unknown");
                string pidPart = Pid.HasValue && Pid.Value > 0 ? $" (PID {Pid.Value})" : "";
                string srcPart = !string.IsNullOrWhiteSpace(Source) ? $" [via {Source}]" : "";
                return name + pidPart + srcPart;
            }
        }
    }

    /// <summary>
    /// Sysmon-first killer and file-tamper attribution:
    ///   Process kills:
    ///     1. Sysmon Event ID 10 (ProcessAccess with PROCESS_TERMINATE, excluding benign OS/self handles)
    ///     2. Optional in-service ETW TerminateProcess cache fallback
    ///   File / honey-file tampering:
    ///     1. Sysmon Event ID 11 (FileCreate) and Event ID 23 (FileDelete)
    ///     2. Windows Security Event ID 4663 (Object Access SACL) fallback
    /// </summary>
    internal static class KillerInvestigator
    {
        private const string SysmonChannel = "Microsoft-Windows-Sysmon/Operational";
        private const string SecurityChannel = "Security";

        private static readonly HashSet<string> BenignHandleOpeners = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "VaccinationService.exe",
            "csrss.exe",
            "lsass.exe",
            "svchost.exe",
            "MsMpEng.exe",
            "services.exe",
            "wininit.exe"
        };

        public static ActorAttribution InvestigateDetailed(int killedPid, string killedExeName, EtwProcessMonitor etwMonitor = null)
        {
            // 1. Primary: Sysmon Event ID 10 (ProcessAccess with PROCESS_TERMINATE)
            // Retry briefly once in case Sysmon is still flushing the event to the log right after Process.Exited
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    var sysmonResult = QuerySysmonProcessAccess(killedPid, killedExeName);
                    if (sysmonResult != null)
                        return sysmonResult;
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Sysmon Event ID 10 query failed for PID {killedPid}: {ex.Message}", "WARN");
                    break; // Sysmon not installed or channel unreadable
                }

                if (attempt == 0) Thread.Sleep(150);
            }

            // 2. Secondary fallback: optional ETW TerminateProcess cache
            if (etwMonitor != null)
            {
                var attr = etwMonitor.TryGetRecentKiller(killedPid);
                if (attr != null)
                {
                    string imgPath = attr.CallerPath ?? ProcessForensicsService.TryGetProcessImagePath(attr.CallerPid);
                    return new ActorAttribution
                    {
                        Pid = attr.CallerPid,
                        ProcessName = attr.CallerImage,
                        ImagePath = imgPath,
                        Source = "ETW TerminateProcess"
                    };
                }
            }

            return null;
        }

        public static string Investigate(int killedPid, string killedExeName, EtwProcessMonitor etwMonitor = null)
        {
            return InvestigateDetailed(killedPid, killedExeName, etwMonitor)?.Summary;
        }

        public static ActorAttribution InvestigateFileTamperDetailed(string fullFilePath)
        {
            if (string.IsNullOrWhiteSpace(fullFilePath)) return null;

            // 1. Primary: Sysmon Event ID 11 (FileCreate) / Event ID 23 (FileDelete)
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    var sysmonFile = QuerySysmonFileEvent(fullFilePath);
                    if (sysmonFile != null)
                        return sysmonFile;
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Sysmon file event query failed for '{fullFilePath}': {ex.Message}", "WARN");
                    break;
                }

                if (attempt == 0) Thread.Sleep(150);
            }

            // 2. Secondary fallback: Windows Security Event ID 4663 (SACL Object Access)
            try
            {
                return QuerySecurity4663(fullFilePath);
            }
            catch
            {
                return null;
            }
        }

        public static string InvestigateFileTamper(string fullFilePath)
        {
            return InvestigateFileTamperDetailed(fullFilePath)?.Summary;
        }

        private static ActorAttribution QuerySysmonProcessAccess(int targetPid, string targetExeName)
        {
            int selfPid = Process.GetCurrentProcess().Id;
            string queryXml =
                $"*[System[(EventID=10) and TimeCreated[timediff(@SystemTime) <= 30000]]] " +
                $"and *[EventData[Data[@Name='TargetProcessId']='{targetPid}']]";

            var query = new EventLogQuery(SysmonChannel, PathType.LogName, queryXml)
            {
                ReverseDirection = true
            };

            ActorAttribution fallbackNonBenign = null;

            using (var reader = new EventLogReader(query))
            {
                for (int checkedCount = 0; checkedCount < 25; checkedCount++)
                {
                    using (EventRecord record = reader.ReadEvent())
                    {
                        if (record == null) break;

                        string xml = record.ToXml();
                        if (string.IsNullOrEmpty(xml)) continue;

                        var doc = XDocument.Parse(xml);
                        XNamespace ns = doc.Root?.Name.Namespace ?? XNamespace.None;

                        string sourceImage = null;
                        string sourcePid = null;
                        string grantedAccess = null;

                        foreach (var data in doc.Descendants(ns + "Data"))
                        {
                            string name = (string)data.Attribute("Name");
                            if (name == "SourceImage") sourceImage = data.Value;
                            else if (name == "SourceProcessId") sourcePid = data.Value;
                            else if (name == "GrantedAccess") grantedAccess = data.Value;
                        }

                        if (string.IsNullOrEmpty(sourceImage)) continue;
                        int parsedPid = ParseHexOrDecPidInt(sourcePid);
                        if (parsedPid == selfPid) continue;

                        string fileName = Path.GetFileName(sourceImage);
                        if (BenignHandleOpeners.Contains(fileName)) continue;

                        var candidate = new ActorAttribution
                        {
                            Pid = parsedPid > 0 ? parsedPid : (int?)null,
                            ProcessName = fileName,
                            ImagePath = sourceImage,
                            Source = $"Sysmon ID 10 ({grantedAccess})"
                        };

                        if (HasTerminateRight(grantedAccess))
                        {
                            return candidate;
                        }

                        if (fallbackNonBenign == null)
                        {
                            fallbackNonBenign = candidate;
                        }
                    }
                }
            }

            return fallbackNonBenign;
        }

        private static ActorAttribution QuerySysmonFileEvent(string fullFilePath)
        {
            int selfPid = Process.GetCurrentProcess().Id;
            // Event ID 11 = FileCreate, 23 = FileDelete (archived), 26 = FileDeleteDetected (no archive)
            string queryXml =
                "*[System[(EventID=11 or EventID=23 or EventID=26) and TimeCreated[timediff(@SystemTime) <= 30000]]]";

            var query = new EventLogQuery(SysmonChannel, PathType.LogName, queryXml)
            {
                ReverseDirection = true
            };

            using (var reader = new EventLogReader(query))
            {
                for (int i = 0; i < 30; i++)
                {
                    using (EventRecord record = reader.ReadEvent())
                    {
                        if (record == null) break;
                        string xml = record.ToXml();
                        if (string.IsNullOrEmpty(xml)) continue;

                        var doc = XDocument.Parse(xml);
                        XNamespace ns = doc.Root?.Name.Namespace ?? XNamespace.None;

                        string targetFilename = null;
                        string image = null;
                        string processId = null;

                        foreach (var data in doc.Descendants(ns + "Data"))
                        {
                            string name = (string)data.Attribute("Name");
                            if (name == "TargetFilename") targetFilename = data.Value;
                            else if (name == "Image") image = data.Value;
                            else if (name == "ProcessId") processId = data.Value;
                        }

                        if (!string.IsNullOrEmpty(targetFilename) &&
                            string.Equals(targetFilename, fullFilePath, StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(image))
                        {
                            int parsedPid = ParseHexOrDecPidInt(processId);
                            if (parsedPid == selfPid) continue;

                            return new ActorAttribution
                            {
                                Pid = parsedPid > 0 ? parsedPid : (int?)null,
                                ProcessName = Path.GetFileName(image),
                                ImagePath = image,
                                Source = $"Sysmon ID {record.Id}"
                            };
                        }
                    }
                }
            }

            return null;
        }

        private static ActorAttribution QuerySecurity4663(string fullFilePath)
        {
            int selfPid = Process.GetCurrentProcess().Id;
            string queryXml = "*[System[(EventID=4663) and TimeCreated[timediff(@SystemTime) <= 30000]]]";
            var query = new EventLogQuery(SecurityChannel, PathType.LogName, queryXml)
            {
                ReverseDirection = true
            };

            using (var reader = new EventLogReader(query))
            {
                for (int i = 0; i < 20; i++)
                {
                    using (EventRecord record = reader.ReadEvent())
                    {
                        if (record == null) break;
                        string xml = record.ToXml();
                        if (string.IsNullOrEmpty(xml)) continue;

                        var doc = XDocument.Parse(xml);
                        XNamespace ns = doc.Root?.Name.Namespace ?? XNamespace.None;

                        string objectName = null;
                        string processName = null;
                        string processId = null;

                        foreach (var data in doc.Descendants(ns + "Data"))
                        {
                            string name = (string)data.Attribute("Name");
                            if (name == "ObjectName") objectName = data.Value;
                            else if (name == "ProcessName") processName = data.Value;
                            else if (name == "ProcessId") processId = data.Value;
                        }

                        if (!string.IsNullOrEmpty(objectName) &&
                            string.Equals(objectName, fullFilePath, StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(processName))
                        {
                            int parsedPid = ParseHexOrDecPidInt(processId);
                            if (parsedPid == selfPid) continue;

                            return new ActorAttribution
                            {
                                Pid = parsedPid > 0 ? parsedPid : (int?)null,
                                ProcessName = Path.GetFileName(processName),
                                ImagePath = processName,
                                Source = "Security 4663"
                            };
                        }
                    }
                }
            }

            return null;
        }

        private static int ParseHexOrDecPidInt(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return 0;
            string s = raw.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(s.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out int hexPid))
            {
                return hexPid;
            }
            int.TryParse(s, out int decPid);
            return decPid;
        }

        private static bool HasTerminateRight(string hexAccess)
        {
            if (string.IsNullOrWhiteSpace(hexAccess)) return false;
            string cleaned = hexAccess.Trim();
            if (cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned.Substring(2);
            }
            if (uint.TryParse(cleaned, System.Globalization.NumberStyles.HexNumber, null, out uint mask))
            {
                return (mask & 0x0001u) != 0;
            }
            return false;
        }
    }
}
