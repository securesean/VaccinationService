using System;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Xml.Linq;

namespace VaccinationService
{
    /// <summary>
    /// Multi-source killer and tamper attribution:
    ///   1. Real-time in-service ETW Microsoft-Windows-Kernel-Audit-API-Calls (TerminateProcess)
    ///   2. Sysmon Event ID 10 (ProcessAccess with PROCESS_TERMINATE) fallback
    ///   3. Windows Security Event ID 4663 (Object Access SACL) for honey-file tampering
    /// </summary>
    internal static class KillerInvestigator
    {
        private const string SysmonChannel = "Microsoft-Windows-Sysmon/Operational";
        private const string SecurityChannel = "Security";

        public static string Investigate(int killedPid, string killedExeName, EtwProcessMonitor etwMonitor = null)
        {
            // 1. Check in-service ETW TerminateProcess cache first (instant, no Sysmon needed)
            if (etwMonitor != null)
            {
                var attr = etwMonitor.TryGetRecentKiller(killedPid);
                if (attr != null)
                {
                    return $"{attr.CallerImage} (PID {attr.CallerPid}, via ETW TerminateProcess)";
                }
            }

            // 2. Fallback to Sysmon Event ID 10 if Sysmon is installed
            try
            {
                string sysmonResult = QuerySysmonProcessAccess(killedPid);
                if (!string.IsNullOrEmpty(sysmonResult))
                {
                    return sysmonResult;
                }
            }
            catch
            {
                // Sysmon not installed or insufficient privileges
            }

            return null;
        }

        public static string InvestigateFileTamper(string fullFilePath)
        {
            if (string.IsNullOrWhiteSpace(fullFilePath)) return null;

            try
            {
                string queryXml = "*[System[(EventID=4663) and TimeCreated[timediff(@SystemTime) <= 15000]]]";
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
                                string pidText = ParseHexOrDecPid(processId);
                                return $"{Path.GetFileName(processName)} (PID {pidText}, via Security 4663)";
                            }
                        }
                    }
                }
            }
            catch
            {
                // Security log unavailable or Object Access auditing / SACL not enabled
            }

            return null;
        }

        private static string QuerySysmonProcessAccess(int targetPid)
        {
            string queryXml =
                $"*[System[(EventID=10) and TimeCreated[timediff(@SystemTime) <= 15000]]] " +
                $"and *[EventData[Data[@Name='TargetProcessId']='{targetPid}']]";

            var query = new EventLogQuery(SysmonChannel, PathType.LogName, queryXml)
            {
                ReverseDirection = true
            };

            using (var reader = new EventLogReader(query))
            {
                for (int checkedCount = 0; checkedCount < 10; checkedCount++)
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

                        if (HasTerminateRight(grantedAccess) && !string.IsNullOrEmpty(sourceImage))
                        {
                            string fileName = Path.GetFileName(sourceImage);
                            return $"{fileName} (PID {sourcePid}, Access {grantedAccess}, via Sysmon)";
                        }
                    }
                }
            }

            return null;
        }

        private static string ParseHexOrDecPid(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "?";
            string s = raw.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(s.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out int hexPid))
            {
                return hexPid.ToString();
            }
            return s;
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
