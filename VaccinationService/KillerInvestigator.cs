using System;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Xml.Linq;

namespace VaccinationService
{
    /// <summary>
    /// Best-effort investigation of what terminated a decoy process.
    /// Queries Sysmon Event ID 10 (ProcessAccess with PROCESS_TERMINATE) if Sysmon is installed.
    /// </summary>
    internal static class KillerInvestigator
    {
        private const string SysmonChannel = "Microsoft-Windows-Sysmon/Operational";

        public static string Investigate(int killedPid, string killedExeName)
        {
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
                // Sysmon not installed or insufficient privileges to read channel
            }

            return null;
        }

        private static string QuerySysmonProcessAccess(int targetPid)
        {
            // Look back 15 seconds for Event ID 10 targeting our PID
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
                            return $"{fileName} (PID {sourcePid}, Access {grantedAccess})";
                        }
                    }
                }
            }

            return null;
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
                // PROCESS_TERMINATE = 0x0001
                return (mask & 0x0001u) != 0;
            }
            return false;
        }
    }
}
