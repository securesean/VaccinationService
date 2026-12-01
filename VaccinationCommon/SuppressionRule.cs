using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace VaccinationCommon
{
    [DataContract]
    public class SuppressionRule
    {
        [DataMember(Order = 1)]
        public string Id { get; set; } = Guid.NewGuid().ToString("N");

        [DataMember(Order = 2)]
        public string EventType { get; set; }

        /// <summary>
        /// The offending/acting process name or full path (e.g. "Chupacabra.exe" or "C:\...\tool.exe").
        /// </summary>
        [DataMember(Order = 3)]
        public string ActorName { get; set; }

        /// <summary>
        /// The decoy target name (e.g. "Wireshark.exe", "Port 2042", or pipe name).
        /// </summary>
        [DataMember(Order = 4)]
        public string TargetName { get; set; }

        [DataMember(Order = 5)]
        public string CreatedUtc { get; set; } = DateTime.UtcNow.ToString("o");

        public bool Matches(string eventType, string actorName, string targetName)
        {
            if (!string.Equals(EventType, eventType, StringComparison.OrdinalIgnoreCase))
                return false;

            bool actorMatch = string.IsNullOrWhiteSpace(ActorName) ||
                              string.Equals(NormalizeName(ActorName), NormalizeName(actorName), StringComparison.OrdinalIgnoreCase);

            bool targetMatch = string.IsNullOrWhiteSpace(TargetName) ||
                               string.Equals(TargetName.Trim(), (targetName ?? "").Trim(), StringComparison.OrdinalIgnoreCase);

            return actorMatch && targetMatch;
        }

        private static string NormalizeName(string nameOrPath)
        {
            if (string.IsNullOrWhiteSpace(nameOrPath)) return "";
            try { return Path.GetFileName(nameOrPath.Trim()); }
            catch { return nameOrPath.Trim(); }
        }
    }

    /// <summary>
    /// Thread-safe persistent store for "Don't Show" Toast notification suppression rules.
    /// </summary>
    public sealed class SuppressionStore
    {
        private readonly string _filePath;
        private readonly object _lock = new object();
        private List<SuppressionRule> _rules = new List<SuppressionRule>();

        public SuppressionStore(string filePath = null)
        {
            _filePath = string.IsNullOrWhiteSpace(filePath) ? VaccinePaths.DefaultSuppressionsPath : filePath;
            Load();
        }

        public string FilePath => _filePath;

        public IReadOnlyList<SuppressionRule> GetRules()
        {
            lock (_lock)
            {
                return _rules.ToList();
            }
        }

        public bool IsSuppressed(string eventType, string actorName, string targetName)
        {
            lock (_lock)
            {
                return _rules.Any(r => r.Matches(eventType, actorName, targetName));
            }
        }

        public SuppressionRule AddRule(string eventType, string actorName, string targetName)
        {
            lock (_lock)
            {
                var existing = _rules.FirstOrDefault(r =>
                    string.Equals(r.EventType, eventType, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(r.ActorName ?? "", actorName ?? "", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(r.TargetName ?? "", targetName ?? "", StringComparison.OrdinalIgnoreCase));

                if (existing != null)
                    return existing;

                var rule = new SuppressionRule
                {
                    Id = Guid.NewGuid().ToString("N"),
                    EventType = eventType ?? "",
                    ActorName = actorName ?? "",
                    TargetName = targetName ?? "",
                    CreatedUtc = DateTime.UtcNow.ToString("o")
                };

                _rules.Add(rule);
                SaveNoLock();
                return rule;
            }
        }

        public bool RemoveRule(string id)
        {
            lock (_lock)
            {
                int removed = _rules.RemoveAll(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
                if (removed > 0)
                {
                    SaveNoLock();
                    return true;
                }
                return false;
            }
        }

        public void ClearAll()
        {
            lock (_lock)
            {
                _rules.Clear();
                SaveNoLock();
            }
        }

        public void Load()
        {
            lock (_lock)
            {
                try
                {
                    if (!File.Exists(_filePath))
                    {
                        _rules = new List<SuppressionRule>();
                        return;
                    }

                    string json = File.ReadAllText(_filePath, Encoding.UTF8);
                    var serializer = new DataContractJsonSerializer(typeof(List<SuppressionRule>));
                    using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
                    {
                        _rules = (List<SuppressionRule>)serializer.ReadObject(ms) ?? new List<SuppressionRule>();
                    }
                }
                catch
                {
                    _rules = new List<SuppressionRule>();
                }
            }
        }

        private void SaveNoLock()
        {
            try
            {
                string dir = Path.GetDirectoryName(_filePath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                var serializer = new DataContractJsonSerializer(typeof(List<SuppressionRule>));
                using (var ms = new MemoryStream())
                {
                    using (var writer = JsonReaderWriterFactory.CreateJsonWriter(ms, Encoding.UTF8, true, true, "  "))
                    {
                        serializer.WriteObject(writer, _rules);
                        writer.Flush();
                    }
                    File.WriteAllText(_filePath, Encoding.UTF8.GetString(ms.ToArray()), Encoding.UTF8);
                }
            }
            catch
            {
                // Best effort
            }
        }
    }
}
