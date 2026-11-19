using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace VaccinationCommon
{
    public static class NotificationEventTypes
    {
        public const string ServiceHello = "ServiceHello";
        public const string GoatKilled = "GoatKilled";
        public const string GoatRespawned = "GoatRespawned";
        public const string DecoyFileTampered = "DecoyFileTampered";
        public const string ServiceStopping = "ServiceStopping";
        public const string Heartbeat = "Heartbeat";
    }

    [DataContract]
    public class NotificationEvent
    {
        [DataMember(Order = 1)]
        public string EventType { get; set; }

        [DataMember(Order = 2)]
        public string TimestampUtc { get; set; }

        [DataMember(Order = 3)]
        public string ProcessName { get; set; }

        [DataMember(Order = 4)]
        public string WindowTitle { get; set; }

        [DataMember(Order = 5)]
        public int ProcessId { get; set; }

        [DataMember(Order = 6)]
        public int? ExitCode { get; set; }

        [DataMember(Order = 7)]
        public bool Respawned { get; set; }

        [DataMember(Order = 8)]
        public int? NewProcessId { get; set; }

        [DataMember(Order = 9)]
        public string SuspectedKiller { get; set; }

        [DataMember(Order = 10)]
        public string FilePath { get; set; }

        [DataMember(Order = 11)]
        public int ActiveGoatCount { get; set; }

        [DataMember(Order = 12)]
        public string Message { get; set; }

        public static NotificationEvent Create(string eventType, string message = null)
        {
            return new NotificationEvent
            {
                EventType = eventType,
                TimestampUtc = DateTime.UtcNow.ToString("o"),
                Message = message
            };
        }

        public string ToJsonLine()
        {
            var serializer = new DataContractJsonSerializer(typeof(NotificationEvent));
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, this);
                return Encoding.UTF8.GetString(ms.ToArray()).Replace("\r", "").Replace("\n", "");
            }
        }

        public static NotificationEvent FromJsonLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return null;
            var serializer = new DataContractJsonSerializer(typeof(NotificationEvent));
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(line)))
            {
                return (NotificationEvent)serializer.ReadObject(ms);
            }
        }
    }
}
