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
        public const string HoneyFileTampered = "HoneyFileTampered";
        public const string DecoyPipeProbed = "DecoyPipeProbed";
        public const string DecoyPortProbed = "DecoyPortProbed";
        public const string ServicePaused = "ServicePaused";
        public const string ServiceResumed = "ServiceResumed";
        public const string ServiceStopping = "ServiceStopping";
        public const string Heartbeat = "Heartbeat";
    }

    public static class IpcCommandTypes
    {
        public const string Pause = "Pause";
        public const string Resume = "Resume";
        public const string Status = "Status";
    }

    [DataContract]
    public class IpcCommand
    {
        [DataMember(Order = 1)]
        public string Command { get; set; }

        /// <summary>
        /// For Pause: duration in minutes (0 or negative = indefinite until Resume).
        /// </summary>
        [DataMember(Order = 2)]
        public int DurationMinutes { get; set; }

        public string ToJsonLine()
        {
            var serializer = new DataContractJsonSerializer(typeof(IpcCommand));
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, this);
                return Encoding.UTF8.GetString(ms.ToArray()).Replace("\r", "").Replace("\n", "");
            }
        }

        public static IpcCommand FromJsonLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return null;
            var serializer = new DataContractJsonSerializer(typeof(IpcCommand));
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(line)))
            {
                return (IpcCommand)serializer.ReadObject(ms);
            }
        }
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

        [DataMember(Order = 13)]
        public string PipeName { get; set; }

        [DataMember(Order = 14)]
        public int? Port { get; set; }

        [DataMember(Order = 15)]
        public bool IsPaused { get; set; }

        [DataMember(Order = 16)]
        public string ResumeAtUtc { get; set; }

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
