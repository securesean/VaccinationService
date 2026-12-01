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
        public const string ActionResult = "ActionResult";
        public const string ProcessInfoResult = "ProcessInfoResult";
        public const string NetworkIsolationChanged = "NetworkIsolationChanged";
    }

    public static class IpcCommandTypes
    {
        public const string Pause = "Pause";
        public const string Resume = "Resume";
        public const string Status = "Status";
        public const string SuspendAndDump = "SuspendAndDump";
        public const string TerminateProcess = "TerminateProcess";
        public const string InspectProcess = "InspectProcess";
        public const string IsolateNetwork = "IsolateNetwork";
        public const string RestoreNetwork = "RestoreNetwork";
        public const string RestoreDecoyFile = "RestoreDecoyFile";
    }

    [DataContract]
    public class IpcCommand
    {
        [DataMember(Order = 1)]
        public string Command { get; set; }

        [DataMember(Order = 2)]
        public int DurationMinutes { get; set; }

        [DataMember(Order = 3)]
        public int TargetPid { get; set; }

        [DataMember(Order = 4)]
        public string TargetImagePath { get; set; }

        [DataMember(Order = 5)]
        public string RequestId { get; set; }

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

        // Structured actor fields for interactive Toast actions & suppression rules
        [DataMember(Order = 17)]
        public int? ActorPid { get; set; }

        [DataMember(Order = 18)]
        public string ActorName { get; set; }

        [DataMember(Order = 19)]
        public string ActorPath { get; set; }

        [DataMember(Order = 20)]
        public string TargetName { get; set; }

        // Action & Forensic Inspection response fields
        [DataMember(Order = 21)]
        public string RequestId { get; set; }

        [DataMember(Order = 22)]
        public bool ActionSucceeded { get; set; }

        [DataMember(Order = 23)]
        public string DumpFilePath { get; set; }

        [DataMember(Order = 24)]
        public ProcessForensicInfo ProcessInfo { get; set; }

        [DataMember(Order = 25)]
        public bool IsNetworkIsolated { get; set; }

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
