using System.Collections.Generic;
using System.Runtime.Serialization;

namespace VaccinationCommon
{
    [DataContract]
    public class ProcessTreeNode
    {
        [DataMember(Order = 1)]
        public int Pid { get; set; }

        [DataMember(Order = 2)]
        public int ParentPid { get; set; }

        [DataMember(Order = 3)]
        public string ProcessName { get; set; }

        [DataMember(Order = 4)]
        public string ImagePath { get; set; }

        [DataMember(Order = 5)]
        public int Depth { get; set; }

        [DataMember(Order = 6)]
        public bool IsTarget { get; set; }
    }

    [DataContract]
    public class LoadedModuleInfo
    {
        [DataMember(Order = 1)]
        public string ModuleName { get; set; }

        [DataMember(Order = 2)]
        public string FilePath { get; set; }

        [DataMember(Order = 3)]
        public string BaseAddressHex { get; set; }

        [DataMember(Order = 4)]
        public int SizeBytes { get; set; }

        [DataMember(Order = 5)]
        public bool IsOutsideWindowsDir { get; set; }

        [DataMember(Order = 6)]
        public string Signer { get; set; }
    }

    [DataContract]
    public class MemoryAnomalyInfo
    {
        [DataMember(Order = 1)]
        public string BaseAddressHex { get; set; }

        [DataMember(Order = 2)]
        public long RegionSize { get; set; }

        [DataMember(Order = 3)]
        public string MemoryType { get; set; }

        [DataMember(Order = 4)]
        public string Protection { get; set; }

        [DataMember(Order = 5)]
        public string Reason { get; set; }

        [DataMember(Order = 6)]
        public string StartingBytesHex { get; set; }

        [DataMember(Order = 7)]
        public string DetectedContentHint { get; set; }
    }

    [DataContract]
    public class PeSectionInfo
    {
        [DataMember(Order = 1)]
        public string Name { get; set; }

        [DataMember(Order = 2)]
        public uint VirtualAddress { get; set; }

        [DataMember(Order = 3)]
        public uint VirtualSize { get; set; }

        [DataMember(Order = 4)]
        public uint RawSize { get; set; }

        [DataMember(Order = 5)]
        public double Entropy { get; set; }

        [DataMember(Order = 6)]
        public string Permissions { get; set; }
    }

    [DataContract]
    public class HookFindingInfo
    {
        [DataMember(Order = 1)]
        public string ModuleName { get; set; }

        [DataMember(Order = 2)]
        public string FunctionName { get; set; }

        [DataMember(Order = 3)]
        public string HookType { get; set; }

        [DataMember(Order = 4)]
        public string AddressHex { get; set; }

        [DataMember(Order = 5)]
        public string TargetAddressHex { get; set; }

        [DataMember(Order = 6)]
        public string TargetModule { get; set; }

        [DataMember(Order = 7)]
        public string OriginalBytesHex { get; set; }

        [DataMember(Order = 8)]
        public string PatchedBytesHex { get; set; }

        [DataMember(Order = 9)]
        public string Details { get; set; }
    }

    [DataContract]
    public class PeStringEntry
    {
        [DataMember(Order = 1)]
        public long FileOffset { get; set; }

        [DataMember(Order = 2)]
        public bool IsUnicode { get; set; }

        [DataMember(Order = 3)]
        public string Value { get; set; }
    }

    [DataContract]
    public class TcpConnectionInfo
    {
        [DataMember(Order = 1)]
        public string LocalEndpoint { get; set; }

        [DataMember(Order = 2)]
        public string RemoteEndpoint { get; set; }

        [DataMember(Order = 3)]
        public string State { get; set; }
    }

    [DataContract]
    public class ProcessForensicInfo
    {
        [DataMember(Order = 1)]
        public int Pid { get; set; }

        [DataMember(Order = 2)]
        public int ParentPid { get; set; }

        [DataMember(Order = 3)]
        public string ProcessName { get; set; }

        [DataMember(Order = 4)]
        public string ImagePath { get; set; }

        [DataMember(Order = 5)]
        public string CommandLine { get; set; }

        [DataMember(Order = 6)]
        public string UserName { get; set; }

        [DataMember(Order = 7)]
        public string IntegrityLevel { get; set; }

        [DataMember(Order = 8)]
        public int SessionId { get; set; }

        [DataMember(Order = 9)]
        public string StartTimeUtc { get; set; }

        [DataMember(Order = 10)]
        public bool IsStillRunning { get; set; }

        [DataMember(Order = 11)]
        public long FileSizeBytes { get; set; }

        [DataMember(Order = 12)]
        public string Sha256 { get; set; }

        [DataMember(Order = 13)]
        public string CompanyName { get; set; }

        [DataMember(Order = 14)]
        public string FileDescription { get; set; }

        [DataMember(Order = 15)]
        public string FileVersion { get; set; }

        [DataMember(Order = 16)]
        public string AuthenticodeStatus { get; set; }

        [DataMember(Order = 17)]
        public string SignerSubject { get; set; }

        [DataMember(Order = 18)]
        public List<string> RiskIndicators { get; set; } = new List<string>();

        [DataMember(Order = 19)]
        public List<ProcessTreeNode> ProcessTree { get; set; } = new List<ProcessTreeNode>();

        [DataMember(Order = 20)]
        public List<LoadedModuleInfo> Modules { get; set; } = new List<LoadedModuleInfo>();

        [DataMember(Order = 21)]
        public List<MemoryAnomalyInfo> MemoryAnomalies { get; set; } = new List<MemoryAnomalyInfo>();

        [DataMember(Order = 22)]
        public List<TcpConnectionInfo> NetworkConnections { get; set; } = new List<TcpConnectionInfo>();

        [DataMember(Order = 23)]
        public string ErrorMessage { get; set; }

        [DataMember(Order = 24)]
        public string PdbPath { get; set; }

        [DataMember(Order = 25)]
        public string PeArchitecture { get; set; }

        [DataMember(Order = 26)]
        public string PeCompileTimestampUtc { get; set; }

        [DataMember(Order = 27)]
        public bool PeHasReproDebug { get; set; }

        [DataMember(Order = 28)]
        public List<PeSectionInfo> PeSections { get; set; } = new List<PeSectionInfo>();

        [DataMember(Order = 29)]
        public List<string> PeHeaderAnomalies { get; set; } = new List<string>();

        [DataMember(Order = 30)]
        public bool HookScanExecuted { get; set; }

        [DataMember(Order = 31)]
        public int HookScanModuleCount { get; set; }

        [DataMember(Order = 32)]
        public List<HookFindingInfo> DetectedHooks { get; set; } = new List<HookFindingInfo>();

        [DataMember(Order = 33)]
        public List<PeStringEntry> FallbackStrings { get; set; } = new List<PeStringEntry>();
    }
}
