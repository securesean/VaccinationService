using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace VaccinationCommon
{
    /// <summary>
    /// Runs inside LocalSystem VaccinationService to perform privileged response & forensic
    /// operations on offending processes (even High Integrity / SYSTEM):
    ///   - Suspend & full memory dump (NtSuspendProcess + MiniDumpWriteDump)
    ///   - Safe process termination (with critical Windows process guard)
    ///   - Deep forensic inspection (process tree, SHA-256, Authenticode, loaded modules,
    ///     VirtualQueryEx RWX / unbacked private executable memory scan, active TCP connections)
    /// </summary>
    public static class ProcessForensicsService
    {
        private static readonly HashSet<string> ProtectedProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "System",
            "Idle",
            "Registry",
            "smss",
            "csrss",
            "wininit",
            "winlogon",
            "services",
            "lsass",
            "lsaiso",
            "dwm",
            "fontdrvhost",
            "VaccinationService",
            "VaccinationNotifier"
        };

        // Process access rights
        private const uint PROCESS_SUSPEND_RESUME = 0x0800;
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint TOKEN_QUERY = 0x0008;

        // MiniDump types
        private const uint MiniDumpNormal = 0x00000000;
        private const uint MiniDumpWithFullMemory = 0x00000002;
        private const uint MiniDumpWithHandleData = 0x00000004;
        private const uint MiniDumpWithUnloadedModules = 0x00000020;
        private const uint MiniDumpWithThreadInfo = 0x00001000;

        // Toolhelp32
        private const uint TH32CS_SNAPPROCESS = 0x00000002;

        // Memory constants
        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_PRIVATE = 0x20000;
        private const uint MEM_IMAGE = 0x1000000;
        private const uint PAGE_EXECUTE = 0x10;
        private const uint PAGE_EXECUTE_READ = 0x20;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;
        private const uint PAGE_EXECUTE_WRITECOPY = 0x80;

        // Token info classes
        private const int TokenUser = 1;
        private const int TokenIntegrityLevel = 25;

        // TCP table
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("ntdll.dll")]
        private static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("dbghelp.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MiniDumpWriteDump(
            IntPtr hProcess,
            uint processId,
            IntPtr hFile,
            uint dumpType,
            IntPtr exceptionParam,
            IntPtr userStreamParam,
            IntPtr callbackParam);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern UIntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadProcessMemory(
            IntPtr hProcess,
            IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer,
            int dwSize,
            out IntPtr lpNumberOfBytesRead);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, uint TokenInformationLength, out uint ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, [MarshalAs(UnmanagedType.Bool)] bool sort, int ipVersion, int tblClass, uint reserved);

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public UIntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public byte localPort1;
            public byte localPort2;
            public byte localPort3;
            public byte localPort4;
            public uint remoteAddr;
            public byte remotePort1;
            public byte remotePort2;
            public byte remotePort3;
            public byte remotePort4;
            public int owningPid;

            public ushort LocalPort => (ushort)((localPort1 << 8) + localPort2);
            public ushort RemotePort => (ushort)((remotePort1 << 8) + remotePort2);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        public static bool IsProtectedSystemProcess(int pid, string processName)
        {
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id)
                return true;

            if (!string.IsNullOrWhiteSpace(processName))
            {
                string stem = Path.GetFileNameWithoutExtension(processName.Trim());
                if (ProtectedProcessNames.Contains(stem))
                    return true;
            }
            return false;
        }

        public static string TryGetProcessImagePath(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                uint sz = (uint)sb.Capacity;
                return QueryFullProcessImageNameW(h, 0, sb, ref sz) ? sb.ToString() : null;
            }
            finally
            {
                CloseHandle(h);
            }
        }

        /// <summary>
        /// Suspends every thread in targetPid (NtSuspendProcess) and captures a forensic memory dump
        /// via MiniDumpWriteDump into dumpsDir.
        /// </summary>
        public static Tuple<bool, string, string> SuspendAndDumpProcess(int pid, string dumpsDir = null)
        {
            if (pid <= 0)
                return Tuple.Create(false, (string)null, "Invalid target PID.");

            string imagePath = TryGetProcessImagePath(pid);
            string procName = !string.IsNullOrEmpty(imagePath) ? Path.GetFileNameWithoutExtension(imagePath) : null;
            try
            {
                if (string.IsNullOrEmpty(procName))
                {
                    using (var p = Process.GetProcessById(pid)) procName = p.ProcessName;
                }
            }
            catch
            {
                return Tuple.Create(false, (string)null, $"Process PID {pid} is no longer running.");
            }

            if (IsProtectedSystemProcess(pid, procName))
            {
                return Tuple.Create(false, (string)null,
                    $"Refused to suspend protected critical system process '{procName}' (PID {pid}).");
            }

            IntPtr hProc = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                return Tuple.Create(false, (string)null,
                    $"Failed to open process '{procName}' (PID {pid}) for suspend/dump (Win32 error {err}).");
            }

            try
            {
                int ntStatus = NtSuspendProcess(hProc);
                if (ntStatus != 0)
                {
                    return Tuple.Create(false, (string)null,
                        $"NtSuspendProcess failed for '{procName}' (PID {pid}) with NTSTATUS 0x{ntStatus:X8}.");
                }

                string targetDumpsDir = string.IsNullOrWhiteSpace(dumpsDir) ? VaccinePaths.DefaultDumpsPath : dumpsDir;
                SecurityHelpers.EnsureNoReparsePointsInPath(targetDumpsDir);
                if (!Directory.Exists(targetDumpsDir))
                {
                    Directory.CreateDirectory(targetDumpsDir);
                }

                string safeName = SanitizeFileName(procName ?? "process");
                string dumpPath = Path.Combine(targetDumpsDir, $"{safeName}_PID{pid}_{DateTime.Now:yyyyMMdd_HHmmss}.dmp");
                SecurityHelpers.EnsureNoReparsePointsInPath(dumpPath);

                bool dumped = false;
                uint fullFlags = MiniDumpWithFullMemory | MiniDumpWithHandleData | MiniDumpWithUnloadedModules | MiniDumpWithThreadInfo;
                using (var fs = new FileStream(dumpPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    dumped = MiniDumpWriteDump(
                        hProc,
                        (uint)pid,
                        fs.SafeFileHandle.DangerousGetHandle(),
                        fullFlags,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        IntPtr.Zero);

                    if (!dumped)
                    {
                        fs.SetLength(0);
                        dumped = MiniDumpWriteDump(
                            hProc,
                            (uint)pid,
                            fs.SafeFileHandle.DangerousGetHandle(),
                            MiniDumpNormal,
                            IntPtr.Zero,
                            IntPtr.Zero,
                            IntPtr.Zero);
                    }
                }

                if (!dumped)
                {
                    try { File.Delete(dumpPath); } catch { }
                    int err = Marshal.GetLastWin32Error();
                    return Tuple.Create(true, (string)null,
                        $"Suspended '{procName}' (PID {pid}), but MiniDumpWriteDump failed (Win32 error {err}).");
                }

                long sizeMb = Math.Max(1, new FileInfo(dumpPath).Length / (1024 * 1024));
                return Tuple.Create(true, dumpPath,
                    $"Suspended '{procName}' (PID {pid}) and dumped memory (~{sizeMb} MB) to {dumpPath}");
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        /// <summary>
        /// Safely terminates a non-protected offending process by PID.
        /// </summary>
        public static Tuple<bool, string> TerminateProcessByPid(int pid)
        {
            if (pid <= 0)
                return Tuple.Create(false, "Invalid target PID.");

            string imagePath = TryGetProcessImagePath(pid);
            string procName = !string.IsNullOrEmpty(imagePath) ? Path.GetFileNameWithoutExtension(imagePath) : null;

            try
            {
                using (var proc = Process.GetProcessById(pid))
                {
                    if (string.IsNullOrEmpty(procName)) procName = proc.ProcessName;

                    if (IsProtectedSystemProcess(pid, procName))
                    {
                        return Tuple.Create(false,
                            $"Refused to terminate protected critical system process '{procName}' (PID {pid}).");
                    }

                    proc.Kill();
                    proc.WaitForExit(3000);
                    return Tuple.Create(true, $"Terminated '{procName}.exe' (PID {pid}).");
                }
            }
            catch (ArgumentException)
            {
                return Tuple.Create(false, $"Process PID {pid} has already exited.");
            }
            catch (Exception ex)
            {
                return Tuple.Create(false, $"Failed to terminate PID {pid}: {ex.Message}");
            }
        }

        /// <summary>
        /// Collects comprehensive forensic telemetry for analyst triage (process tree, SHA-256,
        /// Authenticode signature, loaded modules, VirtualQueryEx injection scan, TCP connections).
        /// Works even if the process recently exited (populates file metadata & hash from fallbackImagePath).
        /// </summary>
        public static ProcessForensicInfo InspectProcess(int pid, string fallbackImagePath = null)
        {
            var info = new ProcessForensicInfo
            {
                Pid = pid,
                ImagePath = fallbackImagePath
            };

            var snapshot = CaptureProcessSnapshot();
            if (pid > 0 && snapshot.TryGetValue(pid, out var entry))
            {
                info.ParentPid = (int)entry.th32ParentProcessID;
                info.ProcessName = entry.szExeFile;
                info.IsStillRunning = true;
            }

            string livePath = pid > 0 ? TryGetProcessImagePath(pid) : null;
            if (!string.IsNullOrEmpty(livePath))
            {
                info.ImagePath = livePath;
                info.ProcessName = Path.GetFileName(livePath);
            }
            else if (!string.IsNullOrEmpty(info.ImagePath) && string.IsNullOrEmpty(info.ProcessName))
            {
                info.ProcessName = Path.GetFileName(info.ImagePath);
            }

            if (pid > 0)
            {
                try
                {
                    using (var proc = Process.GetProcessById(pid))
                    {
                        info.IsStillRunning = !proc.HasExited;
                        info.SessionId = proc.SessionId;
                        if (string.IsNullOrEmpty(info.ProcessName)) info.ProcessName = proc.ProcessName + ".exe";
                        try { info.StartTimeUtc = proc.StartTime.ToUniversalTime().ToString("o"); } catch { }

                        // Loaded modules
                        try
                        {
                            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
                            foreach (ProcessModule mod in proc.Modules)
                            {
                                string modPath = mod.FileName ?? "";
                                bool outsideWin = !string.IsNullOrEmpty(modPath) &&
                                                  !modPath.StartsWith(winDir, StringComparison.OrdinalIgnoreCase);

                                string signer = null;
                                if (outsideWin && File.Exists(modPath))
                                {
                                    signer = TryGetSignerSubject(modPath);
                                }

                                info.Modules.Add(new LoadedModuleInfo
                                {
                                    ModuleName = mod.ModuleName,
                                    FilePath = modPath,
                                    BaseAddressHex = "0x" + mod.BaseAddress.ToInt64().ToString("X"),
                                    SizeBytes = mod.ModuleMemorySize,
                                    IsOutsideWindowsDir = outsideWin,
                                    Signer = signer
                                });
                            }
                        }
                        catch { }
                    }
                }
                catch
                {
                    info.IsStillRunning = false;
                }

                // Token owner & integrity level
                PopulateTokenDetails(pid, info);

                // Command line (best effort via WMI)
                info.CommandLine = TryGetCommandLine(pid);

                // Process tree (ancestors + target + direct children)
                BuildProcessTree(pid, snapshot, info);

                // Memory anomaly / injection scan (RWX / unbacked private executable memory),
                // pe-sieve style hook scan, and active TCP connections
                if (info.IsStillRunning)
                {
                    ScanMemoryForInjectionAnomalies(pid, info);
                    ProcessHookScanner.ScanProcessHooks(pid, info);
                    PopulateTcpConnections(pid, info);
                }
            }

            // File hash, PE version metadata, Authenticode digital signature
            if (!string.IsNullOrEmpty(info.ImagePath) && File.Exists(info.ImagePath))
            {
                PopulateFileIntelligence(info.ImagePath, info);
            }

            // Compute analyst risk indicators
            ComputeRiskIndicators(info);

            return info;
        }

        /// <summary>
        /// Performs static forensic inspection on an arbitrary PE file on disk (SHA-256,
        /// Authenticode digital signature, PE header anomalies, PDB path, section table, strings).
        /// </summary>
        public static ProcessForensicInfo InspectFile(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                throw new ArgumentException("Target file path cannot be empty.", nameof(filePath));

            string fullPath = Path.GetFullPath(filePath.Trim().Trim('"'));
            if (!File.Exists(fullPath))
                throw new FileNotFoundException($"Target file was not found: '{fullPath}'", fullPath);

            var info = InspectProcess(0, fullPath);
            if (info.PeSections == null || info.PeSections.Count == 0)
            {
                if (string.IsNullOrWhiteSpace(info.ErrorMessage))
                    info.ErrorMessage = "Target file does not appear to be a valid PE32/PE32+ image.";
            }
            return info;
        }

        /// <summary>
        /// Serializes a ProcessForensicInfo report to formatted JSON for CLI/automation consumption.
        /// </summary>
        public static string SerializeToJson(ProcessForensicInfo info)
        {
            var serializer = new DataContractJsonSerializer(typeof(ProcessForensicInfo));
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, info ?? new ProcessForensicInfo());
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        /// <summary>
        /// Formats a comprehensive human-readable forensic triage report for console output or clipboard export.
        /// </summary>
        public static string FormatConsoleReport(ProcessForensicInfo info)
        {
            if (info == null) return "";

            var sb = new StringBuilder();
            bool isFileOnly = info.Pid <= 0;

            sb.AppendLine("=== VaccinationService Forensic Investigation Report ===");
            sb.AppendLine();
            sb.AppendLine("--- Analyst Indicators ---");
            if (info.RiskIndicators != null && info.RiskIndicators.Count > 0)
            {
                foreach (var r in info.RiskIndicators)
                    sb.AppendLine("  * " + r);
            }
            else
            {
                sb.AppendLine("  (none)");
            }

            sb.AppendLine();
            sb.AppendLine(isFileOnly ? "--- Target File Overview ---" : "--- Process Overview ---");
            if (isFileOnly)
            {
                sb.AppendLine($"Target File:         {info.ProcessName ?? "(unknown)"}");
                sb.AppendLine($"Full Path:           {info.ImagePath ?? "(unavailable)"}");
                sb.AppendLine("Scan Mode:           Static PE File Scan (on disk)");
            }
            else
            {
                sb.AppendLine($"Process Name:        {info.ProcessName ?? "(unknown)"}");
                sb.AppendLine($"PID / Parent PID:    {info.Pid} / {info.ParentPid}");
                sb.AppendLine($"Still Running:       {info.IsStillRunning}");
                sb.AppendLine($"Session ID:          {info.SessionId}");
                sb.AppendLine($"Start Time (UTC):    {info.StartTimeUtc ?? "(unavailable)"}");
                sb.AppendLine($"User / Owner:        {info.UserName ?? "(unavailable)"}");
                sb.AppendLine($"Integrity Level:     {info.IntegrityLevel ?? "(unavailable)"}");
                sb.AppendLine($"Image Path:          {info.ImagePath ?? "(unavailable)"}");
                sb.AppendLine($"Command Line:        {info.CommandLine ?? "(unavailable)"}");
            }

            sb.AppendLine();
            sb.AppendLine("--- File & Signature Intelligence ---");
            sb.AppendLine($"SHA-256:             {info.Sha256 ?? "(unavailable)"}");
            sb.AppendLine($"VirusTotal URL:      {(string.IsNullOrWhiteSpace(info.Sha256) ? "(n/a)" : "https://www.virustotal.com/gui/file/" + info.Sha256)}");
            sb.AppendLine($"File Size:           {info.FileSizeBytes:N0} bytes");
            sb.AppendLine($"Authenticode Status: {info.AuthenticodeStatus ?? "(unavailable)"}");
            sb.AppendLine($"Signer Subject:      {info.SignerSubject ?? "(none)"}");
            sb.AppendLine($"PDB Path:            {(string.IsNullOrWhiteSpace(info.PdbPath) ? "(none)" : info.PdbPath)}");
            if (!string.IsNullOrWhiteSpace(info.PeArchitecture))
                sb.AppendLine($"PE Architecture:     {info.PeArchitecture}");
            if (!string.IsNullOrWhiteSpace(info.PeCompileTimestampUtc))
                sb.AppendLine($"PE Compile Time:     {info.PeCompileTimestampUtc}");
            sb.AppendLine($"Company Name:        {info.CompanyName ?? ""}");
            sb.AppendLine($"File Description:    {info.FileDescription ?? ""}");
            sb.AppendLine($"File Version:        {info.FileVersion ?? ""}");

            if (info.PeSections != null && info.PeSections.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"--- PE Section Table ({info.PeSections.Count}) ---");
                sb.AppendLine($"{"Name",-10} {"VirtualAddr",-12} {"VirtualSize",12} {"RawSize",12} {"Entropy",8} {"Perms",-6}");
                foreach (var sec in info.PeSections)
                {
                    sb.AppendLine($"{(sec.Name ?? ""),-10} 0x{sec.VirtualAddress,-10:X8} {sec.VirtualSize,12:N0} {sec.RawSize,12:N0} {sec.Entropy,8:F2} {(sec.Permissions ?? ""),-6}");
                }
            }

            if (info.HookScanExecuted || (info.DetectedHooks != null && info.DetectedHooks.Count > 0))
            {
                int hookCount = info.DetectedHooks?.Count ?? 0;
                sb.AppendLine();
                sb.AppendLine($"--- Hook Detection (pe-sieve style) — {hookCount} finding(s) across {info.HookScanModuleCount} module(s) ---");
                if (hookCount == 0)
                {
                    sb.AppendLine("  No inline function hooks, AMSI/ETW patches, IAT hooks, or PE header stomping detected.");
                }
                else
                {
                    foreach (var h in info.DetectedHooks)
                    {
                        sb.AppendLine($"  [{h.HookType}] {h.ModuleName}!{h.FunctionName} @ {h.AddressHex}");
                        if (!string.IsNullOrWhiteSpace(h.Details))
                            sb.AppendLine($"      Details: {h.Details}");
                        if (!string.IsNullOrWhiteSpace(h.OriginalBytesHex) || !string.IsNullOrWhiteSpace(h.PatchedBytesHex))
                            sb.AppendLine($"      Disk:    {h.OriginalBytesHex}  |  Memory: {h.PatchedBytesHex}");
                    }
                }
            }

            if (info.ProcessTree != null && info.ProcessTree.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"--- Process Tree ({info.ProcessTree.Count}) ---");
                foreach (var n in info.ProcessTree)
                {
                    sb.AppendLine($"  {new string(' ', n.Depth * 2)}{n.ProcessName} (PID {n.Pid}){(n.IsTarget ? " [TARGET]" : "")} {n.ImagePath}");
                }
            }

            if (info.MemoryAnomalies != null && info.MemoryAnomalies.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"--- Memory / Injection Scan ({info.MemoryAnomalies.Count}) ---");
                foreach (var m in info.MemoryAnomalies)
                {
                    sb.AppendLine($"  {m.BaseAddressHex} ({m.RegionSize:N0} B) {m.MemoryType} {m.Protection} - {m.Reason}");
                    if (!string.IsNullOrWhiteSpace(m.StartingBytesHex))
                        sb.AppendLine($"      Start Hex: {PeForensicAnalyzer.FormatSingleLineHexPreview(m.StartingBytesHex, 16)}");
                }
            }

            if (info.Modules != null && info.Modules.Count > 0)
            {
                int nonWin = info.Modules.Count(m => m.IsOutsideWindowsDir);
                int unsignedNonWin = info.Modules.Count(m => m.IsOutsideWindowsDir && string.IsNullOrEmpty(m.Signer));
                sb.AppendLine();
                sb.AppendLine($"--- Loaded Modules ({info.Modules.Count} total, {nonWin} non-Windows, {unsignedNonWin} unsigned non-Windows) ---");
                foreach (var mod in info.Modules.Where(m => m.IsOutsideWindowsDir).Take(25))
                {
                    sb.AppendLine($"  {mod.ModuleName,-26} {mod.BaseAddressHex,-14} {(string.IsNullOrEmpty(mod.Signer) ? "(Unsigned)" : mod.Signer)}");
                }
            }

            if (info.NetworkConnections != null && info.NetworkConnections.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"--- Active TCP Connections ({info.NetworkConnections.Count}) ---");
                foreach (var c in info.NetworkConnections)
                {
                    sb.AppendLine($"  {c.LocalEndpoint,-24} -> {c.RemoteEndpoint,-24} {c.State}");
                }
            }

            if (!string.IsNullOrWhiteSpace(info.ErrorMessage))
            {
                sb.AppendLine();
                sb.AppendLine($"Notes: {info.ErrorMessage}");
            }

            return sb.ToString();
        }

        private static Dictionary<int, PROCESSENTRY32W> CaptureProcessSnapshot()
        {
            var dict = new Dictionary<int, PROCESSENTRY32W>();
            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1))
                return dict;

            try
            {
                var pe = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W)) };
                if (Process32FirstW(snap, ref pe))
                {
                    do
                    {
                        dict[(int)pe.th32ProcessID] = pe;
                        pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                    } while (Process32NextW(snap, ref pe));
                }
            }
            finally
            {
                CloseHandle(snap);
            }
            return dict;
        }

        private static void BuildProcessTree(int targetPid, Dictionary<int, PROCESSENTRY32W> snapshot, ProcessForensicInfo info)
        {
            var chain = new List<PROCESSENTRY32W>();
            var visited = new HashSet<int>();
            int cur = targetPid;

            while (cur > 0 && visited.Add(cur) && snapshot.TryGetValue(cur, out var pe))
            {
                chain.Add(pe);
                if (pe.th32ParentProcessID == pe.th32ProcessID) break;
                cur = (int)pe.th32ParentProcessID;
                if (chain.Count > 20) break;
            }

            chain.Reverse();
            for (int i = 0; i < chain.Count; i++)
            {
                var p = chain[i];
                int pPid = (int)p.th32ProcessID;
                info.ProcessTree.Add(new ProcessTreeNode
                {
                    Pid = pPid,
                    ParentPid = (int)p.th32ParentProcessID,
                    ProcessName = p.szExeFile,
                    ImagePath = TryGetProcessImagePath(pPid),
                    Depth = i,
                    IsTarget = pPid == targetPid
                });
            }

            // Also include direct children of targetPid
            int childDepth = Math.Max(1, chain.Count);
            foreach (var kv in snapshot)
            {
                if ((int)kv.Value.th32ParentProcessID == targetPid && kv.Key != targetPid)
                {
                    info.ProcessTree.Add(new ProcessTreeNode
                    {
                        Pid = kv.Key,
                        ParentPid = targetPid,
                        ProcessName = kv.Value.szExeFile,
                        ImagePath = TryGetProcessImagePath(kv.Key),
                        Depth = childDepth,
                        IsTarget = false
                    });
                }
            }
        }

        private static void PopulateTokenDetails(int pid, ProcessForensicInfo info)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return;

            IntPtr hToken = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(hProc, TOKEN_QUERY, out hToken))
                    return;

                // User / Owner
                GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, out uint userLen);
                if (userLen > 0)
                {
                    IntPtr buf = Marshal.AllocHGlobal((int)userLen);
                    try
                    {
                        if (GetTokenInformation(hToken, TokenUser, buf, userLen, out _))
                        {
                            var sidAndAttr = (SID_AND_ATTRIBUTES)Marshal.PtrToStructure(buf, typeof(SID_AND_ATTRIBUTES));
                            var sid = new SecurityIdentifier(sidAndAttr.Sid);
                            try { info.UserName = sid.Translate(typeof(NTAccount)).Value; }
                            catch { info.UserName = sid.Value; }
                        }
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }

                // Integrity Level
                GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0, out uint ilLen);
                if (ilLen > 0)
                {
                    IntPtr buf = Marshal.AllocHGlobal((int)ilLen);
                    try
                    {
                        if (GetTokenInformation(hToken, TokenIntegrityLevel, buf, ilLen, out _))
                        {
                            var sidAndAttr = (SID_AND_ATTRIBUTES)Marshal.PtrToStructure(buf, typeof(SID_AND_ATTRIBUTES));
                            IntPtr countPtr = GetSidSubAuthorityCount(sidAndAttr.Sid);
                            byte subCount = Marshal.ReadByte(countPtr);
                            if (subCount > 0)
                            {
                                IntPtr ridPtr = GetSidSubAuthority(sidAndAttr.Sid, (uint)(subCount - 1));
                                uint rid = (uint)Marshal.ReadInt32(ridPtr);
                                info.IntegrityLevel = MapIntegrityRid(rid);
                            }
                        }
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
            }
            catch { }
            finally
            {
                if (hToken != IntPtr.Zero) CloseHandle(hToken);
                CloseHandle(hProc);
            }
        }

        private static string MapIntegrityRid(uint rid)
        {
            if (rid >= 0x4000) return "System (0x" + rid.ToString("X") + ")";
            if (rid >= 0x3000) return "High / Elevated (0x" + rid.ToString("X") + ")";
            if (rid >= 0x2000) return "Medium (0x" + rid.ToString("X") + ")";
            if (rid >= 0x1000) return "Low (0x" + rid.ToString("X") + ")";
            return "Untrusted (0x" + rid.ToString("X") + ")";
        }

        private static void ScanMemoryForInjectionAnomalies(int pid, ProcessForensicInfo info)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero) return;

            try
            {
                long address = 0;
                long maxAddress = IntPtr.Size == 8 ? 0x00007FFFFFFFFFFFL : 0x7FFFFFFFL;
                UIntPtr mbiSize = (UIntPtr)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
                int scannedRegions = 0;

                while (address < maxAddress && scannedRegions < 8192 && info.MemoryAnomalies.Count < 40)
                {
                    UIntPtr ret = VirtualQueryEx(hProc, new IntPtr(address), out MEMORY_BASIC_INFORMATION mbi, mbiSize);
                    if (ret == UIntPtr.Zero)
                        break;

                    scannedRegions++;
                    long regionSize = (long)mbi.RegionSize.ToUInt64();
                    if (regionSize <= 0) break;

                    if (mbi.State == MEM_COMMIT)
                    {
                        uint baseProt = mbi.Protect & 0xFF;
                        bool isRwx = baseProt == PAGE_EXECUTE_READWRITE;
                        bool isExec = isRwx || baseProt == PAGE_EXECUTE || baseProt == PAGE_EXECUTE_READ || baseProt == PAGE_EXECUTE_WRITECOPY;

                        if (mbi.Type == MEM_PRIVATE && isRwx)
                        {
                            CaptureMemoryPreview(hProc, mbi.BaseAddress, regionSize, out string startHex, out string hint);
                            string reason = "RWX private memory — classic shellcode / reflective DLL / JIT indicator";
                            if (!string.IsNullOrEmpty(hint))
                                reason = $"[{hint}] " + reason;

                            info.MemoryAnomalies.Add(new MemoryAnomalyInfo
                            {
                                BaseAddressHex = "0x" + mbi.BaseAddress.ToInt64().ToString("X"),
                                RegionSize = regionSize,
                                MemoryType = "MEM_PRIVATE",
                                Protection = "PAGE_EXECUTE_READWRITE (RWX)",
                                Reason = reason,
                                StartingBytesHex = startHex,
                                DetectedContentHint = hint
                            });
                        }
                        else if (mbi.Type == MEM_PRIVATE && isExec)
                        {
                            CaptureMemoryPreview(hProc, mbi.BaseAddress, regionSize, out string startHex, out string hint);
                            string reason = "Unbacked executable private memory (not backed by an on-disk image)";
                            if (!string.IsNullOrEmpty(hint))
                                reason = $"[{hint}] " + reason;

                            info.MemoryAnomalies.Add(new MemoryAnomalyInfo
                            {
                                BaseAddressHex = "0x" + mbi.BaseAddress.ToInt64().ToString("X"),
                                RegionSize = regionSize,
                                MemoryType = "MEM_PRIVATE",
                                Protection = FormatProtection(baseProt),
                                Reason = reason,
                                StartingBytesHex = startHex,
                                DetectedContentHint = hint
                            });
                        }
                        else if (mbi.Type == MEM_IMAGE && isRwx)
                        {
                            CaptureMemoryPreview(hProc, mbi.BaseAddress, regionSize, out string startHex, out string hint);
                            string reason = "Writable + executable image section (possible hollowing / inline hook)";
                            if (!string.IsNullOrEmpty(hint))
                                reason = $"[{hint}] " + reason;

                            info.MemoryAnomalies.Add(new MemoryAnomalyInfo
                            {
                                BaseAddressHex = "0x" + mbi.BaseAddress.ToInt64().ToString("X"),
                                RegionSize = regionSize,
                                MemoryType = "MEM_IMAGE",
                                Protection = "PAGE_EXECUTE_READWRITE (RWX)",
                                Reason = reason,
                                StartingBytesHex = startHex,
                                DetectedContentHint = hint
                            });
                        }
                    }

                    long next = mbi.BaseAddress.ToInt64() + regionSize;
                    if (next <= address) break;
                    address = next;
                }
            }
            catch { }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static void CaptureMemoryPreview(
            IntPtr hProc,
            IntPtr baseAddress,
            long regionSize,
            out string startingBytesHex,
            out string contentHint)
        {
            startingBytesHex = null;
            contentHint = null;
            if (regionSize <= 0) return;

            try
            {
                int probeSize = (int)Math.Min(4096L, regionSize);
                var buf = new byte[probeSize];
                IntPtr bytesRead = IntPtr.Zero;
                bool ok = ReadProcessMemory(hProc, baseAddress, buf, probeSize, out bytesRead) && bytesRead.ToInt64() > 0;

                if (!ok && probeSize > 256)
                {
                    probeSize = (int)Math.Min(256L, regionSize);
                    buf = new byte[probeSize];
                    ok = ReadProcessMemory(hProc, baseAddress, buf, probeSize, out bytesRead) && bytesRead.ToInt64() > 0;
                }

                if (!ok) return;

                int validLen = (int)Math.Min(buf.Length, bytesRead.ToInt64());
                if (validLen <= 0) return;

                int previewLen = Math.Min(256, validLen);
                startingBytesHex = PeForensicAnalyzer.BytesToCompactHex(buf, previewLen);
                contentHint = PeForensicAnalyzer.ClassifyMemoryBytes(buf, validLen);
            }
            catch
            {
                // Best-effort memory preview
            }
        }

        private static void PopulateTcpConnections(int pid, ProcessForensicInfo info)
        {
            int bufferSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (bufferSize <= 0) return;

            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                if (GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                    return;

                int rowCount = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));

                for (int i = 0; i < rowCount && info.NetworkConnections.Count < 50; i++)
                {
                    var row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    if (row.owningPid == pid)
                    {
                        var localIp = new IPAddress(row.localAddr);
                        var remoteIp = new IPAddress(row.remoteAddr);
                        info.NetworkConnections.Add(new TcpConnectionInfo
                        {
                            LocalEndpoint = $"{localIp}:{row.LocalPort}",
                            RemoteEndpoint = $"{remoteIp}:{row.RemotePort}",
                            State = MapTcpState(row.state)
                        });
                    }
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static void PopulateFileIntelligence(string filePath, ProcessForensicInfo info)
        {
            try
            {
                var fi = new FileInfo(filePath);
                info.FileSizeBytes = fi.Length;

                using (var sha = SHA256.Create())
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    info.Sha256 = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
                }

                var fvi = FileVersionInfo.GetVersionInfo(filePath);
                info.CompanyName = fvi.CompanyName;
                info.FileDescription = fvi.FileDescription;
                info.FileVersion = fvi.FileVersion;

                VerifyAuthenticode(filePath, info);

                // PE header forensic analysis (PDB path, compile timestamp, virtual vs physical sizes, RWX sections, entropy)
                var pe = PeForensicAnalyzer.AnalyzeFile(filePath);
                if (pe.IsValidPe)
                {
                    info.PdbPath = pe.PdbPath;
                    info.PeArchitecture = pe.Architecture;
                    info.PeCompileTimestampUtc = pe.CompileTimestampUtc;
                    info.PeHasReproDebug = pe.HasReproDebug;
                    info.PeSections = pe.Sections;
                    info.PeHeaderAnomalies = pe.Anomalies;
                }

                // Bounded fallback string sample (in case the user-session notifier cannot read the PE path directly)
                info.FallbackStrings = PeForensicAnalyzer.ExtractStringsFromFile(filePath, minLength: 4, maxStrings: 1500, maxReadBytes: 4 * 1024 * 1024);
            }
            catch (Exception ex)
            {
                info.ErrorMessage = "File metadata partial: " + ex.Message;
            }
        }

        private static void VerifyAuthenticode(string filePath, ProcessForensicInfo info)
        {
            info.SignerSubject = TryGetSignerSubject(filePath);

            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                pcwszFilePath = filePath
            };

            IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                var wvt = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = 2,          // WTD_UI_NONE
                    fdwRevocationChecks = 0, // WTD_REVOKE_NONE (fast offline check)
                    dwUnionChoice = 1,       // WTD_CHOICE_FILE
                    pFile = fileInfoPtr,
                    dwStateAction = 1,       // WTD_STATEACTION_VERIFY
                    dwProvFlags = 0x00000100 // WTD_CACHE_ONLY_URL_RETRIEVAL
                };

                var actionGuid = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
                uint status = WinVerifyTrust(IntPtr.Zero, actionGuid, ref wvt);

                // Clean up state handle
                wvt.dwStateAction = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(IntPtr.Zero, actionGuid, ref wvt);

                if (status == 0)
                    info.AuthenticodeStatus = "Valid Trusted Signature";
                else if (status == 0x800B0100u)
                    info.AuthenticodeStatus = "Unsigned (No Signature)";
                else
                    info.AuthenticodeStatus = $"Untrusted / Invalid Signature (0x{status:X8})";
            }
            catch
            {
                info.AuthenticodeStatus = string.IsNullOrEmpty(info.SignerSubject) ? "Unsigned / Unknown" : "Signed (Unverified)";
            }
            finally
            {
                Marshal.FreeHGlobal(fileInfoPtr);
            }
        }

        private static string TryGetSignerSubject(string filePath)
        {
            try
            {
                using (var cert = X509Certificate.CreateFromSignedFile(filePath))
                {
                    return cert.Subject;
                }
            }
            catch
            {
                return null;
            }
        }

        private static void ComputeRiskIndicators(ProcessForensicInfo info)
        {
            if (!string.IsNullOrEmpty(info.AuthenticodeStatus) &&
                !info.AuthenticodeStatus.StartsWith("Valid", StringComparison.OrdinalIgnoreCase))
            {
                info.RiskIndicators.Add($"[HIGH] Executable is {info.AuthenticodeStatus}");
            }

            // PE Header suspicious trait indicators (timestamp, virtual vs raw size, RWX sections, packer names, entropy, etc.)
            if (info.PeHeaderAnomalies != null && info.PeHeaderAnomalies.Count > 0)
            {
                foreach (string peAnomaly in info.PeHeaderAnomalies)
                {
                    if (!string.IsNullOrWhiteSpace(peAnomaly))
                        info.RiskIndicators.Add(peAnomaly);
                }
            }

            // In-memory Hook / Code Patch detection indicator (pe-sieve style)
            if (info.DetectedHooks != null && info.DetectedHooks.Count > 0)
            {
                var sampleNames = info.DetectedHooks
                    .Take(3)
                    .Select(h => $"{h.HookType} in {h.ModuleName}!{h.FunctionName}")
                    .ToList();
                string suffix = info.DetectedHooks.Count > 3 ? $" (+{info.DetectedHooks.Count - 3} more)" : "";
                info.RiskIndicators.Add(
                    $"[HIGH] {info.DetectedHooks.Count} in-memory hook(s) / patch(es) detected (pe-sieve scan): {string.Join("; ", sampleNames)}{suffix}");
            }
            else if (info.HookScanExecuted)
            {
                info.RiskIndicators.Add(
                    $"[INFO] Hook scan (pe-sieve style): 0 inline/IAT hooks detected across {info.HookScanModuleCount} module(s)");
            }

            int injectedPeRegions = info.MemoryAnomalies.Count(m =>
                m.MemoryType == "MEM_PRIVATE" &&
                !string.IsNullOrEmpty(m.DetectedContentHint) &&
                (m.DetectedContentHint.IndexOf("PE Image", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 m.DetectedContentHint.IndexOf("MZ Header", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 m.DetectedContentHint.IndexOf("Stomped PE", StringComparison.OrdinalIgnoreCase) >= 0));
            if (injectedPeRegions > 0)
            {
                info.RiskIndicators.Add(
                    $"[HIGH] {injectedPeRegions} unbacked private executable region(s) contain an MZ/PE header (strong reflective DLL / manual-mapping indicator)");
            }

            int rwxPrivate = info.MemoryAnomalies.Count(m => m.MemoryType == "MEM_PRIVATE" && m.Protection.Contains("RWX"));
            if (rwxPrivate > 0)
            {
                info.RiskIndicators.Add($"[HIGH] {rwxPrivate} RWX MEM_PRIVATE region(s) detected (possible shellcode / reflective injection; also seen in .NET/JIT runtimes)");
            }

            int rwxImage = info.MemoryAnomalies.Count(m => m.MemoryType == "MEM_IMAGE");
            if (rwxImage > 0)
            {
                info.RiskIndicators.Add($"[HIGH] {rwxImage} RWX MEM_IMAGE section(s) detected (possible process hollowing / inline hooking)");
            }

            if (!string.IsNullOrEmpty(info.ImagePath))
            {
                string lower = info.ImagePath.ToLowerInvariant();
                if (lower.Contains(@"\temp\") || lower.Contains(@"\appdata\") || lower.Contains(@"\downloads\") || lower.Contains(@"\public\"))
                {
                    info.RiskIndicators.Add("[MEDIUM] Running from user-writable staging path (Temp / AppData / Downloads / Public)");
                }
            }

            int unsignedNonWinModules = info.Modules.Count(m => m.IsOutsideWindowsDir && string.IsNullOrEmpty(m.Signer));
            if (unsignedNonWinModules > 0)
            {
                info.RiskIndicators.Add($"[MEDIUM] {unsignedNonWinModules} unsigned non-Windows module(s) loaded in process space");
            }

            if (info.NetworkConnections.Any(c => !c.RemoteEndpoint.StartsWith("0.0.0.0") && !c.RemoteEndpoint.StartsWith("127.0.0.1")))
            {
                info.RiskIndicators.Add("[INFO] Process holds active non-loopback network connection(s)");
            }

            if (info.RiskIndicators.Count == 0)
            {
                info.RiskIndicators.Add("[LOW] No obvious structural anomalies flagged; review VirusTotal & process tree.");
            }
        }

        private static string TryGetCommandLine(int pid)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}"))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject mo in results)
                    {
                        return mo["CommandLine"] as string;
                    }
                }
            }
            catch { }
            return null;
        }

        private static string FormatProtection(uint prot)
        {
            switch (prot)
            {
                case PAGE_EXECUTE: return "PAGE_EXECUTE";
                case PAGE_EXECUTE_READ: return "PAGE_EXECUTE_READ (RX)";
                case PAGE_EXECUTE_READWRITE: return "PAGE_EXECUTE_READWRITE (RWX)";
                case PAGE_EXECUTE_WRITECOPY: return "PAGE_EXECUTE_WRITECOPY (WCX)";
                default: return "0x" + prot.ToString("X");
            }
        }

        private static string MapTcpState(uint state)
        {
            switch (state)
            {
                case 1: return "CLOSED";
                case 2: return "LISTEN";
                case 3: return "SYN_SENT";
                case 4: return "SYN_RCVD";
                case 5: return "ESTABLISHED";
                case 6: return "FIN_WAIT1";
                case 7: return "FIN_WAIT2";
                case 8: return "CLOSE_WAIT";
                case 9: return "CLOSING";
                case 10: return "LAST_ACK";
                case 11: return "TIME_WAIT";
                case 12: return "DELETE_TCB";
                default: return state.ToString();
            }
        }

        private static string SanitizeFileName(string name)
        {
            foreach (char c in Path.GetInvalidFileNameChars())
            {
                name = name.Replace(c, '_');
            }
            return name;
        }
    }
}
