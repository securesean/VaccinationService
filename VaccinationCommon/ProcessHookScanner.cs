using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace VaccinationCommon
{
    /// <summary>
    /// Performs pe-sieve-inspired in-memory hook & code modification detection against a live process:
    ///   1. Inline Hook / Code Patch Scan: compares exported function prologues of loaded modules
    ///      in target process memory against their on-disk PE images (after applying base relocations
    ///      and excluding IAT / LoadConfig regions). Resolves JMP/CALL detour targets.
    ///   2. IAT Hook Scan: inspects the live Import Address Table (FirstThunk) of the main module
    ///      and non-Windows modules for pointers redirected to unbacked memory or unexpected non-Windows DLLs.
    ///   3. Main Module PE Header Integrity: detects MZ/PE header stomping or modified AddressOfEntryPoint.
    /// </summary>
    public static class ProcessHookScanner
    {
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint LIST_MODULES_ALL = 0x03;
        private const uint IMAGE_SCN_MEM_EXECUTE = 0x20000000u;

        // High-value Windows DLLs commonly targeted by malware/EDR/evasion inline hooks (AMSI, ETW, WinAPI)
        private static readonly HashSet<string> PrioritySystemDlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ntdll.dll",
            "kernel32.dll",
            "kernelbase.dll",
            "user32.dll",
            "advapi32.dll",
            "ws2_32.dll",
            "wininet.dll",
            "winhttp.dll",
            "amsi.dll",
            "crypt32.dll",
            "secur32.dll",
            "sspicli.dll",
            "ole32.dll",
            "combase.dll",
            "shell32.dll",
            "ucrtbase.dll",
            "msvcrt.dll",
            "bcrypt.dll",
            "ncrypt.dll",
            "wldp.dll",
            "win32u.dll",
            "gdi32.dll",
            "clr.dll",
            "coreclr.dll"
        };

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadProcessMemory(
            IntPtr hProcess,
            IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer,
            int dwSize,
            out IntPtr lpNumberOfBytesRead);

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumProcessModulesEx(
            IntPtr hProcess,
            [Out] IntPtr[] lphModule,
            uint cb,
            out uint lpcbNeeded,
            uint dwFilterFlag);

        [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetModuleFileNameExW(
            IntPtr hProcess,
            IntPtr hModule,
            StringBuilder lpFilename,
            uint nSize);

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetModuleInformation(
            IntPtr hProcess,
            IntPtr hModule,
            out MODULEINFO lpmodinfo,
            uint cb);

        [StructLayout(LayoutKind.Sequential)]
        private struct MODULEINFO
        {
            public IntPtr lpBaseOfDll;
            public uint SizeOfImage;
            public IntPtr EntryPoint;
        }

        private sealed class LiveModule
        {
            public string Name;
            public string FilePath;
            public ulong BaseAddress;
            public uint SizeOfImage;
            public bool IsOutsideWindowsDir;
            public bool IsMainModule;
        }

        private sealed class SectionRec
        {
            public string Name;
            public uint VirtualSize;
            public uint VirtualAddress;
            public uint SizeOfRawData;
            public uint PointerToRawData;
            public uint Characteristics;
        }

        private sealed class ParsedDiskPe
        {
            public byte[] RawBytes;
            public bool IsPe32Plus;
            public ulong ImageBase;
            public uint AddressOfEntryPoint;
            public uint SizeOfHeaders;
            public uint SizeOfImage;
            public uint ExportRva, ExportSize;
            public uint ImportRva, ImportSize;
            public uint RelocRva, RelocSize;
            public uint LoadConfigRva, LoadConfigSize;
            public uint IatRva, IatSize;
            public uint ClrRva, ClrSize;
            public List<SectionRec> Sections = new List<SectionRec>();
        }

        public static void ScanProcessHooks(int pid, ProcessForensicInfo info, int maxFindings = 60)
        {
            if (pid <= 4 || info == null)
                return;

            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero)
                return;

            try
            {
                var modules = EnumerateLiveModules(hProc, info);
                if (modules.Count == 0)
                    return;

                info.HookScanExecuted = true;

                // Select modules to scan: main module + priority Windows DLLs + non-Windows modules (capped at 64)
                var toScan = new List<LiveModule>();
                foreach (var m in modules)
                {
                    if (m.IsMainModule || PrioritySystemDlls.Contains(m.Name))
                    {
                        toScan.Add(m);
                    }
                }
                foreach (var m in modules)
                {
                    if (!m.IsMainModule && !PrioritySystemDlls.Contains(m.Name) && m.IsOutsideWindowsDir)
                    {
                        toScan.Add(m);
                    }
                }
                if (toScan.Count > 64)
                    toScan = toScan.Take(64).ToList();

                int scannedCount = 0;
                foreach (var mod in toScan)
                {
                    if (info.DetectedHooks.Count >= maxFindings)
                        break;

                    if (string.IsNullOrWhiteSpace(mod.FilePath) || !File.Exists(mod.FilePath))
                        continue;

                    ParsedDiskPe diskPe = LoadDiskPe(mod.FilePath);
                    if (diskPe == null)
                        continue;

                    scannedCount++;

                    // 1. Main module header & entry point integrity check (hollowing / header stomping)
                    if (mod.IsMainModule)
                    {
                        CheckMainModuleHeaderIntegrity(hProc, mod, diskPe, info.DetectedHooks, maxFindings);
                    }

                    // 2. Exported function inline hook / patch scan
                    if (diskPe.ExportRva != 0 && diskPe.ExportSize != 0 && info.DetectedHooks.Count < maxFindings)
                    {
                        ScanModuleExportedHooks(hProc, mod, diskPe, modules, info.DetectedHooks, maxFindings);
                    }

                    // 3. IAT hook scan on main module and non-Windows modules (skip CLR-only managed PEs with tiny stubs)
                    if ((mod.IsMainModule || mod.IsOutsideWindowsDir) &&
                        diskPe.ImportRva != 0 && diskPe.ImportSize != 0 &&
                        info.DetectedHooks.Count < maxFindings)
                    {
                        ScanModuleIatHooks(hProc, mod, diskPe, modules, info.DetectedHooks, maxFindings);
                    }
                }

                info.HookScanModuleCount = scannedCount;
            }
            catch
            {
                // Best-effort forensic scan
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static List<LiveModule> EnumerateLiveModules(IntPtr hProc, ProcessForensicInfo info)
        {
            var list = new List<LiveModule>();
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";

            var handles = new IntPtr[1024];
            if (EnumProcessModulesEx(hProc, handles, (uint)(handles.Length * IntPtr.Size), out uint needed, LIST_MODULES_ALL))
            {
                int count = (int)Math.Min(handles.Length, needed / (uint)IntPtr.Size);
                var sb = new StringBuilder(1024);
                for (int i = 0; i < count; i++)
                {
                    IntPtr hMod = handles[i];
                    if (hMod == IntPtr.Zero) continue;

                    sb.Clear();
                    if (GetModuleFileNameExW(hProc, hMod, sb, (uint)sb.Capacity) == 0)
                        continue;

                    string path = NormalizeDevicePath(sb.ToString());
                    uint sizeOfImage = 0;
                    ulong baseAddr = unchecked((ulong)hMod.ToInt64());
                    if (GetModuleInformation(hProc, hMod, out MODULEINFO mi, (uint)Marshal.SizeOf(typeof(MODULEINFO))))
                    {
                        baseAddr = unchecked((ulong)mi.lpBaseOfDll.ToInt64());
                        sizeOfImage = mi.SizeOfImage;
                    }

                    string name = Path.GetFileName(path);
                    bool outsideWin = !string.IsNullOrEmpty(path) &&
                                      !path.StartsWith(winDir, StringComparison.OrdinalIgnoreCase);

                    list.Add(new LiveModule
                    {
                        Name = name,
                        FilePath = path,
                        BaseAddress = baseAddr,
                        SizeOfImage = sizeOfImage,
                        IsOutsideWindowsDir = outsideWin,
                        IsMainModule = i == 0 || (!string.IsNullOrEmpty(info.ImagePath) &&
                                                  string.Equals(path, info.ImagePath, StringComparison.OrdinalIgnoreCase))
                    });
                }
            }

            // Fallback to ProcessForensicInfo.Modules if EnumProcessModulesEx returned nothing
            if (list.Count == 0 && info.Modules != null)
            {
                for (int i = 0; i < info.Modules.Count; i++)
                {
                    var m = info.Modules[i];
                    ulong baseAddr = ParseHexUInt64(m.BaseAddressHex);
                    if (baseAddr == 0) continue;
                    list.Add(new LiveModule
                    {
                        Name = m.ModuleName ?? Path.GetFileName(m.FilePath ?? ""),
                        FilePath = m.FilePath,
                        BaseAddress = baseAddr,
                        SizeOfImage = (uint)Math.Max(0, m.SizeBytes),
                        IsOutsideWindowsDir = m.IsOutsideWindowsDir,
                        IsMainModule = i == 0
                    });
                }
            }

            return list;
        }

        private static void CheckMainModuleHeaderIntegrity(
            IntPtr hProc,
            LiveModule mod,
            ParsedDiskPe diskPe,
            List<HookFindingInfo> findings,
            int maxFindings)
        {
            if (findings.Count >= maxFindings) return;

            int headerLen = (int)Math.Min(Math.Max(diskPe.SizeOfHeaders, 0x400u), 4096u);
            byte[] memHeader = new byte[headerLen];
            if (!TryReadMemory(hProc, mod.BaseAddress, memHeader, headerLen))
                return;

            // Check MZ signature
            if (memHeader[0] != 0x4D || memHeader[1] != 0x5A)
            {
                findings.Add(new HookFindingInfo
                {
                    ModuleName = mod.Name,
                    FunctionName = "PE Header",
                    HookType = "PE Header Stomping",
                    AddressHex = "0x" + mod.BaseAddress.ToString("X"),
                    OriginalBytesHex = "4D 5A",
                    PatchedBytesHex = PeForensicAnalyzer.BytesToSpacedHex(memHeader, 0, Math.Min(8, headerLen)),
                    Details = "In-memory DOS 'MZ' signature was erased or overwritten (anti-dump / header stomping)"
                });
                return;
            }

            int peOff = BitConverter.ToInt32(memHeader, 0x3C);
            if (peOff < 0x40 || peOff + 24 + 20 > headerLen ||
                memHeader[peOff] != 0x50 || memHeader[peOff + 1] != 0x45 ||
                memHeader[peOff + 2] != 0x00 || memHeader[peOff + 3] != 0x00)
            {
                findings.Add(new HookFindingInfo
                {
                    ModuleName = mod.Name,
                    FunctionName = "PE Header",
                    HookType = "PE Header Stomping",
                    AddressHex = "0x" + mod.BaseAddress.ToString("X"),
                    Details = "In-memory NT 'PE\\0\\0' header is missing or corrupted compared to on-disk image"
                });
                return;
            }

            uint memEp = BitConverter.ToUInt32(memHeader, peOff + 24 + 16);
            if (diskPe.AddressOfEntryPoint != 0 && memEp != diskPe.AddressOfEntryPoint)
            {
                findings.Add(new HookFindingInfo
                {
                    ModuleName = mod.Name,
                    FunctionName = "AddressOfEntryPoint",
                    HookType = "PE Header Modified",
                    AddressHex = "0x" + (mod.BaseAddress + (ulong)(peOff + 40)).ToString("X"),
                    OriginalBytesHex = "0x" + diskPe.AddressOfEntryPoint.ToString("X"),
                    PatchedBytesHex = "0x" + memEp.ToString("X"),
                    Details = $"In-memory AddressOfEntryPoint (0x{memEp:X}) differs from on-disk PE (0x{diskPe.AddressOfEntryPoint:X}) — possible process hollowing"
                });
            }
        }

        private static void ScanModuleExportedHooks(
            IntPtr hProc,
            LiveModule mod,
            ParsedDiskPe diskPe,
            List<LiveModule> allModules,
            List<HookFindingInfo> findings,
            int maxFindings)
        {
            int exportFileOff = RvaToFileOffset(diskPe.ExportRva, diskPe);
            if (exportFileOff < 0 || exportFileOff + 40 > diskPe.RawBytes.Length)
                return;

            uint numFunctions = BitConverter.ToUInt32(diskPe.RawBytes, exportFileOff + 20);
            uint numNames = BitConverter.ToUInt32(diskPe.RawBytes, exportFileOff + 24);
            uint addrOfFunctionsRva = BitConverter.ToUInt32(diskPe.RawBytes, exportFileOff + 28);
            uint addrOfNamesRva = BitConverter.ToUInt32(diskPe.RawBytes, exportFileOff + 32);
            uint addrOfOrdinalsRva = BitConverter.ToUInt32(diskPe.RawBytes, exportFileOff + 36);

            if (numFunctions == 0 || numFunctions > 32768)
                return;

            int funcsOff = RvaToFileOffset(addrOfFunctionsRva, diskPe);
            if (funcsOff < 0 || funcsOff + (int)(numFunctions * 4) > diskPe.RawBytes.Length)
                return;

            // Map ordinal index -> function name
            var ordinalToName = new Dictionary<int, string>();
            int namesOff = RvaToFileOffset(addrOfNamesRva, diskPe);
            int ordsOff = RvaToFileOffset(addrOfOrdinalsRva, diskPe);
            if (namesOff >= 0 && ordsOff >= 0)
            {
                int safeNames = (int)Math.Min(numNames, 32768u);
                for (int i = 0; i < safeNames; i++)
                {
                    if (namesOff + (i * 4) + 4 > diskPe.RawBytes.Length ||
                        ordsOff + (i * 2) + 2 > diskPe.RawBytes.Length)
                        break;

                    uint nameRva = BitConverter.ToUInt32(diskPe.RawBytes, namesOff + (i * 4));
                    ushort ordIdx = BitConverter.ToUInt16(diskPe.RawBytes, ordsOff + (i * 2));
                    int nameOff = RvaToFileOffset(nameRva, diskPe);
                    if (nameOff >= 0 && nameOff < diskPe.RawBytes.Length)
                    {
                        string fnName = ReadNullTerminatedAscii(diskPe.RawBytes, nameOff, 128);
                        if (!string.IsNullOrEmpty(fnName) && !ordinalToName.ContainsKey(ordIdx))
                            ordinalToName[ordIdx] = fnName;
                    }
                }
            }

            // Group exported functions by executable section so we only read each executable section once
            var execSections = diskPe.Sections
                .Where(s => (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 && s.SizeOfRawData > 0)
                .ToList();

            if (execSections.Count == 0)
                return;

            foreach (var sec in execSections)
            {
                if (findings.Count >= maxFindings)
                    break;

                uint secSpan = Math.Min(sec.SizeOfRawData, sec.VirtualSize > 0 ? sec.VirtualSize : sec.SizeOfRawData);
                // Cap individual executable section compare at 16 MB for responsiveness
                if (secSpan == 0 || secSpan > 16 * 1024 * 1024)
                    continue;
                if (sec.PointerToRawData + secSpan > diskPe.RawBytes.Length)
                    secSpan = (uint)Math.Max(0, diskPe.RawBytes.Length - (int)sec.PointerToRawData);
                if (secSpan < 16)
                    continue;

                // Collect exports pointing inside this executable section (excluding forwarded exports and IAT),
                // grouping ICF-folded aliases that share the exact same RVA
                var rvaToNames = new Dictionary<uint, List<string>>();
                var orderedRvas = new List<uint>();
                for (int idx = 0; idx < numFunctions; idx++)
                {
                    uint fnRva = BitConverter.ToUInt32(diskPe.RawBytes, funcsOff + (idx * 4));
                    if (fnRva == 0) continue;

                    // Skip forwarded exports (RVA points inside the Export Directory string table)
                    if (fnRva >= diskPe.ExportRva && fnRva < diskPe.ExportRva + diskPe.ExportSize)
                        continue;

                    // Skip anything inside IAT or LoadConfig
                    if (IsInsideRange(fnRva, diskPe.IatRva, diskPe.IatSize) ||
                        IsInsideRange(fnRva, diskPe.LoadConfigRva, diskPe.LoadConfigSize))
                        continue;

                    if (fnRva >= sec.VirtualAddress && fnRva + 16 <= sec.VirtualAddress + secSpan)
                    {
                        string fnName = ordinalToName.TryGetValue(idx, out string n) ? n : $"Ordinal#{idx + 1}";
                        if (!rvaToNames.TryGetValue(fnRva, out var nameList))
                        {
                            nameList = new List<string>();
                            rvaToNames[fnRva] = nameList;
                            orderedRvas.Add(fnRva);
                        }
                        if (nameList.Count < 3 && !nameList.Contains(fnName))
                        {
                            nameList.Add(fnName);
                        }
                    }
                }

                if (orderedRvas.Count == 0)
                    continue;

                // Copy clean on-disk section bytes and apply base relocations for this module's live base address
                var diskSec = new byte[secSpan];
                Buffer.BlockCopy(diskPe.RawBytes, (int)sec.PointerToRawData, diskSec, 0, (int)secSpan);
                var relocatedOffsets = ApplyRelocationsToSection(diskPe, sec, diskSec, mod.BaseAddress);

                // Read live in-memory section bytes (page-by-page tolerant helper so guarded pages don't fail the whole read)
                byte[] memSec = ReadMemoryRegionBestEffort(hProc, mod.BaseAddress + sec.VirtualAddress, (int)secSpan);
                if (memSec == null)
                    continue;

                foreach (uint fnRva in orderedRvas)
                {
                    if (findings.Count >= maxFindings)
                        break;

                    string fnName = string.Join(" / ", rvaToNames[fnRva]);
                    int relOff = (int)(fnRva - sec.VirtualAddress);
                    if (relOff < 0 || relOff + 16 > secSpan)
                        continue;

                    // Compare first 12 bytes (or 8 bytes for very short stubs), skipping any bytes touched by base relocations
                    int diffIndex = -1;
                    int compareLen = Math.Min(12, (int)secSpan - relOff);
                    for (int k = 0; k < compareLen; k++)
                    {
                        int secPos = relOff + k;
                        if (relocatedOffsets.Contains(secPos))
                            continue;
                        if (diskSec[secPos] != memSec[secPos])
                        {
                            diffIndex = k;
                            break;
                        }
                    }

                    if (diffIndex < 0)
                        continue;

                    // Only flag if the modification is a recognizable hook/patch/trampoline or starts right at function prologue (offset 0..4)
                    string hookType = ClassifyInlinePatch(memSec, relOff, diskSec, relOff, diskPe.IsPe32Plus, mod.BaseAddress + fnRva, out ulong targetAddr);
                    if (hookType == null)
                        continue;

                    // Resolve jump target and filter legitimate Windows 11 loader dynamic relocations:
                    //  - Import Optimization / Retpoline rewriting JMP [IAT] (FF 25) -> JMP rel32 (E9) into another Windows DLL
                    //  - Function Override (IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE) rewriting an existing E9 dispatch
                    //    thunk (e.g. ntdll!memset, ucrtbase!floor) into an E9 jump to an AVX2/SSE4.1 variant in the same DLL
                    string targetModName = null;
                    if (targetAddr != 0)
                    {
                        var targetMod = FindModuleContaining(allModules, targetAddr);
                        targetModName = targetMod != null ? targetMod.Name : "(Unbacked / Private Memory)";

                        bool diskWasIndirectThunk = diskSec[relOff] == 0xFF && diskSec[relOff + 1] == 0x25;
                        if (diskWasIndirectThunk && !mod.IsOutsideWindowsDir && targetMod != null && !targetMod.IsOutsideWindowsDir)
                        {
                            continue;
                        }

                        bool diskWasRelativeThunk = diskSec[relOff] == 0xE9 && memSec[relOff] == 0xE9;
                        if (diskWasRelativeThunk && !mod.IsOutsideWindowsDir && targetMod == mod)
                        {
                            continue;
                        }
                    }

                    findings.Add(new HookFindingInfo
                    {
                        ModuleName = mod.Name,
                        FunctionName = fnName,
                        HookType = hookType,
                        AddressHex = "0x" + (mod.BaseAddress + fnRva).ToString("X"),
                        TargetAddressHex = targetAddr != 0 ? "0x" + targetAddr.ToString("X") : "",
                        TargetModule = targetModName ?? "",
                        OriginalBytesHex = PeForensicAnalyzer.BytesToSpacedHex(diskSec, relOff, 12),
                        PatchedBytesHex = PeForensicAnalyzer.BytesToSpacedHex(memSec, relOff, 12),
                        Details = BuildInlineHookDetails(mod.Name, fnName, hookType, targetAddr, targetModName)
                    });
                }
            }
        }

        private static string ClassifyInlinePatch(
            byte[] mem,
            int memOff,
            byte[] disk,
            int diskOff,
            bool is64,
            ulong funcVa,
            out ulong targetAddr)
        {
            targetAddr = 0;
            byte m0 = mem[memOff];
            byte m1 = mem[memOff + 1];
            byte d0 = disk[diskOff];
            byte d1 = disk[diskOff + 1];

            // 1. Near relative JMP rel32 (E9 xx xx xx xx) — classic 5-byte detour
            if (m0 == 0xE9 && (d0 != 0xE9 || !BytesEqual(mem, memOff, disk, diskOff, 5)))
            {
                int rel32 = BitConverter.ToInt32(mem, memOff + 1);
                targetAddr = unchecked((ulong)((long)funcVa + 5 + rel32));
                return "Inline Hook (JMP rel32)";
            }

            // 2. Near relative CALL rel32 (E8 xx xx xx xx)
            if (m0 == 0xE8 && (d0 != 0xE8 || !BytesEqual(mem, memOff, disk, diskOff, 5)))
            {
                int rel32 = BitConverter.ToInt32(mem, memOff + 1);
                targetAddr = unchecked((ulong)((long)funcVa + 5 + rel32));
                return "Inline Hook (CALL rel32)";
            }

            // 3. Short JMP rel8 (EB xx) — classic hotpatch / detour
            if (m0 == 0xEB && (d0 != 0xEB || m1 != d1))
            {
                sbyte rel8 = unchecked((sbyte)m1);
                targetAddr = unchecked((ulong)((long)funcVa + 2 + rel8));
                return "Inline Hook (Short JMP)";
            }

            // 4. Indirect JMP [mem] (FF 25 xx xx xx xx)
            if (m0 == 0xFF && m1 == 0x25 && (d0 != 0xFF || d1 != 0x25 || !BytesEqual(mem, memOff, disk, diskOff, 6)))
            {
                return "Inline Hook (Indirect JMP)";
            }

            // 5. 64-bit absolute trampoline: MOV RAX/R10/R11, imm64; JMP/CALL/PUSH+RET
            // 48 B8 <imm64> FF E0  or  48 B8 <imm64> 50 C3  or  49 BB <imm64> 41 FF E3
            if (is64 && memOff + 12 <= mem.Length &&
                ((m0 == 0x48 && (m1 == 0xB8 || m1 == 0xB9 || m1 == 0xBA)) ||
                 (m0 == 0x49 && (m1 == 0xB8 || m1 == 0xBA || m1 == 0xBB))))
            {
                if (m0 != d0 || m1 != d1)
                {
                    targetAddr = BitConverter.ToUInt64(mem, memOff + 2);
                    return "Inline Hook (x64 Abs Trampoline)";
                }
            }

            // 6. 32-bit PUSH imm32; RET (68 xx xx xx xx C3)
            if (m0 == 0x68 && mem[memOff + 5] == 0xC3 && (d0 != 0x68 || disk[diskOff + 5] != 0xC3))
            {
                targetAddr = BitConverter.ToUInt32(mem, memOff + 1);
                return "Inline Hook (PUSH/RET Trampoline)";
            }

            // 7. Software breakpoint hook (INT 3 = 0xCC)
            if (m0 == 0xCC && d0 != 0xCC)
            {
                return "Breakpoint Hook (INT 3)";
            }

            // 8. Classic AMSI / ETW bypass patches at function entry:
            //    C3 (RET), C2 xx xx (RET imm16), 33 C0 C3 / 31 C0 C3 (XOR EAX,EAX; RET), B8 xx xx xx xx C3 (MOV EAX, imm32; RET)
            if (m0 == 0xC3 && d0 != 0xC3)
                return "Function Patch (Early RET / Bypass)";
            if (m0 == 0xC2 && d0 != 0xC2)
                return "Function Patch (Early RET imm16)";
            if ((m0 == 0x33 || m0 == 0x31) && m1 == 0xC0 && mem[memOff + 2] == 0xC3 && !BytesEqual(mem, memOff, disk, diskOff, 3))
                return "Function Patch (XOR EAX,EAX; RET)";
            if (m0 == 0xB8 && mem[memOff + 5] == 0xC3 && (d0 != 0xB8 || disk[diskOff + 5] != 0xC3))
                return "Function Patch (MOV EAX,imm32; RET)";

            // 9. Check for JMP/RET placed at offset +1..+4 (e.g. NOP + E9 or REX + patch)
            for (int k = 1; k <= 4 && memOff + k + 5 <= mem.Length; k++)
            {
                if (mem[memOff + k] == 0xE9 && disk[diskOff + k] != 0xE9)
                {
                    int rel32 = BitConverter.ToInt32(mem, memOff + k + 1);
                    targetAddr = unchecked((ulong)((long)funcVa + k + 5 + rel32));
                    return "Inline Hook (Offset JMP rel32)";
                }
            }

            // 10. Any direct modification to byte 0 of an exported function
            if (m0 != d0)
            {
                return "Patched Function Prologue";
            }

            return null;
        }

        private static void ScanModuleIatHooks(
            IntPtr hProc,
            LiveModule mod,
            ParsedDiskPe diskPe,
            List<LiveModule> allModules,
            List<HookFindingInfo> findings,
            int maxFindings)
        {
            int impOff = RvaToFileOffset(diskPe.ImportRva, diskPe);
            if (impOff < 0 || impOff + 20 > diskPe.RawBytes.Length)
                return;

            int ptrSize = diskPe.IsPe32Plus ? 8 : 4;
            int descCount = 0;

            while (impOff + 20 <= diskPe.RawBytes.Length && descCount < 128 && findings.Count < maxFindings)
            {
                uint origFirstThunk = BitConverter.ToUInt32(diskPe.RawBytes, impOff);
                uint nameRva = BitConverter.ToUInt32(diskPe.RawBytes, impOff + 12);
                uint firstThunk = BitConverter.ToUInt32(diskPe.RawBytes, impOff + 16);
                impOff += 20;
                descCount++;

                if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                    break;
                if (firstThunk == 0 || nameRva == 0)
                    continue;

                int dllNameOff = RvaToFileOffset(nameRva, diskPe);
                if (dllNameOff < 0 || dllNameOff >= diskPe.RawBytes.Length)
                    continue;

                string importedDll = ReadNullTerminatedAscii(diskPe.RawBytes, dllNameOff, 128);
                if (string.IsNullOrEmpty(importedDll))
                    continue;

                bool importedIsSystemDll = IsLikelySystemDllName(importedDll);

                // Count thunk slots from on-disk OriginalFirstThunk (or FirstThunk)
                uint lookupRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
                int lookupOff = RvaToFileOffset(lookupRva, diskPe);
                if (lookupOff < 0) continue;

                var importNames = new List<string>();
                int maxThunks = 512;
                for (int t = 0; t < maxThunks; t++)
                {
                    int entryOff = lookupOff + (t * ptrSize);
                    if (entryOff + ptrSize > diskPe.RawBytes.Length) break;

                    ulong val = diskPe.IsPe32Plus
                        ? BitConverter.ToUInt64(diskPe.RawBytes, entryOff)
                        : BitConverter.ToUInt32(diskPe.RawBytes, entryOff);
                    if (val == 0) break;

                    bool byOrdinal = diskPe.IsPe32Plus ? ((val & 0x8000000000000000UL) != 0) : ((val & 0x80000000UL) != 0);
                    if (byOrdinal)
                    {
                        importNames.Add($"Ordinal#{val & 0xFFFF}");
                    }
                    else
                    {
                        int ibnOff = RvaToFileOffset((uint)(val & 0xFFFFFFFFUL), diskPe);
                        string fn = (ibnOff >= 0 && ibnOff + 2 < diskPe.RawBytes.Length)
                            ? ReadNullTerminatedAscii(diskPe.RawBytes, ibnOff + 2, 128)
                            : $"Import#{t}";
                        importNames.Add(string.IsNullOrEmpty(fn) ? $"Import#{t}" : fn);
                    }
                }

                if (importNames.Count == 0)
                    continue;

                // Read live IAT pointers from process memory
                byte[] liveIat = new byte[importNames.Count * ptrSize];
                if (!TryReadMemory(hProc, mod.BaseAddress + firstThunk, liveIat, liveIat.Length))
                    continue;

                for (int t = 0; t < importNames.Count && findings.Count < maxFindings; t++)
                {
                    ulong resolvedAddr = diskPe.IsPe32Plus
                        ? BitConverter.ToUInt64(liveIat, t * ptrSize)
                        : BitConverter.ToUInt32(liveIat, t * ptrSize);

                    if (resolvedAddr == 0)
                        continue;

                    var targetMod = FindModuleContaining(allModules, resolvedAddr);
                    if (targetMod == null)
                    {
                        findings.Add(new HookFindingInfo
                        {
                            ModuleName = mod.Name,
                            FunctionName = $"{importedDll}!{importNames[t]}",
                            HookType = "IAT Hook",
                            AddressHex = "0x" + (mod.BaseAddress + firstThunk + (ulong)(t * ptrSize)).ToString("X"),
                            TargetAddressHex = "0x" + resolvedAddr.ToString("X"),
                            TargetModule = "(Unbacked / Private Memory)",
                            Details = $"IAT entry {importedDll}!{importNames[t]} in {mod.Name} points to 0x{resolvedAddr:X} outside any loaded module"
                        });
                    }
                    else if (importedIsSystemDll && targetMod.IsOutsideWindowsDir &&
                             !string.Equals(targetMod.Name, mod.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new HookFindingInfo
                        {
                            ModuleName = mod.Name,
                            FunctionName = $"{importedDll}!{importNames[t]}",
                            HookType = "IAT Hook",
                            AddressHex = "0x" + (mod.BaseAddress + firstThunk + (ulong)(t * ptrSize)).ToString("X"),
                            TargetAddressHex = "0x" + resolvedAddr.ToString("X"),
                            TargetModule = targetMod.Name,
                            Details = $"IAT entry {importedDll}!{importNames[t]} in {mod.Name} is redirected to non-Windows module '{targetMod.Name}' (0x{resolvedAddr:X})"
                        });
                    }
                }
            }
        }

        private static HashSet<int> ApplyRelocationsToSection(
            ParsedDiskPe pe,
            SectionRec sec,
            byte[] secBytes,
            ulong liveBaseAddress)
        {
            var touched = new HashSet<int>();
            if (pe.RelocRva == 0 || pe.RelocSize == 0)
                return touched;

            long delta = unchecked((long)(liveBaseAddress - pe.ImageBase));
            if (delta == 0)
                return touched;

            int relocOff = RvaToFileOffset(pe.RelocRva, pe);
            if (relocOff < 0 || relocOff >= pe.RawBytes.Length)
                return touched;

            int relocEnd = (int)Math.Min((long)relocOff + pe.RelocSize, pe.RawBytes.Length);
            int cur = relocOff;

            while (cur + 8 <= relocEnd)
            {
                uint pageRva = BitConverter.ToUInt32(pe.RawBytes, cur);
                uint blockSize = BitConverter.ToUInt32(pe.RawBytes, cur + 4);
                if (blockSize < 8 || cur + blockSize > relocEnd)
                    break;

                int entryCount = (int)((blockSize - 8) / 2);
                for (int i = 0; i < entryCount; i++)
                {
                    ushort entry = BitConverter.ToUInt16(pe.RawBytes, cur + 8 + (i * 2));
                    int type = entry >> 12;
                    int offsetInPage = entry & 0x0FFF;

                    if (type == 0) continue; // IMAGE_REL_BASED_ABSOLUTE (padding)

                    uint targetRva = pageRva + (uint)offsetInPage;
                    if (targetRva < sec.VirtualAddress || targetRva >= sec.VirtualAddress + (uint)secBytes.Length)
                        continue;

                    int pos = (int)(targetRva - sec.VirtualAddress);
                    if (type == 3 && pos + 4 <= secBytes.Length) // IMAGE_REL_BASED_HIGHLOW (32-bit)
                    {
                        uint orig = BitConverter.ToUInt32(secBytes, pos);
                        uint patched = unchecked((uint)((long)orig + delta));
                        WriteUInt32(secBytes, pos, patched);
                        for (int b = 0; b < 4; b++) touched.Add(pos + b);
                    }
                    else if (type == 10 && pos + 8 <= secBytes.Length) // IMAGE_REL_BASED_DIR64 (64-bit)
                    {
                        ulong orig = BitConverter.ToUInt64(secBytes, pos);
                        ulong patched = unchecked((ulong)((long)orig + delta));
                        WriteUInt64(secBytes, pos, patched);
                        for (int b = 0; b < 8; b++) touched.Add(pos + b);
                    }
                }

                cur += (int)blockSize;
            }

            return touched;
        }

        private static ParsedDiskPe LoadDiskPe(string filePath)
        {
            try
            {
                var fi = new FileInfo(filePath);
                if (!fi.Exists || fi.Length < 0x100 || fi.Length > 48 * 1024 * 1024)
                    return null;

                byte[] bytes;
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    bytes = new byte[(int)fi.Length];
                    int offset = 0;
                    while (offset < bytes.Length)
                    {
                        int n = fs.Read(bytes, offset, bytes.Length - offset);
                        if (n <= 0) break;
                        offset += n;
                    }
                    if (offset < 0x100) return null;
                    if (offset < bytes.Length) Array.Resize(ref bytes, offset);
                }

                if (bytes[0] != 0x4D || bytes[1] != 0x5A) return null;
                int peOff = BitConverter.ToInt32(bytes, 0x3C);
                if (peOff < 0x40 || peOff + 24 > bytes.Length) return null;
                if (bytes[peOff] != 0x50 || bytes[peOff + 1] != 0x45 || bytes[peOff + 2] != 0 || bytes[peOff + 3] != 0)
                    return null;

                ushort numSections = BitConverter.ToUInt16(bytes, peOff + 6);
                ushort sizeOfOpt = BitConverter.ToUInt16(bytes, peOff + 20);
                int optOff = peOff + 24;
                if (sizeOfOpt < 96 || optOff + sizeOfOpt > bytes.Length) return null;

                ushort magic = BitConverter.ToUInt16(bytes, optOff);
                bool is64 = magic == 0x20B;
                if (!is64 && magic != 0x10B) return null;

                var pe = new ParsedDiskPe
                {
                    RawBytes = bytes,
                    IsPe32Plus = is64,
                    AddressOfEntryPoint = BitConverter.ToUInt32(bytes, optOff + 16),
                    ImageBase = is64 ? BitConverter.ToUInt64(bytes, optOff + 24) : BitConverter.ToUInt32(bytes, optOff + 28),
                    SizeOfImage = BitConverter.ToUInt32(bytes, optOff + 56),
                    SizeOfHeaders = BitConverter.ToUInt32(bytes, optOff + 60)
                };

                int ddCountOff = is64 ? optOff + 108 : optOff + 92;
                int ddStart = is64 ? optOff + 112 : optOff + 96;
                uint numDirs = (ddCountOff + 4 <= optOff + sizeOfOpt) ? Math.Min(16u, BitConverter.ToUInt32(bytes, ddCountOff)) : 0;

                ReadDir(bytes, ddStart, numDirs, 0, out pe.ExportRva, out pe.ExportSize);
                ReadDir(bytes, ddStart, numDirs, 1, out pe.ImportRva, out pe.ImportSize);
                ReadDir(bytes, ddStart, numDirs, 5, out pe.RelocRva, out pe.RelocSize);
                ReadDir(bytes, ddStart, numDirs, 10, out pe.LoadConfigRva, out pe.LoadConfigSize);
                ReadDir(bytes, ddStart, numDirs, 12, out pe.IatRva, out pe.IatSize);
                ReadDir(bytes, ddStart, numDirs, 14, out pe.ClrRva, out pe.ClrSize);

                int secStart = optOff + sizeOfOpt;
                int safeSections = Math.Min((int)numSections, 96);
                for (int i = 0; i < safeSections; i++)
                {
                    int off = secStart + (i * 40);
                    if (off + 40 > bytes.Length) break;
                    pe.Sections.Add(new SectionRec
                    {
                        Name = Encoding.ASCII.GetString(bytes, off, 8).TrimEnd('\0'),
                        VirtualSize = BitConverter.ToUInt32(bytes, off + 8),
                        VirtualAddress = BitConverter.ToUInt32(bytes, off + 12),
                        SizeOfRawData = BitConverter.ToUInt32(bytes, off + 16),
                        PointerToRawData = BitConverter.ToUInt32(bytes, off + 20),
                        Characteristics = BitConverter.ToUInt32(bytes, off + 36)
                    });
                }

                return pe;
            }
            catch
            {
                return null;
            }
        }

        private static byte[] ReadMemoryRegionBestEffort(IntPtr hProc, ulong address, int length)
        {
            if (length <= 0) return null;
            var buf = new byte[length];
            if (TryReadMemory(hProc, address, buf, length))
                return buf;

            // Fall back to 4 KB page reads if a single ReadProcessMemory call failed on a boundary page
            const int pageSize = 4096;
            bool anyRead = false;
            var page = new byte[pageSize];
            for (int off = 0; off < length; off += pageSize)
            {
                int chunk = Math.Min(pageSize, length - off);
                if (TryReadMemory(hProc, address + (ulong)off, page, chunk))
                {
                    Buffer.BlockCopy(page, 0, buf, off, chunk);
                    anyRead = true;
                }
            }
            return anyRead ? buf : null;
        }

        private static bool TryReadMemory(IntPtr hProc, ulong address, byte[] buffer, int size)
        {
            if (size <= 0 || buffer == null || buffer.Length < size) return false;
            return ReadProcessMemory(hProc, new IntPtr(unchecked((long)address)), buffer, size, out IntPtr bytesRead) &&
                   bytesRead.ToInt64() > 0;
        }

        private static LiveModule FindModuleContaining(List<LiveModule> modules, ulong addr)
        {
            foreach (var m in modules)
            {
                if (addr >= m.BaseAddress && addr < m.BaseAddress + m.SizeOfImage)
                    return m;
            }
            return null;
        }

        private static bool IsLikelySystemDllName(string dllName)
        {
            if (string.IsNullOrWhiteSpace(dllName)) return false;
            string lower = dllName.ToLowerInvariant();
            return PrioritySystemDlls.Contains(lower) ||
                   lower.StartsWith("api-ms-win-", StringComparison.Ordinal) ||
                   lower.StartsWith("ext-ms-win-", StringComparison.Ordinal);
        }

        private static string BuildInlineHookDetails(string modName, string fnName, string hookType, ulong targetAddr, string targetModName)
        {
            if (targetAddr != 0)
            {
                string targetDesc = string.IsNullOrEmpty(targetModName)
                    ? $"0x{targetAddr:X}"
                    : $"0x{targetAddr:X} ({targetModName})";
                return $"{hookType} in {modName}!{fnName} -> {targetDesc}";
            }
            return $"{hookType} detected in {modName}!{fnName}";
        }

        private static bool IsInsideRange(uint rva, uint start, uint size)
        {
            return start != 0 && size != 0 && rva >= start && rva < (ulong)start + size;
        }

        private static bool BytesEqual(byte[] a, int aOff, byte[] b, int bOff, int len)
        {
            for (int i = 0; i < len; i++)
            {
                if (a[aOff + i] != b[bOff + i]) return false;
            }
            return true;
        }

        private static int RvaToFileOffset(uint rva, ParsedDiskPe pe)
        {
            if (rva < pe.SizeOfHeaders) return (int)rva;
            foreach (var s in pe.Sections)
            {
                uint span = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (rva >= s.VirtualAddress && rva < (ulong)s.VirtualAddress + span)
                {
                    long off = (long)s.PointerToRawData + (rva - s.VirtualAddress);
                    if (off >= 0 && off < pe.RawBytes.Length)
                        return (int)off;
                }
            }
            return -1;
        }

        private static string ReadNullTerminatedAscii(byte[] bytes, int offset, int maxLen)
        {
            int end = Math.Min(bytes.Length, offset + maxLen);
            int len = 0;
            while (offset + len < end && bytes[offset + len] != 0)
                len++;
            return len > 0 ? Encoding.ASCII.GetString(bytes, offset, len) : "";
        }

        private static void ReadDir(byte[] bytes, int ddStart, uint numDirs, int idx, out uint rva, out uint size)
        {
            rva = 0;
            size = 0;
            if (idx >= numDirs) return;
            int off = ddStart + (idx * 8);
            if (off + 8 > bytes.Length) return;
            rva = BitConverter.ToUInt32(bytes, off);
            size = BitConverter.ToUInt32(bytes, off + 4);
        }

        private static ulong ParseHexUInt64(string hex)
        {
            if (string.IsNullOrWhiteSpace(hex)) return 0;
            string s = hex.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s.Substring(2);
            ulong.TryParse(s, System.Globalization.NumberStyles.HexNumber, null, out ulong val);
            return val;
        }

        private static string NormalizeDevicePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return path;
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
                return path.Substring(4);
            return path;
        }

        private static void WriteUInt32(byte[] buf, int off, uint val)
        {
            buf[off] = (byte)(val & 0xFF);
            buf[off + 1] = (byte)((val >> 8) & 0xFF);
            buf[off + 2] = (byte)((val >> 16) & 0xFF);
            buf[off + 3] = (byte)((val >> 24) & 0xFF);
        }

        private static void WriteUInt64(byte[] buf, int off, ulong val)
        {
            for (int i = 0; i < 8; i++)
                buf[off + i] = (byte)((val >> (i * 8)) & 0xFF);
        }
    }
}
