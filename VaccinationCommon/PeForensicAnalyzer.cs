using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace VaccinationCommon
{
    public sealed class PeAnalysisResult
    {
        public bool IsValidPe { get; set; }
        public string Architecture { get; set; }
        public uint RawTimeDateStamp { get; set; }
        public string CompileTimestampUtc { get; set; }
        public bool HasReproDebug { get; set; }
        public bool IsDotNet { get; set; }
        public string PdbPath { get; set; }
        public List<PeSectionInfo> Sections { get; set; } = new List<PeSectionInfo>();
        public List<string> Anomalies { get; set; } = new List<string>();
    }

    /// <summary>
    /// Safe, bounds-checked PE32/PE32+ static analyzer for malware triage:
    ///   - Extracts CodeView PDB path (RSDS / NB10) and compile timestamp / Repro debug flag
    ///   - Detects suspicious PE header traits (blanked/forged timestamps, virtual vs. raw size
    ///     anomalies, RWX sections, packer section names, high entropy, entry point anomalies,
    ///     truncated sections, missing native import table, large unsigned overlays)
    ///   - Extracts ASCII and UTF-16LE Unicode strings with file offsets
    ///   - Formats hex dumps and classifies starting memory bytes (MZ/PE headers, shellcode prologues)
    /// </summary>
    public static class PeForensicAnalyzer
    {
        private const uint IMAGE_SCN_MEM_EXECUTE = 0x20000000u;
        private const uint IMAGE_SCN_MEM_READ = 0x40000000u;
        private const uint IMAGE_SCN_MEM_WRITE = 0x80000000u;
        private const ushort IMAGE_FILE_DLL = 0x2000;
        private const uint IMAGE_DEBUG_TYPE_CODEVIEW = 2u;
        private const uint IMAGE_DEBUG_TYPE_REPRO = 16u;

        // Default max file read size (32 MB) to keep forensic scans responsive on huge installers
        public const int DefaultMaxFileReadBytes = 32 * 1024 * 1024;

        private static readonly HashSet<string> KnownPackerSections = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "UPX0", "UPX1", "UPX2", ".UPX0", ".UPX1",
            ".aspack", ".adata", "ASPack",
            ".petite", ".nsp0", ".nsp1", ".nsp2",
            ".mpress1", ".mpress2",
            ".themida", ".winlice",
            ".vmp0", ".vmp1", ".vmp2",
            ".enigma1", ".enigma2",
            ".packed", ".boom", "MEW",
            "pec1", "pec2", ".pec1", ".pec2",
            ".yP", ".y0da", ".seau", ".perplex", ".fsg", ".rlpack"
        };

        private static readonly HashSet<string> StandardCodeSections = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".text", "CODE", ".code", "INIT", "PAGE"
        };

        private sealed class SectionHeaderRaw
        {
            public string Name;
            public bool NameWasInvalid;
            public uint VirtualSize;
            public uint VirtualAddress;
            public uint SizeOfRawData;
            public uint PointerToRawData;
            public uint Characteristics;
            public double Entropy;
        }

        public static PeAnalysisResult AnalyzeFile(string filePath, int maxReadBytes = DefaultMaxFileReadBytes)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return new PeAnalysisResult();

            try
            {
                long fileLength;
                byte[] bytes;
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    fileLength = fs.Length;
                    int toRead = (int)Math.Min(fileLength, maxReadBytes);
                    bytes = new byte[toRead];
                    int offset = 0;
                    while (offset < toRead)
                    {
                        int n = fs.Read(bytes, offset, toRead - offset);
                        if (n <= 0) break;
                        offset += n;
                    }
                    if (offset < toRead)
                        Array.Resize(ref bytes, offset);
                }

                return AnalyzeBytes(bytes, fileLength);
            }
            catch
            {
                return new PeAnalysisResult();
            }
        }

        public static PeAnalysisResult AnalyzeBytes(byte[] bytes, long? actualFileLength = null)
        {
            var result = new PeAnalysisResult();
            if (bytes == null || bytes.Length < 0x40)
                return result;

            long totalFileLen = actualFileLength ?? bytes.Length;

            // Check MZ signature
            if (bytes[0] != 0x4D || bytes[1] != 0x5A)
                return result;

            int peOffset = ReadInt32(bytes, 0x3C);
            if (peOffset < 0x40 || peOffset + 24 > bytes.Length)
                return result;

            // Check PE\0\0 signature
            if (bytes[peOffset] != 0x50 || bytes[peOffset + 1] != 0x45 ||
                bytes[peOffset + 2] != 0x00 || bytes[peOffset + 3] != 0x00)
                return result;

            result.IsValidPe = true;

            int coffOffset = peOffset + 4;
            ushort machine = ReadUInt16(bytes, coffOffset);
            ushort numSections = ReadUInt16(bytes, coffOffset + 2);
            uint timeDateStamp = ReadUInt32(bytes, coffOffset + 4);
            ushort sizeOfOptionalHeader = ReadUInt16(bytes, coffOffset + 16);
            ushort fileCharacteristics = ReadUInt16(bytes, coffOffset + 18);
            bool isDll = (fileCharacteristics & IMAGE_FILE_DLL) != 0;

            result.RawTimeDateStamp = timeDateStamp;

            int optOffset = coffOffset + 20;
            if (sizeOfOptionalHeader < 24 || optOffset + sizeOfOptionalHeader > bytes.Length)
            {
                result.Anomalies.Add("[HIGH] PE Header: Optional header is truncated or malformed");
                return result;
            }

            ushort optMagic = ReadUInt16(bytes, optOffset);
            bool isPe32Plus;
            if (optMagic == 0x20B)
            {
                isPe32Plus = true;
            }
            else if (optMagic == 0x10B)
            {
                isPe32Plus = false;
            }
            else
            {
                result.Anomalies.Add($"[HIGH] PE Header: Unknown Optional Header magic (0x{optMagic:X4})");
                return result;
            }

            result.Architecture = FormatArchitecture(machine, isPe32Plus);

            uint addressOfEntryPoint = ReadUInt32(bytes, optOffset + 16);
            uint sizeOfImage = (optOffset + 60 <= bytes.Length) ? ReadUInt32(bytes, optOffset + 56) : 0;
            uint sizeOfHeaders = (optOffset + 64 <= bytes.Length) ? ReadUInt32(bytes, optOffset + 60) : 0;

            int ddCountOffset = isPe32Plus ? optOffset + 108 : optOffset + 92;
            int ddStartOffset = isPe32Plus ? optOffset + 112 : optOffset + 96;
            uint numDataDirs = 0;
            if (ddCountOffset + 4 <= optOffset + sizeOfOptionalHeader && ddCountOffset + 4 <= bytes.Length)
            {
                numDataDirs = Math.Min(16u, ReadUInt32(bytes, ddCountOffset));
            }

            ReadDataDir(bytes, ddStartOffset, numDataDirs, 1, out uint importRva, out uint importSize);
            ReadDataDir(bytes, ddStartOffset, numDataDirs, 4, out uint securityOffset, out uint securitySize);
            ReadDataDir(bytes, ddStartOffset, numDataDirs, 6, out uint debugRva, out uint debugSize);
            ReadDataDir(bytes, ddStartOffset, numDataDirs, 14, out uint clrRva, out uint clrSize);

            result.IsDotNet = clrRva != 0 && clrSize != 0;

            // Parse sections
            int sectionTableOffset = optOffset + sizeOfOptionalHeader;
            var rawSections = new List<SectionHeaderRaw>();
            int sectionsToRead = Math.Min((int)numSections, 96);

            if (numSections == 0 || numSections > 32)
            {
                result.Anomalies.Add($"[MEDIUM] PE Header: Unusual section count ({numSections})");
            }

            for (int i = 0; i < sectionsToRead; i++)
            {
                int secOff = sectionTableOffset + (i * 40);
                if (secOff + 40 > bytes.Length)
                {
                    result.Anomalies.Add("[HIGH] PE Header: Section table truncated before declared NumberOfSections");
                    break;
                }

                string secName = ReadSectionName(bytes, secOff, out bool invalidName);
                uint vSize = ReadUInt32(bytes, secOff + 8);
                uint vAddr = ReadUInt32(bytes, secOff + 12);
                uint rawSize = ReadUInt32(bytes, secOff + 16);
                uint rawPtr = ReadUInt32(bytes, secOff + 20);
                uint chars = ReadUInt32(bytes, secOff + 36);

                double entropy = ComputeSectionEntropy(bytes, rawPtr, rawSize);

                var sec = new SectionHeaderRaw
                {
                    Name = secName,
                    NameWasInvalid = invalidName,
                    VirtualSize = vSize,
                    VirtualAddress = vAddr,
                    SizeOfRawData = rawSize,
                    PointerToRawData = rawPtr,
                    Characteristics = chars,
                    Entropy = entropy
                };
                rawSections.Add(sec);

                result.Sections.Add(new PeSectionInfo
                {
                    Name = secName,
                    VirtualAddress = vAddr,
                    VirtualSize = vSize,
                    RawSize = rawSize,
                    Entropy = Math.Round(entropy, 2),
                    Permissions = FormatSectionPermissions(chars)
                });
            }

            // Parse Debug Directory (PDB path & REPRO deterministic build flag)
            ParseDebugDirectory(bytes, rawSections, sizeOfHeaders, debugRva, debugSize, result);

            // 1. Compile timestamp analysis
            AnalyzeCompileTimestamp(timeDateStamp, result);

            // 2. Per-section anomalies (Virtual vs Physical sizes, RWX, packer names, entropy, EOF)
            long maxRawEnd = sizeOfHeaders;
            long maxVirtualEnd = sizeOfHeaders;

            for (int i = 0; i < rawSections.Count; i++)
            {
                var s = rawSections[i];
                string displayName = string.IsNullOrWhiteSpace(s.Name) ? $"#{i}" : s.Name;

                if (s.NameWasInvalid || string.IsNullOrWhiteSpace(s.Name))
                {
                    result.Anomalies.Add($"[MEDIUM] PE Header: Section #{i} has a blank or non-printable name");
                }
                else if (KnownPackerSections.Contains(s.Name))
                {
                    result.Anomalies.Add($"[HIGH] PE Header: Known packer/protector section name '{displayName}' detected");
                }

                bool isWrite = (s.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
                bool isExec = (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                if (isWrite && isExec)
                {
                    result.Anomalies.Add($"[HIGH] PE Header: Section '{displayName}' is marked both WRITABLE and EXECUTABLE (RWX) in PE headers");
                }

                if (s.PointerToRawData > 0 && s.SizeOfRawData > 0)
                {
                    long rawEnd = (long)s.PointerToRawData + s.SizeOfRawData;
                    if (rawEnd > maxRawEnd) maxRawEnd = rawEnd;
                    if (rawEnd > totalFileLen)
                    {
                        result.Anomalies.Add($"[HIGH] PE Header: Section '{displayName}' raw data extends past EOF ({rawEnd:N0} > {totalFileLen:N0} bytes)");
                    }
                }

                long virtExtent = (long)s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (virtExtent > maxVirtualEnd) maxVirtualEnd = virtExtent;

                bool isBss = string.Equals(s.Name, ".bss", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(s.Name, "BSS", StringComparison.OrdinalIgnoreCase);

                if (s.SizeOfRawData == 0 && s.VirtualSize >= 4096 && !isBss)
                {
                    result.Anomalies.Add(
                        $"[HIGH] PE Header: Section '{displayName}' has 0 physical raw bytes on disk but {s.VirtualSize:N0} bytes in virtual memory (packer / runtime unpacking indicator)");
                }
                else if (s.SizeOfRawData > 0 && s.VirtualSize >= s.SizeOfRawData * 4L && (s.VirtualSize - s.SizeOfRawData) >= 65536)
                {
                    result.Anomalies.Add(
                        $"[MEDIUM] PE Header: Section '{displayName}' virtual size ({s.VirtualSize:N0} B) greatly exceeds physical raw size ({s.SizeOfRawData:N0} B) — possible packed payload");
                }
                else if (s.VirtualSize > 0 && s.SizeOfRawData >= s.VirtualSize * 4L && (s.SizeOfRawData - s.VirtualSize) >= 65536)
                {
                    result.Anomalies.Add(
                        $"[MEDIUM] PE Header: Section '{displayName}' physical raw size ({s.SizeOfRawData:N0} B) greatly exceeds virtual size ({s.VirtualSize:N0} B) — possible hidden section slack data");
                }

                bool isResource = string.Equals(s.Name, ".rsrc", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(s.Name, "rsrc", StringComparison.OrdinalIgnoreCase);
                if (!isResource && s.SizeOfRawData >= 4096 && s.Entropy >= 7.2)
                {
                    result.Anomalies.Add(
                        $"[MEDIUM] PE Header: High entropy ({s.Entropy:F2}/8.00) in section '{displayName}' — likely packed or encrypted");
                }
            }

            // 3. Entry point anomalies
            if (addressOfEntryPoint != 0)
            {
                if (sizeOfHeaders > 0 && addressOfEntryPoint < sizeOfHeaders)
                {
                    result.Anomalies.Add($"[HIGH] PE Header: Entry point (0x{addressOfEntryPoint:X}) points inside PE headers");
                }
                else
                {
                    int epIdx = FindSectionIndexForRva(addressOfEntryPoint, rawSections);
                    if (epIdx < 0)
                    {
                        result.Anomalies.Add($"[HIGH] PE Header: Entry point (0x{addressOfEntryPoint:X}) does not reside within any PE section");
                    }
                    else
                    {
                        var epSec = rawSections[epIdx];
                        bool epExec = (epSec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                        if (!epExec)
                        {
                            result.Anomalies.Add($"[HIGH] PE Header: Entry point (0x{addressOfEntryPoint:X}) resides in non-executable section '{epSec.Name}'");
                        }
                        else if (rawSections.Count >= 2 && epIdx == rawSections.Count - 1 && !StandardCodeSections.Contains(epSec.Name))
                        {
                            result.Anomalies.Add($"[MEDIUM] PE Header: Entry point (0x{addressOfEntryPoint:X}) resides in last section '{epSec.Name}' (common packer/crypter pattern)");
                        }
                    }
                }
            }

            // 4. SizeOfImage sanity check
            if (sizeOfImage > 0 && maxVirtualEnd > sizeOfImage + 0x1000)
            {
                result.Anomalies.Add($"[MEDIUM] PE Header: SizeOfImage (0x{sizeOfImage:X}) is smaller than mapped section extent (0x{maxVirtualEnd:X})");
            }

            // 5. Missing static import table in native executable
            if (!result.IsDotNet && !isDll && (importRva == 0 || importSize == 0))
            {
                result.Anomalies.Add("[MEDIUM] PE Header: Native executable has no static Import Table (possible dynamic API resolution / packer)");
            }

            // 6. Large unsigned overlay
            long mappedFileEnd = maxRawEnd;
            if (securityOffset > 0 && securitySize > 0)
            {
                long secEnd = (long)securityOffset + securitySize;
                if (secEnd > mappedFileEnd) mappedFileEnd = secEnd;
            }
            long overlayBytes = totalFileLen - mappedFileEnd;
            if (securitySize == 0 && overlayBytes >= 131072 && overlayBytes > totalFileLen / 4)
            {
                result.Anomalies.Add($"[MEDIUM] PE Header: Large unsigned overlay ({overlayBytes:N0} bytes appended past end of PE sections)");
            }

            return result;
        }

        private static void AnalyzeCompileTimestamp(uint ts, PeAnalysisResult result)
        {
            if (ts == 0 || ts == 0xFFFFFFFFu)
            {
                result.CompileTimestampUtc = ts == 0
                    ? "0x00000000 (Blanked / Zeroed)"
                    : "0xFFFFFFFF (Invalid / Blanked)";
                result.Anomalies.Add($"[MEDIUM] PE Header: Blanked-out compile timestamp (0x{ts:X8}) — common in timestomped or packed binaries");
                return;
            }

            DateTimeOffset dt = DateTimeOffset.FromUnixTimeSeconds(ts);
            DateTimeOffset now = DateTimeOffset.UtcNow;

            if (result.HasReproDebug)
            {
                result.CompileTimestampUtc = $"{dt:yyyy-MM-dd HH:mm:ss} UTC (Deterministic Repro hash 0x{ts:X8})";
                return;
            }

            bool isAncient = dt.Year < 1995;
            bool isFuture = dt > now.AddDays(2);

            if (isAncient || isFuture)
            {
                if (result.IsDotNet)
                {
                    // .NET Roslyn /deterministic builds with stripped debug directory also store a hash in TimeDateStamp
                    result.CompileTimestampUtc = $"{dt:yyyy-MM-dd HH:mm:ss} UTC (Non-standard / Deterministic .NET hash 0x{ts:X8})";
                }
                else
                {
                    result.CompileTimestampUtc = $"{dt:yyyy-MM-dd HH:mm:ss} UTC (Anomalous 0x{ts:X8})";
                    string qualifier = isFuture ? "future" : "ancient/pre-1995";
                    result.Anomalies.Add(
                        $"[MEDIUM] PE Header: Suspicious {qualifier} compile timestamp ({dt:yyyy-MM-dd HH:mm:ss} UTC, 0x{ts:X8}) — possible timestomping");
                }
            }
            else
            {
                result.CompileTimestampUtc = $"{dt:yyyy-MM-dd HH:mm:ss} UTC (0x{ts:X8})";
            }
        }

        private static void ParseDebugDirectory(
            byte[] bytes,
            List<SectionHeaderRaw> sections,
            uint sizeOfHeaders,
            uint debugRva,
            uint debugSize,
            PeAnalysisResult result)
        {
            if (debugRva == 0 || debugSize < 28)
                return;

            int debugOff = RvaToFileOffset(debugRva, sections, sizeOfHeaders);
            if (debugOff < 0 || debugOff + 28 > bytes.Length)
                return;

            int entryCount = (int)Math.Min(debugSize / 28u, 32u);
            for (int i = 0; i < entryCount; i++)
            {
                int entryOff = debugOff + (i * 28);
                if (entryOff + 28 > bytes.Length)
                    break;

                uint type = ReadUInt32(bytes, entryOff + 12);
                uint sizeOfData = ReadUInt32(bytes, entryOff + 16);
                uint addrOfRawData = ReadUInt32(bytes, entryOff + 20);
                uint ptrToRawData = ReadUInt32(bytes, entryOff + 24);

                if (type == IMAGE_DEBUG_TYPE_REPRO)
                {
                    result.HasReproDebug = true;
                }
                else if (type == IMAGE_DEBUG_TYPE_CODEVIEW && string.IsNullOrEmpty(result.PdbPath) && sizeOfData >= 17)
                {
                    int cvOff = ptrToRawData > 0
                        ? (int)ptrToRawData
                        : RvaToFileOffset(addrOfRawData, sections, sizeOfHeaders);

                    if (cvOff >= 0 && cvOff + 16 <= bytes.Length)
                    {
                        bool isCv70 = bytes[cvOff] == 0x52 && bytes[cvOff + 1] == 0x53 &&
                                      bytes[cvOff + 2] == 0x44 && bytes[cvOff + 3] == 0x53;
                        bool isCv20 = bytes[cvOff] == 0x4E && bytes[cvOff + 1] == 0x42 &&
                                      bytes[cvOff + 2] == 0x31 && bytes[cvOff + 3] == 0x30;
                        int pathStart = -1;
                        if (isCv70 && sizeOfData > 24)
                        {
                            pathStart = cvOff + 24;
                        }
                        else if (isCv20 && sizeOfData > 16)
                        {
                            pathStart = cvOff + 16;
                        }

                        if (pathStart > 0 && pathStart < bytes.Length)
                        {
                            int maxLen = (int)Math.Min(Math.Min(sizeOfData - (uint)(pathStart - cvOff), 1024u), (uint)(bytes.Length - pathStart));
                            int len = 0;
                            while (len < maxLen && bytes[pathStart + len] != 0)
                                len++;

                            if (len > 0)
                            {
                                string pdb = Encoding.UTF8.GetString(bytes, pathStart, len).Trim();
                                if (!string.IsNullOrWhiteSpace(pdb))
                                    result.PdbPath = pdb;
                            }
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Extracts printable ASCII and UTF-16LE Unicode strings from a PE file on disk.
        /// </summary>
        public static List<PeStringEntry> ExtractStringsFromFile(
            string filePath,
            int minLength = 4,
            int maxStrings = 100000,
            int maxReadBytes = DefaultMaxFileReadBytes,
            int maxStringLength = 512)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return new List<PeStringEntry>();

            try
            {
                byte[] bytes;
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int toRead = (int)Math.Min(fs.Length, maxReadBytes);
                    bytes = new byte[toRead];
                    int offset = 0;
                    while (offset < toRead)
                    {
                        int n = fs.Read(bytes, offset, toRead - offset);
                        if (n <= 0) break;
                        offset += n;
                    }
                    if (offset < toRead)
                        Array.Resize(ref bytes, offset);
                }

                return ExtractStringsFromBytes(bytes, minLength, maxStrings, maxStringLength);
            }
            catch
            {
                return new List<PeStringEntry>();
            }
        }

        /// <summary>
        /// Extracts printable ASCII (0x20..0x7E) and UTF-16LE Unicode strings from a raw byte buffer,
        /// sorted by file offset.
        /// </summary>
        public static List<PeStringEntry> ExtractStringsFromBytes(
            byte[] bytes,
            int minLength = 4,
            int maxStrings = 100000,
            int maxStringLength = 512)
        {
            var results = new List<PeStringEntry>();
            if (bytes == null || bytes.Length == 0)
                return results;

            if (minLength < 2) minLength = 2;
            if (maxStrings <= 0) maxStrings = 100000;
            if (maxStringLength < minLength) maxStringLength = 512;

            int len = bytes.Length;
            int asciiCap = maxStrings;
            int unicodeCap = maxStrings;

            // Pass 1: ASCII strings
            int i = 0;
            int asciiCount = 0;
            while (i < len && asciiCount < asciiCap)
            {
                if (IsPrintableAscii(bytes[i]))
                {
                    int start = i;
                    while (i < len && IsPrintableAscii(bytes[i]))
                        i++;

                    int runLen = i - start;
                    if (runLen >= minLength)
                    {
                        int take = Math.Min(runLen, maxStringLength);
                        string val = Encoding.ASCII.GetString(bytes, start, take);
                        results.Add(new PeStringEntry
                        {
                            FileOffset = start,
                            IsUnicode = false,
                            Value = val
                        });
                        asciiCount++;
                    }
                }
                else
                {
                    i++;
                }
            }

            // Pass 2: UTF-16LE Unicode strings (printable ASCII char + 0x00 high byte)
            i = 0;
            int unicodeCount = 0;
            while (i + 1 < len && unicodeCount < unicodeCap)
            {
                if (IsPrintableAscii(bytes[i]) && bytes[i + 1] == 0x00)
                {
                    int start = i;
                    int charCount = 0;
                    int j = i;
                    while (j + 1 < len && IsPrintableAscii(bytes[j]) && bytes[j + 1] == 0x00)
                    {
                        charCount++;
                        j += 2;
                    }

                    if (charCount >= minLength)
                    {
                        int takeChars = Math.Min(charCount, maxStringLength);
                        var chars = new char[takeChars];
                        for (int c = 0; c < takeChars; c++)
                        {
                            chars[c] = (char)bytes[start + (c * 2)];
                        }
                        results.Add(new PeStringEntry
                        {
                            FileOffset = start,
                            IsUnicode = true,
                            Value = new string(chars)
                        });
                        unicodeCount++;
                        i = j;
                    }
                    else
                    {
                        i++;
                    }
                }
                else
                {
                    i++;
                }
            }

            results.Sort((a, b) =>
            {
                int cmp = a.FileOffset.CompareTo(b.FileOffset);
                if (cmp != 0) return cmp;
                return a.IsUnicode.CompareTo(b.IsUnicode);
            });

            if (results.Count > maxStrings)
            {
                results.RemoveRange(maxStrings, results.Count - maxStrings);
            }

            return results;
        }

        /// <summary>
        /// Inspects the leading bytes of a suspicious memory region (up to 4 KB) to identify
        /// reflective/injected PE headers, DOS MZ stubs, or common shellcode prologues.
        /// </summary>
        public static string ClassifyMemoryBytes(byte[] buffer, int validLen)
        {
            if (buffer == null || validLen <= 0)
                return null;

            bool allZero = true;
            int checkZeroLen = Math.Min(validLen, 64);
            for (int i = 0; i < checkZeroLen; i++)
            {
                if (buffer[i] != 0)
                {
                    allZero = false;
                    break;
                }
            }
            if (allZero)
                return "Zeroed leading bytes";

            // Check for PE header ("MZ" + valid e_lfanew -> "PE\0\0")
            if (validLen >= 0x40 && buffer[0] == 0x4D && buffer[1] == 0x5A)
            {
                int lfanew = ReadInt32(buffer, 0x3C);
                if (lfanew >= 0x40 && lfanew + 4 <= validLen &&
                    buffer[lfanew] == 0x50 && buffer[lfanew + 1] == 0x45 &&
                    buffer[lfanew + 2] == 0x00 && buffer[lfanew + 3] == 0x00)
                {
                    return "PE Image (MZ + PE\\0\\0 header)";
                }
                return "DOS MZ Header";
            }

            // Check for wiped/stomped DOS header where PE\0\0 remains intact in the first page
            for (int off = 0x40; off + 4 <= Math.Min(validLen, 0x400); off += 4)
            {
                if (buffer[off] == 0x50 && buffer[off + 1] == 0x45 && buffer[off + 2] == 0x00 && buffer[off + 3] == 0x00)
                {
                    return $"Possible Stomped PE (PE\\0\\0 at +0x{off:X})";
                }
            }

            // Classic x64/x86 shellcode & code prologue patterns
            if (validLen >= 4 && buffer[0] == 0xFC && buffer[1] == 0x48 && buffer[2] == 0x83 && buffer[3] == 0xE4)
                return "x64 Shellcode Prologue (CLD; AND RSP)";

            if (validLen >= 5 && buffer[0] == 0xE8 && buffer[1] == 0x00 && buffer[2] == 0x00 && buffer[3] == 0x00 && buffer[4] == 0x00)
                return "Shellcode GetPC Stub (CALL $+5)";

            if (validLen >= 4 && buffer[0] == 0x90 && buffer[1] == 0x90 && buffer[2] == 0x90 && buffer[3] == 0x90)
                return "NOP Sled (90 90 90 90...)";

            if (validLen >= 4 &&
                ((buffer[0] == 0x48 && buffer[1] == 0x89 && buffer[2] == 0x5C && buffer[3] == 0x24) ||
                 (buffer[0] == 0x48 && buffer[1] == 0x83 && buffer[2] == 0xEC) ||
                 (buffer[0] == 0x40 && buffer[1] == 0x53 && buffer[2] == 0x48) ||
                 (buffer[0] == 0x55 && buffer[1] == 0x48 && buffer[2] == 0x89 && buffer[3] == 0xE5)))
                return "x64 Native Code Prologue";

            if (validLen >= 3 && buffer[0] == 0x55 && buffer[1] == 0x8B && buffer[2] == 0xEC)
                return "x86 Native Code Prologue";

            if (buffer[0] == 0xE9 || buffer[0] == 0xEB)
                return "JMP Trampoline / Stub";

            return null;
        }

        /// <summary>
        /// Formats a compact hex byte string into a classic multi-line offset + hex + ASCII dump.
        /// </summary>
        public static string FormatHexDumpFromHexString(string hexBytes, string baseAddressHex, int bytesPerLine = 16)
        {
            byte[] data = ParseHexString(hexBytes);
            if (data.Length == 0)
                return "(Unable to read memory bytes — region may be guarded, paged out, or access denied.)";

            long baseAddr = 0;
            if (!string.IsNullOrWhiteSpace(baseAddressHex))
            {
                string trimmed = baseAddressHex.Trim();
                if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    trimmed = trimmed.Substring(2);
                long.TryParse(trimmed, System.Globalization.NumberStyles.HexNumber, null, out baseAddr);
            }

            var sb = new StringBuilder(data.Length * 5);
            for (int off = 0; off < data.Length; off += bytesPerLine)
            {
                sb.AppendFormat("0x{0:X16}  ", baseAddr + off);
                int lineLen = Math.Min(bytesPerLine, data.Length - off);
                for (int j = 0; j < bytesPerLine; j++)
                {
                    if (j == 8) sb.Append(' ');
                    if (j < lineLen)
                        sb.AppendFormat("{0:X2} ", data[off + j]);
                    else
                        sb.Append("   ");
                }
                sb.Append(" |");
                for (int j = 0; j < lineLen; j++)
                {
                    byte b = data[off + j];
                    sb.Append(IsPrintableAscii(b) ? (char)b : '.');
                }
                sb.AppendLine("|");
            }

            return sb.ToString();
        }

        /// <summary>
        /// Formats a short single-line hex + ASCII preview (first N bytes) for table display.
        /// </summary>
        public static string FormatSingleLineHexPreview(string hexBytes, int maxBytes = 16)
        {
            byte[] data = ParseHexString(hexBytes);
            if (data.Length == 0) return "(unreadable)";

            int count = Math.Min(data.Length, maxBytes);
            var sb = new StringBuilder(count * 4 + 8);
            for (int i = 0; i < count; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.AppendFormat("{0:X2}", data[i]);
            }
            sb.Append("  |");
            for (int i = 0; i < count; i++)
            {
                sb.Append(IsPrintableAscii(data[i]) ? (char)data[i] : '.');
            }
            sb.Append('|');
            return sb.ToString();
        }

        public static byte[] ParseHexString(string hex)
        {
            if (string.IsNullOrWhiteSpace(hex))
                return Array.Empty<byte>();

            string clean = hex.Replace(" ", "").Replace("-", "").Trim();
            int byteCount = clean.Length / 2;
            if (byteCount == 0)
                return Array.Empty<byte>();

            var result = new byte[byteCount];
            for (int i = 0; i < byteCount; i++)
            {
                if (!byte.TryParse(clean.Substring(i * 2, 2), System.Globalization.NumberStyles.HexNumber, null, out result[i]))
                    return Array.Empty<byte>();
            }
            return result;
        }

        public static string BytesToCompactHex(byte[] bytes, int count)
        {
            if (bytes == null || count <= 0) return "";
            int n = Math.Min(bytes.Length, count);
            var sb = new StringBuilder(n * 2);
            for (int i = 0; i < n; i++)
                sb.AppendFormat("{0:X2}", bytes[i]);
            return sb.ToString();
        }

        public static string BytesToSpacedHex(byte[] bytes, int offset, int count)
        {
            if (bytes == null || count <= 0 || offset < 0 || offset >= bytes.Length) return "";
            int n = Math.Min(bytes.Length - offset, count);
            var sb = new StringBuilder(n * 3);
            for (int i = 0; i < n; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.AppendFormat("{0:X2}", bytes[offset + i]);
            }
            return sb.ToString();
        }

        private static bool IsPrintableAscii(byte b) => b >= 0x20 && b <= 0x7E;

        private static void ReadDataDir(byte[] bytes, int ddStart, uint numDirs, int index, out uint rva, out uint size)
        {
            rva = 0;
            size = 0;
            if (index < 0 || index >= numDirs) return;
            int off = ddStart + (index * 8);
            if (off + 8 > bytes.Length) return;
            rva = ReadUInt32(bytes, off);
            size = ReadUInt32(bytes, off + 4);
        }

        private static int FindSectionIndexForRva(uint rva, List<SectionHeaderRaw> sections)
        {
            for (int i = 0; i < sections.Count; i++)
            {
                var s = sections[i];
                uint span = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (span == 0) continue;
                if (rva >= s.VirtualAddress && rva < (ulong)s.VirtualAddress + span)
                    return i;
            }
            return -1;
        }

        private static int RvaToFileOffset(uint rva, List<SectionHeaderRaw> sections, uint sizeOfHeaders)
        {
            if (rva < sizeOfHeaders)
                return (int)rva;

            foreach (var s in sections)
            {
                uint span = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (rva >= s.VirtualAddress && rva < (ulong)s.VirtualAddress + span)
                {
                    long offset = (long)s.PointerToRawData + (rva - s.VirtualAddress);
                    if (offset >= 0 && offset < int.MaxValue)
                        return (int)offset;
                }
            }
            return -1;
        }

        private static string ReadSectionName(byte[] bytes, int offset, out bool invalid)
        {
            invalid = false;
            var sb = new StringBuilder(8);
            bool sawNull = false;
            for (int i = 0; i < 8; i++)
            {
                byte b = bytes[offset + i];
                if (b == 0)
                {
                    sawNull = true;
                    continue;
                }
                if (sawNull) continue;
                if (b < 0x20 || b > 0x7E)
                {
                    invalid = true;
                    sb.Append('?');
                }
                else
                {
                    sb.Append((char)b);
                }
            }
            return sb.ToString().Trim();
        }

        private static double ComputeSectionEntropy(byte[] bytes, uint rawPtr, uint rawSize)
        {
            if (rawSize == 0 || rawPtr >= bytes.Length)
                return 0.0;

            int start = (int)rawPtr;
            int len = (int)Math.Min(rawSize, (uint)(bytes.Length - start));
            if (len <= 0) return 0.0;

            var freq = new int[256];
            for (int i = 0; i < len; i++)
                freq[bytes[start + i]]++;

            double entropy = 0.0;
            double dLen = len;
            for (int i = 0; i < 256; i++)
            {
                if (freq[i] == 0) continue;
                double p = freq[i] / dLen;
                entropy -= p * Math.Log(p, 2.0);
            }
            return entropy;
        }

        private static string FormatSectionPermissions(uint chars)
        {
            char r = (chars & IMAGE_SCN_MEM_READ) != 0 ? 'R' : '-';
            char w = (chars & IMAGE_SCN_MEM_WRITE) != 0 ? 'W' : '-';
            char x = (chars & IMAGE_SCN_MEM_EXECUTE) != 0 ? 'X' : '-';
            return new string(new[] { r, w, x });
        }

        private static string FormatArchitecture(ushort machine, bool isPe32Plus)
        {
            string fmt = isPe32Plus ? "PE32+" : "PE32";
            switch (machine)
            {
                case 0x8664: return $"{fmt} (x64)";
                case 0x014C: return $"{fmt} (x86)";
                case 0xAA64: return $"{fmt} (ARM64)";
                case 0x01C4: return $"{fmt} (ARM)";
                default: return $"{fmt} (Machine 0x{machine:X4})";
            }
        }

        private static ushort ReadUInt16(byte[] b, int off) => BitConverter.ToUInt16(b, off);
        private static uint ReadUInt32(byte[] b, int off) => BitConverter.ToUInt32(b, off);
        private static int ReadInt32(byte[] b, int off) => BitConverter.ToInt32(b, off);
    }
}
