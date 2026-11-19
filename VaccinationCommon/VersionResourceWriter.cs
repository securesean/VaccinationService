using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace VaccinationCommon
{
    /// <summary>
    /// Stamps a Win32 RT_VERSION (VS_VERSIONINFO) resource onto a copied PE executable
    /// so that GetFileVersionInfo / FileVersionInfo / Explorer Details reflect the impersonated tool.
    /// </summary>
    public static class VersionResourceWriter
    {
        private static readonly IntPtr RT_VERSION = new IntPtr(16);
        private static readonly IntPtr VS_VERSION_INFO_ID = new IntPtr(1);
        private const ushort LangNeutral = 0x0000;
        private const ushort LangEnglishUs = 0x0409;
        private const ushort CodePageUnicode = 0x04B0; // 1200

        private delegate bool EnumResLangProc(IntPtr hModule, IntPtr lpszType, IntPtr lpszName, ushort wIDLanguage, IntPtr lParam);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeLibrary(IntPtr hModule);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool EnumResourceLanguagesW(
            IntPtr hModule,
            IntPtr lpType,
            IntPtr lpName,
            EnumResLangProc lpEnumFunc,
            IntPtr lParam);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr BeginUpdateResourceW(string pFileName, [MarshalAs(UnmanagedType.Bool)] bool bDeleteExistingResources);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool UpdateResourceW(
            IntPtr hUpdate,
            IntPtr lpType,
            IntPtr lpName,
            ushort wLanguage,
            byte[] lpData,
            uint cbData);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool EndUpdateResourceW(IntPtr hUpdate, [MarshalAs(UnmanagedType.Bool)] bool fDiscard);

        private const uint LOAD_LIBRARY_AS_DATAFILE = 0x00000002;
        private const uint LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x00000020;

        /// <summary>
        /// Replaces the RT_VERSION resource of targetExePath with metadata from profile.
        /// </summary>
        public static void StampVersionInfo(string targetExePath, GoatProfile profile)
        {
            if (string.IsNullOrWhiteSpace(targetExePath))
                throw new ArgumentException("Target executable path is required.", nameof(targetExePath));
            if (profile == null)
                throw new ArgumentNullException(nameof(profile));

            SecurityHelpers.EnsureNoReparsePointsInPath(targetExePath);

            // Discover any existing RT_VERSION languages so we cleanly replace/remove them
            var existingLanguages = GetExistingVersionLanguages(targetExePath);

            byte[] versionResource = BuildVersionInfoBlock(profile);

            IntPtr hUpdate = BeginUpdateResourceW(targetExePath, false);
            if (hUpdate == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    $"BeginUpdateResourceW failed for '{targetExePath}'.");
            }

            bool committed = false;
            try
            {
                // Remove any pre-existing RT_VERSION entries (e.g. LANG_NEUTRAL = 0 from csc)
                foreach (ushort lang in existingLanguages)
                {
                    if (lang != LangEnglishUs)
                    {
                        UpdateResourceW(hUpdate, RT_VERSION, VS_VERSION_INFO_ID, lang, null, 0);
                    }
                }

                // Always explicitly clear LANG_NEUTRAL just in case enumeration didn't see it
                if (!existingLanguages.Contains(LangNeutral))
                {
                    UpdateResourceW(hUpdate, RT_VERSION, VS_VERSION_INFO_ID, LangNeutral, null, 0);
                }

                if (!UpdateResourceW(hUpdate, RT_VERSION, VS_VERSION_INFO_ID, LangEnglishUs, versionResource, (uint)versionResource.Length))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        $"UpdateResourceW failed for '{targetExePath}'.");
                }

                if (!EndUpdateResourceW(hUpdate, false))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        $"EndUpdateResourceW failed for '{targetExePath}'.");
                }

                committed = true;
            }
            finally
            {
                if (!committed)
                {
                    EndUpdateResourceW(hUpdate, true);
                }
            }
        }

        private static HashSet<ushort> GetExistingVersionLanguages(string filePath)
        {
            var langs = new HashSet<ushort>();
            IntPtr hModule = LoadLibraryExW(filePath, IntPtr.Zero, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
            if (hModule == IntPtr.Zero)
                return langs;

            try
            {
                EnumResourceLanguagesW(
                    hModule,
                    RT_VERSION,
                    VS_VERSION_INFO_ID,
                    (mod, type, name, langId, lParam) =>
                    {
                        langs.Add(langId);
                        return true;
                    },
                    IntPtr.Zero);
            }
            finally
            {
                FreeLibrary(hModule);
            }
            return langs;
        }

        /// <summary>
        /// Builds a standards-compliant Win32 VS_VERSIONINFO binary resource payload.
        /// </summary>
        public static byte[] BuildVersionInfoBlock(GoatProfile profile)
        {
            string exeName = string.IsNullOrWhiteSpace(profile.ExecutableName) ? "app.exe" : profile.ExecutableName;
            string stem = Path.GetFileNameWithoutExtension(exeName);

            string fileVersionStr = string.IsNullOrWhiteSpace(profile.FileVersion) ? "1.0.0.0" : profile.FileVersion;
            string productVersionStr = string.IsNullOrWhiteSpace(profile.ProductVersion) ? fileVersionStr : profile.ProductVersion;

            var strings = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("CompanyName", profile.CompanyName ?? ""),
                new KeyValuePair<string, string>("FileDescription", string.IsNullOrWhiteSpace(profile.FileDescription) ? stem : profile.FileDescription),
                new KeyValuePair<string, string>("FileVersion", fileVersionStr),
                new KeyValuePair<string, string>("InternalName", string.IsNullOrWhiteSpace(profile.InternalName) ? stem : profile.InternalName),
                new KeyValuePair<string, string>("LegalCopyright", profile.LegalCopyright ?? ""),
                new KeyValuePair<string, string>("OriginalFilename", string.IsNullOrWhiteSpace(profile.OriginalFilename) ? exeName : profile.OriginalFilename),
                new KeyValuePair<string, string>("ProductName", string.IsNullOrWhiteSpace(profile.ProductName) ? stem : profile.ProductName),
                new KeyValuePair<string, string>("ProductVersion", productVersionStr)
            };

            byte[] stringTable = BuildStringTable("040904b0", strings);
            byte[] stringFileInfo = BuildContainerBlock("StringFileInfo", new[] { stringTable });

            byte[] varTranslation = BuildVarBlock("Translation", LangEnglishUs, CodePageUnicode);
            byte[] varFileInfo = BuildContainerBlock("VarFileInfo", new[] { varTranslation });

            byte[] fixedInfo = BuildFixedFileInfo(fileVersionStr, productVersionStr);

            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.Unicode))
            {
                // Reserve header: wLength, wValueLength, wType
                bw.Write((ushort)0);                  // wLength (patched at end)
                bw.Write((ushort)fixedInfo.Length);   // wValueLength = 52 bytes
                bw.Write((ushort)0);                  // wType = 0 (binary)
                WriteNullTerminatedUtf16(bw, "VS_VERSION_INFO");
                AlignToDword(bw);

                bw.Write(fixedInfo);
                AlignToDword(bw);

                bw.Write(stringFileInfo);
                AlignToDword(bw);

                bw.Write(varFileInfo);

                // Patch total wLength
                long totalLen = ms.Length;
                ms.Position = 0;
                bw.Write((ushort)totalLen);

                return ms.ToArray();
            }
        }

        private static byte[] BuildFixedFileInfo(string fileVersionStr, string productVersionStr)
        {
            ParseVersionQuad(fileVersionStr, out ushort fMaj, out ushort fMin, out ushort fBuild, out ushort fRev);
            ParseVersionQuad(productVersionStr, out ushort pMaj, out ushort pMin, out ushort pBuild, out ushort pRev);

            using (var ms = new MemoryStream(52))
            using (var bw = new BinaryWriter(ms))
            {
                bw.Write(0xFEEF04BDu);                                // dwSignature
                bw.Write(0x00010000u);                                // dwStrucVersion
                bw.Write(((uint)fMaj << 16) | fMin);                  // dwFileVersionMS
                bw.Write(((uint)fBuild << 16) | fRev);                // dwFileVersionLS
                bw.Write(((uint)pMaj << 16) | pMin);                  // dwProductVersionMS
                bw.Write(((uint)pBuild << 16) | pRev);                // dwProductVersionLS
                bw.Write(0x0000003Fu);                                // dwFileFlagsMask
                bw.Write(0x00000000u);                                // dwFileFlags
                bw.Write(0x00040004u);                                // dwFileOS = VOS_NT_WINDOWS32
                bw.Write(0x00000001u);                                // dwFileType = VFT_APP
                bw.Write(0x00000000u);                                // dwFileSubtype
                bw.Write(0x00000000u);                                // dwFileDateMS
                bw.Write(0x00000000u);                                // dwFileDateLS
                return ms.ToArray();
            }
        }

        private static byte[] BuildStringTable(string langCodePageHex, List<KeyValuePair<string, string>> entries)
        {
            var children = new List<byte[]>(entries.Count);
            foreach (var kv in entries)
            {
                children.Add(BuildStringEntry(kv.Key, kv.Value));
            }
            return BuildContainerBlock(langCodePageHex, children);
        }

        private static byte[] BuildStringEntry(string key, string value)
        {
            string safeValue = value ?? "";
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.Unicode))
            {
                // For String structures, wValueLength is the length in WCHARs (including null terminator)
                ushort valueLengthInWchars = (ushort)(safeValue.Length + 1);

                bw.Write((ushort)0);                  // wLength (patched at end)
                bw.Write(valueLengthInWchars);        // wValueLength (in WCHARs)
                bw.Write((ushort)1);                  // wType = 1 (text)
                WriteNullTerminatedUtf16(bw, key);
                AlignToDword(bw);
                WriteNullTerminatedUtf16(bw, safeValue);

                long totalLen = ms.Length;
                ms.Position = 0;
                bw.Write((ushort)totalLen);

                return ms.ToArray();
            }
        }

        private static byte[] BuildContainerBlock(string key, IList<byte[]> children)
        {
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.Unicode))
            {
                bw.Write((ushort)0); // wLength (patched at end)
                bw.Write((ushort)0); // wValueLength = 0
                bw.Write((ushort)1); // wType = 1 (text)
                WriteNullTerminatedUtf16(bw, key);

                for (int i = 0; i < children.Count; i++)
                {
                    AlignToDword(bw);
                    bw.Write(children[i]);
                }

                long totalLen = ms.Length;
                ms.Position = 0;
                bw.Write((ushort)totalLen);

                return ms.ToArray();
            }
        }

        private static byte[] BuildVarBlock(string key, ushort langId, ushort codePage)
        {
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.Unicode))
            {
                bw.Write((ushort)0); // wLength (patched at end)
                bw.Write((ushort)4); // wValueLength = 4 bytes (2 ushorts)
                bw.Write((ushort)0); // wType = 0 (binary)
                WriteNullTerminatedUtf16(bw, key);
                AlignToDword(bw);
                bw.Write(langId);
                bw.Write(codePage);

                long totalLen = ms.Length;
                ms.Position = 0;
                bw.Write((ushort)totalLen);

                return ms.ToArray();
            }
        }

        private static void WriteNullTerminatedUtf16(BinaryWriter bw, string text)
        {
            byte[] bytes = Encoding.Unicode.GetBytes(text);
            bw.Write(bytes);
            bw.Write((ushort)0);
        }

        private static void AlignToDword(BinaryWriter bw)
        {
            long rem = bw.BaseStream.Position % 4;
            if (rem != 0)
            {
                int pad = (int)(4 - rem);
                for (int i = 0; i < pad; i++)
                {
                    bw.Write((byte)0);
                }
            }
        }

        private static void ParseVersionQuad(string versionText, out ushort major, out ushort minor, out ushort build, out ushort revision)
        {
            major = 1;
            minor = 0;
            build = 0;
            revision = 0;

            if (string.IsNullOrWhiteSpace(versionText))
                return;

            string[] parts = versionText.Split(new[] { '.', ',', ' ', '-' }, StringSplitOptions.RemoveEmptyEntries);
            ushort[] nums = new ushort[4];
            for (int i = 0; i < 4 && i < parts.Length; i++)
            {
                // Extract leading numeric digits if any suffix exists
                int end = 0;
                while (end < parts[i].Length && char.IsDigit(parts[i][end])) end++;
                if (end > 0 && ushort.TryParse(parts[i].Substring(0, end), out ushort parsed))
                {
                    nums[i] = parsed;
                }
            }

            major = nums[0];
            minor = nums[1];
            build = nums[2];
            revision = nums[3];
        }
    }
}
