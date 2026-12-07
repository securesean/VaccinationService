<#
.SYNOPSIS
    Empirically verifies why Windows 11 24H2+ Program Compatibility Assistant (pcaui.exe)
    blocked VaccinationService's SbieCtrl.exe goat while allowing a manually created SbieCtrl.exe.

.DESCRIPTION
    Performs safe, non-interactive checks directly against Windows' Application Compatibility
    infrastructure (apphelp.dll, C:\Windows\apppatch\sysmain.sdb, and AcRes.dll.mui):
      1. Reads the exact TAG_EXE entry {bb1631a8-d188-44e9-9998-be14c18ab24c} from sysmain.sdb.
      2. Resolves SUMMARY_MSG_RC_ID 10002 (0x2712) from AcRes.dll.mui to verify the -s message.
      3. Runs a controlled A/B/C/D/E/F metadata matrix through apphelp.dll!SdbGetMatchingExe
         (zero UI pop-ups) to prove the exact conjunction of matching criteria:
           - OS >= Windows 11 24H2 (DEST_OS_GTE = "GE24H2")
           - Filename == "SbieCtrl.exe"
           - PE RT_VERSION CompanyName matches "*Sandboxie*"
           - PE VS_FIXEDFILEINFO ProductVersion <= 5.68.0.65535 (0x000500440000FFFF)
      4. Audits all currently enabled goats in GoatCatalog (when VaccinationCommon.dll is built)
         to verify zero remaining AppCompat blocks among default-enabled decoys.

.PARAMETER VerifyFwLink
    Optional. Sends an HTTP HEAD request (without following redirects) to
    https://go.microsoft.com/fwlink/?LinkId=2289826 to display the redirect target URL.

.PARAMETER LiveLaunchTest
    Optional (OFF by default). Actually attempts to start the unstamped baseline and the
    v5.68 stamped SbieCtrl.exe via Process.Start so you can observe live OS blocking /
    pcaui.exe behavior interactively. May display a Program Compatibility Assistant popup.

.EXAMPLE
    .\Test-PcaAppCompatBlock.ps1

.EXAMPLE
    .\Test-PcaAppCompatBlock.ps1 -VerifyFwLink
#>
[CmdletBinding()]
param(
    [switch]$VerifyFwLink,
    [switch]$LiveLaunchTest
)

$ErrorActionPreference = "Stop"

$script:Passed = 0
$script:Failed = 0

function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 78) -ForegroundColor Cyan
}

function Assert-Check([bool]$Condition, [string]$Label, [string]$Detail = "") {
    if ($Condition) {
        $script:Passed++
        Write-Host "  [PASS] $Label" -ForegroundColor Green
        if ($Detail) { Write-Host "         $Detail" -ForegroundColor DarkGray }
    }
    else {
        $script:Failed++
        Write-Host "  [FAIL] $Label" -ForegroundColor Red
        if ($Detail) { Write-Host "         $Detail" -ForegroundColor Yellow }
    }
}

# Compile inline C# interop helper for apphelp.dll, MUI resource loading, and standalone RT_VERSION stamping
$helperCode = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public sealed class SdbExeMatchInfo
{
    public bool Matched;
    public uint ExeCount;
    public uint TrApphelp;
    public uint QueryFlags;
    public Guid DatabaseGuid;
    public Guid ExeGuid;
    public string Name;
    public string AppName;
    public string Vendor;
    public string DestOsGte;
    public uint Severity;
    public uint FwLinkId;
    public uint KbArticleId;
    public uint HtmlHelpId;
    public uint SummaryMsgRcId;
}

public static class PcaTestInterop
{
    private const uint SDB_DATABASE_MAIN_SHIM = 0x80030000u;
    private const uint HID_DOS_PATHS = 0x00000001u;

    [StructLayout(LayoutKind.Sequential)]
    private struct SDBQUERYRESULT
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public uint[] atrExes;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public uint[] adwExeFlags;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]  public uint[] atrLayers;
        public uint dwLayerFlags;
        public uint trApphelp;
        public uint dwExeCount;
        public uint dwLayerCount;
        public Guid guidID;
        public uint dwFlags;
        public uint dwCustomSDBMap;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public Guid[] rgGuidDB;
    }

    [DllImport("apphelp.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SdbOpenDatabase(string pwszPath, int eType);
    [DllImport("apphelp.dll")]
    private static extern void SdbCloseDatabase(IntPtr pdb);
    [DllImport("apphelp.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SdbInitDatabase(uint dwFlags, string pszDatabasePath);
    [DllImport("apphelp.dll")]
    private static extern void SdbReleaseDatabase(IntPtr hsdb);
    [DllImport("apphelp.dll", CharSet = CharSet.Unicode)]
    private static extern bool SdbGetMatchingExe(
        IntPtr hsdb, string szPath, string szModuleName, string pszEnvironment, uint dwFlags, out SDBQUERYRESULT pQueryResult);
    [DllImport("apphelp.dll")]
    private static extern bool SdbTagRefToTagID(IntPtr hsdb, uint trWhich, out IntPtr ppdb, out uint ptiWhich);
    [DllImport("apphelp.dll")]
    private static extern uint SdbGetFirstChild(IntPtr pdb, uint tiParent);
    [DllImport("apphelp.dll")]
    private static extern uint SdbGetNextChild(IntPtr pdb, uint tiParent, uint tiPrev);
    [DllImport("apphelp.dll")]
    private static extern ushort SdbGetTagFromTagID(IntPtr pdb, uint tiWhich);
    [DllImport("apphelp.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SdbGetStringTagPtr(IntPtr pdb, uint tiWhich);
    [DllImport("apphelp.dll")]
    private static extern uint SdbReadDWORDTag(IntPtr pdb, uint tiWhich, uint dwDefault);
    [DllImport("apphelp.dll")]
    private static extern ulong SdbReadQWORDTag(IntPtr pdb, uint tiWhich, ulong qwDefault);
    [DllImport("apphelp.dll")]
    private static extern bool SdbReadBinaryTag(IntPtr pdb, uint tiWhich, byte[] pBuffer, uint dwBufferSize);
    [DllImport("apphelp.dll")]
    private static extern uint SdbGetTagDataSize(IntPtr pdb, uint tiWhich);
    [DllImport("apphelp.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SdbTagToString(ushort tag);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string lpFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr hModule);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int LoadStringW(IntPtr hInstance, uint uID, StringBuilder lpBuffer, int cchBufferMax);

    private delegate bool EnumResLangProc(IntPtr hModule, IntPtr lpszType, IntPtr lpszName, ushort wIDLanguage, IntPtr lParam);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumResourceLanguagesW(IntPtr hModule, IntPtr lpType, IntPtr lpName, EnumResLangProc lpEnumFunc, IntPtr lParam);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr BeginUpdateResourceW(string pFileName, [MarshalAs(UnmanagedType.Bool)] bool bDeleteExistingResources);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool UpdateResourceW(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool EndUpdateResourceW(IntPtr hUpdate, [MarshalAs(UnmanagedType.Bool)] bool fDiscard);

    public static string LoadMuiString(string muiPath, uint stringId)
    {
        IntPtr h = LoadLibraryExW(muiPath, IntPtr.Zero, 0x22u);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(2048);
            int len = LoadStringW(h, stringId, sb, sb.Capacity);
            return len > 0 ? sb.ToString() : null;
        }
        finally { FreeLibrary(h); }
    }

    public static string DumpSdbEntryByExeGuid(string sdbPath, string targetGuidStr)
    {
        Guid targetGuid = new Guid(targetGuidStr);
        IntPtr pdb = SdbOpenDatabase(sdbPath, 0);
        if (pdb == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder();
            FindExeByGuid(pdb, 0, targetGuid, 0, sb);
            return sb.Length > 0 ? sb.ToString() : null;
        }
        finally { SdbCloseDatabase(pdb); }
    }

    private static void FindExeByGuid(IntPtr pdb, uint tiParent, Guid targetGuid, int depth, StringBuilder sb)
    {
        for (uint c = SdbGetFirstChild(pdb, tiParent); c != 0; c = SdbGetNextChild(pdb, tiParent, c))
        {
            ushort tag = SdbGetTagFromTagID(pdb, c);
            if (tag == 0x7007) // TAG_EXE
            {
                for (uint ch = SdbGetFirstChild(pdb, c); ch != 0; ch = SdbGetNextChild(pdb, c, ch))
                {
                    if (SdbGetTagFromTagID(pdb, ch) == 0x9004) // TAG_EXE_ID
                    {
                        byte[] buf = new byte[16];
                        if (SdbReadBinaryTag(pdb, ch, buf, 16) && new Guid(buf) == targetGuid)
                        {
                            DumpTree(pdb, c, 0, sb);
                            return;
                        }
                    }
                }
            }
            else if ((tag & 0xF000) == 0x7000 && depth < 3)
            {
                FindExeByGuid(pdb, c, targetGuid, depth + 1, sb);
            }
        }
    }

    private static void DumpTree(IntPtr pdb, uint ti, int indent, StringBuilder sb)
    {
        ushort tag = SdbGetTagFromTagID(pdb, ti);
        IntPtr namePtr = SdbTagToString(tag);
        string tagName = namePtr != IntPtr.Zero ? Marshal.PtrToStringUni(namePtr) : string.Format("0x{0:X4}", tag);
        int type = tag & 0xF000;
        string val = "";
        if (type == 0x6000 || type == 0x8000)
        {
            IntPtr p = SdbGetStringTagPtr(pdb, ti);
            val = p != IntPtr.Zero ? "\"" + Marshal.PtrToStringUni(p) + "\"" : "(null)";
        }
        else if (type == 0x4000)
        {
            uint v = SdbReadDWORDTag(pdb, ti, 0);
            val = string.Format("0x{0:X8} ({0})", v);
        }
        else if (type == 0x5000)
        {
            ulong v = SdbReadQWORDTag(pdb, ti, 0);
            val = string.Format("0x{0:X16} (version {1}.{2}.{3}.{4})", v, (v >> 48) & 0xFFFF, (v >> 32) & 0xFFFF, (v >> 16) & 0xFFFF, v & 0xFFFF);
        }
        else if (type == 0x9000)
        {
            uint sz = SdbGetTagDataSize(pdb, ti);
            byte[] b = new byte[sz];
            SdbReadBinaryTag(pdb, ti, b, sz);
            val = sz == 16 ? new Guid(b).ToString("B") : BitConverter.ToString(b);
        }

        sb.Append(new string(' ', indent * 2)).Append(tagName);
        if (val.Length > 0) sb.Append(" = ").Append(val);
        sb.AppendLine();

        if (type == 0x7000)
        {
            for (uint ch = SdbGetFirstChild(pdb, ti); ch != 0; ch = SdbGetNextChild(pdb, ti, ch))
                DumpTree(pdb, ch, indent + 1, sb);
        }
    }

    public static SdbExeMatchInfo QueryMatchingExe(string exePath)
    {
        var result = new SdbExeMatchInfo();
        IntPtr hsdb = SdbInitDatabase(SDB_DATABASE_MAIN_SHIM | HID_DOS_PATHS, null);
        if (hsdb == IntPtr.Zero) throw new InvalidOperationException("SdbInitDatabase failed.");
        try
        {
            SDBQUERYRESULT qr;
            bool ok = SdbGetMatchingExe(hsdb, exePath, null, null, 0, out qr);
            result.Matched = ok && (qr.dwExeCount > 0 || qr.trApphelp != 0);
            result.ExeCount = qr.dwExeCount;
            result.TrApphelp = qr.trApphelp;
            result.QueryFlags = qr.dwFlags;

            if (ok && qr.dwExeCount > 0)
            {
                result.DatabaseGuid = qr.rgGuidDB[0];
                IntPtr pdb;
                uint ti;
                if (SdbTagRefToTagID(hsdb, qr.atrExes[0], out pdb, out ti))
                {
                    for (uint c = SdbGetFirstChild(pdb, ti); c != 0; c = SdbGetNextChild(pdb, ti, c))
                    {
                        ushort t = SdbGetTagFromTagID(pdb, c);
                        if (t == 0x6001) result.Name = Marshal.PtrToStringUni(SdbGetStringTagPtr(pdb, c));
                        else if (t == 0x6006) result.AppName = Marshal.PtrToStringUni(SdbGetStringTagPtr(pdb, c));
                        else if (t == 0x6005) result.Vendor = Marshal.PtrToStringUni(SdbGetStringTagPtr(pdb, c));
                        else if (t == 0x6036) result.DestOsGte = Marshal.PtrToStringUni(SdbGetStringTagPtr(pdb, c));
                        else if (t == 0x9004)
                        {
                            byte[] g = new byte[16];
                            SdbReadBinaryTag(pdb, c, g, 16);
                            result.ExeGuid = new Guid(g);
                        }
                        else if (t == 0x700D) // TAG_APPHELP
                        {
                            for (uint ac = SdbGetFirstChild(pdb, c); ac != 0; ac = SdbGetNextChild(pdb, c, ac))
                            {
                                ushort at = SdbGetTagFromTagID(pdb, ac);
                                if (at == 0x4010) result.Severity = SdbReadDWORDTag(pdb, ac, 0);
                                else if (at == 0x4056) result.FwLinkId = SdbReadDWORDTag(pdb, ac, 0);
                                else if (at == 0x4057) result.KbArticleId = SdbReadDWORDTag(pdb, ac, 0);
                                else if (at == 0x4015) result.HtmlHelpId = SdbReadDWORDTag(pdb, ac, 0);
                                else if (at == 0x4026) result.SummaryMsgRcId = SdbReadDWORDTag(pdb, ac, 0);
                            }
                        }
                    }
                }
            }
            return result;
        }
        finally { SdbReleaseDatabase(hsdb); }
    }

    // Minimal standalone VS_VERSIONINFO stamper (mirrors VaccinationCommon.VersionResourceWriter)
    public static void StampVersionInfo(
        string targetExePath,
        string companyName,
        string productName,
        string fileDescription,
        string fileVersion,
        string productVersion,
        string originalFilename)
    {
        var langs = new HashSet<ushort>();
        IntPtr hMod = LoadLibraryExW(targetExePath, IntPtr.Zero, 0x22u);
        if (hMod != IntPtr.Zero)
        {
            try
            {
                EnumResourceLanguagesW(hMod, new IntPtr(16), new IntPtr(1),
                    (m, t, n, l, p) => { langs.Add(l); return true; }, IntPtr.Zero);
            }
            finally { FreeLibrary(hMod); }
        }

        byte[] payload = BuildVersionResource(companyName, productName, fileDescription, fileVersion, productVersion, originalFilename);
        IntPtr hUpd = BeginUpdateResourceW(targetExePath, false);
        if (hUpd == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        bool committed = false;
        try
        {
            foreach (ushort l in langs)
                if (l != 0x0409) UpdateResourceW(hUpd, new IntPtr(16), new IntPtr(1), l, null, 0);
            if (!UpdateResourceW(hUpd, new IntPtr(16), new IntPtr(1), 0x0409, payload, (uint)payload.Length))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!EndUpdateResourceW(hUpd, false))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            committed = true;
        }
        finally
        {
            if (!committed) EndUpdateResourceW(hUpd, true);
        }
    }

    private static byte[] BuildVersionResource(
        string companyName, string productName, string fileDescription,
        string fileVersion, string productVersion, string originalFilename)
    {
        string stem = Path.GetFileNameWithoutExtension(originalFilename);
        var entries = new List<KeyValuePair<string, string>>
        {
            new KeyValuePair<string, string>("CompanyName", companyName ?? ""),
            new KeyValuePair<string, string>("FileDescription", fileDescription ?? stem),
            new KeyValuePair<string, string>("FileVersion", fileVersion),
            new KeyValuePair<string, string>("InternalName", stem),
            new KeyValuePair<string, string>("OriginalFilename", originalFilename),
            new KeyValuePair<string, string>("ProductName", productName ?? stem),
            new KeyValuePair<string, string>("ProductVersion", productVersion)
        };
        var strChildren = new List<byte[]>();
        foreach (var kv in entries) strChildren.Add(BuildString(kv.Key, kv.Value));
        byte[] sfi = BuildContainer("StringFileInfo", new[] { BuildContainer("040904b0", strChildren) });
        byte[] vfi = BuildContainer("VarFileInfo", new[] { BuildVar("Translation", 0x0409, 0x04B0) });
        byte[] ffi = BuildFixedInfo(fileVersion, productVersion);

        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms, Encoding.Unicode))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)ffi.Length);
            bw.Write((ushort)0);
            WriteSz(bw, "VS_VERSION_INFO");
            Align4(bw);
            bw.Write(ffi);
            Align4(bw);
            bw.Write(sfi);
            Align4(bw);
            bw.Write(vfi);
            long len = ms.Length;
            ms.Position = 0;
            bw.Write((ushort)len);
            return ms.ToArray();
        }
    }

    private static byte[] BuildFixedInfo(string fv, string pv)
    {
        ushort[] f = ParseQuad(fv);
        ushort[] p = ParseQuad(pv);
        using (var ms = new MemoryStream(52))
        using (var bw = new BinaryWriter(ms))
        {
            bw.Write(0xFEEF04BDu);
            bw.Write(0x00010000u);
            bw.Write(((uint)f[0] << 16) | f[1]);
            bw.Write(((uint)f[2] << 16) | f[3]);
            bw.Write(((uint)p[0] << 16) | p[1]);
            bw.Write(((uint)p[2] << 16) | p[3]);
            bw.Write(0x0000003Fu);
            bw.Write(0x00000000u);
            bw.Write(0x00040004u);
            bw.Write(0x00000001u);
            bw.Write(0x00000000u);
            bw.Write(0x00000000u);
            bw.Write(0x00000000u);
            return ms.ToArray();
        }
    }

    private static ushort[] ParseQuad(string text)
    {
        ushort[] q = new ushort[4];
        string[] parts = (text ?? "1.0.0.0").Split('.');
        for (int i = 0; i < 4 && i < parts.Length; i++) ushort.TryParse(parts[i], out q[i]);
        return q;
    }

    private static byte[] BuildString(string k, string v)
    {
        v = v ?? "";
        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms, Encoding.Unicode))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)(v.Length + 1));
            bw.Write((ushort)1);
            WriteSz(bw, k);
            Align4(bw);
            WriteSz(bw, v);
            long len = ms.Length;
            ms.Position = 0;
            bw.Write((ushort)len);
            return ms.ToArray();
        }
    }

    private static byte[] BuildContainer(string k, IList<byte[]> children)
    {
        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms, Encoding.Unicode))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)0);
            bw.Write((ushort)1);
            WriteSz(bw, k);
            foreach (var ch in children) { Align4(bw); bw.Write(ch); }
            long len = ms.Length;
            ms.Position = 0;
            bw.Write((ushort)len);
            return ms.ToArray();
        }
    }

    private static byte[] BuildVar(string k, ushort lang, ushort cp)
    {
        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms, Encoding.Unicode))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)4);
            bw.Write((ushort)0);
            WriteSz(bw, k);
            Align4(bw);
            bw.Write(lang);
            bw.Write(cp);
            long len = ms.Length;
            ms.Position = 0;
            bw.Write((ushort)len);
            return ms.ToArray();
        }
    }

    private static void WriteSz(BinaryWriter bw, string s)
    {
        bw.Write(Encoding.Unicode.GetBytes(s));
        bw.Write((ushort)0);
    }

    private static void Align4(BinaryWriter bw)
    {
        long r = bw.BaseStream.Position % 4;
        if (r != 0) for (int i = 0; i < 4 - r; i++) bw.Write((byte)0);
    }
}
'@

if (-not ("PcaTestInterop" -as [type])) {
    Add-Type -TypeDefinition $helperCode
}

# Detect Windows build (Windows 11 24H2 = build >= 26100)
$cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$buildNum = [int]$cv.CurrentBuild
$is24H2OrNewer = $buildNum -ge 26100

Write-Section "Host Environment"
Write-Host ("  OS Build:       {0} (DisplayVersion: {1}, UBR: {2})" -f $buildNum, $cv.DisplayVersion, $cv.UBR)
Write-Host ("  >= Win11 24H2:  {0} (DEST_OS_GTE='GE24H2' active: {0})" -f $is24H2OrNewer)

# ---------------------------------------------------------------------------
# 1. Inspect C:\Windows\apppatch\sysmain.sdb for {bb1631a8-d188-44e9-9998-be14c18ab24c}
# ---------------------------------------------------------------------------
Write-Section "1. Direct sysmain.sdb Rule Verification"
$sysmainPath = Join-Path $env:WINDIR "apppatch\sysmain.sdb"
$targetExeGuid = "{bb1631a8-d188-44e9-9998-be14c18ab24c}"

Assert-Check (Test-Path $sysmainPath) "sysmain.sdb exists" $sysmainPath
$sdbDump = [PcaTestInterop]::DumpSdbEntryByExeGuid($sysmainPath, $targetExeGuid)
Assert-Check (-not [string]::IsNullOrWhiteSpace($sdbDump)) `
    "Found TAG_EXE $targetExeGuid in sysmain.sdb" `
    $(if ($sdbDump) { "Rule present on this host." } else { "Not present (older pre-24H2 sysmain.sdb)." })

if ($sdbDump) {
    Write-Host ""
    $sdbDump.TrimEnd().Split("`n") | ForEach-Object { Write-Host ("    " + $_.TrimEnd()) -ForegroundColor Gray }
    Assert-Check ($sdbDump -match 'DEST_OS_GTE = "GE24H2"') "Rule is gated to Windows 11 24H2+ (DEST_OS_GTE = GE24H2)"
    Assert-Check ($sdbDump -match 'PROBLEMSEVERITY = 0x00000002 \(2\)') "Rule severity is 2 (APPHELP_HARDBLOCK)"
    Assert-Check ($sdbDump -match 'FW_LINK_ID = 0x0022F0A2 \(2289826\)') "Rule FW_LINK_ID is 2289826 (matches pcaui.exe -f 2289826)"
    Assert-Check ($sdbDump -match 'SUMMARY_MSG_RC_ID = 0x00002712 \(10002\)') "Rule SUMMARY_MSG_RC_ID is 10002"
    Assert-Check ($sdbDump -match 'COMPANY_NAME = "\*Sandboxie\*"') "Rule requires PE CompanyName wildcard '*Sandboxie*'"
    Assert-Check ($sdbDump -match 'UPTO_BIN_PRODUCT_VERSION = 0x000500440000FFFF') "Rule requires binary ProductVersion <= 5.68.0.65535"
}

# ---------------------------------------------------------------------------
# 2. Verify SUMMARY_MSG_RC_ID 10002 in AcRes.dll.mui
# ---------------------------------------------------------------------------
Write-Section "2. MUI Summary String Verification (AcRes.dll.mui ID 10002)"
$muiCandidates = @(
    (Join-Path $env:WINDIR "apppatch\en-US\AcRes.dll.mui"),
    (Join-Path $env:WINDIR ("apppatch\{0}\AcRes.dll.mui" -f [Globalization.CultureInfo]::CurrentUICulture.Name))
) | Select-Object -Unique

$muiFile = $muiCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($muiFile) {
    $msg10002 = [PcaTestInterop]::LoadMuiString($muiFile, 10002)
    $expectedMsg = "This app can't run because it causes security or performance issues on Windows. A new version may be available. Check with your software provider for an updated version that runs on this version of Windows."
    Write-Host "  MUI file: $muiFile" -ForegroundColor Gray
    Write-Host "  ID 10002: `"$msg10002`"" -ForegroundColor Gray
    if ($muiFile -like "*\en-US\*") {
        Assert-Check ($msg10002 -eq $expectedMsg) "AcRes.dll.mui [10002] matches pcaui.exe -s argument verbatim"
    }
    else {
        Assert-Check (-not [string]::IsNullOrWhiteSpace($msg10002)) "AcRes.dll.mui [10002] resolved in localized UI culture"
    }
}
else {
    Write-Host "  [SKIP] AcRes.dll.mui not found in standard locale directories." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# 3. Locate base executable template (GoatExe.exe or fallback compiled stub)
# ---------------------------------------------------------------------------
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$templateCandidates = @(
    (Join-Path $repoRoot "GoatExe\bin\Release\GoatExe.exe"),
    (Join-Path $repoRoot "GoatExe\bin\Debug\GoatExe.exe"),
    (Join-Path $repoRoot "bin\GoatExe.exe")
)
$templateExe = $templateCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

$tempRoot = Join-Path $env:TEMP ("PcaSbieCtrlTest_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

try {
    if (-not $templateExe) {
        # Build a tiny harmless stub executable if running standalone outside a built repo
        $templateExe = Join-Path $tempRoot "StubTemplate.exe"
        Add-Type -TypeDefinition 'public static class StubApp { public static void Main() {} }' `
                 -OutputAssembly $templateExe -OutputType ConsoleApplication
    }

    # -----------------------------------------------------------------------
    # 4. Controlled A/B/C/D/E Hypothesis Matrix via apphelp.dll!SdbGetMatchingExe
    # -----------------------------------------------------------------------
    Write-Section "3. Live apphelp.dll!SdbGetMatchingExe Hypothesis Matrix (Zero Pop-ups)"
    Write-Host "  Template PE: $templateExe" -ForegroundColor Gray

    function New-TestBinary([string]$CaseName, [string]$ExeName, [hashtable]$Meta) {
        $dir = Join-Path $tempRoot $CaseName
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $path = Join-Path $dir $ExeName
        Copy-Item $templateExe $path -Force
        if ($Meta) {
            [PcaTestInterop]::StampVersionInfo(
                $path,
                $Meta.CompanyName,
                $Meta.ProductName,
                $Meta.FileDescription,
                $Meta.FileVersion,
                $Meta.ProductVersion,
                $ExeName
            )
        }
        return $path
    }

    # Case A: Bare unstamped SbieCtrl.exe (reproduces manual creation test)
    $pathA = New-TestBinary "CaseA_BareUnstamped" "SbieCtrl.exe" $null
    $resA = [PcaTestInterop]::QueryMatchingExe($pathA)
    Assert-Check (-not $resA.Matched) `
        "Case A (Bare unstamped SbieCtrl.exe) => NO MATCH" `
        "Explains why manually creating & running SbieCtrl.exe works without PCA interference."

    # Case B: Exact GoatCatalog metadata (CompanyName='Sandboxie-Plus', ProductVersion='5.68')
    $pathB = New-TestBinary "CaseB_GoatCatalog_5_68" "SbieCtrl.exe" @{
        CompanyName     = "Sandboxie-Plus"
        ProductName     = "Sandboxie"
        FileDescription = "Sandboxie Control"
        FileVersion     = "5.68.0.0"
        ProductVersion  = "5.68"
    }
    $resB = [PcaTestInterop]::QueryMatchingExe($pathB)
    if ($is24H2OrNewer -and $sdbDump) {
        Assert-Check ($resB.Matched -and $resB.ExeGuid -eq [Guid]$targetExeGuid -and $resB.Severity -eq 2 -and $resB.FwLinkId -eq 2289826) `
            "Case B (GoatCatalog SbieCtrl.exe: Sandboxie-Plus, v5.68) => HARD BLOCK MATCH" `
            ("DB={0} EXE={1} App='{2}' Vendor='{3}' Severity={4} FwLink={5} KbId={6}" -f `
                $resB.DatabaseGuid.ToString("B"), $resB.ExeGuid.ToString("B"), $resB.AppName, $resB.Vendor, $resB.Severity, $resB.FwLinkId, $resB.KbArticleId)
    }
    else {
        Write-Host "  [INFO] Pre-24H2 host: Case B Matched=$($resB.Matched) (GE24H2 rule only activates on Win11 24H2+)." -ForegroundColor Yellow
    }

    # Case C1: Exact upper inclusive boundary 5.68.0.65535 (0x000500440000FFFF)
    $pathC1 = New-TestBinary "CaseC1_Boundary_5_68_0_65535" "SbieCtrl.exe" @{
        CompanyName     = "Sandboxie-Plus"
        ProductName     = "Sandboxie"
        FileDescription = "Sandboxie Control"
        FileVersion     = "5.68.0.65535"
        ProductVersion  = "5.68.0.65535"
    }
    $resC1 = [PcaTestInterop]::QueryMatchingExe($pathC1)
    if ($is24H2OrNewer -and $sdbDump) {
        Assert-Check ($resC1.Matched -and $resC1.ExeGuid -eq [Guid]$targetExeGuid) `
            "Case C1 (Boundary ProductVersion=5.68.0.65535) => MATCH (inclusive upper bound)"
    }

    # Case C2: One build above boundary 5.68.1.0 (0x0005004400010000)
    $pathC2 = New-TestBinary "CaseC2_AboveBoundary_5_68_1_0" "SbieCtrl.exe" @{
        CompanyName     = "Sandboxie-Plus"
        ProductName     = "Sandboxie"
        FileDescription = "Sandboxie Control"
        FileVersion     = "5.68.1.0"
        ProductVersion  = "5.68.1.0"
    }
    $resC2 = [PcaTestInterop]::QueryMatchingExe($pathC2)
    Assert-Check (-not $resC2.Matched) `
        "Case C2 (ProductVersion=5.68.1.0, above 5.68.0.65535) => NO MATCH" `
        "Proves UPTO_BIN_PRODUCT_VERSION=5.68.0.65535 is a strict version ceiling."

    # Case D: CompanyName without 'Sandboxie' substring (fails *Sandboxie* wildcard)
    $pathD = New-TestBinary "CaseD_DifferentCompany" "SbieCtrl.exe" @{
        CompanyName     = "David Xanatos"
        ProductName     = "Sandboxie"
        FileDescription = "Sandboxie Control"
        FileVersion     = "5.68.0.0"
        ProductVersion  = "5.68"
    }
    $resD = [PcaTestInterop]::QueryMatchingExe($pathD)
    Assert-Check (-not $resD.Matched) `
        "Case D (CompanyName='David Xanatos', v5.68) => NO MATCH" `
        "Proves COMPANY_NAME='*Sandboxie*' wildcard must match."

    # Case E: Exact Case B metadata, different filename
    $pathE = New-TestBinary "CaseE_Renamed" "NotSbieCtrl.exe" @{
        CompanyName     = "Sandboxie-Plus"
        ProductName     = "Sandboxie"
        FileDescription = "Sandboxie Control"
        FileVersion     = "5.68.0.0"
        ProductVersion  = "5.68"
    }
    $resE = [PcaTestInterop]::QueryMatchingExe($pathE)
    Assert-Check (-not $resE.Matched) `
        "Case E (Same v5.68 Sandboxie-Plus metadata, named NotSbieCtrl.exe) => NO MATCH" `
        "Proves executable filename NAME='SbieCtrl.exe' must match."

    # -----------------------------------------------------------------------
    # 5. Audit all currently default-enabled goats in VaccinationCommon.dll
    # -----------------------------------------------------------------------
    Write-Section "4. Default-Enabled GoatCatalog Pre-Flight Audit"
    $commonDll = @(
        (Join-Path $repoRoot "VaccinationCommon\bin\Release\VaccinationCommon.dll"),
        (Join-Path $repoRoot "VaccinationCommon\bin\Debug\VaccinationCommon.dll"),
        (Join-Path $repoRoot "bin\VaccinationCommon.dll")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if ($commonDll) {
        Add-Type -Path $commonDll
        $allGoats = [VaccinationCommon.GoatCatalog]::CreateDefaultGoats()
        $sbieEntry = $allGoats | Where-Object { $_.ExecutableName -ieq "SbieCtrl.exe" } | Select-Object -First 1
        Assert-Check ($null -ne $sbieEntry -and -not $sbieEntry.Enabled) `
            "SbieCtrl.exe is disabled by default in GoatCatalog"

        $enabledGoats = @($allGoats | Where-Object { $_.Enabled })
        $hits = New-Object System.Collections.Generic.List[string]
        foreach ($g in $enabledGoats) {
            $sub = if ([string]::IsNullOrWhiteSpace($g.Subdirectory)) { "Root" } else { $g.Subdirectory }
            $dir = Join-Path $tempRoot ("CatalogAudit\" + $sub)
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir $g.ExecutableName
            Copy-Item $templateExe $exe -Force
            [VaccinationCommon.VersionResourceWriter]::StampVersionInfo($exe, $g)
            $r = [PcaTestInterop]::QueryMatchingExe($exe)
            if ($r.Matched) {
                $hits.Add(("{0} => EXE_ID={1} Severity={2} App='{3}'" -f $g.ExecutableName, $r.ExeGuid.ToString("B"), $r.Severity, $r.AppName))
            }
        }
        Assert-Check ($hits.Count -eq 0) `
            "Zero AppCompat/sysmain.sdb hits across all $($enabledGoats.Count) default-enabled goats" `
            $(if ($hits.Count -gt 0) { $hits -join "; " } else { "All $($enabledGoats.Count) enabled profiles are clean." })
    }
    else {
        Write-Host "  [SKIP] VaccinationCommon.dll not found; build the solution to audit GoatCatalog." -ForegroundColor Yellow
    }

    # -----------------------------------------------------------------------
    # 6. Optional: Verify Microsoft FWLink 2289826 redirect destination
    # -----------------------------------------------------------------------
    if ($VerifyFwLink) {
        Write-Section "5. Microsoft FWLink 2289826 Redirect Verification"
        $fwUrl = "https://go.microsoft.com/fwlink/?LinkId=2289826"
        try {
            $req = [System.Net.HttpWebRequest]::Create($fwUrl)
            $req.Method = "HEAD"
            $req.AllowAutoRedirect = $false
            $req.Timeout = 10000
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $loc = $resp.Headers["Location"]
            $resp.Close()
            Assert-Check (-not [string]::IsNullOrWhiteSpace($loc)) `
                "FWLink 2289826 resolves to vendor URL" `
                "$fwUrl -> $loc"
        }
        catch {
            Write-Host "  [WARN] Could not reach $fwUrl (offline or blocked): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    # -----------------------------------------------------------------------
    # 7. Optional: Interactive Live Launch Test (off by default)
    # -----------------------------------------------------------------------
    if ($LiveLaunchTest) {
        Write-Section "6. Optional Live Process Launch Test"
        Write-Host "  Launching Case A (bare SbieCtrl.exe)..." -ForegroundColor Gray
        $pA = Start-Process -FilePath $pathA -PassThru -WindowStyle Hidden
        Start-Sleep -Milliseconds 500
        $aliveA = -not $pA.HasExited
        if ($aliveA) { Stop-Process -Id $pA.Id -Force -ErrorAction SilentlyContinue }
        Assert-Check $aliveA "Live launch of Case A (bare SbieCtrl.exe) succeeded and stayed alive"

        Write-Host "  Launching Case B (v5.68 Sandboxie-Plus SbieCtrl.exe) - may display PCA popup..." -ForegroundColor Yellow
        try {
            $pB = Start-Process -FilePath $pathB -PassThru -WindowStyle Hidden
            Start-Sleep -Milliseconds 1500
            $exitedB = $pB.HasExited
            $codeB = if ($exitedB) { $pB.ExitCode } else { $null }
            if (-not $exitedB) { Stop-Process -Id $pB.Id -Force -ErrorAction SilentlyContinue }
            Write-Host "  Case B started: HasExited=$exitedB, ExitCode=$codeB" -ForegroundColor Gray
        }
        catch {
            Write-Host "  Case B blocked directly during CreateProcess: $($_.Exception.Message)" -ForegroundColor Green
        }
    }
}
finally {
    if (Test-Path $tempRoot) {
        Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Section "Summary"
Write-Host ("  Passed: {0}   Failed: {1}" -f $script:Passed, $script:Failed) -ForegroundColor $(if ($script:Failed -eq 0) { "Green" } else { "Red" })
if ($script:Failed -gt 0) { exit 1 } else { exit 0 }
