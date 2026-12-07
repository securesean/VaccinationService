# PoC16 - GetTextCharset / GetDC (Clop's double-check; also GetCharsetInfo)
# Technique: Clop calls GetDC(NULL) + GetTextCharset and compares against RUSSIAN_CHARSET
#   (0xCC = 204). This is the ANSI charset of the system - catches users who merely
#   *installed* Russian without using it (per the McAfee Clop writeup).
# Vaccine effect: NOT DEFENDED - charset follows the system ANSI code page.
Add-Type -Namespace PoC -Name CS -MemberDefinition @'
[DllImport("gdi32.dll")]
public static extern int GetTextCharset(IntPtr hdc);
[DllImport("gdi32.dll")]
public static extern int GetCharsetInfo(IntPtr charsetOrLcidPtr, IntPtr pCS);
[DllImport("user32.dll")]
public static extern IntPtr GetDC(IntPtr hWnd);
[DllImport("user32.dll")]
public static extern int ReleaseDC(IntPtr hWnd, IntPtr hdc);
'@
$hdc = [PoC.CS]::GetDC([IntPtr]::Zero)
$cs = [int][PoC.CS]::GetTextCharset($hdc)
[void][PoC.CS]::ReleaseDC([IntPtr]::Zero, $hdc)
Write-Host ("GetTextCharset(GetDC(NULL)) = {0} (0x{0:X})" -f $cs)
Write-Host "  (0=ANSI_CHARSET default, 204/0xCC=RUSSIAN_CHARSET, 204 is what Clop tests for)"
if ($cs -eq 204) { Write-Host "VERDICT: DEFENDED - RUSSIAN_CHARSET" }
else { Write-Host "VERDICT: NOT DEFENDED - charset is not RUSSIAN; vaccine cannot change it" }
