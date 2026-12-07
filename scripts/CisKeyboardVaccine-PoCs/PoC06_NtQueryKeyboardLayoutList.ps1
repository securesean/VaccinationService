# PoC06 — NtUserGetKeyboardLayoutList (win32u! the native API behind GetKeyboardLayoutList;
#   direct-syscall malware skips kernel32/user32 and calls win32u or the syscall stub directly)
# Technique: same input-locale list as PoC01, via the native layer.
# Vaccine effect: DEFENDED — same underlying user input-locale list.
Add-Type -Namespace PoC -Name NTK -MemberDefinition @'
[DllImport("win32u.dll", ExactSpelling=true)]
public static extern int NtUserGetKeyboardLayoutList(int nBuff, [Out] IntPtr[] lpList);
'@
$n = [PoC.NTK]::NtUserGetKeyboardLayoutList(0, $null)
$arr = New-Object IntPtr[] $n
if ($n -gt 0) { [void][PoC.NTK]::NtUserGetKeyboardLayoutList($n, $arr) }
$ids = @($arr | ForEach-Object { [int](($_.ToInt64() -band 0xFFFF)) })
Write-Host ("NtUserGetKeyboardLayoutList: count={0}: {1}" -f $n, (($ids | ForEach-Object { '0x{0:X4}' -f $_ }) -join ', '))
$cis = @(0x419,0x422,0x423,0x43F)
$hit = @($ids | Where-Object { $cis -contains $_ })
if ($hit.Count -gt 0) { Write-Host "VERDICT: DEFENDED - native list contains CIS layout" }
else { Write-Host "VERDICT: NOT DEFENDED - no CIS layout in native list" }
