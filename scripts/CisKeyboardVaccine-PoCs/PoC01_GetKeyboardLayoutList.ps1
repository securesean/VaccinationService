# PoC01 - GetKeyboardLayoutList (the classic; THE vaccine's primary target)
# Malware using it: SynAck, Cuba, DarkSide, Conficker.A, Zeus Panda, DEATHRANSOM, LockBit
# Technique: enumerate ALL installed keyboard layouts, exit if any CIS LANGID is present.
# Vaccine effect: DEFENDED - Set-WinUserLanguageList adds ru-RU (0x0419) to this list.
Add-Type -Namespace PoC -Name KLL -MemberDefinition @'
[DllImport("user32.dll")]
public static extern int GetKeyboardLayoutList(int nBuff, [Out] IntPtr[] lpList);
'@
$n = [PoC.KLL]::GetKeyboardLayoutList(0, $null)
$arr = New-Object IntPtr[] $n
[void][PoC.KLL]::GetKeyboardLayoutList($n, $arr)
$ids = @($arr | ForEach-Object { [int](($_.ToInt64() -band 0xFFFF)) })
Write-Host ("GetKeyboardLayoutList count = {0}: {1}" -f $n, (($ids | ForEach-Object { '0x{0:X4}' -f $_ }) -join ', '))
# Sandbox bonus check: count==1 is a classic VM/sandbox tell; vaccine bumps count to 2+
if ($n -eq 1) { Write-Host "  (count==1: classic sandbox fingerprint)" }
$cis = @(0x419,0x422,0x423,0x43F)   # RU, UA, BY, KZ (the vaccine's own list)
$hit = @($ids | Where-Object { $cis -contains $_ })
if ($hit.Count -gt 0) {
    Write-Host ("VERDICT: DEFENDED - CIS layout(s) {0} in list -> CIS-aware malware exits" -f (($hit | ForEach-Object { '0x{0:X4}' -f $_ }) -join ', '))
} else {
    Write-Host "VERDICT: NOT DEFENDED - no CIS layout in list"
}
