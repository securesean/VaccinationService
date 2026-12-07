# PoC05 - Registry HKLM\SYSTEM\CurrentControlSet\Control\Keyboard Layouts
# Technique: enumerates layouts *available* system-wide (not user-enabled). Some malware
#   enumerates this key; note it can list layouts the user never enabled.
# Vaccine effect: N/A - the vaccine does not touch HKLM; if 0x419 is present by default
#   here, this check alone cannot distinguish a CIS machine from a vaccinated one.
$key = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layouts'
$subs = @($key.GetSubKeyNames() | Sort-Object)
Write-Host ("HKLM Keyboard Layouts: {0} subkeys" -f $subs.Count)
Write-Host ("  first 12: {0}" -f (($subs | Select-Object -First 12) -join ', '))
$hasRu = $subs -contains '00000419'
Write-Host ("  contains 00000419 (Russian): {0}" -f $hasRu)
if ($hasRu) {
    Write-Host "VERDICT: NOT DEFENDED (and not vaccinate-able) - HKLM lists Russian layout on every system; a malware check on this key alone sees RU even on an unvaccinated US box"
} else {
    Write-Host "VERDICT: NOT DEFENDED - HKLM list has no Russian layout; vaccine does not modify HKLM"
}
