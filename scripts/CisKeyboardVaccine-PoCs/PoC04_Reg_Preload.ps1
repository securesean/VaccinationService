# PoC04 - Registry HKCU\Keyboard Layout\Preload (Cuba ransomware, Spark; Query Registry T1012)
# Technique: read the per-user preload key - the registry mirror of the installed layout list.
# Vaccine effect: DEFENDED - Set-WinUserLanguageList writes the new layout into Preload.
# NOTE: HKCU is per-account. A service/SYSTEM-run malware sees SYSTEM's HKCU, not yours!
$key = Get-Item 'HKCU:\Keyboard Layout\Preload' -ErrorAction SilentlyContinue
if (-not $key) { Write-Host "HKCU\Keyboard Layout\Preload missing"; exit 1 }
$vals = @($key.GetValueNames() | Sort-Object { [int]$_ } | ForEach-Object { $key.GetValue($_) })
Write-Host ("HKCU\Keyboard Layout\Preload = {0}" -f ($vals -join ', '))
$cis = @(0x419,0x422,0x423,0x43F)
$hit = @($vals | Where-Object { $cis -contains ([Convert]::ToInt32($_,16) -band 0xFFFF) })
if ($hit.Count -gt 0) {
    Write-Host ("VERDICT: DEFENDED - Preload contains CIS layout(s): {0}" -f ($hit -join ', '))
} else {
    Write-Host "VERDICT: NOT DEFENDED - no CIS layout in Preload"
}
