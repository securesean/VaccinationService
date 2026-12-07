# PoC19 - Get-WinSystemLocale (PowerShell/CIM check; used by scripts & GPO-based tooling)
# Technique: reads the system locale (en-US here). Independent of keyboards.
# Vaccine effect: NOT DEFENDED.
$l = Get-WinSystemLocale
Write-Host ("Get-WinSystemLocale = {0}" -f $l.Name)
if ($l.Name -match '^(ru|uk|be|kk)(-.*)?$') {
    Write-Host "VERDICT: DEFENDED - system locale is CIS"
} else {
    Write-Host "VERDICT: NOT DEFENDED - system locale is not CIS; vaccine cannot change it"
}
