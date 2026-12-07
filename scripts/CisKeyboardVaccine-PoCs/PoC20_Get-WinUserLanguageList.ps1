# PoC20 - Get-WinUserLanguageList (the exact store the vaccine modifies)
# Technique: modern malware (and EDR hunting scripts) enumerate the user language list via
#   the profile API; each entry exposes LanguageTag and LayoutIds.
# Vaccine effect: DEFENDED - Set-WinUserLanguageList literally adds ru-RU here.
$list = Get-WinUserLanguageList
Write-Host ("Get-WinUserLanguageList ({0} entries):" -f $list.Count)
$hit = $null
foreach ($e in $list) {
    $layouts = (@($e.LayoutIds) | Where-Object { $null -ne $_ } | ForEach-Object { '0x{0:X4}' -f $_ }) -join ','
    Write-Host ("  {0}  layouts: {1}" -f $e.LanguageTag, $layouts)
    if ($e.LanguageTag -match '^(ru|uk|be|kk)$') { $hit = $e.LanguageTag }
}
if ($hit) { Write-Host ("VERDICT: DEFENDED - user language list contains '{0}'" -f $hit) }
else { Write-Host "VERDICT: NOT DEFENDED - no CIS language in user language list" }
