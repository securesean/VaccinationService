# PoC07 - .NET System.Windows.Forms.InputLanguage.InstalledInputLanguages
# Technique: managed (C#/VB) stealers & .NET ransomware (e.g. many .NET-based stealers)
#   enumerate installed input languages via WinForms; each entry's LanguageOrLayoutId.
# Vaccine effect: DEFENDED - wraps the same input-locale list as GetKeyboardLayoutList.
Add-Type -AssemblyName System.Windows.Forms
$installed = [System.Windows.Forms.InputLanguage]::InstalledInputLanguages
Write-Host ("InstalledInputLanguages ({0}):" -f $installed.Count)
$ids = @()
foreach ($il in $installed) {
    $hklRaw = if ($null -ne $il.PSObject.Properties['Handle']) { $il.Handle } else { $il.LgId }
    $id = [int]([int64]$hklRaw -band 0xFFFF)
    $ids += $id
    $culture = try { $il.Culture.Name } catch { '?' }
    Write-Host ("  0x{0:X4}  '{1}'" -f $id, $culture)
}
$cis = @(0x419,0x422,0x423,0x43F)
$hit = @($ids | Where-Object { $cis -contains $_ })
if ($hit.Count -gt 0) { Write-Host "VERDICT: DEFENDED - .NET sees a CIS input language" }
else { Write-Host "VERDICT: NOT DEFENDED - no CIS input language" }
