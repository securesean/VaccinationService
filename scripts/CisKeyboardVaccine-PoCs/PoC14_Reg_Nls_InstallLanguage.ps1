# PoC14 - Registry HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language\InstallLanguage (Ryuk)
# Technique: Ryuk reads this value and stops on 0x419 / 0x422 / 0x423. It records the
#   language Windows was installed with - same limitation as GetSystemDefaultUILanguage.
# Vaccine effect: NOT DEFENDED.
$v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language' -ErrorAction SilentlyContinue).InstallLanguage
if ($null -eq $v) { Write-Host "InstallLanguage value missing"; exit 1 }
$id = [Convert]::ToInt32([string]$v, 16)
Write-Host ("HKLM\...\Control\Nls\Language\InstallLanguage = '{0}' (0x{1:X4})" -f $v, $id)
$cis = @(0x419,0x422,0x423)
if ($cis -contains $id) { Write-Host "VERDICT: DEFENDED - install language is RU/UA/BY (Ryuk would exit)" }
else { Write-Host "VERDICT: NOT DEFENDED - install language is not RU/UA/BY; vaccine cannot change this key" }
