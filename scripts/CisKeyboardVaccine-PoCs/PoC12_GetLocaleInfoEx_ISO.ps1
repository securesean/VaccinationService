# PoC12 - GetLocaleInfoEx ISO codes (SafePay: LOCALE_SISO639LANGNAME / LOCALE_SISO3166CTRYNAME)
# Technique: queries the user locale's ISO language/country strings ("en"/"US" vs "ru"/"RU").
#   Robust malware resolves the name via GetUserDefaultLocaleName() first (NULL/LOCALE_NAME_USER_DEFAULT
#   can fall back to the invariant locale on some profiles - see README).
# Vaccine effect: NOT DEFENDED - locale-derived, keyboard-independent.
Add-Type -Namespace PoC -Name LI -MemberDefinition @'
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
public static extern int GetLocaleInfoEx(string lpLocaleName, uint LCType, System.Text.StringBuilder lpLCData, int cchData);
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
public static extern int GetUserDefaultLocaleName(System.Text.StringBuilder lpLocaleName, int cchLocaleName);
'@
$sbName = New-Object System.Text.StringBuilder 64
[void][PoC.LI]::GetUserDefaultLocaleName($sbName, 64)
$name = $sbName.ToString()
function Get-ISO($localeName, $type) {
    $sb = New-Object System.Text.StringBuilder 64
    [void][PoC.LI]::GetLocaleInfoEx($localeName, $type, $sb, 64)
    return $sb.ToString()
}
$iso639 = Get-ISO $name 0x0059
$iso3166 = Get-ISO $name 0x005A
$isoNull = Get-ISO $null 0x0059
Write-Host ("GetUserDefaultLocaleName = '{0}'; ISO639='{1}' ISO3166='{2}' (NULL-variant ISO639='{3}')" -f $name, $iso639, $iso3166, $isoNull)
if ($iso639 -in @('ru','uk','be','kk')) {
    Write-Host "VERDICT: DEFENDED - ISO language code is CIS"
} else {
    Write-Host "VERDICT: NOT DEFENDED - ISO codes come from the user locale, not the keyboard list"
}
