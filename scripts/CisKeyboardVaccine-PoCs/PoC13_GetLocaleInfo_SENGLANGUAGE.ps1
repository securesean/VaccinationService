# PoC13 — GetLocaleInfoW language string (Ragnar Locker: GetLocaleInfoW family)
# Technique: reads the language name of the user locale (LOCALE_SENGLANGUAGE=0x1001 -> "English";
#   a CIS machine returns "Russian"). NOTE: 0x000E is LOCALE_SDECIMAL, NOT LOCALE_SLANGUAGE -
#   a classic off-by-docs trap; use 0x1001/0x0059 for language names.
# Vaccine effect: NOT DEFENDED.
Add-Type -Namespace PoC -Name LI2 -MemberDefinition @'
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
public static extern int GetLocaleInfoW(uint Locale, uint LCType, System.Text.StringBuilder lpLCData, int cchData);
'@
$sb = New-Object System.Text.StringBuilder 128
[void][PoC.LI2]::GetLocaleInfoW(0x400, 0x1001, $sb, 128)   # LOCALE_USER_DEFAULT, LOCALE_SENGLANGUAGE
$s = $sb.ToString()
Write-Host ("GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SENGLANGUAGE) = '{0}'" -f $s)
if ($s -match '^(Russian|Ukrainian|Belarusian|Kazakh)$') {
    Write-Host "VERDICT: DEFENDED - locale language name is CIS"
} else {
    Write-Host "VERDICT: NOT DEFENDED - locale language is not CIS; vaccine cannot change it"
}
