# PoC18 - .NET CultureInfo.InstalledUICulture / CurrentCulture (managed malware & scripts)
# Technique: .NET exposes the install UI culture and the user culture; e.g. GlassWorm
#   matches strings 'ru_RU', 'ru-RU', 'ru', 'Russian' in system info.
# Vaccine effect: NOT DEFENDED - culture comes from UI language/locale settings.
$installed = [System.Globalization.CultureInfo]::InstalledUICulture
$current = [System.Globalization.CultureInfo]::CurrentCulture
Write-Host ("CultureInfo.InstalledUICulture = '{0}' ({1})" -f $installed.Name, $installed.DisplayName)
Write-Host ("CultureInfo.CurrentCulture     = '{0}' ({1})" -f $current.Name, $current.DisplayName)
if ($installed.Name -match '^(ru|uk|be|kk)(-.*)?$') {
    Write-Host "VERDICT: DEFENDED - installed UI culture is CIS"
} else {
    Write-Host "VERDICT: NOT DEFENDED - installed UI culture is not CIS; vaccine cannot change it"
}
