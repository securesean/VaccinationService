# PoC11 - GetUserDefaultLangID (DarkSide; per-user locale)
# Technique: the user's locale (Control Panel > Region). DarkSide checks it alongside
#   GetSystemDefaultUILanguage (see Marco Ermini's DarkSide analysis).
# Vaccine effect: NOT DEFENDED.
Add-Type -Namespace PoC -Name LG2 -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern ushort GetUserDefaultLangID();
'@
$id = [int][PoC.LG2]::GetUserDefaultLangID()
Write-Host ("GetUserDefaultLangID() = 0x{0:X4} ({0})" -f $id)
$cis = @(0x419,0x422,0x423,0x428,0x42B,0x42C,0x437,0x43F,0x440,0x442,0x443,0x444,0x445,0x818,0x819,0x82C,0x843)
if ($cis -contains $id) { Write-Host "VERDICT: DEFENDED - user locale langid is CIS" }
else { Write-Host "VERDICT: NOT DEFENDED - user locale langid is not CIS; vaccine cannot change this API" }
