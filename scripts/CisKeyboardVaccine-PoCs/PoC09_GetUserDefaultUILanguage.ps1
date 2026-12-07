# PoC09 - GetUserDefaultUILanguage (Maze, REvil, SafePay)
# Technique: the current user's display language (Settings > Language).
# Vaccine effect: NOT DEFENDED - keyboard layouts are separate from the display language.
Add-Type -Namespace PoC -Name UI2 -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern ushort GetUserDefaultUILanguage();
'@
$id = [int][PoC.UI2]::GetUserDefaultUILanguage()
Write-Host ("GetUserDefaultUILanguage() = 0x{0:X4} ({0})" -f $id)
$cis = @(0x419,0x422,0x423,0x428,0x42B,0x42C,0x437,0x43F,0x440,0x442,0x443,0x444,0x445,0x818,0x819,0x82C,0x843)
if ($cis -contains $id) { Write-Host "VERDICT: DEFENDED - user UI language is CIS" }
else { Write-Host "VERDICT: NOT DEFENDED - user UI language is not CIS; vaccine cannot change this API" }
