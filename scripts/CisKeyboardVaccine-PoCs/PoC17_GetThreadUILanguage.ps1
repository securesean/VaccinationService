# PoC17 - GetThreadUILanguage (MUI; used by modern Go/Rust implants and .NET WPF apps)
# Technique: returns the UI language of the calling thread (defaults follow user settings).
# Vaccine effect: NOT DEFENDED.
Add-Type -Namespace PoC -Name TUL -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern ushort GetThreadUILanguage();
'@
$id = [int][PoC.TUL]::GetThreadUILanguage()
Write-Host ("GetThreadUILanguage() = 0x{0:X4} ({0})" -f $id)
$cis = @(0x419,0x422,0x423,0x428,0x42B,0x42C,0x437,0x43F,0x440,0x442,0x443,0x444,0x445,0x818,0x819,0x82C,0x843)
if ($cis -contains $id) { Write-Host "VERDICT: DEFENDED - thread UI language is CIS" }
else { Write-Host "VERDICT: NOT DEFENDED - thread UI language is not CIS; vaccine cannot change it" }
