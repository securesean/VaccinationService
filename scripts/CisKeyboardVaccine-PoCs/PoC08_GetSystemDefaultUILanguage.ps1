# PoC08 - GetSystemDefaultUILanguage (REvil/Sodin, LockBit 2.0/3.0, DarkSide)
# Technique: returns the UI language Windows was INSTALLED with; never changes afterwards.
# Vaccine effect: NOT DEFENDED - adding a keyboard layout does not change it.
#   (The only fix is reinstalling Windows in Russian - the famous "install in Russian" advice.)
Add-Type -Namespace PoC -Name UI -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern ushort GetSystemDefaultUILanguage();
'@
$id = [int][PoC.UI]::GetSystemDefaultUILanguage()
Write-Host ("GetSystemDefaultUILanguage() = 0x{0:X4} ({0})" -f $id)
$cis = @(0x419,0x422,0x423,0x428,0x42B,0x42C,0x437,0x43F,0x440,0x442,0x443,0x444,0x445,0x818,0x819,0x82C,0x843)
if ($cis -contains $id) { Write-Host "VERDICT: DEFENDED - install UI language is CIS (malware would exit)" }
else { Write-Host "VERDICT: NOT DEFENDED - install UI language is not CIS; vaccine cannot change this API" }
