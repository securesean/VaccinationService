# PoC03 - GetKeyboardLayoutName: name string of the ACTIVE layout (e.g. "00000419")
# Technique: some packers/stealers read the active layout as a string and parse the hex.
# Vaccine effect: NOT DEFENDED - same as PoC02: reflects the active layout, not the list.
Add-Type -Namespace PoC -Name KLN -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Unicode)]
public static extern bool GetKeyboardLayoutName(System.Text.StringBuilder pwszKLID);
'@
$sb = New-Object System.Text.StringBuilder 9   # KL_NAMELENGTH = 9
[void][PoC.KLN]::GetKeyboardLayoutName($sb)
$name = $sb.ToString()
Write-Host ("GetKeyboardLayoutName() = '{0}'" -f $name)
$li = [Convert]::ToInt32($name, 16) -band 0xFFFF
Write-Host ("  parsed primary langid = 0x{0:X4}" -f $li)
$cis = @(0x419,0x422,0x423,0x43F)
if ($cis -contains $li) {
    Write-Host "VERDICT: DEFENDED - active layout name is CIS"
} else {
    Write-Host "VERDICT: NOT DEFENDED - active layout name is not CIS"
}
