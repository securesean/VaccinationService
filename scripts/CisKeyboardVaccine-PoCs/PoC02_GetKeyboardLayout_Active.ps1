# PoC02 - GetKeyboardLayout(0): the ACTIVE layout only (Clop, MarkiRAT, S-Type)
# Technique: reads the layout active on the calling thread, not the installed list.
#   Clop compares the returned HKL against hardcoded CIS values (incl. math with 0x419/0x82C).
# Vaccine effect: NOT DEFENDED - the vaccine adds a layout but does not make it active;
#   the active layout stays en-US (0x0409) unless you manually switch to RU.
Add-Type -Namespace PoC -Name KBA -MemberDefinition @'
[DllImport("user32.dll")]
public static extern IntPtr GetKeyboardLayout(uint dwThread);
'@
$hkl = [PoC.KBA]::GetKeyboardLayout(0)
$full = $hkl.ToInt64()
$langId = [int]($full -band 0xFFFF)
$subLang = [int](($full -shr 16) -band 0xFFFF)
Write-Host ("GetKeyboardLayout(0) HKL = 0x{0:X8}  (primary langid = 0x{1:X4}, sublang = 0x{2:X4})" -f $full, $langId, $subLang)
$cis = @(0x419,0x422,0x423,0x43F)
if ($cis -contains $langId) {
    Write-Host "VERDICT: DEFENDED - active layout is a CIS layout"
} else {
    Write-Host "VERDICT: NOT DEFENDED - active layout is not CIS (vaccine adds layouts but does not activate them)"
}
