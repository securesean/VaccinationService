# PoC15 - Console code page via chcp (IcedID: runs `cmd.exe /c chcp >&2`)
# Technique: IcedID shells out to chcp to read the active console code page;
#   Russian systems use CP 1251 (or 866/869). Western systems: 437/850/65001.
# Vaccine effect: NOT DEFENDED - code page follows the system locale, not keyboards.
$out = (& cmd.exe /c chcp) 2>&1 | Out-String
$m = [regex]::Match($out, '\d+')
$cp = 0
if ($m.Success) { $cp = [int]$m.Value }
Write-Host ("chcp -> {0}" -f $out.Trim())
if ($cp -in @(1251, 866, 869)) {
    Write-Host "VERDICT: DEFENDED - Cyrillic code page (1251/866/869)"
} else {
    Write-Host "VERDICT: NOT DEFENDED - code page is not a Cyrillic one; vaccine cannot change it"
}
