# Run-AllPoCs.ps1 - runs every PoC*.ps1 in this folder in a fresh powershell process
# and prints a combined summary. Usage:  .\Run-AllPoCs.ps1
$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$poCs = Get-ChildItem -Path $here -Filter 'PoC*.ps1' | Sort-Object Name
$defended = 0; $notDef = 0; $failed = 0
foreach ($p in $poCs) {
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor DarkGray
    Write-Host ("### {0}" -f $p.Name) -ForegroundColor Cyan
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p.FullName 2>&1 | Out-String
    Write-Host $out.TrimEnd()
    if ($out -match 'VERDICT:\s*DEFENDED') { $defended++ }
    elseif ($out -match 'VERDICT:') { $notDef++ }
    else { $failed++; Write-Host '  (no VERDICT line - script error?)' -ForegroundColor Yellow }
}
Write-Host ''
Write-Host ('=' * 70)
Write-Host ("SUMMARY: {0} DEFENDED / {1} NOT DEFENDED / {2} errored (of {3} PoCs)" -f $defended, $notDef, $failed, $poCs.Count)
