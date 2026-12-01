<#
.SYNOPSIS
    Builds VaccinationService.sln and creates a portable deployment bundle in the root 'bin' folder.
.DESCRIPTION
    Locates MSBuild, compiles all projects in VaccinationService.sln, and stages the runtime
    binaries, dependencies, Sysmon config, install.ps1, and uninstall.ps1 into .\bin so the
    folder can be copied directly to any target Windows host for installation.
.EXAMPLE
    .\compile.ps1
.EXAMPLE
    .\compile.ps1 -Configuration Release -Clean -RunTests
#>
[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [string]$OutputDir = "",

    [switch]$Clean,

    [switch]$RunTests
)

$ErrorActionPreference = "Stop"

function Find-MsBuild {
    $cmd = Get-Command msbuild.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) {
        return $cmd.Source
    }

    $vswherePaths = @(
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"),
        (Join-Path $env:ProgramFiles "Microsoft Visual Studio\Installer\vswhere.exe")
    )

    foreach ($vswhere in $vswherePaths) {
        if (Test-Path $vswhere) {
            $found = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" 2>$null | Select-Object -First 1
            if ($found -and (Test-Path $found)) {
                return $found
            }

            $foundPre = & $vswhere -latest -prerelease -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" 2>$null | Select-Object -First 1
            if ($foundPre -and (Test-Path $foundPre)) {
                return $foundPre
            }
        }
    }

    $fallbackCandidates = @(
        "C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
    )

    foreach ($candidate in $fallbackCandidates) {
        if (Test-Path $candidate) {
            return $candidate
        }
    }

    throw "Could not locate MSBuild.exe. Install Visual Studio or Visual Studio Build Tools with the .NET Framework 4.8 targeting pack."
}

$repoRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "bin"
}
$solutionPath = Join-Path $repoRoot "VaccinationService.sln"

if (-not (Test-Path $solutionPath)) {
    throw "Solution file not found at '$solutionPath'."
}

$msbuild = Find-MsBuild
$target = if ($Clean) { "Rebuild" } else { "Build" }

Write-Host "=== Compiling VaccinationService ($Configuration) ===" -ForegroundColor Cyan
Write-Host "  MSBuild:  $msbuild"
Write-Host "  Solution: $solutionPath"
Write-Host "  Target:   $target"

& $msbuild $solutionPath "/t:$target" "/p:Configuration=$Configuration" "/v:minimal"
if ($LASTEXITCODE -ne 0) {
    throw "MSBuild failed with exit code $LASTEXITCODE."
}

if ($RunTests) {
    $testExe = Join-Path $repoRoot "VaccinationService.Tests\bin\$Configuration\VaccinationService.Tests.exe"
    if (-not (Test-Path $testExe)) {
        throw "Test runner not found at '$testExe'."
    }
    Write-Host "`n=== Running Automated Test Suite ===" -ForegroundColor Cyan
    & $testExe
    if ($LASTEXITCODE -ne 0) {
        throw "Automated test suite failed with exit code $LASTEXITCODE."
    }
}

$serviceBin = Join-Path $repoRoot "VaccinationService\bin\$Configuration"
$notifierBin = Join-Path $repoRoot "VaccinationNotifier\bin\$Configuration"
$chupacabraBin = Join-Path $repoRoot "Chupacabra\bin\$Configuration"
$goatBin = Join-Path $repoRoot "GoatExe\bin\$Configuration"

$requiredFiles = @(
    (Join-Path $serviceBin "VaccinationService.exe"),
    (Join-Path $serviceBin "VaccinationService.exe.config"),
    (Join-Path $serviceBin "VaccinationCommon.dll"),
    (Join-Path $goatBin "GoatExe.exe"),
    (Join-Path $notifierBin "VaccinationNotifier.exe"),
    (Join-Path $notifierBin "VaccinationNotifier.exe.config"),
    (Join-Path $chupacabraBin "Chupacabra.exe"),
    (Join-Path $chupacabraBin "Chupacabra.exe.config"),
    (Join-Path $repoRoot "scripts\sysmon-vaccination-config.xml"),
    (Join-Path $repoRoot "install.ps1"),
    (Join-Path $repoRoot "uninstall.ps1")
)

foreach ($file in $requiredFiles) {
    if (-not (Test-Path $file)) {
        throw "Expected build/deployment file was not found: '$file'"
    }
}

Write-Host "`n=== Staging Portable Deployment Bundle ===" -ForegroundColor Cyan
Write-Host "  Output directory: $OutputDir"

if (Test-Path $OutputDir) {
    Remove-Item -Path $OutputDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

foreach ($file in $requiredFiles) {
    Copy-Item -Path $file -Destination $OutputDir -Force
}

$staged = Get-ChildItem -Path $OutputDir -File | Sort-Object Name
Write-Host "`nStaged $($staged.Count) file(s) in '$OutputDir':" -ForegroundColor Green
foreach ($item in $staged) {
    $kb = [Math]::Round($item.Length / 1KB, 1)
    Write-Host ("  - {0,-34} {1,8} KB" -f $item.Name, $kb)
}

Write-Host "`nReady to deploy!" -ForegroundColor Green
Write-Host "  Copy the entire '$OutputDir' folder to any Windows 10/11 host and run (as Administrator):"
Write-Host "    .\install.ps1"
