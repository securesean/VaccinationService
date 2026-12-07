<#
.SYNOPSIS
    Builds VaccinationService.sln cleanly (stripping PDB paths and forensic build artifacts)
    and stages a portable release bundle in the root 'bin' folder.
.DESCRIPTION
    Locates MSBuild, performs a deterministic release build with DebugType=none, DebugSymbols=false,
    and PathMap remapping so no local PDB paths, source paths, usernames, or real build timestamps
    are embedded in the compiled PE binaries. Stages all runtime binaries, dependencies, Sysmon
    config, keyboard helper, install.ps1, and uninstall.ps1 into .\bin, audits every staged binary
    for forensic/debug leaks, and prints SHA-256 checksums for GitHub Releases.
.EXAMPLE
    .\compile.ps1
.EXAMPLE
    .\compile.ps1 -RunTests
.EXAMPLE
    .\compile.ps1 -Configuration Debug -IncludeDebugSymbols
#>
[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [string]$OutputDir = "",

    [switch]$Clean,

    [switch]$RunTests,

    [switch]$IncludeDebugSymbols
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

function Test-PeBinaryHygiene {
    param(
        [string]$BinaryPath,
        [string]$RepoRootPath
    )

    $findings = New-Object System.Collections.Generic.List[string]
    $bytes = [IO.File]::ReadAllBytes($BinaryPath)
    $ascii = [Text.Encoding]::ASCII.GetString($bytes)
    $utf16 = [Text.Encoding]::Unicode.GetString($bytes)

    # 1. Check PE Debug Directory for CodeView (Type 2 / RSDS) or PDB checksum entries
    if ($bytes.Length -gt 0x40 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A) {
        $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
        if ($peOffset -gt 0 -and ($peOffset + 0x98) -lt $bytes.Length) {
            $optMagic = [BitConverter]::ToUInt16($bytes, $peOffset + 24)
            # DataDirectory starts at +96 (PE32) or +112 (PE32+) from OptionalHeader; Debug dir is entry #6 (+48)
            $debugDirRvaOffset = if ($optMagic -eq 0x20B) { $peOffset + 24 + 112 + 48 } else { $peOffset + 24 + 96 + 48 }
            if (($debugDirRvaOffset + 8) -le $bytes.Length) {
                $debugRva = [BitConverter]::ToUInt32($bytes, $debugDirRvaOffset)
                $debugSize = [BitConverter]::ToUInt32($bytes, $debugDirRvaOffset + 4)
                if ($debugRva -ne 0 -and $debugSize -ne 0) {
                    # Verify no RSDS signature exists anywhere in the binary
                    if ($ascii.Contains("RSDS")) {
                        $findings.Add("Embedded CodeView RSDS debug record found")
                    }
                }
            }
        }
    }

    # 2. Check for any local .pdb path strings (ASCII or UTF-16LE), ignoring intentional decoy sentinel paths
    $knownDecoyPdbs = @("C:\Symbols\aagmmc.pdb")
    foreach ($m in [regex]::Matches($ascii, '[A-Za-z]:\\[ -~]+?\.pdb', [Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        if ($knownDecoyPdbs -notcontains $m.Value) {
            $findings.Add("Embedded ASCII PDB path: $($m.Value)")
        }
    }
    foreach ($m in [regex]::Matches($utf16, '[A-Za-z]:\\[ -~]+?\.pdb', [Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        if ($knownDecoyPdbs -notcontains $m.Value) {
            $findings.Add("Embedded UTF-16 PDB path: $($m.Value)")
        }
    }

    # 3. Check for local repo path leak
    $normRepo = $RepoRootPath.TrimEnd('\')
    if ($ascii.IndexOf($normRepo, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
        $utf16.IndexOf($normRepo, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $findings.Add("Embedded local repository path '$normRepo'")
    }

    # 4. Check for local user profile path leak (e.g. C:\Users\<username>)
    if ($env:USERPROFILE) {
        $userProf = $env:USERPROFILE.TrimEnd('\')
        if ($ascii.IndexOf($userProf, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $utf16.IndexOf($userProf, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $findings.Add("Embedded local user profile path '$userProf'")
        }
    }

    # 5. Check for machine hostname leak in path/debug context (if hostname >= 5 chars)
    if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 5) {
        if ($ascii.IndexOf("\\$($env:COMPUTERNAME)\\", [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $utf16.IndexOf("\\$($env:COMPUTERNAME)\\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $findings.Add("Embedded local hostname '$($env:COMPUTERNAME)'")
        }
    }

    return $findings
}

$repoRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "bin2"
}
$solutionPath = Join-Path $repoRoot "VaccinationService.sln"

if (-not (Test-Path $solutionPath)) {
    throw "Solution file not found at '$solutionPath'."
}

$stripArtifacts = (-not $IncludeDebugSymbols) -and ($Configuration -eq "Release")
$msbuild = Find-MsBuild
# Always Rebuild when stripping release artifacts so no stale PDB-bearing obj/bin files are reused
$target = if ($Clean -or $stripArtifacts) { "Rebuild" } else { "Build" }

$msbuildArgs = @(
    $solutionPath,
    "/t:$target",
    "/p:Configuration=$Configuration",
    "/v:minimal"
)

if ($stripArtifacts) {
    $msbuildArgs += @(
        "/p:DebugType=none",
        "/p:DebugSymbols=false",
        "/p:Deterministic=true",
        "/p:PathMap=$repoRoot=.",
        "/p:ProduceReferenceAssembly=false"
    )
}

Write-Host "=== Compiling VaccinationService ($Configuration) ===" -ForegroundColor Cyan
Write-Host "  MSBuild:        $msbuild"
Write-Host "  Solution:       $solutionPath"
Write-Host "  Target:         $target"
Write-Host "  Strip PDBs:     $stripArtifacts (DebugType=none, Deterministic=true, PathMap active)"

& $msbuild @msbuildArgs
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
    (Join-Path $repoRoot "scripts\Manage-CisKeyboardVaccine.ps1"),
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
    $destPath = Join-Path $OutputDir (Split-Path -Leaf $file)
    Copy-Item -Path $file -Destination $destPath -Force
    # Remove any Zone.Identifier alternate data streams
    Unblock-File -Path $destPath -ErrorAction SilentlyContinue
}

# Verify zero .pdb files and audit every staged PE binary for forensic / debug artifacts
if ($stripArtifacts) {
    Write-Host "`n=== Auditing Release Binaries for PDB / Forensic Artifacts ===" -ForegroundColor Cyan

    $strayPdbs = Get-ChildItem -Path $OutputDir -Filter "*.pdb" -Recurse -ErrorAction SilentlyContinue
    if ($strayPdbs) {
        throw "Found unexpected .pdb file(s) in '$OutputDir': $($strayPdbs.FullName -join ', ')"
    }

    $auditFailed = $false
    foreach ($binFile in (Get-ChildItem -Path (Join-Path $OutputDir "*") -Include *.exe, *.dll -File | Sort-Object Name)) {
        $issues = Test-PeBinaryHygiene -BinaryPath $binFile.FullName -RepoRootPath $repoRoot
        if ($issues.Count -gt 0) {
            Write-Host "  [FAIL] $($binFile.Name): $($issues -join '; ')" -ForegroundColor Red
            $auditFailed = $true
        }
        else {
            Write-Host "  [PASS] $($binFile.Name) — no PDB paths, RSDS records, or local path leaks" -ForegroundColor Green
        }
    }

    if ($auditFailed) {
        throw "Release binary hygiene audit failed. See errors above."
    }
}

$staged = Get-ChildItem -Path $OutputDir -File | Sort-Object Name
Write-Host "`nStaged $($staged.Count) file(s) in '$OutputDir':" -ForegroundColor Green
foreach ($item in $staged) {
    $kb = [Math]::Round($item.Length / 1KB, 1)
    Write-Host ("  - {0,-34} {1,8} KB" -f $item.Name, $kb)
}

Write-Host "`nSHA-256 Checksums (for GitHub Release notes):" -ForegroundColor Cyan
foreach ($item in $staged) {
    $hash = (Get-FileHash -Path $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host ("  {0}  {1}" -f $hash, $item.Name)
}

Write-Host "`nReady for GitHub Release / Deployment!" -ForegroundColor Green
Write-Host "  Zip or copy '$OutputDir' to any Windows 10/11 host and run (as Administrator):"
Write-Host "    .\install.ps1"
