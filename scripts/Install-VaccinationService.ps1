<#
.SYNOPSIS
    Installs VaccinationService as a Windows Service and registers VaccinationNotifier for the current user.
.DESCRIPTION
    Run from an elevated (Administrator) PowerShell prompt after building the solution.
#>
[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [string]$InstallDir = "C:\Program Files\VaccinationService",

    [switch]$SkipNotifierAutostart
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run Install-VaccinationService.ps1 from an elevated (Administrator) PowerShell prompt."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$serviceBin = Join-Path $repoRoot "VaccinationService\bin\$Configuration"
$notifierBin = Join-Path $repoRoot "VaccinationNotifier\bin\$Configuration"
$chupacabraBin = Join-Path $repoRoot "Chupacabra\bin\$Configuration"

if (-not (Test-Path (Join-Path $serviceBin "VaccinationService.exe"))) {
    throw "Build outputs not found in '$serviceBin'. Build VaccinationService.sln ($Configuration) first."
}

# Stop existing service/notifier if present
$existing = Get-Service -Name "VaccinationService" -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Stopping existing VaccinationService..."
    Stop-Service -Name "VaccinationService" -Force -ErrorAction SilentlyContinue
    sc.exe delete VaccinationService | Out-Null
    Start-Sleep -Seconds 2
}

Get-Process -Name "VaccinationNotifier" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# Copy binaries to hardened install directory
Write-Host "Deploying binaries to '$InstallDir'..."
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

$filesToCopy = @(
    (Join-Path $serviceBin "VaccinationService.exe"),
    (Join-Path $serviceBin "VaccinationService.exe.config"),
    (Join-Path $serviceBin "VaccinationCommon.dll"),
    (Join-Path $serviceBin "GoatExe.exe"),
    (Join-Path $notifierBin "VaccinationNotifier.exe"),
    (Join-Path $notifierBin "VaccinationNotifier.exe.config"),
    (Join-Path $chupacabraBin "Chupacabra.exe"),
    (Join-Path $chupacabraBin "Chupacabra.exe.config")
)

foreach ($file in $filesToCopy) {
    if (Test-Path $file) {
        Copy-Item -Path $file -Destination $InstallDir -Force
    }
}

# Create and configure Windows Service
$serviceExe = Join-Path $InstallDir "VaccinationService.exe"
Write-Host "Creating Windows Service 'VaccinationService'..."
sc.exe create VaccinationService binPath= "`"$serviceExe`"" start= auto DisplayName= "Vaccination Service" | Out-Null
sc.exe description VaccinationService "Deploys and monitors decoy analysis processes and sandbox artifacts to deter malware execution and alert on tampering." | Out-Null
sc.exe failure VaccinationService reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

Write-Host "Starting VaccinationService..."
try {
    Start-Service -Name "VaccinationService"
}
catch {
    Write-Warning "Failed to start VaccinationService. Recent service log entries:"
    $todayLog = Join-Path $env:ProgramData ("VaccinationService\Logs\ServiceLog_{0:yyyy-MM-dd}.txt" -f (Get-Date))
    if (Test-Path $todayLog) {
        Get-Content $todayLog -Tail 30 | ForEach-Object { Write-Host "  $_" }
    }
    throw
}

# Configure and launch user-land Toast Notifier
$notifierExe = Join-Path $InstallDir "VaccinationNotifier.exe"
if (Test-Path $notifierExe) {
    if (-not $SkipNotifierAutostart) {
        Write-Host "Enabling VaccinationNotifier autostart for current user..."
        & $notifierExe --install-autostart
    }
    Write-Host "Launching VaccinationNotifier in user tray..."
    Start-Process -FilePath $notifierExe
}

Write-Host "`nVaccinationService installed and running!"
Write-Host "  Config:  C:\ProgramData\VaccinationService\vaccines.json"
Write-Host "  Logs:    C:\ProgramData\VaccinationService\Logs"
Write-Host "  Test it: `"$InstallDir\Chupacabra.exe`" --list"
