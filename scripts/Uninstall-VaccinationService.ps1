<#
.SYNOPSIS
    Stops and removes VaccinationService and VaccinationNotifier.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "C:\Program Files\VaccinationService",
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run Uninstall-VaccinationService.ps1 from an elevated (Administrator) PowerShell prompt."
}

$notifierExe = Join-Path $InstallDir "VaccinationNotifier.exe"
if (Test-Path $notifierExe) {
    Write-Host "Removing VaccinationNotifier autostart entry..."
    & $notifierExe --uninstall-autostart
}

Write-Host "Stopping VaccinationNotifier..."
Get-Process -Name "VaccinationNotifier" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$svc = Get-Service -Name "VaccinationService" -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "Stopping VaccinationService..."
    Stop-Service -Name "VaccinationService" -Force -ErrorAction SilentlyContinue
    Write-Host "Deleting VaccinationService..."
    sc.exe delete VaccinationService | Out-Null
    Start-Sleep -Seconds 2
}

if (Test-Path $InstallDir) {
    Write-Host "Removing '$InstallDir'..."
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($RemoveData) {
    $dataDir = Join-Path $env:ProgramData "VaccinationService"
    if (Test-Path $dataDir) {
        Write-Host "Removing '$dataDir'..."
        Remove-Item -Path $dataDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "VaccinationService uninstalled."
