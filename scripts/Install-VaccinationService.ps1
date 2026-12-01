<#
.SYNOPSIS
    Installs VaccinationService as a Windows Service, ensures Sysmon is installed for
    accurate killer/tamper PID attribution, and registers VaccinationNotifier for the current user.
.DESCRIPTION
    Run from an elevated (Administrator) PowerShell prompt after building the solution.
    If Sysinternals Sysmon is not already installed, downloads Sysmon64 from Sysinternals
    and installs it with the lightweight scripts\sysmon-vaccination-config.xml policy.
#>
[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [string]$InstallDir = (Join-Path $env:ProgramFiles "VaccinationService"),

    [switch]$SkipNotifierAutostart,

    [switch]$SkipSysmonInstall,

    [switch]$UpdateSysmonConfig,

    [switch]$SkipRussianKeyboard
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
$sysmonConfigSrc = Join-Path $PSScriptRoot "sysmon-vaccination-config.xml"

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
    (Join-Path $chupacabraBin "Chupacabra.exe.config"),
    $sysmonConfigSrc
)

foreach ($file in $filesToCopy) {
    if (Test-Path $file) {
        Copy-Item -Path $file -Destination $InstallDir -Force
    }
}

# Ensure Sysmon is installed for accurate ProcessAccess / FileCreate / FileDelete PID attribution
$sysmonConfigDst = Join-Path $InstallDir "sysmon-vaccination-config.xml"
if (-not $SkipSysmonInstall) {
    $sysmonSvc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $sysmonSvc) {
        Write-Host "Sysmon is not installed. Downloading Sysinternals Sysmon64 for killer/tamper PID attribution..."
        $tempDir = Join-Path $env:TEMP ("VaccinationSysmon_" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
        try {
            $zipPath = Join-Path $tempDir "Sysmon.zip"
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zipPath -UseBasicParsing
            Expand-Archive -Path $zipPath -DestinationPath $tempDir -Force

            $sysmonExe = Join-Path $tempDir "Sysmon64.exe"
            if (-not (Test-Path $sysmonExe)) {
                $sysmonExe = Join-Path $tempDir "Sysmon.exe"
            }

            if (Test-Path $sysmonExe) {
                $installedSysmonExe = Join-Path $InstallDir (Split-Path -Leaf $sysmonExe)
                Copy-Item -Path $sysmonExe -Destination $installedSysmonExe -Force
                Write-Host "Installing Sysmon with lightweight VaccinationService config..."
                & $installedSysmonExe -accepteula -i $sysmonConfigDst
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "Sysmon installed and running."
                } else {
                    Write-Warning "Sysmon installer exited with code $LASTEXITCODE. Service will still run."
                }
            }
        }
        catch {
            Write-Warning "Could not automatically download/install Sysmon ($($_.Exception.Message)). You can install it later with: Sysmon64.exe -accepteula -i `"$sysmonConfigDst`""
        }
        finally {
            Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    elseif ($UpdateSysmonConfig) {
        $sysmonCmd = Get-Command Sysmon64.exe, Sysmon.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $sysmonCmd -and (Test-Path (Join-Path $InstallDir "Sysmon64.exe"))) {
            $sysmonCmd = Join-Path $InstallDir "Sysmon64.exe"
        }
        if ($sysmonCmd) {
            Write-Host "Updating existing Sysmon configuration with '$sysmonConfigDst'..."
            & $sysmonCmd -c $sysmonConfigDst
        }
    }
    else {
        Write-Host "Existing Sysmon service '$($sysmonSvc.Name)' detected (leaving your existing Sysmon config intact)."
        Write-Host "  Tip: Ensure your Sysmon config logs ProcessAccess (Event ID 10) for '\VaccinationService\Binaries\'"
        Write-Host "       or re-run with -UpdateSysmonConfig to apply '$sysmonConfigDst'."
    }
}

# Enable Russian (ru-RU) keyboard layout vaccine (preserves existing primary input language)
if (-not $SkipRussianKeyboard) {
    Write-Host "Ensuring Russian (ru-RU) keyboard layout vaccine is enabled..."
    try {
        $langList = Get-WinUserLanguageList
        if ($langList | Where-Object { $_.LanguageTag -ieq "ru-RU" }) {
            Write-Host "  Russian (ru-RU) keyboard layout is already enabled."
        }
        else {
            $langList.Add("ru-RU")
            Set-WinUserLanguageList -LanguageList $langList -Force
            Write-Host "  Added Russian (ru-RU) keyboard layout (primary input language preserved)."
        }
    }
    catch {
        Write-Warning "Could not automatically enable Russian (ru-RU) keyboard layout ($($_.Exception.Message))."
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
Write-Host "  Dumps:   C:\ProgramData\VaccinationService\Dumps"
Write-Host "  Test it: `"$InstallDir\Chupacabra.exe`" --list"
