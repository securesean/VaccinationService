<#
.SYNOPSIS
    Installs VaccinationService, VaccinationNotifier, and Chupacabra from a portable 'bin' folder.
.DESCRIPTION
    Run from an elevated (Administrator) PowerShell prompt inside the portable 'bin' folder
    (or from the repository root after running .\compile.ps1). Copies all binaries and
    dependencies into %ProgramFiles%\VaccinationService, configures and starts the Windows
    Service, optionally installs Sysmon with the lightweight policy, and starts the tray notifier.
.EXAMPLE
    .\install.ps1
.EXAMPLE
    .\install.ps1 -SkipSysmonInstall
.EXAMPLE
    .\install.ps1 -InstallDir "C:\Program Files\VaccinationService" -UpdateSysmonConfig
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "VaccinationService"),

    [switch]$SkipNotifierAutostart,

    [switch]$SkipSysmonInstall,

    [switch]$UpdateSysmonConfig,

    [switch]$SkipRussianKeyboard,

    [switch]$NoStart
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run install.ps1 from an elevated (Administrator) PowerShell prompt."
}

# Locate source binaries (portable 'bin' folder alongside this script, or .\bin if run from repo root)
$sourceDir = $PSScriptRoot
if (-not (Test-Path (Join-Path $sourceDir "VaccinationService.exe"))) {
    $repoBin = Join-Path $PSScriptRoot "bin"
    if (Test-Path (Join-Path $repoBin "VaccinationService.exe")) {
        $sourceDir = $repoBin
    }
    else {
        throw "Could not find VaccinationService.exe in '$PSScriptRoot' or '$repoBin'. Run .\compile.ps1 first or copy the entire 'bin' folder to this host."
    }
}

foreach ($required in @("VaccinationService.exe", "VaccinationCommon.dll", "GoatExe.exe")) {
    if (-not (Test-Path (Join-Path $sourceDir $required))) {
        throw "Required file '$required' is missing from '$sourceDir'."
    }
}

function Stop-ProcessesInDirectory {
    param([string]$DirectoryPath)

    if (-not (Test-Path $DirectoryPath)) {
        return
    }

    $normalized = ([IO.Path]::GetFullPath($DirectoryPath)).TrimEnd('\') + '\'
    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ExecutablePath -and $_.ExecutablePath.StartsWith($normalized, [StringComparison]::OrdinalIgnoreCase)
    }

    foreach ($p in $procs) {
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        }
        catch {
        }
    }
}

$defaultInstallDir = Join-Path $env:ProgramFiles "VaccinationService"
$normalizedSource = ([IO.Path]::GetFullPath($sourceDir)).TrimEnd('\')
$normalizedInstall = ([IO.Path]::GetFullPath($InstallDir)).TrimEnd('\')

Write-Host "=== Installing VaccinationService ===" -ForegroundColor Cyan
Write-Host "  Source:      $normalizedSource"
Write-Host "  Destination: $normalizedInstall"

# Stop existing service and tray notifier before copying files
$existing = Get-Service -Name "VaccinationService" -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "Stopping existing VaccinationService..."
        Stop-Service -Name "VaccinationService" -Force -ErrorAction SilentlyContinue
        try {
            $existing.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
        }
        catch {
        }
    }
}

Get-Process -Name "VaccinationNotifier" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Stop-ProcessesInDirectory -DirectoryPath $normalizedInstall
Start-Sleep -Milliseconds 500

# Copy binaries and local dependencies to the installation directory
New-Item -ItemType Directory -Path $normalizedInstall -Force | Out-Null

$filesToDeploy = @(
    "VaccinationService.exe",
    "VaccinationService.exe.config",
    "VaccinationCommon.dll",
    "GoatExe.exe",
    "VaccinationNotifier.exe",
    "VaccinationNotifier.exe.config",
    "Chupacabra.exe",
    "Chupacabra.exe.config",
    "sysmon-vaccination-config.xml",
    "Manage-CisKeyboardVaccine.ps1",
    "uninstall.ps1",
    "vaccines.json"
)

if (-not $normalizedSource.Equals($normalizedInstall, [StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "Copying binaries and dependencies to '$normalizedInstall'..."
    $copiedCount = 0
    foreach ($fileName in $filesToDeploy) {
        $srcPath = Join-Path $normalizedSource $fileName
        if (Test-Path $srcPath) {
            Copy-Item -Path $srcPath -Destination (Join-Path $normalizedInstall $fileName) -Force
            $copiedCount++
        }
    }
    Write-Host "  Copied $copiedCount file(s)."
}

# Ensure Sysmon is installed for accurate ProcessAccess / FileCreate / FileDelete PID attribution
$sysmonConfigDst = Join-Path $normalizedInstall "sysmon-vaccination-config.xml"
if (-not $SkipSysmonInstall -and (Test-Path $sysmonConfigDst)) {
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
                $installedSysmonExe = Join-Path $normalizedInstall (Split-Path -Leaf $sysmonExe)
                Copy-Item -Path $sysmonExe -Destination $installedSysmonExe -Force
                Write-Host "Installing Sysmon with lightweight VaccinationService config..."
                & $installedSysmonExe -accepteula -i $sysmonConfigDst
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "Sysmon installed and running."
                }
                else {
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
        if (-not $sysmonCmd -and (Test-Path (Join-Path $normalizedInstall "Sysmon64.exe"))) {
            $sysmonCmd = Join-Path $normalizedInstall "Sysmon64.exe"
        }
        if ($sysmonCmd) {
            Write-Host "Updating existing Sysmon configuration with '$sysmonConfigDst'..."
            & $sysmonCmd -c $sysmonConfigDst
        }
    }
    else {
        Write-Host "Existing Sysmon service '$($sysmonSvc.Name)' detected (leaving your existing Sysmon config intact)."
        Write-Host "  Tip: Re-run with -UpdateSysmonConfig to apply '$sysmonConfigDst'."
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
        Write-Warning "Could not automatically enable Russian (ru-RU) keyboard layout ($($_.Exception.Message)). You can enable it manually via Manage-CisKeyboardVaccine.ps1 -Enable."
    }
}

# Register/configure the Windows Service pointing to the installed executable
$serviceExe = Join-Path $normalizedInstall "VaccinationService.exe"
if ($normalizedInstall.Equals(([IO.Path]::GetFullPath($defaultInstallDir)).TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "Registering Windows Service via VaccinationService.exe -Install..."
    $installArgs = @("-Install")
    if ($SkipRussianKeyboard) {
        $installArgs += "-SkipRussianKeyboard"
    }
    & $serviceExe @installArgs
    if ($LASTEXITCODE -ne 0) {
        throw "VaccinationService.exe -Install failed with exit code $LASTEXITCODE."
    }
}
else {
    Write-Host "Registering Windows Service 'VaccinationService' for custom install path..."
    $svcExists = Get-Service -Name "VaccinationService" -ErrorAction SilentlyContinue
    if ($svcExists) {
        sc.exe config VaccinationService binPath= "`"$serviceExe`"" start= auto DisplayName= "Vaccination Service" | Out-Null
    }
    else {
        sc.exe create VaccinationService binPath= "`"$serviceExe`"" start= auto DisplayName= "Vaccination Service" | Out-Null
    }
    sc.exe description VaccinationService "Deploys and monitors decoy analysis processes and sandbox artifacts to deter malware execution and alert on tampering." | Out-Null
    sc.exe failure VaccinationService reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
}

if (-not $NoStart) {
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
    $notifierExe = Join-Path $normalizedInstall "VaccinationNotifier.exe"
    if (Test-Path $notifierExe) {
        if (-not $SkipNotifierAutostart) {
            Write-Host "Enabling VaccinationNotifier autostart for current user..."
            & $notifierExe --install-autostart
        }
        Write-Host "Launching VaccinationNotifier in user tray..."
        Start-Process -FilePath $notifierExe
    }
}

Write-Host "`nVaccinationService installation complete!" -ForegroundColor Green
Write-Host "  Installed: $normalizedInstall"
Write-Host "  Config:    $(Join-Path $env:ProgramData 'VaccinationService\vaccines.json')"
Write-Host "  Logs:      $(Join-Path $env:ProgramData 'VaccinationService\Logs')"
Write-Host "  Dumps:     $(Join-Path $env:ProgramData 'VaccinationService\Dumps')"
Write-Host "  Test it:   `"$normalizedInstall\Chupacabra.exe`" --list"
Write-Host "  Uninstall: `"$normalizedInstall\uninstall.ps1`""
