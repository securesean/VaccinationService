<#
.SYNOPSIS
    Stops and completely uninstalls VaccinationService, VaccinationNotifier, and all installed binaries.
.DESCRIPTION
    Run from an elevated (Administrator) PowerShell prompt. Removes the VaccinationNotifier
    autostart entry, stops and deletes the VaccinationService Windows Service, cleans up any
    orphaned decoy processes/binaries, and deletes all installed files from
    %ProgramFiles%\VaccinationService. Pass -RemoveData to also remove config, logs, dumps,
    and user suppression rules.
.EXAMPLE
    .\uninstall.ps1
.EXAMPLE
    .\uninstall.ps1 -RemoveData
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "VaccinationService"),

    [switch]$RemoveData,

    [switch]$RemoveRussianKeyboard
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run uninstall.ps1 from an elevated (Administrator) PowerShell prompt."
}

function Assert-SafeRemovableDirectory {
    param([string]$DirectoryPath)

    $full = ([IO.Path]::GetFullPath($DirectoryPath)).TrimEnd('\')
    $root = ([IO.Path]::GetPathRoot($full)).TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($full) -or $full.Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to delete root directory '$full'."
    }

    foreach ($protected in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:SystemRoot)) {
        if ($protected -and $full.Equals(([IO.Path]::GetFullPath($protected)).TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to delete protected system directory '$full'."
        }
    }
}

function Stop-ProcessesInDirectory {
    param([string]$DirectoryPath)

    if (-not (Test-Path $DirectoryPath)) {
        return
    }

    $normalized = ([IO.Path]::GetFullPath($DirectoryPath)).TrimEnd('\') + '\'
    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and $_.ExecutablePath -and
        $_.ExecutablePath.StartsWith($normalized, [StringComparison]::OrdinalIgnoreCase)
    }

    foreach ($p in $procs) {
        try {
            Write-Host "  Stopping process '$($p.Name)' (PID $($p.ProcessId))..."
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        }
        catch {
        }
    }
}

function Remove-DirectoryWithRetry {
    param(
        [string]$DirectoryPath,
        [int]$MaxAttempts = 10
    )

    if (-not (Test-Path $DirectoryPath)) {
        return $true
    }

    Assert-SafeRemovableDirectory -DirectoryPath $DirectoryPath

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            # Clear ReadOnly attributes on files so Remove-Item does not fail
            Get-ChildItem -Path $DirectoryPath -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not $_.PSIsContainer -and ($_.Attributes -band [IO.FileAttributes]::ReadOnly)) {
                    $_.Attributes = $_.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly)
                }
            }

            Remove-Item -Path $DirectoryPath -Recurse -Force -ErrorAction Stop
        }
        catch {
            if ($attempt -lt $MaxAttempts) {
                Start-Sleep -Milliseconds 400
            }
        }

        if (-not (Test-Path $DirectoryPath)) {
            return $true
        }
    }

    return (-not (Test-Path $DirectoryPath))
}

$normalizedInstall = ([IO.Path]::GetFullPath($InstallDir)).TrimEnd('\')
Assert-SafeRemovableDirectory -DirectoryPath $normalizedInstall

Write-Host "=== Uninstalling VaccinationService ===" -ForegroundColor Cyan

# 1. Remove VaccinationNotifier autostart entry
$notifierExe = Join-Path $normalizedInstall "VaccinationNotifier.exe"
if (Test-Path $notifierExe) {
    Write-Host "Removing VaccinationNotifier autostart entry..."
    try {
        & $notifierExe --uninstall-autostart
    }
    catch {
        Write-Warning "Could not remove VaccinationNotifier autostart entry: $($_.Exception.Message)"
    }
}

# 2. Stop VaccinationNotifier
Write-Host "Stopping VaccinationNotifier..."
Get-Process -Name "VaccinationNotifier" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 3. Stop and delete Windows Service
$svc = Get-Service -Name "VaccinationService" -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "Stopping VaccinationService..."
        Stop-Service -Name "VaccinationService" -Force -ErrorAction SilentlyContinue
        try {
            $svc.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
        }
        catch {
            Write-Warning "Timed out waiting for VaccinationService to stop cleanly; terminating remaining processes."
        }
    }

    Write-Host "Deleting Windows Service 'VaccinationService'..."
    sc.exe delete VaccinationService | Out-Null
    Start-Sleep -Seconds 1
}
else {
    Write-Host "Windows Service 'VaccinationService' is not installed."
}

# 4. Ensure no lingering processes remain locked in the install directory or decoy binaries directory
Stop-ProcessesInDirectory -DirectoryPath $normalizedInstall

$decoyBinDir = Join-Path $env:ProgramData "VaccinationService\Binaries"
if (Test-Path $decoyBinDir) {
    Stop-ProcessesInDirectory -DirectoryPath $decoyBinDir
    Write-Host "Cleaning up decoy binaries in '$decoyBinDir'..."
    Remove-DirectoryWithRetry -DirectoryPath $decoyBinDir | Out-Null
}

# 5. If the current shell working directory is inside $InstallDir, step out so the folder can be deleted
$cwd = ([IO.Path]::GetFullPath((Get-Location).Path)).TrimEnd('\')
if ($cwd.Equals($normalizedInstall, [StringComparison]::OrdinalIgnoreCase) -or
    $cwd.StartsWith($normalizedInstall + '\', [StringComparison]::OrdinalIgnoreCase)) {
    Set-Location -Path $env:TEMP
}

# 6. Delete all installed binaries and the installation directory
if (Test-Path $normalizedInstall) {
    Write-Host "Removing installed binaries from '$normalizedInstall'..."
    $removed = Remove-DirectoryWithRetry -DirectoryPath $normalizedInstall
    if (-not $removed) {
        $remaining = Get-ChildItem -Path $normalizedInstall -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
        throw "Failed to delete all files from '$normalizedInstall'. Remaining item(s): $($remaining -join ', ')"
    }
    Write-Host "  Deleted '$normalizedInstall'."
}
else {
    Write-Host "Install directory '$normalizedInstall' does not exist (already clean)."
}

# 7. Optionally remove configuration, logs, dumps, and user settings
if ($RemoveData) {
    $dataDir = Join-Path $env:ProgramData "VaccinationService"
    if (Test-Path $dataDir) {
        Write-Host "Removing service data '$dataDir'..."
        if (-not (Remove-DirectoryWithRetry -DirectoryPath $dataDir)) {
            Write-Warning "Some files in '$dataDir' could not be removed."
        }
    }

    $userDataDir = Join-Path $env:LOCALAPPDATA "VaccinationService"
    if (Test-Path $userDataDir) {
        Write-Host "Removing user settings '$userDataDir'..."
        if (-not (Remove-DirectoryWithRetry -DirectoryPath $userDataDir)) {
            Write-Warning "Some files in '$userDataDir' could not be removed."
        }
    }
}

# 8. Optionally remove Russian (ru-RU) keyboard layout if requested
if ($RemoveRussianKeyboard) {
    try {
        $langList = Get-WinUserLanguageList
        $remaining = @($langList | Where-Object { $_.LanguageTag -ine "ru-RU" })
        if ($remaining.Count -gt 0 -and $remaining.Count -lt $langList.Count) {
            Write-Host "Removing Russian (ru-RU) keyboard layout..."
            Set-WinUserLanguageList -LanguageList $remaining -Force
        }
    }
    catch {
        Write-Warning "Could not remove Russian (ru-RU) keyboard layout: $($_.Exception.Message)"
    }
}

Write-Host "`nVaccinationService successfully uninstalled." -ForegroundColor Green
