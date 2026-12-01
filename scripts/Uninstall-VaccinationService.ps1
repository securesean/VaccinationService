<#
.SYNOPSIS
    Stops and removes VaccinationService, VaccinationNotifier, and all installed binaries.
.DESCRIPTION
    Wrapper around the root uninstall.ps1 script so existing references to
    scripts\Uninstall-VaccinationService.ps1 continue to work seamlessly.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "VaccinationService"),
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

$rootUninstall = Join-Path (Split-Path -Parent $PSScriptRoot) "uninstall.ps1"
if (-not (Test-Path $rootUninstall)) {
    throw "Could not find '$rootUninstall'."
}

& $rootUninstall -InstallDir $InstallDir -RemoveData:$RemoveData
