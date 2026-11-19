<#
.SYNOPSIS
    Opt-in helper to manage a CIS/Russian keyboard layout "vaccine" on Windows.
.DESCRIPTION
    Many ransomware and stealer families call Win32 GetKeyboardLayoutList() and self-terminate
    if a CIS keyboard layout (Russian 0x0419, Ukrainian 0x0422, Belarusian 0x0423, Kazakh 0x043F)
    is installed. Because adding a keyboard layout visibly adds an indicator to the Windows
    taskbar language switcher, VaccinationService never modifies layouts automatically; use this
    opt-in script if you want to enable, test, or remove it.
.EXAMPLE
    .\Manage-CisKeyboardVaccine.ps1 -Status
    .\Manage-CisKeyboardVaccine.ps1 -Enable -LanguageTag ru-RU
    .\Manage-CisKeyboardVaccine.ps1 -Disable -LanguageTag ru-RU
#>
[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Enable,
    [switch]$Disable,

    [ValidateSet("ru-RU", "uk-UA", "be-BY", "kk-KZ")]
    [string]$LanguageTag = "ru-RU"
)

$ErrorActionPreference = "Stop"

# Win32 GetKeyboardLayoutList check (mirrors the exact API check commonly used in the wild)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class KeyboardLayoutProbe
{
    [DllImport("user32.dll")]
    private static extern int GetKeyboardLayoutList(int nBuff, [Out] IntPtr[] lpList);

    public static ushort[] GetInstalledPrimaryLangIds()
    {
        int count = GetKeyboardLayoutList(0, null);
        if (count <= 0) return new ushort[0];
        var list = new IntPtr[count];
        GetKeyboardLayoutList(count, list);
        var ids = new ushort[count];
        for (int i = 0; i < count; i++)
        {
            ids[i] = (ushort)((long)list[i] & 0xFFFF);
        }
        return ids;
    }
}
"@ -ErrorAction SilentlyContinue

$cisLangIds = @{
    0x0419 = "Russian (ru-RU)"
    0x0422 = "Ukrainian (uk-UA)"
    0x0423 = "Belarusian (be-BY)"
    0x043F = "Kazakh (kk-KZ)"
}

function Show-LayoutStatus {
    $ids = [KeyboardLayoutProbe]::GetInstalledPrimaryLangIds()
    Write-Host "Installed keyboard layout LANGIDs (via Win32 GetKeyboardLayoutList):"
    $matched = @()
    foreach ($id in $ids) {
        $hex = "0x{0:X4}" -f $id
        if ($cisLangIds.ContainsKey([int]$id)) {
            Write-Host "  - $hex  [$($cisLangIds[[int]$id])]  <-- CIS vaccine active" -ForegroundColor Green
            $matched += $cisLangIds[[int]$id]
        } else {
            Write-Host "  - $hex"
        }
    }
    if ($matched.Count -eq 0) {
        Write-Host "No CIS keyboard layout detected. Run with -Enable to add $LanguageTag." -ForegroundColor Yellow
    }
}

if ($Enable) {
    $list = Get-WinUserLanguageList
    if ($list | Where-Object { $_.LanguageTag -ieq $LanguageTag }) {
        Write-Host "Language '$LanguageTag' is already present in your user language list."
    } else {
        Write-Host "Adding '$LanguageTag' to user language list (preserving your primary language first)..."
        $list.Add($LanguageTag)
        Set-WinUserLanguageList -LanguageList $list -Force
        Write-Host "Added '$LanguageTag'. You may need to sign out/in for all processes to see the updated list."
    }
    Show-LayoutStatus
}
elseif ($Disable) {
    $list = Get-WinUserLanguageList
    $remaining = $list | Where-Object { $_.LanguageTag -ine $LanguageTag }
    if ($remaining.Count -eq $list.Count) {
        Write-Host "Language '$LanguageTag' was not found in your user language list."
    } elseif ($remaining.Count -eq 0) {
        throw "Refusing to remove the only remaining language in your profile."
    } else {
        Write-Host "Removing '$LanguageTag' from user language list..."
        Set-WinUserLanguageList -LanguageList $remaining -Force
        Write-Host "Removed '$LanguageTag'."
    }
    Show-LayoutStatus
}
else {
    Show-LayoutStatus
}
