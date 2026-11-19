# VaccinationService

**VaccinationService** is a lightweight, unobtrusive Windows defense-in-depth and canary alerting tool inspired by malware anti-analysis and anti-sandbox evasion techniques.

Many malware families check for reverse-engineering, network-sniffing, or sandbox artifacts (such as `Wireshark.exe`, `ollydbg.exe`, `x64dbg.exe`, `Procmon.exe`, `ProcessHacker.exe`, `Fiddler.exe`, `ida64.exe`, or sentinel files like `C:\INTERNAL\__empty`) and immediately self-terminate—or attempt to kill those tools—before deploying their payload. **VaccinationService** leverages this behavior in two ways:

1. **Deterrence ("Vaccination")**: Deploys lightweight, invisible decoy ("goat") processes that impersonate common analysis tools down to their **executable filename**, **PE file version metadata** (`FileDescription`, `ProductName`, `CompanyName`, `FileVersion`, `OriginalFilename`, etc.), **Win32 Window Title**, and **Win32 Window Class Name**, alongside optional sandbox-indicator decoy files.
2. **Canary Alerting**: Monitors every decoy process, decoy file, and the service itself in real time. If anything kills a decoy process, tampers with a decoy file, or unexpectedly terminates the service, the companion user-land **VaccinationNotifier** immediately raises a native **Windows Toast Notification**, while the service logs the incident (with best-effort killer lookup via Sysmon Event ID 10) and automatically respawns the decoy.

> **Disclaimer**: VaccinationService is a **pseudo-prevention / early-warning canary layer**, not a replacement for antivirus, EDR, patching, or least-privilege security practices.

---

## Architecture

```text
+-------------------------------------------------------------------+
|  Session 0 (LocalSystem)                                          |
|                                                                   |
|  VaccinationService.exe                                           |
|   ├── Reads vaccines.json                                         |
|   ├── Copies GoatExe.exe -> %ProgramData%\VaccinationService\     |
|   │   Binaries\<Target>.exe (ACL-hardened, symlink-checked)       |
|   ├── Stamps Win32 RT_VERSION PE metadata (VersionResourceWriter) |
|   ├── Launches goats in active user session via CreateProcessAsUser|
|   ├── Monitors Process.Exited + Health Timer + FileSystemWatchers |
|   ├── Queries Sysmon Event ID 10 (optional) for suspected killer  |
|   └── Broadcasts JSON alerts over \\.\pipe\VaccinationServicePipe |
+------------------------------+------------------------------------+
                               |
              Named Pipe IPC   |  (PipeSecurity: SYSTEM/Admins RW,
              (JSON lines)     |   AuthenticatedUsers RW)
                               v
+-------------------------------------------------------------------+
|  Session 1+ (Interactive User Desktop)                            |
|                                                                   |
|  VaccinationNotifier.exe (System Tray)                            |
|   ├── Connects to \\.\pipe\VaccinationServicePipe (auto-reconnect)|
|   ├── Registers HKCU AppUserModelId (no admin required)           |
|   ├── Pops native Windows 10/11 Toast Notifications for:          |
|   │    • GoatKilled (process killed unexpectedly)                 |
|   │    • DecoyFileTampered (decoy file modified/deleted)          |
|   │    • Unexpected service disconnect (without ServiceStopping)  |
|   └── Tray menu: status, test toast, logs, config, autostart      |
|                                                                   |
|  Decoy Processes (Wireshark.exe, ollydbg.exe, Procmon.exe, ...)   |
|   ├── Self-contained GoatExe copies (zero non-system DLLs)        |
|   ├── Stamped PE FileVersionInfo visible to Explorer & Win32 APIs |
|   ├── Stealth top-level Win32 window (exact Class + Title)        |
|   │    • WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED (0%) |
|   │    • Off-screen (-32000,-32000), invisible, no Taskbar/AltTab |
|   └── Scrubs VAC_* env vars on startup; 0% idle CPU message loop  |
+-------------------------------------------------------------------+
```

### Solution Projects

| Project | Type | Purpose |
| :--- | :--- | :--- |
| **VaccinationCommon** | Class Library (`.NET 4.8`) | Shared config (`VaccineConfig`), IPC DTOs (`NotificationEvent`), symlink/ACL `SecurityHelpers`, and pure-C# Win32 `RT_VERSION` PE metadata stamper (`VersionResourceWriter`). |
| **GoatExe** | WinExe (`.NET 4.8`) | Self-contained, zero-dependency decoy binary. Creates an invisible, off-screen Win32 window with the exact impersonated Window Class and Window Title passed via environment variables, then scrubs those env vars. |
| **VaccinationService** | Windows Service / Console (`.NET 4.8`) | Orchestrates decoy deployment, PE version stamping, user-session process launching, real-time exit detection, auto-respawn with backoff, decoy file watching, and Named Pipe alert broadcasting. |
| **VaccinationNotifier** | WinForms Tray App (`.NET 4.8`) | Lightweight user-land companion that connects to `VaccinationService` over Named Pipes and displays native Windows 10/11 Toast Notifications. |
| **Chupacabra** | Console App (`.NET 4.8`) | Test harness that inspects running decoys (verifying Window Title, Window Class, and PE metadata) and simulates malware terminating them. |
| **VaccinationService.Tests** | Console Test Runner (`.NET 4.8`) | Automated unit and end-to-end integration test suite. |

---

## Features

- **Deep Process Impersonation**:
  - **Executable Name**: Each decoy runs as its configured executable name (e.g., `Wireshark.exe`, `ollydbg.exe`, `x64dbg.exe`, `Procmon.exe`, `ProcessHacker.exe`, `Fiddler.exe`, `dumpcap.exe`, `ida64.exe`).
  - **PE File Metadata (`RT_VERSION`)**: When `GoatExe.exe` is copied, `VersionResourceWriter` uses Win32 `BeginUpdateResourceW` / `UpdateResourceW` / `EndUpdateResourceW` to stamp a standards-compliant `VS_VERSIONINFO` resource (`CompanyName`, `FileDescription`, `ProductName`, `FileVersion`, `ProductVersion`, `OriginalFilename`, `InternalName`, `LegalCopyright`). Both Windows Explorer Details and `GetFileVersionInfo` / `FileVersionInfo` return the impersonated metadata.
  - **Window Title & Window Class**: Passed cleanly via environment variables (`VAC_WINDOW_TITLE`, `VAC_WINDOW_CLASS`) rather than command-line flags—keeping process command lines clean—and immediately scrubbed from the decoy's environment block after startup. `GoatExe` registers the target Win32 window class and runs a real message pump so `FindWindow`, `EnumWindows`, `GetWindowText`, `GetClassName`, and `IsWindowVisible` all respond accurately at 0% idle CPU without appearing in the taskbar, Alt+Tab, or stealing focus.
  - **Session 0 -> User Session Launching**: When installed as a `LocalSystem` service, decoys are launched into the active interactive user session via `WTSQueryUserToken` + `CreateProcessAsUserW` (and automatically migrated upon logon via `OnSessionChange`). This ensures user-land malware actually sees the decoy windows *and* has permission to attempt terminating them—triggering canary alerts!
- **Real-Time Kill & Tamper Alerting**:
  - Hooks `Process.Exited` (backed by a periodic health timer) for immediate kill detection.
  - Watches configured sandbox-indicator decoy files (e.g., `C:\INTERNAL\__empty`, `C:\a\b\c\d.txt`) for unexpected modification or deletion.
  - Detects unexpected `VaccinationService` termination/disconnect (distinguishing graceful `ServiceStopping` shutdown from crashes or forced kills).
  - Native Windows 10/11 Toast Notifications via WinRT `ToastNotificationManager` with automatic `HKCU` AppUserModelID registration (zero NuGet dependencies, no MSIX packaging required) and tray balloon-tip fallback.
  - Rate-limited alerts and capped exponential backoff on auto-respawn so kill loops cannot cause fork bombs or toast storms.
- **Security Hardening**:
  - Rejects symlinks, junctions, and mount points (`FileAttributes.ReparsePoint`) across ancestor directories and target paths to prevent local privilege escalation ("write-what-where").
  - Applies restrictive NTFS ACLs (`SYSTEM`/`Administrators` FullControl; `Authenticated Users` ReadAndExecute only) to `%ProgramData%\VaccinationService\Binaries` when running as a service.
  - Validates executable names against path traversal characters.
  - Only cleans up decoy files/directories it created and that remain unmodified/empty.

---

## Building & Testing

### Prerequisites
- Windows 10 or Windows 11
- Visual Studio 2019/2022/2026 (or Build Tools for Visual Studio) with `.NET Framework 4.8` targeting pack
- **Zero NuGet dependencies** — builds completely offline!

### Build the Solution
```powershell
msbuild VaccinationService.sln /t:Build /p:Configuration=Release /v:minimal
```
(Or open `VaccinationService.sln` in Visual Studio and build.)

### Run the Automated Test Suite
```powershell
.\VaccinationService.Tests\bin\Release\VaccinationService.Tests.exe
```
The test suite verifies config serialization, path/reparse-point security helpers, PE `RT_VERSION` stamping (`FileVersionInfo`), live `GoatExe` stealth window discovery (`FindWindowW` / `GetWindowTextW` / `GetClassNameW` / `WS_EX_TOOLWINDOW`), and full end-to-end service startup, Named Pipe IPC, external process kill alerting, auto-respawn, decoy file tamper alerting, and clean shutdown.

---

## Quick Start (Interactive Mode — No Admin Required)

You can try everything immediately without installing a Windows Service:

1. **Start the user-land Toast Notifier** (Terminal 1):
   ```powershell
   .\VaccinationNotifier\bin\Release\VaccinationNotifier.exe
   ```
   A small shield icon appears in your system tray. Right-click it and choose **Send Test Toast Notification** (or run `VaccinationNotifier.exe --test-toast`) to verify Windows Toast notifications.

2. **Start the service in interactive console mode** (Terminal 2):
   ```powershell
   .\VaccinationService\bin\Release\VaccinationService.exe --console
   ```
   *(Note: If running non-elevated, pass `--config` with a writable `BinariesDirectory` and `EnableDecoyFiles: false`, or run from an elevated prompt so `%ProgramData%\VaccinationService` and `C:\INTERNAL` are writable.)*

3. **Inspect & test kill alerts with Chupacabra** (Terminal 3):
   ```powershell
   # Inspect active decoys, their Window Titles/Classes, and stamped PE metadata
   .\Chupacabra\bin\Release\Chupacabra.exe --list

   # Simulate malware killing Wireshark.exe -> triggers Toast Notification + auto-respawn!
   .\Chupacabra\bin\Release\Chupacabra.exe --target Wireshark.exe
   ```

4. Press `Ctrl+C` in Terminal 2 to stop cleanly and remove all decoy processes and files.

---

## Installing as a Windows Service

Run from an **elevated (Administrator) PowerShell prompt** after building in `Release` mode:

```powershell
.\scripts\Install-VaccinationService.ps1 -Configuration Release
```

This script:
1. Copies `VaccinationService.exe`, `VaccinationCommon.dll`, `GoatExe.exe`, `VaccinationNotifier.exe`, and `Chupacabra.exe` to `C:\Program Files\VaccinationService`.
2. Creates and starts the `VaccinationService` Windows Service (set to Automatic startup with automatic failure recovery).
3. Registers `VaccinationNotifier.exe` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and launches it in your tray.

To uninstall:
```powershell
.\scripts\Uninstall-VaccinationService.ps1 -RemoveData
```

---

## Configuration (`vaccines.json`)

On first run, `VaccinationService` generates `C:\ProgramData\VaccinationService\vaccines.json` (or loads a `vaccines.json` placed next to `VaccinationService.exe` / passed via `--config <path>`).

Example entry inside `"Goats"`:
```json
{
  "ExecutableName": "Wireshark.exe",
  "Enabled": true,
  "WindowTitle": "The Wireshark Network Analyzer",
  "WindowClass": "Qt5QWindowIcon",
  "FileDescription": "Wireshark",
  "ProductName": "Wireshark",
  "CompanyName": "The Wireshark developer community",
  "FileVersion": "4.2.5.0",
  "ProductVersion": "4.2.5",
  "OriginalFilename": "Wireshark.exe",
  "InternalName": "Wireshark",
  "LegalCopyright": "Copyright © 1998-2024 Gerald Combs and contributors."
}
```

Key global settings:
- `LaunchInUserSession` (`true`): Spawns decoys into the active desktop session so user-land `FindWindow`/`EnumWindows` checks see them and standard-user malware can trigger kill alerts.
- `AutoRespawnKilledGoats` (`true`): Automatically respawns killed decoys with backoff (`RespawnDelayMs`).
- `AlertCooldownSeconds` (`10`): Prevents notification flooding if malware kills a decoy in a tight loop.
- `EnableDecoyFiles` (`true`) & `DecoyFiles`: Creates and watches zero-byte sandbox-sentinel files.

---

## Killer Investigation (Optional Sysmon Integration)

Standard Windows user-mode APIs do not record *which* process called `TerminateProcess` on another process. When a decoy is killed, `VaccinationService` automatically queries the `Microsoft-Windows-Sysmon/Operational` event log (if [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) is installed and logging Event ID 10 `ProcessAccess` with `PROCESS_TERMINATE` / `0x0001`). If a matching event is found, the suspected killer's executable name and PID are included directly in the Toast notification and service logs.
