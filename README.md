# VaccinationService

**VaccinationService** is a lightweight, unobtrusive Windows defense-in-depth and canary alerting tool inspired by when I was reverse engineering malware samples that employed simple anti-analysis and anti-sandbox evasion techniques (like malware automatically exiting when a process named, 'Wireshark.exe' was running).

Many malware families probe for reverse-engineering, network-sniffing, or sandbox artifacts—processes (`Wireshark.exe`, `ollydbg.exe`, `x64dbg.exe`, `Procmon.exe`, `ProcessHacker.exe`, `Fiddler.exe`, `ida64.exe`), window classes, registry keys, mutexes, named pipes, or localhost sandbox ports—and immediately self-terminate (or attempt to kill those tools) before deploying their payload. **VaccinationService** leverages this behavior in two ways:

1. **Deterrence ("Vaccination")**: Deploys lightweight, invisible decoy ("goat") processes impersonating analysis tools down to their **subdirectory path**, **executable filename**, **PE file version metadata**, **embedded PE icon**, **Win32 Window Title**, and **Win32 Window Class Name**, alongside benign registry keys found in Virtual Machine Guest software, mutexes they produce, honey/sentinel files, and optional CIS keyboard layout checks (most Russian authored malware chose to avoid functioning in those countries).
2. **Canary Alerting & Attribution**: Monitors every decoy process, decoy file, hidden ransomware honey-file, tripwire named pipe, loopback decoy port, and the service itself in real time. If anything kills a decoy, probes a tripwire pipe/port, tampers with a honey-file, or terminates the service, the companion user-land **VaccinationNotifier** system tray app immediately raises a native **Windows Toast Notification** with caller/killer attribution (via in-service ETW `TerminateProcess`, `GetNamedPipeClientProcessId`, `GetExtendedTcpTable`, Sysmon Event ID `10`, or Security Event ID `4663`).

> **Disclaimer**: VaccinationService is a **pseudo-prevention / early-warning canary layer**, not a replacement for antivirus, EDR, patching, or least-privilege security practices.

---

## Architecture

```text
+-------------------------------------------------------------------+
|  Session 0 (LocalSystem)                                          |
|                                                                   |
|  VaccinationService.exe                                           |
|   ├── Reads vaccines.json                                         |
|   ├── Deploys decoys to %ProgramData%\VaccinationService\Binaries |
|   │   \<Subdir>\<Target>.exe (ACL-hardened, symlink-checked)      |
|   ├── Stamps Win32 RT_VERSION + RT_GROUP_ICON PE resources        |
|   ├── Launches goats in active user session (CreateProcessAsUser) |
|   ├── Benign decoy registry keys (strictly blocks Disk\Enum etc.) |
|   ├── Decoy mutexes + tripwire Named Pipes (client PID lookup)    |
|   ├── Loopback-only decoy TCP ports (GetExtendedTcpTable PID)     |
|   ├── Hidden ransomware honey-files (FSW + SHA-256 + opt. SACL)   |
|   ├── In-service ETW TerminateProcess monitor (+ Sysmon fallback) |
|   └── Bidirectional Named Pipe IPC (\\.\pipe\VaccinationServicePipe)
+------------------------------+------------------------------------+
                               |
     Bidirectional Named Pipe  |  Alerts (Service -> Notifier)
     (JSON lines, ACL-secured) |  Commands: Pause / Resume / Status
                               v
+-------------------------------------------------------------------+
|  Session 1+ (Interactive User Desktop)                            |
|                                                                   |
|  VaccinationNotifier.exe (System Tray / Notification Area Icon)   |
|   ├── Connects to \\.\pipe\VaccinationServicePipe (auto-reconnect)|
|   ├── Registers HKCU AppUserModelId (no admin required)           |
|   ├── Pops native Windows 10/11 Toast Notifications for:          |
|   │    • GoatKilled (decoy process terminated)                    |
|   │    • HoneyFileTampered (URGENT ransomware canary modified)    |
|   │    • DecoyPipeProbed / DecoyPortProbed (caller PID + exe)     |
|   │    • DecoyFileTampered / Unexpected service disconnect        |
|   └── Tray menu: Gaming / Anti-Cheat Pause Mode (1h / indefinite),|
|       Resume, Test Toast, Logs, Config, Start with Windows        |
|                                                                   |
|  Decoy Processes (Wireshark\Wireshark.exe, OllyDbg\ollydbg.exe...)|
|   ├── Self-contained GoatExe copies (zero non-system DLLs)        |
|   ├── Stamped PE FileVersionInfo + distinct embedded PE Icon      |
|   ├── Stealth top-level Win32 window (exact Class + Title)        |
|   │    • WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED (0%) |
|   │    • Off-screen (-32000,-32000), invisible, no Taskbar/AltTab |
|   └── Scrubs VAC_* env vars on startup; 0% idle CPU message loop  |
+-------------------------------------------------------------------+
```

### Solution Projects

| Project | Type | Purpose |
| :--- | :--- | :--- |
| **VaccinationCommon** | Class Library (`.NET 4.8`) | Shared config (`VaccineConfig`), bidirectional IPC DTOs (`NotificationEvent`, `IpcCommand`), symlink/ACL `SecurityHelpers`, pure-C# PE `RT_VERSION` stamper (`VersionResourceWriter`), and PE `RT_ICON`/`RT_GROUP_ICON` stamper (`IconResourceWriter`). |
| **GoatExe** | WinExe (`.NET 4.8`) | Self-contained, zero-dependency decoy binary. Creates an invisible, off-screen Win32 window with the exact impersonated Window Class and Window Title passed via environment variables, then scrubs those env vars. |
| **VaccinationService** | Windows Service / Console (`.NET 4.8`) | Orchestrates decoy processes, registry/mutex/pipe/port/honey-file decoys, ETW killer attribution, Gaming Mode pause/resume, and bidirectional Named Pipe IPC. |
| **VaccinationNotifier** | WinForms Tray App (`.NET 4.8`) | User-land system tray companion that displays native Windows 10/11 Toast Notifications and exposes the Gaming / Anti-Cheat Pause Mode menu. |
| **Chupacabra** | Console App (`.NET 4.8`) | Test harness that inspects active decoys (Window Title, Window Class, PE metadata) and simulates malware killing them. |
| **VaccinationService.Tests** | Console Test Runner (`.NET 4.8`) | Automated unit and end-to-end integration test suite (9 tests). |

---

## Defense Layers Implemented

1. **Deep Process Impersonation (`GoatExe` + `VersionResourceWriter` + `IconResourceWriter`)**
   - Deployed into realistic subdirectories strictly inside `%ProgramData%\VaccinationService\Binaries\` (e.g., `Binaries\Wireshark\Wireshark.exe`, `Binaries\Sysinternals\Procmon.exe`, `Binaries\OllyDbg\ollydbg.exe`)—never touching `C:\Program Files\...`.
   - Stamps authentic Win32 `RT_VERSION` (`VS_VERSIONINFO`) metadata and a distinct 32×32 32-bit `RT_ICON` / `RT_GROUP_ICON` resource onto each copy.
   - Creates a stealth top-level Win32 window (`FindWindow`, `EnumWindows`, `GetWindowText`, `GetClassName`, `IsWindowVisible` all succeed with 0% idle CPU and zero visual footprint) in the active interactive user session via `WTSQueryUserToken` + `CreateProcessAsUserW`.
2. **Benign Decoy Registry Keys (`RegistryDecoyManager`)**
   - Creates software-presence keys commonly checked by malware (`HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions`, `HKLM\SOFTWARE\VMware, Inc.\VMware Tools`, `HKLM\SOFTWARE\Wine`) only if absent, and tracks created keys so `CleanUp()` removes only what it created.
   - Explicitly blocks hardware/driver paths (`SYSTEM\CurrentControlSet\Services\Disk`, `HARDWARE\DESCRIPTION`, `HARDWARE\ACPI`, `SAM`, `SECURITY`) so drivers and legitimate software are never disrupted.
3. **Decoy Mutexes & Tripwire Named Pipes (`MutexAndPipeDecoyManager`)**
   - Holds zero-cost mutexes (`Global\ProcmonExternalLoggerMutex`, `Global\VBoxTrayIPC`, `Global\Sandboxie_SingleInstanceMutex_Control`).
   - Listens on tripwire Named Pipes (`\\.\pipe\cuckoo`, `\\.\pipe\VBoxMiniRdDN`). Any process connecting triggers a Toast alert with the caller's exact PID and image name via Win32 `GetNamedPipeClientProcessId`.
4. **Ransomware Honey-Files (`HoneyFileManager`)**
   - Deploys unobtrusive hidden (`FileAttributes.Hidden`) canary documents (`!_00_canary_budget.docx`, `!_00_canary_statement.pdf`, `!_00_canary_ledger.xlsx`) with valid PDF/ZIP magic headers and deterministic SHA-256 hashes into configured folders (`%USERPROFILE%\Documents`, `%PUBLIC%\Documents`).
   - Monitored in real time via `FileSystemWatcher` + periodic SHA-256 integrity checks.
   - Optionally applies an **NTFS Audit SACL** (`EnableHoneyFileSacl: true` in `vaccines.json`; requires Object Access auditing enabled) so Windows Security Event ID `4663` attributes the exact offending process. Modified honey-files are preserved on shutdown for forensics while unmodified ones are cleanly removed.
5. **Loopback-Only Dummy Proxy/Sandbox Ports (`DummyPortListenerManager`)**
   - Binds strictly on `127.0.0.1` (default: port `2042` Cuckoo Agent; optional `8888` Fiddler Proxy).
   - Uses `iphlpapi.dll` `GetExtendedTcpTable` to resolve the exact connecting local PID and process name and raises a Toast alert.
6. **In-Service ETW Killer Attribution (`EtwProcessMonitor` + `KillerInvestigator`)**
   - Pure-C# real-time ETW trace consumer subscribing to `Microsoft-Windows-Kernel-Audit-API-Calls` (Event ID `6` = `KERNEL_AUDIT_API_TERMINATEPROCESS`) when running elevated/`LocalSystem`—giving instant killer PID + executable attribution **without requiring Sysmon**.
   - Automatically falls back to Sysmon Event ID `10` (`ProcessAccess` with `PROCESS_TERMINATE`) if ETW is unavailable.
7. **Gaming / Anti-Cheat Pause Mode (`VaccinationNotifier` System Tray Menu)**
   - Right-click the shield icon in the Windows system tray (notification area) to choose **Pause for 1 Hour (Gaming / Anti-Cheat Mode)**, **Pause Indefinitely**, or **Resume Protection Now**.
   - Cleanly stops decoy processes over bidirectional Named Pipe IPC without firing false kill alerts so anti-cheat engines (Vanguard, EAC, BattlEye) or DRM tools run unhindered, while keeping ransomware honey-files active. Automatically resumes when the timer expires.
8. **Opt-In CIS Keyboard Layout Vaccine (`scripts/Manage-CisKeyboardVaccine.ps1`)**
   - Because adding a keyboard layout visibly adds an indicator to the taskbar language bar, VaccinationService never modifies layouts automatically. Use the opt-in helper script to check, enable, or remove a CIS layout (`ru-RU`, `uk-UA`, `be-BY`, `kk-KZ`) and verify it via Win32 `GetKeyboardLayoutList`:
     ```powershell
     .\scripts\Manage-CisKeyboardVaccine.ps1 -Status
     .\scripts\Manage-CisKeyboardVaccine.ps1 -Enable -LanguageTag ru-RU
     .\scripts\Manage-CisKeyboardVaccine.ps1 -Disable -LanguageTag ru-RU
     ```

---

## Building & Testing

### Prerequisites
- Windows 10 or Windows 11
- Visual Studio 2019/2022/2026 (or Build Tools) with `.NET Framework 4.8` targeting pack
- **Zero NuGet dependencies** — builds completely offline!

### Build the Solution
```powershell
msbuild VaccinationService.sln /t:Build /p:Configuration=Release /v:minimal
```

### Run the Automated Test Suite
```powershell
.\VaccinationService.Tests\bin\Release\VaccinationService.Tests.exe
```
Verifies config serialization, security/reparse-point validation, PE `RT_VERSION` + `RT_ICON` stamping (`FileVersionInfo` & `ExtractIconExW`), live `GoatExe` stealth window discovery (`FindWindowW` / `WS_EX_TOOLWINDOW`), registry decoy safety guard, decoy mutexes + tripwire pipe PID attribution, honey-file tamper alerting & forensic preservation, loopback port listener, and full end-to-end service kill → IPC alert → auto-respawn → Gaming/Pause Mode → Resume → clean shutdown.

---

## Quick Start (Interactive Mode — No Admin Required)

1. **Start the user-land Toast Notifier** (Terminal 1):
   ```powershell
   .\VaccinationNotifier\bin\Release\VaccinationNotifier.exe
   ```
   A shield icon appears in your system tray (green = connected, blue = paused, amber = reconnecting, red = alert). Right-click it and click **Send Test Toast Notification** (or run `VaccinationNotifier.exe --test-toast`).

2. **Start the service in interactive console mode** (Terminal 2):
   ```powershell
   .\VaccinationService\bin\Release\VaccinationService.exe --console
   ```

3. **Inspect & test kill alerts with Chupacabra** (Terminal 3):
   ```powershell
   # Inspect active decoys, their Window Titles/Classes, and stamped PE metadata
   .\Chupacabra\bin\Release\Chupacabra.exe --list

   # Simulate malware killing Wireshark.exe -> triggers Toast Notification + auto-respawn!
   .\Chupacabra\bin\Release\Chupacabra.exe --target Wireshark.exe
   ```

4. Press `Ctrl+C` in Terminal 2 to stop cleanly and remove all decoy processes, files, and registry keys created during the run.

---

## Installing as a Windows Service

Run from an **elevated (Administrator) PowerShell prompt** after building in `Release` mode:

```powershell
.\scripts\Install-VaccinationService.ps1 -Configuration Release
```

To uninstall:
```powershell
.\scripts\Uninstall-VaccinationService.ps1 -RemoveData
```

---

## Configuration (`vaccines.json`)

On first run, `VaccinationService` generates `C:\ProgramData\VaccinationService\vaccines.json` (or loads a `vaccines.json` next to `VaccinationService.exe` or passed via `--config <path>`). Every defense layer can be toggled independently (`EnableDecoyRegistryKeys`, `EnableDecoyMutexes`, `EnableDecoyPipes`, `EnableDecoyFiles`, `EnableHoneyFiles`, `EnableHoneyFileSacl`, `EnableDummyPorts`, `EnableEtwKillerMonitor`, and per-goat `Enabled`, `Subdirectory`, `IconAccentHex`, `WindowTitle`, `WindowClass`, and PE metadata fields).
