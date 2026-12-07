<p align="center">
  <img src="assets/banner.jpg" alt="VaccinationService — Windows Malware Deterrence &amp; Canary Alerting" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Platform: Windows 10/11" />
  <img src="https://img.shields.io/badge/.NET%20Framework-4.8-512BD4?style=for-the-badge&logo=dotnet&logoColor=white" alt=".NET Framework 4.8" />
  <img src="https://img.shields.io/badge/NuGet%20Dependencies-Zero%20(Offline%20Build)-10B981?style=for-the-badge" alt="Zero NuGet Dependencies" />
  <img src="https://img.shields.io/badge/Automated%20Tests-19%20Passing-22C55E?style=for-the-badge" alt="19 Automated Tests Passing" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="License: MIT" /></a>
</p>

<p align="center">
  <strong>Lightweight Windows defense-in-depth, anti-analysis deterrence, and real-time canary alerting — built in pure C# (.NET 4.8) with zero external NuGet dependencies.</strong>
</p>

---

## Table of Contents

- [Overview](#overview)
- [How It Works (Architecture)](#how-it-works-architecture)
- [Real-Time Alerts & Process Investigation UI](#real-time-alerts--process-investigation-ui)
- [On-Demand Forensic CLI Scanning (PID or PE File)](#on-demand-forensic-cli-scanning-pid-or-pe-file)
- [Defense Layers & Incident-Response Features](#defense-layers--incident-response-features)
- [Quick Build & Portable Deployment](#quick-build--portable-deployment)
- [Alternative Installation & Uninstall Options](#alternative-installation--uninstall-options)
- [Quick Start (Interactive Mode — No Admin Required)](#quick-start-interactive-mode--no-admin-required)
- [Testing & Verification](#testing--verification)
- [Configuration & File Locations](#configuration--file-locations)
- [Security Design Highlights](#security-design-highlights)
- [Solution Projects](#solution-projects)
- [Contributing, License & Disclaimer](#contributing-license--disclaimer)

---

## Overview

**VaccinationService** was inspired by reverse-engineering malware samples that perform anti-analysis and anti-sandbox checks—for example, immediately exiting when a process like `Wireshark.exe`, `ollydbg.exe`, `x64dbg.exe`, `Procmon.exe`, `ProcessHacker.exe`, `Fiddler.exe`, or `ida64.exe` is running, or probing for VM registry keys, sandbox mutexes, named pipes, and localhost ports.

VaccinationService turns those evasion checks into two practical defensive layers:

1. **Deterrence ("Vaccination")**: Deploys lightweight, invisible decoy ("goat") processes impersonating common analysis tools down to their **subdirectory path**, **executable filename**, **PE `RT_VERSION` metadata**, **embedded PE icon**, **Win32 Window Title**, and **Win32 Window Class Name**, alongside benign VM/sandbox software registry keys, mutexes, sentinel files, and an optional CIS keyboard layout helper.
2. **Canary Alerting & Attribution**: Monitors every decoy process, decoy file, hidden ransomware honey-file, tripwire named pipe, loopback decoy port, and the service itself in real time. If anything kills a decoy, probes a tripwire pipe/port, tampers with a honey-file, or stops the service, the user-land **VaccinationNotifier** system tray app raises an actionable native **Windows 10/11 Toast Notification** with caller/killer attribution (via Sysmon Event IDs `10`/`11`/`23`/`26`, `GetNamedPipeClientProcessId`, `GetExtendedTcpTable`, Security Event ID `4663`, or optional in-service ETW `TerminateProcess`).

> [!IMPORTANT]
> **Disclaimer:** VaccinationService is a **pseudo-prevention / early-warning canary layer**, not a replacement for antivirus, EDR, timely patching, backups, or least-privilege security practices.

---

## How It Works (Architecture)

```mermaid
flowchart TB
    subgraph S0["Session 0 (LocalSystem) — VaccinationService.exe"]
        CFG["vaccines.json Config"]
        GOAT["Goat Deployer\n(PE Version + Icon Stamping\n& CreateProcessAsUser)"]
        DECOY["Artifact Decoys\n(Registry, Mutexes, Sentinel Files,\nTripwire Pipes, Loopback Ports)"]
        HONEY["Ransomware Honey-Files\n(FSW + SHA-256 + Optional SACL)"]
        ATTR["Attribution & Forensics\n(Sysmon Events, ETW, MiniDump,\nNtSuspendProcess, Firewall Isolation)"]
        IPC["ACL-Secured Named Pipe Server\n(\\\\.\\pipe\\VaccinationServicePipe)"]
        CFG --> GOAT
        CFG --> DECOY
        CFG --> HONEY
        GOAT --> ATTR
        DECOY --> ATTR
        HONEY --> ATTR
        ATTR --> IPC
    end

    subgraph S1["Session 1+ (Interactive User Desktop)"]
        NOTIF["VaccinationNotifier.exe\n(System Tray App + Toast Alerts\n+ Gaming Pause Mode + Process Info UI)"]
        PROCS["Stealth Decoy Processes\n(Wireshark.exe, ollydbg.exe, Procmon.exe...)\nOff-screen, 0% Opacity, 0% Idle CPU"]
    end

    IPC <-->|"JSON Lines\n(Alerts ↔ Pause/Resume/Suspend/Kill/Inspect/Isolate)"| NOTIF
    GOAT -.->|"Launches in Active User Session"| PROCS
```

---

## Real-Time Alerts & Process Investigation UI

Whenever a decoy process is killed, a tripwire pipe or port is probed, or a honey-file is tampered with, **VaccinationNotifier** pops a native Windows 10/11 Toast alert with killer/caller attribution and one-click incident-response buttons (**Suspend**, **Terminate**, **VT**, and **Don't Show**):

<p align="center">
  <img src="assets/alert.png" alt="VaccinationService native Windows Toast alert showing decoy kill attribution and incident-response buttons" width="360" />
</p>

Clicking **VT** on any alert (or running an on-demand CLI scan) immediately opens a VirusTotal SHA-256 lookup and launches the built-in **VaccinationService Process Investigation** window, featuring:

- **Automated Analyst Indicators** at the top of the window:
  - **PE Header Suspicious Traits**: blanked-out (`0x00000000` / `0xFFFFFFFF`) or forged compile timestamps, virtual vs. physical section size anomalies (e.g., `0` raw bytes with large virtual size), `RWX` PE section headers, known packer/protector section names (`UPX0`, `.vmp0`, `.themida`, `.aspack`, etc.), high section entropy, abnormal entry points, missing native import tables, and large unsigned overlays.
  - **`pe-sieve`-Style In-Memory Hook Detection**: compares loaded modules in process memory against their on-disk PE files (applying `.reloc` base relocations and excluding IAT/LoadConfig) to flag inline function hooks (`JMP`/`CALL`/trampolines), AMSI/ETW `RET` bypass patches, IAT redirections to unbacked/non-Windows memory, and PE header stomping.
  - **Signature, Memory & Module Triage**: unsigned/invalid Authenticode status, injected `MZ`/`PE` headers in private executable memory, `RWX` `MEM_PRIVATE`/`MEM_IMAGE` regions, user-writable staging paths, unsigned non-Windows modules, and active non-loopback TCP connections.
- **Overview Tab**: full process/token details, Authenticode signer, **CodeView PDB path** (when present), PE architecture, compile timestamp, PE section table (virtual vs. raw sizes, entropy, permissions), and detailed hook findings (disk vs. memory bytes).
- **Memory / Injection Scan Tab**: lists suspicious `RWX` and unbacked executable memory regions alongside a live **Starting Bytes (Hex / ASCII)** preview column and a split-pane **256-byte Hex + ASCII Dump** viewer (with automatic detection of injected `MZ`/`PE\0\0` headers and common shellcode prologues).
- **Strings Tab**: virtualized, real-time searchable and filterable viewer for **ASCII** and **UTF-16LE Unicode** strings extracted from the PE file (filter by substring, encoding, minimum length, and case sensitivity, with clipboard export).
- **Process Tree, Loaded Modules, TCP Connections & Incident Response**: one-click **Suspend & Dump Memory**, **Terminate Process**, **Open VirusTotal**, and **Copy Report**.

<p align="center">
  <img src="assets/AnalysisOfProcess.png" alt="VaccinationService Process Investigation Overview tab showing PE header and pe-sieve hook Analyst Indicators, PDB path, and PE section table" width="85%" />
</p>

<p align="center">
  <img src="assets/AnalysisMemoryHexDump.png" alt="Memory / Injection Scan tab showing suspicious RWX regions with starting hex dump and MZ/PE header detection" width="85%" />
</p>

<p align="center">
  <img src="assets/AnalysisStringsTab.png" alt="Strings tab allowing real-time search and filtering of ASCII and UTF-16LE Unicode strings extracted from the PE file" width="85%" />
</p>

---

## On-Demand Forensic CLI Scanning (PID or PE File)

You can run the forensic analyzer on **any arbitrary running Process ID** or **any PE file on disk** directly from PowerShell or Command Prompt—either opening the full Process Investigation UI window (`VaccinationNotifier.exe`) or printing structured triage reports to the console (`VaccinationService.exe`).

### Open the Process Investigation GUI (`VaccinationNotifier.exe`)
Works even while the system tray notifier is already running. When scanning a PID, `VaccinationNotifier.exe` queries the running LocalSystem `VaccinationService` over IPC first (for full High-Integrity / SYSTEM inspection privileges) and falls back cleanly to local inspection if the service is stopped:

```powershell
# Inspect a running process by PID in the Process Investigation window
.\bin\VaccinationNotifier.exe --scan-pid 1234

# Inspect an arbitrary PE file on disk (PE header anomalies, PDB path, Authenticode, SHA-256, Strings)
.\bin\VaccinationNotifier.exe --scan-file "C:\path\to\sample.exe"

# Smart auto-detect (positive integer -> PID, file path -> static PE scan)
.\bin\VaccinationNotifier.exe --scan 1234
.\bin\VaccinationNotifier.exe --scan "C:\path\to\sample.exe"

# Optional: bypass VaccinationService IPC and inspect locally
.\bin\VaccinationNotifier.exe --scan-pid 1234 --no-service
```

### Console / JSON CLI Scan (`VaccinationService.exe`)
Ideal for headless triage, scripting, or launching the UI from an elevated terminal:

```powershell
# Print a full forensic report (Analyst Indicators, PDB, PE sections, hooks, RWX hex previews)
.\bin\VaccinationService.exe --scan-pid 1234
.\bin\VaccinationService.exe --scan-file "C:\path\to\sample.exe"
.\bin\VaccinationService.exe --scan "C:\path\to\sample.exe"

# Emit machine-readable JSON for automation / SIEM pipelines
.\bin\VaccinationService.exe --scan-pid 1234 --json

# Open the Process Investigation GUI window directly
.\bin\VaccinationService.exe --scan-pid 1234 --gui
.\bin\VaccinationService.exe --scan-file "C:\path\to\sample.exe" --gui
```

*(Flag aliases `--pid`/`-pid`, `--file`/`-file`/`--scan-pe`, `-ScanPid`, `-ScanFile`, `-Scan`, and `--flag=value` syntax are also supported.)*

---

## Defense Layers & Incident-Response Features

| # | Capability | Details |
| :-: | :--- | :--- |
| 1 | **Deep Process Impersonation & AV/Sandbox Catalog** | Copies `GoatExe.exe` into realistic subdirectories inside `%ProgramData%\VaccinationService\Binaries\` (e.g., `Wireshark\Wireshark.exe`, `Sysinternals\Procmon.exe`, `VirtualBox\VBoxTray.exe`, `EDR\CSFalconService.exe`, `AV\avp.exe`), stamps authentic `RT_VERSION` metadata + distinct 32×32 PE icons, and launches stealth top-level Win32 windows in the active user session. Ships with 30+ high-impact RE, VM/sandbox, and AV/EDR decoys enabled by default plus a pre-populated catalog of **700+** additional sandbox and AV/EDR process profiles toggleable in `vaccines.json`. |
| 2 | **Emulator & Sandbox Decoy Files / Directories** | Deploys and monitors classic AV emulator and sandbox sentinel files (`C:\INTERNAL\__empty`, `C:\aaa_TouchMeNot_.txt`, `C:\Micr\mirc.ini`, `C:\Micr\script.ini`, `C:\cuckoo\agent.py`, `C:\a\foobar.*`, etc.) and hypervisor/RE tool folders (only created if absent; cleanly removed on shutdown if unmodified/empty). |
| 3 | **Benign Registry Decoys** | Creates commonly checked VM software keys (`Oracle\VirtualBox Guest Additions`, `VMware, Inc.\VMware Tools`, `SOFTWARE\Wine`) only if absent and cleanly rolls back only keys it created. Strictly blocks hardware/driver paths (`Disk\Enum`, `HARDWARE\DESCRIPTION`, `ACPI`, `SAM`, `SECURITY`). |
| 4 | **Decoy Mutexes & Tripwire Pipes** | Holds zero-cost mutexes (`Global\ProcmonExternalLoggerMutex`, `Global\VBoxTrayIPC`, `Global\Sandboxie_SingleInstanceMutex_Control`) and listens on tripwire Named Pipes (`\\.\pipe\cuckoo`, `\\.\pipe\VBoxMiniRdDN`) with exact caller PID lookup via `GetNamedPipeClientProcessId`. |
| 5 | **Ransomware Honey-Files** | Places hidden canary documents (`!_00_canary_budget.docx`, `!_00_canary_statement.pdf`, `!_00_canary_ledger.xlsx`) with valid PDF/ZIP headers into Documents folders, monitored via `FileSystemWatcher` + periodic SHA-256 verification + optional NTFS Audit SACL (Event ID `4663`). Modified honey-files are preserved on shutdown for forensics. |
| 6 | **Loopback Dummy Ports** | Binds strictly on `127.0.0.1` (default port `2042` Cuckoo Agent; optional `8888` Fiddler Proxy) and resolves connecting local PIDs via `GetExtendedTcpTable`. |
| 7 | **Sysmon-First Attribution** | Uses Sysinternals Sysmon (`Event ID 10` ProcessAccess, `11`/`23`/`26` file events, `8` CreateRemoteThread) with a lightweight policy (`scripts/sysmon-vaccination-config.xml`) installed automatically by `install.ps1` (preserving existing Sysmon configs unless `-UpdateSysmonConfig` is passed). Optional ETW fallback included. |
| 8 | **Interactive Toast Actions & Forensic Investigation UI** | Every native Windows Toast alert includes icon action buttons: **Suspend** (`NtSuspendProcess` + full `MiniDumpWriteDump` memory dump), **Terminate** (with critical Windows process guardrails), **VT** (opens VirusTotal SHA-256 lookup + forensic Process Investigation window with PE header anomaly checks, `pe-sieve`-style inline/IAT hook detection, PDB path, searchable ASCII/Unicode PE strings, RWX/unbacked memory starting hex dumps, process tree, loaded modules, and active TCP connections — also launchable on demand via `--scan-pid` / `--scan-file`), **Isolate Net** (reversible emergency Windows Firewall block), **Restore Decoy**, **Shadows**, and **Don't Show** (persistent suppression rules). |
| 9 | **Gaming / Anti-Cheat Pause Mode** | Right-click the tray shield icon to pause decoy processes for **1 Hour** or **Indefinitely** (so anti-cheat engines like Vanguard, EAC, or BattlEye run unhindered) while keeping ransomware honey-files active. |
| 10 | **Russian / CIS Keyboard Layout Vaccine** | Automatically adds the Russian (`ru-RU`, LANGID `0x0419`) keyboard layout during installation (preserving your existing primary input language) to deter malware that checks `GetKeyboardLayoutList()`. Pass `-SkipRussianKeyboard` to opt out, or manage CIS layouts anytime via `Manage-CisKeyboardVaccine.ps1`. |

---
## Russian Language Keyboard note (last point)

The locale/keyboard/language can be checked in many different ways so I tested with 20 different methods used by various malware families and executed on a live host with the vaccine active (`GetKeyboardLayoutList` → `0x0409, 0x0419`), sadly this program's unobtrusive way of doing this only results in 5 malware families being deterred. The "Russian check" used by real malware (MITRE ATT&CK T1614.001) splits into three families — and a keyboard-layout vaccine covers exactly one of them. Out of 20 tests :

| Family | Checks (API / source) | Malware using it | Result with vaccine |
| :-- | :-- | :-- | :-- |
| **A. Installed-layout list** | `GetKeyboardLayoutList`, native `win32u!NtUserGetKeyboardLayoutList`, reg `HKCU\Keyboard Layout\Preload`, .NET `InputLanguage.InstalledInputLanguages`, `Get-WinUserLanguageList` | SynAck, Cuba, Conficker.A, DarkSide, Zeus Panda, DEATHRANSOM | ✅ **DEFENDED** — 0x0419 appears in the list, malware exits |
| **B. Active layout only** | `GetKeyboardLayout(0)` / `GetKeyboardLayoutName` (reads the thread's active HKL, not the list) | Clop, MarkiRAT, S-Type | ❌ Not defended — active layout stays `0x0409`; the vaccine adds layouts but doesn't activate them (switching to RU with Win+Space defeats it) |
| **C. UI / install / locale** | `GetSystemDefaultUILanguage` (install-time, never changes), `GetUserDefaultUILanguage`, `GetSystemDefaultLangID` / `GetUserDefaultLangID`, `GetLocaleInfoEx` ISO 639/3166 codes, reg `HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language\InstallLanguage`, `chcp`, `GetTextCharset` | REvil, LockBit 2.0/3.0, Maze, Ryuk, Swizzor, IcedID, SafePay, Ragnar Locker | ❌ Not defended — reads install/display settings; only Russian-installed Windows defeats this family |


---

## Quick Build & Portable Deployment

### Prerequisites
- **Build machine:** Windows 10/11 with Visual Studio 2019/2022/2026 (or Visual Studio Build Tools) and the **.NET Framework 4.8** targeting pack. **Zero NuGet packages required — builds completely offline.**
- **Target host:** Windows 10/11 (`.NET Framework 4.8` is built into Windows 10 1903+ and Windows 11). No compiler or source repo needed!

### Step 1 — Compile and Stage the Portable `bin\` Bundle
Run from PowerShell in the repository root:

```powershell
# Compiles the solution (Release) and populates .\bin with all binaries, dependencies,
# sysmon-vaccination-config.xml, install.ps1, and uninstall.ps1
.\compile.ps1

# Optional: clean rebuild and execute the full automated test suite first
.\compile.ps1 -Clean -RunTests
```

`compile.ps1` creates a self-contained `bin\` folder in the project root containing:

```text
bin\
├── VaccinationService.exe
├── VaccinationService.exe.config
├── VaccinationCommon.dll
├── GoatExe.exe
├── VaccinationNotifier.exe
├── VaccinationNotifier.exe.config
├── Chupacabra.exe
├── Chupacabra.exe.config
├── sysmon-vaccination-config.xml
├── Manage-CisKeyboardVaccine.ps1
├── install.ps1
└── uninstall.ps1
```

### Step 2 — Copy `bin\` to Any Target Host and Install
Copy the `bin\` folder (via USB, SMB share, ZIP, etc.) onto the target Windows host, open an **elevated (Administrator) PowerShell prompt** inside that folder, and run:

```powershell
.\install.ps1
```

What `install.ps1` does automatically:
1. Creates `%ProgramFiles%\VaccinationService` and copies all binaries, dependencies, Sysmon policy, `Manage-CisKeyboardVaccine.ps1`, and `uninstall.ps1`.
2. Installs Sysinternals Sysmon64 with the lightweight `sysmon-vaccination-config.xml` if Sysmon is not already present (skip with `-SkipSysmonInstall`, or update an existing Sysmon config with `-UpdateSysmonConfig`).
3. Enables the Russian (`ru-RU`) keyboard layout vaccine while preserving your primary input language (skip with `-SkipRussianKeyboard`).
4. Registers and starts the `VaccinationService` Windows Service pointing to `"%ProgramFiles%\VaccinationService\VaccinationService.exe"` (Automatic startup, LocalSystem, automatic restart recovery).
5. Configures user autostart (`-SkipNotifierAutostart` to opt out) and launches `VaccinationNotifier.exe` in the system tray.

### Step 3 — Uninstall Everything Cleanly
From an **elevated (Administrator) PowerShell prompt** (either in the copied `bin\` folder or directly in `%ProgramFiles%\VaccinationService`):

```powershell
# Stops/removes the service & notifier, removes autostart, cleans decoy binaries,
# and deletes all binaries from %ProgramFiles%\VaccinationService
.\uninstall.ps1

# Also remove config, logs, dumps (%ProgramData%), user rules (%LocalAppData%),
# and optionally remove the Russian (ru-RU) keyboard layout
.\uninstall.ps1 -RemoveData -RemoveRussianKeyboard
```

---

## Alternative Installation & Uninstall Options

### Direct Service CLI (`-Install` / `-Uninstall`)
If you only want to install or uninstall the Windows Service binary directly (without Sysmon or the tray notifier), run from an **elevated prompt**:

```powershell
# Creates %ProgramFiles%\VaccinationService, copies VaccinationService.exe and all local
# dependency files into it, and registers the Windows Service using that location:
.\VaccinationService.exe -Install

# Start the service:
sc.exe start VaccinationService

# Stops/removes the Windows Service, cleans up decoy binaries, and deletes all files
# from %ProgramFiles%\VaccinationService:
.\VaccinationService.exe -Uninstall
```

### Opt-In CIS Keyboard Layout Helper
```powershell
.\scripts\Manage-CisKeyboardVaccine.ps1 -Status
.\scripts\Manage-CisKeyboardVaccine.ps1 -Enable -LanguageTag ru-RU
.\scripts\Manage-CisKeyboardVaccine.ps1 -Disable -LanguageTag ru-RU
```

---

## Quick Start (Interactive Mode — No Admin Required)

You can test the full detection and toast alerting loop locally without installing a Windows Service:

1. **Start the user-land Toast Notifier** (Terminal 1):
   ```powershell
   .\bin\VaccinationNotifier.exe
   ```
   A shield icon appears in your system tray (**green** = connected, **blue** = paused, **amber** = reconnecting, **red** = alert). Right-click it to test notifications, pause protection, or manage suppression rules.

2. **Start the service in interactive console mode** (Terminal 2):
   ```powershell
   .\bin\VaccinationService.exe --console
   ```

3. **Inspect decoys and simulate malware tampering with `Chupacabra.exe`** (Terminal 3):
   ```powershell
   # List active decoys, their Window Titles/Classes, and stamped PE metadata
   .\bin\Chupacabra.exe --list

   # Simulate malware killing Wireshark.exe -> triggers Toast Notification + auto-respawn!
   .\bin\Chupacabra.exe --target Wireshark.exe
   ```

4. Press `Ctrl+C` in Terminal 2 to stop cleanly and remove all decoy processes, files, and registry keys created during the run.

---

## Testing & Verification

Run the 19-test automated unit and end-to-end integration test suite (either via `.\compile.ps1 -RunTests` or directly):

```powershell
.\VaccinationService.Tests\bin\Release\VaccinationService.Tests.exe
```

The suite verifies:
- `vaccines.json` serialization & legacy config defaults
- Security/reparse-point & path-traversal validation
- Win32 ETW struct layout matching the Windows SDK
- PE `RT_VERSION` + `RT_ICON` stamping (`FileVersionInfo` & `ExtractIconExW`)
- Live `GoatExe` stealth window discovery (`FindWindowW`, `WS_EX_TOOLWINDOW`, `WS_EX_NOACTIVATE`, `WS_EX_LAYERED`)
- Registry decoy hardware-path safety guardrails & clean rollback
- Decoy files & directories safety checks, tamper watching, restore & cleanup
- Decoy mutexes & tripwire named pipe caller PID attribution
- Honey-file deployment, tamper alerting & forensic preservation
- Loopback port listener binding & caller PID attribution
- Notification suppression rule persistence & matching
- Toast XML & custom button icon generation
- Service `-Install` / `-Uninstall` CLI parsing, `%ProgramFiles%` path resolution, file copying, and directory cleanup
- Process forensics inspection, `NtSuspendProcess` + `MiniDumpWriteDump`, and protected-process termination guardrails
- Static PE32/PE32+ header anomaly detection, CodeView PDB extraction, ASCII/UTF-16LE Unicode string extraction, and memory hex-dump formatting
- Live `pe-sieve`-style inline hook detection (against a live patched Windows DLL) and RWX memory starting hex-dump capture
- Process Investigation window icon, Overview PDB/hook rendering, Memory hex-dump pane, and Strings tab creation
- On-demand CLI scanning (`--scan-pid`, `--scan-file`, `--scan`, `--json`, `--gui`) for both running PIDs and PE files on disk
- Full end-to-end service kill → attribution → IPC alert → auto-respawn → Gaming/Pause Mode → Resume → Decoy File restore → clean shutdown

---

## Configuration & File Locations

| Path | Purpose |
| :--- | :--- |
| `%ProgramFiles%\VaccinationService\` | Installed binaries (`VaccinationService.exe`, `VaccinationNotifier.exe`, `GoatExe.exe`, `Chupacabra.exe`, `VaccinationCommon.dll`, `sysmon-vaccination-config.xml`, `uninstall.ps1`). |
| `%ProgramData%\VaccinationService\vaccines.json` | Main JSON configuration (auto-generated on first run; can also be overridden with a local `vaccines.json` next to `VaccinationService.exe` or `--config <path>`). |
| `%ProgramData%\VaccinationService\Binaries\` | ACL-hardened runtime directory where stamped decoy copies are deployed and cleaned up on shutdown. |
| `%ProgramData%\VaccinationService\Logs\` | Daily service logs (`ServiceLog_YYYY-MM-DD.txt`). |
| `%ProgramData%\VaccinationService\Dumps\` | Forensic minidumps (`.dmp`) captured via the **Suspend** Toast action. |
| `%LocalAppData%\VaccinationService\` | Per-user notification suppression rules (`suppressions.json`) and generated Toast action icons. |

Every defense layer in `vaccines.json` can be toggled independently (`EnableDecoyRegistryKeys`, `EnableDecoyMutexes`, `EnableDecoyPipes`, `EnableDecoyFiles`, `EnableHoneyFiles`, `EnableHoneyFileSacl`, `EnableDummyPorts`, `EnableEtwKillerMonitor`, `AttributionDelayMs`, and per-goat `Enabled`, `Subdirectory`, `IconAccentHex`, `WindowTitle`, `WindowClass`, and PE metadata fields).

---

## Security Design Highlights

- **Symlink / Junction Defense**: Every directory and file operation under `%ProgramFiles%` and `%ProgramData%` checks for reparse points along the path (`SecurityHelpers.EnsureNoReparsePointsInPath`) to prevent local privilege escalation via symlink/junction attacks.
- **ACL Hardening**: `%ProgramData%\VaccinationService\Binaries` is hardened when running as a service (`SYSTEM` & `Administrators`: Full Control; `Authenticated Users`: Read & Execute only).
- **Hardware Registry Guardrails**: Explicitly blocks creating/modifying sensitive system keys (`SYSTEM\CurrentControlSet\Services\Disk`, `HARDWARE\DESCRIPTION`, `HARDWARE\ACPI`, `SAM`, `SECURITY`).
- **Critical Process Protection**: Suspend/Terminate incident-response actions block critical OS processes (`System`, `csrss`, `lsass`, `winlogon`, `services`, `smss`, `wininit`, `VaccinationService`) to prevent accidental system instability.
- **Reversible Network Isolation**: Emergency firewall isolation blocks non-loopback IPv4/IPv6 traffic using tagged rules that can be reverted with one click from the Toast notification or tray menu.

---

## Solution Projects

| Project | Type | Purpose |
| :--- | :--- | :--- |
| **VaccinationCommon** | Class Library (`.NET 4.8`) | Shared config (`VaccineConfig`), paths (`VaccinePaths`), bidirectional IPC DTOs (`NotificationEvent`, `IpcCommand`), PE static analyzer & ASCII/Unicode string extractor (`PeForensicAnalyzer`), live process forensics & `pe-sieve`-style hook scanner (`ProcessForensicsService`, `ProcessHookScanner`), CLI scan parser (`ScanCliOptions`), symlink/ACL `SecurityHelpers`, suppression rules, pure-C# PE `RT_VERSION` stamper (`VersionResourceWriter`), and PE `RT_ICON`/`RT_GROUP_ICON` stamper (`IconResourceWriter`). |
| **GoatExe** | WinExe (`.NET 4.8`) | Self-contained, zero-dependency decoy binary. Creates an invisible, off-screen Win32 window with the exact impersonated Window Class and Window Title passed via environment variables, then scrubs those env vars. |
| **VaccinationService** | Windows Service / Console (`.NET 4.8`) | Orchestrates decoy processes, registry/mutex/pipe/port/honey-file decoys, Sysmon/ETW attribution, network isolation, Gaming Mode pause/resume, `-Install`/`-Uninstall` and `--scan-pid`/`--scan-file` CLI modes, and bidirectional Named Pipe IPC. |
| **VaccinationNotifier** | WinForms Tray App (`.NET 4.8`) | User-land system tray companion that displays interactive native Windows 10/11 Toast Notifications, Process Investigation UI (also launchable standalone via `--scan-pid`/`--scan-file`), Suppression Rules manager, and Gaming / Anti-Cheat Pause Mode controls. |
| **Chupacabra** | Console App (`.NET 4.8`) | Test harness that inspects active decoys (Window Title, Window Class, PE metadata) and simulates malware terminating them. |
| **VaccinationService.Tests** | Console Test Runner (`.NET 4.8`) | Automated unit and end-to-end integration test suite (19 tests). |

---

## Contributing, License & Disclaimer

Issues, pull requests, and new decoy profiles or detection ideas are welcome!

- Please test changes with `.\compile.ps1 -Clean -RunTests` before opening a PR.
- Released under the [MIT License](LICENSE).
- VaccinationService is intended strictly for **authorized defensive use, research, and testing** on systems you own or have explicit permission to protect.
