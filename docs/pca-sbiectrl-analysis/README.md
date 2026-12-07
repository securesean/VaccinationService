# Root Cause Analysis & Lessons Learned: Windows 11 PCA Hard-Block on Goat `SbieCtrl.exe`

## Executive Summary

When **VaccinationService** was launched on Windows 11 (24H2+), its `SbieCtrl.exe` decoy ("goat") process triggered a **Windows Program Compatibility Assistant (PCA)** hard block (`pcaui.exe`), directing the user to the official Sandboxie website while VaccinationService reported that `SbieCtrl.exe` was terminated without an identifiable killer/parent process.

**Why a manually created `SbieCtrl.exe` ran fine while the goat `SbieCtrl.exe` was blocked:**
Microsoft's built-in Application Compatibility Shim Database (`C:\Windows\apppatch\sysmain.sdb`) contains a Windows 11 24H2+ (`GE24H2`) **hard-block rule** (`EXE_ID = {bb1631a8-d188-44e9-9998-be14c18ab24c}`) for legacy **Sandboxie Classic <= 5.68.0** (which caused BSODs/compatibility failures on Windows 11 24H2). That rule does **not** match on filename alone — it requires a **conjunction of four conditions**:

1. **OS version** >= Windows 11 24H2 (`DEST_OS_GTE = "GE24H2"`)
2. **Executable filename** == `SbieCtrl.exe` (`TAG_NAME`)
3. **PE `RT_VERSION` `CompanyName`** matches wildcard `*Sandboxie*` (`TAG_COMPANY_NAME`)
4. **PE `VS_FIXEDFILEINFO` binary `ProductVersion`** <= `5.68.0.65535` (`TAG_UPTO_BIN_PRODUCT_VERSION = 0x000500440000FFFF`)

Because `VersionResourceWriter.StampVersionInfo()` faithfully stamped `GoatCatalog`'s metadata (`CompanyName = "Sandboxie-Plus"`, `ProductVersion = "5.68"` -> binary `5.68.0.0`) onto the deployed `SbieCtrl.exe`, it hit **all four criteria** of Microsoft's hard-block rule. A manually created/unstamped `SbieCtrl.exe` lacks `CompanyName = "*Sandboxie*"` (and/or has a different version resource), so `apphelp.dll` does not match it.

**Immediate mitigation applied:** `SbieCtrl.exe` has been set to `Enabled = false` by default in `VaccinationCommon/GoatCatalog.cs` (remaining in the catalog for opt-in use), and all 31 remaining default-enabled goat profiles were audited against live `apphelp.dll!SdbGetMatchingExe` with **0 hits**.

---

## 1. How Windows Found and Stopped `SbieCtrl.exe`

```mermaid
flowchart TD
    A["VaccinationService: DeployAndStartGoat(SbieCtrl.exe)"] --> B["VersionResourceWriter.StampVersionInfo()<br/>CompanyName='Sandboxie-Plus', ProductVersion=5.68.0.0"]
    B --> C["UserSessionLauncher -> CreateProcessAsUserW()<br/>kernelbase!CreateProcessInternalW"]
    C --> D["NtCreateUserProcess creates suspended EPROCESS + PID"]
    D --> E["BasepCheckAppCompat -> apphelp!ApphelpCheckRunAppEx"]
    E --> F["SdbGetMatchingExe queries C:\\Windows\\apppatch\\sysmain.sdb<br/>DB GUID {11111111-1111-1111-1111-111111111111}"]
    F --> G{"All 4 criteria match?<br/>OS>=24H2 & Name=SbieCtrl.exe &<br/>Company=*Sandboxie* & Ver<=5.68.0.65535"}
    G -- "No (Manual bare SbieCtrl.exe)" --> H["Process resumes normally"]
    G -- "Yes (GoatCatalog v5.68 SbieCtrl.exe)" --> I["TAG_EXE {bb1631a8-d188-44e9-9998-be14c18ab24c}<br/>PROBLEMSEVERITY = 2 (APPHELP_HARDBLOCK)"]
    I --> J["Resolve SUMMARY_MSG_RC_ID 10002<br/>from C:\\Windows\\apppatch\\en-US\\AcRes.dll.mui"]
    J --> K["Spawn pcaui.exe with -g -x -a -v -s -n 2 -f 2289826 -k 0 -e ...<br/>(Learn More -> fwlink 2289826 -> Sandboxie-Plus.com)"]
    I --> L["Execution blocked / terminated<br/>(STATUS_APPHELP_BLOCK 0xC000035D)"]
    L --> M["KillerInvestigator finds no 3rd-party PROCESS_TERMINATE<br/>(OS-internal / csrss / svchost filtered out)"]
```

### Exact Rule Extracted from `C:\Windows\apppatch\sysmain.sdb`

Querying `C:\Windows\apppatch\sysmain.sdb` directly via `apphelp.dll` (`SdbOpenDatabase` / `SdbGetFirstChild`) reveals two rules for `SbieCtrl.exe` — an older `20H1` soft-block (`<= 5.33.1.65535`, `Sandboxie Holdings*`) and the `GE24H2` **hard-block** that matched our goat:

```text
EXE [0x7007]
  NAME [0x6001]              = "SbieCtrl.exe"
  APP_NAME [0x6006]          = "Sandboxie Classic"
  VENDOR [0x6005]            = "Sandboxie-Plus.com"
  EXE_ID [0x9004]            = {bb1631a8-d188-44e9-9998-be14c18ab24c}
  APP_ID [0x9011]            = {e1a3a7bb-637f-4b6b-a7a0-0ca6103502cc}
  DEST_OS_GTE [0x6036]       = "GE24H2"
  APPHELP [0x700D]
    FLAGS [0x4017]             = 0x00000001 (1)
    PROBLEMSEVERITY [0x4010]   = 0x00000002 (2)          # APPHELP_HARDBLOCK
    HTMLHELPID [0x4015]        = 0x00000000 (0)
    APP_NAME_RC_ID [0x4024]    = 0x00000000 (0)
    VENDOR_NAME_RC_ID [0x4025] = 0x00000000 (0)
    SUMMARY_MSG_RC_ID [0x4026] = 0x00002712 (10002)      # AcRes.dll.mui string #10002
    FW_LINK_ID [0x4056]        = 0x0022F0A2 (2289826)    # go.microsoft.com/fwlink/?LinkId=2289826
  MATCHING_FILE [0x7008]
    NAME [0x6001]                      = "*"             # Self-match on the launched PE
    COMPANY_NAME [0x6009]              = "*Sandboxie*"
    UPTO_BIN_PRODUCT_VERSION [0x5006]  = 0x000500440000FFFF (version 5.68.0.65535)
```

### Why the Goat Matched vs. Why a Manual `SbieCtrl.exe` Did Not

| Criterion in `sysmain.sdb` | Goat `SbieCtrl.exe` (`GoatCatalog.cs`) | Manual / Unstamped `SbieCtrl.exe` | Match? |
|---|---|---|---|
| `DEST_OS_GTE = "GE24H2"` | Windows 11 24H2+ | Windows 11 24H2+ | Both match |
| `NAME = "SbieCtrl.exe"` | `SbieCtrl.exe` | `SbieCtrl.exe` | Both match |
| `COMPANY_NAME = "*Sandboxie*"` | `"Sandboxie-Plus"` (**MATCH**) | `""` or non-Sandboxie (**NO MATCH**) | Goat only |
| `UPTO_BIN_PRODUCT_VERSION <= 5.68.0.65535` | `5.68.0.0` (`0x0005004400000000`, **MATCH**) | `1.0.0.0` (or other) | Goat only (conjunction) |

### Why the Alert Said the Killer / Parent Process Could Not Be Identified

1. **OS-internal AppCompat termination instead of an external `TerminateProcess`:** When an executable hits an `APPHELP_HARDBLOCK` (`PROBLEMSEVERITY = 2`), the Windows Application Compatibility engine aborts execution (`STATUS_APPHELP_BLOCK` = `0xC000035D`) inside `CreateProcessInternalW` / OS loader / `csrss.exe` / `PcaSvc` (`svchost.exe`). No third-party process calls `OpenProcess(..., PROCESS_TERMINATE)` against the goat.
2. **Filtered benign OS handle openers:** Even when `csrss.exe`, `svchost.exe` (hosting `PcaSvc`), or `VaccinationService.exe` holds a handle during process teardown, `KillerInvestigator.BenignHandleOpeners` intentionally excludes `VaccinationService.exe`, `csrss.exe`, `svchost.exe`, `services.exe`, `lsass.exe`, `wininit.exe`, and `MsMpEng.exe`. Consequently, attribution returns `null`, and the alert reports an unexpected kill with no identifiable actor/parent.

---

## 2. `pcaui.exe` Command-Line Breakdown (Binary-Verified)

Inside `C:\Windows\System32\apphelp.dll`, the exact UTF-16 format string used to construct the `pcaui.exe` invocation is:

```text
"%s" -g %s -x %s -a "%s" -v "%s" -s "%s" -n %d -f %d -k %d
```

with optional appended switches (`-p "%s"`, `-e "%s"`, `-u "%s"`).

Here is the exact observed command line and what **every single argument** does, verified directly against `C:\Windows\System32\pcaui.exe` (argument parser), `C:\Windows\System32\apphelp.dll`, `C:\Windows\apppatch\sysmain.sdb`, and `C:\Windows\apppatch\en-US\AcRes.dll.mui`:

```text
"C:\Windows\system32\pcaui.exe"
  -g {11111111-1111-1111-1111-111111111111}
  -x {bb1631a8-d188-44e9-9998-be14c18ab24c}
  -a "Sandboxie Classic"
  -v "Sandboxie-Plus.com"
  -s "This app can't run because it causes security or performance issues on Windows. A new version may be available. Check with your software provider for an updated version that runs on this version of Windows."
  -n 2
  -f 2289826
  -k 0
  -e "C:\ProgramData\VaccinationService\Binaries\Sandboxie\SbieCtrl.exe"
```

| Argument | Observed Value | SDB Source Tag | Verified Function in `pcaui.exe` |
|---|---|---|---|
| *(executable)* | `"C:\Windows\system32\pcaui.exe"` | `%systemroot%\system32\pcaui.exe` | **Program Compatibility Assistant UI** — renders the Windows compatibility warning/block dialog (using `pcaui.dll` XAML/WinUI templates or toast notifications). |
| `-g` | `{11111111-1111-1111-1111-111111111111}` | `TAG_DATABASE_ID` (`GUID_SYSMAIN_SDB`) | **Shim Database GUID.** The canonical all-ones GUID identifies Windows' built-in master database `C:\Windows\apppatch\sysmain.sdb`. Copied as a string (max 64 wide chars) for telemetry and `AppCompatFlags` tracking. |
| `-x` | `{bb1631a8-d188-44e9-9998-be14c18ab24c}` | `TAG_EXE_ID` (`0x9004`) | **Executable Rule Entry GUID.** Parsed into a 16-byte binary `GUID` via `RtlGUIDFromString`. Uniquely identifies the matched `TAG_EXE` rule inside `sysmain.sdb` (also used to key `"Don't show this message again"` suppression under `HKCU\...\AppCompatFlags\Compatibility Assistant\UI`). |
| `-a` | `"Sandboxie Classic"` | `TAG_APP_NAME` (`0x6006`) | **Application Name.** Displayed in the PCA dialog header/body (`AppNameAndVendor` XAML `TextBlock`). |
| `-v` | `"Sandboxie-Plus.com"` | `TAG_VENDOR` (`0x6005`) | **Vendor / Publisher Name.** Displayed alongside the application name in the PCA dialog UI. |
| `-s` | `"This app can't run because it causes security or performance issues on Windows..."` | `TAG_SUMMARY_MSG_RC_ID = 10002` (`0x2712`) | **Summary Message Text.** `apphelp.dll` loads string resource `10002` from `C:\Windows\apppatch\en-US\AcRes.dll.mui` and passes it to `pcaui.exe` to render as the dialog's `SubDescription`. |
| `-n` | `2` | `TAG_PROBLEMSEVERITY` (`0x4010`) | **Block / Dialog Type** (alias `-b` inside `pcaui.exe`). Controls which dialog layout and buttons `pcaui.exe` displays: **`1`** = Soft Block / Minor Problem (shows *"Run the program without getting help"*), **`2`** = **Hard Block** (`APPHELP_HARDBLOCK` — shows *"This app can't run on this device"* with **no** Run button), **`4`** = Reinstall required, **`8`** / **`16`** = additional AppHelp modes, **`1000`–`1008`** = PCA service notifications (driver blocks, HVCI/memory integrity, Administrator Protection, legacy TLS, etc.). |
| `-f` | `2289826` (`0x0022F0A2`) | `TAG_FW_LINK_ID` (`0x4056`) | **Microsoft FWLink ID** (parsed via base-10 `wcstoul`). **Not** a bitmask! `pcaui.exe` formats this integer into `https://go.microsoft.com/fwlink/?LinkId=2289826` for the **"Learn more"** button, which redirects directly to the official Sandboxie-Plus website. |
| `-k` | `0` | `TAG_KB_ARTICLE_ID` (`0x4057`) | **Microsoft Support KB Article ID** (parsed via base-10 `wcstoul`). When non-zero, `pcaui.exe` formats `https://support.microsoft.com/kb/%d`. Value `0` indicates no KB article is attached, so `pcaui.exe` uses `-f` (`fwlink`) instead. |
| `-e` | `"C:\ProgramData\VaccinationService\Binaries\Sandboxie\SbieCtrl.exe"` | Launched image path | **Target Executable Path** (max `MAX_PATH` = 260 chars). Identifies the blocked binary for dialog context, ETW/PCA telemetry, and Program Compatibility Troubleshooter links. |

*(Additional optional switches supported by `apphelp.dll` / `pcaui.exe` but omitted here: `-p "<StoreId>"` for `https://apps.microsoft.com/webpdp/app/%s`, and `-u "<Url>"` for a direct help URL.)*

---

## 3. Audit of All Other Default-Enabled Goats Against `sysmain.sdb`

We scanned all 32 originally default-enabled goats in `GoatCatalog.cs` both statically against `C:\Windows\apppatch\sysmain.sdb` and dynamically via `apphelp.dll!SdbGetMatchingExe` after stamping each binary with `VersionResourceWriter`:

| Goat Executable | Present in `sysmain.sdb`? | `sysmain.sdb` `MATCHING_FILE` Requirement | Live `SdbGetMatchingExe` Result |
|---|---|---|---|
| `SbieCtrl.exe` *(now disabled)* | Yes (`GE24H2`, Severity `2`) | `COMPANY_NAME="*Sandboxie*"`, `ProductVersion <= 5.68.0.65535` | **MATCH (Hard Block)** |
| `bdagent.exe` | Yes (`TH1`, Severity `2`) | Requires sibling `bdmcon.exe` (`SOFTWIN S.R.L.`, `<= 10.1.0.0`) | Clean (no match) |
| `kav.exe` | Yes (`TH1`, Severity `2`) | `COMPANY_NAME="Kaspersky Lab"`, `FileDescription="Kaspersky Anti-Virus GUI Part"`, `<= 5.0.0.0` (ours is `21.17`) | Clean (no match) |
| `mcshield.exe` | Yes (`TH1`, Severity `1`) | `COMPANY_NAME="Network Associates, Inc."`, `<= 8.x` (ours is `10.7`) | Clean (no match) |
| `SentinelAgent.exe` | Yes (`19H1`, Severity `2`) | `COMPANY_NAME="SentinelOne*"`, `PRODUCT_NAME="Sentinel Agent"`, `<= 1.x` (ours is `23.4`) | Clean (no match) |
| All other 27 default goats | No `APPHELP` block entries | — | Clean (no match) |

**Result:** After disabling `SbieCtrl.exe` by default, **0 of the 31 default-enabled goats** match any rule in Windows' `sysmain.sdb`.

---

## 4. Verification Script

Run [`Test-PcaAppCompatBlock.ps1`](./Test-PcaAppCompatBlock.ps1) on Windows 10/11 to empirically reproduce and verify every assumption above **without** triggering any GUI pop-ups:

```powershell
# Standard safe verification (queries sysmain.sdb, AcRes.dll.mui, and apphelp.dll!SdbGetMatchingExe)
.\docs\pca-sbiectrl-analysis\Test-PcaAppCompatBlock.ps1

# Also verify the Microsoft FWLink 2289826 HTTP redirect header
.\docs\pca-sbiectrl-analysis\Test-PcaAppCompatBlock.ps1 -VerifyFwLink

# Optional: interactively launch Case A (unstamped) and Case B (v5.68 stamped) to observe live PCA blocking
.\docs\pca-sbiectrl-analysis\Test-PcaAppCompatBlock.ps1 -LiveLaunchTest
```

The script tests six controlled PE variations against live `apphelp.dll!SdbGetMatchingExe`:
- **Case A:** Bare unstamped `SbieCtrl.exe` -> **NO MATCH**
- **Case B:** `GoatCatalog` stamped `SbieCtrl.exe` (`Sandboxie-Plus`, `5.68`) -> **HARD BLOCK MATCH `{bb1631a8-d188-44e9-9998-be14c18ab24c}`**
- **Case C1:** Boundary `ProductVersion = 5.68.0.65535` -> **MATCH** (proves inclusive ceiling `0x000500440000FFFF`)
- **Case C2:** `ProductVersion = 5.68.1.0` -> **NO MATCH** (proves bumping above `5.68.0.65535` clears the block)
- **Case D:** `CompanyName = "David Xanatos"`, `ProductVersion = 5.68` -> **NO MATCH** (proves `*Sandboxie*` wildcard requirement)
- **Case E:** Exact Case B metadata renamed to `NotSbieCtrl.exe` -> **NO MATCH** (proves `NAME = "SbieCtrl.exe"` requirement)

---

## 5. Lessons Learned & Future Guardrails

1. **Realistic PE `RT_VERSION` impersonation activates Windows AppCompat matching:**
   Stamping authentic `CompanyName`, `ProductName`, and `VS_FIXEDFILEINFO` version quads makes goat binaries far more convincing to evasive malware — *and* makes them match Microsoft's `sysmain.sdb` compatibility rules! Filename alone is rarely enough to trigger an AppCompat block, which is why quick manual filename tests can miss it.
2. **Version numbers in `GoatCatalog.cs` matter — avoid legacy or blocked version ceilings:**
   Windows Update periodically pushes new `DEST_OS_GTE` hard-block rules into `sysmain.sdb` for security/virtualization/driver-bearing tools (antivirus, EDR, sandboxes, debuggers) when older versions cause BSODs on new Windows feature updates (e.g., 24H2). Always choose version numbers **above** known incompatible releases (e.g., if `SbieCtrl.exe` is ever re-enabled in the future, bumping `FileVersion`/`ProductVersion` to `5.70.x+` or `5.69+` avoids `{bb1631a8-d188-44e9-9998-be14c18ab24c}` — though future Windows updates could add newer ceilings).
3. **Pre-flight test every new or updated goat profile with `apphelp.dll!SdbGetMatchingExe`:**
   Querying `SdbGetMatchingExe` is fast, read-only, requires no elevation, and produces zero pop-ups. Running a pre-flight AppCompat check (like `Test-PcaAppCompatBlock.ps1` or an automated unit test) catches `sysmain.sdb` collisions before shipping a release.
4. **Understand OS-initiated kills vs. malware kills:**
   Because `KillerInvestigator` filters out `csrss.exe`, `svchost.exe`, and `VaccinationService.exe`, an OS-enforced AppCompat hard block (`STATUS_APPHELP_BLOCK` = `0xC000035D`) looks like an unattributed goat termination and can cause a respawn/popup loop if `AutoRespawnKilledGoats` is enabled. Recognizing exit code `0xC000035D` (`-1073740963`) or `ERROR_CANCELLED` (`1223`) as an OS AppCompat block (rather than malware termination) is a valuable future resilience enhancement for `VaccinationService`.
5. **Verify undocumented Windows switches against the actual binary, not generic web guesses:**
   Multiple online summaries misidentify `pcaui.exe -f 2289826` as a composite bitmask flag (`0x22F0A2`) and misstate `PROBLEMSEVERITY` levels. Inspecting `sysmain.sdb`, `AcRes.dll.mui`, `apphelp.dll`, and `pcaui.exe` directly gives 100% ground-truth answers in seconds.
