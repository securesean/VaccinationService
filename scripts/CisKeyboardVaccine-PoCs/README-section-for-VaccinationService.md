## PoC Study: Does the Keyboard Vaccine Actually Defend? (T1614.001)

To answer this, 20 proof-of-concept scripts were built and executed on a live host with the vaccine
active (`GetKeyboardLayoutList` → `0x0409, 0x0419`). The "Russian check" used by real malware
(MITRE ATT&CK T1614.001) splits into three families — and a keyboard-layout vaccine covers exactly one of them:

| Family | Checks (API / source) | Malware using it | Result with vaccine |
| :-- | :-- | :-- | :-- |
| **A. Installed-layout list** | `GetKeyboardLayoutList`, native `win32u!NtUserGetKeyboardLayoutList`, reg `HKCU\Keyboard Layout\Preload`, .NET `InputLanguage.InstalledInputLanguages`, `Get-WinUserLanguageList` | SynAck, Cuba, Conficker.A, DarkSide, Zeus Panda, DEATHRANSOM | ✅ **DEFENDED** — 0x0419 appears in the list, malware exits |
| **B. Active layout only** | `GetKeyboardLayout(0)` / `GetKeyboardLayoutName` (reads the thread's active HKL, not the list) | Clop, MarkiRAT, S-Type | ❌ Not defended — active layout stays `0x0409`; the vaccine adds layouts but doesn't activate them (switching to RU with Win+Space defeats it) |
| **C. UI / install / locale** | `GetSystemDefaultUILanguage` (install-time, never changes), `GetUserDefaultUILanguage`, `GetSystemDefaultLangID` / `GetUserDefaultLangID`, `GetLocaleInfoEx` ISO 639/3166 codes, reg `HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language\InstallLanguage`, `chcp`, `GetTextCharset` | REvil, LockBit 2.0/3.0, Maze, Ryuk, Swizzor, IcedID, SafePay, Ragnar Locker | ❌ Not defended — reads install/display settings; only Russian-installed Windows defeats this family |

Measured on the test host: every family-A check returned a list containing `0x0419`; family B saw
`0x04090409` / `'00000409'`; family C returned `0x0409` / `en-US` / code page `437` / `ANSI_CHARSET (0x0)`.
Suite score: **5 DEFENDED / 15 NOT DEFENDED / 0 errored**.

Technical findings from the study:
- `HKLM\SYSTEM\CurrentControlSet\Control\Keyboard Layouts` enumerates **all 218 layouts Windows supports**
  (Russian included) on every machine — malware checking that key alone flags any host, vaccinated or not.
- HKCU-based checks are **per-account**: malware running as SYSTEM (service context) has its own keyboard
  list and never sees the user's vaccine.
- `Set-WinUserLanguageList -Force` broke `GetLocaleInfoEx(NULL)` (`LOCALE_NAME_USER_DEFAULT`) on the test
  profile: it now resolves to the **invariant locale** (ISO639 `iv`, err 203) instead of `en-US`.
  Robust code should resolve the name via `GetUserDefaultLocaleName()` first.
- API gotcha: `LOCALE_SLANGUAGE` is **not** `0x000E` (that is `LOCALE_SDECIMAL`, returns `.`);
  use `LOCALE_SENGLANGUAGE` (`0x1001`) or `LOCALE_SISO639LANGNAME` (`0x59`).

**Verdict:** the vaccine is effective deterrence against the most common family (installed-layout
enumeration), but it is a *partial* defense — Clop-style active-layout checks and REvil/LockBit-style
UI-language checks still see a non-Russian machine.
