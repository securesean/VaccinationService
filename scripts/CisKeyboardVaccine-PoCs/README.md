# CIS Keyboard Vaccine — Detection-Technique PoC Suite

Tested: 2026-12-05 on this machine, with `Manage-CisKeyboardVaccine.ps1` (VaccinationService)
**vaccine ACTIVE** (`GetKeyboardLayoutList` returns `0x0409, 0x0419`).

Research question: *does adding a Russian keyboard layout actually defend against the ways
malware checks for "Russian"?* (MITRE ATT&CK T1614.001 — System Language Discovery.)

## The three families of "Russian check"

**A. Installed-layout LIST checks — the vaccine WORKS here** (this is what the script targets):
`GetKeyboardLayoutList` (SynAck, Cuba, Conficker.A, DarkSide, Zeus Panda, DEATHRANSOM),
its native twin `NtUserGetKeyboardLayoutList` (win32u, used by direct-syscall implants),
the registry mirror `HKCU\Keyboard Layout\Preload` (Cuba, Spark), the .NET
`InputLanguage.InstalledInputLanguages` wrapper, and `Get-WinUserLanguageList` (the exact
store `Set-WinUserLanguageList` modifies).

**B. ACTIVE-layout checks — vaccine does NOT help**:
`GetKeyboardLayout(0)` / `GetKeyboardLayoutName` read only the layout active on the thread
(Clop, MarkiRAT, S-Type). The vaccine adds a layout but leaves en-US active, so these still
see 0x0409. Only manually switching to the RU layout (Win+Space) defeats them — at the cost
of typing in Cyrillic.

**C. UI-language / locale / install-language checks — vaccine does NOT help**:
`GetSystemDefaultUILanguage` (install-time UI language — never changes; REvil, LockBit,
DarkSide), `GetUserDefaultUILanguage` (display language; Maze, REvil, SafePay),
`GetSystemDefaultLangID` / `GetUserDefaultLangID` (system/user locale; Swizzor, DarkSide),
`GetLocaleInfoEx` ISO codes (SafePay), `HKLM\...\Control\Nls\Language\InstallLanguage`
(Ryuk), console code page `chcp` (IcedID), `GetTextCharset` (Clop's double-check),
`GetThreadUILanguage` / `CultureInfo.InstalledUICulture`. These read install/display/locale
settings that a keyboard layout cannot change — the famous "you'd have to reinstall Windows
in Russian" caveat (Marco Ermini on DarkSide) applies to this whole family.

## Results on this machine (Run-AllPoCs.ps1 output)

| PoC | Check | Family seen here | Verdict |
|-----|-------|------------------|---------|
| 01 | `GetKeyboardLayoutList` | 0x0409, **0x0419** | **DEFENDED** |
| 02 | `GetKeyboardLayout(0)` active HKL | 0x04090409 | NOT DEFENDED |
| 03 | `GetKeyboardLayoutName` | '00000409' | NOT DEFENDED |
| 04 | Reg `HKCU\Keyboard Layout\Preload` | 00000409, **00000419** | **DEFENDED** |
| 05 | Reg `HKLM\...\Control\Keyboard Layouts` | 218 subkeys, incl. 00000419 | NOT DEFENDED (see note) |
| 06 | `NtUserGetKeyboardLayoutList` (win32u) | 0x0409, **0x0419** | **DEFENDED** |
| 07 | .NET `InputLanguage.InstalledInputLanguages` | 0x0409, **0x0419** | **DEFENDED** |
| 08 | `GetSystemDefaultUILanguage` | 0x0409 | NOT DEFENDED |
| 09 | `GetUserDefaultUILanguage` | 0x0409 | NOT DEFENDED |
| 10 | `GetSystemDefaultLangID` | 0x0409 | NOT DEFENDED |
| 11 | `GetUserDefaultLangID` | 0x0409 | NOT DEFENDED |
| 12 | `GetLocaleInfoEx` ISO639/3166 | 'en'/'US' | NOT DEFENDED |
| 13 | `GetLocaleInfoW` SENGLANGUAGE | 'English' | NOT DEFENDED |
| 14 | Reg `Nls\Language\InstallLanguage` | '0409' | NOT DEFENDED |
| 15 | `chcp` console code page | 437 | NOT DEFENDED |
| 16 | `GetTextCharset` (GetDC) | 0 (ANSI_CHARSET) | NOT DEFENDED |
| 17 | `GetThreadUILanguage` | 0x0409 | NOT DEFENDED |
| 18 | `CultureInfo.InstalledUICulture` | 'en-US' | NOT DEFENDED |
| 19 | `Get-WinSystemLocale` | en-US | NOT DEFENDED |
| 20 | `Get-WinUserLanguageList` | en-US + **ru** | **DEFENDED** |

**Score: 5 DEFENDED / 15 NOT DEFENDED / 0 errored.**

## Verdict on the vaccine

- It defends exactly the **most common** family (installed-layout enumeration) — SynAck,
  Cuba, Conficker.A, DarkSide-style checks will see Russian and exit. That is real deterrence.
- It does **not** defend family B (active layout, e.g. Clop) or family C (UI/install language,
  e.g. REvil/LockBit/Ryuk). A malware sample from family C still sees 0x0409 and runs.
- PoC05 note: `HKLM\...\Keyboard Layouts` lists **all 218 layouts Windows supports** (incl.
  Russian) on every machine — a malware check on that key alone flags *any* host, vaccinated
  or not; it is not something the vaccine can change (nor needs to).
- Practical caveats:
  - HKCU-based checks are **per-account**: malware running as SYSTEM (service context) sees
    SYSTEM's HKCU, not yours.
  - The vaccine adds a visible taskbar language indicator (the script warns about this).
  - Some malware checks timezone/GeoID instead — unaffected by keyboards.

## Machine quirks found while testing (worth knowing)

1. `GetLocaleInfoEx(NULL /*LOCALE_NAME_USER_DEFAULT*/, ...)` resolves to the **invariant
   locale** on this profile (ISO639='iv', err 203) instead of en-US — likely a side effect of
   `Set-WinUserLanguageList -Force` rewriting the MUI profile. Robust malware (and PoC12)
   resolve the name via `GetUserDefaultLocaleName()` first; that returns 'en-US' correctly.
2. `LOCALE_SLANGUAGE` is **not** 0x000E — 0x000E is `LOCALE_SDECIMAL` (returns '.'). Use
   `LOCALE_SENGLANGUAGE` (0x1001) or `LOCALE_SISO639LANGNAME` (0x59). (PoC13 documents this.)
3. The GAC `System.Windows.Forms.dll` on this build exposes `InputLanguage.Handle`/`LayoutName`
   instead of the documented `LgId`/`Layout` — PoC07 handles both.
4. PowerShell 5.1's `Get-WinUserLanguageList` returns entries with empty `Id`/`LayoutIds`
   (CIM quirk); `LanguageTag` is what to trust.

## Files

- `PoC01..PoC20_*.ps1` — one self-contained PoC per technique (each prints raw values + VERDICT).
- `Run-AllPoCs.ps1` — runs all PoCs in fresh processes and prints the summary.

## Sources

- MITRE ATT&CK T1614.001 (Ryuk registry check, SynAck/Cuba/DarkSide API checks, Bazar, Clop,
  LockBit 2.0/3.0, REvil/Sodin exclusion list, Maze, DEATHRANSOM, GlassWorm strings).
- McAfee Clop writeup (GetKeyboardLayout + GetTextCharset double-check).
- ESET/Swizzor (GetSystemDefaultLangID == 0x419), Conficker.A (0x422 Ukrainian).
- IcedID `cmd /c chcp` console-country check; SafePay ISO-code checks.
- Marco Ermini's DarkSide analysis (GetSystemDefaultUILanguage never changes).
