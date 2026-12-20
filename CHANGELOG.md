# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.7.2] - 2026-12-20

### Added
- A module that redefines a function the rest of the scan uses gets a warning when it loads, so a `Check-*.ps1` dropped into `modules` cannot quietly replace a shared helper (#56)

### Changed
- The HTML report is built by smaller renderers that pass every value from the scan through one escaping helper, with static CSS and script. Reports with many findings are generated faster: 3,000 findings take about 10 s instead of 39 s on PowerShell 5.1 (#82)

### Fixed
- The report's copy button copied a quoted system command with its closing quote, for example `netsh winhttp show proxy'` (#94)

### Internal
- Helpers used by only one module live in that module, and the harness fails when a function name is defined in two files (#56)
- Each harness section starts without the previous section's mocks, and every scan the harness starts uses a fixed test config instead of the local `config.json` (#58)
- Tests for the WMI persistence, ghost and hidden scheduled task, AMSI, ETW and unknown root CA detections (#74)
- The harness no longer leaves a folder it cannot delete in `%TEMP%` after each run (#95)
- The website's sample output generator works again after the helper move, and stops when a demo scan records a check error
- README: console-style header, module scan card and dividers

## [0.7.1] - 2026-12-18

### Security
This release fixes the following published advisory (all versions before 0.7.1 are affected; upgrade to 0.7.1):
- [GHSA-rp83-gr88-hf5v](https://github.com/TMHSDigital/Am-I-Hacked/security/advisories/GHSA-rp83-gr88-hf5v) (low): Pinned baseline that has been deleted or moved is reported only as INFO

- **Elevated scans refuse files non-administrators can change** -- when the window is elevated and the scripts, modules or config the scan would load can be changed by a non-administrator account, the scan prints those paths and exits with code 4 before loading anything else. `-AllowWritableToolFolder` scans anyway, records `AIH-GEN-TOOL-FOLDER-WRITABLE` and ends INCOMPLETE. A writable baseline is still only a WARNING. The quick start now installs to `C:\Program Files\Am-I-Hacked` (#90)
- **The cached Microsoft root list is verified before it is trusted** -- the authroot CTL that decides which root certificates count as part of the Microsoft root program must carry a valid signature that chains to a Microsoft root, and its roots are read from the list's structure instead of by pattern matching. A list that fails is not trusted and is reported as CRITICAL (`AIH-DE-AUTHROOT-CTL-INVALID`, 122 rules in total) (#91)
- **A pinned baseline that is missing is no longer just an INFO** -- a scan with `-BaselineHash` whose baseline file was deleted or moved raises a WARNING (`AIH-GEN-BASELINE-NOT-FOUND`) and ends INCOMPLETE (exit 3 in `-CIMode`), so deleting the baseline cannot quietly switch change detection off. Without `-BaselineHash`, a missing baseline is still the INFO `No Baseline Found`
- **Baselines written by an elevated scan are read-only for your account** -- Administrators and SYSTEM keep full control, and a reports folder created by an elevated scan (and the tool's own `reports` folder on every elevated scan) lets your account add and remove reports but not delete the baseline or rename the folder. The writable-baseline WARNING now also counts a folder your account can delete from, so it stops once the baseline is created again from an elevated window. A scan without elevation can no longer replace a baseline an elevated scan created

### Fixed
- The summary rows of the `-CIMode` verdict box were one column short of its border (#92)

## [0.7.0] - 2026-12-16

### Breaking changes
- **Exit code 3 (INCOMPLETE)** -- when a module crashes, a data source cannot be queried, a CIM query times out or `config.json` cannot be read, the verdict is INCOMPLETE and `-CIMode` exits with 3 instead of reporting CLEAN. So do a `-ConfigPath` that does not exist, a `-CompareTo` file that cannot be read and an output file that cannot be written. Scans without admin rights usually end INCOMPLETE too, because the Security event log cannot be read. CI callers that treated any non-zero code as "threat found" should handle 3 separately; the reasons are in `checkErrors` in the summary (#34, #52)
- **`TrustedIPs` is empty by default** -- the old defaults were whole cloud-provider ranges that anyone can rent addresses in. Add only ranges you control
- **Narrower trust lists** -- `ProcessWhitelist` names skip the signature check only when the process runs from the Windows or Program Files folders; `TrustedAppDirs` entries match a folder directly under Program Files or your AppData folders, never part of a path and never inside temp folders; signers are trusted only when the certificate's CN or O equals a `TrustedCompanies` entry. Re-check your `TrustedAppDirs`: `"Python"` still matches `%LOCALAPPDATA%\Programs\Python\…`, but no longer `C:\Python312` or a folder of that name deeper in a path
- **`-CreateBaseline` refuses a scan with CRITICAL findings** unless `-Force` is given, and the baseline records the verdict of the scan that created it (#59)
- **Detection-rule lists in `config.json` add to the built-ins** -- `SuspiciousParentChild`, `SuspiciousTempExtensions` and `BackdoorPorts` entries are merged with the built-in rules instead of replacing them; use the new `RemoveDefaults` key to drop a built-in entry (#51)

### Added
- **`-CompareTo`** -- compare with a previous JSON export: NEW badges and new/resolved counts in the report, counts in the console and the CI summary (`changes`), and each finding's `Change` plus the `Resolved` list in the JSON export (#61)
- **Report search box**, a coverage section listing checks that could not run, and a collapsed Suppressed section with each entry's reason (#83, #53)
- **Partial results** -- an interrupted scan writes `AmIHacked_<timestamp>_partial.json` with the findings so far (#76)
- **Config validation** -- unknown keys (with a did-you-mean), wrong types and suppressions that can never match are reported (`AIH-GEN-CONFIG-INVALID`) (#52)
- **Machine-readable outputs** carry `SchemaVersion` and `Verdict`; the CI summary adds `incomplete`, `checkErrors`, `exports` (the files written), `changes` and `suppressedCritical`; the JSON export adds `CheckErrors`, `SuppressedFindings` and `Resolved`; SARIF rule text comes from `docs/RULES.md` (#60, #53)
- **More baseline coverage** -- Administrators members, Startup folder items, IFEO debuggers, WMI subscriptions and root certificates are baselined (#62); changed services, changed Run values and re-enabled accounts are flagged, as are baselines that cannot be read
- **`CimTimeoutSeconds`** -- every CIM query is bounded (default 60 s) (#44)
- **20 new rule IDs**, 121 in total (see `docs/RULES.md`)
- **New checks** -- Defender, event log and root-store states that cannot be read are reported instead of passing; unknown roots in the policy and current-user stores; listeners on LAN addresses and common ports held by unsigned programs; an elevated scan warns when its own files can be changed by non-administrators (`AIH-GEN-TOOL-FOLDER-WRITABLE`)

### Changed
- Reports, exports and baselines are readable only by the current user, Administrators and SYSTEM
- Command lines stored in findings have passwords, tokens and keys masked (#47)
- A trusted reverse-DNS name lowers a connection finding only when the name resolves back to the same address; BITS and update URLs are matched by host
- The temp-folder scan walks whole trees (bounded at 50,000 files per folder) and trusts no folder names inside temp
- Built-in local accounts are recognised by RID, so renamed or localized Administrator accounts are handled
- Values in copy-paste remediation commands are quoted as PowerShell literals
- Console output shows control characters as `\uXXXX`
- Started from 32-bit PowerShell on 64-bit Windows, the scan relaunches under the 64-bit host (#64)
- VirusTotal and AbuseIPDB lookups have timeouts and failures are reported; `-Offline` skips reverse DNS (#43, #46)
- Autorun and task command lines are classified by one rule table; Run keys include WOW6432Node and policy keys (#55, #57)

### Fixed
- `-CIMode` summary is written to the success stream, so the documented `2>&1` capture works (#33)
- A failing check section no longer stops the rest of its module (#35)
- Suppressions match the unredacted title and key (#37); redaction replaces whole tokens only and covers 8.3 profile paths and verbose output (#38, #39)
- Output files that could not be written are reported instead of announced (#45); dates are ISO 8601 and JSON has no BOM on every PowerShell (#48); baselines and config are read as UTF-8 (#66)
- Auto-compare reads `baseline_latest.json` from `-OutputPath` (#41); progress bar stays in range during baseline compare (#36)
- Raw-IP BITS targets in full URLs are detected (#42); system paths come from the environment instead of `C:` (#49); Known Folder locations of Desktop, Documents and Downloads are scanned (#65)
- Each temp and credential folder is walked once (#40, #63); invariant culture for identifier case conversion (#68); Administrators members with unresolvable SIDs are listed (#67)
- `RunAsPPL = 2` counts as LSA protection (#79); reused parent PIDs are ignored (#78); prompt-tool init lines in profiles are no longer flagged (#80); module-error findings group with their module (#77)
- The example config matches the built-in defaults (#50)

### Security
- Security hardening of detection logic, remediation commands, console output and output file permissions. Details are in the advisories listed in the release notes.

### Internal
- Tests for every module's detections, trust helpers, report escaping and baseline comparison (#70-#75, #84); CI runs the harness on PowerShell 5.1 and 7 in separate steps, once per change, with job timeouts, a pinned PSScriptAnalyzer and bug-class analyzer warnings as failures (#69, #85, #86, #87); Dependabot for actions
- Docs drift fixed in README, CONTRIBUTING, SECURITY.md and issue templates (#88); dead code removed (#81)

## [0.6.0] - 2026-11-22

### Added
- **Stable rule IDs and keys** -- every finding carries a rule ID (e.g. `AIH-FS-AUTORUN`, 101 in total, catalogued in `docs/RULES.md`) and a key naming the item it is about; both appear in the HTML report and JSON export (#20)
- **Rule/key suppressions** -- `Suppressions` entries can set `rule` and `key` as well as the title `pattern`; existing title patterns keep working (#20)
- **SARIF export** -- `-ExportSarif` writes a SARIF 2.1.0 log with rules, severity levels, fingerprints and file locations (#20)
- **Baseline integrity** -- `-CreateBaseline` prints the baseline's SHA-256; `-BaselineHash` makes a scan ignore a baseline that no longer matches, and scans report a baseline edited after it was created (#23)
- **Baseline diff of scheduled tasks and Defender exclusions** -- new tasks, changed task actions and new exclusions since the baseline are flagged (#12)
- **`-Modules` and `-ListModules`** -- run only some modules, list what exists; unknown names in `-Modules`/`-SkipModules` now produce a warning instead of being ignored (#28)
- **PAC and WinHTTP proxy detection** -- `AutoConfigURL` (user, machine and policy) and the machine-wide WinHTTP proxy are reported (#21)
- **PowerShell profile coverage** -- profile injection checks now read Windows PowerShell 5.1 and PowerShell 7 profiles, for all users (#22)
- **`CommonRemotePorts` setting** -- outbound ports that never raise "Connection on Uncommon Port" (#2)
- **CI** -- GitHub Actions runs BOM/parse checks under PowerShell 5.1 and 7, PSScriptAnalyzer, and the mock scan harness on every push (#27); pushing a version tag publishes a release with a zip and its SHA-256

### Changed
- **Root CA check** -- certificates are compared against Microsoft's trusted root list instead of name fragments, ending false "Unknown Root CA" findings for default Windows roots (#15)
- **Third-party antivirus** -- when another AV is active, Defender being passive is reported as one INFO instead of two CRITICALs (#7)
- **Severity escalation** -- a milder rule can no longer downgrade an autorun or scheduled task finding that an earlier rule rated CRITICAL (#6)
- **VirusTotal** -- lookups are capped by `MaxVTLookups` (counting every request), and rejected keys and rate limits are reported (#24)
- **FileSystem module** -- split into one function per check; a failing check records an INFO and the rest still run (#18)
- **Private address ranges** -- APIPA (169.254/16), CGNAT (100.64/10) and IPv6 ULA (fc00::/7) addresses count as private (#31)
- **README** -- rewritten, with a results guide, privacy table, FAQ, screenshots and an animated demo

### Fixed
- Trusted IP ranges with non-byte-aligned prefixes (`/12`, `/20`) never matched (#29)
- `-Redact`/`-CIMode` turned numbers, booleans and dates in finding details into empty objects, and one-item lists into single values (#30, #32)
- Failed signature checks were reported as unsigned binaries (#3)
- Normal outbound HTTPS and DNS connections raised "Connection on Uncommon Port" (#2)
- Report counts were wrong when a finding had only one severity (#1)
- WMI persistence binding count, default binding and remediation (#4); WMI checks now use `Get-CimInstance` (#14)
- Defender's non-admin exclusion placeholder was reported as an exclusion (#5)
- Ad-block hosts entries were flagged as blocking security sites (#8)
- Each event log clear is reported once (#9); RDP logons are filtered in the event log query (#13)
- Accounts without `PasswordLastSet` stopped account enumeration (#10)
- The Security module was re-imported for every signature check (#17)
- Smaller count, duplicate-finding and message issues (#25)

### Security
- The HTML report loads nothing from the network (no web fonts) and sets a Content-Security-Policy (#26)
- Hardened how finding data is written into the HTML report
- `-Redact` now also covers the report path, CI summary and status lines (#11)

## [0.5.0] - 2026-03-16

### Added
- **PowerShell profile injection detection** -- scans all four `$PROFILE` paths for suspicious patterns (IEX, encoded commands, download cradles, etc.) and emits WARNING + T1546.013
- **Root certificate store anomaly detection** -- compares `Cert:\LocalMachine\Root` against 46 well-known CA name fragments; flags unknown root CAs as WARNING + T1553.004 (catches rogue MITM certs)
- **Category breakdown chart in HTML report** -- stacked horizontal bar chart showing finding counts per module/category, placed between the stats grid and system info
- **Improved remediation click-to-copy** -- regex now also matches system commands (`sfc`, `netsh`, `reg`, `certutil`, `dism`, etc.) and the `Import-` verb prefix

### Changed
- Version bumped to 0.5.0
- SECURITY.md updated to mark 0.5.x as supported, 0.3.x as unsupported

## [0.4.9] - 2026-03-15

### Added
- **WinRM listener detection** -- flags ports 5985/5986 if not in TrustedPorts (WARNING, T1021.006)
- **SSH listener detection** -- flags port 22 if not in TrustedPorts (INFO, T1021.004)
- **Test assertions** -- `Assert-FindingCount` for Network and DefenseEvasion modules

### Fixed
- **TrustedCompanies config drift** -- `Get-DefaultConfig` expanded from 9 to 38 entries, synced with `config.example.json`
- **Report HTML injection hardening** -- finding details now use `[System.Net.WebUtility]::HtmlEncode()` instead of manual `<`/`>` replacement
- **Score formula documented** -- added comment explaining penalty weights and cap behavior

## [0.4.8] - 2026-03-15

### Added
- **Configurable network/API limits** -- `BackdoorPorts`, `KnownDNSServers`, `AbuseIPDBMaxChecks`, `MaxVTLookups` config fields with sensible defaults; `commonPorts` in Check-Network.ps1 now uses `TrustedPorts` from config
- **Module Logging detection** -- Check-DefenseEvasion.ps1 flags when PowerShell Module Logging is not enabled (INFO, T1562.002)
- **Transcription detection** -- Check-DefenseEvasion.ps1 flags when PowerShell Transcription is not enabled (INFO, T1562.002)
- **Report suppressed count** -- HTML report stats grid shows a "Suppressed" card when findings have been suppressed via config

## [0.4.7] - 2026-03-15

### Added
- **Startup folder persistence check** -- scans per-user and all-user startup folders for executables, scripts, and shortcuts (WARNING, T1547.001)

### Fixed
- **22 empty catch blocks** replaced with `Write-Verbose` across Check-Accounts.ps1, Check-DefenseEvasion.ps1, Check-FileSystem.ps1, and lib/Helpers.ps1 so failures are traceable with `-Verbose`
- **Report filterFindings JS bug** -- implicit `event.target` replaced with explicit button element parameter, fixing potential strict-mode errors
- **Redundant if/else in Check-FileSystem.ps1** -- collapsed identical branches for trusted-company severity assignment

## [0.4.6] - 2026-03-15

### Added
- **ServiceWhitelist implementation** -- `ServiceWhitelist` config field is now applied in Check-Processes.ps1 service analysis, skipping whitelisted services from unquoted-path, user-directory, and SYSTEM-outside-standard-dirs checks
- **Test assertions** -- `Assert-FindingCount` helper, double-extension detection assertion, category coverage checks, severity/remediation/MITRE field validation, CIMode JSON `suppressed` key check

### Fixed
- **Error handling** -- replaced empty `catch {}` blocks with `Write-Verbose`/`Write-Status`/`Write-Warning` in Check-Network.ps1 (DNS reverse-lookup, AbuseIPDB), lib/Helpers.ps1 (Run key enumeration), and AmIHacked.ps1 (config parse fallback)
- **`New-DefaultConfig` `$PSScriptRoot` fix** -- default path now resolves via `Split-Path $PSScriptRoot -Parent` at call-time instead of during `param()` evaluation (which pointed to `lib/` instead of project root)

## [0.4.5] - 2026-03-15

### Fixed
- **README CI JSON example** -- updated to include `suppressed` key and correct version
- **SECURITY.md** -- added 0.4.x to supported versions table
- **Dead code cleanup** -- removed unused `Get-ProcessParentId`, `Get-ProcessCommandLine` from Helpers.ps1, unused `$maxPenalty` from ReportGenerator.ps1, unused `$Color` parameter from CI summary writer
- **Redundant guard in Check-Processes.ps1** -- removed unreachable `System32 + whitelist` check (already handled by earlier whitelist guard)
- **`Get-DefaultConfig` missing fields** -- added `TrustedAppDirs` and `Suppressions` defaults so configless runs don't silently skip filtering

### Changed
- **`fix-bom.ps1` now tracked** -- removed from `.gitignore` and updated to use `$PSScriptRoot` instead of hardcoded path; new clones now include the BOM-fix utility referenced by the pre-commit hook and CONTRIBUTING.md

## [0.4.4] - 2026-03-15

### Added
- **Finding suppression system** -- `Suppressions` array in config lets users acknowledge known-benign findings by title pattern (wildcard `-like` matching). Suppressed count appears in summary box and CI JSON output.

## [0.4.3] - 2026-03-15

### Added
- **AMSI registry checks** -- detects `AmsiEnable=0` (CRITICAL, T1562.001) and missing PowerShell Script Block Logging (INFO, T1562.002)
- **PS.Security preflight** -- detects when `Get-AuthenticodeSignature` is unavailable and emits a WARNING at scan startup listing affected checks
- **`-SkipModules Baseline`** -- baseline comparison is now skippable, enabling faster targeted scans without baseline drift noise
- **ASCII verdict box in CI mode** -- non-interactive output uses `+==+|` instead of Unicode box-drawing, preventing encoding issues in piped/agent output
- **Pre-commit hook** -- `.githooks/pre-commit` rejects commits with `.ps1` files missing UTF-8 BOM

### Fixed
- **Unsigned process false positives** -- `Check-Processes.ps1` now uses `TrustedAppDirs` from config to skip processes in trusted directories (e.g. Git for Windows)
- **Ephemeral port baseline noise** -- ports in the Windows dynamic range (49152-65535) are excluded from baseline diffs
- Added `Git\usr\bin` to `TrustedAppDirs` in `config.example.json`

## [0.4.2] - 2026-03-15

### Fixed
- **AMSI false CRITICAL** -- `Get-AuthenticodeSignature` fails silently in some PS 5.1 `-File` sessions; `Get-FileSignature` now returns a `CheckFailed` sentinel so callers distinguish module failures from unsigned files
- **Scanner self-contamination** -- `remoteIpMoProxy_*` temp files created by the scanner's own CIM/WMI calls are no longer flagged as suspicious
- **Stale COM registrations** -- HKCU COM overrides where the DLL no longer exists on disk are now skipped (inert registrations can't be exploited)
- **Known-legitimate scheduled tasks** -- OneDrive, Opera, Zoom, Discord, and Teams updater tasks are no longer flagged as persistence
- **Per-user session services** -- baseline diffs now skip Windows per-user service instances (e.g. `AarSvc_ddff8`) that change every login session
- **`$args` shadowing** -- renamed to `$taskArgs` in scheduled task checks to avoid shadowing PowerShell's automatic variable
- Restored Unicode box-drawing on verdict summary top border

## [0.4.1] - 2026-03-15

### Fixed
- **UTF-8 BOM** -- all `.ps1` files now use UTF-8 BOM encoding, fixing parse errors on PowerShell 5.1 where non-ASCII characters (checkmarks, box-drawing) were misinterpreted as string delimiters
- **`$PSScriptRoot` in `param()`** -- path parameter defaults no longer reference `$PSScriptRoot` (unavailable during `param()` evaluation with `powershell.exe -File`); resolved in the script body instead

## [0.4.0] - 2026-03-15

### Added
- **`-CIMode` switch** -- agent/CI-friendly output: suppresses ASCII banner and browser auto-open, auto-enables `-Redact`, prints a JSON summary to stdout (delimited by `---AMIHACKED-SUMMARY-JSON---`), and exits with structured code (0=clean, 1=warnings, 2=critical)
- **`$PSScriptRoot` fallback** -- fixes "Cannot bind argument" error when invoked via `powershell.exe -File`
- **Non-interactive auto-detection** -- `[Environment]::UserInteractive` check auto-enables CI behaviors in piped/headless environments
- CIMode test block in `tests/Invoke-MockScan.ps1` validating JSON summary and exit codes
- "CI / AI Agent Usage" section in README and "Using with AI Agents" section in CLAUDE.md

### Fixed
- Console verdict label `THREATS DETECTED` now reads `COMPROMISED` to match the HTML report

## [0.3.4] - 2026-03-15

### Added
- **`-Redact` switch** -- masks operator identity (computer name, username, domain, profile paths) in console output, HTML reports, and JSON exports; useful for screenshots and sharing reports publicly
- `Invoke-Redact` and `Invoke-RedactObject` helper functions in `lib/Helpers.ps1`

### Changed
- **Documentation overhaul** -- fixed incorrect API key names in CLAUDE.md (`vtApiKey` -> `VirusTotalAPIKey`, `abuseIpDbApiKey` -> `AbuseIPDBKey`), fixed `MitreAttack` -> `MITRE` field name, added missing config keys (`TrustedAppDirs`, `SuspiciousTempExtensions`) to README, fixed verdict label (`THREATS DETECTED` -> `COMPROMISED`), added `-MITRE` to CONTRIBUTING.md example
- Removed emoji from README heading
- Version bumped to 0.3.4

## [0.3.3] - 2026-03-15 -- Public Release

### Added
- `SECURITY.md` with vulnerability disclosure policy and scope
- `CLAUDE.md` for project documentation and AI-assisted development context

### Changed
- **Open-source release** -- fresh public repository with clean commit history and noreply author email
- **Config safety** -- renamed `config/config.json` to `config/config.example.json`; user config is now gitignored to prevent accidental API key commits
- **Console banner** -- replaced Unicode block-character ASCII art with standard-character ASCII banner for reliable terminal rendering
- **HTML report polish** -- removed all emoji, refined typography (Inter + JetBrains Mono), improved verdict banner with CSS-only icons, tightened spacing, more professional default appearance
- **README overhaul** -- reorganized sections, collapsed verbose blocks (Console Output, Project Structure) into details elements, replaced broken SVG banner with clean heading
- Removed personal utility scripts (`_run_scan.ps1`, `_fix_bom.ps1`)
- Added 10 GitHub repository topics for discoverability

## [0.3.0] - 2026-03-05

### Added
- **MITRE ATT&CK tagging** on all findings — technique IDs render as clickable badges linked to attack.mitre.org
- **Ghost scheduled tasks detection** — enumerates TaskCache registry for tasks with missing SD values or not visible to `Get-ScheduledTask`
- **BITS job abuse detection** — flags non-Microsoft URLs, raw IP targets, and suspended/error-state BITS jobs
- **Expanded WMI persistence check** — now also queries `root\default` namespace and enumerates all non-standard namespaces under `root\`
- **`-CreateBaseline` switch** — explicit opt-in for baseline export; baselines are no longer auto-saved on every run
- **`Test-IsTrustedSigner` helper** — validates a file has a valid digital signature from a trusted company before downgrading severity
- **Dual-theme report** — clean professional default, with a toggleable "Terminal Mode" for CRT scanlines, glitch title, and neon glow effects
- **No Baseline Found info** — emits an INFO finding when no baseline exists and `-CreateBaseline` is not used
- GitHub issue templates: bug report, false positive, detection request
- This CHANGELOG

### Changed
- **Baseline workflow** — removed unconditional `Export-Baseline` call from orchestrator; baseline export is now explicit via `-CreateBaseline`
- **Version info trust logic inverted** — unsigned binaries claiming a trusted company name are now WARNING/CRITICAL (possible impersonation), not INFO. Only files with valid signatures from trusted signers are downgraded.
- Report CRT toggle renamed from "CRT Mode" to "Terminal Mode"; effects are off by default (professional theme)
- Version bumped to 0.3.0

### Fixed
- **Baseline auto-save footgun** — previously every scan overwrote the baseline, potentially poisoning it with compromised-state data
- **False negative on spoofed version info** — unsigned executables with a trusted company in their version info were incorrectly downgraded to INFO

## [0.2.0] - 2026-03-04

### Added
- `-Offline` flag to disable all API calls (VirusTotal, AbuseIPDB)
- `-BaselinePath` for diff comparison against a previous system snapshot
- `-ExportJson` for machine-readable findings output
- Dynamic module discovery from `modules/` directory with metadata parsing
- Baseline export/import with diff for ports, services, accounts, Run keys, scheduled tasks, and Defender exclusions
- `Check-DefenseEvasion` module: event log clearing, AMSI integrity, Defender real-time protection, ETW tampering, tamper protection
- Advanced persistence checks: IFEO debugger injection, AppInit_DLLs, Winlogon Shell/Userinit hijacking, COM hijacking, WMI persistence
- Info-stealer artifact scan: browser profile archives, stealer output filenames, crypto wallet access patterns
- Reverse DNS for high-connection-count IPs with trusted domain downgrade
- Copy-to-clipboard for PowerShell remediation commands in the HTML report
- Retro-terminal/cyberpunk HTML report aesthetic
- `TrustedCompanies` and `TrustedDomainSuffixes` config options
- `tests/Invoke-MockScan.ps1` test harness
- `CONTRIBUTING.md`

### Changed
- Module loading switched from hardcoded to dynamic discovery
- False positive reduction for temp directory files using version info enrichment
- Report includes Expand All, Print Report, and CRT Mode buttons

## [0.1.0] - 2026-03-03

### Added
- Initial release
- Process & Service Analysis: unsigned process detection, suspicious parent-child relationships, temp directory processes, service path analysis, known attack tool detection
- Network Indicators: active connection analysis, AbuseIPDB integration, listening port audit, DNS configuration, hosts file check, proxy detection, firewall status
- Account & Authentication: local account enumeration, admin group audit, failed login analysis, RDP session history, credential dumping artifact detection, LSA protection check
- File System Red Flags: recently modified system binaries, suspicious files in temp/AppData, VirusTotal hash lookups, alternate data streams, autorun persistence, Defender exclusion audit
- Self-contained HTML report with severity filtering, collapsible categories, and technical detail expansion
- Configurable whitelists, thresholds, and API keys via `config.json`
