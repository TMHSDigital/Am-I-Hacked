# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Project Is

**Am I Hacked?** is a zero-dependency PowerShell security assessment tool for Windows 10/11. It runs a suite of security checks, maps findings to MITRE ATT&CK techniques, and produces a self-contained interactive HTML report.

## Common Commands

```powershell
# Run a full scan (requires admin)
.\AmIHacked.ps1

# Run with specific modules skipped
.\AmIHacked.ps1 -SkipModules Network,Accounts

# Create a clean baseline snapshot
.\AmIHacked.ps1 -CreateBaseline

# Compare current state against a baseline
.\AmIHacked.ps1 -BaselinePath .\baseline_2024.json

# Run in offline mode (no threat intel API calls)
.\AmIHacked.ps1 -Offline

# Export findings as JSON
.\AmIHacked.ps1 -ExportJson

# Mask operator identity in all output
.\AmIHacked.ps1 -Redact

# CI / AI agent mode (structured output, no browser, auto-redact)
.\AmIHacked.ps1 -CIMode -ExportJson -Offline

# Run the test harness (creates mock IOCs, validates detections)
.\tests\Invoke-MockScan.ps1

# Set up custom config
Copy-Item config/config.example.json config/config.json
```

CI (`.github/workflows/ci.yml`) runs `tests/Invoke-StaticChecks.ps1` (BOM + parse under PS 5.1 and 7, PSScriptAnalyzer errors under PS 7) and the mock scan harness under PS 5.1 and PS 7 on every push and pull request. Run the same locally with `.\tests\Invoke-StaticChecks.ps1 -Analyzer` and `.\tests\Invoke-MockScan.ps1`.

## Architecture

### Entry Point & Orchestration

`AmIHacked.ps1` is the orchestrator. It:
1. Loads `lib/Helpers.ps1` and `lib/ReportGenerator.ps1`
2. Reads config from `config/config.json` (falls back to built-in defaults if absent)
3. Auto-discovers and dot-sources every `modules/Check-*.ps1`
4. Calls each module's `Invoke-{ModuleName}Checks` function in sequence
5. Passes collected findings to `ReportGenerator.ps1` → opens HTML report in browser (suppressed in `-CIMode`)

### Finding System

All modules feed into a global `$script:Findings` ArrayList via the `Add-Finding` helper in `lib/Helpers.ps1`. Each finding carries: `RuleId` (stable ID such as `AIH-FS-AUTORUN`, catalogued in `docs/RULES.md`), `Key` (the item the finding is about, e.g. a path or account), `Severity` (CRITICAL/WARNING/INFO), `Category`, `Title`, `Description`, `Remediation`, `Details`, and `MITRE` (string array of technique IDs). Every `Add-Finding` call passes a constant `-RuleId`; the harness checks that the IDs are unique and match `docs/RULES.md`. `-ExportSarif` writes the findings as SARIF 2.1.0 (`ConvertTo-SarifLog` in `lib/ReportGenerator.ps1`).

### Module System

Modules in `modules/` are self-contained. Each must have:
- A metadata comment block (Name, Description, Category, Author)
- A function named `Invoke-{ModuleName}Checks`
- Any helpers only that module uses (shared ones go in `lib/Helpers.ps1`). All files share one scope: the harness fails if a function name is defined in two files, and the orchestrator warns when a module redefines a loaded function (`Get-ModuleFunctionConflict`)

Adding a new `modules/Check-Foo.ps1` with `Invoke-FooChecks` is all that's needed — no registration required.

### Key Libraries

- **`lib/Helpers.ps1`** — Console output formatting, `Add-Finding`, baseline export/compare/diff, file signature verification, trust-list lookups: code used by more than one module, the orchestrator or the report.
- **`lib/ReportGenerator.ps1`** — Generates the self-contained HTML report. Embeds all CSS/JS inline. Includes severity filtering, MITRE ATT&CK badge links, copy-paste remediation commands, and a "Terminal Mode" theme. Every value from the scan goes through `ConvertTo-HtmlText`; one finding is rendered by `ConvertTo-FindingHtml`, and the CSS and script are static here-strings (`Get-ReportStyle`, `Get-ReportScript`).

### Configuration (`config/config.json`)

Copied from `config/config.example.json`. Controls:
- Trusted company/publisher whitelists
- Trusted IP/domain whitelists
- Optional API keys: VirusTotal (`VirusTotalAPIKey`), AbuseIPDB (`AbuseIPDBKey`)
- Suspicious parent→child process rules
- Per-module tuning parameters
- `Suppressions`: array of `{ pattern, rule, key, reason }` objects. A finding is not printed or stored when every field the entry sets matches (`pattern` against the Title, `rule` against the RuleId, `key` against the Key, all unredacted; wildcards via `-like`; `key` alone matches nothing). Matching is in `Get-MatchingSuppression`. Suppressed findings are recorded in `$script:SuppressedFindings` (the report's Suppressed section and `SuppressedFindings` in the JSON export), and `$script:SuppressedCount` feeds the summary box and the CI JSON (`suppressed`, `suppressedCritical`).

`config/config.json` is gitignored to keep API keys local.

### Baseline System

`-CreateBaseline` snapshots ports, services, accounts, Administrators members, Run keys, Startup folder items, scheduled tasks, Defender exclusions, IFEO debuggers, WMI event subscriptions and root certificates to JSON; `Compare-Baseline` flags new items in each, plus changed task actions, changed services (path, account, start mode), changed Run values and re-enabled accounts; a baseline that cannot be read is reported (`AIH-BASE-UNREADABLE`). Sets added after older baselines were written are only compared when the baseline has them. Baselines are **never auto-overwritten** — this is intentional to prevent a compromised system from poisoning its own baseline. Baseline comparison can be skipped with `-SkipModules Baseline`. Ephemeral ports (49152-65535) are excluded from baseline diffs.

### Redaction System

`-Redact` masks operator identity (computer name, username, domain, profile paths) in all output. Implemented via two functions in `lib/Helpers.ps1`:

- `Invoke-Redact` — string replacement using `$script:RedactMap` (populated in `AmIHacked.ps1` bootstrap)
- `Invoke-RedactObject` — recursively redacts strings in hashtables, arrays, and PSCustomObjects

Redaction is applied at two choke points:
1. `Add-Finding` — redacts Title, Description, Remediation, and Details before storing/printing
2. `$script:SystemInfo` — redacts ComputerName, UserName, Domain after collection

Individual modules do not need to handle redaction.

### CI / AI Agent Mode

`-CIMode` makes the tool usable by AI terminal agents and CI pipelines:

- Suppresses ASCII banner (plain-text header instead), uses ASCII-only verdict box, and suppresses browser auto-open
- Auto-enables `-Redact` so operator identity is never leaked
- Prints a JSON summary to stdout after all output, delimited by `---AMIHACKED-SUMMARY-JSON---`
- Exits with structured code: 0 = clean, 1 = warnings, 2 = critical, 3 = incomplete (a check could not run; see `checkErrors` in the summary), 4 = not run (see below)

An elevated scan checks, before `lib/Helpers.ps1` is loaded, whether non-administrators can change the code or config it would load (`Get-NonAdminWriter` in `AmIHacked.ps1`: the tool folder, scripts, modules, config folder and file). If so it prints the paths and exits 4 in every mode, unless `-AllowWritableToolFolder` is passed; then it runs, records `AIH-GEN-TOOL-FOLDER-WRITABLE` and a check error, and ends INCOMPLETE. A writable auto-compared baseline only raises that WARNING (`Get-BaselineWriter`: the file, a folder the user can delete from or rename, or delete entries in the folder above). An elevated scan writes the baseline read-only for the user (`Set-PrivateAcl -UserAccess Read`) and gives the user add-but-not-delete rights on the reports folder it creates and on the tool's own `reports` folder (`-UserAccess NoDelete`). With `-BaselineHash`, a missing baseline raises `AIH-GEN-BASELINE-NOT-FOUND` and a check error (INCOMPLETE). The harness passes `-AllowWritableToolFolder` on every scan, because CI checkouts are writable by the runner account.

Non-interactive environments auto-enable these behaviors: a host started with `-NonInteractive` (detected from the command line) or a session where `[Environment]::UserInteractive` is false.

Recommended invocation from an AI agent:

```powershell
.\AmIHacked.ps1 -CIMode -ExportJson -Offline
```

To parse the summary programmatically:

```powershell
$output = .\AmIHacked.ps1 -CIMode -ExportJson 2>&1
$jsonLine = ($output -join "`n" -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim()
$summary = $jsonLine | ConvertFrom-Json
```

`$PSScriptRoot` is empty during `param()` evaluation when invoked via `powershell.exe -File`. Path parameter defaults (`OutputPath`, `ConfigPath`) use empty strings and are resolved in the script body after the `$PSScriptRoot` fallback runs.

## Module Overview

| Module | Primary Checks |
|---|---|
| `Check-Processes.ps1` | Unsigned processes, suspicious parent→child chains, known malicious tool names |
| `Check-Network.ps1` | External connections, reverse-DNS, AbuseIPDB lookups, firewall rules |
| `Check-Accounts.ps1` | Hidden/new accounts, brute-force indicators, RDP history, LSA protection |
| `Check-FileSystem.ps1` | Modified system binaries, temp-dir executables, VirusTotal lookups, ADS, persistence (Run keys, Startup, IFEO, AppInit, Winlogon, COM, WMI, scheduled tasks, BITS) |
| `Check-DefenseEvasion.ps1` | Cleared event logs, AMSI tampering, Defender status, ETW tampering, PS profile injection, root CA anomalies |

## Prompt Handoff (Cursor ↔ Claude Code)

`claude_code_prompt.md` (gitignored) is the shared prompt file. Cursor writes implementation prompts to it; Claude Code reads and executes them via:

```
Read claude_code_prompt.md and follow all instructions in it.
```

The file is overwritten for each new prompt. Claude Code prompts must **not** change versioning, documentation, or changelog -- Cursor handles those after reviewing the diff.

## Code Conventions

- All `.ps1` files **must** be saved with UTF-8 BOM (`EF BB BF`). PowerShell 5.1 defaults to Windows-1252, which misinterprets multi-byte UTF-8 sequences (e.g. `✓`, `╔`) as string delimiters, causing parse errors. **Some edit tools strip BOM on save** -- run `.\fix-bom.ps1` to re-apply after editing.
- See `CONTRIBUTING.md` for the full module authoring guide and test harness documentation.
