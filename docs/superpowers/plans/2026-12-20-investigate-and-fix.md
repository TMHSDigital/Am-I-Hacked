# Investigate and Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every WARNING/CRITICAL finding light evidence, exact guided steps and an ID; add `-Investigate` for deep read-only digging; add `-FixPlan` / `-ApplyFixPlan` / `-UndoFix` for reviewed, reversible fixes.

**Architecture:** A response catalog (`lib/Response.ps1`) maps each rule ID to an evidence kind and to an action type or a guided-only response. Each action type is a fixed set of functions (describe, commands, state, guardrail, apply, undo) used both for the guided text in the report and by apply mode. Real, unredacted targets are captured in `Add-Finding` and kept only in memory, in the finding map, in plans and in undo logs.

**Tech Stack:** Windows PowerShell 5.1 and PowerShell 7, no dependencies; harness `tests/Invoke-MockScan.ps1`; static checks `tests/Invoke-StaticChecks.ps1`.

**Spec:** `docs/superpowers/specs/2026-12-20-investigate-and-fix-design.md` (approved 2026-12-20). Read it before any task; this plan does not repeat its reasoning.

## Global Constraints

- Work on `main`, one commit per task, push after each; no branches or PRs. Stage files by explicit path. Never `--no-verify` or force-push.
- Every `.ps1` is UTF-8 with BOM, LF line endings. Run `.\fix-bom.ps1` if an edit tool strips the BOM.
- Before each commit: `.\tests\Invoke-StaticChecks.ps1 -Analyzer` under `pwsh` and `.\tests\Invoke-StaticChecks.ps1` under `powershell.exe` pass; `.\tests\Invoke-MockScan.ps1` passes under both, one shell at a time (never in parallel: they share `%TEMP%` artifacts and HKCU Run keys). Do not edit `lib/` or `modules/` while a harness run is in progress.
- After pushing, CI (`.github/workflows/ci.yml`) must be green before the next task starts.
- All files share one scope: no function name may be defined in two files (the harness fails otherwise). New shared code goes in new `lib/` files, dot-sourced by `AmIHacked.ps1` after `lib/Helpers.ps1`.
- Tests never read or change real data on the machine: mock cmdlets as script-scope functions, and create, change and undo only artifacts the harness made. Redact anything that looks like a real hostname, user or IP in fixtures.
- Redaction: console, HTML, JSON, SARIF and CI summary go through `Invoke-Redact` / `Invoke-RedactObject`. Only the finding map, plans and undo logs hold real values; they are never printed or exported.
- `-CIMode` scan exit codes 0–4 and the summary's existing fields keep their meaning.
- Apply and undo never run non-interactively: no switch skips the typed confirmation (spec decision 6).
- Copy-paste commands quote values with `ConvertTo-PSLiteral`.
- Credit the owner as TMHSDigital only. Do not cut a release without asking the owner.
- Do not change the GitHub About text from a task; Task 16 lists it for the owner.

## Review Focus

1. **Paths and names with apostrophes, spaces and non-ASCII characters** (`C:\Users\O'Brien\AppData\Roaming\Ünï cödé\x.exe`): guided commands must copy and run correctly, and fingerprints must match. Test in Task 5 (`ConvertTo-PSLiteral` round trip through every action type's commands).
2. **The item disappears between plan and apply** (file deleted, task removed, value already gone): the action is skipped with "state changed since the plan", never reported as failed and never throws. Test in Task 13.
3. **A plan edited in Notepad** (CRLF line endings, a UTF-8 BOM, blank lines, a trailing newline): still parses; a line that is not valid JSON refuses the whole plan instead of applying the rest. Test in Task 13.
4. **Evidence that carries the user's identity** (file owner `DESKTOP-X\alice`, a `Zone.Identifier` URL or path under the profile, an 8.3 short profile path): masked under `-Redact`. Test in Task 3.
5. **A scan with thousands of findings** (for example 3,000 temp files): the evidence pass stops at its time budget, caches per path, and the scan still finishes. Test in Task 3.

---

## Phase 1: Finding IDs, the finding map and light evidence

### Task 1: Finding IDs, real targets and the finding map

**Files:**
- Modify: `lib/Helpers.ps1` (`Add-Finding`, new `Get-FindingId`, `Write-FindingMap`)
- Modify: `AmIHacked.ps1` (write the map after the report)
- Test: `tests/Invoke-MockScan.ps1` (new section "Finding IDs And Map")

**Interfaces:**
- Produces:
  - `Get-FindingId -RuleId <string> -Key <string> -Title <string>` → `[string]`: lower-case hex, first 8 chars of SHA-256 over UTF-8 `RuleId + [char]0 + (Key, or Title when Key is empty)`.
  - `Add-Finding` gains `[hashtable]$Target = $null` (real, unredacted, structured; shapes defined per action type in Tasks 6–10). The stored finding gains `FindingId` (computed from the **unredacted** RuleId/Key/Title before redaction). The target is stored in `$script:FindingTargets[FindingId]` (a hashtable initialised next to `$script:Findings`), never on the finding object.
  - Collisions: when an ID already exists in `$script:FindingTargets` or `$script:Findings` for a different RuleId/Key, both use the first 12 characters.
  - `Write-FindingMap -Path <string>`: writes `[{FindingId, RuleId, Key (real), Title (real), Target}]` as JSON (UTF-8, no BOM) with `Set-PrivateAcl -UserAccess Read` when elevated, `Full` otherwise.
  - The map file is `AmIHacked_<timestamp>_findings.map.json` in `$OutputPath`, written right after the HTML report on every scan. A write failure is a check error ("Output"/"Finding map"), like other outputs.

- [ ] **Step 1: Write the failing tests** in a new section placed before "Known Updater Tasks":
  - `Get-FindingId -RuleId "AIH-FS-AUTORUN" -Key "HKCU:\...\Run|updchk"` returns the same 8-char lower-case hex twice, and differs for another key.
  - With `$script:RedactMap` set to mask `analyst`, `Add-Finding -RuleId X -Key "C:\Users\analyst\a.exe" -Target @{Path="C:\Users\analyst\a.exe"}` stores `Key` masked, `FindingId` equal to `Get-FindingId` of the **real** key, no `Target` property on the finding, and `$script:FindingTargets[$id].Path` real.
  - A forced collision (mock `Get-FindingId`'s hash with two inputs sharing 8 chars) yields 12-char IDs for both.
  - After a harness scan, a `*_findings.map.json` exists, holds real keys, and the JSON export does not contain the word `Target`.
- [ ] **Step 2: Run the harness, confirm the new tests fail.**
- [ ] **Step 3: Implement** `Get-FindingId`, the `Add-Finding` changes, `$script:FindingTargets`, `Write-FindingMap`, and the call in `AmIHacked.ps1` after `Generate-HtmlReport`.
- [ ] **Step 4: Run static checks and the harness under both shells; all pass.**
- [ ] **Step 5: Commit** `Give findings stable IDs and write a private finding map`.

### Task 2: Response catalog table

**Files:**
- Create: `lib/Response.ps1` (table only in this task)
- Modify: `AmIHacked.ps1` (dot-source `lib\Response.ps1` after `lib\Helpers.ps1`); `tests/Invoke-MockScan.ps1` (load it with the other lib files)
- Test: `tests/Invoke-MockScan.ps1` (section "Response Catalog")

**Interfaces:**
- Produces `$script:ResponseRules`: hashtable keyed by every rule ID in `docs/RULES.md`; each value `@{ Evidence = <kind>; Response = <response> }` where
  - `Evidence` ∈ `file`, `process`, `service`, `task`, `registry`, `account`, `listener`, `none`;
  - `Response` ∈ action types `RegistryValue`, `FileQuarantine`, `HostsEntry`, `ScheduledTask`, `WmiSubscription`, `DefenderExclusion`, `Proxy`, `Account`, `Service`; guided-only keys `Guided:EndProcess`, `Guided:SystemFileRepair`, `Guided:General`; or `None`.
  - Values follow the spec's appendix exactly. Rules the appendix files under "INFO-only rules get no evidence and no response" get `@{ Evidence = 'none'; Response = 'None' }`.
- Produces `Get-ResponseRule -RuleId <string>` → the entry, or `@{ Evidence='none'; Response='None' }` for `CUSTOM-*` IDs.

- [ ] **Step 1: Write the failing tests:** every rule ID parsed from `docs/RULES.md` (same parser the existing rule-ID test uses) is a key of `$script:ResponseRules`, and every key is in `docs/RULES.md`; every `Evidence` and `Response` value is in the allowed sets above; spot checks `AIH-BASE-NEW-TASK` → `task`/`ScheduledTask`, `AIH-FS-GHOST-TASK` → `task`/`Guided:General`, `AIH-PROC-SUSPICIOUS-CHAIN` → `process`/`Guided:EndProcess`, `AIH-GEN-NOT-ADMIN` → `none`/`None`.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Write the table and `Get-ResponseRule`.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Map every rule to an evidence kind and a response`.

### Task 3: Light evidence pass

**Files:**
- Create: `lib/Evidence.ps1`
- Modify: `AmIHacked.ps1` (param `-NoEvidence`; run the pass after `-CompareTo` handling, before "Generate Report"); `lib/Helpers.ps1` (`Get-DefaultConfig`: `EvidenceTimeoutSeconds = 30`; `Test-Config` knows the key); `config/config.example.json`
- Test: `tests/Invoke-MockScan.ps1` (section "Light Evidence")

**Interfaces:**
- Consumes: `$script:FindingTargets` (Task 1), `Get-ResponseRule` (Task 2), `Get-FileSignature`, `Protect-CommandLine` (now in `modules/Check-Processes.ps1`, loaded before the pass runs), `Invoke-RedactObject`.
- Produces:
  - `Get-FileEvidence -Path <string>` → `[ordered]@{ Path; Sha256; Size; Created; Modified; Owner; Signature; Signer; DownloadedFrom }` (`DownloadedFrom` = `HostUrl` from the `Zone.Identifier` stream, else `$null`). Dates ISO 8601.
  - `Get-ProcessEvidence -ProcessId <int>`, `Get-ServiceEvidence -Name`, `Get-TaskEvidence -TaskPath -TaskName`, `Get-RegistryEvidence -Path -Name`, `Get-AccountEvidence -Sid`, `Get-ListenerEvidence -Port -ProcessId`: each an ordered hashtable as in the spec's Part 2 table, nesting `Get-FileEvidence` output under `File` where the spec says "the file evidence for…".
  - `Invoke-EvidencePass -Findings <ArrayList> -TimeoutSeconds <int>`: for each WARNING/CRITICAL finding whose rule's `Evidence` is not `none` and that has a target, adds `Evidence` (redacted) to the finding object. Caches results per path/object for the run. When the budget runs out, remaining findings get `@{ Skipped = "time budget" }`. A thrown error inside one item becomes `@{ Error = "<message>" }` on that finding and is not a check error.
  - Targets need the fields each `Get-*Evidence` takes; Tasks 6–10 add targets at call sites. Until then only findings that already pass `-Target` get evidence (Task 3 adds targets to the Processes module's process findings and the FileSystem temp-file findings so the pass is exercised end to end).

- [ ] **Step 1: Write the failing tests** (all cmdlets mocked):
  - `Get-FileEvidence` on a harness temp file returns its real SHA-256 and size; with a mocked `Zone.Identifier` content `HostUrl=http://203.0.113.24/a` returns that URL.
  - Review Focus 4: with `RedactMap` masking `alice` and the 8.3 form `ALICE~1`, a finding whose file owner is `DESKTOP-X\alice` and path `C:\Users\ALICE~1\x.exe` stores evidence with neither `alice` nor `ALICE~1`.
  - Review Focus 5: 3,000 findings for 3,000 mocked paths with a mocked `Get-FileEvidence` that sleeps 10 ms and `-TimeoutSeconds 2`: the pass returns in under 5 s, at least one finding has `Skipped = "time budget"`, and 3,000 findings for one shared path call the evidence function once.
  - An evidence function that throws gives `Evidence.Error` and leaves `$script:CheckErrors` unchanged.
  - `-NoEvidence` scan: no finding has `Evidence`.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement `lib/Evidence.ps1`, the config key, the switch and the call; add `-Target` to the process findings (shape `@{ ProcessId; Path }`) and the temp-file findings (shape `@{ Path }`, the `FileQuarantine` shape from Task 7).**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Collect light evidence for warning and critical findings`.

### Task 4: Exports carry IDs, evidence and responses

**Files:**
- Modify: `AmIHacked.ps1` (JSON export `SchemaVersion = 3`); `lib/ReportGenerator.ps1` (`ConvertTo-SarifLog`: `properties.findingId`, `properties.evidence`); `README.md` (JSON schema notes)
- Test: `tests/Invoke-MockScan.ps1` (extend the existing JSON/SARIF export tests)

**Interfaces:**
- Consumes: finding `FindingId`, `Evidence` (Tasks 1, 3); `Response` (added in Task 5, exported here already as `$null` when absent).
- Produces: JSON export findings with `FindingId`, `Evidence`, `Response`; `SchemaVersion` 3. CI summary `schemaVersion` stays 2 until Task 12.

- [ ] **Step 1: Failing tests:** JSON `SchemaVersion -eq 3`; every exported finding has a `FindingId` matching `^[0-9a-f]{8}([0-9a-f]{4})?$`; SARIF results carry `properties.findingId`; the export contains no real user name when run with `-Redact`.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Export finding IDs and evidence (JSON schema 3)`.

## Phase 2: Guided responses and action types

Action type convention (used by Tasks 5–10, 12–15). For an action type `<T>` in `lib/Response.ps1` (or `lib/Actions/<T>.ps1` if `Response.ps1` passes ~600 lines; dot-source each from `Response.ps1`):

| Function | Returns | Used by |
|---|---|---|
| `Get-<T>FixDescription -Target` | one-line `[string]`, e.g. `Disable scheduled task '\Microsoft\Windows\UpdateCheck'` | report, plan `summary` |
| `Get-<T>FixCommand -Target` | `[string[]]` PowerShell commands (values via `ConvertTo-PSLiteral`) | report Steps, guided text |
| `Get-<T>UndoCommand -Target -Prior` | `[string[]]` | report Undo, undo log |
| `Get-<T>FixState -Target` | `[ordered]` hashtable of the current state, or `$null` when the item is gone | plan `expect`, apply/undo checks |
| `Test-<T>FixGuardrail -Target -State` | `$null` when allowed, else a reason `[string]` | plan, apply |
| `Invoke-<T>Fix -Target -Context` | `[ordered]` prior state needed for undo | apply |
| `Undo-<T>Fix -Target -Prior -Context` | nothing; throws on failure | undo |

`-Context` is `@{ FixFolder = <reports\fixes\<ts>>; WhatIf = $false }`. `Get-FindingResponse -Finding -Target` dispatches by `Get-ResponseRule` and returns `[ordered]@{ Kind = 'fix'|'guided'|'none'; Steps = [string[]]; Commands = [string[]]; Undo = [string[]]; Impact = 'normal'|'higher' }`.

### Task 5: Response objects and guided-only responses

**Files:**
- Modify: `lib/Response.ps1`; `AmIHacked.ps1` (attach `Response` to each finding after the evidence pass)
- Test: `tests/Invoke-MockScan.ps1` (section "Guided Responses")

**Interfaces:**
- Produces: `Get-FindingResponse` (above; for `fix` responses `Undo` comes from `Get-<T>UndoCommand -Target -Prior (Get-<T>FixState -Target)`); guided-only builders for `Guided:EndProcess` (steps: check evidence; `Stop-Process -Id <pid>`; then rescan), `Guided:SystemFileRepair` (`DISM /Online /Cleanup-Image /RestoreHealth`, `sfc /scannow`), `Guided:General` (steps from the finding's existing `Remediation`, no commands). Response `Commands` are built from the real target, then passed through `Invoke-Redact` before being stored on the finding.
- A finding whose rule has an action type but no target yet gets `Kind = 'guided'` with the existing remediation (so Phase 2 can land action types one at a time).

- [ ] **Step 1: Failing tests:** a mocked `AIH-PROC-SUSPICIOUS-CHAIN` finding with target `@{ ProcessId = 7312 }` gets `Kind 'guided'`, a command `Stop-Process -Id 7312`; a `AIH-GEN-NOT-ADMIN` finding gets `Kind 'none'`; Review Focus 1 helper test: `ConvertTo-PSLiteral "C:\Users\O'Brien\Ünï cödé\x.exe"` evaluated with `Invoke-Expression` returns the original string (this test is reused by Tasks 6–10 for each type's commands).
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Attach guided responses to findings`.

### Tasks 6–10: Action types

Each task follows the same steps: (1) failing tests, (2) confirm failure, (3) implement the seven functions and add `-Target` to the listed `Add-Finding` calls, (4) static checks and harness on both shells, (5) commit `Add the <T> fix action`. Every task's tests include, against mocks only:
- description and commands for a normal target and for the Review Focus 1 path (commands round-trip through `Invoke-Expression` of the literal);
- `Get-<T>FixState` returns `$null` for a missing item;
- `Invoke-<T>Fix` then `Undo-<T>Fix` returns the mocked store to its original state;
- each guardrail listed for the type returns a reason.

| Task | Type(s) | Target shape | Apply / Undo | Guardrails | Call sites to pass `-Target` |
|---|---|---|---|---|---|
| 6 | `RegistryValue` | `@{ Path; Name; Data; WholeKey = $false; RestoreTo = $null }` | save value (or `reg export` of the key when `WholeKey`), remove it, or set `RestoreTo` (Winlogon Shell `explorer.exe`, Userinit `C:\Windows\system32\userinit.exe,`) / write saved data or `reg import` | target executable under `%windir%` or Microsoft-signed → refuse removal of autoruns | autorun, IFEO, AppInit, Winlogon, COM findings in `modules/Check-FileSystem.ps1`; `AIH-BASE-NEW-AUTORUN`, `AIH-BASE-AUTORUN-CHANGED`, `AIH-BASE-NEW-IFEO-DEBUGGER` in `Compare-Baseline` |
| 7 | `FileQuarantine`, `HostsEntry` | `@{ Path }`; `@{ Path; Lines = [string[]] }` | move to `<FixFolder>\quarantine\<n>_<name>.quarantined`, `Set-PrivateAcl -UserAccess Read`, record SHA-256 / move back and verify hash; back up hosts, prefix matching lines with `# AmIHacked: ` / restore backup if file hash equals the post-fix hash | under `%windir%`; Microsoft-signed; a running process has the file as image (`Get-Process` path match) → "end the process first" | stealer, archive, temp, startup, VT detection, PS profile, dump/hive/NTDS copy findings; hosts finding in `modules/Check-Network.ps1`; `AIH-BASE-NEW-STARTUP-ITEM` |
| 8 | `ScheduledTask`, `WmiSubscription` | `@{ TaskPath; TaskName }`; `@{ Namespace = 'root\subscription'; FilterName; ConsumerName; ConsumerClass }` | `Disable-ScheduledTask` / `Enable-ScheduledTask`; export the three instances' properties to the undo context, remove binding, consumer, filter / re-create in reverse | task action under `%windir%` and Microsoft-signed; default SCM binding (`Test-IsDefaultWmiBinding`) | task findings in `Check-FileSystem.ps1`; WMI findings; `AIH-BASE-NEW-TASK`, `AIH-BASE-TASK-ACTION-CHANGED`, `AIH-BASE-NEW-WMI-SUBSCRIPTION` |
| 9 | `DefenderExclusion`, `Proxy` | `@{ Kind = 'Path'|'Process'|'Extension'; Value }`; `@{ Kind = 'WinHttp'|'System'|'Pac' }` | `Remove-MpPreference -Exclusion<Kind>` / `Add-MpPreference`; save `WinHttpSettings` binary (HKLM `...\Internet Settings\Connections`) or HKCU `ProxyEnable`/`ProxyServer`/`AutoConfigURL`, reset (`netsh winhttp reset proxy`, values removed) / restore saved | exclusion present in policy keys (`HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions`) → "set by policy" | exclusion findings and `AIH-BASE-NEW-EXCLUSION`; proxy and PAC findings in `Check-Network.ps1` |
| 10 | `Account`, `Service` (Impact `higher`) | `@{ Name; Sid }`; `@{ Name }` | `Disable-LocalUser` / `Enable-LocalUser`; record start mode and status, `Stop-Service`, `Set-Service -StartupType Disabled` / restore start mode, start if it was running | account: current user's SID, last enabled member of Administrators, built-in RID 500/503/504 (Guest 501 allowed); service: binary Microsoft-signed or under `%windir%\System32`, any running dependent service | account findings in `Check-Accounts.ps1` and `AIH-BASE-NEW-ACCOUNT`, `AIH-BASE-ACCOUNT-ENABLED`; service findings in `Check-Processes.ps1` and `AIH-BASE-NEW-SERVICE`, `AIH-BASE-SERVICE-CHANGED` |

Task 10 also tests: `Get-FindingResponse` sets `Impact = 'higher'` for both types.

### Task 11: Report and console

**Files:**
- Modify: `lib/ReportGenerator.ps1` (`ConvertTo-FindingHtml`, `Get-ReportStyle`); `lib/Helpers.ps1` (`Add-Finding` console line); `README.md` (Report section)
- Test: `tests/Invoke-MockScan.ps1` (extend "Report Escaping" tests)

**Interfaces:**
- Consumes: `FindingId`, `Evidence`, `Response` on findings.
- Produces: each finding card shows `Finding <id>`, an Evidence block (`<details>`, `open` for CRITICAL), Steps with commands in the existing `<code class="ps-cmd" onclick="copyCmd(this)">`, Undo commands the same way, and `.\AmIHacked.ps1 -Investigate <id>` as a copyable command. Every value goes through `ConvertTo-HtmlText`. No new script. Console: the finding line ends with ` [<id>]` in dark gray for WARNING/CRITICAL.

- [ ] **Step 1: Failing tests:** a finding with evidence `Signer = '<script>x</script>'` renders escaped; the card contains `-Investigate 3a9c21de`; the page's `<script>` count is unchanged from before this task (compare with `Get-ReportScript` output count, 1); an INFO finding has no Evidence block.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells; regenerate site samples with `.\scripts\New-DemoOutput.ps1` and check `git diff assets/demo.svg` shows the IDs and no errors.**
- [ ] **Step 5: Commit** `Show evidence, steps and finding IDs in the report`.

## Phase 3: Deep investigation

### Task 12: `-Investigate`

**Files:**
- Create: `lib/Investigate.ps1`
- Modify: `AmIHacked.ps1` (params `-Investigate [string[]]`, `-FindingsPath [string]`, `-LookbackDays [int] = 30`; the mode runs after the elevated tool-folder check and exits without scanning); `lib/ReportGenerator.ps1` (`Generate-InvestigationHtml`)
- Test: `tests/Invoke-MockScan.ps1` (section "Investigate")

**Interfaces:**
- Consumes: finding map (Task 1), `Get-*Evidence` (Task 3), `Get-WinEventOrEmpty`.
- Produces:
  - `Find-MappedFinding -FindingId <string> -MapPath <string>` → map entry or `$null`. Default map: newest `AmIHacked_*_findings.map.json` in `$OutputPath`; `-FindingsPath` may also name an unredacted JSON export (entries matched by `FindingId`, target taken from the map if present).
  - `Get-InvestigationTimeline -Entry -LookbackDays <int> -MaxPerSource 200` → `[object[]]` of `[ordered]@{ Time; Source; Description }`, sorted by time. Sources and event IDs exactly as listed in the spec's Part 4; a source that cannot be read adds `@{ Source; Error }` to an `Unreadable` list.
  - Outputs `AmIHacked_investigate_<FindingId>_<timestamp>.html` and `.json` in `$OutputPath` (`Set-PrivateAcl`), redacted, plus a console summary. In `-CIMode` a JSON summary after `---AMIHACKED-SUMMARY-JSON---` with `{ findingId, events, unreadable, html, json }`; exit 3 when `unreadable` is non-empty, else 0. Unknown ID: message and exit 4.
  - `RuleId`/`Key` from the map are only ever passed as cmdlet parameter values; never interpolated into scriptblocks or `-FilterXPath` strings without escaping (use `-FilterHashtable`).
- CI summary for scans: `schemaVersion` stays 2 here.

- [ ] **Step 1: Failing tests:** with a mocked map and mocked `Get-WinEvent` returning a 4698 event for the task and a 7045 event for an unrelated service, the timeline holds the 4698 event only, sorted; a key containing `'` and `]` does not break the query (mock asserts the received `FilterHashtable`); unknown ID exits 4; unreadable Security log in `-CIMode` exits 3; the HTML escapes an event message containing `<b>`.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Add -Investigate for a deep read-only look at one finding`.

## Phase 4: Plan, apply and undo

### Task 13: `-FixPlan`

**Files:**
- Create: `lib/FixPlan.ps1`
- Modify: `AmIHacked.ps1` (param `-FixPlan`; refuse without elevation with exit 4; after the report, write the plan; CI summary `fixPlan` and `schemaVersion = 3`)
- Test: `tests/Invoke-MockScan.ps1` (section "Fix Plan")

**Interfaces:**
- Consumes: findings, `$script:FindingTargets`, action-type functions.
- Produces:
  - `Get-MachineIdentity` → lower-case SHA-256 hex of `HKLM:\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
  - `New-FixPlan -Findings -Targets` → `@{ Header; Actions }`. Header: `@{ Type = 'AmIHackedFixPlan'; SchemaVersion = 1; ToolVersion; Machine; Created (ISO 8601); Verdict; GuidedOnly = @(@{ FindingId; RuleId; Reason }); Warning }` (`Warning` = the COMPROMISED text from the spec when the verdict is COMPROMISED, else `$null`). Action IDs `A1`, `A2`, … in finding order; fields in this order: `id, summary, impact, findingId, ruleId, type, target, expect, evidence`.
  - `Write-FixPlan -Plan -Path` → writes JSON Lines (header line first), UTF-8 no BOM, `Set-PrivateAcl -UserAccess Read`; returns the file's SHA-256.
  - `Read-FixPlan -Path` → `@{ Header; Actions; Sha256 }`; tolerates CRLF, a BOM, blank lines and a trailing newline; throws on any non-blank line that is not a JSON object, on a header that is not `Type = 'AmIHackedFixPlan'`, and on duplicate action IDs. `Sha256` is computed over the bytes read, once.
  - CI summary: `fixPlan = @{ path (redacted); sha256; actions; guidedOnly }`.
  - The HTML report header shows the plan path (redacted) and its SHA-256 when the scan ran with `-FixPlan`, and each finding card in the plan names its action ID (`fix A3 in this scan's plan`); `Generate-HtmlReport` gains `-FixPlanInfo [hashtable]`, so the report is generated after the plan is written.

- [ ] **Step 1: Failing tests:** plan from three mocked findings (one fix, one guardrail-blocked, one INFO) has one action and one guided-only entry; plan file is LF JSON Lines whose first line has `Type 'AmIHackedFixPlan'`; Review Focus 3: `Read-FixPlan` on the same content with CRLF + BOM + blank lines returns the same actions, and on content with one line `{bad` throws; COMPROMISED verdict puts the warning in the header; `-FixPlan` without elevation (mock `Test-ProcessElevated` false) exits 4; Review Focus 2 groundwork: `expect` equals `Get-<T>FixState` at plan time.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Add -FixPlan: a reviewed list of reversible fixes`.

### Task 14: `-ApplyFixPlan`

**Files:**
- Modify: `lib/FixPlan.ps1`; `AmIHacked.ps1` (params `-ApplyFixPlan [string]`, `-SkipActions [string[]]`; the mode runs after the elevated tool-folder check (`Get-NonAdminWriter`), like every elevated run, and exits without scanning)
- Test: `tests/Invoke-MockScan.ps1` (section "Apply Fix Plan")

**Interfaces:**
- Consumes: `Read-FixPlan`, `Get-MachineIdentity`, `Get-BaselineWriter` (move it from `AmIHacked.ps1` to `lib/Helpers.ps1` if it must be shared; keep one definition), action-type functions.
- Produces:
  - `Read-FixConfirmation -Prompt <string>` → `[string]` (wraps `Read-Host`, so tests can mock it).
  - `Invoke-FixPlan -Path -SkipActions` → `@{ Applied; Skipped; Failed; UndoPath; UndoSha256 }`, following the spec's Part 6 steps 1–7 in order. Refusals: not elevated, `$script:NonInteractive`, plan writable by non-administrators, other machine, `Created` older than 7 days, `Read-FixPlan` throws. Each refusal prints a reason and exits 4. Confirmation text: `Apply <n> changes from plan <first 8 of sha256>? Type yes` and only the exact answer `yes` proceeds.
  - Undo log `reports\fixes\<timestamp>\undo.json`: `@{ Type = 'AmIHackedUndoLog'; SchemaVersion = 1; PlanSha256; Machine; Entries = @(@{ Id; FindingId; Type; Target; Prior; Post; AppliedAt; Result }) }`, each entry written (file rewritten) before its change is applied and updated after; `Set-PrivateAcl -UserAccess Read`.
  - Exit codes: 0 all applied, 1 some skipped, 2 some failed, 4 not run.

- [ ] **Step 1: Failing tests** (mocked action type `Test` registered only in the harness):
  - non-interactive refusal holds even when the plan, elevation and machine all check out;
  - answer `y` or `Yes ` (trailing space) does not apply; `yes` does;
  - Review Focus 2: an action whose state is now `$null` is skipped with reason `state changed since the plan`, and the run exits 1 without throwing;
  - an action whose apply throws is `Failed`, the next action still runs, exit 2;
  - plan dated 8 days ago is refused; plan for another `Machine` is refused; `-SkipActions A1` skips A1;
  - the undo log holds the plan's SHA-256 and an entry per applied action.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Add -ApplyFixPlan with typed confirmation and an undo log`.

### Task 15: `-UndoFix`

**Files:**
- Modify: `lib/FixPlan.ps1`; `AmIHacked.ps1` (params `-UndoFix [string]`, `-Actions [string[]]`)
- Test: `tests/Invoke-MockScan.ps1` (section "Undo Fixes")

**Interfaces:**
- Produces `Invoke-FixUndo -Path -Actions` → `@{ Restored; Skipped; Failed }`, writes `undo-result.json` beside the log. Same refusals and confirmation as Task 14 (`Restore <n> changes from undo log <first 8 of sha256>? Type yes`). An entry whose current state (`Get-<T>FixState`) differs from its `Post` is skipped ("changed since the fix"). Reverse order of `AppliedAt`. Same exit codes as Task 14.

- [ ] **Step 1: Failing tests:** restore order is reverse; an entry changed since the fix is skipped; non-interactive refusal; `-Actions A2` restores only A2.
- [ ] **Step 2: Run, confirm failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Static checks and harness, both shells.**
- [ ] **Step 5: Commit** `Add -UndoFix`.

### Task 16: End-to-end on harness artifacts, and docs

**Files:**
- Modify: `tests/Invoke-MockScan.ps1` (section "Fix Round Trip"); `README.md` (new "Investigate and fix" section; read-only wording); `docs/RULES.md` (Evidence and Response columns, kept in sync by the Task 2 test, extended to compare columns); `CONTRIBUTING.md` (adding an action type; harness rules for fix tests); `CLAUDE.md` (architecture: response catalog, evidence, finding map, modes); `SECURITY.md` (scope: "read-only unless you run `-ApplyFixPlan` or `-UndoFix`")

- [ ] **Step 1: Failing test:** using only the harness's own HKCU Run value and `%TEMP%\dropper.exe`, call `New-FixPlan`/`Write-FixPlan`, then `Invoke-FixPlan` with `Read-FixConfirmation` mocked to `yes`, `$script:NonInteractive` and `Test-ProcessElevated` mocked to interactive/elevated and the writable-plan check mocked to pass: the Run value is gone and the file is in quarantine; then `Invoke-FixUndo`: both are back, the file's hash matches. Skip this section with a printed reason when the harness artifacts were not created.
- [ ] **Step 2: Run, confirm failure (before wiring is complete) or pass; fix what fails.**
- [ ] **Step 3: Write the docs.** In the final report to the owner, list the GitHub About text change ("Read-only" → read-only unless you apply a fix plan) for them to approve; do not edit it.
- [ ] **Step 4: Static checks and harness, both shells; CI green.**
- [ ] **Step 5: Commit** `Test the fix round trip and document investigate and fix`.

---

## After this plan: Health (#96)

Health is a separate plan, written after Task 16 lands, because its cleanup and startup actions are new action types in this catalog and go through `-FixPlan` / `-ApplyFixPlan` / `-UndoFix`. Its read-only checks (#97 disk, #99 system state, #100 event logs, #102 updates, #103 guided repair) do not depend on Phase 4 and could start once Phase 2 is done, if the owner wants them sooner. Decisions already made for it (#96): a separate section after the verdict that never changes the verdict or exit codes; on by default with a switch to skip; irreversible cleanup (Recycle Bin, DISM component cleanup, Delivery Optimization, purging quarantine) is copy-only.

## Release checkpoints

Each phase ends in a state that could ship. Ask the owner before cutting any release; a natural split is Phases 1–2 as one release and Phases 3–4 as the next.
