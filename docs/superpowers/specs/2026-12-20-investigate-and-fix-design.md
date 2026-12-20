# Investigate and fix findings: design

Status: approved by the owner on 2026-12-20. Implementation plan: `docs/superpowers/plans/2026-12-20-investigate-and-fix.md`.

## Why

Today a scan ends with a report: each finding has a description and generic remediation text, with commands detected by pattern and made copyable. The owner's question was: "Right now, it gives a report about findings. What if it could further investigate them, and even mitigate the issues?"

The goal is to close the gap between "here is a finding" and "I know whether it is real, and I have dealt with it", without giving up what makes the tool trustworthy: it assumes the machine may be compromised, it never acts behind your back, and its report is an inert file.

## Decisions made with the owner

1. **Three tiers.** Investigation is always read-only. Guided fixes (exact steps you run yourself) are the default. An opt-in apply mode carries out only safe, reversible fixes.
2. **Investigation runs in two depths.** A light evidence pass runs during every scan (cheap lookups). A deep, on-demand investigation of chosen findings runs with `-Investigate` (event logs, timeline, related artifacts).
3. **Apply mode works as plan, then apply.** `-FixPlan` writes a plan and changes nothing. You remove what you don't want. `-ApplyFixPlan` applies the rest, and immediately before each change it checks that the item still looks as it did when the plan was made, skipping it if not.
4. **The first set of automatic fixes** is the table in "Fix catalog" below, including disabling accounts and stopping services behind guardrails.
5. Accepted proposals: apply mode needs an elevated window, writes an undo log, and its plan is the dry run. Irreversible actions are never automatic: they stay guided or are replaced by a reversible version (quarantine instead of delete, disable instead of remove). The HTML report never runs anything.
6. **Never unattended.** Applying a plan and undoing one always need a person to type the confirmation in the window. There is no switch that skips it, in any mode. Scripts, CI and AI agents can make plans, but cannot apply or undo them.
7. **A private, locked-down map holds the real values.** Every scan writes a small private file mapping each finding ID to its real (unmasked) item, with the same permissions as reports. Plan and undo files always hold real values. `-Redact` and `-CIMode` keep masking everything that is displayed or meant to be shared (console, HTML report, JSON, SARIF, CI summary), so investigating and planning work after any scan, masked or not.

## Goals

- For each WARNING or CRITICAL finding, show enough evidence to judge whether it is real without leaving the tool.
- Turn generic remediation text into exact, item-specific steps.
- Let a careful user apply the common reversible fixes in one reviewed step, and undo them.
- Keep the same code path for "what the guided step says" and "what apply mode does", so they cannot drift.

## Non-goals

- Not an antivirus or EDR: no real-time protection, no resident agent, no signature engine.
- No remote or fleet management. Everything runs on the machine being scanned.
- No automatic deletion of anything, and no ending of processes.
- No claim that a fixed machine is clean. A machine with a CRITICAL verdict may still be under someone else's control; the tool says so.

## Anti-goals (failure even if it works)

- A fix that breaks Windows startup, locks the owner out, or removes the evidence of what happened.
- An action taken that the user did not see and approve, item by item.
- A plan or undo log that someone without administrator rights can change to make the elevated tool act on the wrong item.
- The HTML report becoming something that can run commands.
- Scans that become noticeably slower for everyone because of investigation.

## Constraints

- PowerShell 5.1 and 7 on Windows 10/11, no dependencies, UTF-8 with BOM, all static checks and the mock harness passing on both shells.
- The existing trust model: an elevated run refuses code and config that non-administrators can change (`Get-NonAdminWriter`), baselines are never written automatically, files written by elevated runs are protected with `Set-PrivateAcl`.
- Redaction stays at its choke points. Anything new that ends up in console, report, JSON or SARIF output goes through `Invoke-Redact` / `Invoke-RedactObject`. The only files that hold real values are the finding map, plans and undo logs (decision 7); they are never printed and never included in exports.
- `Add-Finding` stores redacted values today. The real target of each finding (path, value, task, account, service) has to be captured before redaction, for example through a new parameter, and kept only in memory and in the finding map.
- `-CIMode` keeps its contract: exit codes 0 to 4 and the JSON summary for scans are unchanged.
- The tests never use real data from the machine they run on, and only create, change and undo artifacts the harness made itself.
- Public wording: the GitHub About text, `SECURITY.md` and the README currently call the tool read-only. They change to "read-only unless you run `-ApplyFixPlan`" when apply mode ships.

## Approaches considered (how it is built)

- **A. One response catalog keyed by rule ID (chosen).** A new `lib/Response.ps1` holds a small set of action types (Run value, file quarantine, task, Defender exclusion, proxy, hosts entry, WMI subscription, account, service). A table maps each rule ID to its evidence kind and to an action type or "guided only". Each action type implements: describe, guided commands, precondition fingerprint, apply, undo.
  Chosen because the same fix is needed by findings from different modules (a Run key comes from FileSystem and from Baseline), the mapping can be tested against `docs/RULES.md` like rule IDs are today, and guided text and apply share one implementation.
- **B. Fix functions inside each module.** Keeps everything about a check in one file, but duplicates the same action across modules and the Baseline code, and modules are dot-sourced into one shared scope where duplicate names already have to be policed.
- **C. A separate responder script.** Clean separation, but it would have to re-implement trust checks, redaction and output, and two entry points double the elevated attack surface.

## Overview of the user's flow

```
.\AmIHacked.ps1                        # scan as today; findings now carry light evidence and guided steps
.\AmIHacked.ps1 -Investigate 3a9c21de  # deep dive on one finding from the last JSON export
.\AmIHacked.ps1 -FixPlan               # scan, then write a fix plan; nothing is changed
.\AmIHacked.ps1 -ApplyFixPlan <plan>   # elevated: re-check each action, confirm, apply, write an undo log
.\AmIHacked.ps1 -UndoFix <undo log>    # elevated: put changes back
```

## Part 1: Finding IDs

Each finding gets a short `FindingId`: the first 8 hex characters of SHA-256 over `RuleId + "\0" + Key` (unredacted), lower case. It is stable across scans for the same item, appears in the console next to the title, in the HTML report, in the JSON and SARIF exports, and is how `-Investigate` and the plan refer to findings. Findings without a key use the title in its place. Collisions within one scan are resolved by extending to 12 characters for the colliding findings.

### The finding map

Every scan writes `AmIHacked_<timestamp>_findings.map.json` next to its report: for each finding, `FindingId`, `RuleId`, the real `Key` and the real structured target. It is written with the report's permissions (current user, Administrators, SYSTEM; read-only for the user on elevated runs). It is never printed, never part of the JSON, SARIF or CI exports, and the README says plainly that it holds real values. `-Investigate` reads it by default (the newest map in `-OutputPath`); `-FindingsPath` can name another map or an unredacted JSON export.

## Part 2: Light evidence during the scan

After all modules have run and before output is written, an evidence pass adds an `Evidence` object to every WARNING and CRITICAL finding whose evidence kind is known (see the appendix). INFO and suppressed findings get none.

Evidence by kind:

| Kind | What is collected |
|---|---|
| file | SHA-256, size, creation and last-write time, owner, Authenticode status and signer (`Get-FileSignature`), and the `Zone.Identifier` stream's `HostUrl`/`ReferrerUrl` if present |
| process | PID, parent PID and name, start time, user, command line (through `Protect-CommandLine`), and the file evidence for its path |
| service | binary path, account, start mode, state, and the file evidence for the binary |
| task | author, registration date, run-as user, last and next run time, and the file evidence for each action's executable |
| registry value | key, value, data, last-write time of the key, and the file evidence for the command's executable (via `Get-CommandLineRisk`'s path extraction) |
| account | SID, created time if available, last logon, enabled, group memberships |
| listener / connection | owning process evidence |

Rules:
- Evidence is collected once per distinct path, process or object (cached for the scan).
- A time budget (`EvidenceTimeoutSeconds`, default 30) bounds the whole pass. Findings not reached get `Evidence = @{ Skipped = "time budget" }`, and this is not a check error.
- `-NoEvidence` skips the pass. `-CIMode` keeps it on (it is cheap).
- Every value goes through `Invoke-RedactObject` before it is stored, since this runs after `Add-Finding`.
- A failure to collect one item is recorded in that finding's evidence (`Error`), not as a check error, so the verdict is unchanged.

The JSON export's `SchemaVersion` becomes 3 (adds `FindingId`, `Evidence`, `Response`).

## Part 3: Guided fixes

Every finding with a rule mapped to an action type or to a guided-only response gets a `Response` object:

- `Kind`: `fix` (can be applied by apply mode), `guided` (steps only) or `none`.
- `Steps`: ordered plain-language steps.
- `Commands`: the exact PowerShell commands for this item, with every value quoted as a PowerShell literal, generated by the same action type that apply mode uses. For guided-only responses they are the commands the user would run themselves (for example `Stop-Process -Id 7312` after checking the evidence, or `sfc /scannow`).
- `Undo`: for `fix` responses, the commands that reverse it.
- `Impact`: `normal` or `higher` (accounts and services).

The existing free-text `Remediation` stays for rules without a response, and as the explanation above the steps.

## Part 4: Deep investigation (`-Investigate`)

```
.\AmIHacked.ps1 -Investigate <FindingId>[,<FindingId>...] [-FindingsPath <json export>] [-LookbackDays 30]
```

- Reads the finding from the finding map (Part 1), by default the newest one in `-OutputPath`, so it works after any scan, masked or not. It does not rescan. The finding's `RuleId` and `Key` are treated strictly as data: they are passed to cmdlets as parameter values, never pasted into command strings or scriptblocks.
- Read-only. Works without elevation, with less evidence (the Security log and Prefetch need admin; what could not be read is listed).
- Collects, by evidence kind, bounded by `-LookbackDays` (default 30) and a per-source result cap:
  - the full light evidence again (it may have changed since the scan);
  - for files: Defender detection history for the path (`Get-MpThreatDetection`), Prefetch entries and their run times, other autoruns, tasks, services and WMI consumers that reference the same path;
  - event log entries that mention the item: process creation 4688 and Sysmon 1 if present, service install 7045, task registered 4698/106, account created 4720, added to a group 4732, logon 4624/4625 for accounts, Defender configuration change 5007 for exclusions, WMI activity 5861, log cleared 1102/104;
  - for processes and listeners: current network connections of the process.
- Builds a timeline: every timestamp found, sorted, each with its source and a one-line description.
- Output: a console summary, and `AmIHacked_investigate_<FindingId>_<timestamp>.html` and `.json` in the reports folder, written with the same protections as reports. The HTML uses the report's styles and escaping (`ConvertTo-HtmlText`).
- Honours `-Redact` and `-CIMode` like a scan. In `-CIMode` it prints a JSON summary with the same delimiter and exits 0, or 3 when a source could not be read.

## Part 5: Fix plan (`-FixPlan`)

```
.\AmIHacked.ps1 -FixPlan [usual scan options]
```

- Requires an elevated window, and exits 4 without one: the fingerprints need administrator access, and only an elevated run can write a plan that non-administrators cannot change (a plan from a normal window could never pass the apply step's check). *(Builder-check call.)*
- Runs a normal scan, then writes `AmIHacked_fixplan_<timestamp>.jsonl` to the reports folder. The plan holds real values even under `-Redact` / `-CIMode` (decision 7); what is printed about it is masked.
- The plan is built from the live scan, never from an earlier export.
- Included: WARNING and CRITICAL findings, not suppressed, whose response kind is `fix` and whose guardrails pass. Findings that fail a guardrail are listed in the plan header as guided-only, with the reason.
- Format: JSON Lines. The first line is a header (tool version, machine identity hash, scan time, verdict). Each following line is one action, starting with fields that read well on their own:
  `{"id":"A3","summary":"Disable scheduled task \\Microsoft\\Windows\\UpdateCheck","impact":"normal","findingId":"3a9c21de","ruleId":"AIH-BASE-NEW-TASK","type":"task","target":{...},"expect":{...},"evidence":{...}}`
  Removing a line removes that action.
- `expect` is the precondition fingerprint: the exact state the action is allowed to change (for example the Run value's data, the file's SHA-256 and size, the task's action list and enabled state, the account's SID and enabled state).
- Elevated runs write the plan read-only for the user (`Set-PrivateAcl -UserAccess Read`), and print its path and SHA-256. To remove actions you either edit it from an elevated editor or pass `-SkipActions A2,A5` to the apply step.
- When the verdict is COMPROMISED, the plan header and the console say plainly that fixing these items does not prove the attacker is gone, and that isolating the machine and reinstalling Windows is the safe course.
- `-FixPlan` works in `-CIMode` (it only reads). The summary JSON gains `fixPlan: { path, sha256, actions, guidedOnly }`.
- A plan expires 7 days after it was made; applying an older plan is refused with a message to make a new one.

## Part 6: Applying a plan (`-ApplyFixPlan`)

```
.\AmIHacked.ps1 -ApplyFixPlan <plan> [-SkipActions A2,A5]
```

Order of operations:

1. Requires an elevated, interactive window; otherwise exits with a message (exit 4, "not run"). A non-interactive host, `-CIMode` or `[Environment]::UserInteractive = $false` is always refused (decision 6).
2. The existing check of the tool's own files (`Get-NonAdminWriter`) runs as for any elevated run.
3. Refuses a plan file that non-administrators can change or replace (same test as `Get-BaselineWriter`), and a plan whose header names a different machine.
4. For each action: re-reads the current state and compares it to `expect`. Any difference skips the action ("state changed since the plan"). The guardrails are evaluated again on the current state.
5. Prints the list of actions that will run and the plan file's SHA-256, then asks once: `Apply 4 changes from plan 9f2c41ab? Type yes`. The approval is bound to that hash: the file is read once into memory, hashed, and only that content is applied. There is no switch that skips this prompt.
6. Before each change, writes that action's prior state to the undo log; then applies it; then re-reads to confirm it took effect.
7. A failed action is recorded and the run continues with the next one. Nothing is rolled back automatically; the undo log covers what was applied.

Outputs:
- `reports\fixes\<timestamp>\undo.json` with the plan's SHA-256 and one entry per applied action (prior state, post state, time), quarantined files beside it, all written read-only for the user. Its SHA-256 is printed.
- A console summary: applied, skipped (with reason), failed (with error).
- Exit codes for this mode: 0 all applied, 1 some skipped, 2 some failed, 4 not run.
- The baseline is never updated by a fix.

## Part 7: Undo (`-UndoFix`)

```
.\AmIHacked.ps1 -UndoFix <undo.json> [-Actions A3]
```

- Elevated and interactive only, like apply; refuses an undo log that non-administrators can change.
- For each entry, checks that the item is still in the post-fix state; if something else changed it since, skips it rather than overwrite.
- Restores in reverse order of application, confirms once like apply, records results in the same folder (`undo-result.json`).

## Fix catalog (first version)

| Action type | Rules (examples, full list in the appendix) | Apply | Undo |
|---|---|---|---|
| registry value | autoruns, IFEO debugger, AppInit DLLs, Winlogon Shell/Userinit, COM hijack | save value (or key export for COM), then remove it, or set Winlogon values to the Windows defaults | write the saved data back |
| file quarantine | Startup folder items, temp files, stealer output, browser profile archives, VirusTotal detections, PowerShell profile injection | move into `reports\fixes\<ts>\quarantine\` under a non-executable name, admin-only ACL, record SHA-256 | move back to the original path and check the hash |
| scheduled task | suspicious, new and changed tasks | disable | enable |
| Defender exclusion | path, process and extension exclusions | `Remove-MpPreference` | `Add-MpPreference` |
| proxy | WinHTTP proxy, system proxy, PAC URL | save current settings, reset | restore saved settings |
| hosts entry | hosts lines that block security sites | back up the file, comment out the matching lines | restore the backup if the file is unchanged since |
| WMI subscription | bindings and their filter and consumer | export all three, then remove them | re-create from the export |
| account (higher impact) | hidden, new, re-enabled accounts | disable | enable |
| service (higher impact) | service running from a user folder, new or changed services | stop, set start mode Disabled | restore start mode, start if it was running |

Guided only in the first version: ending processes, replacing modified system files (`sfc`, DISM), removing root certificates, firewall changes, removing users from Administrators, re-enabling Defender, AMSI, ETW or logging settings, fixing unquoted service paths, BITS jobs, alternate data streams.

### Guardrails (checked when planning and again when applying)

- Never act on anything under `%windir%` or signed by Microsoft (files, service binaries, task actions).
- File quarantine is skipped when a running process has the file as its image; the plan lists it as guided ("end the process first").
- Accounts: never the current user, never the last enabled member of Administrators, never built-in accounts identified by RID except the Guest account.
- Services: never one whose binary is signed by Microsoft or lives under `%windir%\System32`, never a service other services depend on that are running.
- Defender exclusions set by policy (Group Policy or MDM) cannot be removed locally; they are listed as guided with that reason.
- Tamper Protection or access denied is a failed action with its error, never retried with other means.

## Fit with the HTML report

Each finding card gains, below the description:

```
Finding 3a9c21de · Disable scheduled task (fix A3 in this scan's plan)
Evidence  updchk.exe  unsigned · SHA-256 9f2c… · created 2026-12-19 22:41 · downloaded from http://203.0.113.24/
Steps     1. Check the evidence above ...  2. Run:
          Disable-ScheduledTask -TaskPath '\Microsoft\Windows\' -TaskName 'UpdateCheck'      [copy]
Undo      Enable-ScheduledTask -TaskPath '\Microsoft\Windows\' -TaskName 'UpdateCheck'       [copy]
Dig deeper  .\AmIHacked.ps1 -Investigate 3a9c21de                                            [copy]
```

- Evidence is collapsed by default for INFO-level details and expanded for CRITICAL.
- Commands use the existing copy mechanism; no button runs anything, and the page adds no script beyond what it has today.
- The report header shows the plan path when the scan was run with `-FixPlan`.

## Testing

- Unit tests in the harness for every action type, run against mocks: describe, commands, fingerprint, apply, undo, and the "state changed" skip.
- A test that every rule ID in `docs/RULES.md` has a response entry (fix type, guided, or none) and an evidence kind, and the reverse.
- Guardrail tests: current user, last administrator, Microsoft-signed service, `%windir%` file, running image, policy exclusion.
- Plan and undo files: refused when writable by non-administrators, refused for another machine, refused after 7 days, skipped actions on a tampered `expect`.
- Apply and undo refuse in a non-interactive host and in `-CIMode`, whatever other switches are passed.
- Redaction: after a `-Redact` scan, the console, report and exports contain no real user or computer name, while the finding map and plan hold the real values and are written with the private permissions.
- End-to-end on harness-made artifacts only (a HKCU Run value, a temp file, a harness-created task and service on elevated CI runners): plan, apply, verify, undo, verify.
- Evidence pass: time budget respected, redaction applied, a failure inside it does not change the verdict.
- `-Investigate` against a mock export, with event-log cmdlets mocked.

## Documentation changes when it ships

README (new "Investigate and fix" section), `docs/RULES.md` (evidence kind and response columns), `CONTRIBUTING.md` (how to add an action type), `CLAUDE.md`, `SECURITY.md` scope wording, and the GitHub About text ("read-only" qualified).

## Left to the builder

- Internal structure of `lib/Response.ps1` and how action types are registered.
- Exact event IDs per evidence kind beyond those listed, and the per-source result cap.
- Console layout of the evidence and plan summaries, within the existing style.
- Whether the investigation HTML shares the report generator's page shell or has its own small one.
- Splitting the work into releases; a sensible order is IDs and light evidence, then guided responses, then `-Investigate`, then plan, apply and undo.

## Appendix: rule mapping (first version)

Evidence kind / response for each WARNING and CRITICAL rule. INFO-only rules get no evidence and no response unless listed.

| Rules | Evidence | Response |
|---|---|---|
| AIH-PROC-UNSIGNED, AIH-PROC-RUNNING-FROM-TEMP, AIH-PROC-ATTACK-TOOL, AIH-PROC-SUSPICIOUS-CHAIN | process | guided (end process after checking) |
| AIH-PROC-SERVICE-USER-DIR, AIH-BASE-NEW-SERVICE, AIH-BASE-SERVICE-CHANGED | service | fix: service |
| AIH-PROC-UNQUOTED-SERVICE-PATH | service | guided |
| AIH-NET-UNCOMMON-REMOTE-PORT, AIH-NET-MALICIOUS-IP, AIH-NET-UNUSUAL-LISTENER, AIH-NET-REMOTE-ACCESS-LISTENER, AIH-NET-HIGH-CONNECTION-COUNT, AIH-BASE-NEW-PORT | listener / connection | guided |
| AIH-NET-HOSTS-BLOCKS-SECURITY | file (hosts) | fix: hosts entry |
| AIH-NET-SYSTEM-PROXY, AIH-NET-WINHTTP-PROXY, AIH-NET-PAC-URL | registry value | fix: proxy |
| AIH-NET-UNUSUAL-DNS-SERVER, AIH-NET-FIREWALL-DISABLED | none | guided |
| AIH-ACCT-HIDDEN-ACCOUNT, AIH-ACCT-NEW-ACCOUNT, AIH-BASE-NEW-ACCOUNT, AIH-BASE-ACCOUNT-ENABLED | account | fix: account |
| AIH-ACCT-UNEXPECTED-ADMIN, AIH-BASE-NEW-ADMIN, AIH-ACCT-NO-PASSWORD-REQUIRED, AIH-ACCT-BRUTE-FORCE, AIH-ACCT-RDP-LOGONS | account | guided |
| AIH-ACCT-MEMORY-DUMP, AIH-ACCT-HIVE-COPY, AIH-ACCT-NTDS-COPY, AIH-FS-STEALER-OUTPUT, AIH-FS-BROWSER-PROFILE-ARCHIVE, AIH-FS-TEMP-FILE, AIH-FS-STARTUP-FOLDER, AIH-BASE-NEW-STARTUP-ITEM, AIH-FS-VT-DETECTION, AIH-DE-PS-PROFILE | file | fix: file quarantine |
| AIH-FS-MODIFIED-SYSTEM-EXE, AIH-FS-MODIFIED-SYSTEM-DLL | file | guided (`sfc`, DISM) |
| AIH-FS-WALLET-ACCESS, AIH-FS-ALTERNATE-DATA-STREAM | file | guided |
| AIH-FS-AUTORUN-SUSPICIOUS, AIH-BASE-NEW-AUTORUN, AIH-BASE-AUTORUN-CHANGED, AIH-FS-IFEO-DEBUGGER, AIH-BASE-NEW-IFEO-DEBUGGER, AIH-FS-APPINIT-DLLS, AIH-FS-WINLOGON-SHELL, AIH-FS-WINLOGON-USERINIT, AIH-FS-COM-HIJACK | registry value | fix: registry value |
| AIH-FS-WMI-BINDING, AIH-FS-WMI-COMMANDLINE-CONSUMER, AIH-FS-WMI-SCRIPT-CONSUMER, AIH-BASE-NEW-WMI-SUBSCRIPTION | none | fix: WMI subscription |
| AIH-FS-WMI-NAMESPACE | none | guided |
| AIH-FS-SCHEDULED-TASK, AIH-BASE-NEW-TASK, AIH-BASE-TASK-ACTION-CHANGED | task | fix: scheduled task |
| AIH-FS-GHOST-TASK, AIH-FS-HIDDEN-TASK | task | guided (the task is not visible to the Task Scheduler API) |
| AIH-FS-BITS-JOB | none | guided |
| AIH-FS-DEFENDER-EXCLUSION-PATH, AIH-FS-DEFENDER-EXCLUSION-PROCESS, AIH-FS-DEFENDER-EXCLUSION-EXTENSION, AIH-BASE-NEW-EXCLUSION | none | fix: Defender exclusion |
| AIH-DE-* (Defender, AMSI, ETW, logging, root CA, log cleared, services stopped), AIH-BASE-NEW-ROOT-CERT | none, or file for AMSI DLL | guided |
| AIH-BASE-HASH-MISMATCH, AIH-BASE-UNREADABLE, AIH-GEN-* | none | none (existing remediation text) |
