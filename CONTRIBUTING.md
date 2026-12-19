# Contributing to Am I Hacked?

Thanks for considering a contribution. This guide covers module authoring, the test harness, and config contributions.

## Adding a New Module

### 1. Create the file

Drop `Check-YourModuleName.ps1` into the `modules/` directory. The orchestrator auto-discovers any file matching `Check-*.ps1`.

### 2. Add the metadata block

At the top of your file, include a metadata comment:

```powershell
<# MODULE
Name: YourModuleName
Description: What This Module Checks
Category: Security
Author: Your Name
#>
```

The `Description` field is displayed in the console and report. The module name used by the orchestrator (for `-SkipModules` and the `Invoke-{Name}Checks` function) comes from the filename (`Check-{Name}.ps1`), not from the `Name` field, so keep `Name` the same as the `{Name}` part of the filename to avoid confusion.

### 3. Implement the function

Your file must define a function named `Invoke-{Name}Checks` (helper functions are fine too):

```powershell
function Invoke-YourModuleNameChecks {
    Write-Status "Running your checks..."

    # Your detection logic here

    Add-Finding -Severity "WARNING" -Category "YourModuleName" `
        -RuleId "AIH-YOURAREA-SOMETHING-SUSPICIOUS" -Key $item.Path `
        -Title "Something Suspicious" `
        -Description "Explain what was found and why it matters." `
        -Remediation "Remove-Whatever -Name 'thing'" `
        -Details @{ Key = "value" } `
        -MITRE @("T1547.001")

    Write-Status "YourModuleName analysis complete."
}
```

### 4. Key conventions

- **Severity levels**: `CRITICAL` = strong IOC requiring immediate action. `WARNING` = suspicious, needs investigation. `INFO` = informational, worth noting.
- **Remediation**: Include copy-pasteable PowerShell commands when possible. The report auto-detects cmdlet names and makes them clickable.
- **Error handling**: Use `-ErrorAction SilentlyContinue` for commands that may fail without admin. Wrap each section in `try/catch`, and when a whole check cannot run, call `Add-CheckError -Module <Name> -Check <what> -Reason "$_"`: the scan then ends INCOMPLETE instead of CLEAN.
- **Config access**: Reference `$script:Config` for whitelists and tuning parameters.
- **Offline mode**: Check `$script:OfflineMode` before making API calls.
- **No external dependencies**: PowerShell 5.1+ built-in cmdlets only.
- **Rule IDs**: Every `Add-Finding` call needs a constant `-RuleId "AIH-<AREA>-<NAME>"` (uppercase, unique, never renamed once released) and, when the finding is about a specific item, a `-Key` that identifies it (file path, account, port, ...). Add each new rule ID to [docs/RULES.md](docs/RULES.md); the test harness fails if code and docs disagree.
- **MITRE ATT&CK**: Every detection should include a `-MITRE @("T1xxx.xxx")` array of relevant technique IDs. Status findings (a lookup skipped, a check that could not run) don't need one.
- **Redaction**: Handled automatically by `Add-Finding`. Module authors do not need to mask sensitive data.
- **Helper functions**: Put a helper that only your module uses in your module file. `lib/Helpers.ps1` is for code that two or more modules, the orchestrator or the report use. The orchestrator, `lib/` and every module run in one scope, so a name must be defined in only one file: the harness fails on a name defined twice, and the scan warns when a module redefines a function that is already loaded.
- **Non-interactive mode**: `$script:NonInteractive` is set when `-CIMode` is used or the environment is non-interactive. Modules do not need to check it.

## Running the Test Harness

```powershell
# From the repo root
.\tests\Invoke-MockScan.ps1

# Keep artifacts for debugging
.\tests\Invoke-MockScan.ps1 -KeepArtifacts
```

The test harness:
1. Runs unit tests against the helpers, report generator and modules (with mocked cmdlets), including the check that every rule ID matches docs/RULES.md
2. Creates safe mock IOCs (HKCU Run keys, stealer-pattern files, double-extension files, ...)
3. Runs `AmIHacked.ps1 -ExportJson -ExportSarif -Offline -CreateBaseline -Force -CIMode`, then several smaller scans (CI summary, redaction, baselines, config and output failures)
4. Validates the JSON, SARIF and HTML report output
5. Cleans up all artifacts, even when a test fails

The scans in steps 2 to 4 run against the machine you run the harness on, and step 2 writes a real HKCU Run key and files in `%TEMP%` (removed again unless you pass `-KeepArtifacts`). Their output contains that machine's real processes, services and IPs, so don't paste it into issues or docs. For sample output, use `.\scripts\New-DemoOutput.ps1`, which runs the scanner on synthetic data and regenerates the website's examples, the sample report, the rule catalog and `assets/demo.svg`.

When you add tests:

- Start each group with `Write-TestHeader`. It removes every mock function the previous group defined and puts back the real `lib\` and `modules\` functions, so define the mocks a group needs inside that group.
- Use `Assert-True <condition> "<what should hold>" "<detail shown on failure>"`.
- Pass `-ConfigPath $testConfigPath` to every scan the harness starts. That file is `config/config.example.json` without suppressions or API keys, so your own `config/config.json` never changes the results (the harness checks this).

Some tests need an elevated (Administrator) PowerShell to see everything; they still run, with fewer findings, without it. The harness runs under both Windows PowerShell 5.1 and PowerShell 7 in CI.

Run the static checks too (CI gates on both):

```powershell
.\tests\Invoke-StaticChecks.ps1 -Analyzer   # UTF-8 BOM, parse errors, PSScriptAnalyzer (needs the PSScriptAnalyzer module)
```

Exit code is the number of failed tests (0 = all passed).

## Config Contributions

### Whitelists and trusted entities

To change a default, edit `Get-DefaultConfig` in `lib/Helpers.ps1` and put the same value in `config/config.example.json`; the harness fails if they differ. For your own machine, use `config/config.json`.

- **ProcessWhitelist**: Process names (lowercase, no `.exe`) that skip the signature check, only when they run from the Windows or Program Files folders
- **TrustedAppDirs**: App folders directly under Program Files, `%LOCALAPPDATA%`, `%LOCALAPPDATA%\Programs` or `%APPDATA%` whose processes skip the signature check (empty by default)
- **TrustedIPs**: Empty by default. Don't add cloud or CDN provider ranges: anyone can rent addresses in them
- **TrustedPorts**: Expected listening ports
- **TrustedCompanies**: Exact certificate CN or O of signers to trust. A version-info `CompanyName` is never trusted on its own
- **TrustedDomainSuffixes**: Domain suffixes (e.g., `.microsoft.com`); a busy connection drops to INFO only when its reverse-DNS name ends in one and resolves back to the same IP
- **SuspiciousParentChild**, **SuspiciousTempExtensions**, **BackdoorPorts**: Detection rules. Entries in `config.json` are added to the built-in rules; `RemoveDefaults` drops built-in ones

### Guidelines

- Whitelists should be conservative. Only add entries that generate false positives on a clean default Windows install.
- Include a comment or PR description explaining why the entry is needed.
- Test your config changes with the test harness before submitting.

## Code Style

- All `.ps1` files must use **UTF-8 BOM** encoding (PowerShell 5.1 reads files as Windows-1252 without it, breaking non-ASCII characters). Run `fix-bom.ps1` after any edit to re-apply the BOM (most editors and the Claude Code Edit tool strip it on save).
- PowerShell verb-noun naming for functions
- Consistent indentation (4 spaces)
- Section headers with `# ── N. Section Name ──...` pattern
- Status messages via `Write-Status`, not `Write-Host`

### Git hooks (BOM enforcement)

A pre-commit hook rejects commits that include `.ps1` files without a UTF-8 BOM. Activate it once per clone:

```sh
git config core.hooksPath .githooks
```

If the hook blocks your commit, run `fix-bom.ps1`, re-stage, and commit again.

## Submitting a PR

1. Fork the repo and create a feature branch
2. Add or modify your module/check
3. Run `.\tests\Invoke-StaticChecks.ps1 -Analyzer` and `.\tests\Invoke-MockScan.ps1` (ideally under both `powershell` and `pwsh`) and ensure everything passes
4. Submit a PR with:
   - What the check detects
   - False positive considerations
   - Any config additions needed

## Releasing (maintainers)

Releases are built by `.github/workflows/release.yml` when a version tag is pushed:

1. Set `$script:Version` in `AmIHacked.ps1`, add a `## [x.y.z] - YYYY-MM-DD` section to `CHANGELOG.md`, and update the supported versions in `SECURITY.md`.
2. Preview the release locally: `.\scripts\Build-Release.ps1 -Tag vx.y.z` (checks the version, writes the notes and the zip to `dist\`).
3. Commit to `main`, then tag and push: `git tag vx.y.z` and `git push origin main vx.y.z`.

The workflow runs the full CI suite, fails if the tag and `$script:Version` disagree or the changelog section is missing, and publishes a GitHub release with the changelog section as notes, `Am-I-Hacked-x.y.z.zip`, and its `.sha256`. Tags with a suffix (`v1.0.0-rc.1`) become pre-releases.
