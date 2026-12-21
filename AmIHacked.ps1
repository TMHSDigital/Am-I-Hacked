<#
.SYNOPSIS
    Am I Hacked? - Comprehensive Windows Security Assessment Tool
.DESCRIPTION
    Runs a battery of security checks across multiple domains including:
      - Process & Service Analysis
      - Network Indicators
      - Account & Authentication
      - File System Red Flags
      - Defense Evasion Detection
    Generates an HTML report with findings categorized as CRITICAL, WARNING, or INFO.
.PARAMETER OutputPath
    Directory for the HTML report, exports and baseline. Defaults to .\reports. Scans auto-compare
    against baseline_latest.json in this directory.
.PARAMETER SkipModules
    Array of module names to skip (e.g., 'Network','FileSystem')
.PARAMETER Modules
    Run only these modules (Baseline comparison still runs unless skipped). Use -ListModules to see names.
.PARAMETER ListModules
    List the available modules with their descriptions and exit.
.PARAMETER ConfigPath
    Path to config.json for whitelists and API keys. Defaults to .\config\config.json
    Copy config\config.example.json to config\config.json to customize.
.PARAMETER Offline
    Disable VirusTotal and AbuseIPDB calls and reverse-DNS lookups. Rely purely on local heuristics.
.PARAMETER BaselinePath
    Path to a previous baseline JSON for diff comparison. Without it, baseline_latest.json in
    -OutputPath is used when present.
.PARAMETER BaselineHash
    SHA-256 of the baseline file, as printed by -CreateBaseline. If the baseline's hash differs,
    it is not used and a WARNING is raised. If the baseline is missing, a WARNING is raised and
    the verdict is INCOMPLETE.
.PARAMETER CompareTo
    A previous -ExportJson file. Findings are matched against it by rule ID and key: new ones get a NEW badge in the
    HTML report, the console, report and CI summary show new/unchanged/resolved counts, and the JSON export marks each
    finding's Change and lists the Resolved findings. An unreadable file makes the scan INCOMPLETE.
.PARAMETER CreateBaseline
    Export a baseline snapshot of the current system state. Run this on a known-clean system first.
    Refused when the same scan found CRITICAL findings, unless -Force is given.
.PARAMETER Force
    With -CreateBaseline: create the baseline even though the scan found CRITICAL findings.
.PARAMETER NoEvidence
    Skip the evidence pass (hash, signature, owner, download origin, process and object details added to WARNING and
    CRITICAL findings). The pass is bounded by EvidenceTimeoutSeconds in the config (default 30).
.PARAMETER ExportJson
    Emit findings as a JSON file alongside the HTML report.
.PARAMETER ExportSarif
    Also write the findings as a SARIF 2.1.0 log (.sarif) with stable rule IDs and fingerprints.
.PARAMETER VerboseOutput
    Enable verbose console output during scan (same as the common -Verbose switch).
.PARAMETER Redact
    Mask the operator's identity (computer name, username, domain, profile path) in console output,
    HTML reports, and JSON exports. Useful for screenshots or sharing reports publicly.
.PARAMETER CIMode
    Machine-friendly mode for CI pipelines and AI agents (Claude Code, Cursor, etc.).
    Suppresses the ASCII banner and browser auto-open, auto-enables -Redact,
    prints a JSON summary to stdout, and exits with a structured code (0=clean, 1=warnings, 2=critical,
    3=incomplete: a check could not run).
.PARAMETER AllowWritableToolFolder
    Scan even though this window is elevated and the scripts, modules or config the scan loads can be changed by
    non-administrator accounts. Without it such a scan stops before loading anything and
    exits with code 4. With it, the scan runs, and its verdict is INCOMPLETE because its own code cannot be trusted.
.NOTES
    Author: TM Hospitality Strategies / Am I Hacked Project
    License: MIT
    Requires: Windows 10/11, PowerShell 5.1+
    Run as Administrator for full results.
#>

# $PSScriptRoot is empty during param() evaluation under powershell.exe -File, so the body sets it as a fallback
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidAssignmentToAutomaticVariable', 'PSScriptRoot', Justification = 'Fallback for powershell.exe -File')]
[CmdletBinding()]
param(
    [string]$OutputPath = "",
    [string[]]$SkipModules = @(),
    [string[]]$Modules = @(),
    [switch]$ListModules,
    [string]$ConfigPath = "",
    [switch]$Offline,
    [string]$BaselinePath,
    [string]$BaselineHash = "",
    [string]$CompareTo = "",
    [switch]$CreateBaseline,
    [switch]$Force,
    [switch]$ExportJson,
    [switch]$ExportSarif,
    [switch]$VerboseOutput,
    [switch]$Redact,
    [switch]$CIMode,
    [switch]$AllowWritableToolFolder,
    [switch]$NoEvidence
)

# ── PSScriptRoot fallback (empty when invoked via powershell.exe -File) ────

if (-not $PSScriptRoot) {
    $PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
}
if (-not $OutputPath) { $OutputPath = Join-Path $PSScriptRoot "reports" }
if (-not $ConfigPath) { $ConfigPath = Join-Path $PSScriptRoot "config\config.json" }

# ── Bootstrap ────────────────────────────────────────────────────────────────

$ErrorActionPreference = "Continue"
if ($VerboseOutput) { $VerbosePreference = "Continue" }
$script:StartTime = Get-Date
$script:Findings = [System.Collections.ArrayList]::new()
$script:FindingTargets = @{}   # FindingId -> real target (finding map only)
$script:FindingIndex = @{}     # FindingId -> real RuleId, Key and Title (finding map only)
$script:SystemInfo = @{}
$script:Config = @{}
$script:OfflineMode = $Offline.IsPresent
# CI behaviour also applies when the host was started with -NonInteractive (accepted abbreviation: -noni)
# or has no window station (services, some scheduled tasks), where UserInteractive is false.
$hostNonInteractive = @([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-noni' }).Count -gt 0
$script:NonInteractive = $CIMode.IsPresent -or $hostNonInteractive -or
                          -not [Environment]::UserInteractive
if ($script:NonInteractive) {
    $script:RedactMode = $true
} else {
    $script:RedactMode = $Redact.IsPresent
}
$script:RedactMap = @{}
$script:SuppressedCount = 0

$script:Version = "0.7.2"

# ── Elevated scan: refuse to load files that non-administrators can change ───
# This runs before anything else is loaded: a check inside lib\Helpers.ps1 could be removed by whoever can edit that file.

function Get-NonAdminWriter {
    <#
        Principals other than SYSTEM, Administrators and TrustedInstaller that can change a file or folder
        (write, append/create, change permissions or take ownership), including a non-admin owner. -Rights sets
        which access rights count (default 0xC0006: WriteData/CreateFiles, AppendData, ChangePermissions, TakeOwnership).
    #>
    param([string]$Path, [int64]$Rights = 0xC0006)
    $trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-3-0")
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return @() }
    $writers = @()
    foreach ($ace in @($acl.Access)) {
        if ("$($ace.AccessControlType)" -ne "Allow") { continue }
        if ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (([int64]$ace.FileSystemRights -band $Rights) -eq 0) { continue }
        $sid = try { $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$($ace.IdentityReference)" }
        if ($sid -notin $trusted) { $writers += "$($ace.IdentityReference)" }
    }
    $ownerSid = try { (New-Object Security.Principal.NTAccount $acl.Owner).Translate([Security.Principal.SecurityIdentifier]).Value } catch { "" }
    if ($ownerSid -and $ownerSid -notin $trusted) { $writers += "$($acl.Owner) (owner)" }
    return @($writers | Sort-Object -Unique)
}

function Get-BaselineWriter {
    <#
        Non-administrators that can change, replace or remove a baseline file: write or delete the file, delete or
        rename the folder it is in (or entries in it), or delete entries in the folder above it.
    #>
    param([string]$Path)
    $folder = Split-Path -Parent $Path
    $parent = if ($folder) { Split-Path -Parent $folder }
    $writers = @(Get-NonAdminWriter $Path -Rights 0xD0006)                         # + Delete
    if ($folder) { $writers += @(Get-NonAdminWriter $folder -Rights 0xD0040) }    # Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership
    if ($parent) { $writers += @(Get-NonAdminWriter $parent -Rights 0xC0040) }    # DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership
    return @($writers | Sort-Object -Unique)
}

# Not $isAdmin: lib\Helpers.ps1 sets $script:IsAdmin when it loads, and variable names are case-insensitive
$runningElevated = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# Elevated: the code and config this run loads must not be changeable by non-administrators, or code running as the
# normal user could change what runs as admin. The auto-compared baseline is data (and -BaselineHash pins it): a
# writable one is reported, not refused (baselines written by scans before 0.7.1 grant their own user full access).
$writableCode = @()
$writableBaseline = @()
if ($runningElevated) {
    $codePaths = @($PSScriptRoot, (Join-Path $PSScriptRoot "lib"), (Join-Path $PSScriptRoot "modules"), (Join-Path $PSScriptRoot "config")) +
        @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter "*.ps1" -File -ErrorAction SilentlyContinue | ForEach-Object FullName) +
        @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot "lib"), (Join-Path $PSScriptRoot "modules") -Filter "*.ps1" -File -ErrorAction SilentlyContinue | ForEach-Object FullName) +
        @($ConfigPath)
    $writableCode = @(foreach ($lp in $codePaths | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
        $w = @(Get-NonAdminWriter $lp)
        if ($w.Count -gt 0) { [PSCustomObject]@{ Path = $lp; Writers = $w -join ", " } }
    })
    $autoBaseline = Join-Path $OutputPath "baseline_latest.json"
    if (Test-Path -LiteralPath $autoBaseline) {
        $w = @(Get-BaselineWriter $autoBaseline)
        if ($w.Count -gt 0) { $writableBaseline = @([PSCustomObject]@{ Path = $autoBaseline; Writers = $w -join ", " }) }
    }
    if ($writableCode.Count -gt 0 -and -not $AllowWritableToolFolder) {
        # lib\Helpers.ps1 (and its redaction) is not loaded yet: mask the identity here, as New-RedactMap does
        $maskIdentity = {
            param([string]$Text)
            if (-not $script:RedactMode) { return $Text }
            $masks = @()
            if ($env:USERPROFILE) { $masks += , @($env:USERPROFILE, (Join-Path (Split-Path $env:USERPROFILE -Parent) "REDACTED-USER")) }
            if ($env:USERNAME) { $masks += , @($env:USERNAME, "REDACTED-USER") }
            if ($env:COMPUTERNAME) { $masks += , @($env:COMPUTERNAME, "REDACTED-PC") }
            if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME) { $masks += , @($env:USERDOMAIN, "REDACTED-DOMAIN") }
            foreach ($m in $masks) { $Text = $Text -replace ('(?<![A-Za-z0-9_])' + [regex]::Escape($m[0]) + '(?![A-Za-z0-9_])'), $m[1].Replace('$', '$$') }
            return $Text
        }
        Write-Host "  [X] Not scanning: this window is elevated, and $($writableCode.Count) of the files and folders this scan would load can be changed by non-administrator accounts:" -ForegroundColor Red
        foreach ($wl in $writableCode) { Write-Host (& $maskIdentity "      $($wl.Path)  [$($wl.Writers)]") -ForegroundColor Red }
        Write-Host "      Anything running as one of those accounts could change what this scan runs as administrator, or what it reports." -ForegroundColor Yellow
        Write-Host "      Copy the tool to a folder only administrators can change, from this elevated window, and run it from there:" -ForegroundColor Yellow
        Write-Host (& $maskIdentity "        Copy-Item -Recurse '$($PSScriptRoot -replace "'", "''")' `"`$env:ProgramFiles\Am-I-Hacked`"") -ForegroundColor White
        Write-Host "      Keep the config and baseline there too. To scan from here anyway, add -AllowWritableToolFolder (the result is then INCOMPLETE)." -ForegroundColor Yellow
        exit 4
    }
}

# ── Helpers (loaded first) ───────────────────────────────────────────────────

. (Join-Path $PSScriptRoot "lib\Helpers.ps1")
. (Join-Path $PSScriptRoot "lib\Response.ps1")
. (Join-Path $PSScriptRoot "lib\Evidence.ps1")

# ── 32-bit host on 64-bit Windows: relaunch, or every System32/registry check sees the WOW64 view ──

$native64 = Get-Native64Host
if ($native64) {
    if (-not (Test-Path $native64)) {
        Write-Host "  [X] 32-bit PowerShell on 64-bit Windows, and no 64-bit PowerShell was found at $native64. Run the scan from 64-bit PowerShell." -ForegroundColor Red
        exit 3
    }
    Write-Host "  [*] 32-bit PowerShell on 64-bit Windows: relaunching under 64-bit PowerShell so System32 and the registry are not redirected." -ForegroundColor Yellow
    $relaunchArgs = @(ConvertTo-ArgumentList $PSBoundParameters)
    $hostArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass")
    if ($hostNonInteractive) { $hostArgs += "-NonInteractive" }
    & $native64 @hostArgs -File $PSCommandPath @relaunchArgs
    exit $LASTEXITCODE
}

# ── Module Discovery & Selection ─────────────────────────────────────────────

$modulesDir = Join-Path $PSScriptRoot "modules"
# Not "$modules": variable names are case-insensitive and $Modules is a [string[]] parameter
$discoveredModules = @(Get-ScanModules -ModulesDir $modulesDir)

if ($ListModules) {
    foreach ($m in $discoveredModules) { Write-Output ("{0,-16} {1}" -f $m.Name, $m.Description) }
    Write-Output ("{0,-16} {1}" -f "Baseline", "Baseline comparison (skip with -SkipModules Baseline)")
    exit 0
}

$moduleSelection = Resolve-ModuleSelection -Available @($discoveredModules | ForEach-Object { $_.Name }) -Modules $Modules -SkipModules $SkipModules
if ($moduleSelection.Unknown.Count -gt 0) {
    Write-Warning "Unknown module name(s): $($moduleSelection.Unknown -join ', '). Valid names: $($moduleSelection.Valid -join ', ')."
}
$SkipModules = $moduleSelection.Skip

# ── Redact Map ───────────────────────────────────────────────────────────────

if ($script:RedactMode) {
    $script:RedactMap = New-RedactMap -UserProfile $env:USERPROFILE -UserName $env:USERNAME `
        -MachineName $env:COMPUTERNAME -Domain $env:USERDOMAIN -ShortProfile (Get-ShortPath $env:USERPROFILE)
}

# ── Load Config (silent — summary printed after banner) ──────────────────────

$script:Config = Get-DefaultConfig
$configProblems = @()
if (Test-Path $ConfigPath) {
    try {
        $script:Config = Merge-Config -Defaults $script:Config -UserConfig (Read-JsonFile $ConfigPath)
        $configProblems = @(Test-Config -Config $script:Config -Defaults (Get-DefaultConfig))
    } catch {
        # The whole file is ignored (suppressions, API keys, trust lists): record it, so the run ends INCOMPLETE
        $script:Config = Get-DefaultConfig
        Add-CheckError -Module "Config" -Check "config.json" -Reason "Could not parse '$ConfigPath' ($_). Built-in defaults were used. Note: Windows PowerShell 5.1 does not accept comments or trailing commas in JSON."
    }
} elseif ($PSBoundParameters.ContainsKey("ConfigPath")) {
    Add-CheckError -Module "Config" -Check "config.json" -Reason "-ConfigPath '$ConfigPath' does not exist. Built-in defaults were used."
}
if ($configProblems.Count -gt 0) {
    foreach ($cp in $configProblems) { Write-Warning (Invoke-Redact "config.json: $cp") }
    Add-Finding -Severity "INFO" -Category "General" -RuleId "AIH-GEN-CONFIG-INVALID" -Key "config.json" `
        -Title "Config File Problems" `
        -Description "config.json has $($configProblems.Count) problem(s), each ignored or replaced by the default: $($configProblems -join '; ')" `
        -Remediation "Fix the listed keys in config.json (see the options table in README.md)." `
        -Details @{ Problems = $configProblems }
}

# Every CIM query in this run (orchestrator, helpers and modules) gives up after CimTimeoutSeconds
$cimTimeout = 0
if (-not [int]::TryParse("$($script:Config.CimTimeoutSeconds)", [ref]$cimTimeout) -or $cimTimeout -le 0) { $cimTimeout = 60 }
$PSDefaultParameterValues = $PSDefaultParameterValues.Clone()   # script-local copy, so the caller's session is not changed
$PSDefaultParameterValues["Get-CimInstance:OperationTimeoutSec"] = $cimTimeout

# ── Admin Check ──────────────────────────────────────────────────────────────

# $runningElevated, $writableCode and $writableBaseline were set before lib\Helpers.ps1 was loaded (see the top of this script)
$isAdmin = $runningElevated
$script:IsAdmin = $isAdmin

# Writable code or config only gets here with -AllowWritableToolFolder: the scan ran anyway, so the verdict is INCOMPLETE
$writableLoaded = @($writableCode) + @($writableBaseline)
if ($writableLoaded.Count -gt 0) {
    $writableSummary = ($writableLoaded | Select-Object -First 3 | ForEach-Object { "$($_.Path): $($_.Writers)" }) -join '; '
    $writableDescription = if ($writableCode.Count -gt 0) {
        "This scan ran as Administrator with -AllowWritableToolFolder, although $($writableLoaded.Count) of the files and folders it loads (scripts, modules, config or baseline) can be changed by non-administrator accounts ($writableSummary). Anything running as that user could have changed what this scan ran or reported, so its results cannot be trusted."
    } else {
        "This scan runs as Administrator, but the baseline it compares against can be changed or deleted by non-administrator accounts ($writableSummary). Anything running as that user could edit or delete it to hide changes. Pin it with -BaselineHash so an edited or deleted baseline is detected."
    }
    $writableRemediation = if ($writableCode.Count -gt 0) {
        "Copy the tool to a folder only administrators can change, from an elevated window, and scan from there: Copy-Item -Recurse $(ConvertTo-PSLiteral $PSScriptRoot) `"`$env:ProgramFiles\Am-I-Hacked`". Pin baselines with -BaselineHash."
    } else {
        "On a known-clean system, create the baseline again from an elevated window with -CreateBaseline: a baseline written by an elevated scan is read-only for your account, in a reports folder it cannot delete from. Keep the tool in a folder only administrators can change, and pin the baseline with -BaselineHash."
    }
    Add-Finding -Severity "WARNING" -Category "General" -RuleId "AIH-GEN-TOOL-FOLDER-WRITABLE" -Key "$PSScriptRoot" `
        -Title "Scanner Files Writable by Non-Administrators" `
        -Description $writableDescription `
        -Remediation $writableRemediation `
        -Details @{ WritablePaths = @($writableLoaded | ForEach-Object { "$($_.Path) [$($_.Writers)]" }) } `
        -MITRE @("T1574")
}
if ($writableCode.Count -gt 0) {
    Add-CheckError -Module "General" -Check "Tool folder" -Reason "Ran elevated with -AllowWritableToolFolder from files non-administrators can change; the scan's own code cannot be trusted."
}

if (-not $script:NonInteractive) {
    Write-Banner
} else {
    $adminTag = if ($isAdmin) { "ADMIN" } else { "LIMITED" }
    Write-Host "Am I Hacked? v$($script:Version) [$adminTag] $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
}

# ── Post-Banner Status Lines ─────────────────────────────────────────────────

$companyCount = if ($script:Config.TrustedCompanies) { $script:Config.TrustedCompanies.Count } else { 0 }
$vtKey = if ($script:Config.VirusTotalAPIKey) { "VT" } else { $null }
$abKey = if ($script:Config.AbuseIPDBKey) { "AbuseIPDB" } else { $null }
$apis = @($vtKey, $abKey) | Where-Object { $_ }
$apiStr = if ($apis.Count -gt 0) { ", APIs: $($apis -join '+')" } else { ", no API keys" }
Write-Status "Config loaded ($companyCount trusted companies$apiStr)"

if ($script:OfflineMode) {
    Write-Status "OFFLINE MODE: API integrations disabled." -Color Yellow
}

if ($script:NonInteractive) {
    Write-Status "CI MODE: Agent-friendly output enabled (redact on, browser suppressed)." -Color Yellow
} elseif ($script:RedactMode) {
    Write-Status "REDACT MODE: Sensitive identifiers will be masked." -Color Yellow
}

if (-not $isAdmin) {
    Write-Status "Running without admin - some checks will be limited." -Color Yellow
    Add-Finding -Severity "INFO" -Category "General" -RuleId "AIH-GEN-NOT-ADMIN" -Title "Not Running as Administrator" `
        -Description "Some checks require elevated privileges for full results. Re-run as Administrator for comprehensive analysis." `
        -Remediation "Right-click PowerShell > Run as Administrator, then re-run this script."
}

# ── Collect System Info ──────────────────────────────────────────────────────

Write-Status "Collecting system information..."

$os = Get-CimInstance Win32_OperatingSystem
$script:SystemInfo = @{
    ComputerName = $env:COMPUTERNAME
    UserName     = $env:USERNAME
    Domain       = $env:USERDOMAIN
    OSVersion    = $os.Caption
    OSBuild      = $os.BuildNumber
    LastBoot     = $os.LastBootUpTime
    IsAdmin      = $isAdmin
    ScanTime     = $script:StartTime
    PSVersion    = $PSVersionTable.PSVersion.ToString()
}

if ($script:RedactMode) {
    $script:SystemInfo.ComputerName = Invoke-Redact $script:SystemInfo.ComputerName
    $script:SystemInfo.UserName     = Invoke-Redact $script:SystemInfo.UserName
    $script:SystemInfo.Domain       = Invoke-Redact $script:SystemInfo.Domain
}

# ── Baseline Comparison ──────────────────────────────────────────────────────

# -CreateBaseline writes baseline_latest.json into -OutputPath, so auto-compare reads it from there
$defaultBaselinePath = Join-Path $OutputPath "baseline_latest.json"

# Progress: one section per runnable module, one for the report, and one for the baseline comparison when it runs
$script:ModuleTotal = @($discoveredModules | Where-Object { $SkipModules -notcontains $_.Name }).Count + 1
$script:ModuleIndex = 0

if ('Baseline' -notin $SkipModules) {
    if ($BaselinePath -and (Test-Path $BaselinePath)) {
        $script:ModuleTotal++
        Write-Section "Baseline Comparison"
        Compare-Baseline -BaselinePath $BaselinePath -ExpectedHash $BaselineHash
    } elseif (-not $BaselinePath -and (Test-Path $defaultBaselinePath)) {
        $script:ModuleTotal++
        Write-Section "Baseline Comparison"
        Compare-Baseline -BaselinePath $defaultBaselinePath -ExpectedHash $BaselineHash
    } elseif ($BaselinePath -or $BaselineHash) {
        # A pinned baseline that is gone was deleted or moved: deleting it must not quietly switch change detection off
        $missingBaseline = if ($BaselinePath) { $BaselinePath } else { $defaultBaselinePath }
        $missingDescription = if ($BaselinePath) { "The baseline given with -BaselinePath does not exist: '$BaselinePath'. No baseline comparison was done." } else {
            "-BaselineHash was given, but there is no baseline at '$defaultBaselinePath'. The baseline was deleted or moved, so no baseline comparison was done." }
        if ($BaselineHash) { $missingDescription += " If you did not remove it, something else may have, to hide changes made since it was created." }
        Add-Finding -Severity "WARNING" -Category "General" -RuleId "AIH-GEN-BASELINE-NOT-FOUND" -Title "Baseline File Not Found" `
            -Key "$missingBaseline" `
            -Description $missingDescription `
            -Remediation "Check the path, restore the baseline from an off-machine copy, or create a new one on a known-clean system with: .\AmIHacked.ps1 -CreateBaseline" `
            -Details @{ Path = $missingBaseline; ExpectedHash = $BaselineHash } `
            -MITRE @("T1565.001")
        if ($BaselineHash) { Add-CheckError -Module "Baseline" -Check "Pinned baseline" -Reason "-BaselineHash was given, but the baseline file does not exist." }
    } elseif (-not $CreateBaseline) {
        Add-Finding -Severity "INFO" -Category "General" -RuleId "AIH-GEN-NO-BASELINE" -Title "No Baseline Found" `
            -Description "No baseline snapshot exists for comparison. Run with -CreateBaseline on a known-clean system to enable change detection on future scans." `
            -Remediation ".\AmIHacked.ps1 -CreateBaseline"
    }
}

# ── Preflight: Signature Verification Capability ─────────────────────────────

Import-Module Microsoft.PowerShell.Security -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue 2>$null
$script:SignatureCheckAvailable = $null -ne (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)
if (-not $script:SignatureCheckAvailable) {
    Add-Finding -Severity "WARNING" -Category "General" `
        -RuleId "AIH-GEN-SIGNATURES-DEGRADED" `
        -Title "Signature Verification Degraded" `
        -Description "The PowerShell Security module (Microsoft.PowerShell.Security) could not be loaded in this session. Authenticode signature checks are skipped, and files whose signature could not be verified are not flagged as unsigned. Affected checks: AMSI DLL integrity, COM hijack detection, unsigned process/file detection." `
        -Remediation "Run the scan in a fresh PowerShell session. If the issue persists, run 'sfc /scannow' to repair PowerShell modules."
}

# ── Run Modules ──────────────────────────────────────────────────────────────

$runnableModules = @($discoveredModules | Where-Object { $SkipModules -notcontains $_.Name })

$moduleNames = ($runnableModules | ForEach-Object { $_.Name }) -join ", "
Write-Status "Scanning $($runnableModules.Count) modules: $moduleNames"

# If the scan is interrupted (Ctrl+C) or crashes here, the finally block still saves what was found so far
$scanFinished = $false
$modulesCompleted = [System.Collections.Generic.List[string]]::new()
try {
    foreach ($mod in $discoveredModules) {
        if ($SkipModules -contains $mod.Name) {
            Write-Status "SKIPPING: $($mod.Description)" -Color DarkGray
            continue
        }

        $modulePath = $mod.FullPath
        if (-not (Test-Path $modulePath)) {
            Write-Status "MODULE NOT FOUND: $modulePath" -Color Red
            continue
        }

        Write-Section $mod.Description
        try {
            # Modules share one scope with the rest of the scan: a function a module redefines changes it for every later check
            $redefined = @(Get-ModuleFunctionConflict -Path $modulePath)
            if ($redefined.Count -gt 0) {
                Write-Status "WARNING: $($mod.File) redefines $($redefined -join ', '), which the rest of the scan also uses" -Color Yellow
            }
            . $modulePath
            $functionName = "Invoke-$($mod.Name)Checks"
            & $functionName
        } catch {
            Write-Host "  [" -NoNewline -ForegroundColor DarkGray
            Write-Host "X" -NoNewline -ForegroundColor Red
            Write-Host "] " -NoNewline -ForegroundColor DarkGray
            Write-Host (ConvertTo-ConsoleText (Invoke-Redact "ERROR in $($mod.Name): $_")) -ForegroundColor Red
            [void]$script:CheckErrors.Add([PSCustomObject]@{ Module = $mod.Name; Check = "module"; Reason = (Invoke-Redact "$_") })
            Add-Finding -Severity "INFO" -Category (Get-ModuleCategory $mod.Name) -RuleId "AIH-GEN-MODULE-ERROR" -Key "$($mod.Name)" -Title "Module Error" `
                -Description "The $($mod.Description) module encountered an error: $_" `
                -Remediation "Check that all dependencies are available and you have appropriate permissions."
        }
        [void]$modulesCompleted.Add($mod.Name)
    }
    $scanFinished = $true
} finally {
    if (-not $scanFinished) {
        Save-PartialScan -OutputPath $OutputPath -Timestamp $script:StartTime.ToString("yyyy-MM-dd_HHmmss") -ModulesCompleted @($modulesCompleted)
    }
}

# ── Changes since a previous scan (-CompareTo) ───────────────────────────────

$scanChanges = $null
if ($CompareTo) {
    try {
        $scanChanges = Compare-ScanFindings -Findings @($script:Findings) -PreviousJsonPath $CompareTo
        Write-Status "Since the previous scan: $($scanChanges.New) new, $($scanChanges.Unchanged) unchanged, $(@($scanChanges.Resolved).Count) resolved." -Color Cyan
    } catch {
        Add-CheckError -Module "General" -Check "Compare with previous scan" -Reason "Could not read '$CompareTo': $_"
    }
}

# ── Light evidence (-NoEvidence skips it) ────────────────────────────────────

if (-not $NoEvidence) {
    try {
        Invoke-EvidencePass -Findings @($script:Findings) -TimeoutSeconds ([int]$script:Config.EvidenceTimeoutSeconds)
    } catch {
        Write-Status "Evidence pass stopped early: $($_.Exception.Message)" -Color Yellow
    }
}

# ── Responses (guided steps, and fixes once an action type exists) ───────────

foreach ($finding in @($script:Findings)) {
    $responseTarget = if ($finding.FindingId) { $script:FindingTargets[$finding.FindingId] } else { $null }
    try {
        $response = Get-FindingResponse -Finding $finding -Target $responseTarget
    } catch {
        Write-Verbose "No response for $($finding.RuleId): $($_.Exception.Message)"
        $response = $null
    }
    Add-Member -InputObject $finding -NotePropertyName Response -NotePropertyValue $response -Force
}

# ── Generate Report ──────────────────────────────────────────────────────────

Write-SectionEnd
Write-Section "Generating Report"

. (Join-Path $PSScriptRoot "lib\ReportGenerator.ps1")

# Elevated: your account may add and remove reports but not delete the folder or files it cannot change (the baseline)
$reportsFolderAccess = if ($runningElevated) { "NoDelete" } else { "Full" }
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    # A folder this run created holds only reports: restrict it (an existing folder you chose keeps its ACL; each file is restricted)
    Set-PrivateAcl $OutputPath -UserAccess $reportsFolderAccess
} elseif ($runningElevated -and $OutputPath -eq (Join-Path $PSScriptRoot "reports")) {
    # The tool's own reports folder (created by an older version or a scan without elevation)
    Set-PrivateAcl $OutputPath -UserAccess $reportsFolderAccess
}

$timestamp = $script:StartTime.ToString("yyyy-MM-dd_HHmmss")
$reportFile = Join-Path $OutputPath "AmIHacked_$timestamp.html"

$duration = (Get-Date) - $script:StartTime

# Output files that could not be written are recorded as check errors: the run then ends INCOMPLETE (exit 3)
$reportWritten = $false
try {
    Generate-HtmlReport -Findings $script:Findings `
                        -SystemInfo $script:SystemInfo `
                        -OutputFile $reportFile `
                        -Duration $duration `
                        -Version $script:Version `
                        -SuppressedCount $script:SuppressedCount `
                        -CheckErrors @($script:CheckErrors) `
                        -SuppressedFindings @($script:SuppressedFindings) `
                        -ScanChanges $scanChanges
    $reportWritten = $true
} catch {
    Add-CheckError -Module "Output" -Check "HTML report" -Reason "$_"
}

# The finding map holds real (unredacted) keys and targets: private permissions, never printed or exported
try {
    Write-FindingMap -Path (Join-Path $OutputPath "AmIHacked_$($timestamp)_findings.map.json")
} catch {
    Add-CheckError -Module "Output" -Check "Finding map" -Reason "$_"
}

Write-SectionEnd

# ── JSON Export ──────────────────────────────────────────────────────────────

if ($ExportJson) {
    $jsonFile = Join-Path $OutputPath "AmIHacked_$timestamp.json"
    # Dates as ISO 8601 strings and UTF-8 without BOM, so the file is the same on PowerShell 5.1 and 7
    $exportCounts = Get-SeverityCounts $script:Findings
    $jsonExport = ConvertTo-ExportValue ([ordered]@{
        SchemaVersion = 3
        Version     = $script:Version
        Verdict     = (Get-ScanVerdict -Critical $exportCounts.Critical -Warning $exportCounts.Warning -CheckErrorCount $script:CheckErrors.Count).Verdict
        SystemInfo  = $script:SystemInfo
        Findings    = @($script:Findings)
        CheckErrors = @($script:CheckErrors)
        SuppressedFindings = @($script:SuppressedFindings)
        Resolved    = if ($scanChanges) { @($scanChanges.Resolved) } else { $null }
        Duration    = $duration.TotalSeconds
    })
    try {
        Write-OutputFile -Path $jsonFile -Content ($jsonExport | ConvertTo-Json -Depth 8)
        Write-Status "JSON export saved to: $jsonFile" -Color Green
    } catch {
        Add-CheckError -Module "Output" -Check "JSON export" -Reason "$_"
    }
}

if ($ExportSarif) {
    $sarifFile = Join-Path $OutputPath "AmIHacked_$timestamp.sarif"
    try {
        Export-SarifReport -Findings @($script:Findings) -OutputFile $sarifFile -Version $script:Version
        Write-Status "SARIF export saved to: $(Invoke-Redact $sarifFile)" -Color Green
    } catch {
        Add-CheckError -Module "Output" -Check "SARIF export" -Reason "$_"
    }
}

# ── Baseline Snapshot (only when explicitly requested) ───────────────────────

if ($CreateBaseline) {
    $baselineCounts = Get-SeverityCounts $script:Findings
    $baselineVerdict = (Get-ScanVerdict -Critical $baselineCounts.Critical -Warning $baselineCounts.Warning -CheckErrorCount $script:CheckErrors.Count).Verdict
    if ($baselineCounts.Critical -gt 0 -and -not $Force) {
        Write-Status "Baseline NOT created: this scan found $($baselineCounts.Critical) CRITICAL finding(s), and a baseline should only capture a known-clean system. Resolve them first, or re-run with -Force." -Color Red
    } elseif (-not (Export-Baseline -OutputPath $OutputPath -Verdict $baselineVerdict)) {
        Write-Status "Baseline NOT created (see the error above)." -Color Red
    } elseif ($OutputPath -eq (Join-Path $PSScriptRoot "reports")) {
        Write-Status "Baseline created. Future scans will auto-compare against it." -Color Green
    } else {
        Write-Status "Baseline created. Future scans with -OutputPath '$(Invoke-Redact $OutputPath)' will auto-compare against it (or pass -BaselinePath)." -Color Green
    }
}

# ── Summary ──────────────────────────────────────────────────────────────────

$sevCounts = Get-SeverityCounts $script:Findings
$critCount = $sevCounts.Critical
$warnCount = $sevCounts.Warning
$infoCount = $sevCounts.Info
$totalCount = $sevCounts.Total

$checkErrorCount = $script:CheckErrors.Count
$suppressedCrit = @($script:SuppressedFindings | Where-Object { $_.Severity -eq "CRITICAL" }).Count
$scanVerdict = Get-ScanVerdict -Critical $critCount -Warning $warnCount -CheckErrorCount $checkErrorCount
$verdict = $scanVerdict.Verdict
$verdictColor = switch ($verdict) {
    "COMPROMISED" { "Red" }
    "CLEAN"       { "Green" }
    default       { "Yellow" }
}

$durationStr = "$([math]::Round($duration.TotalSeconds, 1))s"
$w = 44

Write-Host ""
Write-Host ""

if ($script:NonInteractive) {
    # ASCII-only box for CI/agent environments (avoids encoding issues in piped output)
    $hbar = '=' * ($w + 2)
    Write-Host "  +$hbar+"
    $verdictPad = $verdict.PadLeft([math]::Floor(($w + 2 + $verdict.Length) / 2)).PadRight($w + 2)
    Write-Host "  |$verdictPad|"
    Write-Host "  +$hbar+"

    function Write-SummaryLine { param($Label, $Value, $Width)
        $line = "  | $Label$Value".PadRight($Width + 4) + " |"
        Write-Host $line
    }

    Write-SummaryLine "CRITICAL  " "$critCount" $w
    Write-SummaryLine "WARNING   " "$warnCount" $w
    Write-SummaryLine "INFO      " "$infoCount" $w
    Write-SummaryLine "Suppressed " "$($script:SuppressedCount)" $w
    Write-Host "  |  $(' ' * ($w - 2))  |"
    Write-SummaryLine "Total     " "$totalCount findings" $w
    Write-SummaryLine "Duration  " "$durationStr" $w
    Write-Host "  |  $(' ' * ($w - 2))  |"
    Write-SummaryLine "Report    " "See path below" $w
    Write-Host "  +$hbar+"
} else {
    Write-Host "  ╔$('═' * $w)╗" -ForegroundColor DarkCyan
    Write-Host "  ║" -NoNewline -ForegroundColor DarkCyan
    $verdictPad = $verdict.PadLeft([math]::Floor(($w + $verdict.Length) / 2)).PadRight($w)
    Write-Host $verdictPad -NoNewline -ForegroundColor $verdictColor
    Write-Host "║" -ForegroundColor DarkCyan
    Write-Host "  ╠$('═' * $w)╣" -ForegroundColor DarkCyan

    function Write-SummaryLine { param($Label, $Value, $Color, $Width)
        $content = "$Label$Value"
        $innerWidth = $Width - 4
        Write-Host "  ║  " -NoNewline -ForegroundColor DarkCyan
        Write-Host $Label -NoNewline -ForegroundColor DarkGray
        Write-Host $Value -NoNewline -ForegroundColor $Color
        $remaining = $innerWidth - $content.Length
        if ($remaining -gt 0) { Write-Host (' ' * $remaining) -NoNewline }
        Write-Host "  ║" -ForegroundColor DarkCyan
    }

    Write-SummaryLine "CRITICAL  " "$critCount" $(if ($critCount -gt 0) { "Red" } else { "Green" }) $w
    Write-SummaryLine "WARNING   " "$warnCount" $(if ($warnCount -gt 0) { "Yellow" } else { "Green" }) $w
    Write-SummaryLine "INFO      " "$infoCount" "DarkCyan" $w
    Write-SummaryLine "Suppressed " "$($script:SuppressedCount)" "DarkGray" $w
    Write-Host "  ║$(' ' * $w)║" -ForegroundColor DarkCyan
    Write-SummaryLine "Total     " "$totalCount findings" "White" $w
    Write-SummaryLine "Duration  " "$durationStr" "DarkGray" $w
    Write-Host "  ║$(' ' * $w)║" -ForegroundColor DarkCyan
    Write-SummaryLine "Report    " "See path below" "DarkGray" $w
    Write-Host "  ╚$('═' * $w)╝" -ForegroundColor DarkCyan
}

Write-Host ""

if ($critCount -gt 0) {
    Write-Host "  !! CRITICAL findings detected. Review the report immediately." -ForegroundColor Red
}
if ($checkErrorCount -gt 0) {
    Write-Host "  !! Scan incomplete: $checkErrorCount check(s) could not run, so this result is not a clean bill of health:" -ForegroundColor Yellow
    foreach ($ce in $script:CheckErrors) {
        Write-Host (ConvertTo-ConsoleText "     - $($ce.Check) ($($ce.Module)): $($ce.Reason)") -ForegroundColor Yellow
    }
} elseif ($verdict -eq "CLEAN" -and $suppressedCrit -eq 0) {
    Write-Host "  [+] No threats detected. System appears clean." -ForegroundColor Green
}
if ($script:SuppressedCount -gt 0) {
    Write-Host "  [i] $($script:SuppressedCount) finding(s) suppressed by config.json$(if ($suppressedCrit) { ", including $suppressedCrit CRITICAL" }). They are listed in the report's Suppressed section." -ForegroundColor $(if ($suppressedCrit) { "Yellow" } else { "DarkGray" })
}

Write-Host ""
Write-Host "  $(Invoke-Redact $reportFile)" -ForegroundColor White
Write-Host ""

# ── CI Mode: JSON summary + structured exit code ─────────────────────────────

if ($script:NonInteractive) {
    $summary = @{
        verdict    = $verdict
        critical   = $critCount
        warning    = $warnCount
        info       = $infoCount
        suppressed = $script:SuppressedCount
        suppressedCritical = $suppressedCrit
        total      = $totalCount
        incomplete = ($checkErrorCount -gt 0)
        checkErrors = @($script:CheckErrors | ForEach-Object { "$($_.Module)/$($_.Check)" })
        duration   = [math]::Round($duration.TotalSeconds, 1)
        reportPath = Invoke-Redact $reportFile
        exports    = [ordered]@{
            html     = if ($reportWritten) { Invoke-Redact $reportFile } else { $null }
            json     = if ($ExportJson -and $jsonFile -and (Test-Path -LiteralPath $jsonFile -PathType Leaf)) { Invoke-Redact $jsonFile } else { $null }
            sarif    = if ($ExportSarif -and $sarifFile -and (Test-Path -LiteralPath $sarifFile -PathType Leaf)) { Invoke-Redact $sarifFile } else { $null }
            baseline = if ($CreateBaseline -and (Test-Path -LiteralPath (Join-Path $OutputPath "baseline_latest.json"))) { Invoke-Redact (Join-Path $OutputPath "baseline_latest.json") } else { $null }
        }
        schemaVersion = 2
        changes    = if ($scanChanges) { [ordered]@{ new = $scanChanges.New; unchanged = $scanChanges.Unchanged; resolved = @($scanChanges.Resolved).Count } } else { $null }
        version    = $script:Version
    }
    # Success stream, so both `$out = .\AmIHacked.ps1 ... 2>&1` and a child process's stdout capture it
    Write-Output "---AMIHACKED-SUMMARY-JSON---"
    Write-Output ($summary | ConvertTo-Json -Compress)

    exit $scanVerdict.ExitCode
}

if (-not $reportWritten) {
    Write-Host "  [X] The HTML report could not be written: see the incomplete-scan list above." -ForegroundColor Red
    exit 3
}
if (@($script:CheckErrors | Where-Object { $_.Module -eq "Output" }).Count -gt 0) {
    Write-Host "  [X] Some output files could not be written: see the incomplete-scan list above." -ForegroundColor Red
}

try {
    Start-Process $reportFile
} catch {
    Write-Status "Could not auto-open report. Open the path above manually." -Color Yellow
}

if (@($script:CheckErrors | Where-Object { $_.Module -eq "Output" }).Count -gt 0) { exit 3 }
