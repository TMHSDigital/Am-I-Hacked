<#
.SYNOPSIS
    Shared helper functions for Am I Hacked modules.
#>

# ── Console Output Helpers ───────────────────────────────────────────────────

$script:ModuleIndex = 0
$script:ModuleTotal = 0
$script:SectionStart = $null
$script:IsAdmin = $false

# Shared constants (single source for every module and the baseline code)
$script:RunKeyPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    # 32-bit programs' Run keys, and the policy Run keys, start programs at logon too
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
)
# The four keys baselines covered before the list grew, for comparing against older baselines
$script:LegacyRunKeyPaths = @($script:RunKeyPaths[0..3])

$script:CategoryDisplayNames = @{
    "Process"        = "Process & Service Analysis"
    "Network"        = "Network Indicators"
    "Account"        = "Account & Authentication"
    "FileSystem"     = "File System Red Flags"
    "DefenseEvasion" = "Defense Evasion & Anti-Forensics"
    "Baseline"       = "Baseline Comparison"
}

function Get-ModuleCategory {
    <# The finding category a module's own findings use (Processes -> Process, Accounts -> Account), so module errors group with them. #>
    param([string]$ModuleName)
    switch ($ModuleName) {
        "Processes" { return "Process" }
        "Accounts"  { return "Account" }
        default     { return $ModuleName }
    }
}

function Get-RunKeyEntry {
    <# Every value under the Run/RunOnce keys in $script:RunKeyPaths as { Key, Name, Value }; one place for the autorun check, baseline export and compare. #>
    foreach ($key in $script:RunKeyPaths) {
        try {
            $entries = Get-ItemProperty $key -ErrorAction SilentlyContinue
            if (-not $entries) { continue }
            foreach ($prop in $entries.PSObject.Properties) {
                if ($prop.Name -match '^PS' -or $prop.Name -eq "(default)") { continue }
                [PSCustomObject]@{ Key = $key; Name = $prop.Name; Value = $prop.Value }
            }
        } catch {
            Write-Verbose "Could not read Run key '${key}': $_"
        }
    }
}

# Files examined per temp folder: the scan walks the whole tree, so it is bounded by count instead of depth
$script:TempScanFileLimit = 50000

# Suspicious command-line shapes shared by the autorun and scheduled-task checks.
# Contexts: where a rule applies ("Autorun", "Task"). Some shapes are normal in one place and not the other:
# apps legitimately autorun from AppData, and task actions routinely use %windir%-style variables.
$script:CommandLineRules = @(
    @{ Pattern = '\\Temp\\';                                    Severity = "CRITICAL"; Reason = "Runs from a temp folder";              Contexts = @("Autorun", "Task") }
    # Any unambiguous prefix of -EncodedCommand (-e, -ec, -enc, ...) and of -WindowStyle Hidden, with -, / or a dash, for powershell and pwsh
    @{ Pattern = '(?:powershell|pwsh)(?:\.exe)?\b.*?\s[-/\u2013\u2014](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)(?=[\s:])'; Severity = "CRITICAL"; Reason = "Encoded PowerShell"; Contexts = @("Autorun", "Task") }
    @{ Pattern = '(?:^|\s)[-/\u2013\u2014]w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?[\s:]+[\x22\x27]?h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?\b'; Severity = "CRITICAL"; Reason = "Hidden-window launch"; Contexts = @("Autorun", "Task") }
    @{ Pattern = 'mshta|wscript|cscript|regsvr32|rundll32.*javascript|certutil|bitsadmin'; Severity = "WARNING"; Reason = "Script host or LOLBin"; Contexts = @("Autorun", "Task") }
    @{ Pattern = '\\AppData\\';                                 Severity = "WARNING";  Reason = "Runs from AppData";                    Contexts = @("Task") }
    @{ Pattern = '\^|`|%[a-z]';                                   Severity = "WARNING";  Reason = "Possible command-line obfuscation";    Contexts = @("Autorun") }
)

function Get-CommandLineRisk {
    <# Severity (INFO when nothing matches), whether anything matched, and the reasons, for an autorun value or a task action. #>
    param([string]$CommandLine, [ValidateSet("Autorun", "Task")][string]$Context)
    $severity = "INFO"
    $reasons = @()
    foreach ($rule in $script:CommandLineRules) {
        if ($Context -notin $rule.Contexts) { continue }
        if ($CommandLine -match $rule.Pattern) {
            $severity = Get-MaxSeverity $severity $rule.Severity
            $reasons += $rule.Reason
        }
    }
    return [PSCustomObject]@{ Severity = $severity; Suspicious = ($reasons.Count -gt 0); Reasons = $reasons }
}

function Get-SeverityCounts {
    <# CRITICAL/WARNING/INFO counts for a list of findings (always arrays, so a single match counts as 1 in PS 5.1). #>
    param([object[]]$Findings)
    $list = @($Findings | Where-Object { $_ })
    return [PSCustomObject]@{
        Critical = @($list | Where-Object { $_.Severity -eq "CRITICAL" }).Count
        Warning  = @($list | Where-Object { $_.Severity -eq "WARNING" }).Count
        Info     = @($list | Where-Object { $_.Severity -eq "INFO" }).Count
        Total    = $list.Count
    }
}

# Checks that could not run (module crash, failed query, missing access). A scan with any
# entry here is INCOMPLETE: it must never be reported as CLEAN.
$script:CheckErrors = [System.Collections.ArrayList]::new()

function Add-CheckError {
    <# Records a check that could not run, and prints it. Use for whole-check failures, not per-item ones. #>
    param(
        [string]$Module,
        [string]$Check,
        [string]$Reason
    )
    $entry = [PSCustomObject]@{
        Module = $Module
        Check  = $Check
        Reason = (Invoke-Redact $Reason)
    }
    [void]$script:CheckErrors.Add($entry)
    Write-Status "Could not run $Check ($Module): $Reason" -Color Yellow
}

function Get-ScanVerdict {
    <#
        Single source for the verdict and the CI exit code.
          COMPROMISED (exit 2) - any CRITICAL finding
          INCOMPLETE  (exit 3) - no CRITICAL, but one or more checks could not run
          SUSPICIOUS  (exit 1) - more than 3 WARNING findings
          CAUTION     (exit 1) - 1 to 3 WARNING findings
          CLEAN       (exit 0) - nothing above
    #>
    param([int]$Critical, [int]$Warning, [int]$CheckErrorCount = 0)
    if ($Critical -gt 0)        { return [PSCustomObject]@{ Verdict = "COMPROMISED"; ExitCode = 2 } }
    if ($CheckErrorCount -gt 0) { return [PSCustomObject]@{ Verdict = "INCOMPLETE";  ExitCode = 3 } }
    if ($Warning -gt 3)         { return [PSCustomObject]@{ Verdict = "SUSPICIOUS";  ExitCode = 1 } }
    if ($Warning -gt 0)         { return [PSCustomObject]@{ Verdict = "CAUTION";     ExitCode = 1 } }
    return [PSCustomObject]@{ Verdict = "CLEAN"; ExitCode = 0 }
}

function Write-Banner {
    Write-Host ""
    $lines = @(
        "       _   __  __   ___   _  _   _    ___ _  _____ ___  ___ "
        "      /_\ |  \/  | |_ _| | || | /_\  / __| |/ / __|   \|__ \"
        "     / _ \| |\/| |  | |  | __ |/ _ \| (__| ' <| _|| |) | /_/"
        "    /_/ \_\_|  |_| |___| |_||_/_/ \_\\___|_|\_\___|___/ (_) "
    )
    $colors = @("DarkRed", "Red", "Red", "DarkRed")
    for ($i = 0; $i -lt $lines.Count; $i++) {
        Write-Host $lines[$i] -ForegroundColor $colors[$i]
    }
    Write-Host ""
    Write-Host "    Windows Security Assessment Tool" -NoNewline -ForegroundColor White
    Write-Host "  v$($script:Version)" -NoNewline -ForegroundColor DarkGray
    if ($script:IsAdmin) {
        Write-Host "  [" -NoNewline -ForegroundColor DarkGray
        Write-Host "ADMIN" -NoNewline -ForegroundColor Green
        Write-Host "]" -ForegroundColor DarkGray
    } else {
        Write-Host "  [" -NoNewline -ForegroundColor DarkGray
        Write-Host "LIMITED" -NoNewline -ForegroundColor Yellow
        Write-Host "]" -ForegroundColor DarkGray
    }
    Write-Host "    $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray
    Write-Host ""
}

function ConvertTo-ConsoleText {
    <# Text for the console with control characters (escape sequences, bell, CSI) shown as \uXXXX, so names read from the system cannot drive the terminal. #>
    param([AllowNull()][object]$Text)
    return [regex]::Replace("$Text", '[\x00-\x08\x0B-\x1F\x7F\x80-\x9F]', { param($m) '\u{0:X4}' -f [int][char]$m.Value })
}

function Write-Status {
    param(
        [string]$Message,
        [ConsoleColor]$Color = "Gray"
    )
    Write-Host "  [" -NoNewline -ForegroundColor DarkGray
    Write-Host "*" -NoNewline -ForegroundColor Cyan
    Write-Host "] " -NoNewline -ForegroundColor DarkGray
    Write-Host (ConvertTo-ConsoleText (Invoke-Redact $Message)) -ForegroundColor $Color
}

function Write-Section {
    param([string]$Title)

    if ($script:SectionStart) {
        $elapsed = ((Get-Date) - $script:SectionStart).TotalSeconds
        Write-Host "  [" -NoNewline -ForegroundColor DarkGray
        Write-Host "+" -NoNewline -ForegroundColor Green
        Write-Host "] " -NoNewline -ForegroundColor DarkGray
        Write-Host "Done " -NoNewline -ForegroundColor DarkGray
        Write-Host "$([math]::Round($elapsed, 1))s" -ForegroundColor DarkGray
    }
    $script:SectionStart = Get-Date

    $script:ModuleIndex++
    $progress = ""
    $barColor = "DarkGray"
    if ($script:ModuleTotal -gt 0) {
        $pct = [math]::Min(100, [math]::Round(($script:ModuleIndex / $script:ModuleTotal) * 100))
        $barLen = 20
        $filled = [math]::Max(0, [math]::Min($barLen, [math]::Round($barLen * $script:ModuleIndex / $script:ModuleTotal)))
        $empty = $barLen - $filled
        $bar = ("█" * $filled) + ("░" * $empty)

        $fc = $script:Findings.Count
        $tally = ""
        if ($fc -gt 0) {
            $sevCounts = Get-SeverityCounts $script:Findings
            $cc = $sevCounts.Critical
            $wc = $sevCounts.Warning
            $ic = $sevCounts.Info
            $parts = @()
            if ($cc -gt 0) { $parts += "${cc}C" }
            if ($wc -gt 0) { $parts += "${wc}W" }
            if ($ic -gt 0) { $parts += "${ic}I" }
            $tally = " | $($parts -join ' ')"
        }
        $progress = " [$bar] ${pct}%$tally"

        if ($cc -gt 0) { $barColor = "Red" }
        elseif ($wc -gt 0) { $barColor = "Yellow" }
        else { $barColor = "Green" }
    }
    Write-Host ""
    Write-Host "  ┌──────────────────────────────────────────────────────┐" -ForegroundColor DarkCyan
    Write-Host "  │ " -NoNewline -ForegroundColor DarkCyan
    $padded = $Title.PadRight(53)
    Write-Host $padded -NoNewline -ForegroundColor Cyan
    Write-Host "│" -ForegroundColor DarkCyan
    if ($progress) {
        Write-Host "  │ " -NoNewline -ForegroundColor DarkCyan
        $progPadded = $progress.PadRight(53)
        Write-Host $progPadded -NoNewline -ForegroundColor $barColor
        Write-Host "│" -ForegroundColor DarkCyan
    }
    Write-Host "  └──────────────────────────────────────────────────────┘" -ForegroundColor DarkCyan
}

function Write-SectionEnd {
    if ($script:SectionStart) {
        $elapsed = ((Get-Date) - $script:SectionStart).TotalSeconds
        Write-Host "  [" -NoNewline -ForegroundColor DarkGray
        Write-Host "+" -NoNewline -ForegroundColor Green
        Write-Host "] " -NoNewline -ForegroundColor DarkGray
        Write-Host "Done " -NoNewline -ForegroundColor DarkGray
        Write-Host "$([math]::Round($elapsed, 1))s" -ForegroundColor DarkGray
        $script:SectionStart = $null
    }
}

# ── Paths ────────────────────────────────────────────────────────────────────

function Get-Native64Host {
    <#
        The 64-bit PowerShell to relaunch under when a 32-bit host runs on 64-bit Windows, else $null.
        A 32-bit host sees SysWOW64 as System32 and the WOW6432Node registry view, so it cannot scan the real system.
    #>
    param(
        [bool]$Is64BitOS = [Environment]::Is64BitOperatingSystem,
        [bool]$Is64BitProcess = [Environment]::Is64BitProcess,
        [string]$Edition = $PSVersionTable.PSEdition
    )
    if (-not $Is64BitOS -or $Is64BitProcess) { return $null }
    if ($Edition -eq "Core") { return (Join-Path "$env:ProgramW6432" "PowerShell\7\pwsh.exe") }
    return (Join-Path $env:SystemRoot "Sysnative\WindowsPowerShell\v1.0\powershell.exe")
}

function ConvertTo-ArgumentList {
    <# Bound script parameters as an argument list for powershell.exe -File (arrays comma-joined, empty values dropped). #>
    param([System.Collections.IDictionary]$Parameters)
    foreach ($name in $Parameters.Keys) {
        $value = $Parameters[$name]
        if ($value -is [System.Management.Automation.SwitchParameter]) {
            if ($value.IsPresent) { "-$name" }
            continue
        }
        $text = if ($value -is [array]) { (@($value) | Where-Object { "$_" }) -join "," } else { "$value" }
        if ($text) { "-$name"; $text }
    }
}

function Get-LongPath {
    <# Expands 8.3 short components (e.g. ADMINI~1) so one folder compares equal however it was spelled. #>
    param([string]$Path)
    if (-not $Path -or $Path -notmatch '~') { return $Path }
    try {
        $full = [System.IO.Path]::GetFullPath($Path)
        $root = [System.IO.Path]::GetPathRoot($full)
        $current = $root
        foreach ($part in @($full.Substring($root.Length) -split '\\' | Where-Object { $_ })) {
            $name = $part
            if ($part -match '~') {
                $match = Get-ChildItem -LiteralPath $current -Filter $part -Force -ErrorAction Stop | Select-Object -First 1
                if ($match) { $name = $match.Name }
            }
            $current = Join-Path $current $name
        }
        return $current
    } catch {
        return $Path
    }
}

function Format-Timestamp {
    <# One unambiguous date format for finding text: yyyy-MM-dd HH:mm:ss +hh:mm (any culture, any PowerShell version). #>
    param([object]$Value)
    if ($Value -is [datetime]) { return $Value.ToString("yyyy-MM-dd HH:mm:ss zzz", [Globalization.CultureInfo]::InvariantCulture) }
    return "$Value"
}

function ConvertTo-ExportValue {
    <# Copy of a value for JSON export with every DateTime as an ISO 8601 round-trip string (PS 5.1 would write \/Date(...)\/). #>
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToString("o") }
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($k in $Value.Keys) { $copy["$k"] = ConvertTo-ExportValue $Value[$k] }
        return $copy
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        return ,@(foreach ($item in $Value) { ConvertTo-ExportValue $item })
    }
    if ($Value -is [PSCustomObject]) {
        $copy = [ordered]@{}
        foreach ($prop in $Value.PSObject.Properties) { $copy[$prop.Name] = ConvertTo-ExportValue $prop.Value }
        return [PSCustomObject]$copy
    }
    return "$Value"
}

function Test-ProcessElevated {
    <# True when this process runs with an elevated (Administrators) token. #>
    return ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-PrivateAcl {
    <#
        Replaces a file's or folder's ACL with one that grants only the current user, Administrators and SYSTEM
        (no inherited entries). Reports and baselines describe the machine and can contain command lines and names.
        -UserAccess sets what the current user gets (Administrators and SYSTEM always get full control):
          Full      full control
          Read      read only (a baseline written by an elevated scan: code running as the user cannot change or delete it)
          NoDelete  a folder: list, read and add files, and full control of files that inherit from it, but no deleting
                    or renaming the folder or files that set their own access (the elevated reports folder)
    #>
    param([string]$Path, [ValidateSet("Full", "Read", "NoDelete")][string]$UserAccess = "Full")
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }
        $isDir = Test-Path -LiteralPath $Path -PathType Container
        $inherit = if ($isDir) { [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit" } else { [System.Security.AccessControl.InheritanceFlags]::None }
        $none = [System.Security.AccessControl.PropagationFlags]::None
        $userSid = New-Object System.Security.Principal.SecurityIdentifier ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        foreach ($sid in @("S-1-5-32-544", "S-1-5-18")) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier $sid), "FullControl", $inherit, $none, "Allow")))
        }
        switch ($UserAccess) {
            "Full" { $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($userSid, "FullControl", $inherit, $none, "Allow"))) }
            "Read" { $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($userSid, "ReadAndExecute, Synchronize", $inherit, $none, "Allow"))) }
            "NoDelete" {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($userSid, "ReadAndExecute, Write, Synchronize",
                    [System.Security.AccessControl.InheritanceFlags]::None, $none, "Allow")))
                if ($isDir) {
                    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($userSid, "Modify, Synchronize", $inherit,
                        [System.Security.AccessControl.PropagationFlags]::InheritOnly, "Allow")))
                }
            }
        }
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    } catch {
        Write-Verbose "Could not restrict access to '$Path': $_"
    }
}

function Write-OutputFile {
    <#
        Writes UTF-8 text (no BOM) atomically: to a temporary file next to the target, then renamed over it,
        so a failure never leaves a truncated report, export or baseline. Throws when the write fails.
    #>
    param([string]$Path, [string]$Content, [ValidateSet("Full", "Read")][string]$UserAccess = "Full")
    if (Test-Path -LiteralPath $Path -PathType Container) { throw "Cannot write '$Path': a folder with that name exists." }
    $tmp = "$Path.tmp-$PID"
    try {
        [System.IO.File]::WriteAllText($tmp, $Content, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
        Set-PrivateAcl $Path -UserAccess $UserAccess
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Save-PartialScan {
    <#
        Writes the findings collected so far to AmIHacked_<timestamp>_partial.json when a scan is interrupted
        (Ctrl+C) or crashes before the report step, marked as incomplete and listing the modules that finished.
    #>
    param([string]$OutputPath, [string]$Timestamp, [string[]]$ModulesCompleted)
    try {
        if (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
        $partialFile = Join-Path $OutputPath "AmIHacked_${Timestamp}_partial.json"
        $partial = ConvertTo-ExportValue ([ordered]@{
            Version          = $script:Version
            Incomplete       = $true
            Interrupted      = $true
            ModulesCompleted = @($ModulesCompleted)
            SystemInfo       = $script:SystemInfo
            Findings         = @($script:Findings)
            CheckErrors      = @($script:CheckErrors)
        })
        Write-OutputFile -Path $partialFile -Content ($partial | ConvertTo-Json -Depth 8)
        Write-Host (Invoke-Redact "  [!] Scan interrupted. Findings so far ($(@($script:Findings).Count)) saved to: $partialFile") -ForegroundColor Yellow
    } catch {
        Write-Host (Invoke-Redact "  [!] Scan interrupted, and the partial results could not be saved: $_") -ForegroundColor Red
    }
}

function Compare-ScanFindings {
    <#
        Marks each current finding as New or Unchanged against a previous -ExportJson file (matched on RuleId + Key)
        and returns the previous findings that no longer appear (Resolved). Sets a Change property on the findings.
    #>
    param([object[]]$Findings, [string]$PreviousJsonPath)
    $previous = @((Read-JsonFile $PreviousJsonPath).Findings | Where-Object { $_ })
    $id = { param($f) "$($f.RuleId)|$($f.Key)".ToLowerInvariant() }
    $previousIds = @{}
    foreach ($p in $previous) { $previousIds[(& $id $p)] = $p }
    $currentIds = @{}
    foreach ($f in @($Findings | Where-Object { $_ })) {
        $key = & $id $f
        $currentIds[$key] = $true
        $change = if ($previousIds.ContainsKey($key)) { "Unchanged" } else { "New" }
        $f | Add-Member -NotePropertyName Change -NotePropertyValue $change -Force
    }
    $resolved = @($previous | Where-Object { -not $currentIds.ContainsKey((& $id $_)) } |
        ForEach-Object { [PSCustomObject]@{ Severity = $_.Severity; RuleId = $_.RuleId; Key = $_.Key; Title = $_.Title } })
    return [PSCustomObject]@{
        New       = @($Findings | Where-Object { $_.Change -eq "New" }).Count
        Unchanged = @($Findings | Where-Object { $_.Change -eq "Unchanged" }).Count
        Resolved  = $resolved
    }
}

function Read-JsonFile {
    <# Parses a JSON file as UTF-8 (with or without BOM) on every PowerShell version; 5.1 would otherwise read it as ANSI. #>
    param([string]$Path)
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function ConvertTo-BaselineDate {
    <# A baseline Timestamp as DateTime: PS 7 already parses ISO strings, 5.1 leaves the round-trip string. $null if unreadable. #>
    param([object]$Value)
    if ($Value -is [datetime]) { return $Value }
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { return $parsed }
    return $null
}

function Get-UserFolder {
    <#
        The user's Desktop, Documents or Downloads folder: the Known Folder location (which follows OneDrive and
        Group Policy redirection) plus the profile default, existing folders only, each once.
    #>
    param([ValidateSet("Desktop", "Documents", "Downloads")][string]$Name)
    $paths = @("$env:USERPROFILE\$Name")
    switch ($Name) {
        "Desktop"   { $paths += [Environment]::GetFolderPath("Desktop") }
        "Documents" { $paths += [Environment]::GetFolderPath("MyDocuments") }
        "Downloads" {
            $guid = "{374DE290-123F-4565-9164-39C4925E467B}"
            $shellFolders = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -ErrorAction SilentlyContinue
            if ($shellFolders -and $shellFolders.$guid) { $paths += [Environment]::ExpandEnvironmentVariables($shellFolders.$guid) }
        }
    }
    Get-UniqueDirectory $paths
}

function Get-UniqueDirectory {
    <# Existing directories from the list, each once (compared by long path, case-insensitively). #>
    param([string[]]$Paths)
    $seen = @{}
    foreach ($p in $Paths) {
        if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Container)) { continue }
        $long = (Get-LongPath $p).TrimEnd('\')
        if ($long -match '^[A-Za-z]:$') { $long += '\' }   # keep "D:\" (bare "D:" means the current folder on D:)
        $id = $long.ToLowerInvariant()
        if (-not $seen.ContainsKey($id)) {
            $seen[$id] = $true
            $long
        }
    }
}

# ── Redaction ────────────────────────────────────────────────────────────────

function Get-ShortPath {
    <# The 8.3 short form of an existing folder (as %TEMP% often uses it), or $null when it has none or 8.3 names are off. #>
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Container)) { return $null }
    try {
        $short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($Path).ShortPath
        if ($short -and $short -ne $Path) { return $short }
    } catch {
        Microsoft.PowerShell.Utility\Write-Verbose "No short path for the profile: $($_.Exception.Message)"
    }
    return $null
}

function New-RedactMap {
    <#
        Ordered replacements for -Redact: the profile path (long and 8.3 forms) before the bare username,
        so a profile folder whose name differs from USERNAME still becomes C:\Users\REDACTED-USER.
    #>
    param([string]$UserProfile, [string]$UserName, [string]$MachineName, [string]$Domain, [string]$ShortProfile)
    $map = [ordered]@{}
    if ($UserProfile) {
        $redactedProfile = Join-Path (Split-Path $UserProfile -Parent) "REDACTED-USER"
        $map[$UserProfile] = $redactedProfile
        if ($ShortProfile -and $ShortProfile -ne $UserProfile) { $map[$ShortProfile] = $redactedProfile }
    }
    if ($UserName)     { $map[$UserName] = "REDACTED-USER" }
    if ($MachineName) { $map[$MachineName] = "REDACTED-PC" }
    if ($Domain -and $Domain -ne $MachineName) { $map[$Domain] = "REDACTED-DOMAIN" }
    return $map
}

function Write-Verbose {
    <# Verbose messages carry paths and names too: redact them like every other output. #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0, ValueFromPipeline)][AllowEmptyString()][string]$Message)
    process { Microsoft.PowerShell.Utility\Write-Verbose -Message (Invoke-Redact $Message) }
}

function Protect-CommandLine {
    <#
        Masks common secret shapes in a process command line before it is stored in a finding:
        --password/--token/--api-key style options, key=value pairs (connection strings, query strings),
        Bearer tokens and credentials embedded in URLs. The option names stay so the finding remains readable.
    #>
    param([string]$CommandLine)
    if (-not $CommandLine) { return $CommandLine }
    $names = '(?:password|passwd|pwd|pass|passphrase|token|secret|client[-_]?secret|api[-_]?key|apikey|access[-_]?key|auth|sas|sig)'
    $masked = $CommandLine
    # --password value / -token:value / /pwd=value
    $masked = $masked -replace "(?i)((?:^|\s)(?:--?|/)$names(?:[=:]|\s+))(""[^""]*""|'[^']*'|[^\s""']+)", '$1****'
    # key=value inside connection strings, query strings and environment-style pairs
    $masked = $masked -replace "(?i)((?:^|[;&?\s""'])$names=)([^;&\s""']+)", '$1****'
    # Authorization: Bearer <token>
    $masked = $masked -replace '(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*', '$1****'
    # scheme://user:password@host
    $masked = $masked -replace '(?i)(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s/]+(@)', '$1****$2'
    return $masked
}

function ConvertTo-PSLiteral {
    <#
        A value as a single-quoted PowerShell string literal for remediation commands users copy and paste.
        Every character PowerShell accepts as a single quote (' and the typographic quotes U+2018-U+201B) is
        doubled, so the value always stays one argument.
    #>
    param([AllowNull()][object]$Value)
    return "'" + ("$Value" -replace "([\u0027\u2018\u2019\u201A\u201B])", '$1$1') + "'"
}

function ConvertTo-WqlString {
    <# A value escaped for use inside a single-quoted WQL string (backslash and quote escaped with a backslash). #>
    param([AllowNull()][object]$Value)
    return ("$Value" -replace '\\', '\\' -replace "'", "\'")
}

function Invoke-Redact {
    param([string]$Text)
    if (-not $script:RedactMode -or -not $Text) { return $Text }
    foreach ($key in $script:RedactMap.Keys) {
        # Whole tokens only: a username such as "admin" must not rewrite "Administrators" or a cmdlet name
        $pattern = '(?<![A-Za-z0-9_])' + [regex]::Escape($key) + '(?![A-Za-z0-9_-])'
        $Text = $Text -replace $pattern, ($script:RedactMap[$key] -replace '\$', '$$$$')
    }
    return $Text
}

function Invoke-RedactObject {
    param([object]$Obj)
    if (-not $script:RedactMode -or $null -eq $Obj) { return $Obj }

    if ($Obj -is [string]) {
        return Invoke-Redact $Obj
    }
    if ($Obj -is [hashtable]) {
        $result = @{}
        foreach ($k in $Obj.Keys) {
            $result[$k] = Get-RedactedValue $Obj[$k]
        }
        return $result
    }
    # Numbers, booleans, dates, enums: nothing to redact. Checked on the base object because
    # PowerShell wraps values in a PSObject, and [PSCustomObject] -is matches any wrapped value.
    if ($Obj.PSObject.BaseObject -is [ValueType]) {
        return $Obj
    }
    if ($Obj -is [System.Collections.IList]) {
        return @(foreach ($item in $Obj) { Get-RedactedValue $item })
    }
    if ($Obj.PSObject.BaseObject -is [System.Management.Automation.PSCustomObject]) {
        $result = [PSCustomObject]@{}
        foreach ($prop in $Obj.PSObject.Properties) {
            $result | Add-Member -NotePropertyName $prop.Name -NotePropertyValue (Get-RedactedValue $prop.Value)
        }
        return $result
    }
    return $Obj
}

function Get-RedactedValue {
    <#
        Invoke-RedactObject for a value that is about to be stored. PowerShell unrolls a function's
        array output, so one-element arrays would become single values and empty arrays $null;
        lists are re-wrapped here so the stored value keeps its shape.
    #>
    param([object]$Value)
    $redacted = Invoke-RedactObject $Value
    if ($Value -is [System.Collections.IList]) { return ,@($redacted) }
    return $redacted
}

# ── Finding Management ───────────────────────────────────────────────────────

function Get-FallbackRuleId {
    <#
        Rule ID for findings from modules that don't pass -RuleId (e.g. third-party modules):
        CUSTOM-<CATEGORY>-<static part of the title>, e.g. "Odd Thing: x (3)" -> CUSTOM-FOO-ODD-THING.
    #>
    param([string]$Category, [string]$Title)
    $stem = (($Title -split '[:(]')[0] -replace '[^A-Za-z0-9]+', '-').Trim('-').ToUpperInvariant()
    $cat = ($Category -replace '[^A-Za-z0-9]+', '').ToUpperInvariant()
    if (-not $stem) { $stem = "FINDING" }
    return "CUSTOM-$cat-$stem"
}

function Test-WildcardMatch {
    <# Case-insensitive -like that also accepts an exact match, so keys containing [ ] still match literally. #>
    param([string]$Value, [string]$Pattern)
    if ($Value -eq $Pattern) { return $true }
    try { return [bool]($Value -like $Pattern) } catch { return $false }
}

function Get-MatchingSuppression {
    <#
        The first suppression entry that silences a finding, or $null. An entry matches when every field it sets matches:
          pattern - wildcard against the Title (original format)
          rule    - wildcard against the RuleId
          key     - wildcard against the Key (only together with pattern or rule)
    #>
    param([string]$Title, [string]$RuleId, [string]$Key, [object[]]$Suppressions)
    foreach ($sup in @($Suppressions)) {
        if ($null -eq $sup) { continue }
        $pattern = [string]$sup.pattern
        $rule = [string]$sup.rule
        $keyPattern = [string]$sup.key
        if (-not $pattern -and -not $rule) { continue }
        if ($pattern -and -not (Test-WildcardMatch $Title $pattern)) { continue }
        if ($rule -and -not (Test-WildcardMatch $RuleId $rule)) { continue }
        if ($keyPattern -and -not (Test-WildcardMatch $Key $keyPattern)) { continue }
        return $sup
    }
    return $null
}

function Test-FindingSuppressed {
    param([string]$Title, [string]$RuleId, [string]$Key, [object[]]$Suppressions)
    return ($null -ne (Get-MatchingSuppression -Title $Title -RuleId $RuleId -Key $Key -Suppressions $Suppressions))
}

# Findings dropped by a suppression, kept so the report and JSON can show what was hidden and why
$script:SuppressedFindings = [System.Collections.ArrayList]::new()

function Add-Finding {
    param(
        [ValidateSet("CRITICAL","WARNING","INFO")]
        [string]$Severity,
        [string]$Category,
        [string]$Title,
        [string]$Description,
        [string]$Remediation = "",
        [object]$Details = $null,
        [string[]]$MITRE = @(),
        # Stable rule ID (see docs/RULES.md) and the instance it applies to (path, account, port, ...)
        [string]$RuleId = "",
        [string]$Key = ""
    )

    if (-not $RuleId) { $RuleId = Get-FallbackRuleId -Category $Category -Title $Title }

    # Suppressions match the real values, so the same config behaves the same with and without -Redact/-CIMode
    $suppression = Get-MatchingSuppression -Title $Title -RuleId $RuleId -Key $Key -Suppressions $script:Config.Suppressions
    if ($suppression) {
        $script:SuppressedCount++
        [void]$script:SuppressedFindings.Add([PSCustomObject]@{
            Severity = $Severity
            RuleId   = $RuleId
            Key      = Invoke-Redact $Key
            Title    = Invoke-Redact $Title
            Matched  = (@(foreach ($f in "rule", "pattern", "key") { if ("$($suppression.$f)") { "$f=$($suppression.$f)" } }) -join ", ")
            Reason   = "$($suppression.reason)"
        })
        return
    }

    $Title       = Invoke-Redact $Title
    $Description = Invoke-Redact $Description
    $Remediation = Invoke-Redact $Remediation
    $Key         = Invoke-Redact $Key
    $Details     = Get-RedactedValue $Details

    $finding = [PSCustomObject]@{
        RuleId      = $RuleId
        Key         = $Key
        Severity    = $Severity
        Category    = $Category
        Title       = $Title
        Description = $Description
        Remediation = $Remediation
        Details     = $Details
        MITRE       = $MITRE
        Timestamp   = (Get-Date).ToString("o")
    }

    $script:Findings.Add($finding) | Out-Null

    switch ($Severity) {
        "CRITICAL" {
            Write-Host "  [" -NoNewline -ForegroundColor DarkGray
            Write-Host "!!!" -NoNewline -ForegroundColor Red
            Write-Host "] " -NoNewline -ForegroundColor DarkGray
            Write-Host "CRITICAL" -NoNewline -ForegroundColor Red
            Write-Host " │ " -NoNewline -ForegroundColor DarkGray
            Write-Host (ConvertTo-ConsoleText $Title) -ForegroundColor White
        }
        "WARNING" {
            Write-Host "  [" -NoNewline -ForegroundColor DarkGray
            Write-Host " ! " -NoNewline -ForegroundColor Yellow
            Write-Host "] " -NoNewline -ForegroundColor DarkGray
            Write-Host "WARNING " -NoNewline -ForegroundColor Yellow
            Write-Host " │ " -NoNewline -ForegroundColor DarkGray
            Write-Host (ConvertTo-ConsoleText $Title) -ForegroundColor Gray
        }
        "INFO" {
            Write-Host "  [" -NoNewline -ForegroundColor DarkGray
            Write-Host " i " -NoNewline -ForegroundColor DarkCyan
            Write-Host "] " -NoNewline -ForegroundColor DarkGray
            Write-Host "INFO    " -NoNewline -ForegroundColor DarkCyan
            Write-Host " │ " -NoNewline -ForegroundColor DarkGray
            Write-Host (ConvertTo-ConsoleText $Title) -ForegroundColor DarkGray
        }
    }
}

# ── Config Helpers ───────────────────────────────────────────────────────────

function Get-DefaultConfig {
    return [PSCustomObject]@{
        ProcessWhitelist = @(
            "svchost", "csrss", "wininit", "services", "lsass", "smss",
            "winlogon", "dwm", "taskhostw", "explorer", "runtimebroker",
            "searchhost", "startmenuexperiencehost", "textinputhost",
            "sihost", "ctfmon", "conhost", "dllhost", "fontdrvhost",
            "msdtc", "spoolsv", "wuauclt", "audiodg", "searchindexer",
            "securityhealthservice", "securityhealthsystray", "sgrmbroker",
            "systemsettings", "applicationframehost", "shellexperiencehost",
            "lockapp", "msedge", "msedgewebview2", "widgetservice"
        )

        ServiceWhitelist = @()

        # Empty by default: broad provider ranges include addresses anyone can rent. Add your own known-good ranges.
        TrustedIPs = @()

        TrustedPorts = @(135, 139, 445, 5040, 7680, 5432, 5357, 2179, 8811, 3306, 6379, 27017, 8080, 8443, 3000, 5000, 5500, 8000)

        CommonRemotePorts = @(80, 443, 53, 22, 993, 995, 587, 465, 853)

        VirusTotalAPIKey = ""
        AbuseIPDBKey     = ""

        AccountMaxAgeDays      = 7
        FileSystemMaxAgeDays   = 3
        MaxEventLogEntries     = 1000

        SuspiciousParentChild = @(
            @{ Parent = "winword.exe";   Child = "powershell.exe" }
            @{ Parent = "winword.exe";   Child = "cmd.exe" }
            @{ Parent = "winword.exe";   Child = "wscript.exe" }
            @{ Parent = "winword.exe";   Child = "cscript.exe" }
            @{ Parent = "excel.exe";     Child = "powershell.exe" }
            @{ Parent = "excel.exe";     Child = "cmd.exe" }
            @{ Parent = "outlook.exe";   Child = "powershell.exe" }
            @{ Parent = "outlook.exe";   Child = "cmd.exe" }
            @{ Parent = "mshta.exe";     Child = "powershell.exe" }
            @{ Parent = "svchost.exe";   Child = "cmd.exe" }
            @{ Parent = "explorer.exe";  Child = "mshta.exe" }
            @{ Parent = "wmiprvse.exe";  Child = "powershell.exe" }
        )

        SuspiciousTempExtensions = @(
            ".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".vbe",
            ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".psd1",
            ".hta", ".cpl", ".msi", ".msp", ".com", ".pif"
        )

        TrustedCompanies = @(
            "Microsoft Corporation", "Google LLC", "Slack Technologies",
            "Spotify AB", "Discord Inc.", "Mozilla Corporation",
            "Apple Inc.", "Adobe Inc.", "Valve Corporation",
            "GitHub, Inc.", "GitHub", "Node.js Foundation", "OpenJS Foundation",
            "Rockstar Games", "Cfx.re", "Python Software Foundation",
            "NVIDIA Corporation", "Intel Corporation", "Samsung Electronics",
            "Amazon.com Services LLC", "Amazon Web Services",
            "Proton AG", "Notion Labs, Inc.", "LM Studio", "Anthropic",
            "JetBrains s.r.o.", "Docker Inc", "Canonical Ltd.",
            "Postman Inc.", "Activision Publishing", "Blizzard Entertainment",
            "Electronic Arts", "Epic Games", "Ubisoft",
            "Dropbox, Inc.", "Zoom Video Communications, Inc.",
            "1Password", "AgileBits Inc.", "Bitwarden Inc.",
            "The Chromium Authors", "The Electron Authors"
        )

        TrustedAppDirs = @()

        TrustedDomainSuffixes = @(
            ".microsoft.com", ".windowsupdate.com", ".akamaized.net",
            ".cloudfront.net", ".slack-msgs.com", ".googleapis.com",
            ".gstatic.com", ".steamcontent.com"
        )

        BackdoorPorts = @(4444, 5555, 6666, 1234, 31337, 12345, 54321, 9999, 1337)

        KnownDNSServers = @(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220",
            "76.76.2.0", "76.76.10.0"
        )

        AbuseIPDBMaxChecks = 30

        MaxVTLookups = 4

        # Seconds before a CIM/WMI query gives up (a broken or hung WMI repository otherwise stalls the scan)
        CimTimeoutSeconds = 60

        Suppressions = @()

        # Built-in detection rules to drop, per list key, e.g. @{ SuspiciousTempExtensions = @(".ps1") }
        RemoveDefaults = [PSCustomObject]@{}
    }
}

function Get-ScanModules {
    <# Discovers modules\Check-*.ps1; the module name comes from the filename, the description from the MODULE metadata block. #>
    param([string]$ModulesDir)
    if (-not (Test-Path $ModulesDir)) { return @() }
    return @(Get-ChildItem $ModulesDir -Filter "Check-*.ps1" | ForEach-Object {
        $name = $_.BaseName -replace '^Check-', ''
        $description = "$name Analysis"
        $content = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
        if ($content -match '(?s)<#\s*MODULE\s*\r?\n(.*?)#>') {
            $metaBlock = $Matches[1]
            if ($metaBlock -match 'Description:\s*(.+)') {
                $description = $Matches[1].Trim()
            }
        }
        @{ Name = $name; File = $_.Name; Description = $description; FullPath = $_.FullName }
    })
}

function Resolve-ModuleSelection {
    <#
        Turns -Modules / -SkipModules into the final skip list. Names are matched case-insensitively
        against the discovered modules ("Baseline" is also accepted). Unknown names are returned in
        Unknown so the caller can warn; -Modules keeps Baseline unless it is skipped explicitly.
    #>
    param([string[]]$Available, [string[]]$Modules = @(), [string[]]$SkipModules = @())
    # powershell.exe -File passes "-SkipModules A,B" as the single string "A,B"
    $Modules = @($Modules | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $SkipModules = @($SkipModules | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $valid = @($Available) + @("Baseline")
    $unknown = @(@($Modules) + @($SkipModules) | Where-Object { $_ -and $_ -notin $valid } | Select-Object -Unique)
    $skip = [System.Collections.ArrayList]::new()
    foreach ($n in @($SkipModules)) {
        $match = $valid | Where-Object { $_ -eq $n } | Select-Object -First 1
        if ($match -and $match -notin $skip) { $skip.Add($match) | Out-Null }
    }
    if (@($Modules | Where-Object { $_ }).Count -gt 0) {
        foreach ($a in $Available) {
            if ($a -notin $Modules -and $a -notin $skip) { $skip.Add($a) | Out-Null }
        }
    }
    return [PSCustomObject]@{ Skip = @($skip); Unknown = $unknown; Valid = $valid }
}

function Test-Config {
    <#
        Checks a merged config against the defaults: unknown keys (typos), values of the wrong type and
        suppression entries that can never match. Wrong-typed values are reset to the default so a typo
        cannot abort or silently disable a check. Returns the problems found as strings.
    #>
    param($Config, $Defaults)
    $problems = [System.Collections.Generic.List[string]]::new()
    $known = @($Defaults.PSObject.Properties.Name)
    foreach ($prop in @($Config.PSObject.Properties)) {
        if ($prop.Name -in $known) { continue }
        # "Did you mean": a known key sharing all but the last few characters (TrustedCompany -> TrustedCompanies)
        $stem = $prop.Name.Substring(0, [Math]::Max([Math]::Min(6, $prop.Name.Length), $prop.Name.Length - 3))
        $match = $known | Where-Object { $_.StartsWith($stem, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
        $problems.Add("Unknown key '$($prop.Name)' is ignored$(if ($match) { " (did you mean '$match'?)" })")
        $Config.PSObject.Properties.Remove($prop.Name)
    }
    foreach ($name in $known) {
        $default = $Defaults.$name
        $value = $Config.$name
        $ok = $true
        if ($default -is [int]) {
            $n = 0
            $ok = ($null -ne $value -and -not ($value -is [bool]) -and [int]::TryParse("$value", [ref]$n) -and $n -ge 0)
            if ($ok) { $Config.$name = $n }
        } elseif ($default -is [string]) {
            $ok = ($null -eq $value -or $value -is [string])
        } elseif ($default -is [array]) {
            $ok = ($null -ne $value -and ($value -is [array] -or $value -is [System.Collections.IList]))
        } elseif ($default -is [PSCustomObject]) {
            $ok = ($value -is [PSCustomObject])
        }
        if (-not $ok) {
            $problems.Add("'$name' has an invalid value ($(if ($null -eq $value) { 'null' } else { "$value" })); using the default")
            $Config.$name = $default
        }
    }
    foreach ($sup in @($Config.Suppressions)) {
        if ($null -eq $sup) { continue }
        if (-not "$($sup.pattern)" -and -not "$($sup.rule)") {
            $problems.Add("A suppression entry without 'rule' or 'pattern' never matches: $($sup | ConvertTo-Json -Compress)")
        } elseif (-not "$($sup.key)" -and "$($sup.pattern)$($sup.rule)" -match '^[*?]+$') {
            $problems.Add("A suppression entry matches every finding (only wildcards, no key): $($sup | ConvertTo-Json -Compress). Each finding it hides is listed in the report's Suppressed section.")
        }
    }
    return $problems.ToArray()
}

# Detection-rule lists: user entries are added to the built-in rules (remove built-ins with RemoveDefaults).
# Every other key, trust lists included, is replaced by the user's value when present.
$script:AdditiveConfigKeys = @("SuspiciousParentChild", "SuspiciousTempExtensions", "BackdoorPorts")

function Get-ConfigItemId {
    <# Comparable identity of a list entry: Parent|Child for process rules, the lower-cased value otherwise. #>
    param($Item)
    $parent = if ($Item -is [System.Collections.IDictionary]) { $Item["Parent"] } else { $Item.Parent }
    $child  = if ($Item -is [System.Collections.IDictionary]) { $Item["Child"] } else { $Item.Child }
    if ($parent -or $child) { return "$parent|$child".ToLowerInvariant() }
    return "$Item".ToLowerInvariant()
}

function Merge-Config {
    <#
        Overlays a user config (from config.json) onto the built-in defaults, so a config file written for an
        older version still gets defaults for keys added later. For the detection-rule lists in
        $script:AdditiveConfigKeys the user's entries are added to the built-in ones, and RemoveDefaults drops
        specific built-in entries. Any other key present in the user file replaces the default entirely.
    #>
    param($Defaults, $UserConfig)
    $merged = [PSCustomObject]@{}
    foreach ($prop in $Defaults.PSObject.Properties) {
        $merged | Add-Member -NotePropertyName $prop.Name -NotePropertyValue $prop.Value
    }
    if ($UserConfig) {
        foreach ($prop in $UserConfig.PSObject.Properties) {
            $value = $prop.Value
            if ($prop.Name -in $script:AdditiveConfigKeys -and $null -ne $value) {
                $seen = @{}
                $value = @(foreach ($item in @($merged.($prop.Name)) + @($value)) {
                    if ($null -eq $item) { continue }
                    $id = Get-ConfigItemId $item
                    if (-not $seen.ContainsKey($id)) { $seen[$id] = $true; $item }
                })
            }
            $merged | Add-Member -NotePropertyName $prop.Name -NotePropertyValue $value -Force
        }
        if ($UserConfig.RemoveDefaults) {
            foreach ($rm in $UserConfig.RemoveDefaults.PSObject.Properties) {
                if ($rm.Name -notin $script:AdditiveConfigKeys) { continue }
                $drop = @(@($rm.Value) | ForEach-Object { Get-ConfigItemId $_ })
                $kept = @(@($merged.($rm.Name)) | Where-Object { $null -ne $_ -and (Get-ConfigItemId $_) -notin $drop })
                $merged | Add-Member -NotePropertyName $rm.Name -NotePropertyValue $kept -Force
            }
        }
    }
    return $merged
}


# ── Utility Functions ────────────────────────────────────────────────────────

function Test-IsUncommonRemotePort {
    # Outbound connections to a well-known port below 1024 that is not in CommonRemotePorts.
    # TrustedPorts is for listeners only and is deliberately not consulted here.
    param([int]$Port)
    return ($Port -lt 1024 -and $Port -notin @($script:Config.CommonRemotePorts))
}

function Test-IsTrustedIP {
    param([string]$IP)

    if (-not $script:Config.TrustedIPs) { return $false }

    foreach ($trusted in $script:Config.TrustedIPs) {
        if ($trusted -match "/") {
            if (Test-IPInCIDR -IP $IP -CIDR $trusted) { return $true }
        } else {
            if ($IP -eq $trusted) { return $true }
        }
    }
    return $false
}

function Test-IPInCIDR {
    param([string]$IP, [string]$CIDR)
    try {
        $parts = $CIDR -split "/"
        # A malformed prefix ("10.0.0.0/", "/x", "/99") must never match: [int]"" would be /0, i.e. every address
        if ($parts.Count -ne 2 -or $parts[1] -notmatch '^\d{1,3}$') { return $false }
        $network = [System.Net.IPAddress]::Parse($parts[0])
        $maskBits = [int]$parts[1]
        $target = [System.Net.IPAddress]::Parse($IP)

        $netBytes = $network.GetAddressBytes()
        $targetBytes = $target.GetAddressBytes()

        if ($netBytes.Length -ne $targetBytes.Length) { return $false }
        if ($maskBits -gt $netBytes.Length * 8) { return $false }

        $fullBytes = [math]::Floor($maskBits / 8)
        $remainBits = $maskBits % 8

        for ($i = 0; $i -lt $fullBytes; $i++) {
            if ($netBytes[$i] -ne $targetBytes[$i]) { return $false }
        }

        if ($remainBits -gt 0) {
            # -shl yields an [int] (e.g. 0xFF -shl 4 = 4080); keep only the low byte before comparing
            $mask = (0xFF -shl (8 - $remainBits)) -band 0xFF
            if (($netBytes[$fullBytes] -band $mask) -ne ($targetBytes[$fullBytes] -band $mask)) {
                return $false
            }
        }

        return $true
    } catch {
        Write-Verbose "Test-IPInCIDR: cannot compare '$IP' with '$CIDR': $($_.Exception.Message)"
        return $false
    }
}

function Test-IsPrivateIP {
    <# Private, loopback, link-local, CGNAT and IPv6 unique-local addresses (not routed on the public internet). #>
    param([string]$IP)
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse(($IP -replace '%.*$', ''), [ref]$addr)) { return $false }
    if ($addr.IsIPv4MappedToIPv6) { $addr = $addr.MapToIPv4() }
    $ranges = @(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
        "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",   # loopback, link-local (APIPA), carrier-grade NAT
        "::1/128", "fe80::/10", "fc00::/7"                  # IPv6 loopback, link-local, unique-local
    )
    foreach ($range in $ranges) {
        if (Test-IPInCIDR $addr.ToString() $range) { return $true }
    }
    return $false
}

function Get-FileSignature {
    <#
        Authenticode signature of a file, cached per path for the rest of the scan.
        The Security module is imported once in the orchestrator's preflight; when that preflight found
        Get-AuthenticodeSignature unavailable ($script:SignatureCheckAvailable -eq $false), return the
        CheckFailed sentinel straight away so callers don't treat the file as unsigned.
    #>
    param([string]$FilePath)
    $sentinel = [PSCustomObject]@{ Status = "CheckFailed"; StatusMessage = "Signature check unavailable (PS.Security module could not be loaded)." }
    if ($script:SignatureCheckAvailable -eq $false) { return $sentinel }
    if (-not $script:SignatureCache) { $script:SignatureCache = @{} }
    $cacheKey = "$FilePath".ToLowerInvariant()
    if ($script:SignatureCache.ContainsKey($cacheKey)) { return $script:SignatureCache[$cacheKey] }
    $result = $sentinel
    try {
        $sig = Get-AuthenticodeSignature $FilePath -ErrorAction SilentlyContinue
        if ($sig) { $result = $sig }
    } catch {
        Write-Verbose "Get-AuthenticodeSignature failed for '$FilePath': $_"
    }
    $script:SignatureCache[$cacheKey] = $result
    return $result
}

function ConvertFrom-LogClearedXml {
    <#
        Reads the LogFileCleared user data of Security 1102 / System 104 events by field name.
        Event 104's data is SubjectUserName, SubjectDomainName, Channel, BackupPath, so index-based
        access to Properties[0] returns the account, not the channel.
    #>
    param([string]$Xml)
    $data = $null
    try { $data = ([xml]$Xml).Event.UserData.LogFileCleared } catch { }
    if (-not $data) { return [PSCustomObject]@{ Channel = $null; Account = $null } }
    $account = if ($data.SubjectDomainName -and $data.SubjectUserName) { "$($data.SubjectDomainName)\$($data.SubjectUserName)" } else { $data.SubjectUserName }
    return [PSCustomObject]@{ Channel = $data.Channel; Account = $account }
}

function Test-UnquotedServicePath {
    <#
        True when a service's executable path is unquoted and contains a space, outside \Windows\.
        Only the executable part (up to ".exe") is considered, so spaces in arguments don't count.
    #>
    param([string]$PathName)
    if (-not $PathName -or $PathName.TrimStart() -match '^"') { return $false }
    $exePart = if ($PathName -match '^(.*?\.exe)(\s|$)') { $Matches[1] } else { $PathName }
    return ($exePart -match ' ' -and $exePart -notmatch '^[A-Za-z]:\\Windows\\')
}

function Get-WinEventOrEmpty {
    <#
        Get-WinEvent that returns @() when no events match, but rethrows real errors (e.g. access
        denied on the Security log without admin), which -ErrorAction SilentlyContinue would hide.
    #>
    param([hashtable]$FilterHashtable, [string]$LogName, [string]$FilterXPath, [int]$MaxEvents)
    $params = @{ ErrorAction = "Stop" }
    if ($FilterHashtable) { $params.FilterHashtable = $FilterHashtable }
    if ($LogName) { $params.LogName = $LogName }
    if ($FilterXPath) { $params.FilterXPath = $FilterXPath }
    if ($MaxEvents -gt 0) { $params.MaxEvents = $MaxEvents }
    try {
        return @(Get-WinEvent @params)
    } catch {
        if ("$($_.FullyQualifiedErrorId)" -like "NoMatchingEventsFound*") { return @() }
        throw
    }
}

function Get-HttpStatusCode {
    <# HTTP status code (int) from an Invoke-RestMethod/Invoke-WebRequest error record, or $null. #>
    param($ErrorRecord)
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp -and $null -ne $resp.StatusCode) { return [int]$resp.StatusCode }
    } catch {
        Write-Verbose "No HTTP status in error: $_"
    }
    return $null
}

function Invoke-VirusTotalLookups {
    <#
        Looks up file hashes on VirusTotal. At most -MaxLookups requests are sent, whatever the
        responses (404 "unknown" counts too). A rejected key (401/403) or rate limit (429) stops the
        loop with a visible status line; other errors are reported per file.
    #>
    param([object[]]$Files, [string]$ApiKey, [int]$MaxLookups)
    $checked = 0
    $failed = 0
    $lastError = ""

    foreach ($file in $Files) {
        if ($checked -ge $MaxLookups) {
            Write-Status "MaxVTLookups ($MaxLookups) reached. Remaining files skipped." -Color Yellow
            break
        }

        try {
            $hash = (Get-FileHash $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            if (-not $hash) { continue }

            # Count the attempt before sending it, so 404s and errors also use up the budget
            $checked++
            $vtResponse = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$hash" `
                -Headers @{ "x-apikey" = $ApiKey } `
                -Method GET -TimeoutSec 15 -ErrorAction Stop

            $stats = $vtResponse.data.attributes.last_analysis_stats
            $detections = $stats.malicious + $stats.suspicious

            if ($detections -gt 0) {
                $severity = if ($detections -ge 5) { "CRITICAL" } else { "WARNING" }

                Add-Finding -Severity $severity -Category "FileSystem" `
                    -RuleId "AIH-FS-VT-DETECTION" -Key "$($file.FullName)" `
                    -Title "VirusTotal Detection: $($file.Name) ($detections engines)" `
                    -Description "File '$($file.Name)' (SHA256: $hash) is flagged by $detections VirusTotal engines ($($stats.malicious) malicious, $($stats.suspicious) suspicious out of $($stats.undetected + $detections) total)." `
                    -Remediation "Delete this file immediately. Run a full system scan. Consider this system potentially compromised." `
                    -Details @{
                        Path = $file.FullName
                        SHA256 = $hash
                        Detections = $detections
                        Malicious = $stats.malicious
                        Suspicious = $stats.suspicious
                        Harmless = $stats.harmless
                        Undetected = $stats.undetected
                        VTLink = "https://www.virustotal.com/gui/file/$hash"
                    } `
                    -MITRE @("T1204.002")
            }
        } catch {
            $status = Get-HttpStatusCode $_
            if ($status -eq 404) {
                Add-Finding -Severity "INFO" -Category "FileSystem" `
                    -RuleId "AIH-FS-VT-UNKNOWN" -Key "$($file.FullName)" `
                    -Title "Unknown to VirusTotal: $($file.Name)" `
                    -Description "File '$($file.Name)' hash is not in the VirusTotal database. This means it's either very new, custom-built, or rarely seen — which can be suspicious for executables." `
                    -Details @{ Path = $file.FullName }
            } elseif ($status -in @(401, 403)) {
                Write-Status "VirusTotal rejected the API key (HTTP $status). Check 'VirusTotalAPIKey' in config.json. Remaining files skipped." -Color Yellow
                $failed++; $lastError = "HTTP $status (API key rejected)"
                break
            } elseif ($status -eq 429) {
                Write-Status "VirusTotal quota or rate limit exceeded (HTTP 429). Remaining files skipped." -Color Yellow
                $failed++; $lastError = "HTTP 429 (quota or rate limit)"
                break
            } else {
                $failed++
                $lastError = if ($status) { "HTTP $status" } else { $_.Exception.Message }
                Write-Status "VirusTotal lookup failed for $($file.Name): $lastError" -Color Yellow
            }
        }
    }
    if ($failed -gt 0) {
        Add-Finding -Severity "INFO" -Category "FileSystem" -RuleId "AIH-FS-VT-LOOKUP-FAILED" -Key "VirusTotal" `
            -Title "VirusTotal Lookups Failed" `
            -Description "$failed VirusTotal lookup(s) failed and later files may not have been checked (last error: $lastError). VirusTotal results are incomplete for this scan." `
            -Remediation "Check 'VirusTotalAPIKey' in config.json and network access to VirusTotal, then re-run the scan." `
            -Details @{ Service = "VirusTotal"; Failed = $failed; Items = @($Files).Count; LastError = $lastError }
    }
}


function Get-PowerShellProfileCandidates {
    <#
        Every PowerShell profile file that can run at startup, independent of the host running the scan:
        all-users profiles of Windows PowerShell 5.1 and PowerShell 7, and per-user profiles
        (WindowsPowerShell and PowerShell folders x console/ISE/VS Code/all-hosts) for the current
        user, plus every other user under the Users folder when -AllUsers is set (needs admin).
        Returns objects with Name, Path and Owner; paths are not checked for existence.
    #>
    param(
        [switch]$AllUsers,
        [string]$UsersRoot = (Split-Path $env:USERPROFILE -Parent),
        [string]$CurrentUserDocuments = [Environment]::GetFolderPath('MyDocuments'),
        [string]$CurrentUserName = $env:USERNAME
    )
    $list = [System.Collections.ArrayList]::new()
    $seen = @{}
    $add = {
        param($Name, $Path, $Owner)
        if (-not $Path) { return }
        $k = $Path.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = $true
        $list.Add([PSCustomObject]@{ Name = $Name; Path = $Path; Owner = $Owner }) | Out-Null
    }

    $allUserHomes = @(
        @{ Edition = "Windows PowerShell"; Dir = (Join-Path $env:windir "System32\WindowsPowerShell\v1.0") }
        @{ Edition = "PowerShell 7"; Dir = (Join-Path $env:ProgramFiles "PowerShell\7") }
    )
    foreach ($h in $allUserHomes) {
        foreach ($f in @("profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.PowerShellISE_profile.ps1", "Microsoft.VSCode_profile.ps1")) {
            & $add "All users ($($h.Edition), $f)" (Join-Path $h.Dir $f) "All users"
        }
    }

    $userDocs = [System.Collections.ArrayList]::new()
    if ($CurrentUserDocuments) { $userDocs.Add(@{ Owner = $CurrentUserName; Docs = $CurrentUserDocuments }) | Out-Null }
    if ($AllUsers -and $UsersRoot -and (Test-Path $UsersRoot)) {
        foreach ($u in Get-ChildItem $UsersRoot -Directory -ErrorAction SilentlyContinue) {
            if ($u.Name -in @("Public", "Default", "Default User", "All Users")) { continue }
            $userDocs.Add(@{ Owner = $u.Name; Docs = (Join-Path $u.FullName "Documents") }) | Out-Null
            $userDocs.Add(@{ Owner = $u.Name; Docs = (Join-Path $u.FullName "OneDrive\Documents") }) | Out-Null
        }
    }
    foreach ($ud in $userDocs) {
        foreach ($edition in @(@{ Label = "Windows PowerShell"; Folder = "WindowsPowerShell" }, @{ Label = "PowerShell 7"; Folder = "PowerShell" })) {
            foreach ($f in @("profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.PowerShellISE_profile.ps1", "Microsoft.VSCode_profile.ps1")) {
                & $add "$($ud.Owner) ($($edition.Label), $f)" (Join-Path $ud.Docs (Join-Path $edition.Folder $f)) $ud.Owner
            }
        }
    }
    return $list.ToArray()
}

function Get-PacUrlSeverity {
    <#
        Severity for a proxy auto-config (PAC) URL: CRITICAL for local files, raw-IP hosts or
        user-writable paths (typical of adware and banking trojans), INFO when delivered by
        Group Policy, otherwise WARNING.
    #>
    param([string]$Url, [bool]$FromPolicy = $false)
    $u = "$Url".Trim()
    $isFile = $u -match '^file:' -or $u -match '^[a-zA-Z]:\\' -or $u -match '^\\\\'
    $isRawIp = $u -match '^[a-z]+://(\d{1,3}\.){3}\d{1,3}([:/]|$)' -or $u -match '^[a-z]+://\[[0-9a-fA-F:]+\]'
    $isUserWritable = $u -match '(?i)\\Users\\|/Users/|AppData|\\Temp\\|/Temp/'
    if ($isFile -or $isRawIp -or $isUserWritable) { return "CRITICAL" }
    if ($FromPolicy) { return "INFO" }
    return "WARNING"
}

function ConvertFrom-WinHttpSettings {
    <#
        Decodes the WinHttpSettings blob (HKLM\...\Internet Settings\Connections):
        DWORD version, DWORD counter, DWORD flags (bit 0x2 = named proxy), DWORD proxy length,
        proxy (ASCII), DWORD bypass length, bypass list (ASCII).
    #>
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 16) { return $null }
    $flags = [BitConverter]::ToInt32($Bytes, 8)
    $proxyLen = [BitConverter]::ToInt32($Bytes, 12)
    $proxy = ""
    $bypass = ""
    if ($proxyLen -gt 0 -and $Bytes.Length -ge 16 + $proxyLen) {
        $proxy = [System.Text.Encoding]::ASCII.GetString($Bytes, 16, $proxyLen)
        $bypassOffset = 16 + $proxyLen
        if ($Bytes.Length -ge $bypassOffset + 4) {
            $bypassLen = [BitConverter]::ToInt32($Bytes, $bypassOffset)
            if ($bypassLen -gt 0 -and $Bytes.Length -ge $bypassOffset + 4 + $bypassLen) {
                $bypass = [System.Text.Encoding]::ASCII.GetString($Bytes, $bypassOffset + 4, $bypassLen)
            }
        }
    }
    return [PSCustomObject]@{ UsesProxy = (($flags -band 0x2) -ne 0 -and $proxy); Proxy = $proxy; Bypass = $bypass }
}

function Get-HostsSecurityEntry {
    <#
        Returns hosts-file lines that map a security or update host (exact name or subdomain).
        Lines are parsed into IP + host tokens with comments stripped, so ad/telemetry blocklists
        (doubleclick.net, google-analytics.com, ...) and words inside comments do not match.
    #>
    param([string[]]$Lines)
    $securityHosts = @(
        "windowsupdate.com", "windowsupdate.microsoft.com", "update.microsoft.com", "delivery.mp.microsoft.com",
        "definitionupdates.microsoft.com", "wdcp.microsoft.com", "wdcpalt.microsoft.com",
        "smartscreen.microsoft.com", "smartscreen-prod.microsoft.com", "security.microsoft.com",
        "virustotal.com", "malwarebytes.com", "norton.com", "symantec.com", "kaspersky.com", "kaspersky-labs.com",
        "avast.com", "avg.com", "bitdefender.com", "bitdefender.net", "eset.com", "sophos.com",
        "mcafee.com", "trendmicro.com", "f-secure.com", "avira.com"
    )
    $result = [System.Collections.ArrayList]::new()
    foreach ($line in $Lines) {
        if (-not $line) { continue }
        $content = ($line -replace '#.*$', '').Trim()
        if (-not $content) { continue }
        $tokens = @($content -split '\s+')
        if ($tokens.Count -lt 2) { continue }
        foreach ($hostName in $tokens[1..($tokens.Count - 1)]) {
            $h = $hostName.ToLowerInvariant().TrimEnd('.')
            $isSecurity = $false
            foreach ($d in $securityHosts) {
                if ($h -eq $d -or $h.EndsWith(".$d")) { $isSecurity = $true; break }
            }
            if ($isSecurity) { $result.Add($line) | Out-Null; break }
        }
    }
    return $result.ToArray()
}

function Test-AVProductEnabled {
    <# Decodes Security Center productState: 0x10 in the middle byte (0x00FF00) means the real-time scanner is on. #>
    param([int]$ProductState)
    return ((($ProductState -shr 8) -band 0x10) -ne 0)
}

function Get-ActiveThirdPartyAV {
    <# Names of enabled antivirus products registered with Security Center, other than Microsoft Defender. #>
    try {
        $products = @(Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop)
    } catch {
        Write-Verbose "Could not query SecurityCenter2 AntiVirusProduct: $_"
        return @()
    }
    return @($products | Where-Object {
        $_.displayName -notmatch 'Windows Defender|Microsoft Defender' -and (Test-AVProductEnabled ([int]$_.productState))
    } | ForEach-Object { $_.displayName })
}

function Get-MaxSeverity {
    <# Returns the more severe of two severities (INFO < WARNING < CRITICAL), so later rules can only raise severity. #>
    param([string]$Current, [string]$New)
    $rank = @{ "INFO" = 0; "WARNING" = 1; "CRITICAL" = 2 }
    if ($rank[$New] -gt $rank[$Current]) { return $New }
    return $Current
}

function Select-MpExclusion {
    <# Drops the "N/A: Must be an administrator to view exclusions" placeholder Defender returns to non-admin callers. #>
    param([object[]]$Values)
    return @($Values | Where-Object { $_ -and "$_" -notmatch '^N/A:' })
}

function Read-DerElement {
    <# One DER element at $Offset: its Tag, where its content starts, its Length, and End (the offset after it). Throws when malformed. #>
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset + 2 -gt $Bytes.Length) { throw "DER element truncated at offset $Offset" }
    $start = $Offset + 2
    [long]$len = $Bytes[$Offset + 1]
    if ($len -ge 0x80) {
        $n = [int]($len -band 0x7F)
        if ($n -lt 1 -or $n -gt 4 -or $start + $n -gt $Bytes.Length) { throw "Bad DER length at offset $Offset" }
        $len = 0
        for ($i = 0; $i -lt $n; $i++) { $len = $len * 256 + $Bytes[$start + $i] }
        $start += $n
    }
    if ($start + $len -gt $Bytes.Length) { throw "DER element at offset $Offset runs past the end" }
    return [PSCustomObject]@{ Tag = [int]$Bytes[$Offset]; Start = $start; Length = [int]$len; End = $start + [int]$len }
}

function Get-DerChild {
    <# The elements directly inside a constructed DER element (as returned by Read-DerElement). #>
    param([byte[]]$Bytes, $Parent)
    $children = [System.Collections.Generic.List[object]]::new()
    $p = $Parent.Start
    while ($p -lt $Parent.End) {
        $e = Read-DerElement $Bytes $p
        $children.Add($e)
        $p = $e.End
    }
    return $children.ToArray()
}

function Test-AuthRootCtl {
    <#
        Checks a cached authroot CTL (the EncodedCtl registry value) before its thumbprints are trusted: it must be a
        signed CMS whose signature verifies, whose signer chains to a Microsoft root pinned here (not merely one in the
        machine's root store, which an attacker with admin rights can add to), and whose content is a certificate trust
        list (OID 1.3.6.1.4.1.311.10.1) of SHA-1 subjects. Returns Valid, Thumbprints (upper-case hex) and Problem.
    #>
    param([byte[]]$EncodedCtl)
    $microsoftRoots = @(
        "3B1EFD3A66EA28B16697394703A72CA340A05BD5",  # Microsoft Root Certificate Authority 2010 (signs the CTL as of 2026)
        "8F43288AD272F3103B6FB1428485EA3014C0BCFE",  # Microsoft Root Certificate Authority 2011
        "73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74",  # Microsoft RSA Root Certificate Authority 2017
        "999A64C37FF47D9FAB95F14769891460EEC4C3C5",  # Microsoft ECC Root Certificate Authority 2017
        "CDD4EEAE6000AC7F40C3802C171E30148030C072",  # Microsoft Root Certificate Authority
        "A43489159A520F0D93D032CCAF37E7FE20A8B419"   # Microsoft Root Authority
    )
    $result = [PSCustomObject]@{ Valid = $false; Thumbprints = @(); Problem = "" }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
        $cms.Decode($EncodedCtl)
    } catch {
        $result.Problem = "it is not a signed CMS message ($($_.Exception.Message.Trim()))"
        return $result
    }
    if ($cms.ContentInfo.ContentType.Value -ne "1.3.6.1.4.1.311.10.1") {
        $result.Problem = "its content is not a certificate trust list (content type $($cms.ContentInfo.ContentType.Value))"
        return $result
    }
    if ($cms.SignerInfos.Count -ne 1 -or -not $cms.SignerInfos[0].Certificate) {
        $result.Problem = "it does not have exactly one signer with an embedded certificate"
        return $result
    }
    try {
        $cms.CheckSignature($true)
    } catch {
        $result.Problem = "its signature does not verify ($($_.Exception.Message.Trim()))"
        return $result
    }
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    # The pinned thumbprint below decides trust, so an unknown root is allowed here; signature errors still fail the build
    $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]"AllowUnknownCertificateAuthority, IgnoreNotTimeValid"
    $chain.ChainPolicy.ExtraStore.AddRange($cms.Certificates)
    $built = $chain.Build($cms.SignerInfos[0].Certificate)
    $top = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    if (-not $built -or $top.Thumbprint -notin $microsoftRoots) {
        $result.Problem = "its signer '$($cms.SignerInfos[0].Certificate.Subject)' does not chain to a Microsoft root (the chain ends at '$($top.Subject)')"
        return $result
    }

    # CertificateTrustList ::= SEQUENCE { version?, subjectUsage SEQUENCE, listIdentifier?, sequenceNumber?, thisUpdate,
    #   nextUpdate?, subjectAlgorithm SEQUENCE, trustedSubjects SEQUENCE OF SEQUENCE { subjectIdentifier OCTET STRING, ... }, [0] extensions? }
    try {
        $c = $cms.ContentInfo.Content
        $ctlSeq = Read-DerElement $c 0
        $seqs = @(Get-DerChild $c $ctlSeq | Where-Object { $_.Tag -eq 0x30 })
        if ($ctlSeq.Tag -ne 0x30 -or $seqs.Count -lt 3) { throw "no list of trusted subjects" }
        $algOid = @(Get-DerChild $c $seqs[1])[0]
        if ($algOid.Tag -ne 0x06 -or [System.BitConverter]::ToString($c, $algOid.Start, $algOid.Length) -ne "2B-0E-03-02-1A") { throw "subjects are not identified by SHA-1 thumbprint" }
        $thumbprints = foreach ($subject in @(Get-DerChild $c $seqs[2])) {
            $id = @(Get-DerChild $c $subject)[0]
            if ($id.Tag -eq 0x04 -and $id.Length -eq 20) { [System.BitConverter]::ToString($c, $id.Start, 20).Replace("-", "") }
        }
        $result.Thumbprints = @($thumbprints)
        if ($result.Thumbprints.Count -eq 0) { throw "no trusted subjects" }
    } catch {
        $result.Problem = "its trust list could not be read ($($_.Exception.Message.Trim()))"
        $result.Thumbprints = @()
        return $result
    }
    $result.Valid = $true
    return $result
}

function Get-TrustedRootThumbprints {
    <#
        Thumbprints of roots that Windows itself distributes or that an enterprise deployed:
        - the Microsoft Trusted Root Program list cached in the authroot CTL (AuthRoot\AutoUpdate\EncodedCtl),
          only when Test-AuthRootCtl verifies its Microsoft signature
        - the LocalMachine\AuthRoot store
        - Group Policy / enterprise roots (in PolicyThumbprints, kept apart from the trusted set)
        - legacy Windows roots that are not in the CTL
        FromCtl is false when the CTL is not cached or does not verify; CtlProblem says why a cached CTL was rejected.
    #>
    $set = @{}
    foreach ($t in @(
        "7F88CD7223F3C813818C994614A89C99FA3B5247",  # Microsoft Authenticode(tm) Root Authority
        "245C97DF7514E7CF2DF8BE72AE957B9E04741E85",  # Microsoft Time Stamping Service Root
        "EBE112F56D5FE0BA23289319C89D7784A10CEB61",  # XBL Client IPsec Issuing CA (installed by Windows Xbox components)
        "645984515AB9FB7AE8065B9DDB0E908F8E870ED5"   # XBL Server IPsec Issuing CA
    )) { $set[$t] = "Windows" }

    $fromCtl = $false
    $ctlProblem = ""
    $ctl = $null
    try {
        $ctl = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate' -ErrorAction Stop).EncodedCtl
    } catch {
        Write-Verbose "authroot CTL not available: $_"
    }
    if ($ctl) {
        $ctlCheck = Test-AuthRootCtl ([byte[]]$ctl)
        if ($ctlCheck.Valid) {
            foreach ($t in $ctlCheck.Thumbprints) { $set[$t] = "CTL" }
            $fromCtl = $true
        } else {
            $ctlProblem = $ctlCheck.Problem
        }
    }

    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("AuthRoot", "LocalMachine")
        $store.Open("ReadOnly")
        foreach ($c in $store.Certificates) { $set[$c.Thumbprint] = "AuthRoot" }
        $store.Close()
    } catch {
        Write-Verbose "Could not read AuthRoot store: $_"
    }

    # Policy/enterprise roots are returned separately: they are reported rather than trusted
    $policy = @{}
    foreach ($gpoPath in @('HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates',
                           'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates')) {
        Get-ChildItem $gpoPath -ErrorAction SilentlyContinue | ForEach-Object { $policy[$_.PSChildName.ToUpperInvariant()] = "Enterprise" }
    }

    return [PSCustomObject]@{ Thumbprints = $set; PolicyThumbprints = $policy; FromCtl = $fromCtl; CtlProblem = $ctlProblem }
}

function Get-CertDisplayName {
    <# CN of a subject without surrounding quotes, else the first 60 characters of the subject. #>
    param([string]$Subject)
    if ($Subject -match 'CN=("[^"]*"|[^,]+)') { return $Matches[1].Trim('"').Trim() }
    if (-not $Subject) { return "" }
    return $Subject.Substring(0, [math]::Min(60, $Subject.Length))
}

function ConvertTo-WmiRefString {
    <# Formats a binding's Filter/Consumer reference as 'Class.Name="X"' (CIM returns an instance, WMI a path string). #>
    param($Ref)
    if ($null -eq $Ref) { return "" }
    if ($Ref -is [string]) { return $Ref }
    $class = if ($Ref.CimClass) { $Ref.CimClass.CimClassName } else { $Ref.GetType().Name }
    return "$class.Name=`"$($Ref.Name)`""
}

function Get-WmiErrorReason {
    <# Short reason for a failed CIM query, separating access denied from other errors. #>
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    if ("$($ex.NativeErrorCode)" -eq "AccessDenied" -or $ex -is [System.UnauthorizedAccessException]) { return "access denied (run as Administrator)" }
    return $ex.Message.Trim()
}

function Test-IsDefaultWmiBinding {
    <# True for the binding Windows ships by default (SCM Event Log Filter -> NTEventLogEventConsumer "SCM Event Log Consumer"). #>
    param([string]$Filter, [string]$Consumer)
    return ($Filter -match '(^|:)__EventFilter\.Name="SCM Event Log Filter"$' -and
            $Consumer -match '(^|:)NTEventLogEventConsumer\.Name="SCM Event Log Consumer"$')
}

function Test-SignatureUnknown {
    <# True when the signature could not be checked (CheckFailed sentinel). Callers must treat this as unknown, never as unsigned. #>
    param($Signature)
    return [bool]($Signature -and $Signature.Status -eq "CheckFailed")
}

function Get-FileVersionInfo {
    param([string]$FilePath)
    try {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($FilePath)
        return @{
            CompanyName      = $vi.CompanyName
            OriginalFilename = $vi.OriginalFileName
            ProductName      = $vi.ProductName
            FileDescription  = $vi.FileDescription
            FileVersion      = $vi.FileVersion
        }
    } catch {
        return $null
    }
}

function Test-IsTrustedCompany {
    param([string]$CompanyName)
    if (-not $CompanyName) { return $false }
    if (-not $script:Config.TrustedCompanies) { return $false }
    foreach ($trusted in $script:Config.TrustedCompanies) {
        if ($CompanyName -like "*$trusted*") { return $true }
    }
    return $false
}

function Get-CertNameValue {
    <# Values of one attribute (CN, O, ...) in an X.500 subject, with quotes removed. #>
    param([string]$Subject, [string]$Attribute)
    foreach ($m in [regex]::Matches("$Subject", '(?:^|,)\s*' + [regex]::Escape($Attribute) + '=("(?:[^"]|"")*"|[^,]*)')) {
        $v = $m.Groups[1].Value.Trim()
        if ($v.StartsWith('"') -and $v.EndsWith('"') -and $v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) -replace '""', '"' }
        $v
    }
}

function Test-IsTrustedSigner {
    <# Only safe downgrade path: a valid signature whose certificate CN or O is exactly a trusted company #>
    param($Signature)
    if (-not $Signature -or $Signature.Status -ne "Valid") { return $false }
    $signerSubject = $Signature.SignerCertificate.Subject
    if (-not $signerSubject) { return $false }
    if (-not $script:Config.TrustedCompanies) { return $false }
    $names = @(Get-CertNameValue $signerSubject "CN") + @(Get-CertNameValue $signerSubject "O")
    foreach ($trusted in $script:Config.TrustedCompanies) {
        if (@($names | Where-Object { $_ -eq $trusted }).Count -gt 0) { return $true }
    }
    return $false
}

function Test-IsInTrustedAppDir {
    <#
        Whether a path lies in one of the configured TrustedAppDirs, anchored right below Program Files or the
        user's AppData folders (for example %LOCALAPPDATA%\Discord\...), never inside a temp folder.
    #>
    param([string]$Path)
    if (-not $Path -or -not $script:Config.TrustedAppDirs) { return $false }
    $tempRoots = @(Get-UniqueDirectory @($env:TEMP, "$env:LOCALAPPDATA\Temp", "$env:SystemRoot\Temp")) | ForEach-Object { $_.TrimEnd('\') + '\' }
    if (@($tempRoots | Where-Object { $Path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { return $false }
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\Programs", $env:APPDATA) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' }
    foreach ($root in $roots) {
        if (-not $Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $rel = $Path.Substring($root.Length)
        foreach ($dir in @($script:Config.TrustedAppDirs)) {
            $d = "$dir".Trim('\').Replace('\\', '\')
            if ($d -and $rel.StartsWith("$d\", [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
    }
    return $false
}

function Test-IsSystemOrProgramPath {
    <# Whether a path is under the Windows or Program Files folders (writable only by administrators). #>
    param([string]$Path)
    if (-not $Path) { return $false }
    $roots = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' }
    return (@($roots | Where-Object { $Path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0)
}

function Test-IsHostInDomains {
    <# Whether a host name equals one of the domains or is a subdomain of it (example.com matches a.example.com, not evilexample.com). #>
    param([string]$HostName, [string[]]$Domains)
    if (-not $HostName) { return $false }
    $h = $HostName.TrimEnd('.').ToLowerInvariant()
    foreach ($d in $Domains) {
        $d = $d.Trim('.').ToLowerInvariant()
        if ($h -eq $d -or $h.EndsWith(".$d")) { return $true }
    }
    return $false
}

function Test-IsTrustedDomain {
    param([string]$Hostname)
    if (-not $Hostname) { return $false }
    if (-not $script:Config.TrustedDomainSuffixes) { return $false }
    foreach ($suffix in $script:Config.TrustedDomainSuffixes) {
        # DNS names are case-insensitive
        if ($Hostname.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Format-ByteSize {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return "{0:N2} GB" -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return "{0:N2} MB" -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return "{0:N2} KB" -f ($Bytes / 1KB) }
    return "$Bytes B"
}

# ── Baseline Functions ───────────────────────────────────────────────────────

# ── Baseline item enumerators (one string per item, compared case-insensitively) ──

function Get-BaselineAdminMember {
    <# SIDs of the local Administrators group members (falls back to the Accounts module's ADSI reader). #>
    $members = @()
    try {
        $members = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop)
    } catch {
        if (Get-Command Get-LocalAdminMember -ErrorAction SilentlyContinue) { $members = @(Get-LocalAdminMember) }
    }
    $members | ForEach-Object { if ("$($_.SID)") { "$($_.SID)" } else { "$($_.Name)" } }
}

function Get-BaselineStartupItem {
    <# Files in the current user's and the all-users Startup folders. #>
    foreach ($dir in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")) {
        if (Test-Path -LiteralPath $dir) {
            Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" } | ForEach-Object { $_.FullName }
        }
    }
}

function Get-BaselineRootCertificate {
    <# Thumbprints in the machine's trusted root store. #>
    try { Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop | ForEach-Object { $_.Thumbprint } } catch { Write-Verbose "Root store not readable: $_" }
}

function Get-BaselineIfeoDebugger {
    <# "target.exe=debugger" for every Image File Execution Options key with a Debugger value. #>
    $ifeo = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    Get-ChildItem $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
        $dbg = (Get-ItemProperty $_.PSPath -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
        if ($dbg) { "$($_.PSChildName)=$dbg" }
    }
}

function Get-BaselineWmiSubscription {
    <# "filter -> consumer" for every WMI event binding in root\subscription. #>
    try {
        Get-CimInstance -Namespace "root\subscription" -ClassName __FilterToConsumerBinding -ErrorAction Stop |
            ForEach-Object { "$($_.Filter.Name) -> $($_.Consumer.Name)" }
    } catch { Write-Verbose "WMI subscriptions not readable: $_" }
}

function Get-BaselineDefenderExclusion {
    <# Defender exclusion lists, or $null when Get-MpPreference fails or only returns the non-admin placeholder. #>
    try { $prefs = Get-MpPreference -ErrorAction Stop } catch { return $null }
    if (-not $prefs) { return $null }
    $raw = @($prefs.ExclusionPath) + @($prefs.ExclusionProcess) + @($prefs.ExclusionExtension)
    if (@($raw | Where-Object { "$_" -match '^N/A:' }).Count -gt 0) { return $null }
    return @{
        Paths      = @(Select-MpExclusion $prefs.ExclusionPath)
        Processes  = @(Select-MpExclusion $prefs.ExclusionProcess)
        Extensions = @(Select-MpExclusion $prefs.ExclusionExtension)
    }
}

function Get-BaselineSnapshot {
    <# The current system state a baseline records; Export-Baseline writes it and Compare-Baseline diffs against it. #>
    return @{
        ListeningPorts = @(
            Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
                @{ Port = $_.LocalPort; Address = $_.LocalAddress; PID = $_.OwningProcess }
            }
        )

        Services = @(
            Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
                @{ Name = $_.Name; DisplayName = $_.DisplayName; Path = $_.PathName; Account = $_.StartName; StartMode = $_.StartMode }
            }
        )

        RunKeys = @(
            Get-RunKeyEntry | ForEach-Object { @{ Key = $_.Key; Name = $_.Name; Value = $_.Value } }
        )
        RunKeyPaths = @($script:RunKeyPaths)

        LocalAccounts = @(
            Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
                @{ Name = $_.Name; Enabled = $_.Enabled; SID = $_.SID.Value }
            }
        )

        ScheduledTasks = @(
            Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne "Disabled" } | ForEach-Object {
                $actions = $_.Actions | ForEach-Object { @{ Execute = $_.Execute; Arguments = $_.Arguments } }
                @{ Name = $_.TaskName; Path = $_.TaskPath; Actions = $actions }
            }
        )

        # $null when Defender's preferences cannot be read, so a baseline never records "no exclusions" it did not see
        DefenderExclusions = Get-BaselineDefenderExclusion

        AdminGroupMembers = @(Get-BaselineAdminMember)
        StartupItems      = @(Get-BaselineStartupItem)
        RootCertificates  = @(Get-BaselineRootCertificate)
        IfeoDebuggers     = @(Get-BaselineIfeoDebugger)
        WmiSubscriptions  = @(Get-BaselineWmiSubscription)
    }
}

function Export-Baseline {
    param(
        [string]$OutputPath,
        [string]$FilePath,
        # Verdict of the scan that created the baseline, stored so later comparisons can show it
        [string]$Verdict = ""
    )

    try {
        if (-not $FilePath) {
            $FilePath = Join-Path $OutputPath "baseline_latest.json"
        }

        $dir = Split-Path $FilePath -Parent
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }

        $baseline = @{
            Timestamp = (Get-Date).ToString("o")
            Verdict   = $Verdict
            Version   = $script:Version
        }
        # Same collection as Compare-Baseline uses, so export and compare cannot drift apart
        $snapshot = Get-BaselineSnapshot
        foreach ($k in $snapshot.Keys) { $baseline[$k] = $snapshot[$k] }

        # Elevated: read-only for the user's own account, so code running as that user cannot edit or delete it
        $userAccess = if (Test-ProcessElevated) { "Read" } else { "Full" }
        Write-OutputFile -Path $FilePath -Content ($baseline | ConvertTo-Json -Depth 5) -UserAccess $userAccess
        Write-Status "Baseline snapshot saved to: $FilePath"
        $baselineSha = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash
        Write-Status "Baseline SHA-256: $baselineSha" -Color Green
        Write-Status "Store this hash (or a copy of the baseline) off this machine, then pass -BaselineHash $baselineSha on later scans." -Color DarkGray
        if ($script:RedactMode) {
            Write-Status "Note: the baseline itself is not redacted. It lists this machine's accounts, services and paths so later scans can compare them; share only the hash." -Color DarkGray
        }
        return $true
    } catch {
        Add-CheckError -Module "Output" -Check "Baseline export" -Reason "$_"
        return $false
    }
}

function Get-TaskActionSignature {
    <# One comparable string for a task's actions (Execute + Arguments of each action). #>
    param($Actions)
    return ((@($Actions) | Where-Object { $_ } | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join " ; ")
}

function Compare-Baseline {
    param(
        [string]$BaselinePath,
        [string]$ExpectedHash = ""
    )

    try {
        # Integrity: anything with write access to the baseline could add its own items to the "known good" list
        $actualHash = (Get-FileHash -Path $BaselinePath -Algorithm SHA256).Hash
        if ($ExpectedHash -and $actualHash -ne $ExpectedHash.Trim().ToUpperInvariant()) {
            Add-Finding -Severity "WARNING" -Category "Baseline" `
                -RuleId "AIH-BASE-HASH-MISMATCH" `
                -Title "Baseline Hash Mismatch" `
                -Description "The baseline file '$BaselinePath' has SHA-256 $actualHash, but -BaselineHash expected $($ExpectedHash.Trim().ToUpperInvariant()). The baseline was changed or replaced after it was created, so it was not used for comparison." `
                -Remediation "Restore the baseline from an off-machine copy, or create a new one on a known-clean system with -CreateBaseline." `
                -Details @{ Path = $BaselinePath; ExpectedHash = $ExpectedHash; ActualHash = $actualHash } `
                -MITRE @("T1565.001")
            return
        }

        $old = $null
        $parseError = $null
        try { $old = Read-JsonFile $BaselinePath } catch { $parseError = $_.Exception.Message }
        $missingKeys = @(if ($old) { @("Timestamp", "Services", "LocalAccounts", "RunKeys") | Where-Object { -not $old.PSObject.Properties[$_] } })
        if (-not $old -or $missingKeys.Count -gt 0) {
            # A baseline that cannot be used must not look like "nothing changed"
            Add-Finding -Severity "WARNING" -Category "Baseline" `
                -RuleId "AIH-BASE-UNREADABLE" -Key "$BaselinePath" `
                -Title "Baseline Could Not Be Used" `
                -Description "The baseline file '$BaselinePath' could not be used for comparison: $(if ($parseError) { "it is not valid JSON ($parseError)" } elseif (-not $old) { 'it is empty' } else { "it lacks $($missingKeys -join ', ')" }). No change detection was done. The file may be truncated, damaged or tampered with." `
                -Remediation "Restore the baseline from an off-machine copy, or create a new one on a known-clean system with -CreateBaseline." `
                -Details @{ Path = $BaselinePath; Error = $parseError; MissingKeys = $missingKeys } `
                -MITRE @("T1565.001")
            return
        }

        $created = ConvertTo-BaselineDate $old.Timestamp
        try {
            $lastWrite = (Get-Item $BaselinePath).LastWriteTime
            if ($lastWrite -gt $created.ToLocalTime().AddMinutes(5)) {
                Add-Finding -Severity "INFO" -Category "Baseline" `
                    -RuleId "AIH-BASE-MODIFIED" `
                    -Title "Baseline Modified After Creation" `
                    -Description "The baseline file '$BaselinePath' was last written on $(Format-Timestamp $lastWrite), after the snapshot it contains was taken ($(Format-Timestamp $created.ToLocalTime())). If you did not edit or copy it, it may have been tampered with." `
                    -Remediation "Verify the baseline with -BaselineHash, or recreate it on a known-clean system with -CreateBaseline." `
                    -Details @{ Path = $BaselinePath; Created = $created; LastWriteTime = $lastWrite; Sha256 = $actualHash } `
                    -MITRE @("T1565.001")
            }
        } catch {
            Write-Verbose "Could not check baseline modification time: $_"
        }

        $baselineWhen = if ($created) { Format-Timestamp $created.ToLocalTime() } else { "$($old.Timestamp)" }
        $baselineAge = ""
        if ($created) {
            $age = (Get-Date) - $created.ToLocalTime()
            if ($age.TotalDays -ge 1) {
                $baselineAge = " ($([math]::Floor($age.TotalDays)) days ago)"
            } else {
                $baselineAge = " ($([math]::Floor($age.TotalHours))h ago)"
            }
        }

        Write-Status "Baseline: $baselineWhen$baselineAge$(if ($old.Verdict) { ", created on a scan rated $($old.Verdict)" })" -Color $(if ($old.Verdict -and $old.Verdict -ne "CLEAN") { "Yellow" } else { "Gray" })

        $current = Get-BaselineSnapshot
        $currentPorts = @($current.ListeningPorts | ForEach-Object { $_.Port }) | Sort-Object -Unique
        $oldPorts = $old.ListeningPorts | ForEach-Object { $_.Port } | Sort-Object -Unique
        $newPorts = $currentPorts | Where-Object { $_ -notin $oldPorts -and $_ -lt 49152 }  # skip ephemeral range
        foreach ($port in $newPorts) {
            Add-Finding -Severity "WARNING" -Category "Baseline" `
                -RuleId "AIH-BASE-NEW-PORT" -Key "$port" `
                -Title "New Listening Port: $port" `
                -Description "Port $port was not listening in the baseline scan from $baselineWhen. This may indicate a newly installed service or backdoor." `
                -Remediation "Investigate what process is listening on this port: Get-NetTCPConnection -LocalPort $port -State Listen" `
                -Details @{ Port = $port; BaselineDate = $old.Timestamp } `
                -MITRE @("T1571")
        }

        $oldSvcNames = $old.Services | ForEach-Object { $_.Name }
        $oldSvcByName = @{}
        foreach ($os in @($old.Services)) { if ($os) { $oldSvcByName["$($os.Name)".ToLowerInvariant()] = $os } }
        foreach ($svc in @($current.Services)) {
            # Per-user service instances (AarSvc_ddff8) are new in every logon session: skip one only when its
            # template service (the name without the suffix) is in the baseline
            if ($svc.Name -match '^(.+)_[0-9a-f]{5,}$' -and $Matches[1] -in $oldSvcNames) { continue }
            $known = $oldSvcByName["$($svc.Name)".ToLowerInvariant()]
            if ($known) {
                $changes = @(foreach ($f in "Path", "Account", "StartMode") { if ($known.PSObject.Properties[$f] -and "$($known.$f)" -ne "$($svc.$f)") { "$f '$($known.$f)' -> '$($svc.$f)'" } })
                if ($changes.Count -gt 0) {
                    Add-Finding -Severity "WARNING" -Category "Baseline" `
                        -RuleId "AIH-BASE-SERVICE-CHANGED" -Key "$($svc.Name)" `
                        -Title "Service Changed: $($svc.Name)" `
                        -Description "Service '$($svc.DisplayName)' ($($svc.Name)) changed since the baseline from $($baselineWhen): $($changes -join '; ')." `
                        -Remediation "Verify the change is legitimate: Get-CimInstance Win32_Service -Filter $(ConvertTo-PSLiteral "Name='$(ConvertTo-WqlString $svc.Name)'") | Format-List *" `
                        -Details @{ Name = $svc.Name; OldPath = $known.Path; NewPath = $svc.Path; OldAccount = $known.Account; NewAccount = $svc.Account; OldStartMode = $known.StartMode; NewStartMode = $svc.StartMode; BaselineDate = $old.Timestamp } `
                        -MITRE @("T1543.003")
                }
            }
            if ($svc.Name -notin $oldSvcNames) {
                Add-Finding -Severity "WARNING" -Category "Baseline" `
                    -RuleId "AIH-BASE-NEW-SERVICE" -Key "$($svc.Name)" `
                    -Title "New Service: $($svc.Name)" `
                    -Description "Service '$($svc.DisplayName)' ($($svc.Name)) was not present in the baseline. Path: '$($svc.Path)'." `
                    -Remediation "Verify this service is legitimate: Get-Service $(ConvertTo-PSLiteral $svc.Name) | Format-List *" `
                    -Details @{ Name = $svc.Name; Path = $svc.Path; Account = $svc.Account; BaselineDate = $old.Timestamp } `
                    -MITRE @("T1543.003")
            }
        }

        $oldAccounts = $old.LocalAccounts | ForEach-Object { $_.Name }
        $oldAccountByName = @{}
        foreach ($oa in @($old.LocalAccounts)) { if ($oa) { $oldAccountByName["$($oa.Name)".ToLowerInvariant()] = $oa } }
        foreach ($acct in @($current.LocalAccounts)) {
            $knownAcct = $oldAccountByName["$($acct.Name)".ToLowerInvariant()]
            if ($knownAcct -and $knownAcct.PSObject.Properties["Enabled"] -and -not $knownAcct.Enabled -and $acct.Enabled) {
                Add-Finding -Severity "CRITICAL" -Category "Baseline" `
                    -RuleId "AIH-BASE-ACCOUNT-ENABLED" -Key "$($acct.Name)" `
                    -Title "Disabled Account Re-Enabled: $($acct.Name)" `
                    -Description "Account '$($acct.Name)' was disabled in the baseline from $baselineWhen and is enabled now. Re-enabling a dormant account is a common way to keep access." `
                    -Remediation "If unexpected, disable it again: Disable-LocalUser -Name $(ConvertTo-PSLiteral $acct.Name)" `
                    -Details @{ Name = $acct.Name; BaselineDate = $old.Timestamp } `
                    -MITRE @("T1078.003")
            }
            if ($acct.Name -notin $oldAccounts) {
                Add-Finding -Severity "CRITICAL" -Category "Baseline" `
                    -RuleId "AIH-BASE-NEW-ACCOUNT" -Key "$($acct.Name)" `
                    -Title "New Local Account: $($acct.Name)" `
                    -Description "Account '$($acct.Name)' did not exist in the baseline from $baselineWhen. Unauthorized account creation is a strong compromise indicator." `
                    -Remediation "If unexpected, disable immediately: Disable-LocalUser -Name $(ConvertTo-PSLiteral $acct.Name)" `
                    -Details @{ Name = $acct.Name; Enabled = $acct.Enabled; BaselineDate = $old.Timestamp } `
                    -MITRE @("T1136.001")
            }
        }

        $oldRunEntries = $old.RunKeys | ForEach-Object { "$($_.Key)\$($_.Name)" }
        $oldRunValues = @{}
        foreach ($or in @($old.RunKeys)) { if ($or) { $oldRunValues["$($or.Key)\$($or.Name)".ToLowerInvariant()] = "$($or.Value)" } }
        # Older baselines did not cover every Run key: compare only the keys this baseline recorded
        $coveredRunKeys = if ($old.PSObject.Properties["RunKeyPaths"]) { @($old.RunKeyPaths) } else { $script:LegacyRunKeyPaths }
        foreach ($run in @($current.RunKeys)) {
            if ($run.Key -notin $coveredRunKeys) { continue }
            $runId = "$($run.Key)\$($run.Name)"
            if ($oldRunValues.ContainsKey($runId.ToLowerInvariant()) -and $oldRunValues[$runId.ToLowerInvariant()] -ne "$($run.Value)") {
                Add-Finding -Severity "WARNING" -Category "Baseline" `
                    -RuleId "AIH-BASE-AUTORUN-CHANGED" -Key "$runId" `
                    -Title "Autorun Entry Changed: $($run.Name)" `
                    -Description "Autorun entry '$($run.Name)' at '$($run.Key)' changed since the baseline from $($baselineWhen). Before: '$($oldRunValues[$runId.ToLowerInvariant()])'. Now: '$($run.Value)'." `
                    -Remediation "If unexpected, remove it: Remove-ItemProperty -Path $(ConvertTo-PSLiteral $run.Key) -Name $(ConvertTo-PSLiteral $run.Name)" `
                    -Details @{ Key = $run.Key; Name = $run.Name; OldValue = $oldRunValues[$runId.ToLowerInvariant()]; NewValue = $run.Value; BaselineDate = $old.Timestamp } `
                    -MITRE @("T1547.001")
            }
            if ("$($run.Key)\$($run.Name)" -notin $oldRunEntries) {
                Add-Finding -Severity "WARNING" -Category "Baseline" `
                    -RuleId "AIH-BASE-NEW-AUTORUN" -Key "$($run.Key)\$($run.Name)" `
                    -Title "New Autorun Entry: $($run.Name)" `
                    -Description "Autorun entry '$($run.Name)' at '$($run.Key)' was not present in the baseline. Value: '$($run.Value)'." `
                    -Remediation "If unexpected, remove: Remove-ItemProperty -Path $(ConvertTo-PSLiteral $run.Key) -Name $(ConvertTo-PSLiteral $run.Name)" `
                    -Details @{ Key = $run.Key; Name = $run.Name; Value = $run.Value; BaselineDate = $old.Timestamp } `
                    -MITRE @("T1547.001")
            }
        }

        # Scheduled tasks (baselines from before this check have no ScheduledTasks key)
        if ($old.PSObject.Properties['ScheduledTasks']) {
            $oldTasks = @{}
            foreach ($t in @($old.ScheduledTasks)) {
                if ($t) { $oldTasks["$($t.Path)$($t.Name)"] = Get-TaskActionSignature $t.Actions }
            }
            foreach ($task in @($current.ScheduledTasks)) {
                $taskKey = "$($task.Path)$($task.Name)"
                $signature = Get-TaskActionSignature $task.Actions
                if (-not $oldTasks.ContainsKey($taskKey)) {
                    Add-Finding -Severity "WARNING" -Category "Baseline" `
                        -RuleId "AIH-BASE-NEW-TASK" -Key "$taskKey" `
                        -Title "New Scheduled Task: $taskKey" `
                        -Description "Scheduled task '$taskKey' was not present in the baseline from $baselineWhen. Actions: '$signature'." `
                        -Remediation "If unexpected, disable it: Disable-ScheduledTask -TaskName $(ConvertTo-PSLiteral $task.Name) -TaskPath $(ConvertTo-PSLiteral $task.Path)" `
                        -Details @{ TaskName = $task.Name; TaskPath = $task.Path; Actions = $signature; BaselineDate = $old.Timestamp } `
                        -MITRE @("T1053.005")
                } elseif ($oldTasks[$taskKey] -ne $signature) {
                    Add-Finding -Severity "WARNING" -Category "Baseline" `
                        -RuleId "AIH-BASE-TASK-ACTION-CHANGED" -Key "$taskKey" `
                        -Title "Scheduled Task Action Changed: $taskKey" `
                        -Description "The actions of scheduled task '$taskKey' changed since the baseline from $baselineWhen. Before: '$($oldTasks[$taskKey])'. Now: '$signature'." `
                        -Remediation "Verify the new action is legitimate. If not, disable the task: Disable-ScheduledTask -TaskName $(ConvertTo-PSLiteral $task.Name) -TaskPath $(ConvertTo-PSLiteral $task.Path)" `
                        -Details @{ TaskName = $task.Name; TaskPath = $task.Path; OldActions = $oldTasks[$taskKey]; NewActions = $signature; BaselineDate = $old.Timestamp } `
                        -MITRE @("T1053.005")
                }
            }
        }

        # Defender exclusions (skipped for older baselines without the key)
        if ($old.PSObject.Properties['DefenderExclusions'] -and $old.DefenderExclusions) {
            $prefs = $current.DefenderExclusions
            if (-not $prefs) {
                Add-CheckError -Module "Baseline" -Check "Defender exclusions (baseline)" -Reason "Defender preferences could not be read, so new exclusions cannot be detected"
            } else {
                $exclusionTypes = @(
                    @{ Type = "Path";      Old = $old.DefenderExclusions.Paths;      Current = $prefs.Paths;      Param = "ExclusionPath" }
                    @{ Type = "Process";   Old = $old.DefenderExclusions.Processes;  Current = $prefs.Processes;  Param = "ExclusionProcess" }
                    @{ Type = "Extension"; Old = $old.DefenderExclusions.Extensions; Current = $prefs.Extensions; Param = "ExclusionExtension" }
                )
                foreach ($et in $exclusionTypes) {
                    $oldValues = @(Select-MpExclusion $et.Old)
                    foreach ($value in @(Select-MpExclusion $et.Current)) {
                        if ($value -notin $oldValues) {
                            Add-Finding -Severity "WARNING" -Category "Baseline" `
                                -RuleId "AIH-BASE-NEW-EXCLUSION" -Key "$($et.Type)|$value" `
                                -Title "New Defender Exclusion ($($et.Type)): $value" `
                                -Description "Defender exclusion '$value' ($($et.Type)) was not present in the baseline from $baselineWhen. Attackers add exclusions to hide malware from scanning." `
                                -Remediation "If you didn't add it, remove it: Remove-MpPreference -$($et.Param) $(ConvertTo-PSLiteral $value)" `
                                -Details @{ ExclusionType = $et.Type; Value = $value; BaselineDate = $old.Timestamp } `
                                -MITRE @("T1562.001")
                        }
                    }
                }
            }
        }

        # Items added to the baseline later: compared only when the baseline has them, so older baselines keep working
        $extraSets = @(
            @{ Prop = "AdminGroupMembers"; RuleId = "AIH-BASE-NEW-ADMIN"; Severity = "CRITICAL"; MITRE = "T1098"
               Title = "New Administrators Member: {0}"; What = "Account '{0}' was added to the local Administrators group after the baseline"; Fix = "If unexpected, remove it: Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member {0}" }
            @{ Prop = "StartupItems"; RuleId = "AIH-BASE-NEW-STARTUP-ITEM"; Severity = "WARNING"; MITRE = "T1547.001"
               Title = "New Startup Folder Item: {0}"; What = "'{0}' was added to a Startup folder after the baseline"; Fix = "If unexpected, delete the file: Remove-Item -LiteralPath {0}" }
            @{ Prop = "RootCertificates"; RuleId = "AIH-BASE-NEW-ROOT-CERT"; Severity = "WARNING"; MITRE = "T1553.004"
               Title = "New Trusted Root Certificate: {0}"; What = "Root certificate {0} was added to the machine's trusted root store after the baseline (Windows also adds public roots automatically when it first meets them; check the issuer)"; Fix = "Inspect it: Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq {0} | Format-List *" }
            @{ Prop = "IfeoDebuggers"; RuleId = "AIH-BASE-NEW-IFEO-DEBUGGER"; Severity = "CRITICAL"; MITRE = "T1546.012"
               Title = "New IFEO Debugger: {0}"; What = "An Image File Execution Options debugger was set after the baseline: {0}"; Fix = "Review HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" }
            @{ Prop = "WmiSubscriptions"; RuleId = "AIH-BASE-NEW-WMI-SUBSCRIPTION"; Severity = "WARNING"; MITRE = "T1546.003"
               Title = "New WMI Event Subscription: {0}"; What = "WMI filter-to-consumer binding {0} was created after the baseline"; Fix = "Review it: Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding" }
        )
        foreach ($set in $extraSets) {
            if (-not $old.PSObject.Properties[$set.Prop]) { continue }
            $known = @($old.($set.Prop) | ForEach-Object { "$_".ToLowerInvariant() })
            foreach ($item in @($current.($set.Prop))) {
                if ("$item".ToLowerInvariant() -in $known) { continue }
                switch ($set.RuleId) {
                    "AIH-BASE-NEW-ADMIN" { Add-Finding -Severity "CRITICAL" -Category "Baseline" -RuleId "AIH-BASE-NEW-ADMIN" -Key "$item" -Title ($set.Title -f $item) -Description (($set.What -f $item) + " from $baselineWhen.") -Remediation ($set.Fix -f (ConvertTo-PSLiteral $item)) -MITRE @($set.MITRE) }
                    "AIH-BASE-NEW-STARTUP-ITEM" { Add-Finding -Severity "WARNING" -Category "Baseline" -RuleId "AIH-BASE-NEW-STARTUP-ITEM" -Key "$item" -Title ($set.Title -f (Split-Path "$item" -Leaf)) -Description (($set.What -f $item) + " from $baselineWhen.") -Remediation ($set.Fix -f (ConvertTo-PSLiteral $item)) -MITRE @($set.MITRE) }
                    "AIH-BASE-NEW-ROOT-CERT" { Add-Finding -Severity "WARNING" -Category "Baseline" -RuleId "AIH-BASE-NEW-ROOT-CERT" -Key "$item" -Title ($set.Title -f $item) -Description (($set.What -f $item) + " from $baselineWhen.") -Remediation ($set.Fix -f (ConvertTo-PSLiteral $item)) -MITRE @($set.MITRE) }
                    "AIH-BASE-NEW-IFEO-DEBUGGER" { Add-Finding -Severity "CRITICAL" -Category "Baseline" -RuleId "AIH-BASE-NEW-IFEO-DEBUGGER" -Key "$item" -Title ($set.Title -f $item) -Description (($set.What -f $item) + " (baseline from $baselineWhen).") -Remediation ($set.Fix -f (ConvertTo-PSLiteral $item)) -MITRE @($set.MITRE) }
                    "AIH-BASE-NEW-WMI-SUBSCRIPTION" { Add-Finding -Severity "WARNING" -Category "Baseline" -RuleId "AIH-BASE-NEW-WMI-SUBSCRIPTION" -Key "$item" -Title ($set.Title -f $item) -Description (($set.What -f $item) + " from $baselineWhen.") -Remediation ($set.Fix -f (ConvertTo-PSLiteral $item)) -MITRE @($set.MITRE) }
                }
            }
        }

        Write-Status "Baseline comparison complete."
    } catch {
        Add-CheckError -Module "Baseline" -Check "Baseline comparison" -Reason "$_"
    }
}
