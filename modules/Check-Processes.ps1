<# MODULE
Name: Processes
Description: Process & Service Analysis
Category: Security
Author: Am I Hacked Project
#>

function Get-ParentProcess {
    <#
        The parent of a process from a PID lookup, or $null. When the real parent has exited, Windows can reuse
        its PID for an unrelated process; a "parent" that started after the child is such a reuse, not the parent.
    #>
    param($Process, [hashtable]$Lookup)
    $parent = $Lookup[$Process.ParentProcessId]
    if (-not $parent -or $parent.ProcessId -eq $Process.ProcessId) { return $null }
    if ($parent.CreationDate -and $Process.CreationDate -and $parent.CreationDate -gt $Process.CreationDate) { return $null }
    return $parent
}

function Invoke-ProcessesChecks {
    $processes = @()
    try {
        $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    } catch {
        Add-CheckError -Module "Processes" -Check "Process inventory" -Reason "$_"
    }
    $whitelist = @()
    if ($script:Config.ProcessWhitelist) {
        $whitelist = $script:Config.ProcessWhitelist | ForEach-Object { $_.ToLowerInvariant() }
    }

    $serviceWhitelist = @()
    if ($script:Config.ServiceWhitelist) {
        $serviceWhitelist = $script:Config.ServiceWhitelist | ForEach-Object { $_.ToLowerInvariant() }
    }

    $processCount = 0
    $flaggedCount = 0

    # ── 1. Unsigned / Suspicious Processes ────────────────────────────────
    try {
        Write-Status "Checking signatures... ($($processes.Count) processes)"

        $seenProcessPaths = @{}
        $flaggedPathKeys = @{}

        foreach ($proc in $processes) {
            $processCount++
            $procName = ($proc.Name -replace '\.exe$', '').ToLowerInvariant()
            $procPath = $proc.ExecutablePath

            if (-not $procPath) { continue }
            # A whitelisted name only counts where that program lives: a copy named svchost.exe elsewhere is checked
            if ($whitelist -contains $procName -and (Test-IsSystemOrProgramPath $procPath)) { continue }
            if ($procPath -match "^$([regex]::Escape($env:ProgramFiles))\\WindowsApps\\") { continue }
            if (Test-IsInTrustedAppDir $procPath) { continue }

            $pathKey = "$($proc.Name)|$procPath"
            if ($seenProcessPaths.ContainsKey($pathKey)) {
                $seenProcessPaths[$pathKey]++
                continue
            }
            $seenProcessPaths[$pathKey] = 1

            $sig = Get-FileSignature -FilePath $procPath
            if ($sig -and $sig.Status -ne "Valid" -and -not (Test-SignatureUnknown $sig)) {
                $flaggedCount++
                $flaggedPathKeys[$pathKey] = $true
                $versionInfo = Get-FileVersionInfo -FilePath $procPath

                if ($versionInfo -and (Test-IsTrustedCompany $versionInfo.CompanyName)) {
                    $severity = "CRITICAL"
                } elseif (-not $versionInfo -or (-not $versionInfo.CompanyName -and -not $versionInfo.OriginalFilename)) {
                    $severity = "CRITICAL"
                } else {
                    $severity = "WARNING"
                }

                Add-Finding -Severity $severity -Category "Process" `
                    -RuleId "AIH-PROC-UNSIGNED" -Key "$procPath" `
                    -Title "Unsigned/Invalid Process: $($proc.Name)" `
                    -Description "Process '$($proc.Name)' (PID: $($proc.ProcessId)) is running from '$procPath' but its digital signature is: $($sig.Status).$(if ($versionInfo -and $versionInfo.CompanyName) { " Company: $($versionInfo.CompanyName)." })$(if ($severity -eq 'CRITICAL' -and $versionInfo -and (Test-IsTrustedCompany $versionInfo.CompanyName)) { ' UNSIGNED but claims trusted company — possible impersonation.' })" `
                    -Remediation "Investigate this process. Check if it's legitimate software that isn't signed, or potentially malicious. Use 'Get-Process -Id $($proc.ProcessId) | Format-List *' for details." `
                    -Target @{ ProcessId = [int]$proc.ProcessId; Path = "$procPath" } `
                    -Details @{
                        PID = $proc.ProcessId
                        Path = $procPath
                        CommandLine = Protect-CommandLine $proc.CommandLine
                        SignatureStatus = $sig.Status
                        Signer = $sig.SignerCertificate.Subject
                        VersionInfo = $versionInfo
                    } `
                    -MITRE @("T1036.001")
            }
        }

        # Duplicate processes of a flagged path count as unsigned too; signed duplicates do not
        foreach ($pathKey in $flaggedPathKeys.Keys) {
            $count = $seenProcessPaths[$pathKey]
            if ($count -gt 1) {
                $flaggedCount += ($count - 1)
            }
        }

        Write-Status "Scanned $processCount processes, $flaggedCount unsigned."
    } catch {
        Add-CheckError -Module "Processes" -Check "Unsigned / Suspicious Processes" -Reason "$_"
    }

    # ── 2. Suspicious Parent-Child Relationships ─────────────────────────
    try {
        Write-Status "Analyzing parent-child process relationships..."

        $suspiciousPairs = $script:Config.SuspiciousParentChild
        if (-not $suspiciousPairs) { $suspiciousPairs = @() }

        $pidLookup = @{}
        foreach ($p in $processes) {
            $pidLookup[$p.ProcessId] = $p
        }

        foreach ($proc in $processes) {
            $childName = $proc.Name.ToLowerInvariant()
            $parentPid = $proc.ParentProcessId
            $parentProc = Get-ParentProcess -Process $proc -Lookup $pidLookup

            if (-not $parentProc) { continue }
            $parentName = $parentProc.Name.ToLowerInvariant()

            foreach ($pair in $suspiciousPairs) {
                if ($parentName -eq $pair.Parent.ToLowerInvariant() -and $childName -eq $pair.Child.ToLowerInvariant()) {
                    Add-Finding -Severity "CRITICAL" -Category "Process" `
                        -RuleId "AIH-PROC-SUSPICIOUS-CHAIN" -Key "$($parentProc.Name)|$($proc.Name)" `
                        -Title "Suspicious Process Chain: $($parentProc.Name) → $($proc.Name)" `
                        -Description "Detected '$($parentProc.Name)' (PID: $parentPid) spawning '$($proc.Name)' (PID: $($proc.ProcessId)). This is a common technique used by macro-based malware and document exploits." `
                        -Remediation "This is a strong indicator of compromise. Immediately investigate: 1) Check if you opened a suspicious document, 2) Kill the child process, 3) Run a full antivirus scan, 4) Check for persistence mechanisms." `
                        -Target @{ ProcessId = [int]$proc.ProcessId; Path = "$($proc.ExecutablePath)" } `
                        -Details @{
                            ParentName = $parentProc.Name
                            ParentPID = $parentPid
                            ParentPath = $parentProc.ExecutablePath
                            ChildName = $proc.Name
                            ChildPID = $proc.ProcessId
                            ChildPath = $proc.ExecutablePath
                            ChildCommandLine = Protect-CommandLine $proc.CommandLine
                        } `
                        -MITRE @("T1059.001","T1204.002")
                }
            }
        }
    } catch {
        Add-CheckError -Module "Processes" -Check "Suspicious Parent-Child Relationships" -Reason "$_"
    }

    # ── 3. Processes Running from Temp Directories ───────────────────────
    try {
        Write-Status "Checking for executables running from temp directories..."

        $tempPaths = @(
            $env:TEMP,
            $env:TMP,
            "$env:LOCALAPPDATA\Temp",
            "$env:USERPROFILE\AppData\Local\Temp",
            "$env:SystemRoot\Temp"
        ) + @(Get-UserFolder Downloads) | Where-Object { $_ } | Sort-Object -Unique

        foreach ($proc in $processes) {
            if (-not $proc.ExecutablePath) { continue }
            $path = $proc.ExecutablePath.ToLowerInvariant()

            foreach ($tempDir in $tempPaths) {
                if ($path.StartsWith($tempDir.ToLowerInvariant())) {
                    $sig = Get-FileSignature -FilePath $proc.ExecutablePath
                    $versionInfo = Get-FileVersionInfo -FilePath $proc.ExecutablePath

                    if (Test-IsTrustedSigner -Signature $sig) {
                        $severity = "INFO"
                        $title = "Trusted Signed Process in Temp: $($proc.Name)"
                    } elseif ($versionInfo -and (Test-IsTrustedCompany $versionInfo.CompanyName) -and -not ($sig -and $sig.Status -eq "Valid")) {
                        # Version info is written by whoever built the file: an unsigned file claiming a trusted vendor is suspicious, not trusted
                        $severity = "CRITICAL"
                        $title = "UNSIGNED Process in Temp Claiming a Trusted Company: $($proc.Name)"
                    } elseif ((-not $sig -or $sig.Status -ne "Valid") -and -not (Test-SignatureUnknown $sig)) {
                        $severity = "CRITICAL"
                        $title = "UNSIGNED Process in Temp: $($proc.Name)"
                    } else {
                        $severity = "WARNING"
                        $title = "Process Running from Temp: $($proc.Name)"
                    }

                    Add-Finding -Severity $severity -Category "Process" `
                        -RuleId "AIH-PROC-RUNNING-FROM-TEMP" -Key "$($proc.ExecutablePath)" `
                        -Title $title `
                        -Description "Process '$($proc.Name)' (PID: $($proc.ProcessId)) is executing from a temporary directory: '$($proc.ExecutablePath)'.$(if ($versionInfo -and $versionInfo.CompanyName) { " Company: $($versionInfo.CompanyName)." } else { " Legitimate software rarely runs from temp folders." })" `
                        -Remediation "Investigate this executable. Check its hash on VirusTotal. If you didn't intentionally run it, terminate the process and delete the file." `
                        -Target @{ ProcessId = [int]$proc.ProcessId; Path = "$($proc.ExecutablePath)" } `
                        -Details @{
                            PID = $proc.ProcessId
                            Path = $proc.ExecutablePath
                            CommandLine = Protect-CommandLine $proc.CommandLine
                            TempDir = $tempDir
                            SignatureStatus = if ($sig) { $sig.Status } else { "Unknown" }
                            VersionInfo = $versionInfo
                        } `
                        -MITRE @("T1204.002")
                    break
                }
            }
        }
    } catch {
        Add-CheckError -Module "Processes" -Check "Processes Running from Temp Directories" -Reason "$_"
    }

    # ── 4. Service Analysis ──────────────────────────────────────────────
    try {
        Write-Status "Analyzing Windows services..."

        $services = @()
        try {
            $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        } catch {
            Add-CheckError -Module "Processes" -Check "Service inventory" -Reason "$_"
        }

        foreach ($svc in $services) {
            $svcPath = $svc.PathName
            if (-not $svcPath) { continue }
            if ($serviceWhitelist -contains $svc.Name.ToLowerInvariant()) { continue }

            if ($svcPath -match "\\Temp\\" -or $svcPath -match "\\AppData\\" -or $svcPath -match "\\Users\\[^\\]+\\Desktop\\") {
                Add-Finding -Severity "CRITICAL" -Category "Process" `
                    -RuleId "AIH-PROC-SERVICE-USER-DIR" -Key "$($svc.Name)" `
                    -Title "Service Running from User Directory: $($svc.Name)" `
                    -Description "Service '$($svc.DisplayName)' ($($svc.Name)) binary is located in a user directory: '$svcPath'. Legitimate services are typically installed in Program Files or System32." `
                    -Remediation "Investigate this service immediately. Malware often installs itself as a service in user-writable directories for persistence." `
                    -Details @{
                        ServiceName = $svc.Name
                        DisplayName = $svc.DisplayName
                        Path = $svcPath
                        StartMode = $svc.StartMode
                        State = $svc.State
                        Account = $svc.StartName
                    } `
                    -MITRE @("T1543.003")
            }

            if (Test-UnquotedServicePath $svcPath) {
                Add-Finding -Severity "WARNING" -Category "Process" `
                    -RuleId "AIH-PROC-UNQUOTED-SERVICE-PATH" -Key "$($svc.Name)" `
                    -Title "Unquoted Service Path: $($svc.Name)" `
                    -Description "Service '$($svc.DisplayName)' has an unquoted path with spaces: '$svcPath'. This is a known privilege escalation vulnerability (unquoted service path)." `
                    -Remediation "Fix the service path by adding quotes. This is a vulnerability that allows attackers to hijack the service by placing a malicious executable in a parent directory." `
                    -Details @{
                        ServiceName = $svc.Name
                        Path = $svcPath
                        StartMode = $svc.StartMode
                    } `
                    -MITRE @("T1574.009")
            }

            if ($svc.StartName -match "LocalSystem" -and $svcPath -notmatch "\\Windows\\" -and $svcPath -notmatch "\\Program Files") {
                Add-Finding -Severity "INFO" -Category "Process" `
                    -RuleId "AIH-PROC-SYSTEM-SERVICE-PATH" -Key "$($svc.Name)" `
                    -Title "SYSTEM Service Outside Standard Dirs: $($svc.Name)" `
                    -Description "Service '$($svc.DisplayName)' runs as SYSTEM but its binary is outside standard directories: '$svcPath'." `
                    -Remediation "Verify this service is legitimate. Third-party services running as SYSTEM should be audited." `
                    -Details @{
                        ServiceName = $svc.Name
                        Path = $svcPath
                        Account = $svc.StartName
                    } `
                    -MITRE @("T1543.003")
            }
        }
    } catch {
        Add-CheckError -Module "Processes" -Check "Service Analysis" -Reason "$_"
    }

    # ── 5. Known-Suspicious Process Names ────────────────────────────────
    try {
        Write-Status "Checking for known-suspicious process names..."

        $suspiciousNames = @(
            "mimikatz", "lazagne", "procdump", "psexec",
            "cobaltstrike", "beacon", "meterpreter", "nc", "ncat",
            "rubeus", "seatbelt", "sharphound", "bloodhound",
            "certutil"
        )

        foreach ($proc in $processes) {
            $name = ($proc.Name -replace '\.exe$', '').ToLowerInvariant()
            if ($suspiciousNames -contains $name) {
                Add-Finding -Severity "CRITICAL" -Category "Process" `
                    -RuleId "AIH-PROC-ATTACK-TOOL" -Key "$($proc.Name)" `
                    -Title "Known Attack Tool Detected: $($proc.Name)" `
                    -Description "Process '$($proc.Name)' (PID: $($proc.ProcessId)) matches a known offensive security/hacking tool. Path: '$($proc.ExecutablePath)'." `
                    -Remediation "Unless you are actively performing authorized security testing, this is a strong indicator of compromise. Terminate the process, preserve the binary for analysis, and investigate how it was deployed." `
                    -Target @{ ProcessId = [int]$proc.ProcessId; Path = "$($proc.ExecutablePath)" } `
                    -Details @{
                        PID = $proc.ProcessId
                        Path = $proc.ExecutablePath
                        CommandLine = Protect-CommandLine $proc.CommandLine
                    } `
                    -MITRE @("T1588.002")
            }
        }
    } catch {
        Add-CheckError -Module "Processes" -Check "Known-Suspicious Process Names" -Reason "$_"
    }

}

# ── Helpers used only by this module ──────────────────────────────────────────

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
