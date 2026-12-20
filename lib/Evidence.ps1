<#
.SYNOPSIS
    Light evidence: facts about the file, process, service, task, registry value, account or listener behind a finding.
.DESCRIPTION
    Each Get-*Evidence function returns an ordered hashtable of read-only facts. Invoke-EvidencePass runs them
    after all modules have finished, for WARNING and CRITICAL findings whose rule has an evidence kind (see
    lib/Response.ps1) and a real target in $script:FindingTargets. Results are cached per object for the run,
    redacted before they are stored, and bounded by a time budget. A failure on one item is recorded in that
    finding's Evidence (Error), never as a check error.
#>

function ConvertTo-IsoTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    try { return ([datetime]$Value).ToUniversalTime().ToString("o") } catch { return "$Value" }
}

function Get-CommandExecutablePath {
    <# The executable named by a command line (quoted, or up to the first extension), environment variables expanded; $null when none. #>
    param([string]$CommandLine)
    if (-not $CommandLine) { return $null }
    $text = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($text -match '^"([^"]+)"') { return $Matches[1] }
    if ($text -match '^(.*?\.(?:exe|dll|bat|cmd|com|ps1|vbs|js|scr|msi))(?:\s|$)') { return $Matches[1] }
    if ($text -match '^([A-Za-z]:\\\S+)') { return $Matches[1] }
    return $null
}

function Get-FileEvidence {
    param([Parameter(Mandatory)][string]$Path)
    $evidence = [ordered]@{
        Path = $Path; Sha256 = $null; Size = $null; Created = $null; Modified = $null
        Owner = $null; Signature = $null; Signer = $null; DownloadedFrom = $null; ReferrerUrl = $null
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or $item.PSIsContainer) {
        $evidence['Error'] = "File not found"
        return $evidence
    }
    $evidence.Size = [int64]$item.Length
    $evidence.Created = ConvertTo-IsoTime $item.CreationTimeUtc
    $evidence.Modified = ConvertTo-IsoTime $item.LastWriteTimeUtc
    try { $evidence.Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $evidence.Sha256 = $null }
    try { $evidence.Owner = (Get-Acl -LiteralPath $Path -ErrorAction Stop).Owner } catch { $evidence.Owner = $null }
    try {
        $sig = Get-FileSignature -FilePath $Path
        if ($sig) {
            $evidence.Signature = "$($sig.Status)"
            if ($sig.SignerCertificate) { $evidence.Signer = $sig.SignerCertificate.Subject }
        }
    } catch { $evidence.Signature = $null }
    try {
        $zone = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
        foreach ($line in $zone) {
            if ("$line" -match '^\s*HostUrl\s*=\s*(.+?)\s*$') { $evidence.DownloadedFrom = $Matches[1] }
            elseif ("$line" -match '^\s*ReferrerUrl\s*=\s*(.+?)\s*$') { $evidence.ReferrerUrl = $Matches[1] }
        }
    } catch { Write-Verbose "No Zone.Identifier stream for '$Path': $_" }
    return $evidence
}

function Get-ProcessEvidence {
    param([Parameter(Mandatory)][int]$ProcessId, [string]$ExpectedPath)
    $timeout = if ($script:Config -and $script:Config.CimTimeoutSeconds) { [int]$script:Config.CimTimeoutSeconds } else { 60 }
    $proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $ProcessId" -OperationTimeoutSec $timeout -ErrorAction Stop
    if (-not $proc) { return [ordered]@{ ProcessId = $ProcessId; Error = "Process no longer running" } }
    # The pass runs after the modules: a reused PID must not give a different process's evidence
    if ($ExpectedPath -and -not [string]::Equals("$($proc.ExecutablePath)", $ExpectedPath, [StringComparison]::OrdinalIgnoreCase)) {
        return [ordered]@{ ProcessId = $ProcessId; Error = "Process no longer running (PID reused)" }
    }
    $parent = $null
    if ($proc.ParentProcessId) {
        $parent = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($proc.ParentProcessId)" -OperationTimeoutSec $timeout -ErrorAction SilentlyContinue
    }
    $user = $null
    try {
        $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
        if ($owner -and $owner.User) { $user = if ($owner.Domain) { "$($owner.Domain)\$($owner.User)" } else { "$($owner.User)" } }
    } catch { $user = $null }
    $file = $null
    if ($proc.ExecutablePath) { $file = Get-CachedEvidence -Key ("file:" + $proc.ExecutablePath.ToLowerInvariant()) -Collect { Get-FileEvidence -Path $proc.ExecutablePath } }
    return [ordered]@{
        ProcessId       = [int]$proc.ProcessId
        ParentProcessId = [int]$proc.ParentProcessId
        ParentName      = if ($parent) { $parent.Name } else { $null }
        Name            = $proc.Name
        StartTime       = ConvertTo-IsoTime $proc.CreationDate
        User            = $user
        CommandLine     = Protect-CommandLine $proc.CommandLine
        File            = $file
    }
}

function Get-ServiceEvidence {
    param([Parameter(Mandatory)][string]$Name)
    $timeout = if ($script:Config -and $script:Config.CimTimeoutSeconds) { [int]$script:Config.CimTimeoutSeconds } else { 60 }
    $filter = "Name = '" + (ConvertTo-WqlString $Name) + "'"
    $svc = Get-CimInstance -ClassName Win32_Service -Filter $filter -OperationTimeoutSec $timeout -ErrorAction Stop
    if (-not $svc) { return [ordered]@{ Name = $Name; Error = "Service not found" } }
    $exe = Get-CommandExecutablePath $svc.PathName
    $file = $null
    if ($exe) { $file = Get-CachedEvidence -Key ("file:" + $exe.ToLowerInvariant()) -Collect { Get-FileEvidence -Path $exe } }
    return [ordered]@{
        Name        = $svc.Name
        DisplayName = $svc.DisplayName
        BinaryPath  = $svc.PathName
        Account     = $svc.StartName
        StartMode   = $svc.StartMode
        State       = $svc.State
        File        = $file
    }
}

function Get-TaskEvidence {
    param([Parameter(Mandatory)][string]$TaskPath, [Parameter(Mandatory)][string]$TaskName)
    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop
    if (-not $task) { return [ordered]@{ TaskPath = $TaskPath; TaskName = $TaskName; Error = "Task not found" } }
    $info = $null
    try { $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop } catch { $info = $null }
    $actions = @(foreach ($action in @($task.Actions)) {
        $exe = if ($action.Execute) { Get-CommandExecutablePath ([string]$action.Execute) } else { $null }
        if (-not $exe -and $action.Execute) { $exe = [Environment]::ExpandEnvironmentVariables([string]$action.Execute).Trim('"') }
        $file = $null
        if ($exe -and ($exe -match '^[A-Za-z]:\\')) { $file = Get-CachedEvidence -Key ("file:" + $exe.ToLowerInvariant()) -Collect { Get-FileEvidence -Path $exe } }
        [ordered]@{ Execute = $action.Execute; Arguments = Protect-CommandLine $action.Arguments; File = $file }
    })
    return [ordered]@{
        TaskPath         = $TaskPath
        TaskName         = $TaskName
        Author           = $task.Author
        RegistrationDate = ConvertTo-IsoTime $task.Date
        RunAs            = $task.Principal.UserId
        LastRunTime      = if ($info) { ConvertTo-IsoTime $info.LastRunTime } else { $null }
        NextRunTime      = if ($info) { ConvertTo-IsoTime $info.NextRunTime } else { $null }
        Actions          = $actions
    }
}

function Get-RegistryEvidence {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    $key = Get-Item -LiteralPath $Path -ErrorAction Stop
    $value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    # RegistryKey exposes no last-write time without P/Invoke; reported as null rather than guessed
    $lastWrite = $null
    $data = if ($value -is [array]) { @($value | ForEach-Object { "$_" }) } else { $value }
    $exe = if ($null -ne $value -and $value -isnot [array]) { Get-CommandExecutablePath ([string]$value) } else { $null }
    $file = $null
    if ($exe) { $file = Get-CachedEvidence -Key ("file:" + $exe.ToLowerInvariant()) -Collect { Get-FileEvidence -Path $exe } }
    return [ordered]@{
        Key           = $Path
        Value         = $Name
        Data          = $data
        KeyLastWrite  = $lastWrite
        File          = $file
    }
}

function Get-AccountEvidence {
    param([Parameter(Mandatory)][string]$Sid)
    $account = Get-LocalUser -SID $Sid -ErrorAction Stop
    $groups = @()
    try {
        $groups = @(Get-LocalGroup -ErrorAction Stop | Where-Object {
            @(Get-LocalGroupMember -Group $_.Name -ErrorAction SilentlyContinue | Where-Object { "$($_.SID)" -eq $Sid }).Count -gt 0
        } | ForEach-Object { $_.Name })
    } catch { $groups = @() }
    return [ordered]@{
        Sid        = "$($account.SID)"
        Name       = $account.Name
        Created    = $null
        LastLogon  = ConvertTo-IsoTime $account.LastLogon
        Enabled    = [bool]$account.Enabled
        Groups     = $groups
    }
}

function Get-ListenerEvidence {
    param([int]$Port = 0, [int]$ProcessId = 0)
    $result = [ordered]@{ Port = $Port; ProcessId = $ProcessId; Process = $null }
    if ($ProcessId -gt 0) {
        $result.Process = Get-CachedEvidence -Key "process:$ProcessId" -Collect { Get-ProcessEvidence -ProcessId $ProcessId }
    }
    return $result
}

# ── Pass ─────────────────────────────────────────────────────────────────────

function Get-CachedEvidence {
    <# Runs -Collect once per -Key for the scan; the cached value (also an Error entry) is returned to later callers. #>
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][scriptblock]$Collect)
    if ($null -eq $script:EvidenceCache) { $script:EvidenceCache = @{} }
    if ($script:EvidenceCache.ContainsKey($Key)) { return $script:EvidenceCache[$Key] }
    $value = $null
    try { $value = & $Collect } catch { $value = [ordered]@{ Error = "$($_.Exception.Message)" } }
    $script:EvidenceCache[$Key] = $value
    return $value
}

function ConvertTo-EvidenceObject {
    <# Ordered hashtables become PSCustomObjects (recursively) so redaction, JSON and the report treat them as objects. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $o = [ordered]@{}
        foreach ($k in $Value.Keys) { $o["$k"] = ConvertTo-EvidenceObject $Value[$k] }
        return [PSCustomObject]$o
    }
    if ($Value -is [string] -or $Value.PSObject.BaseObject -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) { return ,@(foreach ($v in $Value) { ConvertTo-EvidenceObject $v }) }
    return $Value
}

function Get-EvidenceRequest {
    <# The cache key and arguments for one finding's target, or $null when the target lacks what the evidence kind needs. #>
    param([string]$Kind, $Target)
    $t = $Target
    switch ($Kind) {
        'file' {
            if (-not $t.Path) { return $null }
            $p = [string]$t.Path
            return @{ Key = "file:" + $p.ToLowerInvariant(); Params = @{ Path = $p } }
        }
        'process' {
            if (-not $t.ProcessId) { return $null }
            $procId = [int]$t.ProcessId
            $procPath = if ($t.Path) { [string]$t.Path } else { "" }
            return @{ Key = "process:${procId}:" + $procPath.ToLowerInvariant(); Params = @{ ProcessId = $procId; ExpectedPath = $procPath } }
        }
        'service' {
            if (-not $t.Name) { return $null }
            $n = [string]$t.Name
            return @{ Key = "service:" + $n.ToLowerInvariant(); Params = @{ Name = $n } }
        }
        'task' {
            if (-not $t.TaskName) { return $null }
            $tp = [string]$t.TaskPath; $tn = [string]$t.TaskName
            return @{ Key = "task:" + ($tp + $tn).ToLowerInvariant(); Params = @{ TaskPath = $tp; TaskName = $tn } }
        }
        'registry' {
            if (-not $t.Path -or $null -eq $t.Name) { return $null }
            $rp = [string]$t.Path; $rn = [string]$t.Name
            return @{ Key = "registry:" + ($rp + "|" + $rn).ToLowerInvariant(); Params = @{ Path = $rp; Name = $rn } }
        }
        'account' {
            if (-not $t.Sid) { return $null }
            $sid = [string]$t.Sid
            return @{ Key = "account:$sid"; Params = @{ Sid = $sid } }
        }
        'listener' {
            if (-not $t.ProcessId -and -not $t.Port) { return $null }
            $port = if ($t.Port) { [int]$t.Port } else { 0 }
            $lpid = if ($t.ProcessId) { [int]$t.ProcessId } else { 0 }
            return @{ Key = "listener:${port}:$lpid"; Params = @{ Port = $port; ProcessId = $lpid } }
        }
    }
    return $null
}

function Get-EvidenceValue {
    <# Dispatches a request from Get-EvidenceRequest to its collector. Plain function calls, no closures: a closure's module cannot see script-scope functions when the caller runs the script by path. #>
    param([string]$Kind, [hashtable]$Params)
    switch ($Kind) {
        'file'     { return Get-FileEvidence -Path $Params.Path }
        'process'  { return Get-ProcessEvidence -ProcessId $Params.ProcessId -ExpectedPath $Params.ExpectedPath }
        'service'  { return Get-ServiceEvidence -Name $Params.Name }
        'task'     { return Get-TaskEvidence -TaskPath $Params.TaskPath -TaskName $Params.TaskName }
        'registry' { return Get-RegistryEvidence -Path $Params.Path -Name $Params.Name }
        'account'  { return Get-AccountEvidence -Sid $Params.Sid }
        'listener' { return Get-ListenerEvidence -Port $Params.Port -ProcessId $Params.ProcessId }
    }
    throw "Unknown evidence kind '$Kind'"
}

function Invoke-EvidencePass {
    <#
        Adds an Evidence property to every WARNING/CRITICAL finding whose rule has an evidence kind and which has a
        target. Past the time budget, the remaining findings get @{ Skipped = "time budget" }. An error while
        collecting one item becomes @{ Error = ... } on its findings; it is not a check error.
    #>
    param([Parameter(Mandatory)]$Findings, [int]$TimeoutSeconds = 30)
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $redactedCache = @{}
    foreach ($finding in @($Findings)) {
        if ($finding.Severity -notin @('CRITICAL', 'WARNING')) { continue }
        $rule = Get-ResponseRule -RuleId $finding.RuleId
        if ($rule.Evidence -eq 'none') { continue }
        $target = if ($script:FindingTargets) { $script:FindingTargets[$finding.FindingId] } else { $null }
        if (-not $target) { continue }
        $request = Get-EvidenceRequest -Kind $rule.Evidence -Target $target
        if (-not $request) { continue }

        $evidence = $null
        if ($redactedCache.ContainsKey($request.Key)) {
            $evidence = $redactedCache[$request.Key]
        } elseif ($clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
            $evidence = [PSCustomObject]@{ Skipped = "time budget" }
        } else {
            $raw = Get-CachedEvidence -Key $request.Key -Collect { Get-EvidenceValue -Kind $rule.Evidence -Params $request.Params }
            $evidence = Get-RedactedValue (ConvertTo-EvidenceObject $raw)
            $redactedCache[$request.Key] = $evidence
        }
        Add-Member -InputObject $finding -NotePropertyName Evidence -NotePropertyValue $evidence -Force
    }
}
