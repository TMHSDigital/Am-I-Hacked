<#
.SYNOPSIS
    Response catalog: which evidence kind and which response each rule gets.
.DESCRIPTION
    $script:ResponseRules maps every rule ID in docs/RULES.md to an evidence kind
    (file, process, service, task, registry, account, listener, none) and a response
    (an action type, a guided-only key, or None). INFO-only rules get none/None.
    Get-ResponseRule returns the entry, or none/None for CUSTOM-* IDs.
#>

$script:ResponseRules = @{

    'AIH-PROC-UNSIGNED' = @{ Evidence = 'process'; Response = 'Guided:EndProcess' }
    'AIH-PROC-RUNNING-FROM-TEMP' = @{ Evidence = 'process'; Response = 'Guided:EndProcess' }
    'AIH-PROC-ATTACK-TOOL' = @{ Evidence = 'process'; Response = 'Guided:EndProcess' }
    'AIH-PROC-SUSPICIOUS-CHAIN' = @{ Evidence = 'process'; Response = 'Guided:EndProcess' }

    'AIH-PROC-SERVICE-USER-DIR' = @{ Evidence = 'service'; Response = 'Service' }
    'AIH-BASE-NEW-SERVICE' = @{ Evidence = 'service'; Response = 'Service' }
    'AIH-BASE-SERVICE-CHANGED' = @{ Evidence = 'service'; Response = 'Service' }

    'AIH-PROC-UNQUOTED-SERVICE-PATH' = @{ Evidence = 'service'; Response = 'Guided:General' }

    'AIH-NET-UNCOMMON-REMOTE-PORT' = @{ Evidence = 'listener'; Response = 'Guided:General' }
    'AIH-NET-MALICIOUS-IP' = @{ Evidence = 'listener'; Response = 'Guided:General' }
    'AIH-NET-UNUSUAL-LISTENER' = @{ Evidence = 'listener'; Response = 'Guided:General' }
    'AIH-NET-REMOTE-ACCESS-LISTENER' = @{ Evidence = 'listener'; Response = 'Guided:General' }
    'AIH-NET-HIGH-CONNECTION-COUNT' = @{ Evidence = 'listener'; Response = 'Guided:General' }
    'AIH-BASE-NEW-PORT' = @{ Evidence = 'listener'; Response = 'Guided:General' }

    'AIH-NET-HOSTS-BLOCKS-SECURITY' = @{ Evidence = 'file'; Response = 'HostsEntry' }

    'AIH-NET-SYSTEM-PROXY' = @{ Evidence = 'registry'; Response = 'Proxy' }
    'AIH-NET-WINHTTP-PROXY' = @{ Evidence = 'registry'; Response = 'Proxy' }
    'AIH-NET-PAC-URL' = @{ Evidence = 'registry'; Response = 'Proxy' }

    'AIH-NET-UNUSUAL-DNS-SERVER' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-NET-FIREWALL-DISABLED' = @{ Evidence = 'none'; Response = 'Guided:General' }

    'AIH-ACCT-HIDDEN-ACCOUNT' = @{ Evidence = 'account'; Response = 'Account' }
    'AIH-ACCT-NEW-ACCOUNT' = @{ Evidence = 'account'; Response = 'Account' }
    'AIH-BASE-NEW-ACCOUNT' = @{ Evidence = 'account'; Response = 'Account' }
    'AIH-BASE-ACCOUNT-ENABLED' = @{ Evidence = 'account'; Response = 'Account' }

    'AIH-ACCT-UNEXPECTED-ADMIN' = @{ Evidence = 'account'; Response = 'Guided:General' }
    'AIH-BASE-NEW-ADMIN' = @{ Evidence = 'account'; Response = 'Guided:General' }
    'AIH-ACCT-NO-PASSWORD-REQUIRED' = @{ Evidence = 'account'; Response = 'Guided:General' }
    'AIH-ACCT-BRUTE-FORCE' = @{ Evidence = 'account'; Response = 'Guided:General' }
    'AIH-ACCT-RDP-LOGONS' = @{ Evidence = 'account'; Response = 'Guided:General' }

    'AIH-ACCT-MEMORY-DUMP' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-ACCT-HIVE-COPY' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-ACCT-NTDS-COPY' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-FS-STEALER-OUTPUT' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-FS-BROWSER-PROFILE-ARCHIVE' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-FS-TEMP-FILE' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-FS-STARTUP-FOLDER' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-BASE-NEW-STARTUP-ITEM' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-FS-VT-DETECTION' = @{ Evidence = 'file'; Response = 'FileQuarantine' }
    'AIH-DE-PS-PROFILE' = @{ Evidence = 'file'; Response = 'FileQuarantine' }

    'AIH-FS-MODIFIED-SYSTEM-EXE' = @{ Evidence = 'file'; Response = 'Guided:SystemFileRepair' }
    'AIH-FS-MODIFIED-SYSTEM-DLL' = @{ Evidence = 'file'; Response = 'Guided:SystemFileRepair' }

    'AIH-FS-WALLET-ACCESS' = @{ Evidence = 'file'; Response = 'Guided:General' }
    'AIH-FS-ALTERNATE-DATA-STREAM' = @{ Evidence = 'file'; Response = 'Guided:General' }
    'AIH-DE-AMSI-DLL-SIGNATURE' = @{ Evidence = 'file'; Response = 'Guided:General' }

    'AIH-FS-AUTORUN-SUSPICIOUS' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-BASE-NEW-AUTORUN' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-BASE-AUTORUN-CHANGED' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-FS-IFEO-DEBUGGER' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-BASE-NEW-IFEO-DEBUGGER' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-FS-APPINIT-DLLS' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-FS-WINLOGON-SHELL' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-FS-WINLOGON-USERINIT' = @{ Evidence = 'registry'; Response = 'RegistryValue' }
    'AIH-FS-COM-HIJACK' = @{ Evidence = 'registry'; Response = 'RegistryValue' }

    'AIH-FS-WMI-BINDING' = @{ Evidence = 'none'; Response = 'WmiSubscription' }
    'AIH-FS-WMI-COMMANDLINE-CONSUMER' = @{ Evidence = 'none'; Response = 'WmiSubscription' }
    'AIH-FS-WMI-SCRIPT-CONSUMER' = @{ Evidence = 'none'; Response = 'WmiSubscription' }
    'AIH-BASE-NEW-WMI-SUBSCRIPTION' = @{ Evidence = 'none'; Response = 'WmiSubscription' }

    'AIH-FS-WMI-NAMESPACE' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-FS-BITS-JOB' = @{ Evidence = 'none'; Response = 'Guided:General' }

    'AIH-FS-SCHEDULED-TASK' = @{ Evidence = 'task'; Response = 'ScheduledTask' }
    'AIH-BASE-NEW-TASK' = @{ Evidence = 'task'; Response = 'ScheduledTask' }
    'AIH-BASE-TASK-ACTION-CHANGED' = @{ Evidence = 'task'; Response = 'ScheduledTask' }

    'AIH-FS-GHOST-TASK' = @{ Evidence = 'task'; Response = 'Guided:General' }
    'AIH-FS-HIDDEN-TASK' = @{ Evidence = 'task'; Response = 'Guided:General' }

    'AIH-FS-DEFENDER-EXCLUSION-PATH' = @{ Evidence = 'none'; Response = 'DefenderExclusion' }
    'AIH-FS-DEFENDER-EXCLUSION-PROCESS' = @{ Evidence = 'none'; Response = 'DefenderExclusion' }
    'AIH-FS-DEFENDER-EXCLUSION-EXTENSION' = @{ Evidence = 'none'; Response = 'DefenderExclusion' }
    'AIH-BASE-NEW-EXCLUSION' = @{ Evidence = 'none'; Response = 'DefenderExclusion' }

    'AIH-DE-SECURITY-LOG-CLEARED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-EVENT-LOG-CLEARED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-DEFENDER-POLICY-DISABLED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-AMSI-NO-PROVIDERS' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-AMSI-DISABLED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-DEFENDER-REALTIME-DISABLED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-ANTIVIRUS-DISABLED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-DEFENDER-SIGNATURES-OUTDATED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-ETW-SECURITY-AUTOLOGGER' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-ETW-AUTOLOGGER' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-TAMPER-PROTECTION' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-AUTHROOT-CTL-INVALID' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-UNKNOWN-ROOT-CA' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-UNKNOWN-USER-ROOT-CA' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-POLICY-ROOT-CA' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-DEFENDER-UNQUERYABLE' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-DEFENDER-SERVICE-STOPPED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-DE-EVENTLOG-SERVICE-STOPPED' = @{ Evidence = 'none'; Response = 'Guided:General' }
    'AIH-BASE-NEW-ROOT-CERT' = @{ Evidence = 'none'; Response = 'Guided:General' }

    'AIH-BASE-HASH-MISMATCH' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-BASE-UNREADABLE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-NOT-ADMIN' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-TOOL-FOLDER-WRITABLE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-BASELINE-NOT-FOUND' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-NO-BASELINE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-SIGNATURES-DEGRADED' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-MODULE-ERROR' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-GEN-CONFIG-INVALID' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-DEFENDER-EXCLUSIONS-UNQUERYABLE' = @{ Evidence = 'none'; Response = 'None' }

    'AIH-PROC-SYSTEM-SERVICE-PATH' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-NET-INTEL-SKIPPED-OFFLINE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-NET-INTEL-LOOKUP-FAILED' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-NET-INTEL-SKIPPED-NO-KEY' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-NET-HOSTS-CUSTOM-ENTRIES' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-ACCT-NO-PASSWORD-DATE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-ACCT-PASSWORD-NEVER-EXPIRES' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-ACCT-ADMIN-GROUP' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-ACCT-FAILED-LOGONS' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-ACCT-EVENTLOG-ACCESS-DENIED' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-ACCT-LSA-PROTECTION' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-CHECK-ERROR' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-TEMP-SCAN-LIMIT' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-SIGNED-APP-FILES-SKIPPED' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-VT-SKIPPED-OFFLINE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-VT-SKIPPED-NO-KEY' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-AUTORUN' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-DEFENDER-EXCLUSIONS-UNREADABLE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-DE-PS-SCRIPTBLOCK-LOGGING' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-DE-PS-MODULE-LOGGING' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-DE-PS-TRANSCRIPTION' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-DE-DEFENDER-PASSIVE' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-VT-UNKNOWN' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-FS-VT-LOOKUP-FAILED' = @{ Evidence = 'none'; Response = 'None' }
    'AIH-BASE-MODIFIED' = @{ Evidence = 'none'; Response = 'None' }
}

function Get-ResponseRule {
    param([Parameter(Mandatory)][string]$RuleId)
    if ($script:ResponseRules.ContainsKey($RuleId)) { return $script:ResponseRules[$RuleId] }
    return @{ Evidence = 'none'; Response = 'None' }
}

function Test-ResponseFunction {
    param([Parameter(Mandatory)][string]$Name)
    # The function drive is instant; Get-Command searches modules for a name that is not defined
    return [bool](Test-Path -LiteralPath "Function:\$Name")
}

function Get-FindingResponse {
    <#
        The response for one finding: Kind 'fix' (an action type with a target), 'guided' (steps and optional
        commands the user runs) or 'none'. Commands are built from the real target, then redacted.
        An action type whose functions are not defined yet, or a finding without a target, falls back to guided.
    #>
    param(
        [Parameter(Mandatory)]$Finding,
        $Target
    )
    $rule = Get-ResponseRule -RuleId $Finding.RuleId
    $kind = [string]$rule.Response
    $remediation = @(if ($Finding.Remediation) { [string]$Finding.Remediation })
    $steps = @()
    $commands = @()
    $undo = @()
    $impact = 'normal'
    $result = 'guided'

    switch -Regex ($kind) {
        '^None$' { $result = 'none' }
        '^Guided:EndProcess$' {
            $processId = if ($Target -and $null -ne $Target.ProcessId) { [int]$Target.ProcessId } else { $null }
            if ($null -ne $processId) {
                $steps = @(
                    'Check the evidence for this process (path, signature, parent and network use) before you stop it.',
                    "Stop the process: Stop-Process -Id $processId",
                    'Rescan to confirm it does not come back; if it does, find what starts it.'
                )
                $commands = @("Stop-Process -Id $processId")
            } else { $steps = $remediation }
        }
        '^Guided:SystemFileRepair$' {
            $steps = @(
                'Repair the component store, then check the system files (run both in an elevated prompt).',
                'Rescan to confirm the file is restored.'
            )
            $commands = @('DISM /Online /Cleanup-Image /RestoreHealth', 'sfc /scannow')
        }
        '^Guided:General$' { $steps = $remediation }
        default {
            # An action type: needs a target and all of its functions
            $needed = @("Get-${kind}FixDescription", "Get-${kind}FixCommand", "Get-${kind}UndoCommand", "Get-${kind}FixState")
            $missing = @($needed | Where-Object { -not (Test-ResponseFunction -Name $_) })
            if ($Target -and $missing.Count -eq 0) {
                $result = 'fix'
                $steps = @(& "Get-${kind}FixDescription" -Target $Target)
                $commands = @(& "Get-${kind}FixCommand" -Target $Target)
                $prior = & "Get-${kind}FixState" -Target $Target
                $undo = @(& "Get-${kind}UndoCommand" -Target $Target -Prior $prior)
                if ($kind -in @('Account', 'Service')) { $impact = 'higher' }
            } else { $steps = $remediation }
        }
    }

    return [ordered]@{
        Kind     = $result
        Steps    = [string[]]@($steps | Where-Object { $_ } | ForEach-Object { Invoke-Redact ([string]$_) })
        Commands = [string[]]@($commands | Where-Object { $_ } | ForEach-Object { Invoke-Redact ([string]$_) })
        Undo     = [string[]]@($undo | Where-Object { $_ } | ForEach-Object { Invoke-Redact ([string]$_) })
        Impact   = $impact
    }
}
