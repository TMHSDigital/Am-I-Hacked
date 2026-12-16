<# MODULE
Name: Accounts
Description: Account & Authentication
Category: Security
Author: Am I Hacked Project
#>

function Get-AccountRid {
    <# The relative ID (last SID component) of a local account, or $null. #>
    param($User)
    $sid = if ($User.SID -and $User.SID.PSObject.Properties["Value"]) { "$($User.SID.Value)" } else { "$($User.SID)" }
    if ($sid -match '-(\d+)$') { return [int64]$Matches[1] }
    return $null
}

function Test-IsBuiltInLocalAccount {
    <# Administrator (500), Guest (501), DefaultAccount (503) and WDAGUtilityAccount (504), by RID in any language. #>
    param($User)
    return ((Get-AccountRid $User) -in @(500, 501, 503, 504))
}

function Test-LsaProtectionEnabled {
    <# RunAsPPL 1 (with UEFI lock) and 2 (without UEFI lock) both mean LSASS runs as a protected process. #>
    param($Value)
    return ("$Value" -in @("1", "2"))
}

function Get-LocalAdminMember {
    <#
        Members of the local Administrators group (by SID S-1-5-32-544). Get-LocalGroupMember fails outright when
        a member SID cannot be resolved (common on Entra ID-joined PCs), so fall back to ADSI, which lists every
        member and keeps unresolved ones by SID. Throws only when both fail.
    #>
    try {
        return @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop)
    } catch {
        Write-Verbose "Get-LocalGroupMember failed ($_); falling back to ADSI"
    }
    $groupName = (New-Object Security.Principal.SecurityIdentifier "S-1-5-32-544").Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $group = [ADSI]"WinNT://$env:COMPUTERNAME/$groupName,group"
    foreach ($m in @($group.psbase.Invoke("Members"))) {
        $type = $m.GetType()
        $sid = $null
        try { $sid = (New-Object Security.Principal.SecurityIdentifier ($type.InvokeMember("objectSid", "GetProperty", $null, $m, $null)), 0).Value } catch {}
        $path = "$($type.InvokeMember("ADsPath", "GetProperty", $null, $m, $null))"
        $name = $path -replace '^WinNT://', '' -replace '/', '\'
        if ($sid) {
            try { $name = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch {}
        }
        [PSCustomObject]@{
            Name            = $name
            SID             = $sid
            ObjectClass     = "$($type.InvokeMember("Class", "GetProperty", $null, $m, $null))"
            PrincipalSource = "Unknown"
        }
    }
}

function Invoke-AccountsChecks {

    $maxAgeDays = $script:Config.AccountMaxAgeDays
    $maxEvents = $script:Config.MaxEventLogEntries

    # ── 1. Local Account Enumeration ─────────────────────────────────────
    try {
        Write-Status "Enumerating local user accounts..."

        try {
            $localUsers = Get-LocalUser -ErrorAction Stop

            foreach ($user in $localUsers) {
                try {
                    # Built-in accounts are recognised by their well-known RID, never by name or description text
                    if ($user.Enabled -and -not (Test-IsBuiltInLocalAccount $user)) {
                        if (-not $user.PasswordLastSet) {
                            Add-Finding -Severity "INFO" -Category "Account" `
                                -RuleId "AIH-ACCT-NO-PASSWORD-DATE" -Key "$($user.Name)" `
                                -Title "No Password Set Date: $($user.Name)" `
                                -Description "Enabled local account '$($user.Name)' has no password-set date. This happens for accounts created without a password (for example 'New-LocalUser -NoPassword')." `
                                -Remediation "Verify this account is legitimate. If you didn't create it, disable it: Disable-LocalUser -Name $(ConvertTo-PSLiteral $user.Name)" `
                                -Details @{ Username = $user.Name; Enabled = $user.Enabled; PasswordRequired = $user.PasswordRequired; Description = $user.Description } `
                                -MITRE @("T1136.001")
                        } elseif (((Get-Date) - $user.PasswordLastSet).TotalDays -le $maxAgeDays) {
                            Add-Finding -Severity "WARNING" -Category "Account" `
                                -RuleId "AIH-ACCT-NEW-ACCOUNT" -Key "$($user.Name)" `
                                -Title "Recently Created Account: $($user.Name)" `
                                -Description "Local account '$($user.Name)' was created or had its password set within the last $maxAgeDays days (Password set: $(Format-Timestamp $user.PasswordLastSet)). Attackers create local accounts for persistent access." `
                                -Remediation "Verify this account is legitimate. If you didn't create it, disable it immediately: Disable-LocalUser -Name $(ConvertTo-PSLiteral $user.Name)" `
                                -Details @{
                                    Username = $user.Name
                                    Enabled = $user.Enabled
                                    PasswordLastSet = $user.PasswordLastSet
                                    LastLogon = $user.LastLogon
                                    Description = $user.Description
                                    PasswordRequired = $user.PasswordRequired
                                    UserMayChangePassword = $user.UserMayChangePassword
                                } `
                                -MITRE @("T1136.001")
                        }

                        if (-not $user.PasswordRequired -and $user.Enabled) {
                            Add-Finding -Severity "WARNING" -Category "Account" `
                                -RuleId "AIH-ACCT-NO-PASSWORD-REQUIRED" -Key "$($user.Name)" `
                                -Title "No Password Required: $($user.Name)" `
                                -Description "Local account '$($user.Name)' does not require a password. This is a significant security risk." `
                                -Remediation "Set a strong password: Set-LocalUser -Name $(ConvertTo-PSLiteral $user.Name) -PasswordRequired `$true" `
                                -Details @{ Username = $user.Name; Enabled = $user.Enabled } `
                                -MITRE @("T1078.003")
                        }

                        if ($null -eq $user.PasswordExpires -and $user.Enabled -and (Get-AccountRid $user) -ne 500) {
                            Add-Finding -Severity "INFO" -Category "Account" `
                                -RuleId "AIH-ACCT-PASSWORD-NEVER-EXPIRES" -Key "$($user.Name)" `
                                -Title "Password Never Expires: $($user.Name)" `
                                -Description "Account '$($user.Name)' has a password that never expires." `
                                -Remediation "Consider setting a password expiration policy for better security hygiene." `
                                -MITRE @("T1078.003")
                        }
                    }

                    if ($user.Name.EndsWith('$') -and $user.Enabled) {
                        Add-Finding -Severity "CRITICAL" -Category "Account" `
                            -RuleId "AIH-ACCT-HIDDEN-ACCOUNT" -Key "$($user.Name)" `
                            -Title "Hidden Account Detected: $($user.Name)" `
                            -Description "Account '$($user.Name)' ends with '$' which is a technique used to hide accounts from normal enumeration. This is a strong indicator of compromise." `
                            -Remediation "Investigate and disable this account immediately. Check how it was created using Event Viewer." `
                            -Details @{ Username = $user.Name; Enabled = $user.Enabled; Created = $user.PasswordLastSet } `
                            -MITRE @("T1136.001","T1564.002")
                    }
                } catch {
                    Write-Status "Could not evaluate local user '$($user.Name)': $_" -Color Yellow
                }
            }
        } catch {
            Add-CheckError -Module "Accounts" -Check "Local users" -Reason "$_"
        }
    } catch {
        Add-CheckError -Module "Accounts" -Check "Local Account Enumeration" -Reason "$_"
    }

    # ── 2. Administrator Group Members ───────────────────────────────────
    try {
        Write-Status "Checking local Administrators group membership..."

        try {
            # By SID: the group name is localized, and Microsoft/Entra ID accounts don't match $env:USERNAME
            $adminGroup = @(Get-LocalAdminMember)
            $currentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

            foreach ($member in $adminGroup) {
                $memberSid = "$($member.SID)"
                $isExpected = ($memberSid -eq $currentUserSid) -or ($memberSid -match '-500$')

                if (-not $isExpected -and $member.ObjectClass -eq "User") {
                    Add-Finding -Severity "WARNING" -Category "Account" `
                        -RuleId "AIH-ACCT-UNEXPECTED-ADMIN" -Key "$($member.Name)" `
                        -Title "Unexpected Admin: $($member.Name)" `
                        -Description "User '$($member.Name)' ($($member.ObjectClass)) is a member of the local Administrators group. Verify this is intentional." `
                        -Remediation "If unexpected, remove with: Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $(ConvertTo-PSLiteral $member.Name)" `
                        -Details @{
                            Name = $member.Name
                            SID = $member.SID
                            ObjectClass = $member.ObjectClass
                            PrincipalSource = $member.PrincipalSource
                        } `
                        -MITRE @("T1098")
                }
            }

            Add-Finding -Severity "INFO" -Category "Account" `
                -RuleId "AIH-ACCT-ADMIN-GROUP" `
                -Title "Admin Group: $($adminGroup.Count) members" `
                -Description "Local Administrators group contains $($adminGroup.Count) member(s): $(($adminGroup | ForEach-Object { $_.Name }) -join ', ')" `
                -Details @{ Members = $adminGroup | ForEach-Object { $_.Name } }

        } catch {
            Add-CheckError -Module "Accounts" -Check "Administrators group" -Reason "$_ (may need admin)"
        }
    } catch {
        Add-CheckError -Module "Accounts" -Check "Administrator Group Members" -Reason "$_"
    }

    # ── 3. Failed Login Analysis ─────────────────────────────────────────
    try {
        Write-Status "Analyzing failed login attempts..."

        try {
            # -LogName + -FilterXPath: with -FilterHashtable, an unreadable Security log looks like "no events"
            $failedLogins = Get-WinEventOrEmpty -LogName 'Security' -FilterXPath "*[System[EventID=4625]]" -MaxEvents $maxEvents

            if ($failedLogins.Count -gt 0) {
                $grouped = $failedLogins | ForEach-Object {
                    $xml = [xml]$_.ToXml()
                    $data = $xml.Event.EventData.Data
                    [PSCustomObject]@{
                        Time = $_.TimeCreated
                        TargetAccount = ($data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
                        SourceIP = ($data | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
                        LogonType = ($data | Where-Object { $_.Name -eq 'LogonType' }).'#text'
                        FailReason = ($data | Where-Object { $_.Name -eq 'SubStatus' }).'#text'
                    }
                }

                # Failures without a source address ("-", local console) are not attributable to a remote attacker
                $byIP = $grouped | Where-Object { $_.SourceIP -and $_.SourceIP -ne '-' } | Group-Object SourceIP | Sort-Object Count -Descending

                foreach ($ipGroup in $byIP) {
                    if ($ipGroup.Count -ge 10) {
                        $severity = if ($ipGroup.Count -ge 50) { "CRITICAL" } else { "WARNING" }
                        $recentAttempts = $ipGroup.Group | Select-Object -First 5

                        Add-Finding -Severity $severity -Category "Account" `
                            -RuleId "AIH-ACCT-BRUTE-FORCE" -Key "$($ipGroup.Name)" `
                            -Title "Brute Force: $($ipGroup.Count) failures from $($ipGroup.Name)" `
                            -Description "Detected $($ipGroup.Count) failed login attempts from IP $($ipGroup.Name). Targeted accounts: $(($ipGroup.Group | ForEach-Object { $_.TargetAccount } | Sort-Object -Unique) -join ', '). This may indicate a brute force attack." `
                            -Remediation "Block this IP in your firewall. If it's a local IP, investigate which device it belongs to. Enable account lockout policies." `
                            -Details @{
                                SourceIP = $ipGroup.Name
                                TotalAttempts = $ipGroup.Count
                                RecentAttempts = $recentAttempts
                                TargetAccounts = ($ipGroup.Group | ForEach-Object { $_.TargetAccount } | Sort-Object -Unique)
                            } `
                            -MITRE @("T1110.001")
                    }
                }

                $last24h = @($failedLogins | Where-Object { $_.TimeCreated -gt (Get-Date).AddHours(-24) })
                if ($last24h.Count -gt 0) {
                    Add-Finding -Severity "INFO" -Category "Account" `
                        -RuleId "AIH-ACCT-FAILED-LOGONS" `
                        -Title "Failed Logins (24h): $($last24h.Count) attempts" `
                        -Description "There have been $($last24h.Count) failed login attempts in the last 24 hours (out of $($failedLogins.Count) total in log)." `
                        -Details @{ Total = $failedLogins.Count; Last24h = $last24h.Count } `
                        -MITRE @("T1110")
                }
            }
        } catch {
            Add-CheckError -Module "Accounts" -Check "Security event log" -Reason "$_ (requires admin)"
            Add-Finding -Severity "INFO" -Category "Account" `
                -RuleId "AIH-ACCT-EVENTLOG-ACCESS-DENIED" `
                -Title "Event Log Access Denied" `
                -Description "Cannot read the Security event log, so failed-login and RDP session analysis were skipped. Re-run as Administrator." `
                -Remediation "Run this tool as Administrator to enable event log analysis."
        }
    } catch {
        Add-CheckError -Module "Accounts" -Check "Failed Login Analysis" -Reason "$_"
    }

    # ── 4. RDP Session History ───────────────────────────────────────────
    try {
        Write-Status "Checking RDP session history..."

        try {
            # Filter LogonType 10 in the query itself: capping 4624 events first would only cover the
            # newest $maxEvents logons of any type (often just a few hours on a busy machine).
            $rdpXPath = "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='10']]"
            $rdpLogins = @(Get-WinEventOrEmpty -LogName 'Security' -FilterXPath $rdpXPath -MaxEvents $maxEvents)

            if ($rdpLogins.Count -gt 0) {
                $rdpDetails = $rdpLogins | ForEach-Object {
                    $xml = [xml]$_.ToXml()
                    $data = $xml.Event.EventData.Data
                    [PSCustomObject]@{
                        Time = $_.TimeCreated
                        Account = ($data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
                        SourceIP = ($data | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
                        SourceHost = ($data | Where-Object { $_.Name -eq 'WorkstationName' }).'#text'
                    }
                }

                $uniqueSources = $rdpDetails | ForEach-Object { $_.SourceIP } | Sort-Object -Unique

                Add-Finding -Severity "WARNING" -Category "Account" `
                    -RuleId "AIH-ACCT-RDP-LOGONS" `
                    -Title "RDP Logins Detected: $($rdpLogins.Count) sessions" `
                    -Description "Found $($rdpLogins.Count) Remote Desktop (RDP) login events from $($uniqueSources.Count) unique source(s): $($uniqueSources -join ', '). Review these for unauthorized access." `
                    -Remediation "If RDP is not needed, disable it. If needed, use Network Level Authentication and limit access with firewall rules." `
                    -Details @{
                        Sessions = $rdpDetails | Select-Object -First 20
                        UniqueSources = $uniqueSources
                    } `
                    -MITRE @("T1021.001")
            }
        } catch {
            Write-Verbose "Could not read RDP session history: $_"
        }
    } catch {
        Add-CheckError -Module "Accounts" -Check "RDP Session History" -Reason "$_"
    }

    # ── 5. Credential Dumping Artifacts ──────────────────────────────────
    try {
        Write-Status "Checking for credential dumping artifacts..."

        # TEMP and LOCALAPPDATA\Temp are usually the same folder: scan each folder once
        $dumpDirs = @(Get-UniqueDirectory (@($env:TEMP, "$env:LOCALAPPDATA\Temp", "$env:SystemRoot\Temp") + @(Get-UserFolder Desktop) + @(Get-UserFolder Documents)))
        $artifactDirs = @(Get-UniqueDirectory (@($env:TEMP, "$env:LOCALAPPDATA\Temp") + @(Get-UserFolder Desktop)))

        foreach ($dumpDir in $dumpDirs) {
            $dumps = Get-ChildItem -LiteralPath $dumpDir -Filter "*.dmp" -File -Force -ErrorAction SilentlyContinue
            foreach ($dump in $dumps) {
                if ($dump.Length -gt 10MB) {
                    Add-Finding -Severity "CRITICAL" -Category "Account" `
                        -RuleId "AIH-ACCT-MEMORY-DUMP" -Key "$($dump.FullName)" `
                        -Title "Suspicious Memory Dump: $($dump.Name)" `
                        -Description "Found large dump file '$($dump.FullName)' ($(Format-ByteSize $dump.Length)). Large .dmp files in temp/user directories may be LSASS memory dumps used for credential theft." `
                        -Remediation "Investigate this file. If it's an LSASS dump, your credentials are likely compromised. Change all passwords immediately." `
                        -Details @{
                            Path = $dump.FullName
                            Size = Format-ByteSize $dump.Length
                            Created = $dump.CreationTime
                            Modified = $dump.LastWriteTime
                        } `
                        -MITRE @("T1003.001")
                }
            }
        }

        $hiveCopies = @(foreach ($d in $artifactDirs) { foreach ($h in @("SAM", "SYSTEM", "SECURITY")) { Join-Path $d $h } })

        foreach ($hive in $hiveCopies) {
            if (Test-Path -LiteralPath $hive -PathType Leaf) {
                Add-Finding -Severity "CRITICAL" -Category "Account" `
                    -RuleId "AIH-ACCT-HIVE-COPY" -Key "$hive" `
                    -Title "Registry Hive Copy Found: $(Split-Path $hive -Leaf)" `
                    -Description "Found a copy of the $(Split-Path $hive -Leaf) registry hive at '$hive'. This is a strong indicator of credential theft — attackers copy SAM/SYSTEM hives to extract password hashes offline." `
                    -Remediation "Delete this file immediately and change all local account passwords. Investigate how this file was created." `
                    -Details @{ Path = $hive } `
                    -MITRE @("T1003.002")
            }
        }

        $ntdsLocations = @(foreach ($d in $artifactDirs) { Join-Path $d "ntds.dit" })
        foreach ($ntds in $ntdsLocations) {
            if (Test-Path -LiteralPath $ntds -PathType Leaf) {
                Add-Finding -Severity "CRITICAL" -Category "Account" `
                    -RuleId "AIH-ACCT-NTDS-COPY" -Key "$ntds" `
                    -Title "NTDS.dit Copy Found" `
                    -Description "Found a copy of the Active Directory database (ntds.dit) at '$ntds'. This contains ALL domain credentials and is a catastrophic compromise indicator." `
                    -Remediation "This is an emergency. Initiate incident response procedures immediately. All domain passwords should be considered compromised." `
                    -Details @{ Path = $ntds } `
                    -MITRE @("T1003.003")
            }
        }
    } catch {
        Add-CheckError -Module "Accounts" -Check "Credential Dumping Artifacts" -Reason "$_"
    }

    # ── 6. Credential Guard & LSA Protection Status ──────────────────────
    try {
        Write-Status "Checking credential protection status..."

        try {
            $lsaPPL = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -ErrorAction SilentlyContinue
            # 1 = enabled with a UEFI lock, 2 = enabled without it (Windows 11 22H2+ default)
            if (-not (Test-LsaProtectionEnabled $lsaPPL.RunAsPPL)) {
                Add-Finding -Severity "INFO" -Category "Account" `
                    -RuleId "AIH-ACCT-LSA-PROTECTION" `
                    -Title "LSA Protection Not Enabled" `
                    -Description "LSASS process protection (RunAsPPL) is not enabled. This makes it easier for attackers to dump credentials from memory." `
                    -Remediation "Enable LSA Protection: Set registry HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL to 1 and reboot." `
                    -MITRE @("T1003.001")
            }
        } catch {
            Write-Verbose "Could not check LSA protection: $_"
        }
    } catch {
        Add-CheckError -Module "Accounts" -Check "Credential Guard & LSA Protection Status" -Reason "$_"
    }

}
