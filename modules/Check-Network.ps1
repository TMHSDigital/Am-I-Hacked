<# MODULE
Name: Network
Description: Network Indicators
Category: Security
Author: Am I Hacked Project
#>

function Test-IsLoopbackAddress {
    <# True for 127.0.0.0/8 and ::1: the only listener addresses that other machines cannot reach. #>
    param([string]$Address)
    return ($Address -match '^127\.' -or $Address -eq '::1' -or $Address -eq '::ffff:127.0.0.1')
}

function Test-IsTrustedListenerProcess {
    <#
        Whether a listener's program may keep a common or trusted port quiet: the System process, or an executable
        under the Windows or Program Files folders with a valid signature. A path hidden from a non-admin scan
        cannot be checked and keeps the port's trust.
    #>
    param($Process, $ProcessId)
    if ($ProcessId -in @(0, 4)) { return $true }
    $path = if ($Process) { "$($Process.ExecutablePath)" } else { "" }
    if (-not $path) { return $true }
    $roots = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' }
    if (-not @($roots | Where-Object { $path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { return $false }
    $sig = Get-FileSignature -FilePath $path
    return ($null -ne $sig -and $sig.Status -eq "Valid")
}

function Invoke-NetworkChecks {

    # ── 1. Active Network Connections ────────────────────────────────────
    try {
        Write-Status "Analyzing active network connections..."

        $connections = @()
        try {
            $connections = @(Get-NetTCPConnection -ErrorAction Stop |
                Where-Object { $_.State -eq "Established" -and $_.RemoteAddress -ne "::1" -and $_.RemoteAddress -ne "127.0.0.1" })
        } catch {
            if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Add-CheckError -Module "Network" -Check "TCP connections" -Reason "$_" }
        }

        $trustedPorts = @()
        if ($script:Config.TrustedPorts) { $trustedPorts = $script:Config.TrustedPorts }

        $procLookup = @{}
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
            $procLookup[$_.ProcessId] = $_
        }

        $externalIPs = @{}

        foreach ($conn in $connections) {
            $remoteIP = $conn.RemoteAddress
            $remotePort = $conn.RemotePort
            $localPort = $conn.LocalPort
            $procId = $conn.OwningProcess
            $proc = $procLookup[$procId]
            $procName = if ($proc) { $proc.Name } else { "Unknown (PID: $procId)" }

            if (Test-IsPrivateIP $remoteIP) { continue }
            if (Test-IsTrustedIP $remoteIP) { continue }

            if (-not $externalIPs.ContainsKey($remoteIP)) {
                $externalIPs[$remoteIP] = [System.Collections.ArrayList]::new()
            }
            $externalIPs[$remoteIP].Add(@{
                Process = $procName
                PID = $procId
                LocalPort = $localPort
                RemotePort = $remotePort
                Path = if ($proc) { $proc.ExecutablePath } else { "" }
            }) | Out-Null
        }

        $dnsLookups = 0
        foreach ($ip in $externalIPs.Keys) {
            $connList = $externalIPs[$ip]
            $uniqueProcs = $connList | ForEach-Object { $_.Process } | Sort-Object -Unique

            if ($connList.Count -ge 5) {
                $severity = "WARNING"
                $resolvedHost = $null

                # Reverse DNS sends the IP to the configured resolver, so it is skipped in -Offline mode and capped otherwise
                if (-not $script:OfflineMode -and $dnsLookups -lt 20) {
                    try {
                        $dnsLookups++
                        $dnsResult = Resolve-DnsName $ip -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Select-Object -First 1
                        if ($dnsResult -and $dnsResult.NameHost) {
                            $resolvedHost = $dnsResult.NameHost
                            # Whoever controls an IP block sets its PTR name, so a trusted-looking name only counts when it
                            # resolves back to the same address (forward-confirmed reverse DNS)
                            if ((Test-IsTrustedDomain $resolvedHost) -and $dnsLookups -lt 20) {
                                $dnsLookups++
                                $forward = @(Resolve-DnsName $resolvedHost -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" } | Where-Object { $_ })
                                if ($forward -contains $ip) { $severity = "INFO" } else { $resolvedHost = "$resolvedHost (unconfirmed: does not resolve back to $ip)" }
                            }
                        }
                    } catch {
                        Write-Verbose "Reverse-DNS lookup failed for ${ip}: $_"
                    }
                }

                Add-Finding -Severity $severity -Category "Network" `
                    -RuleId "AIH-NET-HIGH-CONNECTION-COUNT" -Key "$ip" `
                    -Title "High Connection Count to $ip ($($connList.Count) connections)" `
                    -Description "Detected $($connList.Count) active connections to external IP $ip$(if ($resolvedHost) { " ($resolvedHost)" }) from processes: $($uniqueProcs -join ', '). High connection counts to a single IP may indicate data exfiltration or C2 beaconing." `
                    -Remediation "Investigate this IP address. Check it against threat intelligence feeds (VirusTotal, AbuseIPDB). If unexpected, consider blocking it in your firewall." `
                    -Details @{ Connections = $connList; ResolvedHostname = $resolvedHost } `
                    -MITRE @("T1071.001")
            }

            foreach ($c in $connList) {
                if (Test-IsUncommonRemotePort -Port $c.RemotePort) {
                    Add-Finding -Severity "WARNING" -Category "Network" `
                        -RuleId "AIH-NET-UNCOMMON-REMOTE-PORT" -Key "$($c.Process)|${ip}:$($c.RemotePort)" `
                        -Title "Connection on Uncommon Port: $($c.Process) → ${ip}:$($c.RemotePort)" `
                        -Description "Process '$($c.Process)' (PID: $($c.PID)) has a connection to ${ip}:$($c.RemotePort). Low-numbered non-standard ports can indicate unusual protocols or C2 channels." `
                        -Remediation "Verify this connection is expected. Check the remote IP and port combination against known services." `
                        -Details $c `
                        -MITRE @("T1571")
                }
            }
        }
    } catch {
        Add-CheckError -Module "Network" -Check "Active Network Connections" -Reason "$_"
    }

    # ── 2. AbuseIPDB Threat Intelligence Lookup ──────────────────────────
    try {
        $abuseKey = $script:Config.AbuseIPDBKey
        if (-not $script:OfflineMode -and $abuseKey -and $externalIPs.Count -gt 0) {
            Write-Status "Checking external IPs against AbuseIPDB..."

            $checkedCount = 0
            $maxChecks = [int]$script:Config.AbuseIPDBMaxChecks
            $abuseFailed = 0
            $abuseTransportFails = 0
            $abuseLastError = ""

            foreach ($ip in $externalIPs.Keys) {
                if ($checkedCount -ge $maxChecks) {
                    Write-Status "Rate limit reached ($maxChecks checks). Remaining IPs skipped." -Color Yellow
                    break
                }

                try {
                    # Count the attempt before sending it, so errors also use up the budget
                    $checkedCount++
                    $response = Invoke-RestMethod -Uri "https://api.abuseipdb.com/api/v2/check" `
                        -Method GET `
                        -Headers @{ Key = $abuseKey; Accept = "application/json" } `
                        -Body @{ ipAddress = $ip; maxAgeInDays = 90 } `
                        -TimeoutSec 15 -ErrorAction Stop
                    $abuseTransportFails = 0

                    $data = $response.data

                    if ($data.abuseConfidenceScore -ge 50) {
                        $severity = if ($data.abuseConfidenceScore -ge 80) { "CRITICAL" } else { "WARNING" }
                        $procs = ($externalIPs[$ip] | ForEach-Object { $_.Process }) -join ", "

                        Add-Finding -Severity $severity -Category "Network" `
                            -RuleId "AIH-NET-MALICIOUS-IP" -Key "$ip" `
                            -Title "Known Malicious IP: $ip (Abuse Score: $($data.abuseConfidenceScore)%)" `
                            -Description "IP $ip has an abuse confidence score of $($data.abuseConfidenceScore)% on AbuseIPDB with $($data.totalReports) reports. Connected processes: $procs. ISP: $($data.isp), Country: $($data.countryCode)." `
                            -Remediation "Block this IP immediately in your firewall. Investigate the processes connecting to it. Consider this system potentially compromised." `
                            -Details @{
                                IP = $ip
                                AbuseScore = $data.abuseConfidenceScore
                                TotalReports = $data.totalReports
                                ISP = $data.isp
                                Country = $data.countryCode
                                Domain = $data.domain
                                UsageType = $data.usageType
                                ConnectedProcesses = $externalIPs[$ip]
                            } `
                            -MITRE @("T1071.001")
                    }
                } catch {
                    $status = Get-HttpStatusCode $_
                    $abuseFailed++
                    if ($status -in @(401, 403)) {
                        $abuseLastError = "HTTP $status (API key rejected)"
                        Write-Status "AbuseIPDB rejected the API key (HTTP $status). Check 'AbuseIPDBKey' in config.json. Remaining IPs skipped." -Color Yellow
                        break
                    } elseif ($status -eq 429) {
                        $abuseLastError = "HTTP 429 (quota or rate limit)"
                        Write-Status "AbuseIPDB quota or rate limit exceeded (HTTP 429). Remaining IPs skipped." -Color Yellow
                        break
                    }
                    $abuseLastError = if ($status) { "HTTP $status" } else { $_.Exception.Message }
                    Write-Status "AbuseIPDB lookup failed for ${ip}: $abuseLastError" -Color Yellow
                    if (-not $status -and ++$abuseTransportFails -ge 3) {
                        Write-Status "AbuseIPDB is unreachable (3 failures in a row). Remaining IPs skipped." -Color Yellow
                        break
                    }
                }
            }
            Write-Status "Checked $checkedCount IPs against AbuseIPDB."
            if ($abuseFailed -gt 0) {
                Add-Finding -Severity "INFO" -Category "Network" -RuleId "AIH-NET-INTEL-LOOKUP-FAILED" -Key "AbuseIPDB" `
                    -Title "AbuseIPDB Lookups Failed" `
                    -Description "$abuseFailed AbuseIPDB lookup(s) failed and later IPs may not have been checked (last error: $abuseLastError). AbuseIPDB results are incomplete for this scan." `
                    -Remediation "Check 'AbuseIPDBKey' in config.json and network access to AbuseIPDB, then re-run the scan." `
                    -Details @{ Service = "AbuseIPDB"; Failed = $abuseFailed; Items = $externalIPs.Count; LastError = $abuseLastError }
            }
        } elseif ($script:OfflineMode -and $externalIPs.Count -gt 0) {
            Add-Finding -Severity "INFO" -Category "Network" `
                -RuleId "AIH-NET-INTEL-SKIPPED-OFFLINE" `
                -Title "Threat Intel Skipped (Offline Mode)" `
                -Description "Found $($externalIPs.Count) unique external IPs but offline mode is enabled. Re-run without -Offline for AbuseIPDB lookups."
        } elseif ($externalIPs.Count -gt 0) {
            Add-Finding -Severity "INFO" -Category "Network" `
                -RuleId "AIH-NET-INTEL-SKIPPED-NO-KEY" `
                -Title "Threat Intel Skipped (No API Key)" `
                -Description "Found $($externalIPs.Count) unique external IPs but no AbuseIPDB API key is configured. Add your key to config.json for automatic threat intelligence lookups." `
                -Remediation "Get a free API key at https://www.abuseipdb.com/ and add it to config.json as 'AbuseIPDBKey'."
        }
    } catch {
        Add-CheckError -Module "Network" -Check "AbuseIPDB Threat Intelligence Lookup" -Reason "$_"
    }

    # ── 3. Listening Ports ───────────────────────────────────────────────
    try {
        Write-Status "Checking listening ports..."

        $listeners = @()
        try {
            $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        } catch {
            if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Add-CheckError -Module "Network" -Check "Listening ports" -Reason "$_" }
        }

        $seenListeners = @{}
        foreach ($listener in $listeners) {
            $port = $listener.LocalPort
            $procId = $listener.OwningProcess
            $proc = $procLookup[$procId]
            $procName = if ($proc) { $proc.Name } else { "Unknown (PID: $procId)" }
            $localAddr = $listener.LocalAddress

            # Any address other than loopback is reachable from the network, not only the 0.0.0.0 / :: wildcards
            if (Test-IsLoopbackAddress $localAddr) { continue }

            # 22/5985/5986 are reported by the dedicated SSH/WinRM listener checks below
            $commonListenPorts = @(22, 80, 443, 135, 139, 445, 3389, 5040, 5985, 5986, 7680, 8080) + @(49664..49680)
            # A common or trusted port is only skipped when a signed system or installed program owns it
            if (($trustedPorts -contains $port -or $port -in $commonListenPorts) -and (Test-IsTrustedListenerProcess -Process $proc -ProcessId $procId)) { continue }

            $dedupKey = "$port|$procName"
            if ($seenListeners.ContainsKey($dedupKey)) {
                $seenListeners[$dedupKey].Addresses += $localAddr
                continue
            }
            $seenListeners[$dedupKey] = @{
                Port = $port
                Process = $procName
                PID = $procId
                Addresses = @($localAddr)
                ProcessPath = if ($proc) { $proc.ExecutablePath } else { "" }
            }
        }

        foreach ($key in $seenListeners.Keys) {
            $entry = $seenListeners[$key]
            $severity = "WARNING"
            $backdoorPorts = @($script:Config.BackdoorPorts)
            if ($entry.Port -in $backdoorPorts) { $severity = "CRITICAL" }
            $addrStr = ($entry.Addresses | Sort-Object -Unique) -join ", "

            Add-Finding -Severity $severity -Category "Network" `
                -RuleId "AIH-NET-UNUSUAL-LISTENER" -Key "$($entry.Port)|$($entry.Process)" `
                -Title "Unusual Listening Port: $($entry.Port) ($($entry.Process))" `
                -Description "Process '$($entry.Process)' (PID: $($entry.PID)) is listening on port $($entry.Port) on network-reachable addresses ($addrStr). The port is not in the common/trusted list, or the program using it is not a signed system or installed program." `
                -Remediation "Verify this listener is expected. If you don't recognize the process or port, investigate further. Use 'netstat -ano | findstr $($entry.Port)' for details." `
                -Details @{
                    Port = $entry.Port
                    Process = $entry.Process
                    PID = $entry.PID
                    LocalAddresses = $addrStr
                    ProcessPath = $entry.ProcessPath
                } `
                -MITRE @("T1571")
        }

        # WinRM and SSH listeners — always check regardless of commonListenPorts exclusions
        $specialListeners = @(
            @{ Port = 5985; Severity = "WARNING"; Title = "WinRM Listener Active: port 5985"; MITRE = "T1021.006"
               Description = "WinRM (HTTP) is listening on port 5985. WinRM enables remote PowerShell command execution and is commonly abused by attackers for lateral movement."
               Remediation = "If WinRM is not required, disable it: 'Disable-PSRemoting -Force'. Restrict access with firewall rules if it must remain enabled." }
            @{ Port = 5986; Severity = "WARNING"; Title = "WinRM Listener Active: port 5986"; MITRE = "T1021.006"
               Description = "WinRM (HTTPS) is listening on port 5986. WinRM enables remote PowerShell command execution and is commonly abused by attackers for lateral movement."
               Remediation = "If WinRM is not required, disable it: 'Disable-PSRemoting -Force'. Restrict access with firewall rules if it must remain enabled." }
            @{ Port = 22;   Severity = "INFO";    Title = "SSH Listener Active";             MITRE = "T1021.004"
               Description = "An OpenSSH server is listening on port 22. SSH enables remote command execution; verify this service is intentional and that key-based authentication is enforced."
               Remediation = "If SSH is not required, stop and disable the OpenSSH Server service. If required, ensure 'PasswordAuthentication no' is set in sshd_config and restrict access via firewall." }
        )
        foreach ($check in $specialListeners) {
            if ($trustedPorts -contains $check.Port) { continue }
            $match = @($listeners | Where-Object { $_.LocalPort -eq $check.Port -and -not (Test-IsLoopbackAddress $_.LocalAddress) })
            if ($match) {
                $procId = $match[0].OwningProcess
                $proc = $procLookup[$procId]
                $procName = if ($proc) { $proc.Name } else { "Unknown (PID: $procId)" }
                Add-Finding -Severity $check.Severity -Category "Network" `
                    -RuleId "AIH-NET-REMOTE-ACCESS-LISTENER" -Key "$($check.Port)" `
                    -Title $check.Title `
                    -Description "$($check.Description) Process: '$procName'." `
                    -Remediation $check.Remediation `
                    -Details @{ Port = $check.Port; Process = $procName; PID = $procId } `
                    -MITRE @($check.MITRE)
            }
        }
    } catch {
        Add-CheckError -Module "Network" -Check "Listening Ports" -Reason "$_"
    }

    # ── 4. DNS Configuration ─────────────────────────────────────────────
    try {
        Write-Status "Checking DNS configuration..."

        $adapters = Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
            Where-Object { $_.ServerAddresses.Count -gt 0 }

        $knownDNS = @($script:Config.KnownDNSServers)

        $seenDns = @{}
        foreach ($adapter in $adapters) {
            foreach ($dns in $adapter.ServerAddresses) {
                if ($dns -match '^fec0:' -or $dns -match '^fe[89ab]' -or $dns -eq '::1') { continue }
                if (Test-IsPrivateIP $dns) { continue }
                if ($dns -in $knownDNS) { continue }

                if (-not $seenDns.ContainsKey($dns)) {
                    $seenDns[$dns] = [System.Collections.ArrayList]::new()
                }
                $seenDns[$dns].Add($adapter.InterfaceAlias) | Out-Null
            }
        }

        foreach ($dns in $seenDns.Keys) {
            $adapterList = $seenDns[$dns] | Sort-Object -Unique
            Add-Finding -Severity "WARNING" -Category "Network" `
                -RuleId "AIH-NET-UNUSUAL-DNS-SERVER" -Key "$dns" `
                -Title "Unusual DNS Server: $dns" `
                -Description "DNS server $dns is configured on $($adapterList.Count) adapter(s): $($adapterList -join ', '). This is not a well-known public DNS provider. Malware sometimes changes DNS settings to redirect traffic." `
                -Remediation "Verify this DNS server is from your ISP or organization. If unexpected, change DNS to a known provider (8.8.8.8, 1.1.1.1, etc.) and investigate how it was changed." `
                -Details @{
                    Adapters = $adapterList
                    DNS = $dns
                } `
                -MITRE @("T1584.002")
        }
    } catch {
        Add-CheckError -Module "Network" -Check "DNS Configuration" -Reason "$_"
    }

    # ── 5. Hosts File Check ──────────────────────────────────────────────
    try {
        Write-Status "Checking hosts file for modifications..."

        $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (Test-Path $hostsPath) {
            $hostsContent = Get-Content $hostsPath -ErrorAction SilentlyContinue
            $suspiciousEntries = $hostsContent | Where-Object {
                $_ -and
                $_.Trim() -ne "" -and
                -not $_.Trim().StartsWith("#") -and
                $_ -notmatch "^\s*127\.0\.0\.1\s+localhost\s*$" -and
                $_ -notmatch "^\s*::1\s+localhost\s*$"
            }

            $suspiciousEntries = @($suspiciousEntries)
            if ($suspiciousEntries.Count -gt 0) {
                $blockedSecurity = @(Get-HostsSecurityEntry -Lines $suspiciousEntries)

                if ($blockedSecurity.Count -gt 0) {
                    Add-Finding -Severity "CRITICAL" -Category "Network" `
                        -RuleId "AIH-NET-HOSTS-BLOCKS-SECURITY" `
                        -Title "Hosts File Blocking Security Sites" `
                        -Description "The hosts file maps security or update hosts (antivirus vendors, VirusTotal, Windows Update, Defender) to other addresses: $($blockedSecurity -join '; '). This is a common malware technique to prevent updates and block access to security tools." `
                        -Remediation "Remove the suspicious entries from $hostsPath. This is a strong indicator that malware has modified your system configuration." `
                        -Details @{
                            Entries = $blockedSecurity
                            HostsPath = $hostsPath
                        } `
                        -MITRE @("T1565.001")
                } else {
                    Add-Finding -Severity "INFO" -Category "Network" `
                        -RuleId "AIH-NET-HOSTS-CUSTOM-ENTRIES" `
                        -Title "Custom Hosts File Entries ($($suspiciousEntries.Count) entries)" `
                        -Description "The hosts file contains $($suspiciousEntries.Count) custom entries beyond the defaults. While this may be intentional (ad blocking, development), it's worth reviewing." `
                        -Remediation "Review entries in $hostsPath and ensure they are all intentional." `
                        -Details @{ Entries = $suspiciousEntries }
                }
            }
        }
    } catch {
        Add-CheckError -Module "Network" -Check "Hosts File Check" -Reason "$_"
    }

    # ── 6. Proxy Configuration ───────────────────────────────────────────
    try {
        Write-Status "Checking proxy settings..."

        try {
            $proxyReg = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
            if ($proxyReg.ProxyEnable -eq 1) {
                Add-Finding -Severity "WARNING" -Category "Network" `
                    -RuleId "AIH-NET-SYSTEM-PROXY" -Key "$($proxyReg.ProxyServer)" `
                    -Title "System Proxy Enabled: $($proxyReg.ProxyServer)" `
                    -Description "A system-wide proxy is configured: '$($proxyReg.ProxyServer)'. If you didn't set this, malware may be intercepting your traffic." `
                    -Remediation "If you didn't configure this proxy, disable it: Settings > Network > Proxy. Then investigate how it was enabled." `
                    -Details @{
                        ProxyServer = $proxyReg.ProxyServer
                        ProxyOverride = $proxyReg.ProxyOverride
                        AutoConfigURL = $proxyReg.AutoConfigURL
                    } `
                    -MITRE @("T1090")
            }
        } catch {
            Write-Verbose "Could not read user proxy settings: $_"
        }

        # Proxy auto-config (PAC): usually set with ProxyEnable = 0, so it needs its own check
        $pacSources = @(
            @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"; Scope = "Current user"; Policy = $false }
            @{ Path = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"; Scope = "Machine"; Policy = $false }
            @{ Path = "HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"; Scope = "User policy"; Policy = $true }
            @{ Path = "HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"; Scope = "Machine policy"; Policy = $true }
        )
        foreach ($src in $pacSources) {
            try {
                $pacUrl = (Get-ItemProperty $src.Path -Name AutoConfigURL -ErrorAction SilentlyContinue).AutoConfigURL
                if (-not $pacUrl) { continue }
                $pacSeverity = Get-PacUrlSeverity -Url $pacUrl -FromPolicy $src.Policy
                Add-Finding -Severity $pacSeverity -Category "Network" `
                    -RuleId "AIH-NET-PAC-URL" -Key "$pacUrl" `
                    -Title "Proxy Auto-Config (PAC) URL Set: $pacUrl" `
                    -Description "$($src.Scope) setting '$($src.Path)' points the browser proxy configuration at the PAC script '$pacUrl'.$(if ($src.Policy) { ' It is delivered by policy, which is common in corporate networks.' }) A PAC script decides which proxy each request goes through, so adware and banking trojans use it to intercept traffic.$(if ($pacSeverity -eq 'CRITICAL') { ' The script is a local file, a raw IP address or in a user-writable location, which is typical of malware.' })" `
                    -Remediation "If you didn't configure this, turn off 'Use setup script' in Settings > Network & Internet > Proxy, or remove it: Remove-ItemProperty -Path $(ConvertTo-PSLiteral $src.Path) -Name AutoConfigURL" `
                    -Details @{ Path = $src.Path; AutoConfigURL = $pacUrl; FromPolicy = $src.Policy } `
                    -MITRE @("T1090", "T1557")
            } catch {
                Write-Verbose "Could not read AutoConfigURL from $($src.Path): $_"
            }
        }

        # Machine-wide WinHTTP proxy (used by services and many system components)
        try {
            $winHttpBlob = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections" -Name WinHttpSettings -ErrorAction SilentlyContinue).WinHttpSettings
            $winHttp = ConvertFrom-WinHttpSettings -Bytes $winHttpBlob
            if ($winHttp -and $winHttp.UsesProxy) {
                Add-Finding -Severity "WARNING" -Category "Network" `
                    -RuleId "AIH-NET-WINHTTP-PROXY" -Key "$($winHttp.Proxy)" `
                    -Title "WinHTTP Proxy Configured: $($winHttp.Proxy)" `
                    -Description "The machine-wide WinHTTP proxy is set to '$($winHttp.Proxy)'$(if ($winHttp.Bypass) { " (bypass: $($winHttp.Bypass))" }). Windows services and system components send traffic through it. This is normal on some corporate networks; elsewhere it can indicate traffic interception." `
                    -Remediation "Check the setting with 'netsh winhttp show proxy'. If you didn't configure it, reset it from an elevated prompt: netsh winhttp reset proxy" `
                    -Details @{ Proxy = $winHttp.Proxy; Bypass = $winHttp.Bypass } `
                    -MITRE @("T1090", "T1557")
            }
        } catch {
            Write-Verbose "Could not read WinHTTP proxy settings: $_"
        }
    } catch {
        Add-CheckError -Module "Network" -Check "Proxy Configuration" -Reason "$_"
    }

    # ── 7. Firewall Status ───────────────────────────────────────────────
    try {
        Write-Status "Checking Windows Firewall status..."

        try {
            $fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
            foreach ($fwProfile in $fwProfiles) {
                if (-not $fwProfile.Enabled) {
                    Add-Finding -Severity "CRITICAL" -Category "Network" `
                        -RuleId "AIH-NET-FIREWALL-DISABLED" -Key "$($fwProfile.Name)" `
                        -Title "Windows Firewall DISABLED: $($fwProfile.Name) Profile" `
                        -Description "The Windows Firewall '$($fwProfile.Name)' profile is disabled. This leaves the system exposed to network-based attacks." `
                        -Remediation "Enable the firewall immediately: Set-NetFirewallProfile -Profile $($fwProfile.Name) -Enabled True" `
                        -Details @{
                            Profile = $fwProfile.Name
                            Enabled = $fwProfile.Enabled
                            DefaultInbound = $fwProfile.DefaultInboundAction
                            DefaultOutbound = $fwProfile.DefaultOutboundAction
                        } `
                        -MITRE @("T1562.004")
                }
            }
        } catch {
            Add-CheckError -Module "Network" -Check "Firewall status" -Reason "$_ (may need admin)"
        }
    } catch {
        Add-CheckError -Module "Network" -Check "Firewall Status" -Reason "$_"
    }

}

# ── Helpers used only by this module ──────────────────────────────────────────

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
