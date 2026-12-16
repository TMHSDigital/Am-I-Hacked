<# MODULE
Name: DefenseEvasion
Description: Defense Evasion & Anti-Forensics
Category: Security
Author: Am I Hacked Project
#>

function Get-ProfileSuspiciousPattern {
    <#
        Patterns in a PowerShell profile that point to injected download, decode or execution code. Lines of
        well-known prompt and shell tools (oh-my-posh, starship, zoxide, ...) that use Invoke-Expression to load
        their init script are ignored, and plain words such as "Download" or "hidden" no longer match on their own.
    #>
    param([string]$Content)
    $patterns = @(
        '\bIEX\b',
        'Invoke-Expression',
        '(?:^|[\s"''])-(?:e|ec|enc|encodedcommand)\s',
        'Net\.WebClient',
        '-WindowStyle\s+Hidden',
        '-(?:ExecutionPolicy|ep|exec)\s+Bypass',
        'New-Object\s+System\.Net',
        'DownloadString',
        'DownloadFile',
        'DownloadData',
        'Invoke-WebRequest',
        'Invoke-RestMethod',
        'Start-BitsTransfer',
        'FromBase64String'
    )
    $initTools = '(?:oh-my-posh|starship|zoxide|fnm|mise|rtx|thefuck|atuin|carapace|posh-git|winget|gh|kubectl|helm|az|conda)'
    # A known tool's init/completion line is ignored only when it has none of the download/decode markers
    $lines = @($Content -split "\r?\n" | Where-Object {
        $_ -notmatch '^\s*#' -and -not (
            $_ -match "(?i)\b$initTools(?:\.exe)?\b" -and
            $_ -match '(?i)\b(?:init|completion|hook|activate)\b' -and
            $_ -notmatch '(?i)https?://|WebClient|Net\.|FromBase64|Download|BitsTransfer|\biwr\b|\birm\b|Invoke-WebRequest|Invoke-RestMethod|;|(?:^|[\s"''])-(?:e|ec|enc|encodedcommand)\s'
        )
    })
    $code = $lines -join "`n"
    return @($patterns | Where-Object { $code -match $_ })
}

function Invoke-DefenseEvasionChecks {

    # ── 1. Cleared Event Logs ────────────────────────────────────────────
    try {
        Write-Status "Checking for cleared event logs..."

        try {
            $logClears = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=1102 } -MaxEvents 10 -ErrorAction SilentlyContinue
            if ($logClears) {
                foreach ($evt in $logClears) {
                    $daysAgo = ((Get-Date) - $evt.TimeCreated).TotalDays
                    $severity = if ($daysAgo -le 30) { "CRITICAL" } else { "WARNING" }
                    $clearInfo = ConvertFrom-LogClearedXml $evt.ToXml()

                    Add-Finding -Severity $severity -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-SECURITY-LOG-CLEARED" -Key "$($evt.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss'))" `
                        -Title "Security Event Log Cleared: $($evt.TimeCreated.ToString('yyyy-MM-dd HH:mm'))" `
                        -Description "The Security event log was cleared on $(Format-Timestamp $evt.TimeCreated). Attackers clear logs to cover their tracks. Account: $($clearInfo.Account)." `
                        -Remediation "Investigate what happened around this time. Check other log sources (Application, System, PowerShell) for correlated activity." `
                        -Details @{
                            TimeCleared = $evt.TimeCreated
                            Account = $clearInfo.Account
                            DaysAgo = [math]::Round($daysAgo, 1)
                        } `
                        -MITRE @("T1070.001")
                }
            }

            $sysLogClears = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=104 } -MaxEvents 10 -ErrorAction SilentlyContinue
            if ($sysLogClears) {
                foreach ($evt in $sysLogClears) {
                    $clearInfo = ConvertFrom-LogClearedXml $evt.ToXml()
                    $clearedLog = if ($clearInfo.Channel) { $clearInfo.Channel } else { "unknown" }
                    Add-Finding -Severity "WARNING" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-EVENT-LOG-CLEARED" -Key "$clearedLog|$($evt.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss'))" `
                        -Title "Event Log Cleared: $clearedLog ($($evt.TimeCreated.ToString('yyyy-MM-dd')))" `
                        -Description "The '$clearedLog' event log was cleared on $(Format-Timestamp $evt.TimeCreated) by account: $(if ($clearInfo.Account) { $clearInfo.Account } else { 'unknown' })." `
                        -Remediation "Investigate why this log was cleared. Cross-reference with other system activity." `
                        -Details @{ LogName = $clearedLog; Account = $clearInfo.Account; TimeCleared = $evt.TimeCreated } `
                        -MITRE @("T1070.001")
                }
            }
        } catch {
            Add-CheckError -Module "DefenseEvasion" -Check "Event log clearing" -Reason "$_ (requires admin)"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "Cleared Event Logs" -Reason "$_"
    }

    # ── 2. AMSI Tampering ────────────────────────────────────────────────
    try {
        Write-Status "Checking AMSI integrity..."

        try {
            $disableAS = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
            if ($disableAS -and $disableAS.DisableAntiSpyware -eq 1) {
                Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-DEFENDER-POLICY-DISABLED" `
                    -Title "Windows Defender Disabled via Policy" `
                    -Description "Registry key 'DisableAntiSpyware' is set to 1. This completely disables Windows Defender. Malware commonly sets this to blind the system's primary AV." `
                    -Remediation "Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'DisableAntiSpyware'" `
                    -Details @{ Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"; Value = 1 } `
                    -MITRE @("T1562.001")
            }
        } catch {
            Write-Verbose "Could not check Defender DisableAntiSpyware policy: $_"
        }

        $amsiDll = "$env:SystemRoot\System32\amsi.dll"
        if (Test-Path $amsiDll) {
            $sig = Get-FileSignature -FilePath $amsiDll
            if (Test-SignatureUnknown $sig) {
                Write-Status "AMSI signature check unavailable (PS.Security module could not be loaded)." -Color DarkGray
            } elseif (-not $sig -or $sig.Status -ne "Valid") {
                Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-AMSI-DLL-SIGNATURE" `
                    -Title "AMSI DLL Signature Invalid" `
                    -Description "amsi.dll at '$amsiDll' does not have a valid digital signature (Status: $(if ($sig) { $sig.Status } else { 'Missing' })). This may indicate the AMSI interface has been tampered with to bypass script scanning." `
                    -Remediation "Run 'sfc /scannow' to restore the legitimate amsi.dll. Investigate how it was modified." `
                    -Details @{ Path = $amsiDll; SignatureStatus = if ($sig) { $sig.Status } else { "No signature" } } `
                    -MITRE @("T1562.001")
            }
        }

        try {
            $amsiProviders = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\AMSI\Providers" -ErrorAction SilentlyContinue
            if (-not $amsiProviders -or $amsiProviders.Count -eq 0) {
                Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-AMSI-NO-PROVIDERS" `
                    -Title "No AMSI Providers Registered" `
                    -Description "No AMSI providers found in the registry. This means script-based malware (PowerShell, VBScript, JScript) cannot be scanned at runtime." `
                    -Remediation "Re-register Windows Defender as an AMSI provider. Run 'sfc /scannow' and ensure Defender is properly installed." `
                    -MITRE @("T1562.001")
            }
        } catch {
            Write-Verbose "Could not enumerate AMSI providers: $_"
        }

        try {
            $amsiEnable = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Script\Settings" -Name "AmsiEnable" -ErrorAction SilentlyContinue
            if ($amsiEnable -and $amsiEnable.AmsiEnable -eq 0) {
                Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-AMSI-DISABLED" `
                    -Title "AMSI Explicitly Disabled via Registry" `
                    -Description "HKLM:\SOFTWARE\Microsoft\Windows Script\Settings!AmsiEnable is set to 0. This explicitly disables AMSI for Windows Script Host (VBScript, JScript), allowing malicious scripts to run without AV scanning." `
                    -Remediation "Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows Script\Settings' -Name 'AmsiEnable'" `
                    -Details @{ Key = "HKLM:\SOFTWARE\Microsoft\Windows Script\Settings\AmsiEnable"; Value = 0 } `
                    -MITRE @("T1562.001")
            }
        } catch {
            Write-Verbose "Could not check AMSI Windows Script Settings: $_"
        }

        try {
            $sbl = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
            if (-not $sbl -or -not $sbl.EnableScriptBlockLogging -or $sbl.EnableScriptBlockLogging -eq 0) {
                Add-Finding -Severity "INFO" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-PS-SCRIPTBLOCK-LOGGING" `
                    -Title "PowerShell Script Block Logging Not Enabled" `
                    -Description "Script block logging is not enabled via policy. When enabled, PowerShell logs all executed script blocks to the event log (Event ID 4104), which is valuable for detecting obfuscated or malicious scripts." `
                    -Remediation "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 1" `
                    -Details @{ Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging"; Value = "absent or 0" } `
                    -MITRE @("T1562.002")
            }
        } catch {
            Write-Verbose "Could not check ScriptBlockLogging policy: $_"
        }

        try {
            $ml = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ErrorAction SilentlyContinue
            if (-not $ml -or -not $ml.EnableModuleLogging -or $ml.EnableModuleLogging -eq 0) {
                Add-Finding -Severity "INFO" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-PS-MODULE-LOGGING" `
                    -Title "PowerShell Module Logging Not Enabled" `
                    -Description "Module logging is not enabled via policy. When enabled, PowerShell logs pipeline execution details to the event log (Event ID 4103), helping detect malicious module usage." `
                    -Remediation "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -Name EnableModuleLogging -Value 1" `
                    -Details @{ Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\EnableModuleLogging"; Value = "absent or 0" } `
                    -MITRE @("T1562.002")
            }
        } catch {
            Write-Verbose "Could not check ModuleLogging policy: $_"
        }

        try {
            $transcript = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" -ErrorAction SilentlyContinue
            if (-not $transcript -or -not $transcript.EnableTranscripting -or $transcript.EnableTranscripting -eq 0) {
                Add-Finding -Severity "INFO" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-PS-TRANSCRIPTION" `
                    -Title "PowerShell Transcription Not Enabled" `
                    -Description "PowerShell transcription is not enabled via policy. When enabled, PowerShell logs all input and output to text files, providing a full audit trail of PowerShell activity on the system." `
                    -Remediation "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' -Name EnableTranscripting -Value 1" `
                    -Details @{ Key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription\EnableTranscripting"; Value = "absent or 0" } `
                    -MITRE @("T1562.002")
            }
        } catch {
            Write-Verbose "Could not check Transcription policy: $_"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "AMSI Tampering" -Reason "$_"
    }

    # ── 3. Windows Defender Real-Time Protection ─────────────────────────
    try {
        Write-Status "Checking Defender real-time protection..."

        try {
            $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
            $otherAV = @()
            if ($mpStatus) {
                $runningMode = "$($mpStatus.AMRunningMode)"
                $defenderOff = (-not $mpStatus.RealTimeProtectionEnabled) -or (-not $mpStatus.AntivirusEnabled) -or ($runningMode -match 'Passive|Disabled')
                if ($defenderOff) { $otherAV = @(Get-ActiveThirdPartyAV) }
            }
            if ($mpStatus -and $otherAV.Count -gt 0) {
                Add-Finding -Severity "INFO" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-DEFENDER-PASSIVE" -Key "$($otherAV -join ', ')" `
                    -Title "Defender Passive; $($otherAV -join ', ') Active" `
                    -Description "Windows Defender is not providing real-time protection (running mode: $(if ($runningMode) { $runningMode } else { 'unknown' })), but another antivirus product is registered and enabled with Windows Security Center: $($otherAV -join ', '). Windows switches Defender to passive mode when a third-party antivirus is installed." `
                    -Remediation "No action needed if you installed $($otherAV -join ', ') yourself. If you did not, investigate the product and check Windows Security > Virus & threat protection." `
                    -Details @{
                        AMRunningMode = $runningMode
                        RealTimeProtection = $mpStatus.RealTimeProtectionEnabled
                        AntivirusEnabled = $mpStatus.AntivirusEnabled
                        ActiveProducts = $otherAV
                    } `
                    -MITRE @("T1562.001")
            } elseif ($mpStatus) {
                if (-not $mpStatus.RealTimeProtectionEnabled) {
                    Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-DEFENDER-REALTIME-DISABLED" `
                        -Title "Defender Real-Time Protection Disabled" `
                        -Description "Windows Defender real-time protection is disabled. The system has no active malware scanning." `
                        -Remediation "Set-MpPreference -DisableRealtimeMonitoring `$false" `
                        -Details @{
                            RealTimeProtection = $mpStatus.RealTimeProtectionEnabled
                            AntivirusEnabled = $mpStatus.AntivirusEnabled
                            AntispywareEnabled = $mpStatus.AntispywareEnabled
                        } `
                        -MITRE @("T1562.001")
                }

                if (-not $mpStatus.AntivirusEnabled) {
                    Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-ANTIVIRUS-DISABLED" `
                        -Title "Antivirus Engine Disabled" `
                        -Description "The Windows Defender antivirus engine is disabled." `
                        -Remediation "Re-enable Defender through Windows Security settings or Group Policy." `
                        -MITRE @("T1562.001")
                }

                $sigAge = $mpStatus.AntivirusSignatureAge
                if ($sigAge -gt 7) {
                    Add-Finding -Severity "WARNING" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-DEFENDER-SIGNATURES-OUTDATED" `
                        -Title "Defender Signatures Outdated ($sigAge days)" `
                        -Description "Antivirus definitions are $sigAge days old. Outdated signatures miss recent threats. Malware sometimes blocks update mechanisms." `
                        -Remediation "Update-MpSignature" `
                        -Details @{ SignatureAge = $sigAge; LastUpdate = $mpStatus.AntivirusSignatureLastUpdated } `
                        -MITRE @("T1562.001")
                }
            }
        } catch {
            Add-CheckError -Module "DefenseEvasion" -Check "Defender status" -Reason "$_ (may need admin)"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "Windows Defender Real-Time Protection" -Reason "$_"
    }

    # ── 4. ETW Tampering Indicators ──────────────────────────────────────
    try {
        Write-Status "Checking for ETW tampering..."

        try {
            $etwSecurity = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Security" -Name "Start" -ErrorAction SilentlyContinue
            if ($etwSecurity -and $etwSecurity.Start -ne 1) {
                Add-Finding -Severity "CRITICAL" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-ETW-SECURITY-AUTOLOGGER" `
                    -Title "Security ETW Autologger Disabled" `
                    -Description "The Security event log ETW autologger has been disabled (Start=$($etwSecurity.Start)). This prevents security events from being recorded, blinding audit and detection capabilities." `
                    -Remediation "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Security' -Name 'Start' -Value 1" `
                    -Details @{ CurrentValue = $etwSecurity.Start; ExpectedValue = 1 } `
                    -MITRE @("T1562.002")
            }
        } catch {
            Write-Verbose "Could not check ETW Security autologger: $_"
        }

        try {
            $disabledLoggers = @(
                "EventLog-Application",
                "EventLog-System"
            )
            foreach ($logger in $disabledLoggers) {
                $loggerReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\$logger" -Name "Start" -ErrorAction SilentlyContinue
                if ($loggerReg -and $loggerReg.Start -ne 1) {
                    Add-Finding -Severity "WARNING" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-ETW-AUTOLOGGER" -Key "$logger" `
                        -Title "ETW Autologger Disabled: $logger" `
                        -Description "The $logger ETW autologger has been disabled. This reduces system audit coverage." `
                        -Remediation "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\$logger' -Name 'Start' -Value 1" `
                        -MITRE @("T1562.002")
                }
            }
        } catch {
            Write-Verbose "Could not check ETW Application/System autologgers: $_"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "ETW Tampering Indicators" -Reason "$_"
    }

    # ── 5. Tamper Protection Check ───────────────────────────────────────
    try {
        Write-Status "Checking tamper protection..."

        try {
            $tamperProtection = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Defender\Features" -Name "TamperProtection" -ErrorAction SilentlyContinue
            if ($tamperProtection -and $tamperProtection.TamperProtection -ne 5) {
                Add-Finding -Severity "WARNING" -Category "DefenseEvasion" `
                    -RuleId "AIH-DE-TAMPER-PROTECTION" `
                    -Title "Tamper Protection Not Fully Enabled" `
                    -Description "Windows Defender Tamper Protection is not in the expected state (Value: $($tamperProtection.TamperProtection), Expected: 5). This makes it easier for malware to disable Defender." `
                    -Remediation "Enable Tamper Protection through Windows Security > Virus & threat protection settings." `
                    -MITRE @("T1562.001")
            }
        } catch {
            Write-Verbose "Could not check Defender TamperProtection: $_"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "Tamper Protection Check" -Reason "$_"
    }

    # ── 6. PowerShell Profile Injection ──────────────────────────────────
    try {
        Write-Status "Checking PowerShell profiles for injection..."

        try {
            # Profiles of both PowerShell editions and all hosts, not only those of the host running the scan;
            # other users' profiles are included when running as admin.
            $profilePaths = @(Get-PowerShellProfileCandidates -AllUsers:$script:IsAdmin)
            foreach ($hostProfile in @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)) {
                if ($hostProfile -and -not ($profilePaths | Where-Object { $_.Path -eq $hostProfile })) {
                    $profilePaths += [PSCustomObject]@{ Name = "$env:USERNAME ($(Split-Path $hostProfile -Leaf))"; Path = $hostProfile; Owner = $env:USERNAME }
                }
            }

            foreach ($psProfile in $profilePaths) {
                if (-not $psProfile.Path -or -not (Test-Path $psProfile.Path)) { continue }

                $content = Get-Content $psProfile.Path -Raw -ErrorAction SilentlyContinue
                if (-not $content) { continue }

                $matched = @(Get-ProfileSuspiciousPattern -Content $content)
                if ($matched) {
                    $fileInfo = Get-Item $psProfile.Path -ErrorAction SilentlyContinue
                    Add-Finding -Severity "WARNING" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-PS-PROFILE" -Key "$($psProfile.Path)" `
                        -Title "Suspicious PowerShell Profile: $($psProfile.Name)" `
                        -Description "The PowerShell profile '$($psProfile.Name)' (owner: $($psProfile.Owner)) at '$($psProfile.Path)' contains suspicious patterns. Attackers inject code into PS profiles to execute malicious commands on every PowerShell session. Matched patterns: $($matched -join ', ')." `
                        -Remediation "Review the profile content: Get-Content '$($psProfile.Path)'. Remove suspicious lines or rename the file." `
                        -Details @{
                            Path            = $psProfile.Path
                            ProfileName     = $psProfile.Name
                            Owner           = $psProfile.Owner
                            FileSize        = if ($fileInfo) { $fileInfo.Length } else { 0 }
                            LastModified    = if ($fileInfo) { $fileInfo.LastWriteTime } else { $null }
                            MatchedPatterns = $matched
                        } `
                        -MITRE @("T1546.013")
                }
            }
        } catch {
            Write-Verbose "Could not check PowerShell profiles: $_"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "PowerShell Profile Injection" -Reason "$_"
    }

    # ── 7. Certificate Store Anomaly Detection ───────────────────────────
    try {
        Write-Status "Checking root certificate store for anomalies..."

        try {
            $knownCAs = @(
                'Microsoft', 'DigiCert', 'GlobalSign', 'Comodo', 'Sectigo', 'VeriSign',
                'Symantec', 'GeoTrust', 'Thawte', "Let's Encrypt", 'ISRG Root', 'Entrust',
                'GoDaddy', 'Starfield', 'Amazon', 'Baltimore CyberTrust', 'Cybertrust',
                'QuoVadis', 'USERTrust', 'AAA Certificate Services', 'AddTrust', 'Certum',
                'CNNIC', 'D-TRUST', 'eMudhra', 'E-Tugra', 'Hongkong Post', 'SECOM',
                'SwissSign', 'T-TeleSec', 'TWCA', 'TeliaSonera', 'Actalis', 'Buypass',
                'Certigna', 'IdenTrust', 'NetLock', 'OISTE', 'WISeKey', 'SSL.com',
                'Trustwave', 'Staat der Nederlanden', 'Government', 'AC RAIZ', 'ACCVRAIZ',
                'CFCA', 'XRamp'
            )

            $trustedRoots = Get-TrustedRootThumbprints
            if (-not $trustedRoots.FromCtl) {
                Write-Status "Microsoft trusted root list (authroot CTL) not cached; falling back to CA name matching." -Color DarkGray
            }

            # Read the store directly: the Cert: drive is missing when Microsoft.PowerShell.Security fails to load
            $rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
            $rootStore.Open("ReadOnly")
            $rootCerts = @($rootStore.Certificates)
            $rootStore.Close()

            foreach ($cert in $rootCerts) {
                $isKnown = $trustedRoots.Thumbprints.ContainsKey($cert.Thumbprint)
                if (-not $isKnown -and -not $trustedRoots.FromCtl) {
                    $subjectOrFriendly = if ($cert.Subject) { $cert.Subject } else { $cert.FriendlyName }
                    foreach ($ca in $knownCAs) {
                        if ($subjectOrFriendly -like "*$ca*") { $isKnown = $true; break }
                    }
                }
                if (-not $isKnown) {
                    $displayName = Get-CertDisplayName $cert.Subject
                    Add-Finding -Severity "WARNING" -Category "DefenseEvasion" `
                        -RuleId "AIH-DE-UNKNOWN-ROOT-CA" -Key "$($cert.Thumbprint)" `
                        -Title "Unknown Root CA: $displayName" `
                        -Description "Root certificate '$($cert.Subject)' in LocalMachine\Root is not distributed by the Microsoft Trusted Root Program, shipped with Windows, or deployed by Group Policy. This could be a root added by installed software or a corporate proxy (benign), or a rogue certificate installed by malware to intercept HTTPS traffic via MITM." `
                        -Remediation "Review the certificate in certlm.msc. If unexpected, remove it: certutil -delstore Root $($cert.Thumbprint)" `
                        -Details @{
                            Subject      = $cert.Subject
                            Thumbprint   = $cert.Thumbprint
                            NotBefore    = $cert.NotBefore
                            NotAfter     = $cert.NotAfter
                            FriendlyName = $cert.FriendlyName
                            Issuer       = $cert.Issuer
                        } `
                        -MITRE @("T1553.004")
                }
            }
        } catch {
            Add-CheckError -Module "DefenseEvasion" -Check "Root certificate store" -Reason "$_"
        }
    } catch {
        Add-CheckError -Module "DefenseEvasion" -Check "Certificate Store Anomaly Detection" -Reason "$_"
    }

}
