<# MODULE
Name: FileSystem
Description: File System Red Flags
Category: Security
Author: Am I Hacked Project
#>

function Invoke-FileSystemChecks {
    # Each check runs on its own, so an unexpected error in one does not skip the rest.
    $checks = @(
        "Test-RecentSystemBinary",
        "Test-TempFile",
        "Test-AlternateDataStream",
        "Test-InfoStealerArtifact",
        "Test-AutorunPersistence",
        "Test-StartupFolder",
        "Test-AdvancedPersistence",
        "Test-ComHijacking",
        "Test-WmiPersistence",
        "Test-ScheduledTask",
        "Test-GhostScheduledTask",
        "Test-BitsJob",
        "Test-DefenderExclusion"
    )
    foreach ($check in $checks) {
        try {
            & $check
        } catch {
            Add-CheckError -Module "FileSystem" -Check $check -Reason "$_"
            Add-Finding -Severity "INFO" -Category "FileSystem" -RuleId "AIH-FS-CHECK-ERROR" -Key "$check" -Title "FileSystem Check Error: $check" `
                -Description "The $check check stopped with an error: $_" `
                -Remediation "The other FileSystem checks still ran. Re-run as Administrator, or report the error if it persists."
        }
    }
}

function Test-RecentSystemBinary {
    # ── 1. Recently Modified System Executables ──────────────────────────

    $maxAgeDays = $script:Config.FileSystemMaxAgeDays

    Write-Status "Checking for recently modified executables in system directories..."

    $systemDirs = @(
        "$env:SystemRoot\System32",
        "$env:SystemRoot\SysWOW64"
    )

    $cutoffDate = (Get-Date).AddDays(-$maxAgeDays)

    foreach ($dir in $systemDirs) {
        if (-not (Test-Path $dir)) { continue }

        try {
            $recentExes = Get-ChildItem $dir -Filter "*.exe" -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -gt $cutoffDate }

            foreach ($file in $recentExes) {
                $sig = Get-FileSignature -FilePath $file.FullName
                if (Test-SignatureUnknown $sig) { continue }
                if (-not $sig -or $sig.Status -ne "Valid") {
                    Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                        -RuleId "AIH-FS-MODIFIED-SYSTEM-EXE" -Key "$($file.FullName)" `
                        -Title "Modified Unsigned System Exe: $($file.Name)" `
                        -Description "File '$($file.FullName)' was modified within the last $maxAgeDays day(s) (Modified: $(Format-Timestamp $file.LastWriteTime)) and is NOT digitally signed. Modification of system executables is extremely suspicious." `
                        -Remediation "This may indicate a system binary was replaced by malware (DLL hijacking/binary replacement). Run 'sfc /scannow' and compare the file hash against known-good values." `
                        -Details @{
                            Path = $file.FullName
                            Size = Format-ByteSize $file.Length
                            Modified = $file.LastWriteTime
                            Created = $file.CreationTime
                            SignatureStatus = if ($sig) { $sig.Status } else { "No signature" }
                        } `
                        -MITRE @("T1036.005","T1574.001")
                }
            }

            $recentDlls = Get-ChildItem $dir -Filter "*.dll" -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -gt $cutoffDate }

            foreach ($file in $recentDlls) {
                $sig = Get-FileSignature -FilePath $file.FullName
                if (Test-SignatureUnknown $sig) { continue }
                if (-not $sig -or $sig.Status -ne "Valid") {
                    Add-Finding -Severity "WARNING" -Category "FileSystem" `
                        -RuleId "AIH-FS-MODIFIED-SYSTEM-DLL" -Key "$($file.FullName)" `
                        -Title "Modified Unsigned System DLL: $($file.Name)" `
                        -Description "DLL '$($file.FullName)' was modified within the last $maxAgeDays day(s) and lacks a valid signature. This could indicate DLL hijacking." `
                        -Remediation "Verify the file hash. Run 'sfc /scannow' to check system file integrity." `
                        -Details @{
                            Path = $file.FullName
                            Size = Format-ByteSize $file.Length
                            Modified = $file.LastWriteTime
                            SignatureStatus = if ($sig) { $sig.Status } else { "No signature" }
                        } `
                        -MITRE @("T1574.001")
                }
            }
        } catch {
            Write-Status "Could not scan $dir : $_" -Color Yellow
        }
    }
}

function Test-TempFile {
    # ── 2. Suspicious Files in Temp/AppData ──────────────────────────────

    $suspiciousExtensions = @($script:Config.SuspiciousTempExtensions)

    Write-Status "Scanning temp and AppData for suspicious files..."

    # Compared by long path, so an 8.3 TEMP (ADMINI~1) and its long form are walked once
    $tempDirs = @(Get-UniqueDirectory @($env:TEMP, "$env:LOCALAPPDATA\Temp", "$env:SystemRoot\Temp"))

    $suspiciousFiles = [System.Collections.ArrayList]::new()
    $tempLimitHit = @()
    $vtCandidates = [System.Collections.ArrayList]::new()
    $skippedSigned = [System.Collections.ArrayList]::new()

    foreach ($dir in $tempDirs) {
        try {
            # Whole tree, bounded by the number of files looked at rather than by depth
            $enumerated = @(Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First $script:TempScanFileLimit)
            if ($enumerated.Count -ge $script:TempScanFileLimit) { $tempLimitHit += $dir }
            $files = $enumerated |
                Where-Object {
                    $ext = $_.Extension.ToLowerInvariant()
                    $ext -in $suspiciousExtensions
                }

            foreach ($file in $files) {
                if ($file.Name -match '^ps-script-[0-9a-f\-]+\.ps1$') { continue }
                if ($file.Name -match '^remoteIpMoProxy_') { continue }  # PS implicit remoting proxy — scanner artifact

                # Nothing inside a temp folder is trusted by its folder name
                $severity = "WARNING"
                $sig = $null
                $sigUnknown = $false
                $versionInfo = $null

                if ($file.Extension -in @(".exe", ".dll", ".scr")) {
                    $sig = Get-FileSignature -FilePath $file.FullName
                    $versionInfo = Get-FileVersionInfo -FilePath $file.FullName

                    $isTrustedSigner = Test-IsTrustedSigner -Signature $sig
                    $hasValidSig = $sig -and $sig.Status -eq "Valid"
                    $sigUnknown = Test-SignatureUnknown $sig

                    if ($isTrustedSigner) {
                        $skippedSigned.Add($file) | Out-Null
                        continue
                    } elseif ($hasValidSig) {
                        $severity = "INFO"
                    } elseif ($sigUnknown) {
                        $severity = "WARNING"
                    } else {
                        # Unsigned, whatever company its version info claims
                        $severity = "CRITICAL"
                        $vtCandidates.Add($file) | Out-Null
                    }
                }

                $doubleExt = $false
                $nameParts = $file.Name -split '\.'
                if ($nameParts.Count -ge 3) {
                    $deceptiveExts = @('.pdf','.doc','.docx','.xls','.xlsx','.ppt','.pptx','.jpg','.jpeg','.png','.gif','.bmp','.txt','.csv','.zip','.rar','.7z','.mp3','.mp4','.avi','.mov','.htm','.html','.rtf','.odt','.iso')
                    $secondToLast = ".$($nameParts[-2])"
                    if ($deceptiveExts -contains $secondToLast.ToLowerInvariant()) {
                        $doubleExt = $true
                    }
                }
                if ($doubleExt) { $severity = "CRITICAL" }

                $suspiciousFiles.Add($file) | Out-Null

                Add-Finding -Severity $severity -Category "FileSystem" `
                    -RuleId "AIH-FS-TEMP-FILE" -Key "$($file.FullName)" `
                    -Title "Suspicious File in Temp: $($file.Name)" `
                    -Description "Found '$($file.Name)' in '$($file.DirectoryName)'. $(if ($doubleExt) { 'WARNING: Double extension detected!' }) Size: $(Format-ByteSize $file.Length), Modified: $(Format-Timestamp $file.LastWriteTime).$(if ($versionInfo -and $versionInfo.CompanyName) { " Company: $($versionInfo.CompanyName).$(if (-not $hasValidSig -and -not $sigUnknown -and (Test-IsTrustedCompany $versionInfo.CompanyName)) { ' UNSIGNED.' })" })" `
                    -Remediation "Investigate this file. Check its hash on VirusTotal. If you didn't create it, delete it." `
                    -Target @{ Path = "$($file.FullName)" } `
                    -Details @{
                        Path = $file.FullName
                        Size = Format-ByteSize $file.Length
                        Modified = $file.LastWriteTime
                        Created = $file.CreationTime
                        DoubleExtension = $doubleExt
                        SignatureStatus = if ($sig) { $sig.Status } else { "Not checked" }
                        VersionInfo = $versionInfo
                    } `
                    -MITRE @("T1204.002")
            }
        } catch {
            Write-Status "Error scanning $dir : $_" -Color Yellow
        }
    }

    if ($skippedSigned.Count -gt 0) {
        Add-Finding -Severity "INFO" -Category "FileSystem" `
            -RuleId "AIH-FS-SIGNED-APP-FILES-SKIPPED" `
            -Title "Signed Files in App Directories: $($skippedSigned.Count) skipped" `
            -Description "$($skippedSigned.Count) validly signed files in known application directories were skipped. These are typically legitimate." `
            -Remediation "No action needed. Review the list if you suspect tampering." `
            -Details @{
                Count = $skippedSigned.Count
                SamplePaths = ($skippedSigned | Select-Object -First 10 | ForEach-Object { $_.FullName })
            }
    }

    Write-Status "Found $($suspiciousFiles.Count) suspicious files ($($skippedSigned.Count) signed files in known app dirs skipped)."

    # ── 3. VirusTotal Hash Lookups ───────────────────────────────────────

    $vtKey = $script:Config.VirusTotalAPIKey
    if (-not $script:OfflineMode -and $vtKey -and $vtCandidates.Count -gt 0) {
        Write-Status "Checking file hashes against VirusTotal..."

        Invoke-VirusTotalLookups -Files $vtCandidates -ApiKey $vtKey -MaxLookups ([int]$script:Config.MaxVTLookups)
    } elseif ($script:OfflineMode -and $vtCandidates.Count -gt 0) {
        Add-Finding -Severity "INFO" -Category "FileSystem" `
            -RuleId "AIH-FS-VT-SKIPPED-OFFLINE" `
            -Title "VirusTotal Check Skipped (Offline Mode)" `
            -Description "Found $($vtCandidates.Count) unsigned executables in temp directories but offline mode is enabled."
    } elseif ($vtCandidates.Count -gt 0) {
        Add-Finding -Severity "INFO" -Category "FileSystem" `
            -RuleId "AIH-FS-VT-SKIPPED-NO-KEY" `
            -Title "VirusTotal Check Skipped (No API Key)" `
            -Description "Found $($vtCandidates.Count) unsigned executables in temp directories but no VirusTotal API key is configured." `
            -Remediation "Get a free API key at https://www.virustotal.com/ and add it to config.json as 'VirusTotalAPIKey'."
    }
    if ($tempLimitHit.Count -gt 0) {
        Add-Finding -Severity "INFO" -Category "FileSystem" -RuleId "AIH-FS-TEMP-SCAN-LIMIT" -Key "$($tempLimitHit -join ';')" `
            -Title "Temp Scan Stopped at $($script:TempScanFileLimit) Files" `
            -Description "Temp folders with more than $($script:TempScanFileLimit) files were only partly scanned: $($tempLimitHit -join ', '). Files beyond the limit were not checked." `
            -Remediation "Clean up the temp folders (for example with Disk Cleanup) and scan again."
    }
}

function Test-AlternateDataStream {
    # ── 4. Alternate Data Streams ────────────────────────────────────────

    Write-Status "Checking for Alternate Data Streams (ADS)..."

    # Known Folder locations, so OneDrive-redirected Desktop/Documents are scanned too
    $adsScanDirs = @(Get-UniqueDirectory (@(Get-UserFolder Desktop) + @(Get-UserFolder Downloads) + @(Get-UserFolder Documents) + @($env:TEMP)))

    $adsCount = 0
    foreach ($dir in $adsScanDirs) {
        try {
            $files = Get-ChildItem $dir -File -ErrorAction SilentlyContinue
            foreach ($file in $files) {
                $benignStreams = @(':$DATA', 'Zone.Identifier', 'StreamedFileState', 'encryptable', 'SummaryInformation', 'DocumentSummaryInformation', 'SmartScreen', 'motw')
                $streams = Get-Item $file.FullName -Stream * -ErrorAction SilentlyContinue |
                    Where-Object { $_.Stream -notin $benignStreams }

                foreach ($stream in $streams) {
                    $adsCount++
                    $severity = "WARNING"

                    if ($stream.Stream -match '\.(exe|dll|vbs|ps1|bat|cmd|js)$') {
                        $severity = "CRITICAL"
                    }

                    Add-Finding -Severity $severity -Category "FileSystem" `
                        -RuleId "AIH-FS-ALTERNATE-DATA-STREAM" -Key "$($file.FullName):$($stream.Stream)" `
                        -Title "Alternate Data Stream: $($file.Name):$($stream.Stream)" `
                        -Description "File '$($file.FullName)' has a hidden Alternate Data Stream named '$($stream.Stream)' ($($stream.Length) bytes). ADS can be used to hide malicious payloads within innocent-looking files." `
                        -Remediation "Inspect the stream content: Get-Content $(ConvertTo-PSLiteral $file.FullName) -Stream $(ConvertTo-PSLiteral $stream.Stream). Remove with: Remove-Item $(ConvertTo-PSLiteral $file.FullName) -Stream $(ConvertTo-PSLiteral $stream.Stream)" `
                        -Details @{
                            FilePath = $file.FullName
                            StreamName = $stream.Stream
                            StreamSize = $stream.Length
                        } `
                        -MITRE @("T1564.004")
                }
            }
        } catch {
            Write-Verbose "Could not scan alternate data streams in $dir : $_"
        }
    }

    if ($adsCount -eq 0) {
        Write-Status "No suspicious Alternate Data Streams found."
    }
}

function Test-InfoStealerArtifact {
    # ── 5. Info-Stealer Artifact Scan ────────────────────────────────────

    Write-Status "Checking for info-stealer artifacts..."

    $browserProfiles = @(
        "$env:LOCALAPPDATA\Google\Chrome\User Data",
        "$env:APPDATA\Mozilla\Firefox\Profiles",
        "$env:LOCALAPPDATA\Microsoft\Edge\User Data",
        "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
    )

    foreach ($profileDir in $browserProfiles) {
        if (-not (Test-Path $profileDir)) { continue }
        try {
            $stagingFiles = Get-ChildItem $profileDir -Recurse -Depth 2 -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in @(".zip", ".rar", ".7z") -and $_.CreationTime -gt (Get-Date).AddDays(-7) }

            foreach ($archive in $stagingFiles) {
                Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                    -RuleId "AIH-FS-BROWSER-PROFILE-ARCHIVE" -Key "$($archive.FullName)" `
                    -Title "Suspicious Archive in Browser Profile: $($archive.Name)" `
                    -Description "Found archive '$($archive.Name)' ($(Format-ByteSize $archive.Length)) inside browser profile directory '$profileDir'. Info-stealers stage browser credential databases into archives for exfiltration." `
                    -Remediation "Investigate this file immediately. Check if your browser credentials have been exported. Change all saved passwords." `
                    -Details @{
                        Path = $archive.FullName
                        Size = Format-ByteSize $archive.Length
                        Created = $archive.CreationTime
                    } `
                    -MITRE @("T1555.003","T1560.001")
            }
        } catch {
            Write-Verbose "Could not scan browser profile '$profileDir': $_"
        }
    }

    $stealerPatterns = @("passwords.txt", "credentials.txt", "wallets.txt", "cookies.txt", "autofill.txt", "credit_cards.txt")
    try {
        $tempFiles = Get-ChildItem $env:TEMP -File -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -gt (Get-Date).AddDays(-3) }

        foreach ($f in $tempFiles) {
            if ($stealerPatterns -contains $f.Name.ToLowerInvariant()) {
                Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                    -RuleId "AIH-FS-STEALER-OUTPUT" -Key "$($f.FullName)" `
                    -Title "Stealer Output File: $($f.Name)" `
                    -Description "Found '$($f.Name)' in temp directory. This filename matches common info-stealer output patterns used to stage stolen credentials for exfiltration." `
                    -Remediation "Examine this file's contents, then delete it. Change all affected passwords immediately." `
                    -Details @{ Path = $f.FullName; Size = Format-ByteSize $f.Length; Created = $f.CreationTime } `
                    -MITRE @("T1555","T1005")
            }
        }
    } catch {
        Write-Verbose "Could not check info-stealer artifacts in temp: $_"
    }

    $walletPaths = @(
        "$env:APPDATA\Electrum\wallets",
        "$env:APPDATA\Exodus\exodus.wallet",
        "$env:APPDATA\Ethereum\keystore",
        "$env:APPDATA\atomic\Local Storage",
        "$env:APPDATA\Bitcoin\wallets"
    )
    foreach ($wp in $walletPaths) {
        if (-not (Test-Path $wp)) { continue }
        try {
            $recentAccess = Get-ChildItem $wp -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastAccessTime -gt (Get-Date).AddDays(-1) -and $_.LastWriteTime -lt (Get-Date).AddDays(-7) }

            if ($recentAccess.Count -gt 0) {
                Add-Finding -Severity "WARNING" -Category "FileSystem" `
                    -RuleId "AIH-FS-WALLET-ACCESS" -Key "$wp" `
                    -Title "Recent Crypto Wallet Access: $(Split-Path $wp -Leaf)" `
                    -Description "Wallet files in '$wp' were recently accessed ($($recentAccess.Count) files) but not recently modified. This can indicate credential harvesting by an info-stealer." `
                    -Remediation "Verify your wallet integrity. Consider moving funds to a new wallet generated on a clean system." `
                    -Details @{ Path = $wp; FilesAccessed = $recentAccess.Count } `
                    -MITRE @("T1005","T1555")
            }
        } catch {
            Write-Verbose "Could not check wallet file access at '$wp': $_"
        }
    }
}

function Test-AutorunPersistence {
    # ── 6. Persistence via Common Autorun Locations ──────────────────────

    Write-Status "Checking common persistence/autorun locations..."

    foreach ($prop in @(Get-RunKeyEntry)) {
        $key = $prop.Key
        $value = $prop.Value
        if (-not $value) { continue }

        $risk = Get-CommandLineRisk -CommandLine "$value" -Context Autorun
        $severity = $risk.Severity
        $suspicious = $risk.Suspicious

        if ($suspicious) {
            Add-Finding -Severity $severity -Category "FileSystem" `
                -RuleId "AIH-FS-AUTORUN-SUSPICIOUS" -Key "$key\$($prop.Name)" `
                -Title "Suspicious Autorun: $($prop.Name)" `
                -Description "Registry key '$key' contains a suspicious autorun entry '$($prop.Name)' with value: '$value'. This persistence mechanism will execute every time the system/user starts." `
                -Remediation "If you don't recognize this entry, remove it: Remove-ItemProperty -Path $(ConvertTo-PSLiteral $key) -Name $(ConvertTo-PSLiteral $prop.Name)" `
                -Details @{
                    RegistryKey = $key
                    EntryName = $prop.Name
                    Value = $value
                } `
                -MITRE @("T1547.001")
        } else {
            Add-Finding -Severity "INFO" -Category "FileSystem" `
                -RuleId "AIH-FS-AUTORUN" -Key "$key\$($prop.Name)" `
                -Title "Autorun Entry: $($prop.Name)" `
                -Description "Autorun at '$key': '$($prop.Name)' = '$value'" `
                -Details @{
                    RegistryKey = $key
                    EntryName = $prop.Name
                    Value = $value
                } `
                -MITRE @("T1547.001")
        }
    }
}

function Test-StartupFolder {
    # ── 6b. Startup Folder Executables ───────────────────────────────────

    Write-Status "Checking startup folder contents..."

    $startupFolders = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
    )
    $startupExtensions = @('.exe', '.bat', '.cmd', '.vbs', '.ps1', '.lnk')

    foreach ($startupFolder in $startupFolders) {
        if (-not (Test-Path $startupFolder)) { continue }
        try {
            $startupItems = Get-ChildItem $startupFolder -File -ErrorAction SilentlyContinue |
                Where-Object { $startupExtensions -contains $_.Extension.ToLowerInvariant() }

            foreach ($item in $startupItems) {
                Add-Finding -Severity "WARNING" -Category "FileSystem" `
                    -RuleId "AIH-FS-STARTUP-FOLDER" -Key "$($item.FullName)" `
                    -Title "Startup Folder Entry: $($item.Name)" `
                    -Description "Found '$($item.Name)' in startup folder '$startupFolder'. Files placed here execute automatically at user logon. Verify this is a legitimate application." `
                    -Remediation "If unexpected, remove: Remove-Item $(ConvertTo-PSLiteral $item.FullName)" `
                    -Details @{
                        Path     = $item.FullName
                        Folder   = $startupFolder
                        Size     = Format-ByteSize $item.Length
                        Modified = $item.LastWriteTime
                        Created  = $item.CreationTime
                    } `
                    -MITRE @("T1547.001")
            }
        } catch {
            Write-Verbose "Could not scan startup folder '$startupFolder': $_"
        }
    }
}

function Test-AdvancedPersistence {
    # ── 7. Advanced Persistence: IFEO, AppInit_DLLs, Winlogon ────────────

    Write-Status "Checking advanced persistence mechanisms..."

    try {
        $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        $ifeoKeys = Get-ChildItem $ifeoPath -ErrorAction SilentlyContinue
        foreach ($ifeoKey in $ifeoKeys) {
            $debugger = Get-ItemProperty $ifeoKey.PSPath -Name "Debugger" -ErrorAction SilentlyContinue
            if ($debugger -and $debugger.Debugger) {
                Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                    -RuleId "AIH-FS-IFEO-DEBUGGER" -Key "$($ifeoKey.PSChildName)" `
                    -Title "IFEO Debugger Hijack: $($ifeoKey.PSChildName)" `
                    -Description "Image File Execution Options for '$($ifeoKey.PSChildName)' has a Debugger set to '$($debugger.Debugger)'. This causes a different executable to run when the target is launched — a technique used for silent process injection and persistence." `
                    -Remediation "Remove-ItemProperty -Path $(ConvertTo-PSLiteral $ifeoKey.PSPath) -Name 'Debugger'" `
                    -Details @{
                        TargetExe = $ifeoKey.PSChildName
                        Debugger = $debugger.Debugger
                        RegistryPath = $ifeoKey.PSPath
                    } `
                    -MITRE @("T1546.012")
            }
        }
    } catch {
        Write-Verbose "Could not check IFEO debugger keys: $_"
    }

    try {
        $appInitReg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
        if ($appInitReg -and $appInitReg.LoadAppInit_DLLs -eq 1 -and $appInitReg.AppInit_DLLs) {
            Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                -RuleId "AIH-FS-APPINIT-DLLS" -Key "$($appInitReg.AppInit_DLLs)" `
                -Title "AppInit_DLLs Loaded: $($appInitReg.AppInit_DLLs)" `
                -Description "AppInit_DLLs is enabled and set to '$($appInitReg.AppInit_DLLs)'. These DLLs are loaded into every user-mode process, providing system-wide code injection — a powerful persistence and hooking mechanism." `
                -Remediation "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name 'LoadAppInit_DLLs' -Value 0" `
                -Details @{ DLLs = $appInitReg.AppInit_DLLs; LoadEnabled = $appInitReg.LoadAppInit_DLLs } `
                -MITRE @("T1546.010")
        }
    } catch {
        Write-Verbose "Could not check AppInit_DLLs: $_"
    }

    try {
        $winlogon = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
        if ($winlogon) {
            if ($winlogon.Shell -and $winlogon.Shell -ne "explorer.exe") {
                Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                    -RuleId "AIH-FS-WINLOGON-SHELL" `
                    -Title "Winlogon Shell Hijacked" `
                    -Description "Winlogon Shell is set to '$($winlogon.Shell)' instead of 'explorer.exe'. This controls what runs as the user's desktop shell — modification is a strong persistence indicator." `
                    -Remediation "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'Shell' -Value 'explorer.exe'" `
                    -Details @{ CurrentShell = $winlogon.Shell; ExpectedShell = "explorer.exe" } `
                    -MITRE @("T1547.004")
            }

            $expectedUserinit = "$env:SystemRoot\system32\userinit.exe,"
            if ($winlogon.Userinit -and $winlogon.Userinit.Trim() -ne $expectedUserinit -and $winlogon.Userinit.Trim() -ne $expectedUserinit.TrimEnd(',')) {
                Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                    -RuleId "AIH-FS-WINLOGON-USERINIT" `
                    -Title "Winlogon Userinit Modified" `
                    -Description "Winlogon Userinit is set to '$($winlogon.Userinit)' instead of the default. Additional entries execute at every logon — a persistence technique." `
                    -Remediation "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'Userinit' -Value $(ConvertTo-PSLiteral $expectedUserinit)" `
                    -Details @{ CurrentUserinit = $winlogon.Userinit; ExpectedUserinit = $expectedUserinit } `
                    -MITRE @("T1547.004")
            }
        }
    } catch {
        Write-Verbose "Could not check Winlogon keys: $_"
    }
}

function Test-ComHijacking {
    # ── 8. COM Hijacking ─────────────────────────────────────────────────

    Write-Status "Checking for COM object hijacking..."

    try {
        $knownComDlls = @('mscoree.dll', 'oleaut32.dll', 'shell32.dll', 'combase.dll', 'ole32.dll', 'actxprxy.dll')
        $comKeys = Get-ChildItem "HKCU:\Software\Classes\CLSID" -ErrorAction SilentlyContinue
        foreach ($clsid in $comKeys) {
            try {
                $inproc = Get-ItemProperty "$($clsid.PSPath)\InProcServer32" -ErrorAction SilentlyContinue
                if (-not $inproc) { continue }
                $dllPath = $inproc.'(default)'
                if (-not $dllPath) { continue }
                $dllPath = [Environment]::ExpandEnvironmentVariables("$dllPath".Trim().Trim('"'))

                if (-not [System.IO.Path]::IsPathRooted($dllPath)) {
                    $dllName = [System.IO.Path]::GetFileName($dllPath)
                    if ($knownComDlls -contains $dllName.ToLowerInvariant()) { continue }
                    $resolved = Join-Path $env:SystemRoot "System32\$dllPath"
                    if (Test-Path $resolved) {
                        $dllPath = $resolved
                    } else {
                        $resolved = Join-Path $env:SystemRoot "SysWOW64\$dllPath"
                        if (Test-Path $resolved) {
                            $dllPath = $resolved
                        } else {
                            continue
                        }
                    }
                }

                # Normalise first ("..", environment variables), then exempt only the admin-only system DLL folders;
                # everything else, Program Files and other Windows subfolders included, must carry a valid signature
                try { $dllPath = [System.IO.Path]::GetFullPath($dllPath) } catch { Write-Verbose "Unusual COM path '$dllPath': $_" }
                $systemDllDirs = @((Join-Path $env:SystemRoot "System32") + "\", (Join-Path $env:SystemRoot "SysWOW64") + "\")
                $inSystemDir = @($systemDllDirs | Where-Object { $dllPath.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) -and $dllPath.Substring($_.Length) -notmatch '\\' }).Count -gt 0
                if (-not $inSystemDir) {
                    if (-not (Test-Path $dllPath)) { continue }  # stale registration — file gone, can't be exploited
                    $comSig = Get-FileSignature -FilePath $dllPath
                    if ($comSig -and ($comSig.Status -eq "Valid" -or (Test-SignatureUnknown $comSig))) { continue }

                    Add-Finding -Severity "WARNING" -Category "FileSystem" `
                        -RuleId "AIH-FS-COM-HIJACK" -Key "$($clsid.PSChildName)" `
                        -Title "COM Hijack: $($clsid.PSChildName)" `
                        -Description "User-level COM object '$($clsid.PSChildName)' points to unsigned DLL '$dllPath' outside standard system directories." `
                        -Remediation "Remove-Item -Path $(ConvertTo-PSLiteral $clsid.PSPath) -Recurse" `
                        -Details @{
                            CLSID = $clsid.PSChildName
                            DLLPath = $dllPath
                            RegistryPath = $clsid.PSPath
                            SignatureStatus = if ($comSig) { $comSig.Status } else { "File not found" }
                        } `
                        -MITRE @("T1546.015")
                }
            } catch {
                Write-Verbose "Could not inspect CLSID '$($clsid.PSChildName)': $_"
            }
        }
    } catch {
        Write-Verbose "Could not enumerate HKCU COM CLSID keys: $_"
    }
}

function Test-WmiPersistence {
    # ── 9. WMI Persistence ───────────────────────────────────────────────

    Write-Status "Checking for WMI persistence subscriptions..."

    $wmiNamespaces = @("root\subscription", "root\default")

    foreach ($ns in $wmiNamespaces) {
        try {
            # Get-CimInstance works in Windows PowerShell 5.1 and PowerShell 7 (Get-WmiObject was removed in 6+)
            $wmiBindings = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop)
            $wmiCmdConsumers = @(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -ErrorAction Stop)
            $wmiScriptConsumers = @(Get-CimInstance -Namespace $ns -ClassName ActiveScriptEventConsumer -ErrorAction Stop)

            $nsLabel = if ($ns -eq "root\subscription") { "" } else { " [NON-STANDARD: $ns]" }
            $nsSeverity = "CRITICAL"  # persistence in root\default is as serious as in root\subscription

            foreach ($binding in $wmiBindings) {
                $filterRef = ConvertTo-WmiRefString $binding.Filter
                $consumerRef = ConvertTo-WmiRefString $binding.Consumer
                if (Test-IsDefaultWmiBinding -Filter $filterRef -Consumer $consumerRef) { continue }
                Add-Finding -Severity $nsSeverity -Category "FileSystem" `
                    -RuleId "AIH-FS-WMI-BINDING" -Key "$ns|$filterRef|$consumerRef" `
                    -Title "WMI Persistence Binding Found$nsLabel" `
                    -Description "WMI event subscription binding detected in '$ns': Filter='$filterRef' Consumer='$consumerRef'. WMI persistence survives reboots and is nearly invisible to standard tools — heavily used by advanced threats." `
                    -Remediation "Get-CimInstance -Namespace $(ConvertTo-PSLiteral $ns) -ClassName __FilterToConsumerBinding | Where-Object { `$_.Filter.Name -eq $(ConvertTo-PSLiteral $binding.Filter.Name) -and `$_.Consumer.Name -eq $(ConvertTo-PSLiteral $binding.Consumer.Name) } | Remove-CimInstance" `
                    -Details @{
                        Namespace = $ns
                        Filter = $filterRef
                        Consumer = $consumerRef
                    } `
                    -MITRE @("T1546.003")
            }

            if ($wmiCmdConsumers.Count -gt 0) {
                foreach ($consumer in $wmiCmdConsumers) {
                    Add-Finding -Severity $nsSeverity -Category "FileSystem" `
                        -RuleId "AIH-FS-WMI-COMMANDLINE-CONSUMER" -Key "$ns|$($consumer.Name)" `
                        -Title "WMI CommandLine Consumer: $($consumer.Name)$nsLabel" `
                        -Description "WMI CommandLineEventConsumer '$($consumer.Name)' in '$ns' executes: '$($consumer.CommandLineTemplate)'. This will run automatically when the associated WMI event fires." `
                        -Remediation "Get-CimInstance -Namespace $(ConvertTo-PSLiteral $ns) -ClassName CommandLineEventConsumer -Filter $(ConvertTo-PSLiteral "Name='$(ConvertTo-WqlString $consumer.Name)'") | Remove-CimInstance" `
                        -Details @{ Namespace = $ns; Name = $consumer.Name; Command = $consumer.CommandLineTemplate } `
                        -MITRE @("T1546.003")
                }
            }

            if ($wmiScriptConsumers.Count -gt 0) {
                foreach ($consumer in $wmiScriptConsumers) {
                    Add-Finding -Severity $nsSeverity -Category "FileSystem" `
                        -RuleId "AIH-FS-WMI-SCRIPT-CONSUMER" -Key "$ns|$($consumer.Name)" `
                        -Title "WMI Script Consumer: $($consumer.Name)$nsLabel" `
                        -Description "WMI ActiveScriptEventConsumer '$($consumer.Name)' in '$ns' runs script code when triggered. This is a fileless persistence mechanism." `
                        -Remediation "Get-CimInstance -Namespace $(ConvertTo-PSLiteral $ns) -ClassName ActiveScriptEventConsumer -Filter $(ConvertTo-PSLiteral "Name='$(ConvertTo-WqlString $consumer.Name)'") | Remove-CimInstance" `
                        -Details @{ Namespace = $ns; Name = $consumer.Name; ScriptingEngine = $consumer.ScriptingEngine } `
                        -MITRE @("T1546.003")
                }
            }
        } catch {
            Add-CheckError -Module "FileSystem" -Check "WMI subscriptions in $ns" -Reason (Get-WmiErrorReason $_)
        }
    }

    # Enumerate non-standard WMI namespaces under root\
    Write-Status "Enumerating WMI namespaces..."
    try {
        $standardNamespaces = @("subscription","cimv2","default","directory","Microsoft","WMI","SECURITY","RSOP","StandardCimv2","msdtc","Cli","nap","MSPS","SecurityCenter","SecurityCenter2","Interop","Hardware","ServiceModel","aspnet","Policy","HyperVCluster","virtualization","Appv","Intel","HP","MSCluster","MSFS","MicrosoftDfs","AccessLogging","PEH")
        $allNamespaces = @(Get-CimInstance -Namespace root -ClassName __Namespace -ErrorAction Stop)
        foreach ($nsObj in $allNamespaces) {
            $nsName = $nsObj.Name
            if ($nsName -notin $standardNamespaces) {
                Add-Finding -Severity "WARNING" -Category "FileSystem" `
                    -RuleId "AIH-FS-WMI-NAMESPACE" -Key "root\$nsName" `
                    -Title "Non-Standard WMI Namespace: root\$nsName" `
                    -Description "WMI namespace 'root\$nsName' is not a standard Windows namespace. Attackers create custom namespaces to store payloads and maintain persistence outside normal visibility." `
                    -Remediation "Investigate contents: Get-CimInstance -Namespace $(ConvertTo-PSLiteral "root\$nsName") -ClassName __Namespace -ErrorAction SilentlyContinue" `
                    -Details @{ Namespace = "root\$nsName" } `
                    -MITRE @("T1546.003")
            }
        }
    } catch {
        Add-CheckError -Module "FileSystem" -Check "WMI namespaces" -Reason (Get-WmiErrorReason $_)
    }
}

function Test-ScheduledTask {
    # ── 10. Scheduled Tasks Check ────────────────────────────────────────

    Write-Status "Checking scheduled tasks for suspicious entries..."

    try {
        $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.State -ne "Disabled" }

        # Known updaters, matched on the expanded executable path only (never the arguments), anchored to where
        # each one installs, and skipped only with a valid signature
        $knownLegitTaskExes = @(
            '^[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\OneDrive\\(?:[^\\]+\\)?OneDrive(?:Launcher|StandaloneUpdater)\.exe$',
            '^[A-Za-z]:\\Program Files(?: \(x86\))?\\Microsoft OneDrive\\(?:[^\\]+\\)?OneDrive(?:Launcher|StandaloneUpdater)\.exe$',
            '^[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\Programs\\Opera\\(?:[^\\]+\\)?opera_autoupdate\.exe$',
            '^[A-Za-z]:\\Users\\[^\\]+\\AppData\\Roaming\\Zoom\\bin\\Zoom\.exe$',
            '^[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Teams\\(?:[^\\]+\\)?Teams\.exe$',
            '^[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\(?!Temp\\)[^\\]+\\Update\.exe$'
        )

        foreach ($task in $tasks) {
            try {
                $actions = $task.Actions
                foreach ($action in $actions) {
                    $execute = $action.Execute
                    if (-not $execute) { continue }
                    $taskArgs = $action.Arguments

                    $suspicious = $false
                    $severity = "INFO"

                    # Known-legitimate updaters: executable path only, then a valid signature
                    $exePath = [Environment]::ExpandEnvironmentVariables("$execute").Trim().Trim('"')
                    if (@($knownLegitTaskExes | Where-Object { $exePath -match $_ }).Count -gt 0) {
                        $exeSig = Get-FileSignature -FilePath $exePath
                        if ($exeSig -and $exeSig.Status -eq "Valid") { continue }
                    }

                    $risk = Get-CommandLineRisk -CommandLine "$execute $taskArgs" -Context Task
                    $suspicious = $risk.Suspicious
                    $severity = Get-MaxSeverity $severity $risk.Severity

                    if ($suspicious) {
                        Add-Finding -Severity $severity -Category "FileSystem" `
                            -RuleId "AIH-FS-SCHEDULED-TASK" -Key "$($task.TaskPath)$($task.TaskName)" `
                            -Title "Suspicious Scheduled Task: $($task.TaskName)" `
                            -Description "Scheduled task '$($task.TaskName)' (Path: $($task.TaskPath)) executes: '$execute' with arguments: '$taskArgs'. This task runs as: $($task.Principal.UserId)." `
                            -Remediation "If you don't recognize this task, disable it: Disable-ScheduledTask -TaskName $(ConvertTo-PSLiteral $task.TaskName) -TaskPath $(ConvertTo-PSLiteral $task.TaskPath)" `
                            -Details @{
                                TaskName = $task.TaskName
                                TaskPath = $task.TaskPath
                                Execute = $execute
                                Arguments = $taskArgs
                                RunAs = $task.Principal.UserId
                                State = $task.State.ToString()
                            } `
                            -MITRE @("T1053.005")
                    }
                }
            } catch {
                Write-Verbose "Could not inspect task '$($task.TaskName)': $_"
            }
        }
    } catch {
        Add-CheckError -Module "FileSystem" -Check "Scheduled tasks" -Reason "$_"
    }
}

function Test-GhostScheduledTask {
    # ── 11. Ghost Scheduled Tasks (Registry-based) ───────────────────────

    Write-Status "Checking for ghost/hidden scheduled tasks..."

    try {
        $taskCachePath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
        if (Test-Path $taskCachePath) {
            # Full task paths (folder + name): a task hidden from the API must not hide behind a visible task's name
            $apiTaskPaths = @{}
            try {
                Get-ScheduledTask -ErrorAction Stop | ForEach-Object { $apiTaskPaths["$($_.TaskPath)$($_.TaskName)".ToLowerInvariant()] = $true }
            } catch {
                Add-CheckError -Module "FileSystem" -Check "Hidden scheduled tasks" -Reason "Get-ScheduledTask failed, so tasks hidden from it cannot be found: $_"
            }

            function Walk-TaskCache {
                param([string]$Path, [string]$TaskPathPrefix)
                $subKeys = Get-ChildItem $Path -ErrorAction SilentlyContinue
                foreach ($subKey in $subKeys) {
                    $taskName = $subKey.PSChildName
                    $fullTaskPath = "$TaskPathPrefix$taskName"

                    $sd = Get-ItemProperty $subKey.PSPath -Name "SD" -ErrorAction SilentlyContinue
                    $id = Get-ItemProperty $subKey.PSPath -Name "Id" -ErrorAction SilentlyContinue

                    if ($id -and $id.Id) {
                        if (-not $sd) {
                            Add-Finding -Severity "CRITICAL" -Category "FileSystem" `
                                -RuleId "AIH-FS-GHOST-TASK" -Key "$fullTaskPath" `
                                -Title "Ghost Task (Missing SD): $fullTaskPath" `
                                -Description "Scheduled task '$fullTaskPath' in the registry TaskCache has no Security Descriptor (SD value). Tasks without SD values are hidden from normal tools like Task Scheduler and schtasks. This is a known persistence technique." `
                                -Remediation "Investigate the task GUID $($id.Id) in HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$($id.Id)" `
                                -Details @{
                                    RegistryPath = $subKey.PSPath
                                    TaskGUID = $id.Id
                                    TaskPath = $fullTaskPath
                                } `
                                -MITRE @("T1053.005","T1564.004")
                        }

                        if ($apiTaskPaths.Count -gt 0 -and -not $apiTaskPaths.ContainsKey($fullTaskPath.ToLowerInvariant())) {
                            Add-Finding -Severity "WARNING" -Category "FileSystem" `
                                -RuleId "AIH-FS-HIDDEN-TASK" -Key "$fullTaskPath" `
                                -Title "Task Not Visible to API: $fullTaskPath" `
                                -Description "Scheduled task '$fullTaskPath' exists in the registry TaskCache but was not returned by Get-ScheduledTask. This may indicate a tampered or hidden task." `
                                -Remediation "Inspect the task registry entry at $($subKey.PSPath) and check the associated action in TaskCache\Tasks." `
                                -Details @{
                                    RegistryPath = $subKey.PSPath
                                    TaskGUID = $id.Id
                                    TaskPath = $fullTaskPath
                                } `
                                -MITRE @("T1053.005","T1564")
                        }
                    }

                    Walk-TaskCache -Path $subKey.PSPath -TaskPathPrefix "$fullTaskPath\"
                }
            }

            Walk-TaskCache -Path $taskCachePath -TaskPathPrefix "\"
        }
    } catch {
        Add-CheckError -Module "FileSystem" -Check "Ghost scheduled tasks" -Reason "$_ (may need admin)"
    }
}

function Get-UrlIpHost {
    <# The host of a URL when it is an IPv4 or IPv6 literal (http://1.2.3.4/x, http://[::1]/), else $null. #>
    param([string]$Url)
    if (-not $Url) { return $null }
    $uri = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri)) { return $null }
    $hostName = $uri.Host.Trim('[', ']')
    $ip = $null
    if ($uri.HostNameType -in @([UriHostNameType]::IPv4, [UriHostNameType]::IPv6) -and [ipaddress]::TryParse($hostName, [ref]$ip)) { return $ip.ToString() }
    return $null
}

function Test-BitsJob {
    # ── 12. BITS Job Abuse ───────────────────────────────────────────────

    Write-Status "Checking for suspicious BITS transfer jobs..."

    try {
        $bitsJobs = Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue
        if ($bitsJobs) {
            # Matched against the URL's host only: the domain itself or a subdomain of it, never a substring of the URL
            $knownUpdateDomains = @("mozilla.org", "mozilla.com", "mozilla.net", "google.com", "googleapis.com", "microsoft.com", "windowsupdate.com", "windows.com")
            $seenJobs = @{}

            foreach ($job in $bitsJobs) {
                $jobKey = "$($job.DisplayName)|$($job.JobId)"
                if ($seenJobs.ContainsKey($jobKey)) { continue }
                $seenJobs[$jobKey] = $true

                $suspicious = $false
                $severity = "INFO"
                $reasons = @()

                $url = $job.FileList | ForEach-Object { $_.RemoteName } | Select-Object -First 1
                if (-not $url) { $url = "" }

                $urlHost = $null
                $parsedUrl = $null
                if ($url -and [uri]::TryCreate($url, [UriKind]::Absolute, [ref]$parsedUrl)) { $urlHost = $parsedUrl.Host }
                if ($url -and -not (Test-IsHostInDomains -HostName $urlHost -Domains $knownUpdateDomains)) {
                    $suspicious = $true
                    $severity = "WARNING"
                    $reasons += "Non-standard URL"
                }

                if (Get-UrlIpHost $url) {
                    $suspicious = $true
                    $severity = "CRITICAL"
                    $reasons += "Raw IP target"
                }

                if ($job.JobState -in @("Suspended", "Error", "TransientError")) {
                    $suspicious = $true
                    if ($severity -ne "CRITICAL") { $severity = "WARNING" }
                    $reasons += "Abnormal state: $($job.JobState)"
                }

                if ($suspicious) {
                    Add-Finding -Severity $severity -Category "FileSystem" `
                        -RuleId "AIH-FS-BITS-JOB" -Key "$($job.DisplayName)" `
                        -Title "Suspicious BITS Job: $($job.DisplayName)" `
                        -Description "BITS transfer job '$($job.DisplayName)' flagged: $($reasons -join '; '). URL: '$url'. BITS jobs can be used for stealthy file downloads that survive reboots and bypass many security tools." `
                        -Remediation "Remove-BitsTransfer -BitsJob (Get-BitsTransfer -Name $(ConvertTo-PSLiteral $job.DisplayName) -AllUsers)" `
                        -Details @{
                            JobName = $job.DisplayName
                            JobState = $job.JobState
                            URL = $url
                            Owner = $job.OwnerAccount
                            CreationTime = $job.CreationTime
                            Reasons = $reasons
                        } `
                        -MITRE @("T1197")
                }
            }
        }
    } catch {
        Add-CheckError -Module "FileSystem" -Check "BITS jobs" -Reason "$_ (may need admin)"
    }
}

function Test-DefenderExclusion {
    # ── 13. Windows Defender Exclusions ──────────────────────────────────

    Write-Status "Checking Windows Defender exclusions..."

    try {
        $prefs = $null
        $prefsError = $null
        try { $prefs = Get-MpPreference -ErrorAction Stop } catch { $prefsError = $_ }

        $rawExclusions = @($prefs.ExclusionPath) + @($prefs.ExclusionProcess) + @($prefs.ExclusionExtension)
        if (-not $prefs) {
            Add-Finding -Severity "WARNING" -Category "FileSystem" `
                -RuleId "AIH-FS-DEFENDER-EXCLUSIONS-UNQUERYABLE" `
                -Title "Defender Exclusions Could Not Be Read" `
                -Description "Get-MpPreference failed ($(if ($prefsError) { $prefsError.Exception.Message } else { 'no result' })), so Defender exclusions could not be checked. This happens when Defender is stopped, removed or tampered with." `
                -Remediation "Check Windows Security > Virus & threat protection, and re-run the scan as Administrator." `
                -MITRE @("T1562.001")
        } elseif (@($rawExclusions | Where-Object { "$_" -match '^N/A:' }).Count -gt 0) {
            Add-Finding -Severity "INFO" -Category "FileSystem" `
                -RuleId "AIH-FS-DEFENDER-EXCLUSIONS-UNREADABLE" `
                -Title "Defender Exclusions Not Readable" `
                -Description "Windows Defender only shows its exclusion lists to administrators, so exclusions could not be checked in this session." `
                -Remediation "Re-run the scan from an elevated PowerShell session to inspect Defender exclusions." `
                -MITRE @("T1562.001")
        }

        $exclusionPaths = @(Select-MpExclusion $prefs.ExclusionPath)
        $exclusionProcesses = @(Select-MpExclusion $prefs.ExclusionProcess)
        $exclusionExtensions = @(Select-MpExclusion $prefs.ExclusionExtension)

        if ($exclusionPaths.Count -gt 0) {
            foreach ($path in $exclusionPaths) {
                $severity = "WARNING"
                if ($path -match "\\Temp\\" -or $path -match "\\AppData\\" -or $path -match "^[A-Za-z]:\\?$") {
                    $severity = "CRITICAL"
                }

                Add-Finding -Severity $severity -Category "FileSystem" `
                    -RuleId "AIH-FS-DEFENDER-EXCLUSION-PATH" -Key "$path" `
                    -Title "Defender Exclusion (Path): $path" `
                    -Description "Windows Defender is configured to exclude path '$path' from scanning. Attackers commonly add exclusions to hide malware." `
                    -Remediation "If you didn't add this exclusion, remove it: Remove-MpPreference -ExclusionPath $(ConvertTo-PSLiteral $path)" `
                    -Details @{ ExclusionType = "Path"; Value = $path } `
                    -MITRE @("T1562.001")
            }
        }

        if ($exclusionProcesses.Count -gt 0) {
            foreach ($proc in $exclusionProcesses) {
                Add-Finding -Severity "WARNING" -Category "FileSystem" `
                    -RuleId "AIH-FS-DEFENDER-EXCLUSION-PROCESS" -Key "$proc" `
                    -Title "Defender Exclusion (Process): $proc" `
                    -Description "Windows Defender excludes process '$proc' from scanning." `
                    -Remediation "Remove if unexpected: Remove-MpPreference -ExclusionProcess $(ConvertTo-PSLiteral $proc)" `
                    -Details @{ ExclusionType = "Process"; Value = $proc } `
                    -MITRE @("T1562.001")
            }
        }

        if ($exclusionExtensions.Count -gt 0) {
            foreach ($ext in $exclusionExtensions) {
                Add-Finding -Severity "WARNING" -Category "FileSystem" `
                    -RuleId "AIH-FS-DEFENDER-EXCLUSION-EXTENSION" -Key "$ext" `
                    -Title "Defender Exclusion (Extension): $ext" `
                    -Description "Windows Defender excludes all '*$ext' files from scanning." `
                    -Remediation "Remove if unexpected: Remove-MpPreference -ExclusionExtension $(ConvertTo-PSLiteral $ext)" `
                    -Details @{ ExclusionType = "Extension"; Value = $ext } `
                    -MITRE @("T1562.001")
            }
        }
    } catch {
        Add-CheckError -Module "FileSystem" -Check "Defender exclusions" -Reason "$_ (may need admin)"
    }
}

# ── Helpers used only by this module ──────────────────────────────────────────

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
