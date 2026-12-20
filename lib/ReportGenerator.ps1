<#
.SYNOPSIS
    Generates a polished HTML report from scan findings.
#>

function ConvertTo-HtmlText {
    <#
        Encodes a value for HTML element text and for quoted attribute values (<, >, &, " and ' become entities).
        Every value from the scan goes through this; none goes into the report's script, which is static.
    #>
    param([AllowNull()][object]$Value)
    return [System.Net.WebUtility]::HtmlEncode("$Value")
}

function ConvertTo-RemediationHtml {
    <#
        Remediation text as HTML, with each command it contains wrapped in a click-to-copy <code> element.
        Commands are found in the plain text and every piece is encoded afterwards, so a quote or & in a
        command is shown (and copied) as written.
    #>
    param([string]$Text)
    $psPattern = '(?:^|(?<=\s))((Remove-|Set-|Disable-|Enable-|Get-|Stop-|Start-|Update-|New-|Add-|Unregister-|Import-)[A-Za-z\-]+(?:\s+[^\r\n]*?)?)(?=\s*$|\.(?:\s|$))'
    $sysTools = 'sfc|netsh|reg|certutil|bitsadmin|wevtutil|bcdedit|sc|icacls|takeown|dism'
    # A system command in quotes ends at its closing quote; one without quotes ends at the end of the sentence
    $quotedSysPattern = "(?<=(['`"]))((?:$sysTools)\s+[^\r\n'`"]*?)(?=\1)"
    $sysPattern = @'
(?:^|(?<=[\s'"]))((sfc|netsh|reg|certutil|bitsadmin|wevtutil|bcdedit|sc|icacls|takeown|dism)\s+[^\r\n.]*?)(?=\s*$|\.(?:\s|$))
'@
    $spans = [System.Collections.Generic.List[object]]::new()
    foreach ($m in [regex]::Matches($Text, $psPattern)) { $spans.Add(@{ Start = $m.Groups[1].Index; End = $m.Groups[1].Index + $m.Groups[1].Length }) }
    foreach ($m in @([regex]::Matches($Text, $quotedSysPattern) | ForEach-Object { $_.Groups[2] }) + @([regex]::Matches($Text, $sysPattern.Trim()) | ForEach-Object { $_.Groups[1] })) {
        $start = $m.Index; $end = $start + $m.Length
        if (@($spans | Where-Object { $start -lt $_.End -and $end -gt $_.Start }).Count -eq 0) { $spans.Add(@{ Start = $start; End = $end }) }
    }
    $sb = [System.Text.StringBuilder]::new()
    $pos = 0
    foreach ($span in @($spans | Sort-Object { $_.Start })) {
        [void]$sb.Append((ConvertTo-HtmlText $Text.Substring($pos, $span.Start - $pos)))
        [void]$sb.Append('<code class="ps-cmd" onclick="copyCmd(this)">').Append((ConvertTo-HtmlText $Text.Substring($span.Start, $span.End - $span.Start))).Append('</code>')
        $pos = $span.End
    }
    [void]$sb.Append((ConvertTo-HtmlText $Text.Substring($pos)))
    return $sb.ToString()
}

function ConvertTo-FindingHtml {
    <# The markup for one finding in the report. #>
    param($Finding)
    $sevClass = ConvertTo-HtmlText "$($Finding.Severity)".ToLowerInvariant()

    $mitreHtml = ""
    if ($Finding.MITRE -and $Finding.MITRE.Count -gt 0) {
        $mitreHtml = "<span class='mitre-tags'>"
        foreach ($tid in $Finding.MITRE) {
            $urlPath = ConvertTo-HtmlText ("$tid" -replace '\.', '/')
            $mitreHtml += "<a class='mitre-badge' href='https://attack.mitre.org/techniques/$urlPath/' target='_blank' rel='noopener'>$(ConvertTo-HtmlText $tid)</a>"
        }
        $mitreHtml += "</span>"
    }

    $detailsHtml = ""
    if ($Finding.Details) {
        $detailsHtml = @"
                <div class="finding-details">
                    <button class="details-toggle" onclick="toggleDetails(this)">Show Technical Details</button>
                    <pre class="details-content" style="display:none;">$(ConvertTo-HtmlText ((ConvertTo-ExportValue $Finding.Details) | ConvertTo-Json -Depth 3))</pre>
                </div>
"@
    }

    $remediationHtml = ""
    if ($Finding.Remediation) {
        $remediationHtml = "<div class='finding-remediation'><span class='remediation-label'>Remediation:</span> $(ConvertTo-RemediationHtml $Finding.Remediation)</div>"
    }

    $ruleHtml = ""
    if ($Finding.RuleId) {
        $ruleHtml = "<div class='finding-rule' title='Use these in config Suppressions as rule / key'>rule <code>$(ConvertTo-HtmlText $Finding.RuleId)</code>"
        if ($Finding.Key) { $ruleHtml += " &middot; key <code>$(ConvertTo-HtmlText $Finding.Key)</code>" }
        $ruleHtml += "</div>"
    }

    return @"
                <div class="finding finding-$sevClass" data-severity="$sevClass" data-search="$(ConvertTo-HtmlText ("$($Finding.Title) $($Finding.RuleId) $($Finding.Key) $($Finding.Category)").ToLowerInvariant())">
                    <div class="finding-header">
                        <span class="sev-indicator sev-$sevClass"></span>
                        <span class="finding-severity">$(ConvertTo-HtmlText $Finding.Severity)</span>
                        <span class="finding-title">$(ConvertTo-HtmlText $Finding.Title)</span>
                        $(if ($Finding.PSObject.Properties["Change"] -and $Finding.Change -eq "New") { "<span class='change-badge'>NEW</span>" })
                        $mitreHtml
                    </div>
                    <div class="finding-body">
                        <p>$(ConvertTo-HtmlText $Finding.Description)</p>
                        $remediationHtml
                        $detailsHtml
                        $ruleHtml
                    </div>
                </div>
"@
}

function Generate-HtmlReport {
    param(
        [System.Collections.ArrayList]$Findings,
        [hashtable]$SystemInfo,
        [string]$OutputFile,
        [timespan]$Duration,
        [string]$Version,
        [int]$SuppressedCount = 0,
        [object[]]$CheckErrors = @(),
        [object[]]$SuppressedFindings = @(),
        $ScanChanges = $null
    )

    $sevCounts = Get-SeverityCounts $Findings
    $critCount = $sevCounts.Critical
    $warnCount = $sevCounts.Warning
    $infoCount = $sevCounts.Info
    $totalCount = $sevCounts.Total

    # Score weights: CRITICAL=-25, WARNING=-5, INFO=-0.5; result clamped to [0,100] (4+ criticals always score 0)
    $penalty = ($critCount * 25) + ($warnCount * 5) + ($infoCount * 0.5)
    $score = [math]::Max(0, [math]::Min(100, [math]::Round(100 - $penalty)))
    $scoreColor = if ($score -ge 80) { "#22c55e" } elseif ($score -ge 50) { "#f59e0b" } else { "#ef4444" }

    $CheckErrors = @($CheckErrors | Where-Object { $_ })
    $verdict = (Get-ScanVerdict -Critical $critCount -Warning $warnCount -CheckErrorCount $CheckErrors.Count).Verdict
    switch ($verdict) {
        "COMPROMISED" { $verdictColor = "#ef4444"; $verdictIcon = "critical"; $verdictMessage = "Critical indicators of compromise detected. Immediate action required." }
        "INCOMPLETE"  { $verdictColor = "#f59e0b"; $verdictIcon = "warning";  $verdictMessage = "$($CheckErrors.Count) check(s) could not run, so this scan cannot confirm the system is clean. See Scan Coverage below." }
        "SUSPICIOUS"  { $verdictColor = "#f59e0b"; $verdictIcon = "warning";  $verdictMessage = "Multiple warnings detected. Investigation recommended." }
        "CAUTION"     { $verdictColor = "#eab308"; $verdictIcon = "warning";  $verdictMessage = "Some warnings found. Review the findings below." }
        default       { $verdictColor = "#22c55e"; $verdictIcon = "check";    $verdictMessage = "No critical issues detected. Your system appears clean." }
    }

    $SuppressedFindings = @($SuppressedFindings | Where-Object { $_ })
    if ($SuppressedFindings.Count -gt 0) {
        $supCrit = @($SuppressedFindings | Where-Object { $_.Severity -eq "CRITICAL" }).Count
        $verdictMessage += " $($SuppressedFindings.Count) finding(s) were suppressed by config.json$(if ($supCrit) { ", including $supCrit CRITICAL" }); see Suppressed below."
    }
    $suppressedHtml = ""
    if ($SuppressedFindings.Count -gt 0) {
        $rows = ($SuppressedFindings | ForEach-Object {
            "<tr><td>$(ConvertTo-HtmlText $_.Severity)</td><td>$(ConvertTo-HtmlText $_.RuleId)</td><td>$(ConvertTo-HtmlText $_.Title)</td><td>$(ConvertTo-HtmlText $_.Key)</td><td>$(ConvertTo-HtmlText $_.Matched)</td><td>$(ConvertTo-HtmlText $_.Reason)</td></tr>"
        }) -join "`n"
        $suppressedHtml = "<details class=`"system-info suppressed-findings`"><summary>Suppressed ($($SuppressedFindings.Count)): findings hidden by config.json</summary><table><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Key</th><th>Matched by</th><th>Reason</th></tr>$rows</table></details>"
    }

    $coverageHtml = ""
    if ($CheckErrors.Count -gt 0) {
        $items = ($CheckErrors | ForEach-Object {
            "<li><strong>$(ConvertTo-HtmlText $_.Check)</strong> ($(ConvertTo-HtmlText $_.Module)): $(ConvertTo-HtmlText $_.Reason)</li>"
        }) -join "`n"
        $coverageHtml = "<div class=`"system-info scan-coverage`"><div><span class=`"label`">Scan Coverage</span><span class=`"value`">These checks could not run. Re-run as Administrator, or investigate why they failed.</span></div><ul>$items</ul></div>"
    }

    $categories = $Findings | Group-Object Category | Sort-Object @{
        Expression = {
            $group = $_
            $maxSev = "INFO"
            foreach ($f in $group.Group) {
                if ($f.Severity -eq "CRITICAL") { $maxSev = "CRITICAL"; break }
                if ($f.Severity -eq "WARNING") { $maxSev = "WARNING" }
            }
            switch ($maxSev) { "CRITICAL" { 0 } "WARNING" { 1 } "INFO" { 2 } }
        }
    }

    # Built once with a StringBuilder: appending to a string copies everything so far for every finding
    $findingsSb = [System.Text.StringBuilder]::new()
    foreach ($cat in $categories) {
        $catCounts = Get-SeverityCounts $cat.Group
        $catCrit = $catCounts.Critical
        $catWarn = $catCounts.Warning
        $catInfo = $catCounts.Info

        $catDisplayName = ConvertTo-HtmlText $(if ($script:CategoryDisplayNames.ContainsKey($cat.Name)) { $script:CategoryDisplayNames[$cat.Name] } else { $cat.Name })

        [void]$findingsSb.Append(@"
        <div class="category-section">
            <div class="category-header" onclick="toggleCategory(this)">
                <div class="category-title">
                    <h2>$catDisplayName</h2>
                    <div class="category-badges">
                        $(if ($catCrit -gt 0) { "<span class='badge badge-critical'>$catCrit CRITICAL</span>" })
                        $(if ($catWarn -gt 0) { "<span class='badge badge-warning'>$catWarn WARNING</span>" })
                        $(if ($catInfo -gt 0) { "<span class='badge badge-info'>$catInfo INFO</span>" })
                    </div>
                </div>
                <span class="toggle-icon">&#x25BC;</span>
            </div>
            <div class="category-body">
"@)

        $sortedFindings = $cat.Group | Sort-Object @{
            Expression = { switch ($_.Severity) { "CRITICAL" { 0 } "WARNING" { 1 } "INFO" { 2 } } }
        }

        foreach ($finding in $sortedFindings) {
            [void]$findingsSb.Append((ConvertTo-FindingHtml $finding))
        }

        [void]$findingsSb.Append(@"
            </div>
        </div>
"@)
    }
    $findingsHtml = $findingsSb.ToString()

    $categoryChartHtml = ""
    if ($categories.Count -gt 0) {
        $maxCatCount = ($categories | ForEach-Object { $_.Count } | Measure-Object -Maximum).Maximum
        $chartRows = [System.Text.StringBuilder]::new()
        foreach ($cat in $categories) {
            $catCountsC = Get-SeverityCounts $cat.Group
            $catCritC  = $catCountsC.Critical
            $catWarnC  = $catCountsC.Warning
            $catInfoC  = $catCountsC.Info
            $catTotalC = $cat.Count

            $catChartName = ConvertTo-HtmlText $(if ($script:CategoryDisplayNames.ContainsKey($cat.Name)) { $script:CategoryDisplayNames[$cat.Name] } else { $cat.Name })

            $critPct = if ($maxCatCount -gt 0) { [math]::Round(($catCritC / $maxCatCount) * 100, 1) } else { 0 }
            $warnPct = if ($maxCatCount -gt 0) { [math]::Round(($catWarnC / $maxCatCount) * 100, 1) } else { 0 }
            $infoPct = if ($maxCatCount -gt 0) { [math]::Round(($catInfoC / $maxCatCount) * 100, 1) } else { 0 }

            $critSeg = if ($catCritC -gt 0) { "<div class='chart-bar-segment' style='width:${critPct}%;background:var(--critical)'></div>" } else { "" }
            $warnSeg = if ($catWarnC -gt 0) { "<div class='chart-bar-segment' style='width:${warnPct}%;background:var(--warning)'></div>" } else { "" }
            $infoSeg = if ($catInfoC -gt 0) { "<div class='chart-bar-segment' style='width:${infoPct}%;background:var(--info)'></div>" } else { "" }

            [void]$chartRows.Append("<div class='chart-row'><span class='chart-label'>$catChartName</span><div class='chart-bar-bg'>$critSeg$warnSeg$infoSeg</div><span class='chart-count'>$catTotalC</span></div>")
        }
        $categoryChartHtml = "<div class='category-chart'>$($chartRows.ToString())</div>"
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
    <title>Am I Hacked? -- Security Report</title>
    <style>
        :root { --verdict: $verdictColor; --verdict-a05: ${verdictColor}05; --verdict-a06: ${verdictColor}06; --verdict-a08: ${verdictColor}08; --verdict-a10: ${verdictColor}10; --verdict-a18: ${verdictColor}18; --verdict-a40: ${verdictColor}40; }
$(Get-ReportStyle)
    </style>
</head>
<body>
    <div class="container">
        <div class="report-header">
            <h1>AM I HACKED?</h1>
            <div class="subtitle">Security Assessment Report &mdash; v$(ConvertTo-HtmlText $Version)</div>
            <div class="header-actions">
                <button class="header-btn" onclick="toggleTerminalMode(this)">Terminal Mode</button>
                <button class="header-btn" onclick="expandAll()">Expand All</button>
                <button class="header-btn" onclick="collapseAll()">Collapse All</button>
                <button class="header-btn" onclick="window.print()">Print</button>
            </div>
        </div>

        <div class="verdict-banner" data-verdict="${verdict}" data-critical="${critCount}" data-warning="${warnCount}" data-info="${infoCount}">
            <div class="verdict-icon icon-${verdictIcon}">$(switch ($verdictIcon) { "check" { "&#x2713;" } "warning" { "!" } "critical" { "&#x2715;" } })</div>
            <div class="verdict-label">${verdict}</div>
            <div class="verdict-message">$(ConvertTo-HtmlText $verdictMessage)</div>
        </div>

        <div class="score-section">
            <div class="score-ring-wrap">
                <div class="score-ring-container">
                    <svg class="score-ring" viewBox="0 0 120 120" width="110" height="110">
                        <circle class="score-ring-bg" cx="60" cy="60" r="52"/>
                        <circle class="score-ring-fill" cx="60" cy="60" r="52"
                            stroke="${scoreColor}"
                            stroke-dasharray="326.73"
                            stroke-dashoffset="326.73"
                            data-target="$([math]::Round(326.73 * (1 - $score / 100), 2))"/>
                    </svg>
                    <div class="score-value" style="color:${scoreColor}">${score}</div>
                </div>
                <div class="score-label">Security Score</div>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card stat-critical">
                <div class="stat-value">${critCount}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card stat-warning">
                <div class="stat-value">${warnCount}</div>
                <div class="stat-label">Warnings</div>
            </div>
            <div class="stat-card stat-info">
                <div class="stat-value">${infoCount}</div>
                <div class="stat-label">Info</div>
            </div>
            <div class="stat-card stat-total">
                <div class="stat-value">${totalCount}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            $(if ($ScanChanges) { "<div class=`"stat-card stat-changes`"><div class=`"stat-value`">$($ScanChanges.New) / $(@($ScanChanges.Resolved).Count)</div><div class=`"stat-label`">New / Resolved since last scan</div></div>" })
            $(if ($SuppressedCount -gt 0) { "<div class=`"stat-card stat-suppressed`"><div class=`"stat-value`">$SuppressedCount</div><div class=`"stat-label`">Suppressed</div></div>" })
        </div>

        ${categoryChartHtml}

        ${coverageHtml}

        ${suppressedHtml}

        <div class="system-info">
            <div><span class="label">Computer</span><span class="value">$(ConvertTo-HtmlText $SystemInfo.ComputerName)</span></div>
            <div><span class="label">User</span><span class="value">$(ConvertTo-HtmlText "$($SystemInfo.Domain)\$($SystemInfo.UserName)")</span></div>
            <div><span class="label">OS</span><span class="value">$(ConvertTo-HtmlText $SystemInfo.OSVersion)</span></div>
            <div><span class="label">Build</span><span class="value">$(ConvertTo-HtmlText $SystemInfo.OSBuild)</span></div>
            <div><span class="label">Admin</span><span class="value">$(if ($SystemInfo.IsAdmin) { 'Yes' } else { 'No' })</span></div>
            <div><span class="label">Scan Time</span><span class="value">$($SystemInfo.ScanTime.ToString('yyyy-MM-dd HH:mm:ss'))</span></div>
            <div><span class="label">Duration</span><span class="value">$([math]::Round($Duration.TotalSeconds, 1))s</span></div>
            <div><span class="label">PowerShell</span><span class="value">$(ConvertTo-HtmlText $SystemInfo.PSVersion)</span></div>
        </div>

        <div class="filter-bar">
            <button class="filter-btn active" onclick="filterFindings(this, 'all')">All ($totalCount)</button>
            <button class="filter-btn" onclick="filterFindings(this, 'critical')">Critical ($critCount)</button>
            <button class="filter-btn" onclick="filterFindings(this, 'warning')">Warning ($warnCount)</button>
            <button class="filter-btn" onclick="filterFindings(this, 'info')">Info ($infoCount)</button>
            <input id="finding-search" class="filter-search" type="search" placeholder="Search title, rule ID, key..." aria-label="Search findings" oninput="applyFilters()">
        </div>

        ${findingsHtml}

        <div class="report-footer">
            <p><strong>Am I Hacked?</strong> v$(ConvertTo-HtmlText $Version) &mdash; $($SystemInfo.ScanTime.ToString('yyyy-MM-dd HH:mm:ss'))</p>
            <p>This report is a point-in-time assessment. It does not guarantee security.</p>
            <p style="margin-top:0.5rem;"><a href="https://github.com/TMHSDigital/Am-I-Hacked">github.com/TMHSDigital/Am-I-Hacked</a></p>
        </div>
    </div>

    <div class="toast" id="copyToast">Copied to clipboard</div>

    <script>
$(Get-ReportScript)
    </script>
</body>
</html>
"@

    Write-OutputFile -Path $OutputFile -Content $html
    Write-Status "HTML report generated: $OutputFile"
}

function Get-ReportStyle {
    <# The report's static CSS. The verdict colour comes from custom properties (--verdict, --verdict-aNN) set in the page. #>
    return @'

        :root {
            --bg-primary: #0d0f14;
            --bg-secondary: #141720;
            --bg-card: #1a1d2a;
            --bg-card-hover: #21253a;
            --border: #262a3d;
            --border-subtle: #1e2235;
            --text-primary: #e8e8ec;
            --text-secondary: #a0a0b0;
            --text-muted: #6b6b80;
            --critical: #f04444;
            --critical-bg: rgba(240,68,68,0.05);
            --critical-border: rgba(240,68,68,0.15);
            --warning: #eba020;
            --warning-bg: rgba(235,160,32,0.05);
            --warning-border: rgba(235,160,32,0.15);
            --info: #4488ee;
            --info-bg: rgba(68,136,238,0.05);
            --info-border: rgba(68,136,238,0.15);
            --green: #22c55e;
            --accent: #7c6cf0;
            --accent-border: rgba(124,108,240,0.25);
        }

        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.65;
            min-height: 100vh;
            -webkit-font-smoothing: antialiased;
        }

        /* -- Terminal Mode -- */
        body.terminal-mode {
            background-image:
                radial-gradient(ellipse at 20% 50%, rgba(124,108,240,0.04) 0%, transparent 50%),
                radial-gradient(ellipse at 80% 20%, rgba(240,68,68,0.03) 0%, transparent 50%);
        }

        body.terminal-mode::after {
            content: '';
            position: fixed;
            top: 0; left: 0; right: 0; bottom: 0;
            background: repeating-linear-gradient(
                0deg, rgba(0,0,0,0.05) 0px, rgba(0,0,0,0.05) 1px, transparent 1px, transparent 3px
            );
            pointer-events: none;
            z-index: 9999;
        }

        body.terminal-mode .report-header h1 {
            background: linear-gradient(135deg, var(--critical) 0%, #b388ff 50%, var(--info) 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }

        body.terminal-mode .verdict-banner { animation: verdict-pulse 4s ease-in-out infinite; }
        body.terminal-mode .finding-critical { border-left-color: #ff2244; }
        body.terminal-mode .finding-critical:hover { box-shadow: -4px 0 16px rgba(255,34,68,0.12); }
        body.terminal-mode .category-section:hover { border-color: rgba(124,108,240,0.3); }

        @keyframes verdict-pulse {
            0%, 100% { box-shadow: 0 0 20px var(--verdict-a10), 0 0 60px var(--verdict-a05); }
            50% { box-shadow: 0 0 30px var(--verdict-a18), 0 0 80px var(--verdict-a08); }
        }

        .container {
            max-width: 1060px;
            margin: 0 auto;
            padding: 2.5rem 2rem;
        }

        /* -- Header -- */
        .report-header {
            text-align: center;
            padding: 3rem 0 2.5rem;
            border-bottom: 1px solid var(--border);
            margin-bottom: 2.5rem;
        }

        .report-header h1 {
            font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
            font-size: 2.4rem;
            font-weight: 900;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            margin-bottom: 0.5rem;
            color: var(--text-primary);
        }

        .report-header .subtitle {
            font-size: 0.85rem;
            color: var(--text-muted);
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            letter-spacing: 0.02em;
        }

        .header-actions {
            display: flex;
            justify-content: center;
            gap: 0.5rem;
            margin-top: 1.25rem;
        }

        .header-btn {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.7rem;
            padding: 0.4rem 0.85rem;
            border-radius: 4px;
            border: 1px solid var(--border);
            background: var(--bg-card);
            color: var(--text-muted);
            cursor: pointer;
            transition: all 0.2s;
            letter-spacing: 0.02em;
        }
        .header-btn:hover { background: var(--bg-card-hover); color: var(--text-primary); }
        .header-btn.active { border-color: var(--accent); color: var(--accent); }

        /* -- Verdict Banner -- */
        .verdict-banner {
            background: var(--bg-secondary);
            border: 1px solid var(--verdict-a40);
            border-radius: 10px;
            padding: 2.5rem 2rem;
            text-align: center;
            margin-bottom: 2.5rem;
            position: relative;
            overflow: hidden;
        }

        .verdict-banner::before {
            content: '';
            position: absolute;
            top: -50%; left: -50%; width: 200%; height: 200%;
            background: radial-gradient(circle, var(--verdict-a06) 0%, transparent 70%);
            pointer-events: none;
        }

        .verdict-icon {
            width: 48px; height: 48px;
            border-radius: 50%;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 1rem;
            font-size: 1.5rem;
            font-weight: 700;
            color: white;
        }

        .verdict-icon.icon-check { background: var(--green); }
        .verdict-icon.icon-warning { background: var(--warning); }
        .verdict-icon.icon-critical { background: var(--critical); }

        .verdict-label {
            font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
            font-size: 1.6rem;
            font-weight: 800;
            color: var(--verdict);
            margin-bottom: 0.5rem;
            letter-spacing: 0.15em;
            text-transform: uppercase;
        }

        .verdict-message { color: var(--text-secondary); font-size: 0.9rem; }

        /* -- Score Ring -- */
        .score-section {
            display: flex;
            justify-content: center;
            margin-bottom: 2.5rem;
        }
        .score-ring-wrap { text-align: center; }
        .score-ring-container { position: relative; width: 110px; height: 110px; }
        .score-ring { transform: rotate(-90deg); }
        .score-ring-bg { fill: none; stroke: var(--border); stroke-width: 7; }
        .score-ring-fill { fill: none; stroke-width: 7; stroke-linecap: round; transition: stroke-dashoffset 1.5s ease-out; }
        .score-value {
            position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%);
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace; font-size: 1.75rem; font-weight: 700;
        }
        .score-label {
            font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;
            letter-spacing: 0.1em; margin-top: 0.5rem;
        }

        /* -- Stats Grid -- */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 1rem;
            margin-bottom: 2.5rem;
        }

        .stat-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem 1rem;
            text-align: center;
            transition: border-color 0.3s;
        }
        .stat-card:hover { border-color: var(--accent); }

        .stat-value {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 2rem;
            font-weight: 700;
            line-height: 1;
            margin-bottom: 0.35rem;
        }

        .stat-label {
            font-size: 0.75rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.06em;
            font-weight: 500;
        }

        .stat-critical .stat-value { color: var(--critical); }
        .stat-warning .stat-value { color: var(--warning); }
        .stat-info .stat-value { color: var(--info); }
        .stat-total .stat-value { color: var(--text-primary); }
        .stat-suppressed .stat-value { color: var(--text-secondary); }

        /* -- Category Chart -- */
        .category-chart { background: var(--bg-card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.5rem; margin-bottom: 1.5rem; max-height: 200px; overflow-y: auto; }
        .chart-row { display: flex; align-items: center; gap: 0.75rem; padding: 0.3rem 0; font-size: 0.8rem; }
        .chart-label { flex: 0 0 200px; color: var(--text-secondary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .chart-bar-bg { flex: 1; height: 14px; background: var(--bg-secondary); border-radius: 4px; display: flex; overflow: hidden; }
        .chart-bar-segment { height: 100%; }
        .chart-count { flex: 0 0 2rem; text-align: right; color: var(--text-muted); font-size: 0.75rem; }

        /* -- System Info -- */
        .system-info {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 2.5rem;
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 1rem;
            font-size: 0.85rem;
        }

        .system-info div { display: flex; flex-direction: column; gap: 0.15rem; }
        .system-info .label { color: var(--text-muted); font-size: 0.65rem; text-transform: uppercase; letter-spacing: 0.08em; font-weight: 600; }
        .system-info .value { font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace; font-size: 0.8rem; color: var(--text-primary); }

        /* -- Filter Controls -- */
        .filter-bar {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 2rem;
            flex-wrap: wrap;
        }

        .change-badge {
            font-size: 0.7rem;
            font-weight: 700;
            padding: 1px 6px;
            border-radius: 4px;
            border: 1px solid currentColor;
            margin-left: 6px;
        }

        .filter-search {
            margin-left: auto;
            min-width: 220px;
            padding: 6px 10px;
            border-radius: 6px;
            border: 1px solid rgba(148, 163, 184, 0.35);
            background: transparent;
            color: inherit;
            font: inherit;
        }

        .filter-btn {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.72rem;
            padding: 0.45rem 1rem;
            border-radius: 5px;
            border: 1px solid var(--border);
            background: var(--bg-card);
            color: var(--text-secondary);
            cursor: pointer;
            transition: all 0.2s;
            font-weight: 500;
        }
        .filter-btn:hover { background: var(--bg-card-hover); }
        .filter-btn.active { border-color: var(--accent); color: var(--accent); background: rgba(124,108,240,0.06); }

        /* -- Category Sections -- */
        .category-section {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 10px;
            margin-bottom: 1rem;
            overflow: hidden;
            transition: border-color 0.3s;
        }

        .category-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1rem 1.5rem;
            cursor: pointer;
            user-select: none;
            transition: background 0.2s;
        }
        .category-header:hover { background: var(--bg-card); }

        .category-title { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
        .category-title h2 { font-size: 0.95rem; font-weight: 700; letter-spacing: 0.01em; }
        .category-badges { display: flex; gap: 0.5rem; }

        .badge {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.65rem;
            font-weight: 600;
            padding: 0.2rem 0.55rem;
            border-radius: 4px;
            letter-spacing: 0.02em;
        }

        .badge-critical { background: var(--critical-bg); color: var(--critical); border: 1px solid var(--critical-border); }
        .badge-warning { background: var(--warning-bg); color: var(--warning); border: 1px solid var(--warning-border); }
        .badge-info { background: var(--info-bg); color: var(--info); border: 1px solid var(--info-border); }

        .toggle-icon { color: var(--text-muted); font-size: 0.75rem; transition: transform 0.3s; }
        .collapsed .toggle-icon { transform: rotate(-90deg); }
        .collapsed + .category-body { display: none; }
        .category-body { padding: 0 1.5rem 1.5rem; }

        /* -- Findings -- */
        .finding {
            border-radius: 8px;
            margin-bottom: 0.75rem;
            overflow: hidden;
            transition: transform 0.15s;
        }
        .finding:hover { transform: translateX(2px); }

        .finding-critical {
            background: var(--critical-bg);
            border: 1px solid var(--critical-border);
            border-left: 3px solid var(--critical);
        }
        .finding-warning {
            background: var(--warning-bg);
            border: 1px solid var(--warning-border);
            border-left: 3px solid var(--warning);
        }
        .finding-info {
            background: var(--info-bg);
            border: 1px solid var(--info-border);
            border-left: 3px solid var(--info);
        }

        .finding-header {
            display: flex;
            align-items: center;
            gap: 0.65rem;
            padding: 0.85rem 1.15rem;
            flex-wrap: wrap;
        }

        .sev-indicator {
            width: 8px; height: 8px;
            border-radius: 50%;
            flex-shrink: 0;
        }
        .sev-critical { background: var(--critical); box-shadow: 0 0 6px var(--critical); }
        .sev-warning { background: var(--warning); box-shadow: 0 0 6px var(--warning); }
        .sev-info { background: var(--info); }

        .finding-severity {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.7rem;
            font-weight: 700;
            white-space: nowrap;
            letter-spacing: 0.04em;
        }

        .finding-title { font-weight: 600; font-size: 0.88rem; }

        .finding-body {
            padding: 0 1.15rem 0.85rem;
            font-size: 0.83rem;
            color: var(--text-secondary);
            line-height: 1.6;
        }
        .finding-body p { margin-bottom: 0.5rem; }
        .finding-rule {
            margin-top: 0.5rem;
            font-size: 0.68rem;
            color: var(--text-muted, #6b7280);
            word-break: break-all;
        }
        .finding-rule code { font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace; }

        /* -- MITRE ATT&CK badges -- */
        .mitre-tags { display: inline-flex; gap: 0.35rem; margin-left: auto; flex-wrap: wrap; }

        .mitre-badge {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.58rem;
            font-weight: 600;
            padding: 0.12rem 0.45rem;
            border-radius: 3px;
            background: rgba(124,108,240,0.08);
            color: var(--accent);
            border: 1px solid var(--accent-border);
            text-decoration: none;
            transition: all 0.2s;
            white-space: nowrap;
            letter-spacing: 0.02em;
        }
        .mitre-badge:hover {
            background: rgba(124,108,240,0.16);
            border-color: var(--accent);
            color: #c4b5fd;
        }

        /* -- Remediation -- */
        .finding-remediation {
            background: rgba(124,108,240,0.04);
            border-radius: 5px;
            padding: 0.6rem 0.85rem;
            margin-top: 0.5rem;
            font-size: 0.78rem;
            border-left: 3px solid var(--accent);
            line-height: 1.6;
        }

        .remediation-label {
            font-weight: 700;
            color: var(--text-primary);
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }

        .ps-cmd {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.72rem;
            background: rgba(0,0,0,0.35);
            border: 1px solid var(--border);
            padding: 0.15rem 0.45rem;
            border-radius: 3px;
            cursor: pointer;
            color: var(--info);
            transition: background 0.2s, border-color 0.2s;
        }
        .ps-cmd:hover { background: rgba(68,136,238,0.1); border-color: var(--info); }
        .ps-cmd.copied { border-color: var(--green); color: var(--green); }
        .ps-cmd::after { content: ' ^'; font-size: 0.6rem; opacity: 0.4; }
        .ps-cmd.copied::after { content: ' ok'; opacity: 1; }

        /* -- Details -- */
        .details-toggle {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.68rem;
            background: rgba(255,255,255,0.03);
            border: 1px solid var(--border);
            color: var(--text-muted);
            padding: 0.3rem 0.85rem;
            border-radius: 4px;
            cursor: pointer;
            margin-top: 0.5rem;
            transition: all 0.2s;
        }
        .details-toggle:hover { background: rgba(255,255,255,0.06); color: var(--text-secondary); }

        .details-content {
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.68rem;
            background: var(--bg-primary);
            border: 1px solid var(--border);
            border-radius: 5px;
            padding: 0.85rem;
            margin-top: 0.5rem;
            overflow-x: auto;
            color: var(--text-secondary);
            white-space: pre-wrap;
            word-break: break-all;
            line-height: 1.5;
        }

        /* -- Footer -- */
        .report-footer {
            text-align: center;
            padding: 2.5rem 0;
            margin-top: 2.5rem;
            border-top: 1px solid var(--border);
            color: var(--text-muted);
            font-size: 0.78rem;
            line-height: 1.8;
        }
        .report-footer a { color: var(--accent); text-decoration: none; }

        /* -- Toast -- */
        .toast {
            position: fixed;
            bottom: 2rem;
            right: 2rem;
            background: var(--bg-card);
            border: 1px solid var(--green);
            color: var(--green);
            font-family: 'JetBrains Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
            font-size: 0.72rem;
            padding: 0.5rem 1rem;
            border-radius: 6px;
            opacity: 0;
            transform: translateY(10px);
            transition: all 0.3s;
            z-index: 10000;
            pointer-events: none;
        }
        .toast.show { opacity: 1; transform: translateY(0); }

        @media (max-width: 768px) {
            .stats-grid { grid-template-columns: repeat(2, 1fr); }
            .container { padding: 1.25rem; }
            .report-header h1 { font-size: 1.5rem; }
        }

        @media print {
            body, body.terminal-mode::after { background: white !important; color: #1a1a1a !important; }
            body.terminal-mode::after { display: none !important; }
            .filter-bar, .header-actions, .toast { display: none !important; }
            .verdict-banner { animation: none !important; box-shadow: none !important; border-color: #ccc !important; }
            .finding { break-inside: avoid; }
            .report-header h1 { -webkit-text-fill-color: #1a1a1a !important; background: none !important; color: #1a1a1a !important; }
            .category-body { display: block !important; }
            .details-content { display: block !important; background: #f5f5f5 !important; color: #333 !important; }
            .stat-card, .system-info, .category-section, .finding {
                background: #fafafa !important; border-color: #ddd !important; color: #333 !important;
            }
            .finding-remediation { border-left-color: #888 !important; background: #f0f0f0 !important; }
            .ps-cmd { background: #e8e8e8 !important; color: #333 !important; border-color: #ccc !important; }
            .ps-cmd::after { display: none; }
            .stat-value, .verdict-label { color: #333 !important; }
            .report-footer, .system-info .label, .stat-label { color: #666 !important; }
            .badge { background: #eee !important; color: #333 !important; border-color: #ccc !important; }
            .mitre-badge { background: #eee !important; color: #555 !important; border-color: #ccc !important; }
            .sev-indicator { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
        }
'@
}

function Get-ReportScript {
    <# The report's static script. It reads the page, never values interpolated from the scan. #>
    return @'
        function toggleCategory(header) {
            header.classList.toggle('collapsed');
            const body = header.nextElementSibling;
            body.style.display = body.style.display === 'none' ? 'block' : 'none';
        }

        function toggleDetails(btn) {
            const pre = btn.nextElementSibling;
            if (pre.style.display === 'none') {
                pre.style.display = 'block';
                btn.textContent = 'Hide Technical Details';
            } else {
                pre.style.display = 'none';
                btn.textContent = 'Show Technical Details';
            }
        }

        var currentLevel = 'all';
        function filterFindings(btn, level) {
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentLevel = level;
            applyFilters();
        }

        // Severity button and search box combine: a finding shows when it matches both
        function applyFilters() {
            var box = document.getElementById('finding-search');
            var terms = (box ? box.value : '').toLowerCase().split(/\s+/).filter(t => t);
            document.querySelectorAll('.finding').forEach(f => {
                var levelOk = (currentLevel === 'all' || f.dataset.severity === currentLevel);
                var text = f.dataset.search || '';
                var searchOk = terms.every(t => text.indexOf(t) !== -1);
                f.style.display = (levelOk && searchOk) ? 'block' : 'none';
            });
        }

        function toggleTerminalMode(btn) {
            document.body.classList.toggle('terminal-mode');
            btn.classList.toggle('active');
        }

        function expandAll() {
            document.querySelectorAll('.category-header').forEach(h => {
                h.classList.remove('collapsed');
                const body = h.nextElementSibling;
                if (body) body.style.display = 'block';
            });
            document.querySelectorAll('.details-content').forEach(d => {
                d.style.display = 'block';
                const btn = d.previousElementSibling;
                if (btn) btn.textContent = 'Hide Technical Details';
            });
        }

        function collapseAll() {
            document.querySelectorAll('.category-header').forEach(h => {
                h.classList.add('collapsed');
                const body = h.nextElementSibling;
                if (body) body.style.display = 'none';
            });
        }

        function copyCmd(el) {
            const text = el.textContent.replace(/ [\^]$/, '').replace(/ ok$/, '');
            navigator.clipboard.writeText(text).then(() => {
                el.classList.add('copied');
                showToast('Copied to clipboard');
                setTimeout(() => el.classList.remove('copied'), 2000);
            }).catch(() => {
                const ta = document.createElement('textarea');
                ta.value = text;
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
                el.classList.add('copied');
                showToast('Copied to clipboard');
                setTimeout(() => el.classList.remove('copied'), 2000);
            });
        }

        function showToast(msg) {
            const t = document.getElementById('copyToast');
            t.textContent = msg;
            t.classList.add('show');
            setTimeout(() => t.classList.remove('show'), 2000);
        }

        document.addEventListener('DOMContentLoaded', () => {
            document.querySelectorAll('.category-section').forEach(s => {
                const hasCrit = s.querySelector('.finding-critical');
                const hasWarn = s.querySelector('.finding-warning');
                if (!hasCrit && !hasWarn) {
                    const header = s.querySelector('.category-header');
                    if (header) {
                        header.classList.add('collapsed');
                        const body = header.nextElementSibling;
                        if (body) body.style.display = 'none';
                    }
                }
            });

            const ring = document.querySelector('.score-ring-fill');
            if (ring) {
                const target = ring.dataset.target;
                setTimeout(() => { ring.style.strokeDashoffset = target; }, 200);
            }
        });
'@
}

function Get-RuleCatalog {
    <# Rule ID -> @{ Severity; Title } from docs/RULES.md (cached); empty when the file is not available. #>
    if ($null -ne $script:RuleCatalog) { return $script:RuleCatalog }
    $script:RuleCatalog = @{}
    $rulesFile = Join-Path (Split-Path $PSScriptRoot -Parent) "docs\RULES.md"
    if (Test-Path -LiteralPath $rulesFile) {
        foreach ($m in [regex]::Matches((Get-Content -LiteralPath $rulesFile -Raw -Encoding UTF8), '(?m)^\| `(AIH-[A-Z0-9-]+)` \| ([A-Za-z]+) \| ([^|]+?) \|')) {
            $title = ($m.Groups[3].Value -replace ':\s*…\s*$', '' -replace '\s*…\s*$', '').Trim()
            $script:RuleCatalog[$m.Groups[1].Value] = @{ Severity = $m.Groups[2].Value.ToUpperInvariant(); Title = $title }
        }
    }
    return $script:RuleCatalog
}

function ConvertTo-SarifLog {
    <#
        Builds a SARIF 2.1.0 log from the findings. Each finding becomes a result with its rule ID,
        a level from its severity, and a partial fingerprint from RuleId + Key so tools can track the
        same finding across runs. Findings whose Details name a file path get a physical location.
    #>
    param(
        [object[]]$Findings,
        [string]$Version
    )

    $levels = @{ CRITICAL = "error"; WARNING = "warning"; INFO = "note" }
    $catalog = Get-RuleCatalog
    $rules = [ordered]@{}
    $results = [System.Collections.ArrayList]::new()

    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        $ruleId = if ($f.RuleId) { [string]$f.RuleId } else { "CUSTOM-UNKNOWN" }
        if (-not $rules.Contains($ruleId)) {
            # Rule text and default level come from docs/RULES.md, not from whichever finding came first
            $entry = $catalog[$ruleId]
            $ruleTitle = if ($entry) { $entry.Title } else { (($f.Title -split ':')[0]).Trim() }
            $ruleLevel = if ($entry -and $levels.ContainsKey($entry.Severity)) { $levels[$entry.Severity] } else { $levels[$f.Severity] }
            $rules[$ruleId] = [ordered]@{
                id                   = $ruleId
                shortDescription     = @{ text = $ruleTitle }
                defaultConfiguration = @{ level = $ruleLevel }
                properties           = [ordered]@{ category = $f.Category; tags = @($f.MITRE | Where-Object { $_ }) }
            }
        }

        $text = "$($f.Title)"
        if ($f.Description) { $text += ". $($f.Description)" }
        $result = [ordered]@{
            ruleId              = $ruleId
            level               = $levels[$f.Severity]
            message             = @{ text = $text }
            partialFingerprints = @{ "amIHacked/v1" = "$ruleId|$($f.Key)" }
            properties          = [ordered]@{
                severity    = $f.Severity
                category    = $f.Category
                key         = $f.Key
                mitre       = @($f.MITRE | Where-Object { $_ })
                remediation = $f.Remediation
            }
        }
        if ($f.FindingId) { $result.properties.findingId = [string]$f.FindingId }
        if ($f.PSObject.Properties['Evidence'] -and $f.Evidence) { $result.properties.evidence = $f.Evidence }

        $path = $null
        if ($f.Details -and -not ($f.Details -is [System.Collections.IList])) {
            foreach ($name in @("Path", "FilePath", "ProcessPath")) {
                $candidate = $f.Details.$name
                if ($candidate -is [string] -and $candidate -match '^[A-Za-z]:\\') { $path = $candidate; break }
            }
        }
        if ($path) {
            $result.locations = @(@{ physicalLocation = @{ artifactLocation = @{ uri = ([System.Uri]::new($path)).AbsoluteUri } } })
        }
        $results.Add($result) | Out-Null
    }

    return [ordered]@{
        '$schema' = "https://json.schemastore.org/sarif-2.1.0.json"
        version   = "2.1.0"
        runs      = @(
            [ordered]@{
                tool    = @{
                    driver = [ordered]@{
                        name           = "Am I Hacked?"
                        version        = $Version
                        informationUri = "https://github.com/TMHSDigital/Am-I-Hacked"
                        rules          = @($rules.Values)
                    }
                }
                results = @($results)
            }
        )
    }
}

function Export-SarifReport {
    param(
        [object[]]$Findings,
        [string]$OutputFile,
        [string]$Version
    )
    $log = ConvertTo-SarifLog -Findings $Findings -Version $Version
    # UTF-8 without BOM: some SARIF consumers reject a BOM
    Write-OutputFile -Path $OutputFile -Content ($log | ConvertTo-Json -Depth 12)
}
