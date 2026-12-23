function ConvertTo-AdoScopeHtmlReport {
    <#
    .SYNOPSIS
        Self-contained HTML report in the visual language of Azure DevOps (Fluent 2 type ramp and
        neutrals, Azure blue for navigation, Azure DevOps status colors): warnings, KPI tiles and
        charts first, then an index of checks and one collapsible block per check, then coverage,
        suppressions and provenance. Every collected value is HTML-encoded: resource names are
        attacker-controlled. Colors never carry meaning alone: every state has an icon and a label.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report)

    $encode = { param($Value) [System.Net.WebUtility]::HtmlEncode([string]$Value) }
    # Human-readable UTC, culture-independent; the JSON report keeps the full ISO 8601 value.
    $when = { param($Value) ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' }
    $order = $script:Severities[($script:Severities.Count - 1)..0]   # Critical first
    $option = { param($Value) "<option value='$(& $encode $Value)'>$(& $encode $Value)</option>" }
    $rules = @{}; foreach ($rule in $Report.Rules) { $rules[$rule.Id] = $rule }
    $hasBaseline = $null -ne $Report.Baseline
    # Worst severity first; within it, the check with the most open findings.
    $groups = @($Report.Findings | Group-Object CheckId | Sort-Object @{ Expression = { [array]::IndexOf($script:Severities, $rules[$_.Name].Severity) }; Descending = $true },
        @{ Expression = { @($_.Group | Where-Object { -not $_.Suppressed }).Count }; Descending = $true }, Name)
    $checks = @($groups | ForEach-Object { ConvertTo-AdoScopeHtmlCheck -Rule $rules[$_.Name] -Finding $_.Group -Encode $encode -HasBaseline:$hasBaseline }) -join [Environment]::NewLine
    $index = if ($groups) { ConvertTo-AdoScopeHtmlIndex -Group $groups -Rule $rules -Encode $encode } else { '<p>No findings.</p>' }
    $open = @($Report.Findings | Where-Object { -not $_.Suppressed })
    $visible = @($groups | Where-Object { $_.Group | Where-Object { -not $_.Suppressed } }).Count
    # Not $Report.Rules.Category: under StrictMode that throws when every check is disabled.
    $categories = @($Report.Rules | ForEach-Object Category | Sort-Object -Unique | ForEach-Object { & $option $_ }) -join ''
    $severity = @($order | ForEach-Object { & $option $_ }) -join ''
    $org = & $encode $Report.Organization
    $projects = @($Report.Scope.Projects)
    $collected = & $encode (& $when $Report.Scope.CollectedAt)
    $mode = & $encode $Report.Scope.Mode
    $facts = if ($Report.Scope.PSObject.Properties['PipelineFacts']) { $Report.Scope.PipelineFacts }
    # Next to the collection date: facts describe a code revision, which may be older.
    $factChips = @($facts | Where-Object { $_ } | ForEach-Object { $_.Files } | ForEach-Object {
            "<span class='chip'>Pipeline facts <b>$(& $encode $(if ($_.Revision) { $_.Revision.Substring(0, [math]::Min(12, $_.Revision.Length)) } else { 'unknown revision' }))</b> generated $(& $encode (& $when $_.GeneratedAt))</span>"
        }) -join ''
    $body = @(
        "<header class='topbar'><div class='page'><div><div class='product'><svg aria-hidden='true'><use href='#shield'/></svg>adoscope &middot; Azure DevOps security report</div><h1>$org</h1></div>"
        "<div class='chips'><span class='chip'>Data collected <b>$collected</b></span><span class='chip'>Mode <b>$mode</b></span>$factChips<span class='chip'><b>$($projects.Count) project(s)</b> <a href='#coverage'>in scope</a></span></div></div></header>"
        "<main class='page'>$(ConvertTo-AdoScopeHtmlMessage -Report $Report -When $when -Encode $encode)"
        "<section aria-labelledby='h-summary'><h2 id='h-summary'>Summary</h2>$(ConvertTo-AdoScopeHtmlTile -Report $Report -Order $order)$(ConvertTo-AdoScopeHtmlChart -Report $Report -Order $order)$(ConvertTo-AdoScopeHtmlCategory -Report $Report -Order $order -Encode $encode)</section>"
        "<section aria-labelledby='h-findings'><h2 id='h-findings'>Findings by check</h2><div class='filterbar'><label>Category <select id='category'><option value=''>All</option>$categories</select></label><label>Severity <select id='severity'><option value=''>All</option>$severity</select></label><label><input id='suppressed' type='checkbox'> Show suppressed findings</label><span id='count'>Showing $visible of $($groups.Count) checks, $($open.Count) findings</span></div>"
        "<p id='scope' class='meta'>Printed without filters: all open findings.</p>$index<div id='findings'>$checks</div><p id='empty' hidden>No findings match the filters.</p></section>"
        ConvertTo-AdoScopeHtmlCoverage -Report $Report -Encode $encode -When $when
        ConvertTo-AdoScopeHtmlSuppression -Report $Report -Encode $encode
        "<footer><span>Generated $(& $encode (& $when $Report.GeneratedAt)) by adoscope $(& $encode $Report.Version) &middot; report schema $(& $encode $Report.SchemaVersion)</span><span>Data collected $collected ($mode) &middot; organization $org</span></footer></main>"
    ) -join [Environment]::NewLine
    "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><meta http-equiv='Content-Security-Policy' content=`"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'`"><title>adoscope report - $org</title>" +
    "<style>$(Get-AdoScopeHtmlStyle)</style></head><body>$(Get-AdoScopeHtmlIcon)" + [Environment]::NewLine + $body + [Environment]::NewLine + "<script>$(Get-AdoScopeHtmlScript)</script></body></html>"
}

function ConvertTo-AdoScopeHtmlMessage {
    <# Warnings that change how the numbers must be read, above the numbers: incomplete coverage, old data. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report, [Parameter(Mandatory)][scriptblock]$When, [Parameter(Mandatory)][scriptblock]$Encode)

    $bar = { param($Text) "<div class='msg' role='status'><svg aria-hidden='true'><use href='#s-warn'/></svg><div>$Text</div></div>" }
    $enabled = @($Report.Checks | Where-Object Status -ne 'Disabled').Count
    $evaluated = @($Report.Checks | Where-Object Status -eq 'Evaluated').Count
    if ($evaluated -lt $enabled) {
        & $bar "<b>Incomplete coverage.</b> $($enabled - $evaluated) of $enabled enabled checks could not be fully evaluated, so findings may be missing. <a href='#coverage'>Review coverage</a>"
    }
    # ponytail: fixed 7 days, same threshold as the console warning for offline contexts.
    $age = ([datetime]$Report.GeneratedAt - [datetime]$Report.Scope.CollectedAt).TotalDays
    if ($age -gt 7) {
        & $bar "<b>Data is $([int][math]::Floor($age)) days old.</b> This report describes the organization as collected on $(& $Encode (& $When $Report.Scope.CollectedAt)), not as it is today."
    }
    if ($Report.Baseline -and $Report.Baseline.PSObject.Properties['Expired'] -and $Report.Baseline.Expired) {
        & $bar "<b>Baseline expired on $(& $Encode $Report.Baseline.Expires).</b> The findings it accepted count as new again: review them, then write a new baseline."
    }
}

function ConvertTo-AdoScopeHtmlTile {
    <# KPI tiles in the style of Azure DevOps dashboard widgets. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report, [Parameter(Mandatory)][string[]]$Order)

    $tile = { param($Label, $Value, $Sub, $Class) "<div class='tile$Class'><div class='label'>$Label</div><div class='value'>$Value</div><div class='sub'>$Sub</div></div>" }
    $icon = { param($Id) "<svg aria-hidden='true'><use href='#$Id'/></svg>" }
    $open = @($Report.Findings | Where-Object { -not $_.Suppressed })
    $checkCount = { param($Findings) @($Findings | ForEach-Object CheckId | Sort-Object -Unique).Count }
    $urgent = @($open | Where-Object Severity -in $Order[0], $Order[1])
    $tiles = @(& $tile 'Open findings' $open.Count "in $(& $checkCount $open) check(s) &middot; $($urgent.Count) $($Order[0]) or $($Order[1])" $(if ($urgent) { ' accent' }))
    foreach ($sev in $Order[0], $Order[1]) {
        $found = @($open | Where-Object Severity -eq $sev)
        $tiles += & $tile $sev "$(& $icon "i-$sev")$($found.Count)" $(if ($found) { "in $(& $checkCount $found) check(s)" } else { 'none open' })
    }
    $enabled = @($Report.Checks | Where-Object Status -ne 'Disabled').Count
    $evaluated = @($Report.Checks | Where-Object Status -eq 'Evaluated').Count
    $disabled = @($Report.Checks).Count - $enabled
    # Floor, not round: 31 of 32 must not read as 100%.
    $percent = if ($enabled) { "$([math]::Floor($evaluated * 100 / $enabled))% fully evaluated" } else { 'no check enabled' }
    $tiles += & $tile 'Check coverage' "$(& $icon $(if ($evaluated -lt $enabled) { 's-warn' } else { 's-ok' }))$evaluated/$enabled" "$percent$(if ($disabled) { " &middot; $disabled disabled" })"
    $stale = @($Report.Suppressions | Where-Object Status -ne 'Active').Count
    $tiles += & $tile 'Suppressed findings' (@($Report.Findings).Count - $open.Count) $(if ($stale) { "$stale suppression(s) to review" } else { 'no suppression to review' })
    if ($Report.Baseline) {
        $b = $Report.Baseline
        $expiry = if ($b.PSObject.Properties['Expires'] -and $b.Expires) { " &middot; $(if ($b.Expired) { 'expired' } else { 'valid through' }) $(& $Encode $b.Expires)" } else { '' }
        $tiles += & $tile 'Since baseline' "$($b.New) new" "$($b.Existing) in baseline &middot; $($b.Resolved) resolved &middot; $($b.Removed) resource deleted or no longer visible &middot; $($b.Unverified) gone, not verifiable$expiry"
    }
    "<div class='kpis'>$($tiles -join '')</div>"
}

function ConvertTo-AdoScopeHtmlChart {
    <# Severity bars (share of open findings) and check coverage (segmented bar with a legend). Each chart is a table: the numbers stay readable without the graphics. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report, [Parameter(Mandatory)][string[]]$Order)

    # Invariant: a decimal comma would break the CSS width.
    $share = { param($Part, $Whole) if ($Whole) { ($Part * 100 / $Whole).ToString('0.#', [cultureinfo]::InvariantCulture) } else { '0' } }
    $open = @($Report.Findings | Where-Object { -not $_.Suppressed })
    $bars = @($Order | ForEach-Object {
            $n = @($open | Where-Object Severity -eq $_).Count
            "<tr><th scope='row'><span class='ic small'><svg aria-hidden='true'><use href='#i-$_'/></svg>$_</span></th><td class='bar' aria-hidden='true'><div class='track'><div class='fill f-$_' style='width:$(& $share $n $open.Count)%'></div></div></td>" +
            "<td class='n'>$n</td><td class='n meta'>$(if ($open.Count) { [math]::Round($n * 100 / $open.Count) } else { 0 })%</td></tr>"
        }) -join ''
    $severity = "<div class='card'><h3>Open findings by severity</h3><p class='meta'>Bar length is the share of the $($open.Count) open finding(s); suppressed findings excluded.</p><table class='chart'><tbody>$bars</tbody></table></div>"
    $statuses = 'Evaluated', 'Partial', 'NotEvaluated', 'Error'
    $enabled = @($Report.Checks | Where-Object Status -ne 'Disabled')
    $segments = @($statuses | ForEach-Object { $n = @($enabled | Where-Object Status -eq $_).Count; if ($n) { "<span class='f-$_' style='flex:$n'></span>" } }) -join ''
    $legend = @(@($statuses) + 'Disabled' | ForEach-Object {
            $n = @($Report.Checks | Where-Object Status -eq $_).Count
            "<tr><th scope='row'>$(ConvertTo-AdoScopeHtmlStatus -Status $_)$(if ($_ -eq 'Disabled') { ' <span class=''meta''>(not in the total)</span>' })</th><td class='n'>$n</td></tr>"
        }) -join ''
    $coverage = "<div class='card'><h3>Check coverage</h3><p class='meta'>$($enabled.Count) enabled check(s). Evaluated means the check could read all its data, not that it passed.</p>" +
    "$(if ($segments) { "<div class='seg' aria-hidden='true'>$segments</div>" })<table class='chart'><tbody>$legend</tbody></table></div>"
    "<div class='grid2'>$severity$coverage</div>"
}

function ConvertTo-AdoScopeHtmlCategory {
    <# Category x severity matrix with a stacked bar per row (scaled to the largest category). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report, [Parameter(Mandatory)][string[]]$Order, [Parameter(Mandatory)][scriptblock]$Encode)

    $open = @($Report.Findings | Where-Object { -not $_.Suppressed })
    if (-not $open) { return '' }
    $rows = @($open | Group-Object Category | ForEach-Object {
            $n = @{}; foreach ($sev in $Order) { $n[$sev] = @($_.Group | Where-Object Severity -eq $sev).Count }
            [pscustomobject]@{ Name = $_.Name; Count = $n; Total = $_.Count }
        } | Sort-Object @{ Expression = { $_.Count[$Order[0]] }; Descending = $true }, @{ Expression = { $_.Count[$Order[1]] }; Descending = $true }, @{ Expression = 'Total'; Descending = $true }, Name)
    $max = ($rows | Measure-Object Total -Maximum).Maximum
    $body = @($rows | ForEach-Object {
            $r = $_
            $cells = @($Order | ForEach-Object { "<td class='n$(if (-not $r.Count[$_]) { ' zero' })'>$($r.Count[$_])</td>" }) -join ''
            $stack = @($Order | Where-Object { $r.Count[$_] } | ForEach-Object { "<span class='f-$_' style='width:$(($r.Count[$_] * 100 / $max).ToString('0.#', [cultureinfo]::InvariantCulture))%'></span>" }) -join ''
            "<tr><th scope='row'>$(& $Encode $r.Name)</th>$cells<td class='n'><b>$($r.Total)</b></td><td class='dist' aria-hidden='true'><div class='stack'>$stack</div></td></tr>"
        }) -join ''
    $head = @($Order | ForEach-Object { "<th scope='col' class='n'>$_</th>" }) -join ''
    "<div class='card'><h3>Open findings by category</h3><p class='meta'>Sorted by $($Order[0]), then $($Order[1]), then total. Bars are scaled to the largest category.</p>" +
    "<div class='tablewrap'><table><thead><tr><th scope='col'>Category</th>$head<th scope='col' class='n'>Total</th><th scope='col' class='dist'>Distribution</th></tr></thead><tbody>$body</tbody></table></div></div>"
}

function ConvertTo-AdoScopeHtmlIndex {
    <# One row per check with findings, worst first, linking to its block (like the Azure DevOps test list). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object[]]$Group, [Parameter(Mandatory)][hashtable]$Rule, [Parameter(Mandatory)][scriptblock]$Encode)

    $rows = @($Group | ForEach-Object {
            $r = $Rule[$_.Name]
            $id = & $Encode $r.Id
            $open = @($_.Group | Where-Object { -not $_.Suppressed }).Count
            $suppressed = $_.Count - $open
            $standard = @($r.Standards | Where-Object { $_ }) -join ', '
            "<tr data-index='$id'$(if (-not $open) { ' hidden' })><td>$(ConvertTo-AdoScopeHtmlSeverity -Severity $r.Severity)</td><td class='wrap'><a href='#$id'>$id &middot; $(& $Encode $r.Title)</a></td><td>$(& $Encode $r.Category)</td>" +
            "<td class='n'>$open$(if ($suppressed) { " <span class='meta'>+$suppressed suppressed</span>" })</td><td class='nowrap'>$(if ($standard) { & $Encode $standard } else { '&mdash;' })</td></tr>"
        }) -join ''
    "<div class='card flush'><div class='tablewrap'><table><caption>Checks with findings, worst first. Select a check to open its details.</caption>" +
    "<thead><tr><th scope='col'>Severity</th><th scope='col'>Check</th><th scope='col'>Category</th><th scope='col' class='n'>Open</th><th scope='col'>OWASP CI/CD</th></tr></thead><tbody>$rows</tbody></table></div></div>"
}

function ConvertTo-AdoScopeHtmlCheck {
    <# One check: why it matters and how to fix (once), then the affected resources. Critical and High open by default. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Rule, [Parameter(Mandatory)][object[]]$Finding, [Parameter(Mandatory)][scriptblock]$Encode, [switch]$HasBaseline)

    $open = @($Finding | Where-Object { -not $_.Suppressed }).Count
    $suppressedCount = $Finding.Count - $open
    # A Status column that would read "Open" on every row is noise: only with a baseline or suppressions.
    $showStatus = $HasBaseline -or $suppressedCount
    $standard = @($Rule.Standards | Where-Object { $_ }) -join ', '
    $rows = @($Finding | Sort-Object Suppressed, Project, Resource | ForEach-Object {
            $status = if ($_.Suppressed) { "<span class='tag'>Suppressed</span> $(& $Encode $_.SuppressionReason)" }
            elseif (-not $HasBaseline) { 'Open' }
            elseif ($_.InBaseline) { 'In baseline' }
            else { "<span class='tag new'>New</span>" }
            $project = if ($_.Project) { & $Encode $_.Project } else { '<i>organization</i>' }
            $key = if ($_.Key) { "<div class='meta'>Key: <code>$(& $Encode $_.Key)</code></div>" } else { '' }
            $identity = "<details class='meta'><summary>Fingerprint $(& $Encode $_.Fingerprint.Substring(0, 12))</summary><code style='overflow-wrap:anywhere'>$(& $Encode $_.Fingerprint)</code></details>"
            # A finding below its check's severity (weaker evidence, e.g. a credential recognized by name only) says so.
            $severity = if ($_.Severity -ne $Rule.Severity) { "$(ConvertTo-AdoScopeHtmlSeverity -Severity $_.Severity) " } else { '' }
            "<tr data-suppressed='$($_.Suppressed.ToString().ToLowerInvariant())' data-severity='$(& $Encode $_.Severity)'$(if ($_.Suppressed) { " class='suppressed' hidden" })><td class='nowrap'>$project</td><td class='wrap'>$(& $Encode $_.Resource)$key$identity</td><td class='wrap'>$severity$(& $Encode $_.Detail)</td>$(if ($showStatus) { "<td>$status</td>" })</tr>"
        }) -join ''
    $id = & $Encode $Rule.Id
    $expanded = $Rule.Severity -in $script:Severities[-1], $script:Severities[-2]
    "<details class='check' id='$id' data-category='$(& $Encode $Rule.Category)' data-severity='$(& $Encode $Rule.Severity)'$(if ($expanded) { ' open' })$(if (-not $open) { ' hidden' })>" +
    "<summary><svg class='chev' aria-hidden='true'><use href='#chev'/></svg>$(ConvertTo-AdoScopeHtmlSeverity -Severity $Rule.Severity)<span class='id'>$id</span><span class='title'>$(& $Encode $Rule.Title)</span>" +
    "<span class='meta'>$open open$(if ($suppressedCount) { ", $suppressedCount suppressed" }) &middot; $(& $Encode $Rule.Category)$(if ($standard) { " &middot; OWASP $(& $Encode $standard)" })</span></summary>" +
    "<div class='body'><div class='guidance'><div><h4>Why it matters</h4><p>$(& $Encode $Rule.Rationale)</p></div><div><h4>How to fix</h4><p>$(& $Encode $Rule.Remediation)</p></div></div>" +
    "<div class='tablewrap'><table><thead><tr><th scope='col'>Project</th><th scope='col'>Resource</th><th scope='col'>Detail</th>$(if ($showStatus) { "<th scope='col'>Status</th>" })</tr></thead><tbody>$rows</tbody></table></div></div></details>"
}

function ConvertTo-AdoScopeHtmlCoverage {
    <# What was not checked and why: scope, incomplete or disabled checks, unreadable data, every data source. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report, [Parameter(Mandatory)][scriptblock]$Encode, [Parameter(Mandatory)][scriptblock]$When)

    $projects = @($Report.Scope.Projects)
    $facts = if ($Report.Scope.PSObject.Properties['PipelineFacts']) { $Report.Scope.PipelineFacts }
    $factText = if ($facts) {
        $files = @($facts.Files | ForEach-Object {
                "repository $(& $Encode $(if ($_.RepositoryId) { $_.RepositoryId } else { '(none)' })) at revision $(& $Encode $(if ($_.Revision) { $_.Revision } else { '(unknown)' })), generated $(& $Encode (& $When $_.GeneratedAt)) by adotaint $(& $Encode $_.Version)"
            }) -join '; '
        $without = if ($null -ne $facts.YamlDefinitionsWithoutFacts) { " $(& $Encode $facts.YamlDefinitionsWithoutFacts) YAML pipeline definition(s) without matching facts." } else { ' YAML pipeline definitions without matching facts: unknown (build definitions not fully read).' }
        "<p class='meta'>Pipeline facts (adotaint): $files.$without</p>"
    }
    $titles = @{}; foreach ($rule in $Report.Rules) { $titles[$rule.Id] = $rule.Title }
    $gaps = @($Report.Checks | Where-Object Status -ne 'Evaluated' | Sort-Object { $_.Status -eq 'Disabled' }, CheckId | ForEach-Object {
            # Disabled checks have no rule in the report, so no title.
            $title = if ($titles[$_.CheckId]) { " &middot; $(& $Encode $titles[$_.CheckId])" } else { '' }
            "<tr><td>$(ConvertTo-AdoScopeHtmlStatus -Status $_.Status)</td><td class='wrap'><b>$(& $Encode $_.CheckId)</b>$title</td><td class='wrap'>$(& $Encode $_.Message)</td></tr>"
        }) -join ''
    $gapTable = if ($gaps) { "<div class='card flush'><div class='tablewrap'><table><caption>Checks not fully evaluated or disabled</caption><thead><tr><th scope='col'>Status</th><th scope='col'>Check</th><th scope='col'>Reason</th></tr></thead><tbody>$gaps</tbody></table></div></div>" }
    else { "<p>$(ConvertTo-AdoScopeHtmlStatus -Status 'Evaluated' -Label 'Every check was enabled and fully evaluated.')</p>" }
    $notes = @($Report.Checks | Where-Object { $_.Status -eq 'Evaluated' -and $_.Message } | ForEach-Object {
            "<p><b>$(& $Encode $_.CheckId)</b>: $(& $Encode $_.Message)</p>"
        }) -join ''
    $broken = @($Report.Collections | Where-Object Status -ne 'Ok' | ForEach-Object {
            $hint = if ($_.Status -eq 'Forbidden') { 'Access denied: grant the audit identity read access to it.' } else { $_.Error }
            "<tr><td>$(ConvertTo-AdoScopeHtmlStatus -Status $_.Status)</td><td>$(& $Encode $_.Name)</td><td class='wrap'>$(& $Encode $_.Source)</td><td class='wrap'>$(& $Encode (@($_.AffectedChecks) -join ', '))</td><td class='wrap'>$(& $Encode $hint)</td></tr>"
        })
    $brokenTable = if ($broken) { "<div class='card flush'><div class='tablewrap'><table><caption>Data that could not be fully read</caption><thead><tr><th scope='col'>Status</th><th scope='col'>Data</th><th scope='col'>Read from</th><th scope='col'>Checks affected</th><th scope='col'>What to do</th></tr></thead><tbody>$($broken -join '')</tbody></table></div></div>" } else { '' }
    $all = @($Report.Collections | ForEach-Object {
            "<tr><td>$(ConvertTo-AdoScopeHtmlStatus -Status $_.Status)</td><td>$(& $Encode $_.Name)</td><td class='n'>$(& $Encode $_.Count)</td><td class='wrap'>$(& $Encode $_.Source)</td><td class='wrap'>$(& $Encode $_.Error)</td></tr>"
        }) -join ''
    "<section id='coverage' aria-labelledby='h-coverage'><h2 id='h-coverage'>Coverage</h2><p class='meta'>Scope: $($projects.Count) project(s): $(& $Encode ($projects -join ', ')).</p>$factText$notes$gapTable$brokenTable" +
    "<div class='card flush'><details class='sources'><summary>Data sources: $(@($Report.Collections).Count) collection(s), $($broken.Count) not fully read</summary><div class='tablewrap'><table><thead><tr><th scope='col'>Status</th><th scope='col'>Data</th><th scope='col' class='n'>Items</th><th scope='col'>Read from</th><th scope='col'>Error</th></tr></thead><tbody>$all</tbody></table></div></details></div></section>"
}

function ConvertTo-AdoScopeHtmlSuppression {
    <# Suppressions from the configuration; expired and unmatched entries first, they need action. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report, [Parameter(Mandatory)][scriptblock]$Encode)

    $entries = @($Report.Suppressions | Sort-Object { $_.Status -eq 'Active' }, Check)
    if (-not $entries) { return '' }
    $rows = @($entries | ForEach-Object {
            "<tr><td>$(ConvertTo-AdoScopeHtmlStatus -Status $_.Status)</td><td>$(& $Encode $_.Check)</td><td class='wrap'>$(& $Encode $_.Target)</td><td class='nowrap'>$(& $Encode $_.Expires)</td><td class='n'>$(& $Encode $_.Matched)</td><td class='wrap'>$(& $Encode $_.Reason)</td></tr>"
        }) -join ''
    "<section aria-labelledby='h-suppressions'><h2 id='h-suppressions'>Suppressions</h2><div class='card flush'><div class='tablewrap'><table><caption>Expired: the exception lapsed and its findings are reported again; renew or fix. Unmatched: nothing left to suppress (fixed, or a wrong entry); remove it.</caption>" +
    "<thead><tr><th scope='col'>Status</th><th scope='col'>Check</th><th scope='col'>Target</th><th scope='col'>Valid through</th><th scope='col' class='n'>Findings</th><th scope='col'>Reason</th></tr></thead><tbody>$rows</tbody></table></div></div></section>"
}

function ConvertTo-AdoScopeHtmlSeverity {
    <# Severity badge: shape icon + label on a tinted pill, never color alone. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Severity)

    $s = [System.Net.WebUtility]::HtmlEncode($Severity)
    "<span class='sev sev-$s'><svg aria-hidden='true'><use href='#i-$s'/></svg>$s</span>"
}

function ConvertTo-AdoScopeHtmlStatus {
    <# Status icon (Azure DevOps status colors) + label, for checks, collections and suppressions. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Status, [string]$Label)

    $icon = @{ Evaluated = 'ok'; Ok = 'ok'; Active = 'ok'; Partial = 'warn'; Expired = 'warn'; NotEvaluated = 'skip'; Unmatched = 'skip'; Error = 'err'; Failed = 'err'; Forbidden = 'err'; Disabled = 'off' }[$Status]
    if (-not $icon) { $icon = 'skip' }
    if (-not $Label) { $Label = if ($Status -eq 'NotEvaluated') { 'Not evaluated' } else { $Status } }
    "<span class='ic'><svg aria-hidden='true'><use href='#s-$icon'/></svg>$([System.Net.WebUtility]::HtmlEncode($Label))</span>"
}

function Get-AdoScopeHtmlStyle {
    <# Fluent 2 tokens (type ramp, neutrals, spacing, radius) with Azure DevOps blue and status colors; see docs in SPEC.md section 8. #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    @'
:root{--font:'Segoe UI','Segoe UI Web (West European)',-apple-system,BlinkMacSystemFont,Roboto,'Helvetica Neue',sans-serif;--fg1:#242424;--fg2:#424242;--fg3:#616161;--bg1:#fff;--bg2:#fafafa;--bg3:#f5f5f5;--stroke1:#d1d1d1;--stroke2:#e0e0e0;--primary:#0078d4;--link:#005a9e;--ok:#55a362;--warn:#d67f3c;--err:#cd4a45;--neutral:#666}
*{box-sizing:border-box}body{margin:0;background:var(--bg2);color:var(--fg1);font:400 14px/20px var(--font);font-variant-numeric:tabular-nums}
a{color:var(--link)}a:focus-visible,select:focus-visible,input:focus-visible,summary:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.page{max-width:1280px;margin:0 auto;padding:0 32px 32px}
.topbar{background:var(--bg1);border-top:3px solid var(--primary);border-bottom:1px solid var(--stroke2);margin-bottom:24px}.topbar .page{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:16px 24px;padding-top:16px;padding-bottom:16px}
.product{display:flex;align-items:center;gap:8px;font:600 12px/16px var(--font);color:var(--fg3)}.product svg{width:16px;height:16px}
h1{font:600 24px/32px var(--font);margin:4px 0 0;overflow-wrap:anywhere}h2{font:600 20px/28px var(--font);margin:32px 0 12px}h3{font:600 16px/22px var(--font);margin:0}
.meta,caption{color:var(--fg3);font-size:12px;line-height:16px}
.chips{display:flex;flex-wrap:wrap;gap:8px}.chip{padding:4px 8px;border:1px solid var(--stroke1);border-radius:4px;background:var(--bg1);color:var(--fg2);font-size:12px;line-height:16px}.chip b{font-weight:600;color:var(--fg1)}
.msg{display:flex;align-items:flex-start;gap:12px;padding:12px 16px;margin-bottom:12px;border:1px solid #fdcfb4;border-radius:4px;background:#fff9f5}.msg svg{flex:none;width:16px;height:16px;margin-top:2px}.msg b{font-weight:600}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(170px,100%),1fr));gap:16px}
.tile{min-width:0;padding:16px;background:var(--bg1);border:1px solid var(--stroke2);border-radius:4px;box-shadow:0 0 2px rgba(0,0,0,.12),0 2px 4px rgba(0,0,0,.14)}.tile.accent{border-left:4px solid #c50f1f}
.tile .label{font:600 12px/16px var(--font);color:var(--fg3)}.tile .value{display:flex;align-items:center;gap:8px;margin-top:8px;font:600 32px/40px var(--font)}.tile .value svg{width:20px;height:20px}.tile .sub{margin-top:4px;color:var(--fg3);font-size:12px;line-height:16px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(420px,100%),1fr));gap:16px;margin-top:16px}
.card{min-width:0;margin-top:16px;padding:16px 20px;background:var(--bg1);border:1px solid var(--stroke2);border-radius:4px}.grid2 .card{margin-top:0}.card .meta{margin:4px 0 12px}.card.flush{padding:0 0 4px}.card.flush caption{padding:12px 16px 4px}
.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%}caption{text-align:left;padding-bottom:8px}
th{padding:8px 12px;border-bottom:1px solid var(--stroke1);color:var(--fg3);font:600 12px/16px var(--font);text-align:left;white-space:nowrap}
td,tbody th{padding:10px 12px;border-bottom:1px solid var(--stroke2);vertical-align:top}tbody th{color:var(--fg1);font:400 14px/20px var(--font);white-space:normal}tbody tr:hover{background:var(--bg3)}
.n{text-align:right;white-space:nowrap}.zero{color:var(--fg3)}.wrap{min-width:16ch;overflow-wrap:anywhere}.nowrap{white-space:nowrap}
.chart th,.chart td{padding:4px 12px 4px 0;border:0;vertical-align:middle}.chart tbody tr:hover{background:none}.chart .bar{width:100%}
.track{min-width:120px;height:12px;border-radius:2px;background:var(--bg3)}.fill{height:12px;border-radius:2px}
.seg{display:flex;gap:2px;height:16px;margin:4px 0 12px;border-radius:2px;overflow:hidden}.stack{display:flex;gap:2px;min-width:120px;height:10px;margin-top:5px}.seg span,.stack span{display:block;height:100%}
.f-Critical{background:#750b1c}.f-High{background:#c50f1f}.f-Medium{background:#de590b}.f-Low{background:#b27c00}.f-Info{background:#707070}.f-Evaluated{background:var(--ok)}.f-Partial{background:var(--warn)}.f-NotEvaluated{background:var(--neutral)}.f-Error{background:var(--err)}
.sev{display:inline-flex;align-items:center;gap:4px;padding:2px 8px 2px 6px;border:1px solid;border-radius:4px;font:600 12px/16px var(--font);white-space:nowrap}.sev svg{width:12px;height:12px}
.sev-Critical{color:#750b1c;background:#f9f0f2;border-color:#d69ca5}.sev-High{color:#b10e1c;background:#fdf3f4;border-color:#eeacb2}.sev-Medium{color:#8a3707;background:#fff9f5;border-color:#fdcfb4}.sev-Low{color:#835b00;background:#fefbf4;border-color:#f9e2ae}.sev-Info{color:#424242;background:#f5f5f5;border-color:#d1d1d1}
.ic{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}.ic svg{flex:none;width:16px;height:16px}.ic.small svg{width:12px;height:12px}
.tag{display:inline-block;padding:0 6px;border:1px solid var(--stroke1);border-radius:4px;background:var(--bg3);color:var(--fg2);font:600 12px/18px var(--font)}.tag.new{background:#ebf3fc;border-color:#b4d6fa;color:#0f548c}
.filterbar{position:sticky;top:0;z-index:1;display:flex;flex-wrap:wrap;align-items:center;gap:8px 16px;padding:8px 12px;margin-bottom:12px;background:var(--bg1);border:1px solid var(--stroke2);border-radius:4px}
.filterbar label{display:flex;align-items:center;gap:6px;color:var(--fg2)}.filterbar select{padding:4px 8px;border:1px solid var(--stroke1);border-bottom-color:var(--fg3);border-radius:4px;background:var(--bg1);font:inherit}#count{margin-left:auto;color:var(--fg3);font-size:12px}
.check{margin:12px 0;background:var(--bg1);border:1px solid var(--stroke2);border-radius:4px;scroll-margin-top:72px}
.check>summary{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:12px 16px;cursor:pointer;list-style:none}.check>summary::-webkit-details-marker{display:none}
.chev{flex:none;width:12px;height:12px}.check[open]>summary .chev{transform:rotate(90deg)}.check .id{color:var(--fg3);font-weight:600}.check .title{min-width:0;font:600 16px/22px var(--font);overflow-wrap:anywhere}.check>summary .meta{margin-left:auto}
.check .body{padding:0 16px 16px 40px}.guidance{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(320px,100%),1fr));gap:12px 32px;margin-bottom:12px}.guidance h4{margin:0 0 4px;color:var(--fg3);font:600 12px/16px var(--font)}.guidance p{max-width:75ch;margin:0;color:var(--fg2)}
tr.suppressed td{color:var(--fg3)}.sources>summary{padding:12px 16px;cursor:pointer;color:var(--fg2)}
footer{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px 16px;margin-top:32px;padding-top:12px;border-top:1px solid var(--stroke2);color:var(--fg3);font-size:12px;line-height:16px}
#scope{display:none}[hidden]{display:none!important}
@media (max-width:640px){.page{padding:0 16px 16px}.check .body{padding-left:16px}}
@media print{@page{size:A4;margin:14mm 12mm}body{background:#fff}.page{max-width:none;padding:0}.topbar{border-top:0}.filterbar,.dist{display:none}#scope{display:block}.tile{box-shadow:none}.check>summary{break-after:avoid}tr{break-inside:avoid}.tablewrap{overflow:visible}}
'@
}

function Get-AdoScopeHtmlIcon {
    <# Inline SVG symbols: a distinct shape per severity, Azure DevOps-style status icons. #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    @'
<svg width='0' height='0' style='position:absolute' aria-hidden='true'>
<symbol id='i-Critical' viewBox='0 0 16 16'><path d='M5 1h6l4 4v6l-4 4H5l-4-4V5z' fill='#750b1c'/><path d='M7.25 4h1.5v5h-1.5zM7.25 10.5h1.5V12h-1.5z' fill='#fff'/></symbol>
<symbol id='i-High' viewBox='0 0 16 16'><path d='M8 1l7.5 13.5H.5z' fill='#c50f1f'/><path d='M7.25 5.5h1.5v4.5h-1.5zM7.25 11h1.5v1.5h-1.5z' fill='#fff'/></symbol>
<symbol id='i-Medium' viewBox='0 0 16 16'><path d='M8 .5L15.5 8 8 15.5.5 8z' fill='#de590b'/><path d='M7.25 4.5h1.5v4.5h-1.5zM7.25 10h1.5v1.5h-1.5z' fill='#fff'/></symbol>
<symbol id='i-Low' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7' fill='#b27c00'/><path d='M4.5 8h7' stroke='#fff' stroke-width='1.6'/></symbol>
<symbol id='i-Info' viewBox='0 0 16 16'><circle cx='8' cy='8' r='6.5' fill='none' stroke='#707070' stroke-width='1.5'/><path d='M7.25 7h1.5v4.5h-1.5zM7.25 4.5h1.5V6h-1.5z' fill='#707070'/></symbol>
<symbol id='s-ok' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7.5' fill='#55a362'/><path d='M4.5 8.2l2.3 2.3 4.7-4.7' fill='none' stroke='#fff' stroke-width='1.6'/></symbol>
<symbol id='s-warn' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7.5' fill='#d67f3c'/><path d='M7.25 4h1.5v5h-1.5zM7.25 10.5h1.5V12h-1.5z' fill='#fff'/></symbol>
<symbol id='s-err' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7.5' fill='#cd4a45'/><path d='M5.3 5.3l5.4 5.4M10.7 5.3l-5.4 5.4' stroke='#fff' stroke-width='1.6'/></symbol>
<symbol id='s-skip' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7.5' fill='#666'/><path d='M4.5 8h7' stroke='#fff' stroke-width='1.6'/></symbol>
<symbol id='s-off' viewBox='0 0 16 16'><circle cx='8' cy='8' r='6.75' fill='none' stroke='#666' stroke-width='1.5'/><path d='M3.5 12.5l9-9' stroke='#666' stroke-width='1.5'/></symbol>
<symbol id='chev' viewBox='0 0 12 12'><path d='M4 2l4 4-4 4' fill='none' stroke='#616161' stroke-width='1.5'/></symbol>
<symbol id='shield' viewBox='0 0 16 16'><path d='M8 1l6 2.2v4.3c0 3.6-2.5 6.3-6 7.5-3.5-1.2-6-3.9-6-7.5V3.2z' fill='#0078d4'/></symbol>
</svg>
'@
}

function Get-AdoScopeHtmlScript {
    <# Filters with a visible count, print scope line, details opened for links and for printing. #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    @'
(function(){const c=document.getElementById('category'),s=document.getElementById('severity'),x=document.getElementById('suppressed'),count=document.getElementById('count'),scope=document.getElementById('scope'),empty=document.getElementById('empty');
function f(){let shown=0,rows=0,total=0;document.querySelectorAll('details.check').forEach(g=>{let n=0;g.querySelectorAll('tbody tr').forEach(r=>{const v=(x.checked||r.dataset.suppressed!=='true')&&(!s.value||r.dataset.severity===s.value);r.hidden=!v;if(v)n++});
const hide=!n||(c.value&&g.dataset.category!==c.value);g.hidden=hide;total++;const i=document.querySelector('tr[data-index="'+g.id+'"]');if(i)i.hidden=hide;if(!hide){shown++;rows+=n}});
count.textContent='Showing '+shown+' of '+total+' checks, '+rows+' findings';empty.hidden=shown>0||total===0;
const p=[];if(c.value)p.push('category '+c.value);if(s.value)p.push('severity '+s.value);if(x.checked)p.push('suppressed findings shown');scope.textContent=p.length?'Printed with filters: '+p.join(', ')+'.':'Printed without filters: all open findings.'}
function reveal(id){const t=document.getElementById(id);if(t&&t.tagName==='DETAILS')t.open=true}
document.addEventListener('click',e=>{const a=e.target.closest('a[href^="#"]');if(a)reveal(decodeURIComponent(a.getAttribute('href').slice(1)))});if(location.hash)reveal(decodeURIComponent(location.hash.slice(1)));
let saved=[];addEventListener('beforeprint',()=>{saved=[...document.querySelectorAll('details.check,details.sources')].map(d=>[d,d.open]);saved.forEach(([d])=>{d.open=true})});addEventListener('afterprint',()=>saved.forEach(([d,o])=>{d.open=o}));
[c,s,x].forEach(e=>e.addEventListener('change',f));f()})();
'@
}
