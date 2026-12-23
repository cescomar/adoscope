function Show-AdoScopeConsoleReport {
    <#
    .SYNOPSIS
        Human-readable report: findings grouped by severity (highest first) and check, with
        the fix once per check, then data and checks that could not be evaluated, then a summary.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject]$Report
    )

    $colors = @{ Critical = 'Magenta'; High = 'Red'; Medium = 'Yellow'; Low = 'Cyan'; Info = 'Gray' }
    $active = @($Report.Findings | Where-Object { -not $_.Suppressed })

    $collected = ([datetime]$Report.Scope.CollectedAt).ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
    Show-AdoScopeConsoleLine "adoscope $($Report.Version) - organization '$($Report.Organization)' - data collected $collected UTC ($($Report.Scope.Mode)), $(@($Report.Scope.Projects).Count) project(s)"
    $facts = if ($Report.Scope.PSObject.Properties['PipelineFacts']) { $Report.Scope.PipelineFacts }
    if ($facts) {
        foreach ($f in $facts.Files) {
            $generated = ([datetime]$f.GeneratedAt).ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
            Show-AdoScopeConsoleLine "pipeline facts: repository $(if ($f.RepositoryId) { $f.RepositoryId } else { '(none)' }) at revision $(if ($f.Revision) { $f.Revision } else { '(unknown)' }), generated $generated UTC by adotaint $($f.Version)"
        }
        $without = if ($null -ne $facts.YamlDefinitionsWithoutFacts) { $facts.YamlDefinitionsWithoutFacts } else { 'unknown (build definitions not fully read)' }
        Show-AdoScopeConsoleLine "pipeline facts: YAML pipeline definitions without matching facts: $without"
    }
    for ($i = $script:Severities.Count - 1; $i -ge 0; $i--) {
        $severity = $script:Severities[$i]
        $group = @($active | Where-Object Severity -eq $severity | Sort-Object CheckId, Project, Resource)
        if (-not $group) { continue }
        Show-AdoScopeConsoleLine
        Show-AdoScopeConsoleLine "$severity ($($group.Count))" -Color $colors[$severity]
        foreach ($check in $group | Group-Object CheckId) {
            $first = $check.Group[0]
            Show-AdoScopeConsoleLine "  [$($first.CheckId)] $($first.Title) ($($check.Count))" -Color $colors[$severity]
            foreach ($f in $check.Group) {
                $target = if ($f.Project) { "$($f.Project)/$($f.Resource)" } else { $f.Resource }
                $known = if ($f.InBaseline) { ' (baseline)' } else { '' }
                Show-AdoScopeConsoleLine "    - $target$known`: $($f.Detail)"
            }
            Show-AdoScopeConsoleLine "    Fix: $($first.Remediation)"
        }
    }

    # Per collection: what the identity could not read and which checks lose coverage.
    $unreadable = @($Report.Collections | Where-Object Status -ne 'Ok')
    if ($unreadable) {
        Show-AdoScopeConsoleLine
        Show-AdoScopeConsoleLine "Data not fully read ($($unreadable.Count))" -Color Yellow
        foreach ($c in $unreadable) {
            $hint = if ($c.Status -eq 'Forbidden') { 'Access denied: grant the audit identity read access to it.' } else { $c.Error }
            Show-AdoScopeConsoleLine "  $($c.Name) $($c.Status) - $($c.Source)"
            Show-AdoScopeConsoleLine "      $hint$(if ($c.AffectedChecks) { " Affects: $($c.AffectedChecks -join ', ')." })"
        }
    }

    $incomplete = @($Report.Checks | Where-Object Status -notin 'Evaluated', 'Disabled')
    if ($incomplete) {
        Show-AdoScopeConsoleLine
        Show-AdoScopeConsoleLine "Coverage gaps ($($incomplete.Count))" -Color Yellow
        foreach ($c in $incomplete) { Show-AdoScopeConsoleLine "  [$($c.CheckId)] $($c.Status): $($c.Message)" }
    }
    $notes = @($Report.Checks | Where-Object { $_.Status -eq 'Evaluated' -and $_.Message })
    if ($notes) {
        Show-AdoScopeConsoleLine
        Show-AdoScopeConsoleLine 'Coverage notes'
        foreach ($c in $notes) { Show-AdoScopeConsoleLine "  [$($c.CheckId)] $($c.Message)" }
    }

    # Expired: the exception lapsed and its findings are back. Unmatched: nothing left to suppress.
    $stale = @($Report.Suppressions | Where-Object Status -ne 'Active')
    if ($stale) {
        Show-AdoScopeConsoleLine
        Show-AdoScopeConsoleLine "Suppressions to review ($($stale.Count))" -Color Yellow
        foreach ($s in $stale) { Show-AdoScopeConsoleLine "  [$($s.Check)] $($s.Status) (valid through $($s.Expires)): $($s.Target) - $($s.Reason)" }
    }

    $counts = foreach ($severity in $script:Severities[($script:Severities.Count - 1)..0]) {
        '{0}: {1}' -f $severity, @($active | Where-Object Severity -eq $severity).Count
    }
    $suppressed = @($Report.Findings | Where-Object Suppressed).Count
    $evaluated = @($Report.Checks | Where-Object Status -eq 'Evaluated').Count
    $enabled = @($Report.Checks | Where-Object Status -ne 'Disabled').Count
    $disabled = @($Report.Checks).Count - $enabled
    Show-AdoScopeConsoleLine
    $baseline = if ($Report.Baseline) {
        $b = $Report.Baseline
        $expiry = if ($b.PSObject.Properties['Expires'] -and $b.Expires) { ", baseline $(if ($b.Expired) { 'expired' } else { 'valid through' }) $($b.Expires)" } else { '' }
        " | new: $($b.New), in baseline: $($b.Existing), resolved: $($b.Resolved), resource deleted or no longer visible: $($b.Removed), gone but unverified: $($b.Unverified)$expiry"
    }
    else { '' }
    Show-AdoScopeConsoleLine "Summary - $($counts -join ', ') | suppressed: $suppressed$baseline | checks: $evaluated/$enabled fully evaluated$(if ($disabled) { ", $disabled disabled" })"
}

function Show-AdoScopeConsoleLine {
    <# One console line. Findings carry collected names, so every line is made safe for a CI log. #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Text = '',
        [System.ConsoleColor]$Color
    )

    $line = ConvertTo-AdoScopeLogText $Text
    if ($PSBoundParameters.ContainsKey('Color')) { Write-Host $line -ForegroundColor $Color } else { Write-Host $line }
}
