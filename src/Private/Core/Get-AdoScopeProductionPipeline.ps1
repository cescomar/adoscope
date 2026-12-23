function Get-AdoScopeProductionPipeline {
    <#
    .SYNOPSIS
        Pipelines that deploy to production, for PIP009 and PIP010. A pipeline deploys to production
        when a deployment record (not skipped) of a production environment in the last `days` (from
        collection time) comes from it; productionPatterns and productionEnvironments as in SEC019.
        criticalPipelines ('<project GUID>/definition/<id>') adds others. Returns Pipelines
        ('<project id>/definition/<id>' -> why, for the finding detail) and Unknown (reasons some
        pipelines may be missing, for New-AdoScopeUnknown).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][hashtable]$Parameters)

    $since = ([datetimeoffset]$Context.CollectedAt).AddDays(-$Parameters.days)
    $critical = @{}
    foreach ($target in $Parameters.criticalPipelines) { $critical[$target] = 'is declared critical' }
    $unknownTargets = 0; $unlinked = 0; $seen = @{}
    foreach ($environment in @($Context.Collections['EnvironmentDeployments']?['Items'])) {
        if ($environment -isnot [hashtable]) { continue }
        $projectId = $environment['_project']?['id']
        $id = "$projectId/environment/$($environment['id'])"
        $seen[$id] = $true
        $declared = $id -in @($Parameters.productionEnvironments)
        if (-not $declared -and -not @($Parameters.productionPatterns | Where-Object { [string]$environment['name'] -like $_ })) { continue }
        if ($environment['_deployments'] -isnot [array]) { $unknownTargets++; continue }   # unreadable, or a context collected before
        # A list cut at the read limit whose oldest record is in the window: older deployers in the window were not seen.
        $last = $environment._deployments | Select-Object -Last 1
        $oldest = ${last}?['time'] -as [datetimeoffset]
        $cut = $environment['_deploymentsTruncated']
        if (-not ($cut -is [bool] -and -not $cut) -and -not ($oldest -and $oldest -lt $since)) { $unknownTargets++ }
        $why = if ($declared) { 'declared production' } else { 'production by name' }
        foreach ($record in $environment._deployments) {
            if ($record['result'] -eq 'skipped') { continue }
            $time = $record['time'] -as [datetimeoffset]
            if ($time -and $time -lt $since) { continue }
            # Records of YAML pipelines (planType Build) name their build definition (observed live).
            if (-not $time -or $null -eq $record['definitionId'] -or $record['planType'] -ne 'Build') { $unlinked++; continue }
            $key = "$projectId/definition/$($record['definitionId'])"
            if (-not $critical.ContainsKey($key)) { $critical[$key] = "has a deployment record on environment '$($environment['name'])' ($why) in the last $($Parameters.days) days" }
        }
    }
    $listed = @{}
    foreach ($definition in @($Context.Collections['BuildDefinitions']?['Items'])) {
        if ($definition -is [hashtable]) { $listed["$($definition['project']?['id'])/definition/$($definition['id'])"] = $true }
    }
    $missing = @($critical.Keys | Where-Object { -not $listed.ContainsKey($_) }) + @($Parameters.productionEnvironments | Where-Object { -not $seen.ContainsKey($_) })
    if ($missing) { $missing = @(Get-AdoScopeAuditedTarget -Context $Context -Target $missing) }
    $unknown = @(
        if ($missing) { "$($missing.Count) critical pipeline(s) or production environment(s) not found in the audited projects" }
        if ($unknownTargets) { "$unknownTargets production environment(s) whose deployments in the last $($Parameters.days) days could not all be read: some pipelines deploying there may be missing" }
        if ($unlinked) { "$unlinked production deployment record(s) without a readable time, a pipeline id or a YAML plan type" }
    )
    [pscustomobject]@{ Pipelines = $critical; Unknown = $unknown }
}

function Get-AdoScopeProductionNearMiss {
    <#
    .SYNOPSIS
        Coverage note naming what matched no productionPatterns although its name has prod, prd,
        production, produzione or live as a word of its own ('Prod EU', 'prod1', 'eu_prd'): not
        checked as production. A note, not a gap: the name alone does not prove it is production.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Names that matched no pattern.
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Name,
        # What they are, in the plural: 'environments'.
        [Parameter(Mandatory)][string]$What
    )

    $word = '(?:prod|prd|production|produzione|live)(?!\p{L})'
    # 'pre prod' and 'non prod' are not production; what else the name says still counts ('Pre-Prod / Live').
    $near = @($Name | Where-Object { ($_ -replace "(?<!\p{L})(?:pre|non|no|not)[\W_]*$word") -match "(?<!\p{L})$word" } | Sort-Object -Unique)
    if (-not $near) { return }
    $shown = @($near | Select-Object -First 5 | ForEach-Object { "'$_'" }) -join ', '
    if ($near.Count -gt 5) { $shown += ", +$($near.Count - 5) more" }
    [pscustomobject]@{
        PSTypeName = 'AdoScope.Note'
        Message    = Protect-AdoScopeText "$($near.Count) $What with a production-like name match no production pattern and were not checked as production: $shown. If they are production, set ProductionPatterns in the config."
    }
}

function Get-AdoScopeAuditedTarget {
    # A hidden project is unknown. Only an explicit project filter can exclude a declared target.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string[]]$Target)

    $projects = $Context.Collections['Projects']
    $filtered = ${projects}?['Filtered'] -is [bool] -and $projects.Filtered
    if ($filtered) {
        $visible = @{}
        foreach ($p in $projects.Items) { if ($p -is [hashtable] -and $p['id']) { $visible[[string]$p.id] = $true } }
    }
    foreach ($id in $Target) {
        if (-not $filtered -or $visible.ContainsKey(($id -split '/')[0])) { $id }
    }
}

function Get-AdoScopeProductionParameterError {
    <# Validate block of the checks using Get-AdoScopeProductionPipeline: one message per invalid entry. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Parameters)

    $guid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
    foreach ($pattern in $Parameters.productionPatterns) {
        try { $null = [WildcardPattern]::new($pattern).IsMatch('') } catch { "productionPatterns contains an invalid wildcard pattern '$pattern'" }
    }
    foreach ($target in $Parameters.productionEnvironments) {
        if ($target -notmatch "^$guid/environment/[1-9][0-9]*$") { "productionEnvironments entry '$target' is not '<project GUID>/environment/<id>'" }
    }
    foreach ($target in $Parameters.criticalPipelines) {
        if ($target -notmatch "^$guid/definition/[1-9][0-9]*$") { "criticalPipelines entry '$target' is not '<project GUID>/definition/<id>'" }
    }
}
