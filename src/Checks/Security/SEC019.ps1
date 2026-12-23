@{
    Id          = 'SEC019'
    Title       = 'Service connection open to all pipelines used by a run with a production deployment record'
    Category    = 'Security'
    Standards   = @('CICD-SEC-5')
    Severity    = 'High'
    Rationale   = 'SEC001 shows that any pipeline in the project could use the credential. This shows more: in the last days, the same pipeline run that used it also has a deployment record on a production environment. That is where to restrict first. The link is the run only: it does not prove that the deploying stage or job used the connection, nor what the credential may do in the target.'
    Remediation = 'In Project settings > Service connections > the connection > Security, disable "Grant access permission to all pipelines" and authorize only the pipelines that need it; add approvals and checks to the connection and to the environment. Verify what the credential may do in the target (for Azure Resource Manager, its role assignments).'
    # days: runs and deployments of the last N days (from collection time) are compared.
    # productionPatterns: environment names treated as production (case-insensitive -like, as in PIP001).
    # productionEnvironments: environments declared production whatever their name, as
    #   '<project GUID>/environment/<id>' (the form of a PIP008 ResourceId).
    Parameters  = @{
        days                   = 30
        productionPatterns     = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live')
        productionEnvironments = @()
    }
    Validate    = {
        param($Parameters)
        foreach ($pattern in $Parameters.productionPatterns) {
            try { $null = [WildcardPattern]::new($pattern).IsMatch('') } catch { "productionPatterns contains an invalid wildcard pattern '$pattern'" }
        }
        foreach ($target in $Parameters.productionEnvironments) {
            if ($target -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/environment/[1-9][0-9]*$') {
                "productionEnvironments entry '$target' is not '<project GUID>/environment/<id>'"
            }
        }
    }
    Requires    = @('ServiceConnections', 'ServiceConnectionUsage', 'EnvironmentDeployments')
    Test        = {
        param($Context, $Parameters)
        $since = ([datetimeoffset]$Context.CollectedAt).AddDays(-$Parameters.days)
        # Records of the window, newest first. One without a readable time, plan type or owner id
        # cannot be placed or linked: counted as unknown, never dropped as "nothing there".
        $recent = { param($list)
            foreach ($r in $list) {
                $t = $r['time'] -as [datetimeoffset]
                if (-not $t) { $count.Unlinked++ }
                elseif ($t -lt $since) { continue }
                elseif ($null -eq $r['ownerId'] -or -not $r['planType']) { $count.Unlinked++ }
                else { $r }
            }
        }
        # A list cut at the read limit covers the window only if its oldest record is older than the window.
        $covers = { param($list, $truncated)
            if ($truncated -is [bool] -and -not $truncated) { return $true }
            $last = $list | Select-Object -Last 1
            $oldest = ${last}?['time'] -as [datetimeoffset]
            [bool]($oldest -and $oldest -lt $since)
        }
        # Production deployments by project and run. Environments are project-scoped, so the run that
        # deployed belongs to that project, where the connection must be open for this path to exist.
        $deployed = @{}
        $unknownTargets = 0; $count = @{ Unlinked = 0 }; $seen = @{}
        foreach ($environment in @($Context.Collections.EnvironmentDeployments.Items)) {
            if ($environment -isnot [hashtable]) { continue }
            $projectId = $environment['_project']?['id']
            $name = [string]$environment['name']
            $seen["$projectId/environment/$($environment['id'])"] = $true
            $declared = "$projectId/environment/$($environment['id'])" -in @($Parameters.productionEnvironments)
            if (-not $declared -and -not @($Parameters.productionPatterns | Where-Object { $name -like $_ })) { continue }
            if ($environment['_deployments'] -isnot [array]) { $unknownTargets++; continue }   # unreadable, or a context collected before
            # More deployments in the window than were read: unknown, but what was read still links.
            if (-not (& $covers $environment._deployments $environment['_deploymentsTruncated'])) { $unknownTargets++ }
            foreach ($record in @(& $recent @($environment._deployments | Where-Object { $_['result'] -ne 'skipped' }))) {
                $key = "$projectId|$($record['planType'])|$($record['ownerId'])"
                if (-not $deployed.ContainsKey($key)) { $deployed[$key] = [System.Collections.Generic.List[object]]::new() }
                $deployed[$key].Add(@{ Environment = $environment; Record = $record; Declared = $declared })
            }
        }
        $missing = @($Parameters.productionEnvironments | Where-Object { -not $seen.ContainsKey($_) })
        if ($missing) { $missing = @(Get-AdoScopeAuditedTarget -Context $Context -Target $missing) }
        $usage = @{}
        foreach ($u in @($Context.Collections.ServiceConnectionUsage.Items)) { if ($u -is [hashtable]) { $usage["$($u['_project']?['id'])|$($u['id'])"] = $u } }
        $unknownUses = 0
        foreach ($endpoint in @($Context.Collections.ServiceConnections.Items)) {
            if ($endpoint['_error']) { continue }   # permissions unreadable: unknown, not restricted (collection is Partial)
            if ($endpoint['_pipelinePermissions'] -isnot [hashtable]) { New-AdoScopeUnknown -Reason "pipeline permissions of service connection '$($endpoint['name'])' are missing"; continue }
            if (-not ($endpoint['_pipelinePermissions']?['allPipelines']?['authorized'] -eq $true)) { continue }
            $projectId = $endpoint['_project']?['id']
            $use = $usage["$projectId|$($endpoint.id)"]
            if ($use -isnot [hashtable] -or $use['_runs'] -isnot [array]) { $unknownUses++; continue }
            if (-not (& $covers $use._runs $use['_runsTruncated'])) { $unknownUses++ }
            $found = @{}
            foreach ($run in @(& $recent $use._runs)) {   # newest first: the first match per environment is the latest
                foreach ($hit in @($deployed["$projectId|$($run.planType)|$($run.ownerId)"])) {
                    if (-not $hit -or $found.ContainsKey([string]$hit.Environment.id)) { continue }
                    $found[[string]$hit.Environment.id] = $true
                    $target = $hit.Environment
                    $why = if ($hit.Declared) { 'declared production' } else { 'production by name' }
                    $stage = if ($hit.Record['stage']) { "stage '$($hit.Record.stage)', " } else { '' }
                    $when = $hit.Record['time'] -as [datetimeoffset]
                    $on = if ($when) { " on $($when.UtcDateTime.ToString('yyyy-MM-dd'))" } else { '' }
                    New-AdoScopeFinding -Project $endpoint['_project']?['name'] -Resource "$($endpoint.name) -> $($target.name)" -ResourceId $endpoint.id `
                        -Key ([string]$target.id) `
                        -Detail ("Service connection '$($endpoint.name)' is open to every pipeline in the project. Run $($run.ownerId) of pipeline '$($run['pipeline'])' used it " +
                            "and has a deployment record on environment '$($target.name)' ($why; $stage$($hit.Record['result'] ?? 'result unknown'))$on. " +
                            'Same run; not proven to be the same stage or job.')
                }
            }
        }
        if ($missing) { New-AdoScopeUnknown -Reason "$($missing.Count) declared production environment(s) not found in the audited projects" }
        if ($unknownTargets) { New-AdoScopeUnknown -Reason "$unknownTargets production environment(s) whose deployments in the last $($Parameters.days) days could not all be read" }
        if ($unknownUses) { New-AdoScopeUnknown -Reason "$unknownUses service connection(s) open to all pipelines whose uses in the last $($Parameters.days) days could not all be read" }
        if ($count.Unlinked) { New-AdoScopeUnknown -Reason "$($count.Unlinked) use(s) or production deployment(s) without a readable time or a run to link" }
    }
}
