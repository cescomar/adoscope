@{
    Id          = 'PIP009'
    Title       = 'Variable settable at queue time on a pipeline that deploys to production'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-4')
    Severity    = 'Medium'
    Rationale   = 'Whoever can queue the pipeline can change this variable for that run. If a script or task uses it (inline script, argument, condition, target name), the person queuing chooses what runs or where it deploys without changing reviewed code, and this pipeline deploys to production. adoscope does not read the pipeline YAML: whether and how the variable is used is not checked, and runtime parameters are not seen.'
    Remediation = 'In the pipeline, Edit > Variables > the variable, clear "Let users override this value when running this pipeline". If a choice at queue time is needed, use a runtime parameter with a fixed list of values. Keep "Limit variables that can be set at queue time" on (SEC005): without it any variable can be set at queue time.'
    # A pipeline deploys to production when a deployment record of a production environment in the last
    # `days` (from collection time) comes from it. productionPatterns and productionEnvironments as in SEC019.
    # criticalPipelines: other pipelines to treat the same way, as '<project GUID>/definition/<id>'.
    Parameters  = @{
        days                   = 30
        productionPatterns     = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live')
        productionEnvironments = @()
        criticalPipelines      = @()
    }
    Validate    = {
        param($Parameters)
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
    Requires    = @('BuildDefinitions', 'EnvironmentDeployments')
    Test        = {
        param($Context, $Parameters)
        $since = ([datetimeoffset]$Context.CollectedAt).AddDays(-$Parameters.days)
        # Critical pipelines ('<project id>/definition/<id>') and why.
        $critical = @{}
        foreach ($target in $Parameters.criticalPipelines) { $critical[$target] = 'is declared critical' }
        $unknownTargets = 0; $unlinked = 0; $seen = @{}
        foreach ($environment in @($Context.Collections.EnvironmentDeployments.Items)) {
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
        $audited = @($Context.Collections.Projects.Items | ForEach-Object { [string]$_['id'] })
        $listed = @{}
        $unknownVariables = 0
        foreach ($definition in @($Context.Collections.BuildDefinitions.Items)) {
            if ($definition -isnot [hashtable]) { continue }
            $key = "$($definition['project']?['id'])/definition/$($definition['id'])"
            $listed[$key] = $true
            if (-not $critical.ContainsKey($key)) { continue }
            $variables = $definition['variables']
            if ($variables -isnot [hashtable]) { continue }
            foreach ($name in @($variables.Keys | Sort-Object)) {
                $v = $variables[$name]
                if ($v -isnot [hashtable] -or -not $v.ContainsKey('allowOverride')) { $unknownVariables++; continue }   # a context collected before
                if ($v.allowOverride -ne $true) { continue }
                $secret = if ($v['isSecret'] -eq $true) { 'Secret variable' } else { 'Variable' }
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition['name'] -ResourceId ([string]$definition['id']) -Key $name `
                    -Detail "$secret '$name' can be set when pipeline '$($definition['name'])' is queued; the pipeline $($critical[$key])."
            }
        }
        # A declared target not listed in an audited project may be gone, renamed or hidden.
        $missing = @(@($Parameters.criticalPipelines | Where-Object { -not $listed.ContainsKey($_) }) + @($Parameters.productionEnvironments | Where-Object { -not $seen.ContainsKey($_) }) |
                Where-Object { ($_ -split '/')[0] -in $audited })
        if ($missing) { New-AdoScopeUnknown -Reason "$($missing.Count) declared critical pipeline(s) or production environment(s) not found in the audited projects" }
        if ($unknownTargets) { New-AdoScopeUnknown -Reason "$unknownTargets production environment(s) whose deployments in the last $($Parameters.days) days could not all be read: some pipelines deploying there may be missing" }
        if ($unlinked) { New-AdoScopeUnknown -Reason "$unlinked production deployment record(s) without a readable time, a pipeline id or a YAML plan type" }
        if ($unknownVariables) { New-AdoScopeUnknown -Reason "$unknownVariables variable(s) of critical pipelines without the queue-time setting (context collected before it was kept)" }
    }
}
