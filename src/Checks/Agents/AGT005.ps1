@{
    Id          = 'AGT005'
    Title       = 'Pipeline leaves the job token on a self-hosted agent'
    Category    = 'Agents'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Medium'
    Rationale   = 'A checkout with persistCredentials: true writes the job access token into the Git configuration of the working folder, so every later step of the job, including scripts from the repository and third-party tasks, can read it from disk. On a self-hosted agent that disk is shared with other jobs and outlives the job: anyone else running code on the machine can pick the token up and act as the pipeline while it is valid. Needs adotaint facts (-PipelineFactsPath): without them the check is NotEvaluated, and a pipeline without matching facts is not evaluated (the coverage note counts them).'
    Remediation = 'Remove persistCredentials: true from the checkout steps. A step that must push or tag gets the token only for itself (env: SYSTEM_ACCESSTOKEN: $(System.AccessToken) and git -c http.extraheader=...). Prefer ephemeral agents (scale-set agents torn down after each use) for pipelines that need it.'
    Requires    = @('BuildDefinitions', 'QueuePermissions', 'PipelineFacts')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        $facts = Get-AdoScopePipelineFact -Context $Context
        # Pool and queue names, and queue ids, of each project's self-hosted queues (QueuePermissions lists no
        # Microsoft-hosted one). Hashtable keys: case-insensitive, as Azure DevOps names compare.
        $selfHosted = @{}
        $selfHostedQueue = @{}
        foreach ($queue in @($Context.Collections.QueuePermissions.Items)) {
            if ($queue -isnot [hashtable] -or $queue['pool'] -isnot [hashtable] -or $queue.pool['isHosted'] -eq $true) { continue }
            $project = [string]$queue['_project']?['id']
            if (-not $selfHosted.ContainsKey($project)) { $selfHosted[$project] = @{} }
            foreach ($name in @($queue['name'], $queue.pool['name'] | Where-Object { $_ })) { $selfHosted[$project][[string]$name] = $true }
            $selfHostedQueue["$project/$($queue['id'])"] = $true
        }
        $unresolved = 0; $unresolvedDefault = 0; $noPool = 0; $undecided = 0; $incomplete = 0
        foreach ($definition in @($Context.Collections.BuildDefinitions.Items)) {
            if ($definition -isnot [hashtable]) { continue }
            $match = $facts.Match["$($definition['project']?['id'])/definition/$($definition['id'])"]
            if (-not $match) { continue }
            $pipeline = $match.Pipeline
            if ($pipeline.persistCredentials -eq $false) { continue }
            $projectId = [string]$definition['project']?['id']
            $queues = $selfHosted[$projectId]
            # Default: a job without pool runs on the definition's default queue. $true self-hosted, $false hosted, $null unknown.
            $default = $definition['queue']
            $defaultSelfHosted = if ($default -isnot [hashtable]) { $null }   # none, or a context collected before it was kept
            elseif ($selfHostedQueue.ContainsKey("$projectId/$($default['id'])")) { $true }
            elseif ($default['pool'] -is [hashtable] -and $default.pool['isHosted'] -is [bool]) { -not $default.pool['isHosted'] }
            else { $null }
            $found = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $unknownPools = 0; $unknownDefault = 0
            foreach ($pool in $pipeline.pools) {
                if ($pool.kind -eq 'Hosted') { continue }
                if ($pool.kind -eq 'Default') {
                    if ($null -eq $defaultSelfHosted) { $unknownDefault++ }
                    elseif ($defaultSelfHosted) { $null = $found.Add($(if ($default['pool']?['name']) { [string]$default.pool['name'] } else { [string]$default['name'] })) }
                    continue
                }
                if ($pool.kind -eq 'Named' -and $pool.name -and $queues -and $queues.ContainsKey($pool.name)) { $null = $found.Add($pool.name); continue }
                $unknownPools++   # an expression, or a name not among the project's self-hosted queues
            }
            if ($pipeline.persistCredentials -ne $true) {
                # null: adotaint could not tell; it matters only where the pipeline may run on a self-hosted agent.
                if ($found.Count -or $unknownPools -or $unknownDefault -or -not @($pipeline.pools).Count) { $undecided++ }
                continue
            }
            $unresolved += $unknownPools
            if ($unknownDefault) { $unresolvedDefault++ }
            # Every job yields a pool entry (Default included): an empty list is unexpected, so unknown.
            if (-not @($pipeline.pools).Count) { $noPool++ }
            elseif (-not $found.Count -and $pipeline.coverage.status -ne 'Evaluated') { $incomplete++ }
            $revision = if ($match.Revision) { $match.Revision } else { 'unknown' }
            foreach ($name in $found) {
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition['name'] -ResourceId ([string]$definition['id']) -Key $name `
                    -Detail "Pipeline '$($definition['name'])' persists checkout credentials (persistCredentials: true in '$($pipeline.entryPoint)', adotaint revision $revision) and runs on self-hosted pool '$name'."
            }
        }
        if ($unresolved) { New-AdoScopeUnknown -Reason "$unresolved pool reference(s) of pipelines persisting checkout credentials are expressions or names not among the project's self-hosted queues" }
        if ($unresolvedDefault) { New-AdoScopeUnknown -Reason "$unresolvedDefault pipeline(s) persisting checkout credentials run jobs on the definition's default queue, which is not known as self-hosted or Microsoft-hosted (unreadable, or a context collected before it was kept)" }
        if ($noPool) { New-AdoScopeUnknown -Reason "$noPool pipeline(s) persisting checkout credentials list no pool in their facts" }
        if ($undecided) { New-AdoScopeUnknown -Reason "$undecided pipeline(s) that may run on a self-hosted agent where adotaint could not tell whether checkout credentials persist" }
        if ($incomplete) { New-AdoScopeUnknown -Reason "$incomplete pipeline(s) persisting checkout credentials whose facts are not fully evaluated: a self-hosted pool may be missing" }
        if ($facts.Note) { [pscustomobject]@{ PSTypeName = 'AdoScope.Note'; Message = $facts.Note } }
    }
}
