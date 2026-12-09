@{
    Id          = 'AGT005'
    Title       = 'Pipeline that persists checkout credentials runs jobs on a self-hosted agent'
    Category    = 'Agents'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Medium'
    Rationale   = 'A checkout with persistCredentials: true writes the job access token into the Git configuration of the working folder, so every later step of the job, including scripts from the repository and third-party tasks, can read it from disk. On a self-hosted agent that disk is shared with other jobs and outlives the job: anyone else running code on the machine can pick the token up and act as the pipeline while it is valid. Facts of adotaint v0.3.0 or later say which pool the persisting job runs on. Older facts are pipeline-wide: a finding then means that some checkout persists credentials and some job runs on the self-hosted pool, a potential exposure; check that the persisting checkout runs in such a job. Needs adotaint facts (-PipelineFactsPath): without them the check is NotEvaluated, and a YAML pipeline without matching facts makes it Partial (the message counts them).'
    Remediation = 'Remove persistCredentials: true from the checkout steps. A step that must push or tag gets the token only for itself (env: SYSTEM_ACCESSTOKEN: $(System.AccessToken) and git -c http.extraheader=...). Prefer ephemeral agents (scale-set agents torn down after each use) for pipelines that need it.'
    Requires    = @('BuildDefinitions', 'PipelineFacts')
    # Hosting comes from the project's queue list (hosted queues included), never from permissions: a 403 on a queue's
    # pipeline permissions is not a gap here. Without the list, a default queue the definition describes is still resolved.
    Optional    = @('AgentQueues')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        $facts = Get-AdoScopePipelineFact -Context $Context
        # Hosting of each project's queues: pool and queue names -> isHosted values seen, queue id -> isHosted.
        # Only a strict boolean is evidence: a queue listed without isHosted proves nothing.
        # Hashtable keys: case-insensitive, as Azure DevOps names compare.
        $byName = @{}; $byId = @{}
        foreach ($queue in @($Context.Collections['AgentQueues']?['Items'])) {
            if ($queue -isnot [hashtable]) { continue }
            $project = [string]$queue['_project']?['id']
            $hosted = if ($queue['pool'] -is [hashtable] -and $queue.pool['isHosted'] -is [bool]) { $queue.pool['isHosted'] } else { $null }
            if (-not $byName.ContainsKey($project)) { $byName[$project] = @{} }
            foreach ($name in @($queue['name'], $queue['pool']?['name'])) {
                if ($name -isnot [string] -or -not $name) { continue }
                if (-not $byName[$project].ContainsKey($name)) { $byName[$project][$name] = [System.Collections.Generic.List[object]]::new() }
                $byName[$project][$name].Add($hosted)
            }
            $byId["$project/$($queue['id'])"] = @{ Hosted = $hosted; Name = $(if ($queue['pool']?['name']) { $queue.pool['name'] } else { $queue['name'] }) }
        }
        # $true self-hosted, $false Microsoft-hosted, $null unknown: no strict boolean, or booleans that disagree.
        $resolve = { param($Values) $known = @($Values | Where-Object { $_ -is [bool] } | Sort-Object -Unique); if ($known.Count -eq 1 -and @($Values).Count -eq @($Values | Where-Object { $_ -is [bool] }).Count) { -not $known[0] } else { $null } }
        $unresolved = 0; $unresolvedDefault = 0; $noPool = 0; $undecided = 0; $incomplete = 0
        foreach ($definition in @($Context.Collections.BuildDefinitions.Items)) {
            if ($definition -isnot [hashtable]) { continue }
            $projectId = [string]$definition['project']?['id']
            $match = $facts.Match["$projectId/definition/$($definition['id'])"]
            if (-not $match) { continue }   # counted below with the YAML definitions without facts
            $pipeline = $match.Pipeline
            if ($pipeline.persistCredentials -eq $false) { continue }   # false only on Evaluated facts (contract)
            # Default: a job without pool runs on the definition's default queue. Evidence from the queue list and from
            # the definition; a queue listed without isHosted proves nothing, and conflicting evidence is unknown.
            $default = $definition['queue']
            $listed = if ($default -is [hashtable]) { $byId["$projectId/$($default['id'])"] }
            $evidence = @(if ($listed -and $null -ne $listed.Hosted) { $listed.Hosted }; if ($default -is [hashtable] -and $default['pool']?['isHosted'] -is [bool]) { $default.pool['isHosted'] })
            $defaultSelfHosted = if ($evidence.Count) { & $resolve $evidence } else { $null }
            $defaultName = if ($listed -and $listed.Name) { $listed.Name } elseif ($default -is [hashtable] -and $default['pool']?['name']) { $default.pool['name'] } elseif ($default -is [hashtable]) { $default['name'] }
            $found = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $unknownPools = 0; $unknownDefault = 0; $undecidedPools = 0
            # adotaint v0.3.0+ says per pool whether a job running on it persists credentials; an older facts file has
            # only the pipeline-wide value, so every pool of a persisting pipeline counts (a potential exposure).
            $perPool = @($pipeline.pools).Count -and -not @($pipeline.pools | Where-Object { -not $_.ContainsKey('persistCredentials') }).Count
            foreach ($pool in $pipeline.pools) {
                if ($pool.kind -in 'Hosted', 'Agentless') { continue }   # a fresh machine, or no agent at all
                if ($pool.kind -eq 'Default') {
                    $name = $defaultName
                    $selfHosted = if ($defaultSelfHosted -and -not $defaultName) { $null } else { $defaultSelfHosted }
                }
                else {
                    $seen = $null   # assigned, not from an if-expression: that would unroll the list
                    if ($pool.kind -eq 'Named' -and $pool.name -is [string] -and $byName.ContainsKey($projectId)) { $seen = $byName[$projectId][$pool.name] }
                    $selfHosted = if ($null -ne $seen) { & $resolve $seen.ToArray() } else { $null }
                    $name = $pool.name
                }
                if ($selfHosted -eq $false) { continue }
                $persist = if ($perPool) { $pool.persistCredentials } else { $true }   # pipeline-wide: decided below
                if ($persist -eq $false) { continue }   # no job on this pool persists credentials
                if ($null -eq $persist) { $undecidedPools++; continue }   # its jobs could not tell
                if ($selfHosted) { $null = $found.Add([string]$name) }
                elseif ($pool.kind -eq 'Default') { $unknownDefault++ }
                else { $unknownPools++ }   # an expression, a name not listed, or hosting not known
            }
            $partialFacts = $pipeline.coverage.status -ne 'Evaluated'   # the pool list may miss jobs (contract)
            # Every job yields a pool entry (Default and Agentless included): an empty list is unexpected, so unknown.
            $empty = -not @($pipeline.pools).Count
            if ($pipeline.persistCredentials -ne $true) {
                # null: adotaint could not tell; it matters only where the pipeline may run on a self-hosted agent.
                if ($found.Count -or $unknownPools -or $unknownDefault -or $undecidedPools -or $empty -or $partialFacts) { $undecided++ }
                continue
            }
            if ($undecidedPools) { $undecided++ }
            $unresolved += $unknownPools
            if ($unknownDefault) { $unresolvedDefault++ }
            if ($empty) { $noPool++ }
            if ($partialFacts) { $incomplete++ }   # findings below stay; another self-hosted pool may be missing
            $revision = if ($match.Revision) { $match.Revision } else { 'unknown' }
            foreach ($name in $found) {
                $where = if ($perPool) { "a job on self-hosted pool '$name' persists checkout credentials (persistCredentials: true in '$($pipeline.entryPoint)', adotaint revision $revision): the job token may be left on those agents." }
                else { "Pipeline '$($definition['name'])' persists checkout credentials (persistCredentials: true in '$($pipeline.entryPoint)', adotaint revision $revision) and runs jobs on self-hosted pool '$name': the job token may be left on those agents (the facts do not tell whether the persisting checkout runs in one of those jobs)." }
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition['name'] -ResourceId ([string]$definition['id']) -Key $name `
                    -Detail $(if ($perPool) { "In pipeline '$($definition['name'])', $where" } else { $where })
            }
        }
        if ($unresolved) { New-AdoScopeUnknown -Reason "$unresolved pool reference(s) of pipelines persisting checkout credentials are expressions, or names not known as self-hosted or Microsoft-hosted queues of the project" }
        if ($unresolvedDefault) { New-AdoScopeUnknown -Reason "$unresolvedDefault pipeline(s) persisting checkout credentials run jobs on the definition's default queue, which is not known as self-hosted or Microsoft-hosted (unreadable, conflicting, or a context collected before it was kept)" }
        if ($noPool) { New-AdoScopeUnknown -Reason "$noPool pipeline(s) persisting checkout credentials list no pool in their facts" }
        if ($undecided) { New-AdoScopeUnknown -Reason "$undecided pipeline(s) that may run on a self-hosted agent where adotaint could not tell whether checkout credentials persist" }
        if ($incomplete) { New-AdoScopeUnknown -Reason "$incomplete pipeline(s) persisting checkout credentials whose facts are not fully evaluated: a self-hosted pool may be missing" }
        if ($facts.Without) { New-AdoScopeUnknown -Reason "$($facts.Without) of $($facts.Yaml) YAML pipeline definition(s) have no matching adotaint facts (-PipelineFactsPath)" }
    }
}
