@{
    Id          = 'AGT001'
    Title       = 'Self-hosted agent pool shared across trust boundaries'
    Category    = 'Agents'
    Standards   = @('CICD-SEC-5')
    Severity    = 'High'
    Rationale   = 'Projects of different trust levels share a self-hosted pool. If agents are reused between jobs, a pipeline in a low-trust project can tamper with an agent and then read or alter what a high-trust project builds or deploys. An elastic pool can start agents on demand even when none are running.'
    Remediation = 'Give each trust group its own agent pool (or use ephemeral agents, e.g. scale-set agents with "tear down after each use"), and remove the pool from the projects of the other groups in Project settings > Agent pools.'
    # Example: @{ production = @('payments', 'core'); sandbox = @('playground') }. Projects not listed are ignored.
    Parameters  = @{ trustGroups = @{} }
    # Without trust groups the check cannot tell a risky pool from a fine one: NotEvaluated, not clean.
    RequiredParameters = @('trustGroups')
    Validate    = {
        param($Parameters)
        $groups = $Parameters.trustGroups
        if ($groups.Count -eq 1) { 'trustGroups needs at least two groups to find a pool shared between them' }
        $owner = @{}
        foreach ($group in $groups.Keys) {
            foreach ($project in @($groups[$group])) {
                if ($owner.ContainsKey($project) -and $owner[$project] -ne $group) { "project '$project' is in trust groups '$($owner[$project])' and '$group'" }
                $owner[$project] = $group
            }
        }
    }
    Requires    = @('AgentQueues', 'Projects')   # trust-group projects outside the scope make it Partial
    Test        = {
        param($Context, $Parameters)
        $groupOf = @{}
        foreach ($group in $Parameters.trustGroups.Keys) {
            foreach ($project in @($Parameters.trustGroups[$group])) { $groupOf[[string]$project] = $group }
        }
        $collectedProjects = @($Context.Collections.Projects.Items | ForEach-Object { $_['name'] })
        foreach ($project in $groupOf.Keys | Sort-Object) {
            if ($project -notin $collectedProjects) {
                New-AdoScopeUnknown -Reason "Trust-group project '$project' is outside the collected project scope."
            }
        }
        # Skip empty pools such as the built-in Default, but not scale sets that start agents on demand.
        $selfHosted = $Context.Collections.AgentQueues.Items | Where-Object {
            $pool = $_['pool']
            $pool -is [hashtable] -and $pool['isHosted'] -ne $true -and
                -not ($pool.ContainsKey('size') -and [int]$pool['size'] -eq 0 -and [string]$pool['options'] -notmatch 'elasticPool')
        }
        foreach ($pool in $selfHosted | Group-Object { $_.pool['id'] }) {
            $projects = @($pool.Group | ForEach-Object { [string]$_['_project']?['name'] } | Sort-Object -Unique)
            $groups = @($projects | Where-Object { $groupOf.ContainsKey($_) } | ForEach-Object { $groupOf[$_] } | Sort-Object -Unique)
            if ($groups.Count -lt 2) { continue }
            $poolName = $pool.Group[0].pool['name']
            New-AdoScopeFinding -Resource $poolName -ResourceId ([string]$pool.Name) `
                -Detail "Pool '$poolName' is used by trust groups $($groups -join ', ') (projects: $($projects -join ', '))."
        }
    }
}
