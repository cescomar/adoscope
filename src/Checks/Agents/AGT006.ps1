@{
    Id          = 'AGT006'
    Title       = 'Self-hosted pool provisioned into every project'
    Category    = 'Agents'
    Standards   = @('CICD-SEC-7')
    Severity    = 'Low'
    Rationale   = 'With "Auto-provision this agent pool in all projects", every project, including new ones, gets a queue for the pool. Its pipelines can then ask for the pool once authorized, and the self-hosted machines become reachable from projects nobody planned for them; a machine that keeps files, caches or credentials between jobs carries them across projects.'
    Remediation = 'In Organization settings > Agent pools > the pool > Settings, turn off "Auto-provision this agent pool in all projects", and add the pool only to the projects that need it. Keep "Grant access permission to all pipelines" off on each queue (AGT004).'
    Requires    = @('AgentPools')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        foreach ($pool in $Context.Collections.AgentPools.Items) {
            if ($pool -isnot [hashtable] -or $pool['poolType'] -eq 'deployment') { continue }
            if ($pool['isHosted'] -isnot [bool] -or $pool['autoProvision'] -isnot [bool]) { New-AdoScopeUnknown -Reason "hosting or auto-provisioning of pool '$($pool['name'])' is missing"; continue }
            if ($pool.isHosted -or -not $pool.autoProvision) { continue }
            New-AdoScopeFinding -Resource $pool['name'] -ResourceId ([string]$pool['id']) `
                -Detail "Self-hosted pool '$($pool['name'])' is provisioned into every project."
        }
    }
}
