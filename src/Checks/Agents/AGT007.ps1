@{
    Id          = 'AGT007'
    Title       = 'Agent updates disabled on a self-hosted pool'
    Category    = 'Agents'
    Standards   = @('CICD-SEC-7')
    Severity    = 'Low'
    Rationale   = 'With "Allow agents in this pool to automatically update" off, agents stay on the version they were installed with until someone updates them by hand: security fixes of the agent do not arrive. The setting describes the policy, not the version the agents run (AGT002).'
    Remediation = 'In Organization settings > Agent pools > the pool > Settings, turn on automatic agent updates, or schedule manual updates and check versions with AGT002.'
    Requires    = @('AgentPools')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        foreach ($pool in $Context.Collections.AgentPools.Items) {
            # Microsoft-hosted and scale-set (elastic) agents are managed for you.
            if ($pool -isnot [hashtable] -or $pool['isHosted'] -eq $true -or [string]$pool['options'] -match 'elasticPool') { continue }
            if ($pool['isHosted'] -isnot [bool] -or $pool['autoUpdate'] -isnot [bool]) { New-AdoScopeUnknown -Reason "hosting or update policy of pool '$($pool['name'])' is missing"; continue }
            if ($pool.autoUpdate) { continue }
            New-AdoScopeFinding -Resource $pool['name'] -ResourceId ([string]$pool['id']) -Detail "Agents of self-hosted pool '$($pool['name'])' do not update automatically."
        }
    }
}
