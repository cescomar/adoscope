@{
    Id          = 'AGT004'
    Title       = 'Production self-hosted agent pool open to all pipelines'
    Category    = 'Agents'
    Standards   = @('CICD-SEC-5')
    Severity    = 'Medium'
    Rationale   = 'Self-hosted agents keep files, caches and credentials between jobs and usually reach production networks. If the pool is open to every pipeline of the project, any pipeline, including one created from a feature branch, can run code on those machines and leave something behind for the next deployment.'
    Remediation = 'In Project settings > Agent pools > the pool > Security > Pipeline permissions, remove open access and authorize only the pipelines that need the pool. Prefer ephemeral agents (scale-set agents torn down after each use) for production.'
    # Pool or queue names compared case-insensitively with -like, as in PIP001. Tune to your naming convention.
    Parameters  = @{ productionPatterns = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live') }
    RequiredParameters = @('productionPatterns')
    Requires    = @('QueuePermissions')
    Test        = {
        param($Context, $Parameters)
        $other = [System.Collections.Generic.List[string]]::new()
        foreach ($queue in $Context.Collections.QueuePermissions.Items) {
            $pool = $queue['pool']
            if ($pool -isnot [hashtable] -or $pool['isHosted'] -eq $true) { continue }
            # An empty pool (pool.size = 0, as AGT001) runs nothing; a scale-set (elastic) pool at 0 starts agents on demand.
            if ($pool.ContainsKey('size') -and [int]$pool['size'] -eq 0 -and [string]$pool['options'] -notmatch 'elasticPool') { continue }
            $names = @([string]$pool['name'], [string]$queue['name'])
            if (-not @($Parameters.productionPatterns | Where-Object { $p = $_; @($names | Where-Object { $_ -like $p }).Count })) { $other.AddRange([string[]]$names); continue }
            if ($queue['_error']) { continue }   # permissions unreadable: unknown, not open (collection is Partial)
            if ($queue['_pipelinePermissions'] -isnot [hashtable]) { New-AdoScopeUnknown -Reason "pipeline permissions of queue '$($queue['name'])' are missing"; continue }
            $all = $queue['_pipelinePermissions']?['allPipelines']
            if ($null -ne $all -and ($all -isnot [hashtable] -or $all['authorized'] -isnot [bool])) { New-AdoScopeUnknown -Reason "pipeline permissions of queue '$($queue['name'])' are malformed"; continue }
            if (-not ($all -and $all['authorized'] -eq $true)) { continue }
            New-AdoScopeFinding -Project $queue['_project']?['name'] -Resource ([string]$queue['name']) -ResourceId ([string]$queue.id) `
                -Detail "Self-hosted pool '$($pool['name'])' looks like production and every pipeline in the project may run on it."
        }
        Get-AdoScopeProductionNearMiss -Name $other -What 'agent queues or pools'
    }
}
