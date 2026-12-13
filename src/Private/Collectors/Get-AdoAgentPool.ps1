function Get-AdoAgentPool {
    <#
    .SYNOPSIS
        Organization agent pools. Self-hosted pools get _agents; Microsoft-hosted pools
        (isHosted) report placeholder agents and are not expanded.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    foreach ($pool in Invoke-AdoScopeListRequest -Uri (Get-AdoScopeApiUri -Organization $Organization -Path '_apis/distributedtask/pools') -Auth $Auth) {
        $pool._agents = @()
        if ($pool['isHosted'] -ne $true) {
            # One unreadable pool (e.g. project-scoped, SYSTEM_ACCESSTOKEN) marks only itself: collection Partial, others kept.
            $agentsUri = Get-AdoScopeApiUri -Organization $Organization -Path "_apis/distributedtask/pools/$($pool.id)/agents"
            Add-AdoScopeEnrichment -Item $pool -Key '_agents' -What 'pool agents' -Value { , @(Invoke-AdoScopeListRequest -Uri $agentsUri -Auth $Auth) }
        }
        $pool
    }
}

function Get-AdoAgentQueue {
    <# Agent queues of one project: which pools the project can use (queue.pool carries isHosted). #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    foreach ($queue in Invoke-AdoScopeListRequest -Uri (Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/queues") -Auth $Auth -Cache) {
        $queue._project = @{ id = $Project.id; name = $Project.name }
        $queue
    }
}

function Get-AdoQueuePermission {
    <#
    .SYNOPSIS
        Self-hosted agent queues of one project with _project and _pipelinePermissions ('allPipelines'
        is absent unless every pipeline may use it). Microsoft-hosted queues are skipped: a fresh
        machine per job keeps nothing between pipelines. A collection of its own: a 403 on
        permissions must not make AGT001 Partial.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/queues"
    foreach ($queue in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache) {
        if ($queue['pool'] -is [hashtable] -and $queue.pool['isHosted'] -eq $true) { continue }
        $item = @{ id = $queue['id']; name = $queue['name']; pool = $queue['pool']; _project = @{ id = $Project.id; name = $Project.name } }
        if ($queue['pool'] -isnot [hashtable]) {
            # Hosting unknown: it may be a self-hosted production pool. Kept, so the collection is Partial.
            $item._error = "pool of queue '$($queue['name'])' is missing: hosting unknown"
            $item
            continue
        }
        Add-AdoScopeEnrichment -Item $item -Key '_pipelinePermissions' -What 'pipeline permissions' -Value {
            Get-AdoPipelinePermission -Organization $Organization -Auth $Auth -Project $Project -ResourceType queue -ResourceId ([string]$item.id)
        }
        $item
    }
}
