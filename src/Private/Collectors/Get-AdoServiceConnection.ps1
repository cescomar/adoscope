function Get-AdoServiceConnection {
    <#
    .SYNOPSIS
        Service connections of one project, reduced to the fields checks use (no endpoint
        data or authorization parameters other than authenticationType), each enriched with:
          _project             @{ id; name } of the project it was listed in
          _pipelinePermissions pipeline permissions in that project ('allPipelines' is absent unless open to all)
        sharedWith: names of the other projects the connection is shared with (empty if none).
        A connection shared with several projects appears once per project: permissions are per project.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/serviceendpoint/endpoints"
    foreach ($endpoint in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache) {
        $item = @{
            id            = $endpoint['id']
            name          = $endpoint['name']
            type          = $endpoint['type']
            authorization = @{
                scheme     = $endpoint['authorization']?['scheme']
                parameters = @{ authenticationType = $endpoint['authorization']?['parameters']?['authenticationType'] }
            }
            _project      = @{ id = $Project.id; name = $Project.name }
            # serviceEndpointProjectReferences may include the listing project itself: keep only the others.
            sharedWith    = @(@($endpoint['serviceEndpointProjectReferences']) | Where-Object { $_ -is [hashtable] -and $_['projectReference'] -is [hashtable] } |
                    ForEach-Object { $_.projectReference } | Where-Object { $_['id'] -ne $Project.id -and $_['name'] } | ForEach-Object { [string]$_['name'] } | Sort-Object -Unique)
        }
        Add-AdoScopeEnrichment -Item $item -Key '_pipelinePermissions' -What 'pipeline permissions' -Value {
            Get-AdoPipelinePermission -Organization $Organization -Auth $Auth -Project $Project -ResourceType endpoint -ResourceId $item.id
        }
        $item
    }
}

function Get-AdoServiceConnectionUsage {
    <#
    .SYNOPSIS
        Latest recorded use of each service connection of one project, from its execution
        history. Separate from ServiceConnections because it costs one call per connection.
          _lastUse  @{ time; pipeline; planType } of the latest record; time is $null when
                    Azure DevOps has no record. A failed read marks the item (_error).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/serviceendpoint/endpoints"
    foreach ($endpoint in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache) {
        $item = @{ id = $endpoint['id']; name = $endpoint['name']; type = $endpoint['type']; _project = @{ id = $Project.id; name = $Project.name } }
        Add-AdoScopeEnrichment -Item $item -Key '_lastUse' -What 'execution history' -Value {
            # Newest first: observed live (SPEC.md, SEC014), so top=1 is the latest use.
            $historyUri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/serviceendpoint/$($item.id)/executionhistory" -Query @{ top = 1 }
            $record = (Invoke-AdoScopeRequest -Uri $historyUri -Auth $Auth).Content?['value'] | Select-Object -First 1
            $data = ${record}?['data']
            @{ time = ${data}?['finishTime'] ?? ${data}?['startTime']; pipeline = ${data}?['definition']?['name']; planType = ${data}?['planType'] }
        }
        $item
    }
}
