function Get-AdoServiceConnection {
    <#
    .SYNOPSIS
        Service connections of one project, reduced to the fields checks use (no endpoint
        data or authorization parameters other than authenticationType), each enriched with:
          _project             @{ id; name } of the project it was listed in
          _pipelinePermissions pipeline permissions in that project ('allPipelines' is absent unless open to all)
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
    foreach ($endpoint in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) {
        $item = @{
            id            = $endpoint['id']
            name          = $endpoint['name']
            type          = $endpoint['type']
            authorization = @{
                scheme     = $endpoint['authorization']?['scheme']
                parameters = @{ authenticationType = $endpoint['authorization']?['parameters']?['authenticationType'] }
            }
            _project      = @{ id = $Project.id; name = $Project.name }
        }
        Add-AdoScopeEnrichment -Item $item -Key '_pipelinePermissions' -What 'pipeline permissions' -Value {
            Get-AdoPipelinePermission -Organization $Organization -Auth $Auth -Project $Project -ResourceType endpoint -ResourceId $item.id
        }
        $item
    }
}
