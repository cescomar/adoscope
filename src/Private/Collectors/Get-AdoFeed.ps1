function Get-AdoFeed {
    <#
    .SYNOPSIS
        Azure Artifacts feeds of the organization (feeds service): organization-scoped and
        project-scoped ones (observed live: the organization list includes project feeds, with
        `project`, a few seconds after creation). Kept: id, name, isEnabled, upstreamEnabled,
        upstream sources (name, protocol, location, type, status) and _project. Never packages.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/packaging/feeds' -Service feeds
    foreach ($f in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict -Cache) {
        $feed = @{
            id              = $f['id']
            name            = $f['name']
            isEnabled       = $f['isEnabled']
            upstreamEnabled = $f['upstreamEnabled']
            upstreamSources = @($f['upstreamSources'] | Where-Object { $_ -is [hashtable] } | ForEach-Object {
                    @{ name = $_['name']; protocol = $_['protocol']; location = $_['location']; upstreamSourceType = $_['upstreamSourceType']; status = $_['status'] }
                })
        }
        if ($f['project'] -is [hashtable] -and $f['project']['id']) { $feed._project = @{ id = $f['project']['id']; name = $f['project']['name'] } }
        $feed
    }
}

function Get-AdoFeedPermission {
    <#
    .SYNOPSIS
        The feeds of Get-AdoFeed (one shared read of the list) with _permissions: role,
        displayName (only returned with includeIds=true) and isInheritedRole. A collection of
        its own, like EnvironmentPermissions: a 403 on permissions must not make SEC021 Partial.
        Project feed permissions answer 404 on the organization route (observed live): they are
        read under the project.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    foreach ($feed in Get-AdoFeed -Organization $Organization -Auth $Auth) {
        $scope = if ($feed['_project']) { "$($feed._project.id)/" } else { '' }
        Add-AdoScopeEnrichment -Item $feed -Key '_permissions' -What 'feed permissions' -Value {
            $uri = Get-AdoScopeApiUri -Organization $Organization -Path "${scope}_apis/packaging/feeds/$($feed.id)/permissions" -Service feeds -Query @{ includeIds = 'true' }
            , @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict | ForEach-Object {
                    @{ role = $_['role']; displayName = $_['displayName']; isInheritedRole = $_['isInheritedRole'] }
                })
        }
        $feed
    }
}
