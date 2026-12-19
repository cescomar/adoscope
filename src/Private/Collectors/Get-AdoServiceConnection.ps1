function Get-AdoServiceConnection {
    <#
    .SYNOPSIS
        Service connections of one project, reduced to the fields checks use (no endpoint
        data or authorization parameters other than authenticationType and, for NuGet feeds
        with scheme None, whether a nugetkey parameter exists), each enriched with:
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
        if ($item.type -eq 'externalnugetfeed' -and $item.authorization.scheme -eq 'None') {
            # The API can redact the value. Keep only the parameter's presence, never the key;
            # without parameters it is unknown ($null), not absent.
            $p = $endpoint['authorization']['parameters']
            $item.authorization.hasNuGetKeyParameter = if ($p -is [hashtable]) { $p.ContainsKey('nugetkey') } else { $null }
        }
        Add-AdoScopeEnrichment -Item $item -Key '_pipelinePermissions' -What 'pipeline permissions' -Value {
            Get-AdoPipelinePermission -Organization $Organization -Auth $Auth -Project $Project -ResourceType endpoint -ResourceId $item.id
        }
        $item
    }
}

# Records read per execution history or deployment record list (first page only).
$script:RunRecordLimit = 50

function Get-AdoServiceConnectionUsage {
    <#
    .SYNOPSIS
        Recent uses of each service connection of one project, from its execution history
        (one call per connection, the RunRecordLimit latest records). Separate from
        ServiceConnections because of that cost.
          _lastUse        @{ time; pipeline; planType } of the latest record; time is $null when
                          Azure DevOps has no record.
          _runs           @(@{ planType; ownerId; pipeline; time }) of those records, newest first:
                          ownerId is the run (build id for YAML pipelines), as in deployment records.
          _runsTruncated  $true when the limit was reached: older uses were not read.
        A failed or malformed read, or a latest record without a time, sets them to $null and
        marks the item (_error): a history that is not empty is never "no recorded use".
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
        $item = @{ id = $endpoint['id']; name = $endpoint['name']; type = $endpoint['type']; _project = @{ id = $Project.id; name = $Project.name }; _runs = $null; _runsTruncated = $null }
        Add-AdoScopeEnrichment -Item $item -Key '_lastUse' -What 'execution history' -Value {
            # Newest first: observed live (SPEC.md, SEC014, SEC019).
            $historyUri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/serviceendpoint/$($item.id)/executionhistory" -Query @{ top = $script:RunRecordLimit }
            $page = Get-AdoScopeRunRecord -Uri $historyUri -Auth $Auth
            $runs = @($page.Records | ForEach-Object { $_['data'] })
            $data = $runs | Select-Object -First 1
            $time = ${data}?['finishTime'] ?? ${data}?['startTime']
            if ($runs.Count -and -not ($time -as [datetimeoffset])) { throw 'the latest use has no readable time.' }
            $item._runs = @($runs | ForEach-Object { ConvertTo-AdoScopeRunReference -Record $_ })
            $item._runsTruncated = $page.More
            @{ time = $time; pipeline = ${data}?['definition']?['name']; planType = ${data}?['planType'] }
        }
        $item
    }
}

function Get-AdoScopeRunRecord {
    <#
    The first page of an execution history or deployment record list: Records, and More when older
    records were not read (a continuation token, or RunRecordLimit records). Throws unless 'value'
    is a list of objects, so a malformed answer is never "no runs".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][uri]$Uri, [Parameter(Mandatory)][pscustomobject]$Auth)

    $response = Invoke-AdoScopeRequest -Uri $Uri -Auth $Auth
    $value = $response.Content?['value']
    if ($value -isnot [System.Collections.IList] -or @($value | Where-Object { $_ -isnot [hashtable] })) { throw 'the run list is missing or malformed.' }
    [pscustomobject]@{
        Records = @($value)
        More    = [bool]($response.ContinuationToken -or $response.Content['continuationToken'] -or $value.Count -ge $script:RunRecordLimit)
    }
}

function ConvertTo-AdoScopeRunReference {
    <#
    planType, ownerId (the run), pipeline, definitionId and time of an execution history or deployment record;
    ownerId $null when absent. Not the run number (owner name): it may contain who requested the run.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()][object]$Record)

    @{
        planType = ${Record}?['planType']; ownerId = ${Record}?['owner']?['id']
        pipeline = ${Record}?['definition']?['name']; definitionId = ${Record}?['definition']?['id']
        time = ${Record}?['finishTime'] ?? ${Record}?['startTime']
    }
}
