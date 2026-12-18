function Get-AdoBuildDefinition {
    <#
    .SYNOPSIS
        Build definitions of one project, reduced to the fields checks use (allow-list).
        includeAllProperties is required (without it the list omits process and triggers), but
        full definitions also carry plain-text variable values and classic task inputs such as
        inline scripts: keeping them would copy credentials into saved contexts (reproduced in
        the lab). Variables keep only isSecret / _valueLooksLikeCredential / allowOverride.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $query = @{ includeLatestBuilds = 'true'; includeAllProperties = 'true' }
    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/build/definitions" -Query $query
    foreach ($d in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) {
        $latest = $d['latestBuild']
        @{
            id          = $d.id
            name        = $d.name
            path        = $d['path']
            queueStatus = $d['queueStatus']
            createdDate = $d['createdDate']
            project     = @{ id = $Project.id; name = $Project.name }
            # yamlFilename and repository.id match the definition with adotaint pipeline facts.
            process     = @{ type = $d['process']?['type']; yamlFilename = $d['process']?['yamlFilename'] }
            repository  = @{ type = $d['repository']?['type']; id = $d['repository']?['id'] }
            # Default queue (names and ids only): where a YAML job without pool runs (AGT005, adotaint kind Default).
            queue       = if ($d['queue'] -is [hashtable]) {
                $pool = $d.queue['pool']
                @{ id = $d.queue['id']; name = $d.queue['name']; pool = if ($pool -is [hashtable]) { @{ id = $pool['id']; name = $pool['name']; isHosted = $pool['isHosted'] } } else { $null } }
            }
            else { $null }
            latestBuild = if ($latest -is [hashtable]) { @{ queueTime = $latest['queueTime']; finishTime = $latest['finishTime']; result = $latest['result'] } } else { $null }
            triggers    = @(foreach ($trigger in $d['triggers']) {
                    if ($trigger -isnot [hashtable]) { @{ _malformed = $true }; continue }
                    $forks = $trigger['forks']
                    @{
                        triggerType = $trigger['triggerType']
                        forks       = if ($forks -is [hashtable]) { @{ enabled = $forks['enabled']; allowSecrets = $forks['allowSecrets']; allowFullAccessToken = $forks['allowFullAccessToken'] } } else { $null }
                        # Pull request trigger: a team member's comment required before a build (SEC006).
                        isCommentRequiredForPullRequest = $trigger['isCommentRequiredForPullRequest']
                    }
                })
            variables   = ConvertTo-AdoScopeVariableSummary -Variable $d['variables']
        }
    }
}
