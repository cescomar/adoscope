function Get-AdoRepository {
    <# Git repositories of one project (items already carry project { id; name }). #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    Invoke-AdoScopeListRequest -Uri (Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/git/repositories") -Auth $Auth -Cache -Strict
}

function Get-AdoRepositoryActivity {
    <#
    .SYNOPSIS
        Latest commit date on the default branch of each active, non-empty repository.
        Separate from Repositories because it costs one call per repository.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    # ponytail: one commits call per repository; batch via Git stats if orgs with thousands of repos get slow.
    foreach ($repo in Get-AdoRepository -Organization $Organization -Auth $Auth -Project $Project) {
        if (-not $repo['defaultBranch'] -or $repo['isDisabled']) { continue }
        $item = @{
            id             = $repo.id
            name           = $repo.name
            defaultBranch  = $repo.defaultBranch
            lastCommitDate = $null
            _project       = @{ id = $Project.id; name = $Project.name }
        }
        # One repository that cannot be read marks only itself; the others are still read.
        Add-AdoScopeEnrichment -Item $item -Key 'lastCommitDate' -What 'last commit' -Value {
            $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/git/repositories/$($repo.id)/commits" `
                -Query @{ 'searchCriteria.$top' = 1 }
            $response = Invoke-AdoScopeRequest -Uri $uri -Auth $Auth
            $last = $response.Content?['value'] | Select-Object -First 1
            ${last}?['committer']?['date']
        }
        $item
    }
}
