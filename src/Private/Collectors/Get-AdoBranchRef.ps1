function Get-AdoBranchRef {
    <# Active repositories with all branch names, never ref identities, commits or statuses. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    foreach ($repo in Get-AdoRepository -Organization $Organization -Auth $Auth -Project $Project) {
        if ($repo['id'] -isnot [string] -or [string]::IsNullOrWhiteSpace($repo['id']) -or
            $repo['name'] -isnot [string] -or [string]::IsNullOrWhiteSpace($repo['name']) -or
            ($repo.ContainsKey('isDisabled') -and $repo['isDisabled'] -isnot [bool])) {
            throw 'Branch inventory returned an invalid repository.'
        }
        if ($repo['isDisabled'] -eq $true) { continue }
        $item = @{
            id = $repo.id
            name = $repo.name
            defaultBranch = $repo['defaultBranch']
            _project = @{ id = $Project.id; name = $Project.name }
        }
        Add-AdoScopeEnrichment -Item $item -Key 'refs' -What 'branch refs' -Value {
            if ($null -ne $item.defaultBranch -and
                ($item.defaultBranch -isnot [string] -or -not $item.defaultBranch.StartsWith('refs/heads/', [StringComparison]::Ordinal) -or $item.defaultBranch.Length -le 11)) {
                throw 'Repository returned an invalid default branch.'
            }
            $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/git/repositories/$($repo.id)/refs" `
                -Query @{ filter = 'heads/'; '$top' = 1000 }
            $names = [System.Collections.Generic.List[string]]::new()
            foreach ($ref in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict) {
                if ($ref['name'] -isnot [string] -or
                    -not $ref['name'].StartsWith('refs/heads/', [StringComparison]::Ordinal) -or $ref['name'].Length -le 11) {
                    throw 'Git refs returned an invalid branch name.'
                }
                $names.Add($ref.name)
            }
            # Keep zero/one names as arrays; failed later pages never expose a partial inventory as complete.
            ,$names.ToArray()
        }
        $item
    }
}
