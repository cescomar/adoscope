function Test-AdoScopeCriticalPolicyCollection {
    <# Absence is evidence only when the project's list is complete, including in old contexts. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Collection, [string]$Project)

    if ($Collection -isnot [hashtable] -or -not $Collection.ContainsKey('Items') -or
        $Collection['Items'] -isnot [array]) { return $false }
    if ($Collection['Status'] -eq 'Ok') { return $true }
    if ($Collection['Status'] -ne 'Partial' -or -not $Collection.ContainsKey('UnreadProjects') -or
        $Collection['UnreadProjects'] -isnot [array]) { return $false }
    if (@($Collection.UnreadProjects | Where-Object { $_ -isnot [string] -or -not $_ }).Count) { return $false }
    return $Project -notin $Collection.UnreadProjects
}

function Get-AdoScopeCriticalPolicyScope {
    <# Tri-state: a malformed scope may cover the branch, but must never prove protection or absence. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Scope, [hashtable]$Repository, [string]$Branch)

    if ($Scope -isnot [hashtable] -or -not $Scope.ContainsKey('repositoryId')) { return 'Unknown' }
    $repoId = $Scope['repositoryId']
    if ($null -ne $repoId) {
        if ($repoId -isnot [string] -or -not $repoId) { return 'Unknown' }
        if ($repoId -ne $Repository.id) { return 'Other' }
    }
    $ref = $Scope['refName']
    if ($Scope['matchKind'] -isnot [string] -or ($null -ne $ref -and $ref -isnot [string])) { return 'Unknown' }
    switch ($Scope['matchKind']) {
        'Exact' {
            if ($ref -isnot [string] -or -not $ref.StartsWith('refs/heads/', [StringComparison]::Ordinal)) { return 'Unknown' }
            if ($Branch.Equals($ref, [StringComparison]::Ordinal)) { return 'Match' }
            if ($Branch.Equals($ref, [StringComparison]::OrdinalIgnoreCase)) { return 'Unknown' }
            return 'Other'
        }
        'Prefix' {
            if ($ref -isnot [string] -or -not $ref.StartsWith('refs/heads/', [StringComparison]::Ordinal)) { return 'Unknown' }
            # Policy prefixes are literal; only the configured branchPatterns use wildcards.
            if ($Branch.StartsWith($ref, [StringComparison]::Ordinal)) { return 'Match' }
            if ($Branch.StartsWith($ref, [StringComparison]::OrdinalIgnoreCase)) { return 'Unknown' }
            return 'Other'
        }
        'DefaultBranch' {
            if ($Repository['defaultBranch'] -isnot [string] -or -not $Repository.defaultBranch.StartsWith('refs/heads/', [StringComparison]::Ordinal)) { return 'Unknown' }
            if ($Branch.Equals($Repository.defaultBranch, [StringComparison]::Ordinal)) { return 'Match' }
            return 'Other'
        }
        default { return 'Unknown' }
    }
}

function Get-AdoScopeCriticalPolicyCoverage {
    <# Policy strength independent of its target. Computed once per policy, not once per branch. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object]$Policy,
        [string]$Kind, [hashtable]$Parameters
    )

    if ($Policy -isnot [hashtable]) { return 'Unknown' }
    if ($Policy['isDeleted'] -is [bool] -and $Policy.isDeleted) { return 'Gap' }
    $type = if ($Policy['type'] -is [hashtable]) { $Policy.type['id'] } else { $null }
    $expectedType = if ($Kind -eq 'review') { 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' } else { '0609b952-1397-4640-95ec-e00a01b2c241' }
    if ($type -is [string] -and $type -and $type -ne $expectedType) { return 'Gap' }
    foreach ($flag in 'isEnabled', 'isBlocking') {
        if ($Policy[$flag] -is [bool] -and -not $Policy[$flag]) { return 'Gap' }
    }
    $settings = $Policy['settings']
    if ($type -isnot [string] -or -not $type -or $Policy['isEnabled'] -isnot [bool] -or $Policy['isBlocking'] -isnot [bool]) { return 'Unknown' }
    if ($settings -isnot [hashtable] -or ($Policy.ContainsKey('isDeleted') -and $Policy['isDeleted'] -isnot [bool])) { return 'Unknown' }

    if ($Kind -eq 'review') {
        $count = $settings['minimumApproverCount']
        if (($count -isnot [int] -and $count -isnot [long]) -or $settings['creatorVoteCounts'] -isnot [bool]) { return 'Unknown' }
        if ($count -lt [Math]::Max(1, $Parameters.minimumApprovers) -or $settings.creatorVoteCounts) { return 'Gap' }
        if ($Parameters.requireVoteReset) {
            if ($settings['resetOnSourcePush'] -isnot [bool]) { return 'Unknown' }
            if (-not $settings.resetOnSourcePush) { return 'Gap' }
        }
    }
    else {
        $id = $settings['buildDefinitionId']
        if (($id -isnot [int] -and $id -isnot [long]) -or $settings['manualQueueOnly'] -isnot [bool]) { return 'Unknown' }
        # SEC017 requires automatic validation, not a blocking policy that only runs on manual request.
        if ($id -le 0 -or $settings.manualQueueOnly) { return 'Gap' }
    }
    # No union-of-globs approximation: filtered policies cannot prove branch-wide protection.
    # ponytail: nonempty path filters are unknown; add a coverage solver only if filtered policies must be certified.
    if ($settings.ContainsKey('filenamePatterns') -and $null -ne $settings.filenamePatterns) {
        if ($settings.filenamePatterns -isnot [array] -or $settings.filenamePatterns.Count) { return 'Unknown' }
    }
    return 'Covered'
}

function Get-AdoScopeCriticalPolicyIndex {
    <# Bucket scopes by project, repository and requirement. Empty ID buckets hold cross-repo or uncertain scopes. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()][object[]]$Policies, [hashtable]$Parameters)

    $index = @{}
    foreach ($policy in $Policies) {
        $project = $null; $scopes = $null
        if ($policy -is [hashtable]) {
            if ($policy['_project'] -is [hashtable] -and $policy._project['id'] -is [string]) { $project = $policy._project.id }
            if ($policy['settings'] -is [hashtable]) { $scopes = $policy.settings['scope'] }
        }
        if ($scopes -isnot [array] -or -not $scopes.Count) { $scopes = ,$null }
        foreach ($kind in 'review', 'build') {
            $strength = Get-AdoScopeCriticalPolicyCoverage -Policy $policy -Kind $kind -Parameters $Parameters
            if ($strength -eq 'Gap') { continue }
            foreach ($scope in $scopes) {
                $repo = if ($scope -is [hashtable] -and $scope['repositoryId'] -is [string]) { $scope.repositoryId }
                $bucket = "$project|$repo|$kind"
                # The hashtable lookup deliberately admits case variants; the ordinal scope check
                # distinguishes confirmed matches from Unknown. Malformed Exact scopes stay in
                # the fallback bucket. Prefix scopes still need a scan within the candidate repo.
                if ($scope -is [hashtable] -and $scope['matchKind'] -is [string] -and $scope.matchKind -eq 'Exact' -and
                    $scope['refName'] -is [string] -and $scope.refName.StartsWith('refs/heads/', [StringComparison]::Ordinal) -and
                    $scope.ContainsKey('repositoryId') -and ($null -eq $scope.repositoryId -or ($scope.repositoryId -is [string] -and $scope.repositoryId))) {
                    $bucket += "|$($scope.refName)"
                }
                if (-not $index.ContainsKey($bucket)) { $index[$bucket] = [Collections.Generic.List[object]]::new() }
                $index[$bucket].Add(@{ Scope = $scope; Covers = ($project -and $strength -eq 'Covered') })
            }
        }
    }
    $index
}
