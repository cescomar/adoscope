@{
    Id = 'SEC017'
    Title = 'Critical branch without required review or automatic build validation'
    Category = 'Security'
    Standards = @('CICD-SEC-1')
    Severity = 'High'
    Rationale = 'Release branches can receive changes under different policies than the default branch. A review does not validate the build, and a passing build does not provide independent review. The default branch is what most pipelines deploy: without automatic build validation, a change merges without the pipeline having built it.'
    Remediation = 'In Repos > Branches > Branch policies, require a minimum reviewer count without counting the creator vote, and automatic, blocking build validation for the entire target branch. Enable vote reset on new pushes when required. Verify the referenced build separately.'
    # includeDefaultBranch: each repository's default branch is also checked, for build validation only
    # (its reviewers are SEC003's). A branch the patterns select is checked for both.
    Parameters = @{ branchPatterns = @('refs/heads/release/*'); minimumApprovers = 1; requireVoteReset = $false; includeDefaultBranch = $true }
    Validate = {
        param($Parameters)
        if (-not $Parameters.branchPatterns.Count -and -not $Parameters.includeDefaultBranch) { 'branchPatterns must select at least one branch pattern, or includeDefaultBranch be $true' }
        foreach ($pattern in $Parameters.branchPatterns) {
            if ($pattern -cnotlike 'refs/heads/?*') { 'branchPatterns must use full refs/heads/ names' }
            try { $null = [WildcardPattern]::new($pattern).IsMatch('') } catch { 'branchPatterns contains an invalid wildcard pattern' }
        }
        if ($Parameters.minimumApprovers -lt 1) { 'minimumApprovers must be positive' }
    }
    Requires = @('BranchRefs', 'Policies')
    Test = {
        param($Context, $Parameters)
        $policies = $Context.Collections.Policies
        $index = Get-AdoScopeCriticalPolicyIndex -Policies $policies.Items -Parameters $Parameters
        $anySelected = $false
        $patterns = @($Parameters.branchPatterns | ForEach-Object { [WildcardPattern]::new($_, [Management.Automation.WildcardOptions]::CultureInvariant) })
        foreach ($repo in $Context.Collections.BranchRefs.Items) {
            if ($repo -isnot [hashtable] -or $repo['_error'] -or $repo['refs'] -isnot [array] -or -not $repo['id'] -or -not $repo['name'] -or
                -not $repo['_project']?['id'] -or -not $repo['_project']?['name']) {
                New-AdoScopeUnknown -Reason 'Branch inventory or repository identity is incomplete'; continue
            }
            $project = $repo._project
            $complete = Test-AdoScopeCriticalPolicyCollection -Collection $policies -Project $project.name
            $default = $repo['defaultBranch']
            $foundDefault = $false
            foreach ($ref in $repo.refs) {
                if ($ref -isnot [string] -or $ref -cnotlike 'refs/heads/?*') { New-AdoScopeUnknown -Reason 'Invalid Git head in branch inventory'; continue }
                $selected = $false
                foreach ($pattern in $patterns) { if ($pattern.IsMatch($ref)) { $selected = $true; break } }
                $isDefault = $Parameters.includeDefaultBranch -and $default -is [string] -and $ref.Equals($default, [StringComparison]::Ordinal)
                if ($isDefault) { $foundDefault = $true }
                if (-not $selected -and -not $isDefault) { continue }
                if ($selected) { $anySelected = $true }   # the default branch alone does not prove the patterns match anything
                $resource = "$($repo.name): $ref"
                foreach ($kind in @(if ($selected) { 'review' }) + 'build') {
                    $unknown = -not $complete; $covered = $false
                    $local = "$($project.id)|$($repo.id)|$kind"; $shared = "$($project.id)||$kind"
                    $orphan = "|$($repo.id)|$kind"; $unassigned = "||$kind"
                    foreach ($bucket in "$local|$ref", $local, "$shared|$ref", $shared, "$orphan|$ref", $orphan, "$unassigned|$ref", $unassigned) {
                        foreach ($entry in $index[$bucket]) {
                            $match = Get-AdoScopeCriticalPolicyScope -Scope $entry.Scope -Repository $repo -Branch $ref
                            if ($match -eq 'Other') { continue }
                            if ($entry.Covers -and $match -eq 'Match') { $covered = $true; break }
                            $unknown = $true
                        }
                        if ($covered) { break }
                    }
                    if ($covered) { continue }
                    if ($unknown) { New-AdoScopeUnknown -Reason "Cannot establish branch-wide $kind coverage for '$resource'"; continue }
                    # Fingerprints normalize case. Encode the original Git ref so case-distinct branches stay separate.
                    $encoded = [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes($ref)).ToLowerInvariant()
                    $detail = if ($kind -eq 'build') { 'No required automatic build validation covers this branch.' } else { 'No required minimum-reviewer policy meets the configured count and vote-reset requirements without counting the creator vote.' }
                    New-AdoScopeFinding -Project $project.name -Resource $resource -ResourceId $repo.id -Key "${kind}:$encoded" -Detail $detail
                }
            }
            if ($Parameters.includeDefaultBranch -and ($default -or $repo.refs.Count) -and -not $foundDefault) {
                New-AdoScopeUnknown -Reason "default branch of repository '$($repo.name)' is unknown or not in its branch inventory"
            }
        }
        if (-not $anySelected -and @($Parameters.branchPatterns).Count) {
            [pscustomobject]@{ PSTypeName = 'AdoScope.Note'; Message = 'No branch in the readable inventory matched the configured case-sensitive patterns.' }
        }
    }
}
