@{
    Id          = 'SEC003'
    Title       = 'Default branch without required reviewers'
    Category    = 'Security'
    Standards   = @('CICD-SEC-1')
    Severity    = 'Medium'
    Rationale   = 'Without a blocking minimum-reviewers policy, anyone with contribute rights can push or merge to the default branch, and pipelines deploy whatever lands there. One compromised account is enough to ship code. A policy that keeps approvals after new pushes, or lets the last pusher approve, still lets one account add unreviewed changes to an approved pull request.'
    Remediation = 'In Project settings > Repositories > Policies (or the branch policies of the default branch), enable "Require a minimum number of reviewers" as a required policy, with at least the configured number of reviewers and without allowing requestors to approve their own changes. Under "When new changes are pushed", choose "Reset all approval votes" (or "Reset all code reviewer votes"), and enable "Prohibit the most recent pusher from approving their own changes". Set requireVoteReset or blockLastPusher to $false in the config only where another control covers them.'
    # requireVoteReset: approvals are reset on new pushes (resetOnSourcePush). requireVoteOnLastIteration and
    # requireVoteOnEachIteration only ask for one fresh approval, not the whole quorum: not accepted as a reset.
    # blockLastPusher: the last pusher cannot approve (blockLastPusherVote). Each is its own finding (Key).
    Parameters  = @{ minimumApprovers = 1; allowSelfApproval = $false; requireVoteReset = $true; blockLastPusher = $true }
    Requires    = @('Repositories', 'Policies')
    Test        = {
        param($Context, $Parameters)
        # Strength of a reviewer policy, independent of its scope: Covered, Gap (deleted, disabled,
        # not blocking, too few reviewers, self-approval) or Unknown (a flag or setting missing or
        # malformed: never proof of protection, nor of its absence).
        $strength = {
            param($p)
            if ($p['isDeleted'] -eq $true) { return 'Gap' }
            if ($p['isEnabled'] -isnot [bool] -or $p['isBlocking'] -isnot [bool] -or $p['settings'] -isnot [hashtable]) { return 'Unknown' }
            if (-not $p.isEnabled -or -not $p.isBlocking) { return 'Gap' }
            $count = $p.settings['minimumApproverCount']
            if ($count -isnot [int] -and $count -isnot [long]) { return 'Unknown' }
            if ($count -lt $Parameters.minimumApprovers) { return 'Gap' }
            if (-not $Parameters.allowSelfApproval) {
                if ($p.settings['creatorVoteCounts'] -isnot [bool]) { return 'Unknown' }
                if ($p.settings.creatorVoteCounts) { return 'Gap' }
            }
            'Covered'
        }
        # Index policy scopes by "project|repository" ('*' = every repository of the project), so each
        # repository only looks at its own scopes: linear instead of repositories x policies.
        $scopes = @{}
        foreach ($policy in @($Context.Collections.Policies.Items | Where-Object { $_['type']?['id'] -eq 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' })) {
            $state = & $strength $policy
            if ($state -eq 'Gap') { continue }
            $entries = $policy['settings']?['scope']
            if ($entries -isnot [array] -or -not $entries.Count) { $entries = @($null) }
            foreach ($scope in $entries) {
                $id = if ($scope -is [hashtable]) { $scope['repositoryId'] }
                $key = "$($policy['_project']?['id'])|$(if ($id -is [string] -and $id) { $id } else { '*' })"
                if (-not $scopes.ContainsKey($key)) { $scopes[$key] = [System.Collections.Generic.List[hashtable]]::new() }
                $scopes[$key].Add(@{ Scope = $scope; Strength = $state; Policy = $policy })
            }
        }
        # Projects whose policies could not be listed: no policy found there is unknown, not missing (collection Partial).
        # A context saved before UnreadProjects existed: a Partial collection then hides which projects failed, so
        # projects without any policy item are treated as unread.
        $policies = $Context.Collections.Policies
        $unread = if ($policies.ContainsKey('UnreadProjects')) { @($policies.UnreadProjects) }
        elseif ($policies.Status -ne 'Ok') {
            $read = @($policies.Items | ForEach-Object { $_['_project']?['name'] })
            @($Context.Collections.Repositories.Items | ForEach-Object { $_['project']?['name'] } | Where-Object { $_ -notin $read })
        }
        else { @() }
        foreach ($repo in $Context.Collections.Repositories.Items) {
            if ($repo['project']?['name'] -in $unread) { continue }
            $branch = $repo['defaultBranch']
            if (-not $branch -or $repo['isDisabled'] -eq $true) { continue }   # empty or archived
            $project = $repo['project']?['id']
            # Covered when a strong policy's scope matches the branch (case-sensitively, as SEC017);
            # unknown when the only candidates are uncertain (a case-only match, a malformed scope or
            # policy). A scope without ref and match kind covers every branch of its repositories.
            $result = 'Gap'
            $covering = [System.Collections.Generic.List[hashtable]]::new()
            foreach ($entry in @($scopes["$project|$($repo.id)"]) + @($scopes["$project|*"]) | Where-Object { $_ }) {
                $s = $entry.Scope
                $match = if ($s -is [hashtable] -and $s.ContainsKey('repositoryId') -and
                    ($null -eq $s.repositoryId -or ($s.repositoryId -is [string] -and $s.repositoryId -eq $repo.id)) -and
                    $null -eq $s['refName'] -and $null -eq $s['matchKind']) { 'Match' }
                else { Get-AdoScopeCriticalPolicyScope -Scope $s -Repository $repo -Branch $branch }
                if ($match -eq 'Match' -and $entry.Strength -eq 'Covered') { $result = 'Covered'; $covering.Add($entry.Policy); continue }
                if ($match -ne 'Other' -and $result -ne 'Covered') { $result = 'Unknown' }
            }
            if ($result -eq 'Unknown') {
                New-AdoScopeUnknown -Reason "reviewer policy coverage of branch '$branch' in repository '$($repo.name)' is uncertain (a case-only match, or a malformed scope or policy)"
                continue
            }
            if ($result -eq 'Gap') {
                New-AdoScopeFinding -Project $repo['project']?['name'] -Resource $repo.name -ResourceId $repo.id `
                    -Detail "Branch '$branch' has no required policy with at least $($Parameters.minimumApprovers) reviewer(s)."
                continue
            }
            # Further requirements: met when any covering policy enforces them (the strictest applies).
            foreach ($req in @(
                    @{ On = $Parameters.requireVoteReset; Field = 'resetOnSourcePush'; Key = 'vote-reset'; Detail = "keeps approvals when new changes are pushed: a change pushed after approval merges without review" }
                    @{ On = $Parameters.blockLastPusher; Field = 'blockLastPusherVote'; Key = 'last-pusher'; Detail = "lets the most recent pusher approve: one account can push a change and approve it" })) {
                if (-not $req.On) { continue }
                $met = $false
                $unknown = $false
                foreach ($policy in $covering) {
                    $value = $policy.settings[$req.Field]
                    if ($value -isnot [bool]) { $unknown = $true }
                    elseif ($value) { $met = $true; break }
                }
                if ($met) { continue }
                if ($unknown) {
                    New-AdoScopeUnknown -Reason "'$($req.Field)' of the reviewer policy of branch '$branch' in repository '$($repo.name)' is missing or malformed"
                    continue
                }
                New-AdoScopeFinding -Project $repo['project']?['name'] -Resource $repo.name -ResourceId $repo.id -Key $req.Key `
                    -Detail "The reviewer policy of branch '$branch' $($req.Detail)."
            }
        }
    }
}
