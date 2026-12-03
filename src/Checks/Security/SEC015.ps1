@{
    Id          = 'SEC015'
    Title       = 'Principal allowed to bypass branch policies'
    Category    = 'Security'
    Standards   = @('CICD-SEC-1')
    Severity    = 'High'
    Rationale   = 'Branch policies (required reviewers, build validation) are the review gate before code reaches the default branch and the pipelines that deploy it. A user or group allowed to bypass them, when pushing or when completing a pull request, can merge unreviewed code; a grant to a group extends to its members unless they are denied elsewhere. Azure DevOps sets these permissions for no group by default.'
    Remediation = 'In Project settings > Repositories > Security (or the repository or branch), set "Bypass policies when pushing" and "Bypass policies when completing pull requests" to Not set for this principal. Keep emergency bypass for a small break-glass group that is reviewed and audited, and suppress that finding with a reason.'
    Requires    = @('GitPermissions', 'Projects')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        # One finding per scope, principal and permission: granting the other bypass later is new.
        foreach ($g in Get-AdoScopeGitGrant -Context $Context -Permission 'PolicyExempt', 'PullRequestBypassPolicy') {
            $what = if ($g.Permission -eq 'PolicyExempt') { 'bypass policies when pushing' } else { 'bypass policies when completing pull requests' }
            $who = if ($g.IsGroup) { "Group '$($g.Principal)'" } else { "'$($g.Principal)'" }
            New-AdoScopeFinding -Project $g.Project -Resource $g.Resource -ResourceId $g.Token -Key "$($g.Descriptor)|$($g.Permission)" `
                -Detail "$who is allowed to $what."
        }
    }
}
