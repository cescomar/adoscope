@{
    Id          = 'SEC016'
    Title       = 'Build service identity with control over repositories'
    Category    = 'Security'
    Standards   = @('CICD-SEC-5')
    Severity    = 'High'
    Rationale   = 'Every pipeline job can act as the build service identity. If it may force-push, bypass branch policies or change repository permissions, any pipeline (including one changed in a pull request) can rewrite protected history or remove the controls around it. By default the project build service can only read repositories.'
    Remediation = 'In Project settings > Repositories > Security, set Force push, Bypass policies and Manage permissions to Not set for the build service identity. Give pipelines that must push a dedicated branch or repository with Contribute only, and protect the default branch with policies.'
    # Direct grants to the identity only: grants it receives through a group are not evaluated.
    Requires    = @('GitPermissions', 'Projects')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        $unresolved = 0
        foreach ($g in Get-AdoScopeGitGrant -Context $Context -Permission 'ForcePush', 'PolicyExempt', 'ManagePermissions', 'PullRequestBypassPolicy') {
            # A principal without a name cannot be told apart from a build service: unknown, never clean.
            if (-not $g.Resolved) { if (-not $g.Branch) { $unresolved++ }; continue }
            if (-not ($g.Names -like '* Build Service (*)')) { continue }
            # Branch scopes are skipped: whoever creates a branch, the build service included, gets these on it by default.
            if ($g.Branch) { continue }
            New-AdoScopeFinding -Project $g.Project -Resource $g.Resource -ResourceId $g.Token -Key "$($g.Descriptor)|$($g.Permission)" `
                -Detail "'$($g.Principal)' is allowed '$($g.Permission)' on $(if ($g.Project) { "project '$($g.Project)'" } else { 'every project' })."
        }
        if ($unresolved) { New-AdoScopeUnknown -Reason "$unresolved grant(s) to a principal whose name could not be read: a build service identity among them cannot be recognized" }
    }
}
