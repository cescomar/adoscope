@{
    Id          = 'SEC006'
    Title       = 'Pull requests from forks get secrets or a full-access token'
    Category    = 'Security'
    Standards   = @('CICD-SEC-4')
    Severity    = 'High'
    Rationale   = 'Anyone can open a pull request from a fork. If those builds receive pipeline secrets or a job token with full access, the author of the pull request can change the pipeline to print the secrets or act on the organization. Without a required team member''s comment, a fork pull request starts a build of the author''s code on the pipeline''s agents with no person looking at it first.'
    Remediation = 'In the pipeline triggers, turn off "Make secrets available to builds of forks" and "Make fork builds have the same permissions as regular builds". Better: in Organization/Project settings > Pipelines > Settings, limit building pull requests from forked GitHub repositories to "Securely build" or disable it, and require a team member''s comment before building a pull request (Key fork-no-comment).'
    Requires    = @('BuildDefinitions', 'BuildGeneralSettings')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        $settingsByProject = @{}
        foreach ($s in $Context.Collections.BuildGeneralSettings.Items) { $settingsByProject[[string]$s['_project']?['name']] = $s }
        foreach ($definition in $Context.Collections.BuildDefinitions.Items) {
            $s = $settingsByProject[[string]$definition['project']?['name']]
            if (-not $s) { continue }   # project settings unreadable: unknown, not exposed
            $protected = $s['forkProtectionEnabled'] -eq $true
            if ($protected -and $s['buildsEnabledForForks'] -eq $false) { continue }   # fork builds disabled
            $exposed = foreach ($trigger in @($definition['triggers'] | Where-Object { $_ -is [hashtable] })) {
                $forks = $trigger['forks']
                if ($trigger['triggerType'] -ne 'pullRequest' -or $forks -isnot [hashtable] -or $forks['enabled'] -ne $true) { continue }
                if ($forks['allowSecrets'] -eq $true -and -not ($protected -and $s['enforceNoAccessToSecretsFromForks'] -eq $true)) { 'secrets' }
                if ($forks['allowFullAccessToken'] -eq $true -and -not ($protected -and $s['enforceJobAuthScopeForForks'] -eq $true)) { 'full-access token' }
            }
            # fork-no-comment (Medium): fork builds start without a team member's comment, neither required
            # centrally (with fork protection on) nor by the trigger. Each setting must be readable.
            $forkTriggers = @($definition['triggers'] | Where-Object { $_ -is [hashtable] -and $_['triggerType'] -eq 'pullRequest' -and $_['forks'] -is [hashtable] -and $_.forks['enabled'] -eq $true })
            if ($forkTriggers) {
                $central = $protected -and $s['isCommentRequiredForPullRequest'] -eq $true
                $local = @($forkTriggers | Where-Object { $_['isCommentRequiredForPullRequest'] -eq $true }).Count
                if (-not $central -and -not $local) {
                    if (($protected -and $s['isCommentRequiredForPullRequest'] -isnot [bool]) -or @($forkTriggers | Where-Object { $_['isCommentRequiredForPullRequest'] -isnot [bool] }).Count) {
                        New-AdoScopeUnknown -Reason "comment requirement for fork builds of pipeline '$($definition.name)' is missing (setting or trigger)"
                    }
                    else {
                        New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition.name -ResourceId ([string]$definition.id) -Key 'fork-no-comment' -Severity 'Medium' `
                            -Detail "Pull requests from forks start a build of pipeline '$($definition.name)' without a team member's comment."
                    }
                }
            }
            if (-not $exposed) { continue }
            New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition.name -ResourceId ([string]$definition.id) `
                -Detail "Fork pull request builds receive: $(@($exposed | Sort-Object -Unique) -join ', ')."
        }
    }
}
