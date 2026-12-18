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
        $controls = @(
            @{ Local = 'allowSecrets'; Central = 'enforceNoAccessToSecretsFromForks'; Exposure = 'secrets' }
            @{ Local = 'allowFullAccessToken'; Central = 'enforceJobAuthScopeForForks'; Exposure = 'full-access token' }
        )
        foreach ($definition in $Context.Collections.BuildDefinitions.Items) {
            $s = $settingsByProject[[string]$definition['project']?['name']]
            $protected = ${s}?['forkProtectionEnabled']
            if ($protected -is [bool] -and $protected -and $s['buildsEnabledForForks'] -is [bool] -and -not $s.buildsEnabledForForks) { continue }
            $buildsKnown = $protected -is [bool] -and (-not $protected -or $s['buildsEnabledForForks'] -is [bool])
            $unknown = $false
            $noComment = $false
            $exposed = foreach ($trigger in $definition['triggers']) {
                if ($trigger -isnot [hashtable] -or $trigger['triggerType'] -isnot [string] -or -not $trigger.triggerType) { $unknown = $true; continue }
                if ($trigger.triggerType -ne 'pullRequest') { continue }
                $forks = $trigger['forks']
                if ($forks -isnot [hashtable]) { $unknown = $true; continue }
                if ($forks['enabled'] -is [bool] -and -not $forks.enabled) { continue }
                $enabled = $buildsKnown -and $forks['enabled'] -is [bool]
                foreach ($control in $controls) {
                    $allowed = $forks[$control.Local]
                    if ($allowed -is [bool] -and -not $allowed) { continue }
                    $enforced = $protected -is [bool] -and $protected ? $s[$control.Central] : $false
                    if ($enforced -is [bool] -and $enforced) { continue }
                    if (-not $enabled -or $enforced -isnot [bool] -or $allowed -isnot [bool]) { $unknown = $true; continue }
                    $control.Exposure
                }
                $local = $trigger['isCommentRequiredForPullRequest']
                if ($local -is [bool] -and $local) { continue }
                $central = $protected -is [bool] -and $protected ? $s['isCommentRequiredForPullRequest'] : $false
                if ($central -is [bool] -and $central) { continue }
                if (-not $enabled -or $central -isnot [bool] -or $local -isnot [bool]) { $unknown = $true }
                else { $noComment = $true }
            }
            if ($unknown) {
                New-AdoScopeUnknown -Reason "fork protection or comment requirement for pipeline '$($definition.name)' is missing or malformed (setting or trigger)"
            }
            if ($noComment) {
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition.name -ResourceId ([string]$definition.id) -Key 'fork-no-comment' -Severity 'Medium' `
                    -Detail "Pull requests from forks start a build of pipeline '$($definition.name)' without a team member's comment."
            }
            if (-not $exposed) { continue }
            New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition.name -ResourceId ([string]$definition.id) `
                -Detail "Fork pull request builds receive: $(@($exposed | Sort-Object -Unique) -join ', ')."
        }
    }
}
