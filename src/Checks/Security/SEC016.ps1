@{
    Id          = 'SEC016'
    Title       = 'Build service identity with control over repositories'
    Category    = 'Security'
    Standards   = @('CICD-SEC-5')
    Severity    = 'High'
    Rationale   = 'Every pipeline job can act as the build service identity. If it may force-push, bypass branch policies or change repository permissions, directly or through a group it belongs to, any pipeline (including one changed in a pull request) can rewrite protected history or remove the controls around it. By default the project build service can only read repositories.'
    Remediation = 'In Project settings > Repositories > Security, set Force push, Bypass policies and Manage permissions to Not set for the build service identity. When it receives them through a group, remove the build service from that group (or the permission from the group). Give pipelines that must push a dedicated branch or repository with Contribute only, and protect the default branch with policies.'
    Requires    = @('GitPermissions', 'Projects')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        $permissions = 'ForcePush', 'PolicyExempt', 'ManagePermissions', 'PullRequestBypassPolicy'
        # Entries by token and principal, under the ACL descriptor and the identity's own (a well-known
        # group's differ, observed live): a deny there vetoes what a group grants at that scope.
        $byPrincipal = @{}
        foreach ($e in @($Context.Collections.GitPermissions.Items)) {
            if ($e -isnot [hashtable]) { continue }
            $byPrincipal["$($e['token'])|$($e['descriptor'])"] = $e
            if ($e['identity'] -is [hashtable] -and $e.identity['descriptor']) { $byPrincipal["$($e['token'])|$($e.identity.descriptor)"] = $e }
        }
        $grants = @(Get-AdoScopeGitGrant -Context $Context -Permission $permissions | Where-Object { -not $_.Branch })
        $direct = @{}
        $unresolved = 0; $unknownGroups = 0; $unnamedMembers = 0; $unverifiedDeny = 0
        # A service identity with a GUID among its names (a project build service's provider name, observed
        # live) and no build service name may be a renamed build service: unknown, never "not a build service".
        $hasGuid = { param($names) [bool]@($names | Where-Object { $_ -match '^[0-9a-fA-F-]{32,36}$' }) }
        foreach ($g in $grants) {
            # A principal without a name cannot be told apart from a build service: unknown, never clean.
            if (-not $g.Resolved) { $unresolved++; continue }
            if (-not ($g.Names -like '* Build Service (*)')) {
                if ($g.Descriptor -like 'Microsoft.TeamFoundation.ServiceIdentity;*' -and (& $hasGuid $g.Names)) { $unresolved++ }
                continue
            }
            # Branch scopes were skipped above: whoever creates a branch, the build service included, gets these on it by default.
            $direct["$($g.Token)|$($g.Descriptor)|$($g.Permission)"] = $true
            New-AdoScopeFinding -Project $g.Project -Resource $g.Resource -ResourceId $g.Token -Key "$($g.Descriptor)|$($g.Permission)" `
                -Detail "'$($g.Principal)' is allowed '$($g.Permission)' on $(if ($g.Project) { "project '$($g.Project)'" } else { 'every project' })."
        }
        foreach ($g in $grants | Where-Object IsGroup) {
            if (-not $g.HasMemberData -or $g.ServiceMembers -isnot [array]) { $unknownGroups++; continue }
            $bit = $script:GitPermissionBit[$g.Permission]
            foreach ($m in $g.ServiceMembers) {
                $names = @(@($m['name'], $m['providerName']) | Where-Object { $_ })
                if (-not $names -or (-not ($names -like '* Build Service (*)') -and (& $hasGuid $names))) { $unnamedMembers++; continue }
                if (-not ($names -like '* Build Service (*)')) { continue }
                if ($direct.ContainsKey("$($g.Token)|$($m.descriptor)|$($g.Permission)")) { continue }   # already reported as a direct grant
                # Deny wins at the same scope: on the build service itself or on any group it is in.
                if ($m['memberOf'] -isnot [array]) { $unverifiedDeny++; continue }
                $principals = @($m.descriptor) + @($m.memberOf)
                $deniedAt = { param($token) @($principals | Where-Object {
                            $own = $byPrincipal["$token|$_"]
                            $own -and ((([long]$own['deny']) -bor ([long]$own['effectiveDeny'])) -band $bit)
                        }) }
                if (& $deniedAt $g.Token) { continue }
                # A deny from a parent scope against an explicit allow here: precedence not verified, unknown.
                $parts = $g.Token -split '/'
                $parents = @(1..($parts.Count - 1) | ForEach-Object { $parts[0..($parts.Count - 1 - $_)] -join '/' })
                if ($parts.Count -gt 1 -and @($parents | ForEach-Object { & $deniedAt $_ })) { $unverifiedDeny++; continue }
                New-AdoScopeFinding -Project $g.Project -Resource "$($g.Where) :: $($names[0]) (via $($g.Principal))" -ResourceId $g.Token `
                    -Key "$($m.descriptor)|$($g.Descriptor)|$($g.Permission)" `
                    -Detail "'$($names[0])' is allowed '$($g.Permission)' on $(if ($g.Project) { "project '$($g.Project)'" } else { 'every project' }) through group '$($g.Principal)'."
            }
        }
        if ($unresolved) { New-AdoScopeUnknown -Reason "$unresolved grant(s) to a principal whose name could not be read: a build service identity among them cannot be recognized" }
        if ($unknownGroups) { New-AdoScopeUnknown -Reason "$unknownGroups group grant(s) whose members could not be read (or a context collected before members were): a build service may receive them through the group" }
        if ($unnamedMembers) { New-AdoScopeUnknown -Reason "$unnamedMembers service identity member(s) of privileged groups whose name could not be read or does not tell whether it is a build service" }
        if ($unverifiedDeny) { New-AdoScopeUnknown -Reason "$unverifiedDeny build service grant(s) through a group that a deny may cancel (its group memberships could not be read, or a deny is inherited from a parent scope)" }
    }
}
