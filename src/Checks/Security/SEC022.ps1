@{
    Id          = 'SEC022'
    Title       = 'Broad group can publish to a feed, or build identity owns it'
    Category    = 'Security'
    Standards   = @('CICD-SEC-2', 'CICD-SEC-9')
    Severity    = 'Medium'
    Rationale   = 'Whoever can publish to a feed can ship a package version that every pipeline and developer consuming the feed installs next. Granting it to a group such as Contributors or Project Valid Users lets any member, or a compromised account, replace a dependency; a build identity that owns the feed lets any pipeline change who may publish.'
    Remediation = 'In the feed settings > Permissions, give broad groups Feed Reader or Feed and Upstream Reader (Collaborator), and Feed Publisher (Contributor) only to the build identities and people that release packages. Build identities need Contributor at most, never Owner.'
    # Roles as returned by the API: administrator (Owner), contributor (Feed Publisher), collaborator (Feed and
    # Upstream Reader), reader, none. Inherited roles count: they apply. broadGroups and buildIdentities match
    # the permission's displayName with -like. Disabled feeds and feeds of projects outside the scope are skipped.
    Parameters  = @{
        broadGroups     = @('*\Contributors', '*\Project Valid Users', '*\Project Collection Valid Users', '*\Readers')
        buildIdentities = @('* Build Service (*)')
    }
    Requires    = @('FeedPermissions', 'Projects')
    Test        = {
        param($Context, $Parameters)
        $audited = @($Context.Collections.Projects.Items | ForEach-Object { [string]$_['id'] })
        foreach ($feed in $Context.Collections.FeedPermissions.Items) {
            if ($feed['isEnabled'] -eq $false -or $null -eq $feed['_permissions']) { continue }   # unreadable: collection is Partial
            if ($feed['_project'] -is [hashtable] -and [string]$feed['_project']['id'] -notin $audited) { continue }
            $project = [string]$feed['_project']?['name']
            foreach ($permission in @($feed['_permissions'])) {
                $role = [string]$permission['role']; $name = [string]$permission['displayName']
                if ($role -notin 'administrator', 'contributor') { continue }
                if (-not $name) { New-AdoScopeUnknown -Reason "a $role of feed '$($feed['name'])' has no name"; continue }
                $broad = @($Parameters.broadGroups | Where-Object { $name -like $_ }).Count
                $build = $role -eq 'administrator' -and @($Parameters.buildIdentities | Where-Object { $name -like $_ }).Count
                if (-not $broad -and -not $build) { continue }
                $label = if ($role -eq 'administrator') { 'Owner' } else { 'Feed Publisher (Contributor)' }
                New-AdoScopeFinding -Project $project -Resource ([string]$feed['name']) -ResourceId "feed/$($feed['id'])" -Key $name `
                    -Detail "'$name' is $label of feed '$($feed['name'])'$(if ($permission['isInheritedRole']) { ' (inherited)' })."
            }
        }
    }
}
