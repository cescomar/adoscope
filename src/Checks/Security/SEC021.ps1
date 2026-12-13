@{
    Id          = 'SEC021'
    Title       = 'Feed with a public upstream source outside the allowed list'
    Category    = 'Security'
    Standards   = @('CICD-SEC-3')
    Severity    = 'Medium'
    Rationale   = 'A public upstream source lets a feed pull and cache packages from that registry on behalf of every consumer. A mirror or third-party registry that is not the official one can serve altered or typo-squatted packages, and the team that reviews dependencies does not see the switch.'
    Remediation = 'In the feed settings > Upstream sources, remove the source or replace it with the official registry; if it is required, add its location to allowedUpstreams in the config. Prefer a single curated feed as the upstream of the others.'
    # Public upstream sources only: internal ones point to other Azure Artifacts feeds. Matched with -like on the
    # source location; the defaults are the official registries Azure Artifacts offers as public upstreams.
    # Disabled feeds, feeds with upstreams turned off, upstream sources with status 'disabled' and feeds of
    # projects outside the scope are skipped.
    Parameters  = @{
        allowedUpstreams = @(
            'https://registry.npmjs.org/*', 'https://api.nuget.org/*', 'https://pypi.org/*', 'https://repo.maven.apache.org/*',
            'https://index.crates.io/*', 'https://www.powershellgallery.com/*', 'https://plugins.gradle.org/m2/*'
        )
    }
    Requires    = @('Feeds', 'Projects')
    Test        = {
        param($Context, $Parameters)
        $audited = @($Context.Collections.Projects.Items | ForEach-Object { [string]$_['id'] })
        foreach ($feed in $Context.Collections.Feeds.Items) {
            if ($feed['isEnabled'] -eq $false -or $feed['upstreamEnabled'] -eq $false) { continue }
            if ($feed['_project'] -is [hashtable] -and [string]$feed['_project']['id'] -notin $audited) { continue }
            $project = [string]$feed['_project']?['name']
            foreach ($source in @($feed['upstreamSources'])) {
                $type = [string]$source['upstreamSourceType']; $location = [string]$source['location']
                if ($type -eq 'internal' -or [string]$source['status'] -eq 'disabled') { continue }
                if ($type -ne 'public' -or -not $location) {
                    New-AdoScopeUnknown -Reason "upstream '$($source['name'])' of feed '$($feed['name'])' has type '$type' and location '$location'"
                    continue
                }
                if (@($Parameters.allowedUpstreams | Where-Object { $location -like $_ }).Count) { continue }
                New-AdoScopeFinding -Project $project -Resource ([string]$feed['name']) -ResourceId "feed/$($feed['id'])" -Key ([string]$source['name']) `
                    -Detail "Feed '$($feed['name'])' has the public upstream '$($source['name'])' ($($source['protocol'])) at $location, not in allowedUpstreams."
            }
        }
    }
}
