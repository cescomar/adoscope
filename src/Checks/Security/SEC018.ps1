@{
    Id          = 'SEC018'
    Title       = 'Pull request completed with branch policies bypassed'
    Category    = 'Security'
    Standards   = @('CICD-SEC-1')
    Severity    = 'Medium'
    Rationale   = 'A pull request completed with the bypass option was merged without its branch policies (required reviewers, build validation) being enforced. SEC015 shows who may bypass; this check shows when the option was actually used. The flag does not prove that nobody reviewed the change or that a build failed, only that the policies did not gate the merge.'
    Remediation = 'Review each listed pull request: confirm the bypass was an approved emergency and that its changes were reviewed afterwards. Ask users to record a reason when bypassing, and remove the bypass permission from those who do not need it (see SEC015). Suppress a reviewed pull request with a reason.'
    # Window in days back from the collection time; the collector reads 91 days of completed pull requests.
    Parameters  = @{ days = 30 }
    Validate    = {
        param($Parameters)
        if ($Parameters.days -gt 90) { 'days must be at most 90: the collector reads 90 days of completed pull requests' }
    }
    Requires    = @('PullRequests')
    Test        = {
        param($Context, $Parameters)
        $until = ([datetime]$Context.CollectedAt).ToUniversalTime()
        $since = $until.AddDays(-$Parameters.days)
        foreach ($pr in $Context.Collections.PullRequests.Items) {
            if ($pr -isnot [hashtable] -or $pr['_error']) { New-AdoScopeUnknown -Reason 'completion options of a pull request could not be read'; continue }
            $id = $pr['id']
            $repoId = $pr['repository']?['id']
            if (($id -isnot [int] -and $id -isnot [long]) -or $repoId -isnot [string] -or -not $repoId) { New-AdoScopeUnknown -Reason 'a pull request has no readable id or repository'; continue }
            $closed = $pr['closedDate'] -as [datetime]
            if (-not $closed) { New-AdoScopeUnknown -Reason "pull request $id has no readable completion date"; continue }
            # Inclusive window ending at the context's collection time: later completions belong to the next run.
            $closed = $closed.ToUniversalTime()
            if ($closed -lt $since -or $closed -gt $until) { continue }
            if ($pr['bypassPolicy'] -isnot [bool]) { New-AdoScopeUnknown -Reason "bypass flag of pull request $id is missing or malformed"; continue }
            if (-not $pr.bypassPolicy) { continue }
            $reason = if ($pr['hasBypassReason'] -isnot [bool]) { 'whether a reason was recorded is unknown' } elseif ($pr.hasBypassReason) { 'a reason was recorded' } else { 'no reason was recorded' }
            New-AdoScopeFinding -Project $pr['_project']?['name'] -Resource "$([string]$pr['repository']?['name'])!$id" -ResourceId "$repoId/$id" `
                -Detail "Pull request $id into '$($pr['targetRefName'])' was completed on $($closed.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)) with branch policies bypassed; $reason."
        }
    }
}
