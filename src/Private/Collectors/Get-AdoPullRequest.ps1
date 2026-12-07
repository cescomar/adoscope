# Days of completed pull requests read back from the context's CollectedAt; SEC018 accepts windows up to this.
$script:PullRequestWindowDays = 90
# Snapshot time set by Get-AdoScopeProjectData while a project is collected ($null outside).
$script:CollectionTime = $null

function Get-AdoPullRequest {
    <#
    .SYNOPSIS
        Pull requests of one project completed between (CollectedAt - PullRequestWindowDays) and
        the start of this collector, reduced to id, repository, target branch, closedDate (UTC
        timestamp or $null), a Boolean bypassPolicy and a Boolean hasBypassReason ($null =
        unknown). Never keeps the reason text, title, description, author, reviewers or server
        error text. The lower bound is the context's snapshot, so a project collected hours later
        still covers the whole window; the fixed maxTime keeps completions made during the run
        from shifting $skip pages. Paging continues until an empty page (the $top maximum is
        undocumented, so a short page proves nothing); a pull request seen twice fails the project.
        https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests-by-project
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $until = [datetime]::UtcNow
    $anchor = if ($script:CollectionTime -is [datetime]) { $script:CollectionTime } else { $until }
    # minTime is exclusive ("after"): start one second earlier so a completion exactly at the cutoff is read.
    $since = $anchor.AddDays(-$script:PullRequestWindowDays).AddSeconds(-1)
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $skip = 0
    do {
        $query = @{ 'searchCriteria.status' = 'completed'; 'searchCriteria.queryTimeRangeType' = 'closed'
            'searchCriteria.minTime' = $since.ToString('o'); 'searchCriteria.maxTime' = $until.ToString('o'); '$top' = 500; '$skip' = $skip }
        $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/git/pullrequests" -Query $query
        try { $page = @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict) }
        catch {
            # Keep the HTTP status (Forbidden vs Failed), not the server's text.
            $status = $_.Exception.PSObject.Properties['StatusCode']?.Value
            throw [System.Net.Http.HttpRequestException]::new("completed pull requests could not be listed$(if ($status) { " (HTTP $([int]$status))" }).", $null, $status)
        }
        foreach ($pr in $page) {
            # A server that ignores $skip would return the same page forever.
            if (-not $seen.Add("$($pr['repository']?['id'])/$($pr['pullRequestId'])")) { throw 'completed pull requests: the same pull request was returned on two pages.' }
            ConvertTo-AdoScopePullRequest -PullRequest $pr -Organization $Organization -Auth $Auth -Project $Project
        }
        $skip += $page.Count
    } while ($page.Count)
}

function ConvertTo-AdoScopePullRequest {
    <#
    .SYNOPSIS
        One completed pull request reduced to bypass evidence. Observed live (2026-12-07) on three
        completed pull requests, in the list and by id: a normal completion has completionOptions
        without bypassPolicy; a bypass without reason keeps bypassPolicy = true; a bypass with a
        reason kept bypassReason but no bypassPolicy. So a bypass is bypassPolicy = true or a
        non-blank bypassReason; options without either mean no bypass. A pull request listed
        without completionOptions is read by id; still none, or values of another type, leave
        bypassPolicy $null (unknown, never "no bypass"). Only Booleans are kept; a failed read
        keeps a fixed message with the HTTP status, not the server's text.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][hashtable]$PullRequest,
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $repo = $PullRequest['repository']
    $repoId = if ($repo -is [hashtable] -and $repo['id'] -is [string]) { $repo.id } else { $null }
    $id = $PullRequest['pullRequestId']
    $item = @{
        id            = if ($id -is [int] -or $id -is [long]) { $id } else { $null }
        repository    = @{ id = $repoId; name = if ($repo -is [hashtable] -and $repo['name'] -is [string]) { $repo.name } else { $null } }
        targetRefName = if ($PullRequest['targetRefName'] -is [string]) { $PullRequest.targetRefName } else { $null }
        closedDate    = if ($PullRequest['closedDate'] -as [datetime]) { ([datetime]$PullRequest.closedDate).ToUniversalTime().ToString('o') } else { $null }
        _project      = @{ id = $Project.id; name = $Project.name }
    }
    $options = $PullRequest['completionOptions']
    if ($options -isnot [hashtable] -and $repoId -and $null -ne $item.id) {
        $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/git/repositories/$repoId/pullrequests/$($item.id)"
        try {
            $content = (Invoke-AdoScopeRequest -Uri $uri -Auth $Auth).Content
            $options = if ($content -is [hashtable] -and $content['pullRequestId'] -eq $item.id) { $content['completionOptions'] } else { $null }
        }
        catch {
            $status = $_.Exception.PSObject.Properties['StatusCode']?.Value
            $item._error = "completion options of pull request $($item.id) could not be read$(if ($status) { " (HTTP $([int]$status))" })"
        }
    }
    $item.bypassPolicy = $null; $item.hasBypassReason = $null
    if ($options -is [hashtable]) {
        # Each signal on its own: absent, valid, or present but malformed (explicit null included).
        $reason = $options['bypassReason']
        $item.hasBypassReason = if (-not $options.ContainsKey('bypassReason')) { $false } elseif ($reason -is [string]) { [bool]$reason.Trim() } else { $null }
        $flag = $options['bypassPolicy']
        $flagBad = $options.ContainsKey('bypassPolicy') -and $flag -isnot [bool]
        # Either valid positive proves a bypass; otherwise a malformed signal leaves it unknown.
        $item.bypassPolicy = if (($flag -is [bool] -and $flag) -or $item.hasBypassReason -eq $true) { $true }
        elseif ($flagBad -or $null -eq $item.hasBypassReason) { $null }
        else { $false }
    }
    $item
}
