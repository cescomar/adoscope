# Collection name -> collector. Projects is collected first by Get-AdoScopeContext.
$script:ProjectCollectors = [ordered]@{
    BuildDefinitions     = 'Get-AdoBuildDefinition'
    Builds               = 'Get-AdoBuild'
    BuildGeneralSettings = 'Get-AdoBuildGeneralSetting'
    ServiceConnections   = 'Get-AdoServiceConnection'
    ServiceConnectionUsage = 'Get-AdoServiceConnectionUsage'
    VariableGroups       = 'Get-AdoVariableGroup'
    SecureFiles          = 'Get-AdoSecureFile'
    Environments         = 'Get-AdoEnvironment'
    EnvironmentPermissions = 'Get-AdoEnvironmentPermission'
    EnvironmentDeployments = 'Get-AdoEnvironmentDeployment'
    Repositories         = 'Get-AdoRepository'
    RepositoryActivity   = 'Get-AdoRepositoryActivity'
    BranchRefs           = 'Get-AdoBranchRef'
    Policies             = 'Get-AdoPolicy'
    PullRequests         = 'Get-AdoPullRequest'
    AgentQueues          = 'Get-AdoAgentQueue'
    QueuePermissions     = 'Get-AdoQueuePermission'
    GateProfiles         = 'Get-AdoGateProfile'
    ReleaseDefinitions   = 'Get-AdoReleaseDefinition'
}
# Organization-wide; not affected by -Project.
$script:OrganizationCollectors = [ordered]@{
    AgentPools       = 'Get-AdoAgentPool'
    UserEntitlements = 'Get-AdoUserEntitlement'
    AdminGroups      = 'Get-AdoAdminGroup'
    Extensions       = 'Get-AdoInstalledExtension'
    PersonalAccessTokens = 'Get-AdoPersonalAccessToken'
    GitPermissions   = 'Get-AdoGitPermission'
    AuditStreams     = 'Get-AdoAuditStream'
    Feeds            = 'Get-AdoFeed'
    FeedPermissions  = 'Get-AdoFeedPermission'
}
# Collection -> REST endpoint read by its collector (GET only), in Markdown; PipelineFacts comes from
# files given at each run, not from the API. Used by reports (what could not be read) and by
# tools/Update-CheckDoc.ps1 (docs/checks.md).
$script:CollectionSource = [ordered]@{
    Projects             = '`_apis/projects`'
    BuildDefinitions     = '`{project}/_apis/build/definitions?includeLatestBuilds&includeAllProperties`'
    Builds               = '`{project}/_apis/build/builds?maxBuildsPerDefinition=50`'
    BuildGeneralSettings = '`{project}/_apis/build/generalsettings`'
    ServiceConnections   = '`{project}/_apis/serviceendpoint/endpoints` + pipeline permissions'
    ServiceConnectionUsage = '`{project}/_apis/serviceendpoint/{id}/executionhistory` (50 latest uses)'
    VariableGroups       = '`{project}/_apis/distributedtask/variablegroups` + pipeline permissions (values discarded)'
    SecureFiles          = '`{project}/_apis/distributedtask/securefiles` + pipeline permissions'
    Environments         = '`{project}/_apis/distributedtask/environments` + check configurations'
    EnvironmentPermissions = '`{project}/_apis/distributedtask/environments` + pipeline permissions'
    EnvironmentDeployments = '`{project}/_apis/distributedtask/environments` + `{project}/_apis/distributedtask/environments/{id}/environmentdeploymentrecords` (50 latest, run references only)'
    Repositories         = '`{project}/_apis/git/repositories`'
    RepositoryActivity   = '`{project}/_apis/git/repositories/{id}/commits` (latest commit)'
    BranchRefs           = '`{project}/_apis/git/repositories` + `{project}/_apis/git/repositories/{id}/refs?filter=heads/` (names only)'
    Policies             = '`{project}/_apis/policy/configurations`'
    PullRequests         = '`{project}/_apis/git/pullrequests?searchCriteria.status=completed` (last 90 days, completion options only) + each pull request listed without them'
    AgentQueues          = '`{project}/_apis/distributedtask/queues`'
    QueuePermissions     = '`{project}/_apis/distributedtask/queues` + pipeline permissions of self-hosted queues'
    GateProfiles         = '`{project}/_apis/distributedtask/environments` + self-hosted `{project}/_apis/distributedtask/queues` + service connections declared in PIP008 (`{project}/_apis/serviceendpoint/endpoints`) + `{project}/_apis/pipelines/checks/configurations?$expand=settings` (gate states only)'
    AgentPools           = '`_apis/distributedtask/pools` + agents of self-hosted pools'
    UserEntitlements     = '`vsaex: _apis/userentitlements`'
    AdminGroups          = '`vssps: _apis/graph/groups`, `graph/users`, `graph/Memberships` (admin groups, nested groups expanded)'
    ReleaseDefinitions   = '`vsrm: {project}/_apis/release/definitions` + each definition (variable values discarded)'
    Extensions           = '`extmgmt: _apis/extensionmanagement/installedextensions`'
    PersonalAccessTokens = '`vssps: _apis/tokenadmin/personalaccesstokens/{user}` for each licensed user (metadata only, never token values)'
    GitPermissions       = '`_apis/accesscontrollists/{Git namespace}?token=repoV2&recurse=true` + `vssps: _apis/identities` (names)'
    AuditStreams         = '`auditservice: _apis/audit/streams` (id, consumer type, status and status reason; never the destination or its credentials)'
    Feeds                = '`feeds: _apis/packaging/feeds` (organization and project feeds, upstream sources; never packages)'
    FeedPermissions      = '`feeds: _apis/packaging/feeds` + `{project}/_apis/packaging/feeds/{id}/permissions?includeIds=true` per feed (roles)'
    PipelineFacts        = '`-PipelineFactsPath`: adotaint facts files (`adotaint scan --facts`), not the REST API'
}

function Get-AdoScopeContext {
    <#
    .SYNOPSIS
        Collects the requested collections from the live organization into a context
        (shape: see Import-AdoScopeContext). A failing project makes the collection
        Partial; failing everywhere makes it Forbidden (all 401/403) or Failed.
        Projects are collected ThrottleLimit at a time; results are merged in project
        order, so the context does not depend on which project finished first.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Collection,
        # Restrict to these project names; all projects when empty.
        [string[]]$Project,
        # Projects (names or GUIDs) the audit identity should see when no -Project restricts the scope:
        # one not visible makes the project collections Partial instead of reading as an empty project.
        [string[]]$ExpectedProject,
        # Service connections whose gates GateProfiles reads: '<project GUID>/endpoint/<id>' (PIP008 targets).
        [string[]]$GateEndpoint,
        [ValidateRange(1, 16)][int]$ThrottleLimit = 1
    )

    $context = @{ SchemaVersion = $script:ContextSchemaVersion; Organization = $Organization; CollectedAt = [datetime]::UtcNow; Collections = @{} }
    # Auth failures surface here and are terminating: nothing else would work.
    $projects = @(Get-AdoProject -Organization $Organization -Auth $Auth)
    if ($Project) {
        # Names enumerated explicitly: under StrictMode an empty list has no 'name' property.
        $visible = @($projects | ForEach-Object { $_.name })
        $unknown = @($Project | Where-Object { $_ -notin $visible })
        if ($unknown) {
            $why = if (-not $visible) { ' The organization returned no visible project: the audit identity may lack project read access.' } else { '' }
            throw "Unknown project(s) in organization '$Organization': $($unknown -join ', ').$why"
        }
        $projects = @($projects | Where-Object { $_.name -in $Project })
    }
    # The projects API answers 200 with an empty list, not 403, to an identity without project read access.
    if (-not $projects) {
        Write-Warning (ConvertTo-AdoScopeLogText "Organization '$Organization' returned no visible project: the audit identity may lack project read access; project-level checks will be NotEvaluated.")
    }
    # An explicit -Project list is already enforced above; outside it, expected projects are out of scope, not denied.
    $missing = @(if (-not $Project) {
        @($ExpectedProject | Where-Object { $_ } | Where-Object { $e = $_; -not @($projects | Where-Object { $_.name -eq $e -or $_.id -eq $e }).Count } | Sort-Object -Unique)
    })
    $context.Collections.Projects = @{ Status = 'Ok'; Items = $projects; Error = $null }
    if ($Project) { $context.Collections.Projects.Filtered = $true }
    if ($missing) {
        $message = "expected project(s) not visible to the audit identity: $($missing -join ', ')"
        Write-Warning (ConvertTo-AdoScopeLogText "Organization '$Organization': $message; checks that read them are Partial.")
        $context.Collections.Projects = @{ Status = 'Partial'; Items = $projects; Error = Protect-AdoScopeText $message; UnreadProjects = $missing }
    }
    $hidden = @($missing | ForEach-Object { [pscustomobject]@{ Project = $_; Exception = [System.Exception]::new('Expected project not visible to the audit identity.'); Whole = $true } })

    $names = @($script:ProjectCollectors.Keys | Where-Object { $_ -in $Collection })
    if ($names -and $projects) {
        $byProject = @{}
        foreach ($outcome in Invoke-AdoScopeProjectBatch -Organization $Organization -Auth $Auth -Project $projects -Collection $names -ThrottleLimit $ThrottleLimit -CollectedAt $context.CollectedAt -GateEndpoint $GateEndpoint) {
            $byProject[$outcome.Project] = $outcome.Data
            Write-Progress -Activity 'adoscope: collecting' -Status "$($byProject.Count) of $($projects.Count) projects ($($outcome.Project))" `
                -PercentComplete ([int](100 * $byProject.Count / $projects.Count))
        }
        Write-Progress -Activity 'adoscope: collecting' -Completed
        foreach ($name in $names) {
            $data = @($projects | ForEach-Object {
                    if ($byProject.ContainsKey($_.name)) { $byProject[$_.name][$name] }
                    else {
                        @{ Items = @(); Errors = @([pscustomobject]@{
                                Project = $_.name
                                Exception = [System.Exception]::new('Project collector returned no outcome.')
                                Whole = $true
                            }) }
                    }
                })
            $context.Collections[$name] = ConvertTo-AdoScopeCollection -Name $name -Item @($data | ForEach-Object { $_.Items }) -Failure (@($data | ForEach-Object { $_.Errors }) + $hidden) -ProjectCount ($projects.Count + $missing.Count)
        }
    }

    # Collections that list the same resources (UserEntitlements, PersonalAccessTokens) share one read of the list.
    $script:ResponseCache = New-AdoScopeResponseCache
    try {
        foreach ($name in $script:OrganizationCollectors.Keys | Where-Object { $_ -in $Collection }) {
            Write-Progress -Activity 'adoscope: collecting' -Status "organization: $name"
            try {
                $items = @(& $script:OrganizationCollectors[$name] -Organization $Organization -Auth $Auth)
                # A failed secondary call marks only its item (Add-AdoScopeEnrichment): collection becomes Partial.
                $failures = @($items | Where-Object { $_ -is [hashtable] -and $_['_error'] } | ForEach-Object {
                        [pscustomobject]@{ Project = '(organization)'; Exception = [System.Exception]::new($_._error) }
                    })
                $context.Collections[$name] = ConvertTo-AdoScopeCollection -Name $name -Item $items -Failure $failures
            }
            catch {
                $failure = [pscustomobject]@{ Project = '(organization)'; Exception = $_.Exception }
                $context.Collections[$name] = ConvertTo-AdoScopeCollection -Name $name -Item @() -Failure $failure
            }
        }
    }
    finally { $script:ResponseCache = $null }
    Write-Progress -Activity 'adoscope: collecting' -Completed
    $context
}

function Invoke-AdoScopeProjectBatch {
    <#
    .SYNOPSIS
        Emits one Get-AdoScopeProjectData outcome per project, in completion order:
        sequentially, or from up to ThrottleLimit parallel runspaces.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable[]]$Project,
        [Parameter(Mandatory)][string[]]$Collection,
        [int]$ThrottleLimit = 1,
        [datetime]$CollectedAt = [datetime]::UtcNow,
        [string[]]$GateEndpoint
    )

    if ($ThrottleLimit -le 1 -or $Project.Count -le 1) {
        foreach ($p in $Project) { Get-AdoScopeProjectData -Organization $Organization -Auth $Auth -Project $p -Collection $Collection -CollectedAt $CollectedAt -GateEndpoint $GateEndpoint }
        return
    }
    $manifest = Join-Path $MyInvocation.MyCommand.Module.ModuleBase 'adoscope.psd1'
    # Each runspace gets its own credential copy (SecureString is not thread-safe); copies are made here, on one thread.
    $work = foreach ($p in $Project) { @{ Project = $p; Auth = Copy-AdoScopeAuth -Auth $Auth } }
    $work | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
        # Runspaces are reused across items, so the module is imported once per runspace.
        if (-not (Get-Module adoscope)) { Import-Module $using:manifest }
        # Runs inside the module scope (private functions); arguments: organization, auth, project, collections, snapshot time, gate endpoints.
        & (Get-Module adoscope) {
            Get-AdoScopeProjectData -Organization $args[0] -Auth $args[1] -Project $args[2] -Collection $args[3] -CollectedAt $args[4] -GateEndpoint $args[5]
        } $using:Organization $_.Auth $_.Project $using:Collection $using:CollectedAt $using:GateEndpoint
    }
}

function Get-AdoScopeProjectData {
    <#
    .SYNOPSIS
        Runs the requested project collectors for one project. Never throws: failures
        (whole collector or one item via _error) are returned per collection.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project,
        [Parameter(Mandatory)][string[]]$Collection,
        # The context's snapshot time; collectors that read a time window (PullRequests) anchor it here.
        [datetime]$CollectedAt = [datetime]::UtcNow,
        [string[]]$GateEndpoint
    )

    $data = @{}
    # Collections that list the same resources (ServiceConnections and ServiceConnectionUsage, ...) share one
    # read of the list per project; the cache lives only while this project is collected.
    $script:ResponseCache = New-AdoScopeResponseCache
    $script:CollectionTime = $CollectedAt.ToUniversalTime()
    try {
        foreach ($name in $Collection) {
            $extra = @{}
            if ($name -eq 'GateProfiles') { $extra.Endpoint = @($GateEndpoint | Where-Object { $_ -like "$($Project.id)/endpoint/*" } | ForEach-Object { ($_ -split '/')[2] }) }
            $items = [System.Collections.Generic.List[object]]::new()
            $errors = [System.Collections.Generic.List[object]]::new()
            try {
                # Streamed, not foreach: items emitted before a collector throws are kept (GateProfiles reads its
                # queues after a failed environment list, then throws), the project is still marked Whole below.
                & $script:ProjectCollectors[$name] -Organization $Organization -Auth $Auth -Project $Project @extra | ForEach-Object {
                    $items.Add($_)
                    # A failed secondary call marks only its item (Add-AdoScopeEnrichment).
                    if ($_ -is [hashtable] -and $_['_error']) {
                        $errors.Add([pscustomobject]@{ Project = $Project.name; Exception = [System.Exception]::new($_._error) })
                    }
                }
            }
            # Whole: the project's items are missing or incomplete (not just one item's enrichment), so absence there proves nothing.
            catch { $errors.Add([pscustomobject]@{ Project = $Project.name; Exception = $_.Exception; Whole = $true }) }
            $data[$name] = @{ Items = $items.ToArray(); Errors = $errors.ToArray() }
        }
    }
    finally { $script:ResponseCache = $null; $script:CollectionTime = $null }
    [pscustomobject]@{ Project = $Project.name; Data = $data }
}

function ConvertTo-AdoScopeCollection {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Item,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Failure,
        # Projects a project collection was read for: one that answered with an empty list still counts as read.
        [int]$ProjectCount = 0
    )

    if (-not $Failure) { return @{ Status = 'Ok'; Items = $Item; Error = $null } }

    $message = Protect-AdoScopeText (($Failure | ForEach-Object { "$($_.Project): $($_.Exception.Message)" }) -join ' | ')
    Write-Warning (ConvertTo-AdoScopeLogText "Collection $Name incomplete: $message")
    $denied = @($Failure | Where-Object {
            $code = $_.Exception.PSObject.Properties['StatusCode']?.Value
            $code -in [System.Net.HttpStatusCode]::Forbidden, [System.Net.HttpStatusCode]::Unauthorized
        })
    # Projects whose items could not be listed at all: a check must not read "nothing found there" as "nothing there".
    # Only project failures set Whole; '(organization)' may be a real project name, so it is not filtered out.
    $unread = @($Failure | Where-Object { $_.PSObject.Properties['Whole'] } | ForEach-Object { [string]$_.Project } | Sort-Object -Unique)
    $status = if ($Item -or $ProjectCount -gt $unread.Count) { 'Partial' } elseif ($denied.Count -eq $Failure.Count) { 'Forbidden' } else { 'Failed' }
    @{ Status = $status; Items = $Item; Error = $message; UnreadProjects = $unread }
}

function New-AdoScopeResponseCache {
    <# Response cache keyed by URI. Ordinal: continuation tokens are case-sensitive, a default hashtable is not. #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory dictionary only; no system state changes.')]
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[string, object]])]
    param()

    # PowerShell does not enumerate dictionaries on output, so no unary comma is needed.
    [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
}
