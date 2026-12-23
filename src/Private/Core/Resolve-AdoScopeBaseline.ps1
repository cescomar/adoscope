function Resolve-AdoScopeBaseline {
    <#
    .SYNOPSIS
        Marks findings already present in a previous adoscope JSON report or baseline file
        (-BaselineOutPath) with InBaseline = $true and returns a summary:
          New         findings not in the baseline, or whose severity rose since it was written
                      (what a CI gate should block)
          Existing    open findings already in the baseline (accepted debt); with New, adds up to
                      the open findings (suppressed ones are in neither)
          Resolved    baseline findings gone although the run could have seen them: the check
                      is Evaluated now, its project (or, without one, every baseline project) is
                      in scope, its parameters are unchanged and its resource is still listed
          Removed     the same, but the resource (or the branch, environment or deployment the finding
                      rests on) is no longer listed: deleted, or hidden from the audit identity. Azure DevOps leaves what an identity cannot see out of a
                      list and still answers 200, so the two cannot be told apart
          Unverified  baseline findings gone without that proof (check NotEvaluated, Partial,
                      Error or disabled; project out of scope; parameters changed). Never
                      counted as fixed: a 403 or a narrower scope is not a remediation.
          Expires / Expired  BaselineExpires from the config: after that day (UTC, valid through
                      it like suppressions) nothing counts as accepted debt any more.
        Findings that were suppressed in the baseline are not accepted debt: they were accepted
        only until their suppression expires.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Report,
        # The context and checks of the report: which resources were listed in this run.
        [Parameter(Mandatory)][hashtable]$Context,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable[]]$Check,
        [Parameter(Mandatory)][string]$Path,
        [AllowNull()][Nullable[datetime]]$Expires,
        [datetime]$Today = [datetime]::UtcNow.Date
    )

    $previous = Read-AdoScopeBaseline -Path $Path -Organization $Report.Organization
    # Schema 0/1 fingerprints identify a whole resource, schema 2 one item of it.
    $field = if ($previous.Schema -lt 2) { 'LegacyFingerprint' } else { 'Fingerprint' }
    $known = $previous.Known
    $current = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)   # as $known
    foreach ($f in @($Report.Findings)) {
        $null = $current.Add($f.$field)
        # A finding accepted at Medium is not accepted at High: schema 2 baselines record
        # severities since 0.11.0. Older ones, and schema 0/1 (one fingerprint for several
        # items), accept any severity, as before.
        $old = $known[$f.$field]
        $f.InBaseline = $null -ne $old -and -not ($previous.Schema -ge 2 -and $old['Severity'] -in $script:Severities -and
            $script:Severities.IndexOf([string]$f.Severity) -gt $script:Severities.IndexOf([string]$old['Severity']))
    }
    $status = @{}; foreach ($c in @($Report.Checks)) { $status[$c.CheckId] = $c.Status }
    $now = @{}; foreach ($r in @($Report.Rules)) { $now[$r.Id] = ConvertTo-AdoScopeComparable $r.Parameters }
    $then = @{}; foreach ($r in @($previous.Data['Rules'])) { if ($r -is [hashtable]) { $then[$r['Id']] = ConvertTo-AdoScopeComparable $r['Parameters'] } }

    # A finding without a project can still come from project data (AGT001 pools): only a scope
    # that covers every previously scanned project proves it gone. Reports before 0.3.0 have no
    # Scope: they did not record their projects, so they prove nothing here. Project ids (0.6.0+)
    # are compared when both sides have them: a renamed project is the same project, a new
    # project reusing a deleted one's name is not.
    $scopeKnown = $previous.Data['Scope'] -is [System.Collections.IDictionary]
    $currentIds = if ($Report.Scope -is [System.Collections.IDictionary]) { $Report.Scope['ProjectIds'] } elseif ($Report.Scope.PSObject.Properties['ProjectIds']) { $Report.Scope.ProjectIds } else { $null }
    $byId = $scopeKnown -and $previous.Data.Scope.ContainsKey('ProjectIds') -and $null -ne $currentIds
    # @(): an if-expression unrolls a one-element array to a scalar.
    $dropped = @(if ($byId) { $previous.Data.Scope['ProjectIds'] | Where-Object { $_ -notin $currentIds } }
        else { $previous.Data['Scope']?['Projects'] | Where-Object { $_ -notin $Report.Scope.Projects } })
    $baselineTime = $previous.Data['Scope']?['CollectedAt'] -as [datetimeoffset]
    $older = $baselineTime -and ($Report.Scope.CollectedAt -as [datetimeoffset]) -lt $baselineTime
    if ($older) { Write-Warning "The current context predates baseline '$Path': missing findings are unverified." }
    $resolved = 0; $removed = 0; $unverified = 0
    $gone = @{}
    foreach ($old in $known.Values | Where-Object { -not $current.Contains($_.Fingerprint) }) {
        $id = $old['CheckId']
        $inScope = if ($old['ProjectId'] -and $byId) { $old['ProjectId'] -in $currentIds }
        elseif ($old['Project']) { $old['Project'] -in $Report.Scope.Projects }
        else { $scopeKnown -and $dropped.Count -eq 0 }
        $proven = -not $older -and $status[$id] -eq 'Evaluated' -and $inScope -and $then.ContainsKey($id) -and
            [string]::Equals($then[$id], $now[$id], [StringComparison]::Ordinal)
        if (-not $proven) { $unverified++; continue }
        $group = "$id|$($old['ProjectId'])|$($old['Project'])|$([bool]$old['ResourceId'])|$($old['Key'])"
        if (-not $gone.ContainsKey($group)) { $gone[$group] = [System.Collections.Generic.List[object]]::new() }
        $gone[$group].Add($old)
    }
    # The same problem reported under another project (a shared connection listed in another order) is not fixed.
    $moved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @($Report.Findings)) { if (-not $f.InBaseline) { $null = $moved.Add("$($f.CheckId)|$($f.ResourceId)|$($f.Key)") } }
    $listed = @{}
    # ponytail: a baseline file holds no resource id, so each distinct key hashes every listed resource of its
    # project; store a hash of the resource id in the baseline if thousands of keys disappear at once.
    foreach ($group in $gone.Values) {
        $first = $group[0]; $id = $first['CheckId']; $key = [string]$first['Key']
        if (-not $listed.ContainsKey($id)) {
            $rule = @($Report.Rules | Where-Object Id -eq $id)[0]
            $listed[$id] = @(Get-AdoScopeListedResource -Context $Context -Check @($Check | Where-Object { $_.Id -eq $id })[0] -Parameters $rule.Parameters)
        }
        $legacy = $field -eq 'LegacyFingerprint'
        $project = if ($first['ProjectId'] -and -not $legacy) { $first['ProjectId'] } else { $first['Project'] }
        $resourceOf = @{}
        foreach ($resource in $listed[$id]) {
            if ($first['ProjectId']) { if ($resource.ProjectId -ne $first['ProjectId']) { continue } }
            elseif ($first['Project']) { if ($resource.Project -ne $first['Project']) { continue } }
            # A finding that lost its project: the same id in some project does not show it was this one.
            elseif ($resource.InProject) { continue }
            if ($null -ne $resource.Keys -and $key -notin $resource.Keys) { continue }
            $identity = if ($first['ResourceId']) { $resource.Id }
            else { Get-AdoScopeFingerprint -CheckId $id -ResourceId $resource.Id -Project $project -Key $key -Legacy:$legacy }
            $resourceOf[$identity] = $resource.Id
        }
        foreach ($old in $group) {
            $resourceId = $resourceOf[[string]$(if ($old['ResourceId']) { $old['ResourceId'] } else { $old['Fingerprint'] })]
            if (-not $resourceId) { $removed++ }
            elseif ($moved.Contains("$id|$resourceId|$key")) { $unverified++ }
            else { $resolved++ }
        }
    }
    # PowerShell unwraps [Nullable[datetime]]: $Expires is a DateTime or $null.
    $until = if ($null -ne $Expires) { $Expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null }
    $expired = $null -ne $Expires -and $Today -gt $Expires.Date
    if ($expired) {
        foreach ($f in @($Report.Findings)) { $f.InBaseline = $false }
        Write-Warning "Baseline '$Path' expired on $until (BaselineExpires): the findings it accepted count as new again. Review them, then write a new baseline with -BaselineOutPath."
    }
    elseif ($null -ne $Expires -and ($Expires.Date - $Today).TotalDays -le 14) {
        Write-Warning "Baseline '$Path' expires on $until (BaselineExpires): after that its findings count as new."
    }
    [pscustomobject]@{
        Path       = $Path
        # Same rule as the CI gate in adoscope.ps1: a suppressed finding is accepted, neither new nor
        # existing debt, so New + Existing equals the open findings the reports show next to them.
        New        = @($Report.Findings | Where-Object { -not $_.InBaseline -and -not $_.Suppressed }).Count
        Existing   = @($Report.Findings | Where-Object { $_.InBaseline -and -not $_.Suppressed }).Count
        Resolved   = $resolved
        Removed    = $removed
        Unverified = $unverified
        Expires    = $until
        Expired    = $expired
    }
}

function Get-AdoScopeListedResource {
    <#
    .SYNOPSIS
        Resources a check could report in this context: Id (the ResourceId its findings use),
        ProjectId, Project, InProject (listed per project, not for the organization) and Keys (the
        finding keys whose evidence is listed; $null = any).

    .DESCRIPTION
        They are the items, compliant or not, of the first collection in Requires: by convention
        the one that lists what the check reports. Another collection proves nothing, and its ids
        may collide. An id in a form not listed here counts as "no longer listed" (Removed),
        never as fixed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][hashtable]$Context,
        [Parameter(Mandatory)][hashtable]$Check,
        # Effective parameters of the check.
        [Parameter(Mandatory)][hashtable]$Parameters
    )

    $name = @($Check.Requires)[0]
    if (-not $name) { return }
    # Findings about the organization itself, not about an item of the list.
    if ($name -eq 'AuditStreams') { [pscustomobject]@{ Id = 'auditstreams'; ProjectId = ''; Project = ''; InProject = $false; Keys = $null } }
    if ($name -eq 'AdminGroups') { [pscustomobject]@{ Id = "$($Context.Organization)/identity-provider"; ProjectId = ''; Project = ''; InProject = $false; Keys = $null } }

    $idOf = @{}; $nameOf = @{}
    foreach ($p in @($Context.Collections['Projects']?['Items'])) {
        if ($p -is [hashtable] -and $p['id']) { $idOf[[string]$p['name']] = [string]$p.id; $nameOf[[string]$p.id] = [string]$p['name'] }
    }
    # Findings that also depend on another resource: hiding that one makes them disappear too.
    $production = if ($Check.Id -in 'PIP009', 'PIP010') { (Get-AdoScopeProductionPipeline -Context $Context -Parameters $Parameters).Pipelines }
    $environments = @{}
    if ($Check.Id -eq 'SEC019') {
        foreach ($e in @($Context.Collections['EnvironmentDeployments']?['Items'])) {
            if ($e -is [hashtable] -and $e['_project'] -is [hashtable]) { $environments["$($e._project['id'])"] = @($environments["$($e._project['id'])"]) + "$($e['id'])" }
        }
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in @($Context.Collections[$name]?['Items'])) {
        if ($item -isnot [hashtable]) { continue }
        $id = $item['id']
        $owner = $item['_project'] ?? $item['project']   # { id; name }, or a name (AdminGroups)
        $ownerName = if ($owner -is [hashtable]) { [string]$owner['name'] } else { [string]$owner }
        $projectId = if ($name -eq 'Projects') { $id } elseif ($name -eq 'GitPermissions') { $item['projectId'] }
        elseif ($owner -is [hashtable] -and $owner['id']) { $owner.id } else { $idOf[$ownerName] }
        $projectId = [string]$projectId
        if ($null -ne $production -and -not $production.ContainsKey("$projectId/definition/$id")) { continue }
        $keys = switch ($Check.Id) {
            'SEC017' { , @(foreach ($ref in @($item['refs'])) { $hex = [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes([string]$ref)).ToLowerInvariant(); "review:$hex"; "build:$hex" }) }
            'SEC019' { , @($environments[$projectId] | Where-Object { $_ }) }
            default { $null }
        }
        $ids = switch ($name) {
            'AdminGroups' { $item['descriptor']; $item['members'] | Where-Object { $_ -is [hashtable] } | ForEach-Object { $_['descriptor'] } }
            # AGT001 reports a pool shared between projects: it ends when a queue is deleted, or hidden. Never proven.
            'AgentQueues' { }
            'AgentPools' { $id; $item['_agents'] | Where-Object { $_ -is [hashtable] } | ForEach-Object { "$id/$($_['id'])" } }
            'AuditStreams' { if ($item['status'] -ne 'deleted') { "auditstream/$id" } }
            'BuildGeneralSettings' { "$projectId/generalsettings" }
            'Builds' { if ($item['definition'] -is [hashtable]) { $item.definition['id'] } }
            'Extensions' { "$($item['publisherId']).$($item['extensionId'])" }
            { $_ -in 'Feeds', 'FeedPermissions' } { "feed/$id" }
            'GateProfiles' { "$projectId/$($item['resourceType'])/$id" }
            'GitPermissions' { $item['token'] }
            'PersonalAccessTokens' { $item['authorizationId'] }
            'PullRequests' { if ($item['repository'] -is [hashtable]) { "$($item.repository['id'])/$id" } }
            'ReleaseDefinitions' { $id; $item['environments'] | Where-Object { $_ -is [hashtable] } | ForEach-Object { "$id/$($_['id'])" } }
            default { $id }
        }
        foreach ($i in $ids) {
            if (-not "$i" -or -not $seen.Add("$projectId|$i")) { continue }
            [pscustomobject]@{ Id = "$i"; ProjectId = $projectId; Project = if ($nameOf[$projectId]) { $nameOf[$projectId] } else { $ownerName }; InProject = $script:ProjectCollectors.Contains($name); Keys = $keys }
        }
    }
}

function Read-AdoScopeBaseline {
    <#
    .SYNOPSIS
        Loads a baseline (full JSON report or -BaselineOutPath file), checks tool, organization
        and schema, and returns its accepted findings by fingerprint. Findings that were
        suppressed in it are left out: a suppression ends, accepted debt should not outlive it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Organization)

    $data = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -Depth 100
    if ($data -isnot [hashtable] -or $data['Tool'] -ne 'adoscope' -or -not $data.ContainsKey('Findings')) {
        throw "Baseline '$Path' is not an adoscope JSON report or baseline (create one with -JsonPath or -BaselineOutPath)."
    }
    # A baseline of another organization would silently turn every finding into "new".
    if ($data['Organization'] -ne $Organization) {
        throw "Baseline '$Path' belongs to organization '$($data['Organization'])', not '$Organization'."
    }
    # Whole numbers only: '1.6' must not round into a schema it is not.
    $schema = if ($data.ContainsKey('SchemaVersion')) { if ($data.SchemaVersion -is [long] -or $data.SchemaVersion -is [int]) { [int]$data.SchemaVersion } else { $null } } else { 0 }
    if ($null -eq $schema -or $schema -notin 0..$script:ReportSchemaVersion) {
        throw "Baseline '$Path' has report SchemaVersion '$($data['SchemaVersion'])'; this adoscope reads 0 to $($script:ReportSchemaVersion). Update adoscope."
    }
    if ($schema -lt 2) {
        Write-Warning "Baseline '$Path' was written before report schema 2: it accepts whole resources, so a new variable or setting on a resource it lists is accepted too. Review the findings, then write a new baseline with -BaselineOutPath."
    }
    $known = @{}; $suppressed = 0
    # The gate decides on these rows: a malformed one is an error, not something to skip.
    foreach ($old in @($data.Findings)) {
        if ($old -isnot [hashtable] -or -not $old['Fingerprint'] -or -not $old['CheckId']) {
            throw "Baseline '$Path' has a finding without Fingerprint or CheckId; regenerate it with -BaselineOutPath."
        }
        if ($old['Suppressed'] -eq $true) { $suppressed++; continue }
        $known[[string]$old.Fingerprint] = $old
    }
    if ($suppressed) { Write-Verbose "Baseline '$Path': $suppressed suppressed finding(s) not accepted as debt; they are new when their suppression ends." }
    [pscustomobject]@{ Data = $data; Schema = $schema; Known = $known }
}

function ConvertTo-AdoScopeComparable {
    <# Canonical JSON of a parameter table (keys sorted at every level), so a value read back from a report compares equal to the live one. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)

    $sort = {
        param($v)
        if ($v -is [System.Collections.IDictionary]) {
            $o = [ordered]@{}; foreach ($k in $v.Keys | Sort-Object) { $o[[string]$k] = & $sort $v[$k] }; $o
        }
        elseif ($v -is [array]) { , @($v | ForEach-Object { & $sort $_ }) }
        else { $v }
    }
    ConvertTo-Json -InputObject (& $sort $Value) -Depth 20 -Compress
}
