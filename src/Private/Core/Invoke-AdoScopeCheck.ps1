function Invoke-AdoScopeCheck {
    <#
    .SYNOPSIS
        Runs checks against a context. Returns one status per check and all findings.

    .DESCRIPTION
        Check status:
          Evaluated    - all required and optional collections Ok.
          Partial      - ran, but a required collection is Partial, or an Optional one is not Ok
                         (missing, Partial, Failed or Forbidden): the check reports what it can
                         prove without it.
          NotEvaluated - a required collection is missing, Failed or Forbidden, or a parameter
                         listed in RequiredParameters is empty (the check could find nothing).
                         Never reported as "clean": zero findings would be a lie.
          Error        - the check threw or emitted something that is not a finding.
        A check that could not interpret part of its data emits New-AdoScopeUnknown: an
        Evaluated check then becomes Partial with that reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable[]]$Check,
        [Parameter(Mandatory)][hashtable]$Context,
        # Per-check parameter overrides: @{ HYG001 = @{ days = 30 } }
        [hashtable]$Parameters = @{}
    )

    $statuses = [System.Collections.Generic.List[object]]::new()
    $findings = [System.Collections.Generic.List[object]]::new()
    # Fingerprints use project ids: a renamed project keeps its findings, suppressions and baseline.
    $projectIds = @{}
    foreach ($p in @($Context.Collections['Projects']?['Items'])) { if ($p -is [hashtable] -and $p['name']) { $projectIds[[string]$p['name']] = [string]$p['id'] } }

    # Name matching in checks (-like, -match, wildcards in parameters) follows the current culture:
    # under tr-TR 'LIVE' -like '*live*' is false and production resources would silently drop out.
    # Checks always run under the invariant culture. Every call site in a check runs only here, so
    # PowerShell's per-call-site wildcard cache never holds a pattern built under another culture.
    $culture = [cultureinfo]::CurrentCulture
    [cultureinfo]::CurrentCulture = [cultureinfo]::InvariantCulture
    try {
        foreach ($c in $Check) {
            $effective = $c.Parameters.Clone()
            if ($Parameters[$c.Id] -is [hashtable]) {
                foreach ($key in $Parameters[$c.Id].Keys) { $effective[$key] = $Parameters[$c.Id][$key] }
            }
            $state = Get-AdoScopeCheckReadiness -Check $c -Context $Context -Parameters $effective
            if ($state.Status -eq 'NotEvaluated') {
                $statuses.Add([pscustomobject]@{ CheckId = $c.Id; Status = $state.Status; Message = $state.Message })
                continue
            }

            try {
                $output = @(& $c.Test $Context $effective)
                $unknown = @($output | Where-Object { $_.PSObject.TypeNames -contains 'AdoScope.Unknown' })
                $output = @($output | Where-Object { $_.PSObject.TypeNames -notcontains 'AdoScope.Unknown' })
                foreach ($extra in @($output | Where-Object { $_.PSObject.TypeNames -notcontains 'AdoScope.Finding' })) {
                    if ($extra.PSObject.TypeNames -notcontains 'AdoScope.Note') { throw 'Test emitted an object that is not a finding; use New-AdoScopeFinding.' }
                    $state.Message = (@($state.Message, $extra.Message) | Where-Object { $_ }) -join ' '
                }
                foreach ($finding in $output) {
                    if ($finding.PSObject.TypeNames -contains 'AdoScope.Finding') { $findings.Add((Complete-AdoScopeFinding -Finding $finding -Check $c -ProjectId $projectIds)) }
                }
                if ($unknown) { $state = Merge-AdoScopeUnknown -State $state -Reason @($unknown.Reason) }
                $statuses.Add([pscustomobject]@{ CheckId = $c.Id; Status = $state.Status; Message = $state.Message })
            }
            catch {
                $message = Protect-AdoScopeText "Check $($c.Id) failed: $($_.Exception.Message)"
                Write-Warning (ConvertTo-AdoScopeLogText $message)
                $statuses.Add([pscustomobject]@{ CheckId = $c.Id; Status = 'Error'; Message = $message })
            }
        }
    }
    finally { [cultureinfo]::CurrentCulture = $culture }

    [pscustomobject]@{ Checks = $statuses.ToArray(); Findings = $findings.ToArray() }
}

# Lists that are never empty in a real organization: an empty one (HTTP 200) means the audit identity
# cannot see the items, so a check reading it is Partial, not clean.
$script:NeverEmptyCollection = @{
    AdminGroups          = 'no administrator groups found'
    AgentPools           = 'no agent pool returned, not even the built-in ones'
    AgentQueues          = 'no agent queue returned, not even those of the built-in pools'
    BuildGeneralSettings = 'no project settings returned'
    Extensions           = 'no extension returned, not even the built-in ones'
    GitPermissions       = 'no Git permission returned, not even the default ones'
    Projects             = 'no visible project'
    UserEntitlements     = 'no user returned'
}

function Get-AdoScopeCheckReadiness {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][hashtable]$Check,
        [Parameter(Mandatory)][hashtable]$Context,
        [hashtable]$Parameters = @{}
    )

    $unconfigured = @(foreach ($name in @($Check['RequiredParameters'] | Where-Object { $_ })) {
            $value = $Parameters[$name]
            $empty = if ($value -is [System.Collections.IDictionary]) { $value.Count -eq 0 } else { -not @($value | Where-Object { $_ }).Count }
            if ($empty) { $name }
        })
    if ($unconfigured) {
        return [pscustomobject]@{ Status = 'NotEvaluated'; Message = "Not configured: set Checks.Parameters.$($Check.Id).$($unconfigured -join ', ') in the config, or disable $($Check.Id)." }
    }
    $unavailable = @()
    $partial = @()
    foreach ($name in $Check.Requires) {
        $collection = $Context.Collections[$name]
        if ($null -eq $collection) { $unavailable += if ($name -eq 'PipelineFacts') { "$name (no -PipelineFactsPath given)" } else { "$name (not collected)" } }
        elseif ($collection.Status -in 'Failed', 'Forbidden') { $unavailable += "$name ($($collection.Status))" }
        elseif ($collection.Status -eq 'Partial') { $partial += "$name (Partial)" }
        elseif (-not $collection.Items -and $script:NeverEmptyCollection.ContainsKey($name)) { $partial += "$name ($($script:NeverEmptyCollection[$name]))" }
        elseif ($name -eq 'AdminGroups' -and -not @($collection.Items | Where-Object { $_ -is [hashtable] -and $_['scope'] -eq 'organization' })) {
            $partial += 'AdminGroups (Project Collection Administrators not found)'
        }
    }
    # Optional collections: the check runs without them on independent evidence, so their absence is a gap, not a stop.
    foreach ($name in @($Check['Optional'] | Where-Object { $_ })) {
        $collection = $Context.Collections[$name]
        if ($null -eq $collection) { $partial += "$name (not collected)" }
        elseif ($collection.Status -ne 'Ok') { $partial += "$name ($($collection.Status))" }
        elseif (-not $collection.Items -and $script:NeverEmptyCollection.ContainsKey($name)) { $partial += "$name ($($script:NeverEmptyCollection[$name]))" }
    }

    if ($unavailable) {
        return [pscustomobject]@{ Status = 'NotEvaluated'; Message = "Required data unavailable: $($unavailable -join ', ')." }
    }
    if ($partial) {
        return [pscustomobject]@{ Status = 'Partial'; Message = "Incomplete data: $($partial -join ', '); findings may be missing." }
    }
    [pscustomobject]@{ Status = 'Evaluated'; Message = $null }
}

function Merge-AdoScopeUnknown {
    <# Partial status for a check that could not interpret part of its data: at most three distinct reasons, then a count. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][pscustomobject]$State, [Parameter(Mandatory)][string[]]$Reason)

    $distinct = @($Reason | Select-Object -Unique)
    $shown = ($distinct | Select-Object -First 3) -join '; '
    if ($distinct.Count -gt 3) { $shown += "; +$($distinct.Count - 3) more" }
    $text = "Could not evaluate everything: $shown; findings may be missing."
    $message = if ($State.Message) { "$($State.Message) $text" } else { $text }
    [pscustomobject]@{ Status = 'Partial'; Message = $message }
}

function Complete-AdoScopeFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Finding,
        [Parameter(Mandatory)][hashtable]$Check,
        # Project name -> id, from the Projects collection.
        [hashtable]$ProjectId = @{}
    )

    foreach ($key in 'Title', 'Category', 'Rationale', 'Remediation') {
        $Finding.$key = $Check[$key]
    }
    # A finding may sit below its check (weaker evidence), never above it: a config that lowers the
    # check's severity lowers its weaker findings too.
    $own = [array]::IndexOf($script:Severities, [string]$Finding.Severity)
    if ($own -lt 0 -or $own -gt [array]::IndexOf($script:Severities, $Check.Severity)) { $Finding.Severity = $Check.Severity }
    $Finding.CheckId = $Check.Id
    if ($Finding.Project -and $ProjectId.ContainsKey($Finding.Project)) { $Finding.ProjectId = $ProjectId[$Finding.Project] }
    $project = if ($Finding.ProjectId) { $Finding.ProjectId } else { $Finding.Project }
    $Finding.Fingerprint = Get-AdoScopeFingerprint -CheckId $Check.Id -ResourceId $Finding.ResourceId -Project $project -Key $Finding.Key
    $Finding.LegacyFingerprint = Get-AdoScopeFingerprint -CheckId $Check.Id -ResourceId $Finding.ResourceId -Project $Finding.Project -Legacy
    $Finding
}
