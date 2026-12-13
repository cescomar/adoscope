function Get-AdoGateProfile {
    <#
    .SYNOPSIS
        Deployment gates of one project's environments, self-hosted agent queues and the service
        connections in -Endpoint (ids): id, name, resourceType ('environment' | 'queue' | 'endpoint'),
        poolName (queues, when reported), _project and _checks (ConvertTo-AdoScopeGateCheck, settings
        reduced to states). Microsoft-hosted queues are skipped; a queue whose hosting is not reported
        is kept with _error. A resource whose checks cannot be read gets _checks = $null and _error.
        One failed inventory does not stop the others: its error is thrown after all were read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project,
        # Service connections are read only when declared by id: a name proves nothing, and one read
        # per connection of the project would not scale.
        [string[]]$Endpoint
    )

    $failed = [System.Collections.Generic.List[System.Exception]]::new()
    foreach ($type in 'environment', 'queue') {
        $path = if ($type -eq 'environment') { 'environments' } else { 'queues' }
        try {
            # Same URIs as Environments and AgentQueues: one read per project when collected together.
            $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/$path"
            foreach ($resource in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache -Strict) {
                $item = @{ id = $resource['id']; name = $resource['name']; resourceType = $type; _project = @{ id = $Project.id; name = $Project.name } }
                $hosted = $null
                if ($type -eq 'queue') {
                    $pool = $resource['pool']
                    if ($pool -is [hashtable]) { $hosted = $pool['isHosted'] }
                    # A fresh Microsoft-hosted machine per job: no gate needed to protect it.
                    if ($hosted -is [bool] -and $hosted) { continue }
                    if ($pool -is [hashtable] -and $pool['name'] -is [string] -and $pool.name) { $item.poolName = $pool.name }
                }
                Add-AdoScopeEnrichment -Item $item -Key '_checks' -What 'gate checks' -Value {
                    if ($type -eq 'queue' -and $hosted -isnot [bool]) { throw 'the queue does not report whether its agent pool is Microsoft-hosted.' }
                    # Without a resource id, the configurations API would list every check of the project.
                    if (-not ($item.id -is [int] -or $item.id -is [long] -or ($item.id -is [string] -and $item.id))) { throw "the $type has no id." }
                    Get-AdoScopeGateCheck -Organization $Organization -Auth $Auth -Project $Project -ResourceType $type -ResourceId ([string]$item.id)
                }
                $item
            }
        }
        catch { $failed.Add($_.Exception) }
    }
    if ($Endpoint) {
        try {
            # Same URI as ServiceConnections: one read of the list per project when collected together.
            $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/serviceendpoint/endpoints"
            foreach ($resource in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache -Strict) {
                $id = $resource['id']
                if ($id -isnot [string] -or $id -notin $Endpoint) { continue }   # GUIDs: case-insensitive
                $item = @{ id = $id; name = $resource['name']; resourceType = 'endpoint'; _project = @{ id = $Project.id; name = $Project.name } }
                Add-AdoScopeEnrichment -Item $item -Key '_checks' -What 'gate checks' -Value {
                    Get-AdoScopeGateCheck -Organization $Organization -Auth $Auth -Project $Project -ResourceType 'endpoint' -ResourceId $id
                }
                $item
            }
        }
        catch { $failed.Add($_.Exception) }
    }
    if ($failed.Count -eq 1) { throw $failed[0] }
    if ($failed.Count -gt 1) {
        # Both denied keeps 403 (Forbidden collection); mixed causes have no single status.
        $codes = @($failed | ForEach-Object { $_.PSObject.Properties['StatusCode']?.Value } | Sort-Object -Unique)
        $code = if ($codes.Count -eq 1 -and $null -ne $codes[0]) { [System.Net.HttpStatusCode]$codes[0] } else { $null }
        throw [System.Net.Http.HttpRequestException]::new((($failed | ForEach-Object Message) -join ' | '), $null, $code)
    }
}

function Get-AdoScopeGateCheck {
    <#
    .SYNOPSIS
        Enabled check configurations of one resource, each reduced to @{ kind; state } by
        ConvertTo-AdoScopeGateCheck. Throws when the API answers with another resource's check.
    #>
    [CmdletBinding()]
    [OutputType([array])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project,
        [Parameter(Mandatory)][ValidateSet('environment', 'queue', 'endpoint')][string]$ResourceType,
        [Parameter(Mandatory)][string]$ResourceId
    )

    # Same URI as Get-AdoEnvironment, so environment checks are read once per project.
    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/pipelines/checks/configurations" `
        -Query @{ resourceType = $ResourceType; resourceId = $ResourceId; '$expand' = 'settings' } -ApiVersion $script:PreviewApiVersion.CheckConfigurations
    , @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache -Strict | ForEach-Object {
            $resource = $_['resource']
            if ($resource -isnot [hashtable] -or [string]$resource['type'] -ne $ResourceType -or [string]$resource['id'] -ne $ResourceId) {
                throw "GET $($uri.AbsolutePath) returned a check that is not configured on $ResourceType $ResourceId."
            }
            ConvertTo-AdoScopeGateCheck -Check $_
        })
}

function ConvertTo-AdoScopeGateCheck {
    <#
    .SYNOPSIS
        Reduces one check configuration (read with $expand=settings) to @{ kind; state }, keeping
        no identity, branch, repository or path. Disabled checks emit nothing.
        kind: approval | branchControl | template | other (a known check that is none of these:
        business hours, Invoke REST API, exclusive lock, ...) | unknown (unrecognized type or Task
        Check definition: it could be any gate).
        state, for approval/branchControl/template: pass = an enabled gate that meets the bar,
        fail = settings prove it does not, unknown = settings missing, unsupported or undecodable.
        other and unknown kinds are always 'unknown'. The type is recognized by id, never by a
        display name. Ids and settings: Microsoft terraform-provider-azuredevops, approvalsandchecks.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable]$Check)

    $disabled = $Check['isDisabled']
    if ($disabled -is [bool] -and $disabled) { return }
    $type = $Check['type']
    $typeId = if ($type -is [hashtable] -and $type['id'] -is [string]) { $type.id.ToLowerInvariant() }
    $rawSettings = $Check['settings']
    $settings = if ($rawSettings -is [hashtable]) { $rawSettings } else { @{} }   # absent: every setting below reads as unknown

    $kind, $state = switch ($typeId) {
        # Approval defaults apply only to settings that were returned: absent settings prove nothing.
        '8c6f20a7-a545-4486-9777-f762fafe0d4d' { 'approval', $(if ($rawSettings -is [hashtable]) { Get-AdoScopeApprovalState -Setting $settings } else { 'unknown' }) }
        '4020e66e-b0f3-47e1-bc88-48f3cc59b5f3' { 'template', (Get-AdoScopeTemplateState -Setting $settings) }
        '2ef31ad6-baa0-403a-8b45-2cbc9b4e5563' { 'other', 'unknown' }   # exclusive lock
        # Task Check hosts branch control, business hours, Invoke Azure Function/REST API, Azure Monitor alerts.
        'fe1de3ee-a436-41b4-bb20-f6eb4cb879a7' {
            $definition = $settings['definitionRef']
            $definitionId = if ($definition -is [hashtable] -and $definition['id'] -is [string]) { $definition.id }
            $parsed = [guid]::Empty
            if (-not [guid]::TryParse([string]$definitionId, [ref]$parsed)) { 'unknown', 'unknown' }
            elseif ($parsed -ne [guid]'86b05a0c-73e6-4f7d-b3cf-e38f3b39a75b') { 'other', 'unknown' }
            # Inputs are documented for version 0.0.1 only.
            elseif ($definition['version'] -isnot [string] -or $definition.version -ne '0.0.1') { 'branchControl', 'unknown' }
            else { 'branchControl', (Get-AdoScopeBranchControlState -Setting $settings) }
        }
        default { 'unknown', 'unknown' }
    }
    # A disabled flag that is not a boolean: the gate may be off.
    if ($null -ne $disabled -and $disabled -isnot [bool]) { $state = 'unknown' }
    @{ kind = $kind; state = $state }
}

function Get-AdoScopeApprovalState {
    <#
    .SYNOPSIS
        Every approval runs before the stage starts, whatever its executionOrder.
        pass: approvers is a list of identities with ids, requesterCannotBeApprover is $true, and
        minRequiredApprovers is 0 (all approvers) up to the number of approvers.
        fail: requesterCannotBeApprover is $false, or the approver list is empty, or the returned
        settings list approvers but omit requesterCannotBeApprover (the service omits false; Microsoft's
        terraform provider reads the absent flag as "requester can approve").
        An absent minRequiredApprovers is 0, as the provider and API default. A null or mistyped value,
        or an approver list that is missing or malformed, is unknown: never read through a default.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Setting)

    $requesterExcluded = $Setting['requesterCannotBeApprover']
    if ($requesterExcluded -is [bool] -and -not $requesterExcluded) { return 'fail' }
    $approvers = $Setting['approvers']
    if ($approvers -isnot [System.Collections.IList] -or
        @($approvers | Where-Object { $_ -isnot [hashtable] -or $_['id'] -isnot [string] -or -not $_.id.Trim() })) { return 'unknown' }
    if ($approvers.Count -eq 0) { return 'fail' }
    if (-not $Setting.ContainsKey('requesterCannotBeApprover')) { return 'fail' }
    if ($requesterExcluded -isnot [bool]) { return 'unknown' }
    $minimum = if ($Setting.ContainsKey('minRequiredApprovers')) { $Setting['minRequiredApprovers'] } else { 0 }
    if (($minimum -is [int] -or $minimum -is [long]) -and $minimum -ge 0 -and $minimum -le $approvers.Count) { 'pass' } else { 'unknown' }
}

function Get-AdoScopeBranchControlState {
    <#
    .SYNOPSIS
        pass: allowedBranches is restricted (Get-AdoScopeAllowedBranchScope), protection is required
        (ensureProtectionOfBranch) and a branch whose protection status is unknown does not pass
        (allowUnknownStatusBranch false; absent = false, as the provider reads it).
        fail: any of the three is proven otherwise. Anything missing or undecodable is unknown.
        Boolean inputs are the strings 'true'/'false'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Setting)

    $inputs = $Setting['inputs']
    if ($inputs -isnot [hashtable]) { return 'unknown' }
    $protect = ConvertFrom-AdoScopeCheckBoolean $inputs['ensureProtectionOfBranch']
    $allowUnknown = if ($inputs.ContainsKey('allowUnknownStatusBranch')) { ConvertFrom-AdoScopeCheckBoolean $inputs['allowUnknownStatusBranch'] } else { $false }
    $scope = if ($inputs['allowedBranches'] -is [string]) { Get-AdoScopeAllowedBranchScope -Value $inputs.allowedBranches } else { 'unknown' }
    if ($scope -eq 'all' -or ($protect -is [bool] -and -not $protect) -or ($allowUnknown -is [bool] -and $allowUnknown)) { return 'fail' }
    if ($scope -eq 'restricted' -and $protect -is [bool] -and $allowUnknown -is [bool]) { 'pass' } else { 'unknown' }
}

function Get-AdoScopeAllowedBranchScope {
    <#
    .SYNOPSIS
        Classifies a comma-separated allowedBranches value:
        all: some entry matches every branch: a prefix of 'refs/heads/' followed only by '*'
        ('*', 'refs/*', 'refs/heads/*', 'refs/heads*'), compared case-sensitively.
        restricted: every entry is a fully qualified branch ('refs/heads/main') or a scoped wildcard
        whose literal part names at least the start of a branch ('refs/heads/releases/*',
        'refs/heads/release-*').
        unknown: anything else: empty, short ('main'), other refs ('refs/tags/v1'), '?' or wildcards
        before the branch name ('*/main', 'refs/heads/*/hotfix'), invalid ref characters.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    $entries = @($Value -split ',' | ForEach-Object Trim | Where-Object { $_ })
    if (-not $entries) { return 'unknown' }
    # Literal ref characters (git check-ref-format, without wildcards); the first must not be '/'.
    $literal = '[^\s*?\[\]~^:\\/][^\s*?\[\]~^:\\]*'
    $scopes = foreach ($entry in $entries) {
        $prefix = $entry.TrimEnd('*')
        if ($prefix.Length -lt $entry.Length -and $prefix.IndexOfAny([char[]]'*?') -lt 0 -and 'refs/heads/'.StartsWith($prefix, [StringComparison]::Ordinal)) { 'all' }
        elseif ($entry -notmatch '//|\.\.|/$' -and ($entry -match "^refs/heads/$literal$" -or $entry -match "^refs/heads/$literal\*[^\s?\[\]~^:\\]*$")) { 'restricted' }
        else { 'unknown' }
    }
    if ($scopes -contains 'all') { 'all' } elseif ($scopes -contains 'unknown') { 'unknown' } else { 'restricted' }
}

function Get-AdoScopeTemplateState {
    <# pass: every required template names its repository type, repository, ref and path. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Setting)

    $templates = $Setting['extendsChecks']
    if ($templates -isnot [System.Collections.IList]) { return 'unknown' }
    if ($templates.Count -eq 0) { return 'fail' }
    $incomplete = @($templates | Where-Object {
            $t = $_
            $t -isnot [hashtable] -or @('repositoryType', 'repositoryName', 'repositoryRef', 'templatePath' | Where-Object { $t[$_] -isnot [string] -or -not $t[$_].Trim() })
        })
    if ($incomplete) { 'unknown' } else { 'pass' }
}

function ConvertFrom-AdoScopeCheckBoolean {
    <# Task Check inputs store booleans as strings: 'true'/'false' (any case) or a JSON boolean; anything else is $null. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Value)

    if ($Value -is [bool]) { return $Value }
    if ($Value -is [string] -and $Value -in 'true', 'false') { return $Value -eq 'true' }
    $null
}
