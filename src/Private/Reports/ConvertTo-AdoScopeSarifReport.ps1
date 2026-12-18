function ConvertTo-AdoScopeSarifReport {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report)

    # One descriptor per stable ID: a single score cannot describe mixed results.
    $severity = @{}
    foreach ($finding in $Report.Findings) {
        $id = $finding.CheckId
        if (-not $severity.ContainsKey($id)) { $severity[$id] = $finding.Severity }
        elseif ($severity[$id] -ne $finding.Severity) { $severity[$id] = $null }
    }
    $rules = @($Report.Rules | ForEach-Object {
        $scoreSeverity = if ($severity.ContainsKey($_.Id)) { $severity[$_.Id] } else { $_.Severity }
        ConvertTo-AdoScopeSarifRule -Rule $_ -ScoreSeverity $scoreSeverity
    })
    $hasBaseline = $null -ne $Report.Baseline
    $results = @($Report.Findings | ForEach-Object { ConvertTo-AdoScopeSarifResult -Finding $_ -Organization $Report.Organization -Rule $Report.Rules -HasBaseline:$hasBaseline })
    $notifications = @($Report.Checks | Where-Object Status -notin 'Evaluated', 'Disabled' |
            ForEach-Object { ConvertTo-AdoScopeSarifNotification -Check $_ })
    $run = [ordered]@{
        tool        = @{ driver = @{ name = 'adoscope'; semanticVersion = $Report.Version; rules = $rules } }
        results     = $results
        # A check that threw is a tool failure (SARIF: error notification, executionSuccessful false);
        # findings, NotEvaluated and Partial checks are not.
        invocations = @(@{ executionSuccessful = -not @($Report.Checks | Where-Object Status -eq 'Error').Count; toolExecutionNotifications = $notifications })
    }
    [ordered]@{ '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'; version = '2.1.0'; runs = @($run) } |
        ConvertTo-Json -Depth 20
}

function ConvertTo-AdoScopeSarifRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)][pscustomobject]$Rule, [string]$ScoreSeverity)

    $tags = @($Rule.Category, 'azure-devops') + @($Rule.Standards | Where-Object { $_ })
    $properties = @{ category = $Rule.Category; tags = $tags }
    if ($Rule.Category -eq 'Security' -or $Rule.Standards -like 'CICD-SEC-*') {
        $properties.tags += 'security'
        if ($ScoreSeverity) { $properties['security-severity'] = ConvertTo-AdoScopeSarifScore -Severity $ScoreSeverity }
    }
    [ordered]@{
        id                   = $Rule.Id
        name                 = ConvertTo-AdoScopePascalName -Text $Rule.Title
        shortDescription     = @{ text = $Rule.Title }
        fullDescription      = @{ text = $Rule.Rationale }
        help                 = @{ text = $Rule.Remediation }
        defaultConfiguration = @{ level = ConvertTo-AdoScopeSarifLevel -Severity $(if ($ScoreSeverity) { $ScoreSeverity } else { $Rule.Severity }) }
        properties           = $properties
    }
}

function ConvertTo-AdoScopeSarifResult {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Finding,
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][object[]]$Rule,
        [switch]$HasBaseline
    )

    $index = [array]::FindIndex($Rule, [Predicate[object]]{ param($item) $item.Id -eq $Finding.CheckId })
    # The URI uses ids (stable across renames); names stay in the logical location for people.
    $projectName = if ($Finding.Project) { $Finding.Project } else { '_org' }
    $projectId = if ($Finding.PSObject.Properties['ProjectId'] -and $Finding.ProjectId) { $Finding.ProjectId } else { $projectName }
    $uri = 'ado://{0}/{1}/{2}' -f (ConvertTo-AdoScopeUriSegment $Organization), (ConvertTo-AdoScopeUriSegment $projectId), (ConvertTo-AdoScopeUriSegment $Finding.ResourceId)
    $result = [ordered]@{
        ruleId              = $Finding.CheckId
        ruleIndex           = $index
        level               = ConvertTo-AdoScopeSarifLevel -Severity $Finding.Severity
        properties          = @{ severity = $Finding.Severity }
        message             = @{ text = $Finding.Detail }
        # Report schema 2 identity (one item of a resource): a new key, so viewers do not mix it with v1 alerts.
        partialFingerprints = @{ 'adoscope/v2' = $Finding.Fingerprint }
        locations           = @(@{ physicalLocation = @{ artifactLocation = @{ uri = $uri } }; logicalLocations = @(@{ name = $Finding.Resource; fullyQualifiedName = "$projectName/$($Finding.Resource)"; kind = 'resource' }) })
    }
    if ($Finding.Suppressed) { $result['suppressions'] = @(@{ kind = 'external'; status = 'accepted'; justification = $Finding.SuppressionReason }) }
    if ($HasBaseline) { $result['baselineState'] = if ($Finding.InBaseline) { 'unchanged' } else { 'new' } }
    $result
}

function ConvertTo-AdoScopeSarifNotification {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][pscustomobject]$Check)

    @{ level = if ($Check.Status -eq 'Error') { 'error' } else { 'warning' }; message = @{ text = $Check.Message }; descriptor = @{ id = $Check.CheckId } }
}

function ConvertTo-AdoScopeSarifLevel {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Severity)

    if ($Severity -in 'Critical', 'High') { 'error' } elseif ($Severity -eq 'Medium') { 'warning' } else { 'note' }
}

function ConvertTo-AdoScopeSarifScore {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Severity)

    @{ Critical = '9.5'; High = '8.0'; Medium = '5.5'; Low = '3.0'; Info = '1.0' }[$Severity]
}

function ConvertTo-AdoScopePascalName {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Text)

    (($Text -split '[^A-Za-z0-9]+') | Where-Object { $_ } | ForEach-Object { $_[0].ToString().ToUpperInvariant() + $_.Substring(1) }) -join ''
}

function ConvertTo-AdoScopeUriSegment {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Text)

    [System.Uri]::EscapeDataString($Text)
}
