function New-AdoScopeFinding {
    <#
    .SYNOPSIS
        Creates a finding. Called from a check's Test block; the runner fills in the check
        metadata (CheckId, Title, Severity, ...) and the fingerprints. One finding is one thing
        to fix: when a resource holds several (variables of a group, settings of a project),
        each gets its own finding with -Key naming it, so a new one is never hidden by an old one.
        -Severity overrides the check's severity for this finding only, when the evidence is weaker
        (a credential recognized by its name alone); the check validates the value.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory object only; no system state changes.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Resource,
        [Parameter(Mandatory)][string]$ResourceId,
        [Parameter(Mandatory)][string]$Detail,
        [string]$Project,
        [string]$Key,
        [string]$Severity
    )

    [pscustomobject]@{
        PSTypeName        = 'AdoScope.Finding'
        CheckId           = $null
        Title             = $null
        Category          = $null
        Severity          = if ($Severity) { $Severity } else { $null }   # $null: the check's severity
        Project           = if ($Project) { $Project } else { $null }
        ProjectId         = $null   # filled by the runner from the Projects collection; $null if unknown
        Resource          = $Resource
        ResourceId        = $ResourceId
        Key               = if ($Key) { $Key } else { $null }
        Detail            = $Detail
        Rationale         = $null
        Remediation       = $null
        Fingerprint       = $null   # report schema 2: check, project id, resource id, key
        LegacyFingerprint = $null   # report schema 1: check, project name, resource id
        Suppressed        = $false
        SuppressionReason = $null
        InBaseline        = $false   # $true when the finding is in the -BaselinePath report
    }
}

function New-AdoScopeUnknown {
    <#
    .SYNOPSIS
        Emitted by a check's Test block when it cannot interpret part of the data (a scoped run
        hides projects the check needs, a response has none of the expected fields). The runner
        makes the check Partial with this reason: missing data is never reported as clean.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory object only; no system state changes.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Reason)

    [pscustomobject]@{ PSTypeName = 'AdoScope.Unknown'; Reason = $Reason }
}

function Get-AdoScopeFingerprint {
    <#
    .SYNOPSIS
        Stable identity of a finding, for suppressions, baselines and SARIF partialFingerprints.
        Schema 2 (default): check | project id | resource id | key. Ids, not names: renaming a
        project or a resource keeps the identity; the key separates items of one resource.
        -Legacy: schema 1 (check | project name | resource id), to match baselines and
        suppressions written before report schema 2.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$CheckId,
        [Parameter(Mandatory)][string]$ResourceId,
        [string]$Project,
        [string]$Key,
        [switch]$Legacy
    )

    # Schema 2 hashes a JSON array: no delimiter inside a name or key can make two identities collide.
    $text = if ($Legacy) { '{0}|{1}|{2}' -f $CheckId, $Project, $ResourceId } else { ConvertTo-Json -Compress -InputObject @('v2', $CheckId, "$Project", $ResourceId, "$Key") }
    $hash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($text.ToLowerInvariant()))
    [System.Convert]::ToHexString($hash).ToLowerInvariant()
}
