function ConvertTo-AdoScopeJsonReport {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Report
    )

    $Report | Select-Object Tool, SchemaVersion, Version, Organization, GeneratedAt, Scope, Collections, Rules, Checks, Suppressions, Baseline, Findings |
        ConvertTo-Json -Depth 10
}

function ConvertTo-AdoScopeBaselineJson {
    <#
    .SYNOPSIS
        Baseline file for -BaselinePath (written by -BaselineOutPath): only what the comparison
        needs. No titles, details, resource names or users: it is meant to be committed next
        to the pipeline, where a full report would list who holds which token.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][pscustomobject]$Report)

    [ordered]@{
        Tool          = $Report.Tool
        SchemaVersion = $Report.SchemaVersion
        Kind          = 'Baseline'
        Version       = $Report.Version
        Organization  = $Report.Organization
        GeneratedAt   = $Report.GeneratedAt
        Scope         = $Report.Scope | Select-Object CollectedAt, Mode, Projects, ProjectIds   # facts provenance is not compared
        Rules         = @($Report.Rules | ForEach-Object { [ordered]@{ Id = $_.Id; Parameters = $_.Parameters } })
        Findings      = @($Report.Findings | Sort-Object CheckId, Fingerprint | ForEach-Object {
                [ordered]@{ CheckId = $_.CheckId; Project = $_.Project; ProjectId = $_.ProjectId; Key = $_.Key; Fingerprint = $_.Fingerprint; Suppressed = $_.Suppressed; Severity = $_.Severity }
            })
    } | ConvertTo-Json -Depth 10
}
