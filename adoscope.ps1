#Requires -Version 7.2
<#
.SYNOPSIS
    Runs adoscope and returns CI-friendly exit codes.

.EXAMPLE
    # GitHub Actions: ./adoscope.ps1 -Organization $env:ADO_ORG -SarifPath results.sarif -Quiet

.EXAMPLE
    # Azure Pipelines: ./adoscope.ps1 -Organization $(adoOrganization) -HtmlPath $(Build.ArtifactStagingDirectory)/adoscope.html -Quiet

.EXAMPLE
    # Adopt the gate on an organization with existing findings: block only new ones.
    ./adoscope.ps1 -Organization fabrikam -BaselinePath ./baseline.json -JsonPath ./report.json

.EXAMPLE
    # With adotaint facts of the pipeline repositories: correlate code with organization settings.
    ./adoscope.ps1 -Organization fabrikam -PipelineFactsPath ./app.facts.json, ./infra.facts.json
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live', Position = 0)][string]$Organization,
    [Parameter(ParameterSetName = 'Live')][string[]]$Project,
    [Parameter(ParameterSetName = 'Live')][securestring]$AccessToken,
    [Parameter(ParameterSetName = 'Live')][securestring]$Pat,
    [Parameter(ParameterSetName = 'Live')][string]$SaveContextPath,
    [Parameter(ParameterSetName = 'Live')][ValidateRange(1, 16)][int]$ThrottleLimit = 4,
    [Parameter(Mandatory, ParameterSetName = 'Offline')][string]$ContextPath,
    [string]$ConfigPath,
    [string]$BaselinePath,
    [string[]]$PipelineFactsPath,
    [string[]]$CheckPath,
    [string]$JsonPath,
    [string]$SarifPath,
    [string]$HtmlPath,
    [string]$BaselineOutPath,
    [switch]$Quiet,
    [switch]$PassThru,
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info', 'None')][string]$FailOn = 'High',
    [switch]$AllowIncompleteCoverage
)

$ErrorActionPreference = 'Stop'
$severities = @('Info', 'Low', 'Medium', 'High', 'Critical')
# ValidateSet accepts 'high' but keeps that spelling; the threshold lookup below is ordinal.
$FailOn = @($severities) + 'None' | Where-Object { $_ -eq $FailOn }
try {
    # Inside the try: a module that cannot load is an audit failure (3), not a finding (1).
    Import-Module (Join-Path $PSScriptRoot 'adoscope.psd1') -Force
    $invoke = @{}
    foreach ($name in $PSBoundParameters.Keys) {
        if ($name -notin 'FailOn', 'AllowIncompleteCoverage', 'PassThru') { $invoke[$name] = $PSBoundParameters[$name] }
    }
    $invoke['PassThru'] = $true
    $report = Invoke-AdoScope @invoke
}
catch {
    # Credentials are masked by the module's redaction; the rest of the message is needed to act on the failure.
    $module = Get-Module adoscope
    $message = if ($module) { & $module { param($Text) ConvertTo-AdoScopeLogText $Text } $_.Exception.Message } else { $_.Exception.Message }
    [Console]::Error.WriteLine("adoscope failed: $message")
    exit 3
}
if ($PassThru) { $report }
$threshold = [array]::IndexOf($severities, $FailOn)
# Findings already in the baseline are accepted debt: only new ones fail the build.
$failed = $FailOn -ne 'None' -and @($report.Findings | Where-Object {
        -not $_.Suppressed -and -not $_.InBaseline -and [array]::IndexOf($severities, $_.Severity) -ge $threshold
    }).Count -gt 0
if ($failed) { exit 1 }
if (-not $AllowIncompleteCoverage -and @($report.Checks | Where-Object Status -in 'Partial', 'NotEvaluated', 'Error').Count -gt 0) { exit 2 }
exit 0
