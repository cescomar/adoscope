#Requires -Version 7.2
<#
.SYNOPSIS
    Verifies that adoscope still finds exactly the expected issues in the live lab project.

.DESCRIPTION
    Runs adoscope (read-only) on the lab project created by Initialize-AdoScopeLab.ps1 and
    compares its findings with lab/expected-findings.json ("<CheckId> <Resource>" per entry).
    The literal {organization} placeholder in expected entries is replaced with -Organization.
    Comparison is unique per CheckId + Resource, including checks with one finding per permission.
    SEC017 and PIP008 also compare the requirement, so one gap cannot hide another.
    A missing finding means a check stopped detecting something (often an Azure DevOps API
    change); an unexpected one means a false positive or a changed lab. Both fail.
    Only findings of the lab project are compared; organization-wide findings are ignored.
    Every check represented in expected-findings.json must also be Evaluated (not Partial).
    Checks without a seeded finding are not coverage assertions: organization-wide checks
    and disabled time-dependent/cross-project checks are outside this single-project lab.
    With -PipelineFactsPath (New-AdoScopeLabFact.ps1), every YAML definition of the lab must
    match its facts, at least one must exist, and PIP009, PIP010 and AGT005 must be Evaluated:
    the join is proven live. An empty list of facts files is refused, never read as no facts.
    Printed text goes through the module's log-safe conversion (the run is in a CI log).

    Exit codes: 0 match; 1 difference; 3 the audit itself failed.

.EXAMPLE
    $env:AZURE_DEVOPS_EXT_PAT = '<read-only PAT>'; ./lab/Test-AdoScopeLab.ps1 -Organization fabrikam
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Organization,
    [string]$ProjectName = 'adoscope-lab',
    [string]$ExpectedPath = (Join-Path $PSScriptRoot 'expected-findings.json'),
    [ValidateNotNullOrEmpty()][string[]]$PipelineFactsPath
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../adoscope.psd1') -Force
$safe = { param([string]$Text) & (Get-Module adoscope) { param($T) ConvertTo-AdoScopeLogText $T } $Text }
$audit = @{ Organization = $Organization; Project = $ProjectName; ConfigPath = (Join-Path $PSScriptRoot 'lab.config.psd1') }
if ($PipelineFactsPath) { $audit.PipelineFactsPath = $PipelineFactsPath }
try {
    $report = Invoke-AdoScope @audit -Quiet -PassThru -WarningAction SilentlyContinue
}
catch {
    [Console]::Error.WriteLine((& $safe "lab audit failed: $($_.Exception.Message)"))
    exit 3
}

$expected = @(Get-Content -LiteralPath $ExpectedPath -Raw | ConvertFrom-Json |
        ForEach-Object { $_.Replace('{organization}', $Organization) } | Sort-Object -Unique)
# Organization-scope findings (no Project: AGT006, AGT007, SEC024, IAM001-IAM010 on collection groups) are not compared:
# the lab organization has pools and members outside the lab project. Check them by hand before a release.
$actual = @($report.Findings | Where-Object Project -eq $ProjectName | ForEach-Object {
        $label = "$($_.CheckId) $($_.Resource)"
        if ($_.CheckId -in 'SEC017', 'PIP008') { "$label [$((($_.Key) -split ':', 2)[0])]" }
        elseif ($_.CheckId -in 'SEC003', 'SEC006', 'PIP005' -and $_.Key) { "$label [$($_.Key)]" }   # one finding per requirement
        else { $label }
    } | Sort-Object -Unique)
$missing = @($expected | Where-Object { $_ -notin $actual })
$unexpected = @($actual | Where-Object { $_ -notin $expected })
$expectedChecks = @($expected | ForEach-Object { ($_ -split ' ', 2)[0] }) + @(if ($PipelineFactsPath) { 'PIP009', 'PIP010', 'AGT005' }) | Sort-Object -Unique
$unevaluated = @($expectedChecks | Where-Object {
        $result = @($report.Checks | Where-Object CheckId -eq $_)
        $result.Count -ne 1 -or $result[0].Status -ne 'Evaluated'
    })

foreach ($check in $report.Checks | Where-Object Status -notin 'Evaluated', 'Disabled') {
    Write-Output (& $safe "coverage: [$($check.CheckId)] $($check.Status): $($check.Message)")
}
$unmatched = if ($PipelineFactsPath) { $report.Scope.PipelineFacts.YamlDefinitionsWithoutFacts }
$joined = if ($PipelineFactsPath -and $null -ne $unmatched) { $report.Scope.PipelineFacts.YamlDefinitions - $unmatched } else { 0 }
foreach ($line in $missing) { Write-Output (& $safe "MISSING    $line") }
foreach ($line in $unexpected) { Write-Output (& $safe "UNEXPECTED $line") }
foreach ($id in $unevaluated) { Write-Output "UNEVALUATED $id (expected Evaluated)" }
if ($PipelineFactsPath -and $unmatched -ne 0) { Write-Output "UNMATCHED  $(if ($null -eq $unmatched) { 'unknown number of' } else { $unmatched }) YAML definition(s) without facts" }
if ($PipelineFactsPath -and $joined -lt 1) { Write-Output 'UNJOINED   no YAML definition matched the facts' }
if ($missing -or $unexpected -or $unevaluated -or ($PipelineFactsPath -and ($unmatched -ne 0 -or $joined -lt 1))) {
    Write-Output "lab drift: $($missing.Count) missing, $($unexpected.Count) unexpected, $($unevaluated.Count) unevaluated (expected $($expected.Count))."
    exit 1
}
Write-Output "lab ok: all $($expected.Count) expected findings, nothing else."
exit 0
