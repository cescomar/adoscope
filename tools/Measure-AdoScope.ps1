#Requires -Version 7.2
<#
.SYNOPSIS
    Measures what adoscope can read and what it costs, as anonymous numbers.

.DESCRIPTION
    Each collection is collected on its own, sequentially: status (what the identity can
    read), item count, seconds, HTTP requests (listing projects included), retries,
    throttling pauses and HTTP error codes. Then one full collection with -ThrottleLimit,
    and the checks on it: status and finding count per check.

    The output has no organization, project, user or resource names and no error text,
    so it can be shared to tune performance or to document the minimum permissions of an
    identity. Read-only, but it reads the organization twice: on large organizations run
    it outside peak hours. Credentials: same order as Invoke-AdoScope, without -Pat/-AccessToken
    ($env:AZURE_DEVOPS_EXT_PAT, Azure CLI or Az session, $env:SYSTEM_ACCESSTOKEN).

.EXAMPLE
    az login
    ./tools/Measure-AdoScope.ps1 -Organization fabrikam -OutputPath ./measure.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Organization,
    [string[]]$Project,
    [ValidateRange(1, 16)][int]$ThrottleLimit = 4,
    [string]$OutputPath = './adoscope-measure.json'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../adoscope.psd1') -Force
$module = Get-Module adoscope

$measure = & $module {
    param($Organization, $Project, $ThrottleLimit)
    $org = ConvertTo-AdoScopeOrganization $Organization
    $auth = Resolve-AdoScopeAuth
    $names = @($script:ProjectCollectors.Keys) + @($script:OrganizationCollectors.Keys)
    # Only the HTTP codes leave this script: error messages can contain project names.
    $codes = { param($Text) @([regex]::Matches([string]$Text, 'HTTP (\d{3})') | ForEach-Object { $_.Groups[1].Value } | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) }

    $perCollection = foreach ($name in $names) {
        Write-Progress -Activity 'adoscope: measuring' -Status $name
        $script:RequestStats = @{ Requests = 0; Retries = 0; ThrottlePauses = 0; ThrottleSeconds = 0 }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $c = (Get-AdoScopeContext -Organization $org -Auth $auth -Collection $name -Project $Project -ThrottleLimit 1 -WarningAction SilentlyContinue).Collections[$name]
        [ordered]@{
            Name = $name; Status = $c.Status; Items = @($c.Items).Count; Seconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
            Requests = $script:RequestStats.Requests; Retries = $script:RequestStats.Retries
            ThrottlePauses = $script:RequestStats.ThrottlePauses; ThrottleSeconds = $script:RequestStats.ThrottleSeconds
            HttpErrors = & $codes $c.Error
        }
    }
    Write-Progress -Activity 'adoscope: measuring' -Status "full run, ThrottleLimit $ThrottleLimit"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $context = Get-AdoScopeContext -Organization $org -Auth $auth -Collection $names -Project $Project -ThrottleLimit $ThrottleLimit -WarningAction SilentlyContinue
    $fullSeconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
    $run = Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path $script:CheckRoot) -Context $context -WarningAction SilentlyContinue
    Write-Progress -Activity 'adoscope: measuring' -Completed

    [ordered]@{
        AuthSource    = $auth.Source
        Projects      = @($context.Collections.Projects.Items).Count
        PerCollection = @($perCollection)
        FullRun       = [ordered]@{ ThrottleLimit = $ThrottleLimit; Seconds = $fullSeconds }
        Checks        = @($run.Checks | ForEach-Object {
                $id = $_.CheckId
                [ordered]@{ Id = $id; Status = $_.Status; Findings = @($run.Findings | Where-Object CheckId -eq $id).Count }
            })
    }
} $Organization $Project $ThrottleLimit

$report = [ordered]@{ Tool = 'adoscope-measure'; Version = $module.Version.ToString(); MeasuredAt = [datetime]::UtcNow.ToString('o') } + $measure
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
$measure.PerCollection | ForEach-Object { [pscustomobject]$_ } | Format-Table Name, Status, Items, Seconds, Requests, Retries, ThrottleSeconds, @{ n = 'HttpErrors'; e = { $_.HttpErrors -join ' ' } } -AutoSize
"Projects: $($measure.Projects). Full run with ThrottleLimit $ThrottleLimit`: $($measure.FullRun.Seconds)s. Saved to $OutputPath (no names, no error text)."
