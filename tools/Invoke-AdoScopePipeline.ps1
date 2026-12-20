# Entry point for the protected AzureCLI@2 step. Never publish the context or raw facts.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Organization,
    [Parameter(Mandatory)][string]$FailOn,
    [Parameter(Mandatory)][string]$FactsDirectory,
    [Parameter(Mandatory)][string]$CheckoutRoot,
    [string]$EntryPointsDirectory = (Join-Path (Split-Path $FactsDirectory) 'entry-points'),
    [switch]$Enterprise
)
$ErrorActionPreference = 'Stop'
if (-not $Enterprise -and (Test-Path -LiteralPath adoscope.enterprise.psd1)) {
    throw 'An enterprise profile is present but the pipeline did not enable it.'
}
$module = Import-Module "$Root/adoscope.psd1" -PassThru
$token = & $module { Get-AdoScopeAzureToken -Source 'Azure CLI' }
if (-not $token) { throw 'Cannot obtain an Azure DevOps token from the service connection.' }
# No -AccessToken: the audit resolves the same Azure CLI session itself and can renew it on 401.
# Drop credentials that would take precedence over (or stand in for) the service connection.
Remove-Item Env:AZURE_DEVOPS_EXT_PAT, Env:SYSTEM_ACCESSTOKEN -ErrorAction Ignore
$arguments = @{
    Organization = $Organization; FailOn = $FailOn; Quiet = $true
    JsonPath = "$Destination/report.json"; HtmlPath = "$Destination/report.html"
    SarifPath = "$Destination/report.sarif"; BaselineOutPath = "$Destination/baseline.json"
}
if (Test-Path -LiteralPath adoscope.config.psd1) { $arguments.ConfigPath = 'adoscope.config.psd1' }
if (Test-Path -LiteralPath adoscope.baseline.json) { $arguments.BaselinePath = 'adoscope.baseline.json' }
$revisions = @{}
if ($Enterprise) {
    $policy = Import-PowerShellDataFile -LiteralPath adoscope.enterprise.psd1
    foreach ($key in $policy.Keys) {
        if ($key -notin 'Organization','FailOn','ConfigSha256','BaselineSha256','Inventory','Repositories','Checks','MaxAgeMinutes','PublishReports') {
            throw "Unknown enterprise profile key '$key'."
        }
    }
    if ($policy.ContainsKey('PublishReports') -and $policy.PublishReports -isnot [bool]) { throw 'PublishReports must be boolean.' }
    if (-not $Organization) { $Organization = (Import-PowerShellDataFile -LiteralPath 'adoscope.config.psd1').Organization }
    if ($policy.Organization -ne $Organization -or $FailOn -notin 'Info','Low','Medium','High','Critical' -or $policy.FailOn -ne $FailOn) {
        throw 'Organization or FailOn differs from the enterprise policy.'
    }
    # The reviewed config binds parameters, exclusions, suppressions and the project filter.
    if (-not $arguments.ConfigPath -or (Get-FileHash -LiteralPath $arguments.ConfigPath).Hash -ne $policy.ConfigSha256) {
        throw 'Missing or unapproved audit configuration.'
    }
    if ($arguments.BaselinePath -or $policy.BaselineSha256) {
        if (-not $arguments.BaselinePath -or (Get-FileHash -LiteralPath $arguments.BaselinePath).Hash -ne $policy.BaselineSha256) {
            throw 'Missing or unapproved baseline.'
        }
    }
    $actor = & $module {
        param($Org, $Auth)
        $uri = Get-AdoScopeApiUri -Organization (ConvertTo-AdoScopeOrganization $Org) -Path '_apis/connectionData'
        (Invoke-AdoScopeRequest -Uri $uri -Auth $Auth).Content.authenticatedUser.id
    } $Organization $token
    if (-not $actor -or $actor -ne $policy.Inventory.ActorId) { throw 'Unexpected Azure DevOps audit identity.' }
    $repositories = $policy.Repositories
    if ($repositories -isnot [hashtable]) { throw 'Declare Repositories in the enterprise profile (empty table for no facts).' }
    $facts = foreach ($alias in $repositories.Keys) {
        $id = $repositories[$alias]
        if ($alias -notmatch '^[a-z0-9_-]+$' -or -not ($id -as [guid]) -or $id -ne [Environment]::GetEnvironmentVariable("CHECKOUT_$alias")) {
            throw 'Expected a declared Azure Repos checkout for every approved repository.'
        }
        $revision = [Environment]::GetEnvironmentVariable("REVISION_$alias")
        $head = git -C (Join-Path $CheckoutRoot $alias) rev-parse HEAD
        if ($LASTEXITCODE -or $revision -notmatch '^[a-f0-9]{40}$' -or $revision -ne $head) { throw 'Checkout differs from the pipeline resource revision.' }
        $file = Join-Path $FactsDirectory "$alias.json"
        if (-not (Test-Path -LiteralPath $file)) {
            # The template writes no facts for a checkout without registered YAML definitions.
            $inventory = Join-Path $EntryPointsDirectory "$alias.json"
            if ((Test-Path -LiteralPath $inventory) -and (Get-Content -LiteralPath $inventory -Raw).Trim() -eq '[]') { continue }
            throw "No pipeline facts for approved repository '$alias'. Remove repositories without YAML pipelines from Repositories."
        }
        $revisions.Add($id, $revision)
        $file
    }
}
elseif (Test-Path -LiteralPath $FactsDirectory) {
    $facts = Get-ChildItem -LiteralPath $FactsDirectory -Filter *.json -File | ForEach-Object FullName
}
if ($facts) { $arguments.PipelineFactsPath = @($facts) }

# New-Item without -Force rejects stale outputs, including on self-hosted agents.
$null = New-Item -ItemType Directory -Path $Destination
try {
    if ($Enterprise) {
        $contextFile = New-TemporaryFile
        $arguments.SaveContextPath = $contextFile.FullName
    }
    & "$Root/adoscope.ps1" @arguments
    $code = $LASTEXITCODE
    if ($code -notin 0,1,2) { throw 'Audit failed before producing a report.' }
    foreach ($name in 'report', 'baseline') {
        $json = Get-Content -LiteralPath "$Destination/$name.json" -Raw
        if (-not (Test-Json -Json $json -SchemaFile "$Root/docs/schema/$name.schema.json")) { throw "Invalid $name JSON." }
        if ($name -eq 'report') { $report = ConvertFrom-Json -InputObject $json -AsHashtable }
    }
    $sarif = Get-Content -LiteralPath $arguments.SarifPath -Raw | ConvertFrom-Json -AsHashtable
    if ($sarif.version -ne '2.1.0' -or $sarif.runs.Count -ne 1 -or $sarif.runs[0].results.Count -ne $report.Findings.Count -or
        (Get-Content -LiteralPath $arguments.HtmlPath -Tail 1) -notmatch '</body></html>$') { throw 'Incomplete report bundle.' }
    if ($Enterprise) {
        $context = Get-Content -LiteralPath $contextFile.FullName -Raw | ConvertFrom-Json -AsHashtable -Depth 100
        & "$PSScriptRoot/Assert-AdoScopeEvidence.ps1" -Report $report -Policy $policy -Context $context -ActorId $actor -Revisions $revisions
        [ordered]@{
            ActorId = $actor; Organization = $Organization; ProfileSha256 = (Get-FileHash -LiteralPath adoscope.enterprise.psd1).Hash
            Version = $report.Version; Commit = $env:ADOSCOPE_COMMIT; ConfigSha256 = $policy.ConfigSha256
            ReportSha256 = (Get-FileHash -LiteralPath $arguments.JsonPath).Hash; Revisions = $revisions; ExitCode = $code
        } | ConvertTo-Json | Set-Content -LiteralPath "$Destination/evidence.json"
    }
}
finally {
    if ($Enterprise -and $contextFile) { Remove-Item -LiteralPath $contextFile.FullName -Force }
}
if (-not $Enterprise -or $policy.PublishReports) {
    Write-Output '##vso[task.setvariable variable=bundleReady;isOutput=true;isReadOnly=true]true'
}
exit $code
