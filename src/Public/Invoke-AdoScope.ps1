function Invoke-AdoScope {
    <#
    .SYNOPSIS
        Audits an Azure DevOps Services organization and reports findings.

    .DESCRIPTION
        Collects the organization configuration once through the REST API (GET only),
        runs every enabled check, and emits console, JSON, SARIF, or HTML reports.
        Checks with unavailable data are reported as NotEvaluated, never as clean.

    .PARAMETER JsonPath
        Writes the report JSON to this UTF-8 without BOM file.

    .PARAMETER SarifPath
        Writes a SARIF 2.1.0 report to this UTF-8 without BOM file.

    .PARAMETER HtmlPath
        Writes a self-contained HTML report to this UTF-8 without BOM file.

    .PARAMETER Quiet
        Suppresses the console report.

    .PARAMETER ThrottleLimit
        Projects collected in parallel (1 = sequential). Default 4. Azure DevOps throttling
        is honored per request, so raising it trades speed for a higher chance of being slowed down.

    .PARAMETER BaselinePath
        Previous adoscope JSON report (-JsonPath) or baseline file (-BaselineOutPath). Findings
        already in it are marked InBaseline; the report counts new and resolved findings, and
        adoscope.ps1 -FailOn blocks only new ones. Lets a team adopt the gate without fixing all
        existing debt first. Findings suppressed in it are not accepted debt, and BaselineExpires
        in the config ends the acceptance on a given day.

    .PARAMETER BaselineOutPath
        Writes a baseline file for -BaselinePath: fingerprints, scope, check parameters, project
        and item (Key) names; no titles, details, resource or user names. Review it, then commit
        this one, not a full report.

    .PARAMETER PipelineFactsPath
        adotaint facts files (`adotaint scan --facts`), one per repository. Build definitions whose
        repository and YAML file match a pipeline in them are checked with what adotaint read in the
        code: PIP009 raises a variable expanded into a script to High, PIP010 and AGT005 need them
        (NotEvaluated without). Read at each run, live or offline, and never saved into a context
        (-SaveContextPath): facts describe a repository revision, shown in the report. A file that
        is not adotaint PipelineFacts schema 1, or two files for one repository, stop the run.

    .EXAMPLE
        Invoke-AdoScope -Organization fabrikam

        Audits an organization and prints the console report.

    .EXAMPLE
        Invoke-AdoScope -ContextPath ./context.json -JsonPath ./report.json -SarifPath ./report.sarif -HtmlPath ./report.html -Quiet

        Re-runs checks offline and writes all file formats without console output.

    .EXAMPLE
        Invoke-AdoScope -ConfigPath ./adoscope.config.psd1 -PassThru

        Uses configuration settings and returns the report object.

    .EXAMPLE
        Invoke-AdoScope -Organization fabrikam -BaselinePath ./baseline.json -JsonPath ./report.json

        Compares with an earlier report: shows what is new and what was fixed since then.

    .EXAMPLE
        Invoke-AdoScope -Organization fabrikam -BaselineOutPath ./adoscope.baseline.json -Quiet

        Writes a baseline of today's findings to commit next to the pipeline, after reviewing them.

    .EXAMPLE
        Invoke-AdoScope -ContextPath ./context.json -PipelineFactsPath ./app.facts.json, ./infra.facts.json

        Correlates the organization settings with what adotaint found in the pipeline code of two repositories.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(ParameterSetName = 'Live', Position = 0)][string]$Organization,
        [Parameter(ParameterSetName = 'Live')][string[]]$Project,
        [Parameter(ParameterSetName = 'Live')][securestring]$AccessToken,
        [Parameter(ParameterSetName = 'Live')][securestring]$Pat,
        [Parameter(ParameterSetName = 'Live')][string]$SaveContextPath,
        [Parameter(Mandatory, ParameterSetName = 'Offline')][string]$ContextPath,
        [string]$ConfigPath,
        [string]$BaselinePath,
        [string[]]$PipelineFactsPath,
        [Parameter(ParameterSetName = 'Live')][ValidateRange(1, 16)][int]$ThrottleLimit = 4,
        [string[]]$CheckPath = $script:CheckRoot,
        [string]$JsonPath,
        [string]$SarifPath,
        [string]$HtmlPath,
        [string]$BaselineOutPath,
        [switch]$Quiet,
        [switch]$PassThru
    )

    if ($BaselinePath) {
        # Probe existing outputs without truncating them. The file lock also covers hard links
        # and aliases through directory links, which comparing absolute paths would miss.
        $baselineFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BaselinePath)
        $reader = [IO.File]::OpenRead($baselineFile)
        try {
            foreach ($output in $SaveContextPath, $JsonPath, $SarifPath, $HtmlPath, $BaselineOutPath) {
                if (-not $output) { continue }
                $file = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($output)
                if ([string]::Equals($file, $baselineFile, [StringComparison]::Ordinal)) {
                    throw "Cannot overwrite baseline '$BaselinePath'. Choose a separate output file."
                }
                if ([IO.File]::Exists($file)) {
                    try { [IO.File]::Open($file, 'Open', 'Write', 'None').Dispose() }
                    catch [IO.IOException] { throw "Cannot write '$output': it is the baseline or is in use. Choose a separate output file." }
                }
            }
        }
        finally { $reader.Dispose() }
    }

    $auditParameters = @{}
    foreach ($name in $PSBoundParameters.Keys) {
        if ($name -notin 'JsonPath', 'SarifPath', 'HtmlPath', 'BaselineOutPath', 'Quiet', 'PassThru') { $auditParameters[$name] = $PSBoundParameters[$name] }
    }
    $report = Invoke-AdoScopeAudit @auditParameters
    Write-AdoScopeReportOutput -Report $report -JsonPath $JsonPath -SarifPath $SarifPath -HtmlPath $HtmlPath -BaselineOutPath $BaselineOutPath -Quiet:$Quiet
    if ($PassThru) { $report }
}

function Invoke-AdoScopeAudit {
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    param(
        [Parameter(ParameterSetName = 'Live')][string]$Organization,
        [Parameter(ParameterSetName = 'Live')][string[]]$Project,
        [Parameter(ParameterSetName = 'Live')][securestring]$AccessToken,
        [Parameter(ParameterSetName = 'Live')][securestring]$Pat,
        [Parameter(ParameterSetName = 'Live')][string]$SaveContextPath,
        [Parameter(Mandatory, ParameterSetName = 'Offline')][string]$ContextPath,
        [string]$ConfigPath,
        [string]$BaselinePath,
        [string[]]$PipelineFactsPath,
        [Parameter(ParameterSetName = 'Live')][ValidateRange(1, 16)][int]$ThrottleLimit = 4,
        [string[]]$CheckPath = $script:CheckRoot
    )

    $catalog = @(Import-AdoScopeCheck -Path $CheckPath)
    $config = Import-AdoScopeConfig -Path $ConfigPath -Check $catalog
    $checks = @($catalog | Where-Object { $_.Id -notin $config.Disabled })
    foreach ($check in $checks) { if ($config.Severity[$check.Id]) { $check.Severity = $config.Severity[$check.Id] } }
    $contextParameters = @{}
    foreach ($name in 'Organization', 'Project', 'AccessToken', 'Pat', 'SaveContextPath', 'ContextPath', 'ThrottleLimit') {
        if ($PSBoundParameters.ContainsKey($name)) { $contextParameters[$name] = $PSBoundParameters[$name] }
    }
    # Facts first: a bad file fails before a long collection. Never saved into the context (read above); a
    # PipelineFacts collection in a context file is dropped when it is loaded (Import-AdoScopeContext).
    $facts = if ($PipelineFactsPath) { Import-AdoScopePipelineFact -Path $PipelineFactsPath }
    $context = Get-AdoScopeAuditContext @contextParameters -Config $config -Check $checks
    if ($facts) { $context.Collections['PipelineFacts'] = $facts }
    $result = Invoke-AdoScopeCheck -Check $checks -Context $context -Parameters $config.Parameters
    New-AdoScopeReport -Catalog $catalog -Check $checks -Config $config -Context $context -Result $result -BaselinePath $BaselinePath -Mode $PSCmdlet.ParameterSetName
}

function Get-AdoScopeAuditContext {
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    param(
        [Parameter(ParameterSetName = 'Live')][string]$Organization,
        [Parameter(ParameterSetName = 'Live')][string[]]$Project,
        [Parameter(ParameterSetName = 'Live')][securestring]$AccessToken,
        [Parameter(ParameterSetName = 'Live')][securestring]$Pat,
        [Parameter(ParameterSetName = 'Live')][string]$SaveContextPath,
        [Parameter(Mandatory, ParameterSetName = 'Offline')][string]$ContextPath,
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable[]]$Check,
        [Parameter(ParameterSetName = 'Live')][ValidateRange(1, 16)][int]$ThrottleLimit = 4
    )

    if ($PSCmdlet.ParameterSetName -eq 'Offline') { return Import-AdoScopeContext -Path $ContextPath }
    $org = if ($Organization) { $Organization } else { $Config.Organization }
    if (-not $org) { throw 'Specify -Organization or set Organization in the config file.' }
    $projects = if ($Project) { $Project } else { $Config.Projects }
    $auth = Resolve-AdoScopeAuth -AccessToken $AccessToken -Pat $Pat
    Write-Verbose "Authenticated with $($auth.Source)."
    $required = @($Check | ForEach-Object { $_.Requires; $_['Optional'] } | Where-Object { $_ } | Sort-Object -Unique)
    # Service connections have gates read only when PIP008 declares them by id (resourceProfiles).
    $profiles = if ($Check | Where-Object { $_.Id -eq 'PIP008' }) { $Config.Parameters['PIP008']?['resourceProfiles'] }
    $gateEndpoint = @(if ($profiles) { $profiles.Keys | Where-Object { $_ -ne 'exclude' } | ForEach-Object { $profiles[$_] } | Where-Object { $_ -like '*/endpoint/*' } })
    $context = Get-AdoScopeContext -Organization (ConvertTo-AdoScopeOrganization $org) -Auth $auth -Collection $required -Project $projects -ExpectedProject $Config.ExpectedProjects -GateEndpoint $gateEndpoint -ThrottleLimit $ThrottleLimit
    if ($SaveContextPath) { $context | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $SaveContextPath -Encoding utf8NoBOM -ErrorAction Stop }
    $context
}

function New-AdoScopeReport {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory report object only; no system state changes.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable[]]$Catalog,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable[]]$Check,
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][hashtable]$Context,
        [Parameter(Mandatory)][pscustomobject]$Result,
        [string]$BaselinePath,
        [ValidateSet('Live', 'Offline')][string]$Mode = 'Live'
    )

    $disabled = @($Catalog | Where-Object { $_.Id -in $Config.Disabled } | ForEach-Object { [pscustomobject]@{ CheckId = $_.Id; Status = 'Disabled'; Message = 'Disabled in configuration.' } })
    $collectedAt = ([datetime]$Context.CollectedAt).ToUniversalTime()
    # ponytail: fixed 7-day warning; make it a parameter if a CI gate needs a hard limit.
    if ($Mode -eq 'Offline' -and ([datetime]::UtcNow - $collectedAt).TotalDays -gt 7) {
        Write-Warning "Offline context collected $([int]([datetime]::UtcNow - $collectedAt).TotalDays) days ago ($($collectedAt.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))): the report describes the organization at that date, not today."
    }
    $report = [pscustomobject]@{
        PSTypeName   = 'AdoScope.Report'; Tool = 'adoscope'; SchemaVersion = $script:ReportSchemaVersion; Version = $MyInvocation.MyCommand.Module.Version.ToString()
        Organization = $Context.Organization; GeneratedAt = [datetime]::UtcNow.ToString('o')
        # Provenance: when the data was read, how, and which projects it covers (names for people, ids for comparisons).
        Scope        = [pscustomobject]@{
            CollectedAt = $collectedAt.ToString('o'); Mode = $Mode
            Projects    = @($Context.Collections['Projects']?['Items'] | Where-Object { $_ } | ForEach-Object { [string]$_['name'] } | Sort-Object)
            ProjectIds  = @($Context.Collections['Projects']?['Items'] | Where-Object { $_ -and $_['id'] } | ForEach-Object { [string]$_['id'] } | Sort-Object)
            # adotaint facts (-PipelineFactsPath): which code revision the pipeline facts describe, as CollectedAt for the organization.
            PipelineFacts = if ($Context.Collections['PipelineFacts']) {
                # Unknown ($null) unless every build definition was read: a count of what was seen would read as complete.
                $join = if ($Context.Collections['BuildDefinitions']?['Status'] -eq 'Ok') { Get-AdoScopePipelineFact -Context $Context }
                [pscustomobject]@{
                    Files                       = @($Context.Collections.PipelineFacts.Items | ForEach-Object {
                            [pscustomobject]@{ RepositoryId = $_.repository.repositoryId; Revision = $_.repository.revision; GeneratedAt = $_.generatedAt; Version = [string]$_['version'] }
                        })
                    YamlDefinitions             = if ($join) { $join.Yaml } else { $null }
                    YamlDefinitionsWithoutFacts = if ($join) { $join.Without } else { $null }
                }
            }
            else { $null }
        }
        # What could not be read, from where, and which enabled checks it weakens.
        Collections  = @($Context.Collections.Keys | Sort-Object | ForEach-Object {
                $name = $_; $collection = $Context.Collections[$name]
                # @(): an if-expression unrolls a one-element array (JSON would get a string, or null for none).
                $affected = @(if ($collection.Status -ne 'Ok') { $Check | Where-Object { $name -in $_.Requires -or $name -in @($_['Optional']) } | ForEach-Object Id | Sort-Object })
                [pscustomobject]@{ Name = $name; Status = $collection.Status; Count = @($collection.Items).Count; Error = $collection.Error; Source = ($script:CollectionSource[$name] -replace '`'); AffectedChecks = $affected }
            })
        Rules        = @($Check | ForEach-Object { New-AdoScopeReportRule -Check $_ -Override $Config.Parameters[$_.Id] })
        Checks       = @($Result.Checks) + $disabled; Findings = $Result.Findings
        Suppressions = @(Resolve-AdoScopeSuppression -Finding $Result.Findings -Suppression $Config.Suppressions)
        Baseline     = $null
    }
    if ($BaselinePath) { $report.Baseline = Resolve-AdoScopeBaseline -Report $report -Context $Context -Check $Check -Path $BaselinePath -Expires $Config.BaselineExpires }
    $report
}

function New-AdoScopeReportRule {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory rule object only; no system state changes.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Check, [AllowNull()][hashtable]$Override)

    $parameters = $Check.Parameters.Clone()
    if ($Override) { foreach ($key in $Override.Keys) { $parameters[$key] = $Override[$key] } }
    [pscustomobject]@{ Id = $Check.Id; Title = $Check.Title; Category = $Check.Category; Severity = $Check.Severity; Rationale = $Check.Rationale; Remediation = $Check.Remediation; Standards = @($Check['Standards']); Parameters = $parameters }
}

function Write-AdoScopeReportOutput {
    [CmdletBinding()]
    param([Parameter(Mandatory)][pscustomobject]$Report, [string]$JsonPath, [string]$SarifPath, [string]$HtmlPath, [string]$BaselineOutPath, [switch]$Quiet)

    if ($JsonPath) { Set-Content -LiteralPath $JsonPath -Value (ConvertTo-AdoScopeJsonReport -Report $Report) -Encoding utf8NoBOM -ErrorAction Stop }
    if ($SarifPath) { Set-Content -LiteralPath $SarifPath -Value (ConvertTo-AdoScopeSarifReport -Report $Report) -Encoding utf8NoBOM -ErrorAction Stop }
    if ($HtmlPath) { Set-Content -LiteralPath $HtmlPath -Value (ConvertTo-AdoScopeHtmlReport -Report $Report) -Encoding utf8NoBOM -ErrorAction Stop }
    if ($BaselineOutPath) { Set-Content -LiteralPath $BaselineOutPath -Value (ConvertTo-AdoScopeBaselineJson -Report $Report) -Encoding utf8NoBOM -ErrorAction Stop }
    if (-not $Quiet) { Show-AdoScopeConsoleReport -Report $Report }
}
