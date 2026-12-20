BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

BeforeAll {
    $script:repo = '6f1b7a52-3c0e-4d55-9b1e-2b8f0c6d9a10'
    # A facts file as adotaint writes it (SPEC section 9); -Pipeline entries override the default one, -Edit changes the
    # data before it is written, -Replace (pattern, replacement) the JSON text after.
    function New-FactsFile {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes a synthetic file under TestDrive.')]
        param([string]$Name = 'facts.json', [object[]]$Pipeline, [hashtable]$Override = @{}, [string]$Json, [scriptblock]$Edit, [string[]]$Replace)
        $path = Join-Path $TestDrive $Name
        if ($Json) { Set-Content -LiteralPath $path -Value $Json; return $path }
        $facts = [ordered]@{
            tool = 'adotaint'; kind = 'PipelineFacts'; schemaVersion = 1; version = 'v0.2.0'; generatedAt = '2027-01-15T10:00:00Z'
            repository = [ordered]@{ provider = 'TfsGit'; projectId = $null; repositoryId = $script:repo; revision = '0123456789abcdef0123456789abcdef01234567' }
            entryPointSource = 'Discovered'
            pipelines = @(if ($Pipeline) { $Pipeline } else { New-FactsPipeline })
        }
        foreach ($key in $Override.Keys) { $facts[$key] = $Override[$key] }
        if ($Edit) { & $Edit $facts }
        # adotaint escapes '##' as '#\u0023': standard JSON, read as '##'.
        $text = ($facts | ConvertTo-Json -Depth 10) -replace '##', '#\u0023'
        if ($Replace) { $text = $text -replace $Replace[0], $Replace[1] }
        Set-Content -LiteralPath $path -Value $text
        $path
    }
    function New-FactsPipeline {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns synthetic facts; no system state changes.')]
        param([string]$EntryPoint = 'pipelines/release.yml', [string]$Status = 'Evaluated', [object[]]$Pools = @(@{ kind = 'Named'; name = 'linux-selfhosted'; file = 'pipelines/release.yml'; line = 12 }),
            $Persist = $true, [string[]]$Sinks = @('TargetSubscription'), $Untrusted = 1)
        [ordered]@{
            entryPoint = $EntryPoint; coverage = @{ status = $Status; reasons = @() }; triggers = @{ ci = 'Declared'; pr = 'Default'; schedules = 'Absent' }
            pools = @($Pools); environments = @(@{ name = 'prod'; file = 'templates/deploy.yml@templates'; line = 30 }); persistCredentials = $Persist
            variablesInSinks = @($Sinks); untrustedSinkFindings = $Untrusted; repositories = @()
        }
    }
}

Describe 'Import-AdoScopePipelineFact' {
    It 'loads a valid file, keeps strings as written and normalizes generatedAt' {
        $pipeline = New-FactsPipeline -Sinks 'a##b' -Untrusted $null -Pools @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }, @{ kind = 'Agentless'; name = $null; file = 'a.yml'; line = 9 })
        # An ISO-looking string stays a string: ConvertFrom-Json would turn it into a DateTime.
        $path = New-FactsFile -Pipeline $pipeline -Override @{ generatedAt = '2027-01-15T12:00:00+02:00'; repository = [ordered]@{ provider = 'TfsGit'; projectId = $null; repositoryId = $script:repo; revision = '2027-01-15T10:00:00Z' } }
        $collection = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path }
        $collection.Status | Should -Be 'Ok'
        $collection.Items[0].generatedAt | Should -Be '2027-01-15T10:00:00.0000000Z'
        $collection.Items[0].repository.revision | Should -BeOfType [string]
        $collection.Items[0].repository.revision | Should -BeExactly '2027-01-15T10:00:00Z'
        $collection.Items[0].pipelines[0].variablesInSinks | Should -Be 'a##b'
        $collection.Items[0].pipelines[0].untrustedSinkFindings | Should -BeNullOrEmpty
        @($collection.Items[0].pipelines[0].pools.kind) | Should -Be 'Default', 'Agentless'
    }

    It 'accepts optional YAML bindings on evaluated code sinks' {
        $pipeline = New-FactsPipeline -Sinks 'Target'
        $pipeline.variablesInCodeSinks = @('target')
        $pipeline.yamlBoundVariablesInCodeSinks = @('Target')
        $path = New-FactsFile -Pipeline $pipeline
        $collection = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path }
        $collection.Items[0].pipelines[0].yamlBoundVariablesInCodeSinks | Should -Be 'Target'
    }

    It 'keeps property names that differ only in case apart' {
        $path = New-FactsFile -Replace '"tool": "adotaint"', '"tool": "adotaint", "Tool": "other"'
        $collection = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path }
        $collection.Items[0]['tool'] | Should -BeExactly 'adotaint'
        $collection.Items[0]['Tool'] | Should -BeExactly 'other'
    }

    It 'accepts an RFC 3339 time with more than 7 fraction digits' {
        $path = New-FactsFile -Override @{ generatedAt = '2027-01-15T10:00:00.123456789Z' }
        $collection = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path }
        $collection.Items[0].generatedAt | Should -BeLike '2027-01-15T10:00:00.123456*Z'
    }

    It 'stops the run when <Case>, without echoing the content' -ForEach @(
        @{ Case = 'the file is missing'; Missing = $true; Message = 'not found' }
        @{ Case = 'the file is not JSON'; Json = '{ "tool": "SENTINEL-SECRET"'; Message = 'not valid JSON' }
        @{ Case = 'the root is an array'; Json = '[{ "tool": "adotaint", "kind": "PipelineFacts", "schemaVersion": 1, "SENTINEL-SECRET": 1 }]'; Message = 'must contain a JSON object' }
        @{ Case = 'a property is repeated'; Json = '{ "tool": "adotaint", "tool": "SENTINEL-SECRET" }'; Message = 'repeats a property name' }
        @{ Case = 'a string holds a lone surrogate'; Json = '{ "tool": "adotaint", "extra": "SENTINEL-SECRET\ud800" }'; Message = 'not valid JSON' }
        @{ Case = 'a field name differs in case'; Json = '{ "TOOL": "adotaint", "KIND": "PipelineFacts", "schemaVersion": 1, "SENTINEL-SECRET": 1 }'; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'another tool wrote it'; Json = '{ "tool": "SENTINEL-SECRET", "kind": "PipelineFacts", "schemaVersion": 1 }'; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'it is an adotaint report, not facts'; Json = '{ "tool": "adotaint", "kind": "SENTINEL-SECRET", "schemaVersion": 1 }'; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'tool is a boolean'; Override = @{ tool = $true }; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'kind is a list'; Override = @{ kind = @('PipelineFacts') }; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'the schema version is newer'; Override = @{ schemaVersion = 2 }; Message = 'unsupported schemaVersion' }
        @{ Case = 'the schema version is a string'; Override = @{ schemaVersion = '1' }; Message = 'unsupported schemaVersion' }
        @{ Case = 'the schema version is not an integer'; Replace = @('"schemaVersion": 1', '"schemaVersion": 1.0'); Message = 'unsupported schemaVersion' }
        @{ Case = 'version is a list'; Override = @{ version = @('SENTINEL-SECRET', 'x') }; Message = "'version' string" }
        @{ Case = 'version is missing'; Edit = { param($f) $f.Remove('version') }; Message = "'version' string" }
        @{ Case = 'generatedAt is not a time'; Override = @{ generatedAt = 'SENTINEL-SECRET' }; Message = "'generatedAt'" }
        @{ Case = 'generatedAt is a time without a date'; Override = @{ generatedAt = '10:00' }; Message = "'generatedAt'" }
        @{ Case = 'generatedAt has no offset'; Override = @{ generatedAt = '2027-01-15T10:00:00' }; Message = "'generatedAt'" }
        @{ Case = 'the repository has no repositoryId'; Override = @{ repository = @{ provider = $null; projectId = $null; revision = 'SENTINEL-SECRET' } }; Message = 'repository.repositoryId' }
        @{ Case = 'the repository has no provider key'; Override = @{ repository = @{ projectId = $null; repositoryId = 'r'; revision = 'SENTINEL-SECRET' } }; Message = 'repository.provider' }
        @{ Case = 'the revision is a number'; Override = @{ repository = @{ provider = $null; projectId = $null; repositoryId = 'r'; revision = 7 } }; Message = 'repository.revision' }
        @{ Case = 'pipelines is missing'; Override = @{ pipelines = 'SENTINEL-SECRET' }; Message = "'pipelines' list" }
        @{ Case = 'a coverage status is unknown'; Pipeline = @{ Status = 'SENTINEL-SECRET' }; Message = 'coverage.status' }
        @{ Case = 'persistCredentials is a string'; Pipeline = @{ Persist = 'SENTINEL-SECRET' }; Message = 'persistCredentials' }
        @{ Case = 'persistCredentials is missing'; Edit = { param($f) $f.pipelines[0].Remove('persistCredentials') }; Message = 'persistCredentials' }
        @{ Case = 'a variablesInSinks entry is false'; Edit = { param($f) $f.pipelines[0].variablesInSinks = @($false) }; Message = "'variablesInSinks' entry" }
        @{ Case = 'untrustedSinkFindings is negative'; Pipeline = @{ Untrusted = -1 }; Message = 'untrustedSinkFindings' }
        @{ Case = 'untrustedSinkFindings is missing'; Edit = { param($f) $f.pipelines[0].Remove('untrustedSinkFindings') }; Message = 'untrustedSinkFindings' }
        @{ Case = 'a pool kind is unknown'; Pipeline = @{ Pools = @(@{ kind = 'SENTINEL-SECRET'; name = $null; file = 'a.yml'; line = 1 }) }; Message = 'pool' }
        @{ Case = 'a pool has no name key'; Pipeline = @{ Pools = @(@{ kind = 'Named'; file = 'a.yml'; line = 1 }) }; Message = 'pool' }
        @{ Case = 'a pool name is a number'; Pipeline = @{ Pools = @(@{ kind = 'Named'; name = 7; file = 'a.yml'; line = 1 }) }; Message = 'pool' }
        @{ Case = 'variablesInCodeSinks is not a list of strings'; Edit = { param($f) $f.pipelines[0].variablesInCodeSinks = 'SENTINEL-SECRET' }; Message = "'variablesInCodeSinks'" }
        @{ Case = 'YAML bindings are a scalar'; Edit = { param($f) $f.pipelines[0].variablesInCodeSinks = @('Target'); $f.pipelines[0].yamlBoundVariablesInCodeSinks = 'Target' }; Message = "'yamlBoundVariablesInCodeSinks'" }
        @{ Case = 'YAML bindings include a non-string'; Edit = { param($f) $f.pipelines[0].variablesInCodeSinks = @('Target'); $f.pipelines[0].yamlBoundVariablesInCodeSinks = @('Target', 1) }; Message = "'yamlBoundVariablesInCodeSinks'" }
        @{ Case = 'YAML bindings have no code list'; Edit = { param($f) $f.pipelines[0].yamlBoundVariablesInCodeSinks = @('Target') }; Message = "'yamlBoundVariablesInCodeSinks'" }
        @{ Case = 'a bound variable is not a code sink'; Edit = { param($f) $f.pipelines[0].variablesInCodeSinks = @('target'); $f.pipelines[0].yamlBoundVariablesInCodeSinks = @('Target', 'SENTINEL-SECRET') }; Message = "absent from 'variablesInCodeSinks'" }
        @{ Case = 'a bound variable is also undefined'; Edit = { param($f) $f.pipelines[0].variablesInCodeSinks = @('target'); $f.pipelines[0].yamlBoundVariablesInCodeSinks = @('Target'); $f.pipelines[0].undefinedVariablesInCodeSinks = @('TARGET') }; Message = "both 'yamlBoundVariablesInCodeSinks' and 'undefinedVariablesInCodeSinks'" }
        @{ Case = 'partial coverage claims YAML bindings'; Edit = { param($f) $f.pipelines[0].coverage.status = 'Partial'; $f.pipelines[0].variablesInCodeSinks = @('Target'); $f.pipelines[0].yamlBoundVariablesInCodeSinks = @('Target') }; Message = "'yamlBoundVariablesInCodeSinks'" }
        @{ Case = 'variable completeness is a string'; Edit = { param($f) $f.pipelines[0].undefinedVariablesInCodeSinks = @(); $f.pipelines[0].undefinedVariablesInCodeSinksComplete = 'SENTINEL-SECRET' }; Message = "'undefinedVariablesInCodeSinksComplete'" }
        @{ Case = 'variable completeness is null'; Edit = { param($f) $f.pipelines[0].undefinedVariablesInCodeSinks = @(); $f.pipelines[0].undefinedVariablesInCodeSinksComplete = $null }; Message = "'undefinedVariablesInCodeSinksComplete'" }
        @{ Case = 'variable completeness has no list'; Edit = { param($f) $f.pipelines[0].undefinedVariablesInCodeSinksComplete = $false }; Message = "'undefinedVariablesInCodeSinksComplete'" }
        @{ Case = 'an incomplete scan claims a complete variable list'; Edit = { param($f) $f.pipelines[0].coverage.status = 'Partial'; $f.pipelines[0].undefinedVariablesInCodeSinks = @(); $f.pipelines[0].undefinedVariablesInCodeSinksComplete = $true }; Message = "'undefinedVariablesInCodeSinksComplete'" }
        @{ Case = 'untrustedCodeSinkFindings exceeds the total'; Edit = { param($f) $f.pipelines[0].untrustedCodeSinkFindings = 2 }; Message = "'untrustedCodeSinkFindings'" }
        @{ Case = 'untrustedCodeSinkFindings is null while the total is a count'; Edit = { param($f) $f.pipelines[0].untrustedCodeSinkFindings = $null }; Message = "'untrustedCodeSinkFindings'" }
        @{ Case = 'a pool persistCredentials is a string'; Pipeline = @{ Pools = @(@{ kind = 'Named'; name = 'p'; file = 'a.yml'; line = 1; persistCredentials = 'SENTINEL-SECRET' }) }; Message = "'persistCredentials'" }
    ) {
        $data = $_
        $path = if ($data['Missing']) { Join-Path $TestDrive 'missing.json' }
        elseif ($data['Json']) { New-FactsFile -Json $data.Json }
        elseif ($data['Pipeline']) { $splat = $data.Pipeline; New-FactsFile -Pipeline (New-FactsPipeline @splat) }
        else { New-FactsFile -Override $(if ($data['Override']) { $data.Override } else { @{} }) -Edit $data['Edit'] -Replace $data['Replace'] }
        $thrown = { InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path } } | Should -Throw -PassThru
        $thrown.Exception.Message | Should -Match ([regex]::Escape($data.Message))
        $thrown.Exception.Message | Should -Match ([regex]::Escape($path))
        $thrown.Exception.Message | Should -Not -Match 'SENTINEL'
    }

    It 'breaks up CI logging commands in a file name it reports' {
        $name = '##vso[task.setvariable variable=X]1.json'
        $path = New-FactsFile -Name $name -Override @{ repository = @{ provider = $null; projectId = $null; repositoryId = $null; revision = $null } }
        $warning = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) $null = Import-AdoScopePipelineFact -Path $Path -WarningVariable w -WarningAction SilentlyContinue; $w }
        "$warning" | Should -Match 'no repository.repositoryId'
        "$warning" | Should -Not -Match '##vso\['
        $thrown = { InModuleScope adoscope -Parameters @{ Path = (Join-Path $TestDrive "missing-$name") } { param($Path) Import-AdoScopePipelineFact -Path $Path } } | Should -Throw -PassThru
        $thrown.Exception.Message | Should -Not -Match '##vso\['
    }

    It 'stops the run when two files describe the same repository (ids compared case-insensitively)' {
        $first = New-FactsFile -Name 'a.json'
        $second = New-FactsFile -Name 'b.json' -Override @{ repository = @{ provider = 'TfsGit'; projectId = $null; repositoryId = $script:repo.ToUpperInvariant(); revision = $null } }
        { InModuleScope adoscope -Parameters @{ Path = @($first, $second) } { param($Path) Import-AdoScopePipelineFact -Path $Path } } | Should -Throw '*describe the same repository*'
    }

    It 'stops when an entry point is listed twice' {
        $path = New-FactsFile -Pipeline (New-FactsPipeline), (New-FactsPipeline)
        { InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path } } | Should -Throw '*repeats an entry point*'
    }

    It 'warns about a file without repositoryId: nothing can match it' {
        $path = New-FactsFile -Override @{ repository = @{ provider = $null; projectId = $null; repositoryId = $null; revision = $null } }
        $collection = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path -WarningVariable w -WarningAction SilentlyContinue; $w | Should -Match 'no repository.repositoryId' }
        @($collection.Items).Count | Should -Be 1
    }
}

Describe 'Matching build definitions with pipeline facts' {
    InModuleScope adoscope {
        BeforeAll {
            $script:repo = '6f1b7a52-3c0e-4d55-9b1e-2b8f0c6d9a10'
            function Get-Match {
                param([string]$YamlFilename, [string]$RepositoryId = $script:repo, [int]$Type = 2)
                $definition = @{ id = 8; name = 'deploy'; project = @{ id = 'p1'; name = 'web' }; process = @{ type = $Type; yamlFilename = $YamlFilename }; repository = @{ type = 'TfsGit'; id = $RepositoryId } }
                $context = @{ Collections = @{
                        BuildDefinitions = @{ Status = 'Ok'; Items = @($definition, @{ id = 9; project = @{ id = 'p1' }; process = @{ type = 2 } }) }
                        PipelineFacts    = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = $script:repo; revision = 'abc' }; pipelines = @(@{ entryPoint = 'pipelines/release.yml' }) }) }
                    } }
                Get-AdoScopePipelineFact -Context $context
            }
        }
        It 'matches <Case>' -ForEach @(
            @{ Case = 'a leading slash'; File = '/pipelines/release.yml' }
            @{ Case = 'no leading slash'; File = 'pipelines/release.yml' }
            @{ Case = 'backslashes'; File = '\pipelines\release.yml' }
            @{ Case = 'a repository id in another case'; File = '/pipelines/release.yml'; Repo = '6F1B7A52-3C0E-4D55-9B1E-2B8F0C6D9A10' }
        ) {
            $r = Get-Match -YamlFilename $File -RepositoryId $(if ($Repo) { $Repo } else { $script:repo })
            $r.Match['p1/definition/8'].Revision | Should -Be 'abc'
            $r.Yaml | Should -Be 2
            $r.Without | Should -Be 1   # definition 9 predates yamlFilename
            $r.Note | Should -Match '^1 of 2 YAML pipeline definition'
        }
        It 'does not match <Case>' -ForEach @(
            @{ Case = 'a path in another case (Git paths are case-sensitive)'; File = '/Pipelines/release.yml' }
            @{ Case = 'another repository'; File = '/pipelines/release.yml'; Repo = '00000000-0000-0000-0000-000000000000' }
        ) {
            $r = Get-Match -YamlFilename $File -RepositoryId $(if ($Repo) { $Repo } else { $script:repo })
            $r.Match.Count | Should -Be 0
            $r.Without | Should -Be 2
        }
        It 'does not count a classic definition as YAML' {
            (Get-Match -YamlFilename '/pipelines/release.yml' -Type 1).Yaml | Should -Be 1
        }
    }
}

Describe 'Checks using pipeline facts' {
    InModuleScope adoscope {
        BeforeAll {
            $script:guid = '875a82c7-875c-4866-8d69-e23b899cc5a9'
            $script:repo = '6f1b7a52-3c0e-4d55-9b1e-2b8f0c6d9a10'
            $script:catalog = @(Import-AdoScopeCheck -Path $script:CheckRoot)
            # One YAML pipeline 'deploy' (definition 8) that deployed to production, with queue-time variable Target.
            # -Pipeline: facts entry overrides. -SelfHosted: queue names of the project, -QueueHosted their pool isHosted
            # ('absent': not returned). -Queue: the definition's default queue. *Status: collection status.
            function Invoke-FactCheck {
                param([string]$Id, [hashtable]$Pipeline = @{}, [switch]$NoFacts, [string[]]$SelfHosted = @('linux-selfhosted'), [string]$Environment = 'production',
                    [string]$EntryPoint = 'pipelines/release.yml', [hashtable]$Queue, $QueueHosted = $false, [string]$QueueStatus = 'Ok', [string]$DeploymentStatus = 'Ok', [hashtable]$Parameters = @{},
                    $Type = 2, $SettableVar = $true, [string]$FactsRepository = $script:repo, [switch]$NoDefinition)
                $project = @{ id = $script:guid; name = 'web' }
                $facts = @{
                    entryPoint = $EntryPoint; coverage = @{ status = 'Evaluated'; reasons = @() }
                    pools = @(@{ kind = 'Named'; name = 'Linux-SelfHosted'; file = 'a.yml'; line = 1 }); persistCredentials = $true
                    variablesInSinks = @('target'); untrustedSinkFindings = 2
                }
                foreach ($key in $Pipeline.Keys) { $facts[$key] = $Pipeline[$key] }
                $deployments = if ($DeploymentStatus -eq 'Ok') { @(@{ id = 7; name = $Environment; _project = $project; _deploymentsTruncated = $false
                            _deployments = @(@{ planType = 'Build'; definitionId = 8; time = '2026-12-07T00:00:00Z'; result = 'succeeded' }) }) } else { @() }
                $queues = if ($QueueStatus -eq 'Ok') { @($SelfHosted | ForEach-Object {
                            $pool = @{ id = 1; name = $_ }; if ('absent' -ne $QueueHosted) { $pool.isHosted = $QueueHosted }   # string on the left: $true -ne 'absent' is false
                            @{ id = 1; name = $_; pool = $pool; _project = $project } }) } else { @() }
                $collections = @{
                    Projects               = @{ Status = 'Ok'; Items = @($project) }
                    BuildDefinitions       = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $project; process = @{ type = $Type; yamlFilename = '/pipelines/release.yml' }; repository = @{ type = 'TfsGit'; id = $script:repo }; queue = $Queue
                                variables = @{ Target = @{ isSecret = $false; allowOverride = $true }; Region = @{ isSecret = $false; allowOverride = $true } } }) }
                    EnvironmentDeployments = @{ Status = $DeploymentStatus; Items = $deployments }
                    BuildGeneralSettings   = @{ Status = 'Ok'; Items = @(@{ enforceSettableVar = $SettableVar; _project = $project }) }
                    AgentQueues            = @{ Status = $QueueStatus; Items = $queues }
                    # A 403 on one queue's pipeline permissions: AGT005 does not read them, so it is no gap.
                    QueuePermissions       = @{ Status = 'Partial'; Items = @() }
                }
                if ($NoDefinition) { $collections.BuildDefinitions.Items = @() }
                if (-not $NoFacts) { $collections.PipelineFacts = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = $FactsRepository; revision = 'abc123' }; pipelines = @($facts) }) } }
                Invoke-AdoScopeCheck -Context @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = $collections } -Check @($script:catalog | Where-Object Id -eq $Id) -Parameters @{ $Id = $Parameters }
            }
            $script:critical = @{ criticalPipelines = @("$script:guid/definition/8") }
            $script:hosted = @{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }
            $script:default = @{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }
            $script:partial = @{ status = 'Partial'; reasons = @('ExternalTemplate') }
        }

        It 'leaves <Id> incomplete only when the missing definition deployed to production' -ForEach @(
            @{ Id = 'PIP009' }, @{ Id = 'PIP010' }
        ) {
            (Invoke-FactCheck -Id $Id -NoDefinition -Environment 'dev').Checks.Status | Should -Be 'Evaluated'
            $result = Invoke-FactCheck -Id $Id -NoDefinition
            $result.Checks.Status | Should -Be 'Partial'
            $result.Findings | Should -BeNullOrEmpty
        }

        Context 'PIP009' {
            It 'raises a variable that facts show in a script to High (names compared case-insensitively)' {
                $r = Invoke-FactCheck -Id PIP009
                $r.Checks.Status | Should -Be 'Evaluated'
                $target = $r.Findings | Where-Object Key -eq 'Target'
                $target.Severity | Should -Be 'High'
                $target.Detail | Should -Match 'expanded into a script or shell-parsed arguments \(adotaint, revision abc123\)'
                ($r.Findings | Where-Object Key -eq 'Region').Severity | Should -Be 'Medium'
            }
            It 'raises it even when the facts are incomplete: positive evidence holds' {
                ((Invoke-FactCheck -Id PIP009 -Pipeline @{ coverage = $script:partial }).Findings | Where-Object Key -eq 'Target').Severity | Should -Be 'High'
            }
            It 'keeps Medium without facts, with the same fingerprint and no note' {
                $with = Invoke-FactCheck -Id PIP009
                $r = Invoke-FactCheck -Id PIP009 -NoFacts
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Checks.Message | Should -BeNullOrEmpty
                @($r.Findings.Severity | Sort-Object -Unique) | Should -Be 'Medium'
                @($r.Findings.Fingerprint | Sort-Object) | Should -Be @($with.Findings.Fingerprint | Sort-Object)
            }
            It 'keeps Medium and counts the definition in the note when no facts match it' {
                $r = Invoke-FactCheck -Id PIP009 -EntryPoint 'other.yml'
                @($r.Findings.Severity | Sort-Object -Unique) | Should -Be 'Medium'
                $r.Checks.Message | Should -Match '1 of 1 YAML pipeline definition'
            }
            It 'keeps unconfirmed severity for a variable that facts show only in program arguments (no shell)' {
                $r = Invoke-FactCheck -Id PIP009 -Pipeline @{ variablesInCodeSinks = @() }
                $target = $r.Findings | Where-Object Key -eq 'Target'
                $target.Severity | Should -Be 'Medium'
                $target.Detail | Should -Match 'passed as program arguments without a shell'
                ((Invoke-FactCheck -Id PIP009 -Pipeline @{ variablesInCodeSinks = @('TARGET') }).Findings | Where-Object Key -eq 'Target').Severity | Should -Be 'High'
            }
            It 'excludes a job-bound Target only with positive evidence at every code read' {
                # Job variables: Target: safe; step: bash: echo $(Target). No pipeline-level definition.
                $pipeline = @{ variablesInCodeSinks = @('Target') }
                $legacy = Invoke-FactCheck -Id PIP009 -Pipeline $pipeline
                ($legacy.Findings | Where-Object Key -eq 'Target').Severity | Should -Be 'High'
                $pipeline.yamlBoundVariablesInCodeSinks = @('target')
                $bound = Invoke-FactCheck -Id PIP009 -Pipeline $pipeline
                $bound.Checks.Status | Should -Be 'Evaluated'
                @($bound.Findings.Key) | Should -Be 'Region'
            }
            It 'does not report a variable the YAML defines at pipeline level (yamlVariables, adotaint v0.5.0+), even with facts that are incomplete' {
                $r = Invoke-FactCheck -Id PIP009 -Pipeline @{ yamlVariables = @('TARGET'); coverage = $script:partial }
                @($r.Findings.Key) | Should -Be 'Region'
                $r.Checks.Status | Should -Be 'Evaluated'
            }
            It 'still reports a declared critical pipeline when deployment records are unreadable, as Partial' {
                $r = Invoke-FactCheck -Id PIP009 -DeploymentStatus Forbidden -Parameters $script:critical
                $r.Checks.Status | Should -Be 'Partial'; $r.Checks.Message | Should -Match 'EnvironmentDeployments \(Forbidden\)'
                @($r.Findings.Key | Sort-Object) | Should -Be 'Region', 'Target'
                (Invoke-FactCheck -Id PIP009 -DeploymentStatus Forbidden).Checks.Status | Should -Be 'Partial'
            }
            It 'never reports a raised finding above a lowered check severity' {
                $check = ($script:catalog | Where-Object Id -eq 'PIP009').Clone(); $check.Severity = 'Low'
                $project = @{ id = $script:guid; name = 'web' }
                $context = @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = @{
                        Projects = @{ Status = 'Ok'; Items = @($project) }; EnvironmentDeployments = @{ Status = 'Ok'; Items = @() }
                        BuildDefinitions = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $project; process = @{ type = 2; yamlFilename = 'a.yml' }; repository = @{ id = $script:repo }; variables = @{ Target = @{ allowOverride = $true } } }) }
                        PipelineFacts = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = $script:repo; revision = $null }; pipelines = @(@{ entryPoint = 'a.yml'; variablesInSinks = @('Target') }) }) }
                    } }
                (Invoke-AdoScopeCheck -Context $context -Check $check -Parameters @{ PIP009 = $script:critical }).Findings.Severity | Should -Be 'Low'
            }
        }

        It 'keeps <Id> Partial when only another checkout has facts for the same path' -ForEach @(
            @{ Id = 'PIP010' }
            @{ Id = 'AGT005' }
        ) {
            $r = Invoke-FactCheck -Id $Id -FactsRepository 'b41dcab2-9744-47b6-83d9-11c727be0b23'
            $r.Checks.Status | Should -Be 'Partial'
            $r.Checks.Message | Should -Match '1 of 1 .*have no matching adotaint facts'
            $r.Findings | Should -BeNullOrEmpty
        }

        Context 'PIP010' {
            It 'reports a production pipeline with untrusted input in its scripts' {
                $r = Invoke-FactCheck -Id PIP010
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings.Resource | Should -Be 'deploy'
                $r.Findings.Severity | Should -Be 'High'
                $r.Findings.Detail | Should -Match "2 finding\(s\) .* 'pipelines/release.yml' \(revision abc123, coverage Evaluated\).*environment 'production'"
            }
            It 'reports nothing when <Case>' -ForEach @(
                @{ Case = 'the pipeline deploys only outside production'; Splat = @{ Environment = 'staging' } }
                @{ Case = 'fully evaluated facts show no untrusted input'; Splat = @{ Pipeline = @{ untrustedSinkFindings = 0 } } }
                @{ Case = 'a pipeline outside production has no facts'; Splat = @{ Environment = 'staging'; EntryPoint = 'other.yml' } }
            ) {
                $r = Invoke-FactCheck -Id PIP010 @Splat
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
            }
            It 'reports untrusted input only in program arguments (no shell) at Medium, and in scripts at High' {
                $argv = Invoke-FactCheck -Id PIP010 -Pipeline @{ untrustedCodeSinkFindings = 0 }
                $argv.Checks.Status | Should -Be 'Evaluated'
                $argv.Findings.Severity | Should -Be 'Medium'
                $argv.Findings.Detail | Should -Match '2 finding\(s\) of untrusted input passed as program arguments without a shell'
                $code = Invoke-FactCheck -Id PIP010 -Pipeline @{ untrustedCodeSinkFindings = 1 }
                $code.Findings.Severity | Should -Be 'High'
                $code.Findings.Detail | Should -Match '1 finding\(s\) of untrusted input expanded into scripts'
                @($argv.Findings.Fingerprint) | Should -Be @($code.Findings.Fingerprint)
            }
            It 'keeps an argument finding and is Partial when incomplete facts show no script finding' {
                $r = Invoke-FactCheck -Id PIP010 -Pipeline @{ untrustedCodeSinkFindings = 0; coverage = @{ status = 'Partial'; reasons = @() } }
                $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Severity | Should -Be 'Medium'
            }
            It 'is Partial, never clean, when <Case>' -ForEach @(
                @{ Case = 'incomplete facts show no untrusted input'; Splat = @{ Pipeline = @{ untrustedSinkFindings = 0; coverage = @{ status = 'Partial'; reasons = @() } } }; Reason = 'not fully evaluated' }
                @{ Case = 'YML001 was disabled in the adotaint run'; Splat = @{ Pipeline = @{ untrustedSinkFindings = $null } }; Reason = 'YML001 disabled' }
                @{ Case = 'a production pipeline has no matching facts'; Splat = @{ EntryPoint = 'other.yml' }; Reason = '1 of 1 production YAML pipeline definition\(s\) have no matching adotaint facts' }
                @{ Case = 'a production definition of unknown type has no matching facts'; Splat = @{ EntryPoint = 'other.yml'; Type = $null }; Reason = '1 of 1 production YAML pipeline definition\(s\) have no matching adotaint facts' }
                @{ Case = 'deployment records are unreadable'; Splat = @{ DeploymentStatus = 'Forbidden' }; Reason = 'EnvironmentDeployments \(Forbidden\)' }
            ) {
                $r = Invoke-FactCheck -Id PIP010 @Splat
                $r.Checks.Status | Should -Be 'Partial'; $r.Checks.Message | Should -Match $Reason
                $r.Findings.Count | Should -Be 0
            }
            It 'still reports a declared critical pipeline when deployment records are unreadable, as Partial' {
                $r = Invoke-FactCheck -Id PIP010 -DeploymentStatus Forbidden -Parameters $script:critical
                $r.Checks.Status | Should -Be 'Partial'
                $r.Findings.Detail | Should -Match 'is declared critical'
            }
            It 'is NotEvaluated without facts' {
                $r = Invoke-FactCheck -Id PIP010 -NoFacts
                $r.Checks.Status | Should -Be 'NotEvaluated'; $r.Checks.Message | Should -Match 'PipelineFacts \(no -PipelineFactsPath given\)'
            }
        }

        Context 'AGT005' {
            It 'reports a self-hosted pool of a pipeline persisting credentials (names compared case-insensitively)' {
                $r = Invoke-FactCheck -Id AGT005
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings.Key | Should -Be 'Linux-SelfHosted'
                $r.Findings.Severity | Should -Be 'Medium'
                $r.Findings.Detail | Should -Match "persistCredentials: true in 'pipelines/release.yml', adotaint revision abc123\) and runs jobs on self-hosted pool 'Linux-SelfHosted': the job token may be left"
            }
            It 'reports a potential exposure when the persisting checkout may run in a hosted job (pipeline-wide facts)' {
                # A hosted job persisting credentials and a self-hosted job that does not give the same facts: reported, worded as possible.
                $r = Invoke-FactCheck -Id AGT005 -Pipeline @{ pools = @($script:hosted, @{ kind = 'Named'; name = 'linux-selfhosted'; file = 'b.yml'; line = 4 }) }
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings.Detail | Should -Match 'facts do not tell whether the persisting checkout runs in one of those jobs'
            }
            It 'uses per-pool persistence when the facts carry it: <Case>' -ForEach @(
                @{ Case = 'only a hosted job persists'; Pools = @(@{ kind = 'Named'; name = 'linux-selfhosted'; file = 'a.yml'; line = 1; persistCredentials = $false }, @{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 5; persistCredentials = $true }); Status = 'Evaluated'; Keys = @() }
                @{ Case = 'a job on the self-hosted pool persists'; Pools = @(@{ kind = 'Named'; name = 'linux-selfhosted'; file = 'a.yml'; line = 1; persistCredentials = $true }); Status = 'Evaluated'; Keys = @('linux-selfhosted') }
                @{ Case = 'the self-hosted pool''s jobs could not tell'; Pools = @(@{ kind = 'Named'; name = 'linux-selfhosted'; file = 'a.yml'; line = 1; persistCredentials = $null }, @{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 5; persistCredentials = $true }); Status = 'Partial'; Keys = @() }
            ) {
                $r = Invoke-FactCheck -Id AGT005 -Pipeline @{ pools = $Pools }
                $r.Checks.Status | Should -Be $Status
                @($r.Findings | ForEach-Object Key) | Should -Be $Keys
                if ($Keys) { $r.Findings.Detail | Should -Match "a job on self-hosted pool 'linux-selfhosted' persists checkout credentials" }
            }
            It 'resolves a job without pool to the default queue when <Case>' -ForEach @(
                @{ Case = 'the queue is listed as self-hosted'; Splat = @{ Queue = @{ id = 1; name = 'linux-selfhosted' } }; Key = 'linux-selfhosted'; Status = 'Evaluated' }
                @{ Case = 'the definition says its pool is not hosted'; Splat = @{ Queue = @{ id = 5; name = 'build'; pool = @{ id = 9; name = 'build-pool'; isHosted = $false } } }; Key = 'build-pool'; Status = 'Evaluated' }
                @{ Case = 'queue data is unreadable but the definition says not hosted'; Splat = @{ QueueStatus = 'Forbidden'; Queue = @{ id = 5; name = 'build'; pool = @{ id = 9; name = 'build-pool'; isHosted = $false } } }; Key = 'build-pool'; Status = 'Partial' }
            ) {
                $r = Invoke-FactCheck -Id AGT005 -Pipeline @{ pools = @($script:default) } @Splat
                $r.Checks.Status | Should -Be $Status
                $r.Findings.Key | Should -Be $Key
            }
            It 'keeps a finding and is Partial when incomplete facts show a self-hosted pool' {
                $r = Invoke-FactCheck -Id AGT005 -Pipeline @{ coverage = $script:partial }
                $r.Checks.Status | Should -Be 'Partial'; $r.Checks.Message | Should -Match 'not fully evaluated'
                $r.Findings.Key | Should -Be 'Linux-SelfHosted'
            }
            It 'reports nothing when <Case>' -ForEach @(
                @{ Case = 'credentials are not persisted'; Pipeline = @{ persistCredentials = $false } }
                @{ Case = 'the pool is Microsoft-hosted'; Pipeline = @{ pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) } }
                @{ Case = 'the job is agentless'; Pipeline = @{ pools = @(@{ kind = 'Agentless'; name = $null; file = 'a.yml'; line = 2 }) } }
                @{ Case = 'persisting is unknown but every pool is Microsoft-hosted'; Pipeline = @{ persistCredentials = $null; pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) } }
                @{ Case = 'the default queue is Microsoft-hosted'; Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }; Queue = @{ id = 7; name = 'Azure Pipelines'; pool = @{ id = 2; name = 'Azure Pipelines'; isHosted = $true } } }
            ) {
                $r = Invoke-FactCheck -Id AGT005 -Pipeline $Pipeline -Queue $(if ($_.ContainsKey('Queue')) { $_.Queue })
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
            }
            It 'reports nothing for a named pool the queue list shows Microsoft-hosted' {
                $r = Invoke-FactCheck -Id AGT005 -QueueHosted $true
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
            }
            It 'evaluates a definition of unknown process type that matches facts like a YAML one' {
                (Invoke-FactCheck -Id AGT005 -Type $null).Findings.Key | Should -Be 'Linux-SelfHosted'
            }
            It 'is Partial, never clean, when <Case>' -ForEach @(
                @{ Case = 'a pool name is not a queue of the project'; Splat = @{ SelfHosted = @('other') }; Reason = 'not known as self-hosted' }
                @{ Case = 'a named queue does not say whether it is hosted'; Splat = @{ QueueHosted = 'absent' }; Reason = 'not known as self-hosted' }
                @{ Case = 'queue data is unreadable'; Splat = @{ QueueStatus = 'Forbidden' }; Reason = 'AgentQueues \(Forbidden\)' }
                @{ Case = 'a pool is an expression (or a deployment job that may target VMs)'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Unknown'; name = $null; file = 'a.yml'; line = 1 }) } }; Reason = 'expressions' }
                @{ Case = 'the facts list no pool (unexpected)'; Splat = @{ Pipeline = @{ pools = @() } }; Reason = 'list no pool' }
                @{ Case = 'a job runs on a default queue that is not read'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) } }; Reason = 'default queue' }
                @{ Case = 'a default queue is neither listed nor described'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }; Queue = @{ id = 5; name = 'mystery' } }; Reason = 'default queue' }
                @{ Case = 'a listed default queue does not say whether it is hosted'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }; QueueHosted = 'absent'; Queue = @{ id = 1; name = 'linux-selfhosted' } }; Reason = 'default queue' }
                @{ Case = 'the queue list and the definition disagree on hosting'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }; Queue = @{ id = 1; name = 'linux-selfhosted'; pool = @{ id = 1; name = 'linux-selfhosted'; isHosted = $true } } }; Reason = 'conflicting' }
                @{ Case = 'persisting is unknown on a self-hosted pool'; Splat = @{ Pipeline = @{ persistCredentials = $null } }; Reason = 'could not tell' }
                @{ Case = 'persisting is unknown and incomplete facts show only hosted pools'; Splat = @{ Pipeline = @{ persistCredentials = $null; coverage = @{ status = 'Partial'; reasons = @() }; pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) } }; Reason = 'could not tell' }
                @{ Case = 'credentials persist and incomplete facts show only hosted pools'; Splat = @{ Pipeline = @{ coverage = @{ status = 'Partial'; reasons = @() }; pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) } }; Reason = 'not fully evaluated' }
                @{ Case = 'a YAML definition has no matching facts'; Splat = @{ EntryPoint = 'other.yml' }; Reason = '1 of 1 YAML pipeline definition\(s\) have no matching adotaint facts' }
                @{ Case = 'a definition of unknown type has no matching facts'; Splat = @{ EntryPoint = 'other.yml'; Type = $null }; Reason = '1 of 1 YAML pipeline definition\(s\) have no matching adotaint facts' }
            ) {
                $r = Invoke-FactCheck -Id AGT005 @Splat
                $r.Checks.Status | Should -Be 'Partial'; $r.Checks.Message | Should -Match $Reason
                $r.Findings.Count | Should -Be 0
            }
            It 'is NotEvaluated without facts' {
                (Invoke-FactCheck -Id AGT005 -NoFacts).Checks.Status | Should -Be 'NotEvaluated'
            }
        }
    }
}

Describe 'Facts provenance in reports' {
    BeforeAll {
        $script:fixtures = Join-Path $PSScriptRoot '../Fixtures'
        # org.json: web-ci is /azure-pipelines.yml of repository ...r1 (other YAML definitions have no facts).
        $pipeline = New-FactsPipeline -EntryPoint 'azure-pipelines.yml'
        $path = New-FactsFile -Pipeline $pipeline -Override @{ repository = [ordered]@{ provider = 'TfsGit'; projectId = $null; repositoryId = '00000000-0000-0000-0000-0000000000r1'; revision = 'feedface00112233' } }
        $script:arguments = @{ ContextPath = Join-Path $fixtures 'Context/org.json'; ConfigPath = Join-Path $fixtures 'Config/org.config.psd1'; PipelineFactsPath = $path; Quiet = $true; WarningAction = 'SilentlyContinue' }
        $script:json = Join-Path $TestDrive 'report.json'
        $script:baseline = Join-Path $TestDrive 'baseline.json'
        $script:html = Join-Path $TestDrive 'report.html'
        $script:report = Invoke-AdoScope @arguments -JsonPath $json -HtmlPath $html -BaselineOutPath $baseline -PassThru
    }

    It 'lists each facts file and the YAML definitions without facts in the JSON report' {
        $scope = (Get-Content $json -Raw | ConvertFrom-Json).Scope
        $scope.PipelineFacts.Files[0].RepositoryId | Should -Be '00000000-0000-0000-0000-0000000000r1'
        $scope.PipelineFacts.Files[0].Revision | Should -Be 'feedface00112233'
        $scope.PipelineFacts.Files[0].Version | Should -Be 'v0.2.0'
        ([datetime]$scope.PipelineFacts.Files[0].GeneratedAt).ToUniversalTime() | Should -Be ([datetime]'2027-01-15T10:00:00Z').ToUniversalTime()
        $scope.PipelineFacts.YamlDefinitionsWithoutFacts | Should -Be ($report.Scope.PipelineFacts.YamlDefinitionsWithoutFacts)
        $scope.PipelineFacts.YamlDefinitionsWithoutFacts | Should -BeGreaterThan 0
        $scope.PipelineFacts.YamlDefinitions | Should -BeGreaterThan $scope.PipelineFacts.YamlDefinitionsWithoutFacts
        Test-Json -Json (Get-Content $json -Raw) -SchemaFile (Join-Path $PSScriptRoot '../../docs/schema/report.schema.json') | Should -BeTrue
    }

    It 'keeps facts provenance out of the baseline file' {
        (Get-Content $baseline -Raw | ConvertFrom-Json).Scope.PSObject.Properties.Name | Should -Not -Contain 'PipelineFacts'
        Test-Json -Json (Get-Content $baseline -Raw) -SchemaFile (Join-Path $PSScriptRoot '../../docs/schema/baseline.schema.json') | Should -BeTrue
    }

    It 'shows the revision and generation time next to the collection date in HTML and on the console' {
        $page = Get-Content $html -Raw
        $page | Should -Match "Data collected <b>[^<]+</b></span><span class='chip'>Mode <b>Offline</b></span><span class='chip'>Pipeline facts <b>feedface0011</b> generated 2027-01-15 10:00 UTC</span>"
        $page | Should -Match 'Pipeline facts \(adotaint\): repository 00000000-0000-0000-0000-0000000000r1 at revision feedface00112233, generated 2027-01-15 10:00 UTC by adotaint v0.2.0\. \d+ YAML pipeline definition\(s\) without matching facts\.'
        $text = InModuleScope adoscope -Parameters @{ Report = $report } { param($Report) Show-AdoScopeConsoleReport -Report $Report 6>&1 | Out-String }
        $text | Should -Match 'pipeline facts: repository 00000000-0000-0000-0000-0000000000r1 at revision feedface00112233, generated 2027-01-15 10:00 UTC by adotaint v0.2.0'
        $text | Should -Match 'pipeline facts: YAML pipeline definitions without matching facts: \d+'
    }

    It 'reports the YAML definitions without facts as unknown when build definitions were not read' {
        $context = Get-Content (Join-Path $fixtures 'Context/org.json') -Raw | ConvertFrom-Json -AsHashtable
        $context.Collections.BuildDefinitions = @{ Status = 'Forbidden'; Items = @(); Error = 'web: HTTP 403' }
        $path = Join-Path $TestDrive 'no-definitions.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        $arguments = $script:arguments.Clone(); $arguments.ContextPath = $path
        $r = Invoke-AdoScope @arguments -JsonPath (Join-Path $TestDrive 'unknown.json') -PassThru
        $r.Scope.PipelineFacts.YamlDefinitionsWithoutFacts | Should -BeNullOrEmpty
        $r.Scope.PipelineFacts.YamlDefinitions | Should -BeNullOrEmpty
        (Get-Content (Join-Path $TestDrive 'unknown.json') -Raw | ConvertFrom-Json).Scope.PipelineFacts.PSObject.Properties['YamlDefinitionsWithoutFacts'].Value | Should -BeNullOrEmpty
        $text = InModuleScope adoscope -Parameters @{ Report = $r } { param($Report) Show-AdoScopeConsoleReport -Report $Report 6>&1 | Out-String }
        $text | Should -Match 'without matching facts: unknown \(build definitions not fully read\)'
    }

    It 'has no facts provenance without -PipelineFactsPath, and ignores facts inside a context file, even malformed' {
        $context = Get-Content (Join-Path $fixtures 'Context/org.json') -Raw | ConvertFrom-Json -AsHashtable
        $context.Collections.PipelineFacts = @{ Status = 'Bogus'; Items = 'not a list' }
        $path = Join-Path $TestDrive 'with-facts.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        $r = Invoke-AdoScope -ContextPath $path -Quiet -PassThru -WarningAction SilentlyContinue
        $r.Scope.PipelineFacts | Should -BeNullOrEmpty
        ($r.Checks | Where-Object CheckId -eq 'PIP010').Status | Should -Be 'NotEvaluated'
    }
}

Describe 'Baseline across facts files' {
    BeforeAll {
        $project = @{ id = '875a82c7-875c-4866-8d69-e23b899cc5a9'; name = 'web' }
        $context = @{ SchemaVersion = 1; Organization = 'o'; CollectedAt = '2026-12-08T00:00:00Z'; Collections = @{
                Projects               = @{ Status = 'Ok'; Items = @($project) }
                BuildDefinitions       = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $project; process = @{ type = 2; yamlFilename = '/pipelines/release.yml' }; repository = @{ type = 'TfsGit'; id = $script:repo } }) }
                EnvironmentDeployments = @{ Status = 'Ok'; Items = @(@{ id = 7; name = 'production'; _project = $project; _deploymentsTruncated = $false
                            _deployments = @(@{ planType = 'Build'; definitionId = 8; time = '2026-12-07T00:00:00Z'; result = 'succeeded' }) }) }
            } }
        $context.Collections.BuildGeneralSettings = @{ Status = 'Ok'; Items = @(@{ enforceSettableVar = $false; _project = $project }) }
        $contextPath = Join-Path $TestDrive 'production.json'
        $context | ConvertTo-Json -Depth 20 | Set-Content $contextPath
    }

    It 'does not resolve PIP009 when an incomplete scan no longer lists a variable' {
        $checks = New-Item -ItemType Directory (Join-Path $TestDrive 'pip009-checks')
        Copy-Item (Join-Path $PSScriptRoot '../../src/Checks/Pipelines/PIP009.ps1') $checks
        $run = @{ ContextPath = $contextPath; CheckPath = $checks.FullName; Quiet = $true; PassThru = $true; WarningAction = 'SilentlyContinue' }
        $baseline = Join-Path $TestDrive 'pip009-baseline.json'
        $pipeline = New-FactsPipeline
        $pipeline.undefinedVariablesInCodeSinks = @('TargetSubscription')
        $pipeline.undefinedVariablesInCodeSinksComplete = $true
        $first = Invoke-AdoScope @run -PipelineFactsPath (New-FactsFile -Pipeline $pipeline) -BaselineOutPath $baseline
        $first.Checks.Status | Should -Be 'Evaluated'
        $first.Findings.Key | Should -Be 'TargetSubscription'

        $pipeline = New-FactsPipeline -Status Partial -Sinks @() -Persist $null
        $pipeline.coverage.reasons = @('TemplateNotFound')
        $pipeline.undefinedVariablesInCodeSinks = @()
        $second = Invoke-AdoScope @run -PipelineFactsPath (New-FactsFile -Pipeline $pipeline) -BaselinePath $baseline
        $second.Checks.Status | Should -Be 'Partial'
        $second.Baseline.Resolved | Should -Be 0
        $second.Baseline.Unverified | Should -Be 1

        # Regenerate from the adoscope root with a current adotaint binary:
        # adotaint scan --root tests/Fixtures/PipelineFacts --repository-id 6f1b7a52-3c0e-4d55-9b1e-2b8f0c6d9a10 --facts tests/Fixtures/PipelineFacts/group.json pipelines/release.yml
        $group = Join-Path $PSScriptRoot '../Fixtures/PipelineFacts/group.json'
        $third = Invoke-AdoScope @run -PipelineFactsPath $group -BaselinePath $baseline
        $third.Checks.Status | Should -Be 'Partial'
        $third.Checks.Message | Should -Match 'open variable scope'
        $third.Baseline.Resolved | Should -Be 0
        $third.Baseline.Unverified | Should -Be 1

        $pipeline = New-FactsPipeline -Sinks @()
        $pipeline.undefinedVariablesInCodeSinks = @()
        $pipeline.undefinedVariablesInCodeSinksComplete = $true
        $fixed = Invoke-AdoScope @run -PipelineFactsPath (New-FactsFile -Pipeline $pipeline) -BaselinePath $baseline
        $fixed.Checks.Status | Should -Be 'Evaluated'
        $fixed.Baseline.Resolved | Should -Be 1
        $fixed.Baseline.Unverified | Should -Be 0
    }

    It 'does not count a finding as resolved when its pipeline no longer has matching facts' {
        $checks = New-Item -ItemType Directory (Join-Path $TestDrive 'pip010-checks')
        Copy-Item (Join-Path $PSScriptRoot '../../src/Checks/Pipelines/PIP010.ps1') $checks
        $run = @{ ContextPath = $contextPath; CheckPath = $checks.FullName; Quiet = $true; PassThru = $true; WarningAction = 'SilentlyContinue' }
        $baseline = Join-Path $TestDrive 'pip010-baseline.json'

        $first = Invoke-AdoScope @run -PipelineFactsPath (New-FactsFile -Name 'matching.json') -BaselineOutPath $baseline
        ($first.Checks | Where-Object CheckId -eq 'PIP010').Status | Should -Be 'Evaluated'
        @($first.Findings).Count | Should -Be 1

        $second = Invoke-AdoScope @run -PipelineFactsPath (New-FactsFile -Name 'other.json' -Pipeline (New-FactsPipeline -EntryPoint 'other.yml')) -BaselinePath $baseline
        ($second.Checks | Where-Object CheckId -eq 'PIP010').Status | Should -Be 'Partial'
        $second.Baseline.Resolved | Should -Be 0
        $second.Baseline.Unverified | Should -Be 1
    }
}
