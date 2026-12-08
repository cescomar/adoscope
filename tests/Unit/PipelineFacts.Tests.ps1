BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

BeforeAll {
    $script:repo = '6f1b7a52-3c0e-4d55-9b1e-2b8f0c6d9a10'
    # A facts file as adotaint writes it (SPEC section 9); -Pipeline entries override the default one.
    function New-FactsFile {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes a synthetic file under TestDrive.')]
        param([string]$Name = 'facts.json', [object[]]$Pipeline, [hashtable]$Override = @{}, [string]$Json)
        $path = Join-Path $TestDrive $Name
        if ($Json) { Set-Content -LiteralPath $path -Value $Json; return $path }
        $facts = [ordered]@{
            tool = 'adotaint'; kind = 'PipelineFacts'; schemaVersion = 1; version = 'v0.2.0'; generatedAt = '2027-01-15T10:00:00Z'
            repository = [ordered]@{ provider = 'TfsGit'; projectId = $null; repositoryId = $script:repo; revision = '0123456789abcdef0123456789abcdef01234567' }
            entryPointSource = 'Discovered'
            pipelines = @(if ($Pipeline) { $Pipeline } else { New-FactsPipeline })
        }
        foreach ($key in $Override.Keys) { $facts[$key] = $Override[$key] }
        # adotaint escapes '##' as '#\u0023': standard JSON, read as '##'.
        ($facts | ConvertTo-Json -Depth 10) -replace '##', '#\u0023' | Set-Content -LiteralPath $path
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
    It 'loads a valid file and normalizes generatedAt' {
        $path = New-FactsFile -Pipeline (New-FactsPipeline -Sinks 'a##b' -Untrusted $null -Pools @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }))
        $collection = InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path }
        $collection.Status | Should -Be 'Ok'
        $collection.Items[0].generatedAt | Should -Be '2027-01-15T10:00:00.0000000Z'
        $collection.Items[0].pipelines[0].variablesInSinks | Should -Be 'a##b'
        $collection.Items[0].pipelines[0].untrustedSinkFindings | Should -BeNullOrEmpty
    }

    It 'stops the run when <Case>, without echoing the content' -ForEach @(
        @{ Case = 'the file is missing'; Json = $null; Missing = $true; Message = 'not found' }
        @{ Case = 'the file is not JSON'; Json = '{ "tool": "SENTINEL-SECRET"'; Message = 'not valid JSON' }
        @{ Case = 'another tool wrote it'; Json = '{ "tool": "SENTINEL-SECRET", "kind": "PipelineFacts", "schemaVersion": 1 }'; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'it is an adotaint report, not facts'; Json = '{ "tool": "adotaint", "kind": "SENTINEL-SECRET", "schemaVersion": 1 }'; Message = 'not an adotaint PipelineFacts file' }
        @{ Case = 'the schema version is newer'; Override = @{ schemaVersion = 2 }; Message = 'unsupported schemaVersion' }
        @{ Case = 'the schema version is a string'; Override = @{ schemaVersion = '1' }; Message = 'unsupported schemaVersion' }
        @{ Case = 'generatedAt is not a time'; Override = @{ generatedAt = 'SENTINEL-SECRET' }; Message = "'generatedAt'" }
        @{ Case = 'the repository has no repositoryId'; Override = @{ repository = @{ revision = 'SENTINEL-SECRET' } }; Message = 'repository.repositoryId' }
        @{ Case = 'pipelines is missing'; Override = @{ pipelines = 'SENTINEL-SECRET' }; Message = "'pipelines' list" }
        @{ Case = 'a coverage status is unknown'; Pipeline = @{ Status = 'SENTINEL-SECRET' }; Message = 'coverage.status' }
        @{ Case = 'persistCredentials is a string'; Pipeline = @{ Persist = 'SENTINEL-SECRET' }; Message = 'persistCredentials' }
        @{ Case = 'untrustedSinkFindings is negative'; Pipeline = @{ Untrusted = -1 }; Message = 'untrustedSinkFindings' }
        @{ Case = 'a pool kind is unknown'; Pipeline = @{ Pools = @(@{ kind = 'SENTINEL-SECRET'; name = $null; file = 'a.yml'; line = 1 }) }; Message = 'pool' }
    ) {
        $path = if ($Missing) { Join-Path $TestDrive 'missing.json' }
        elseif ($Json) { New-FactsFile -Json $Json }
        elseif ($Pipeline) { New-FactsFile -Pipeline (New-FactsPipeline @Pipeline) }
        else { New-FactsFile -Override $Override }
        $thrown = { InModuleScope adoscope -Parameters @{ Path = $path } { param($Path) Import-AdoScopePipelineFact -Path $Path } } | Should -Throw -PassThru
        $thrown.Exception.Message | Should -Match ([regex]::Escape($Message))
        $thrown.Exception.Message | Should -Match ([regex]::Escape($path))
        $thrown.Exception.Message | Should -Not -Match 'SENTINEL'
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
            # -Pipeline: facts entry overrides ($null: no facts collection at all). -SelfHosted: queue names of the project.
            function Invoke-FactCheck {
                param([string]$Id, [hashtable]$Pipeline = @{}, [switch]$NoFacts, [string[]]$SelfHosted = @('linux-selfhosted'), [string]$Environment = 'production', [string]$EntryPoint = 'pipelines/release.yml', [hashtable]$Queue)
                $project = @{ id = $script:guid; name = 'web' }
                $facts = @{
                    entryPoint = $EntryPoint; coverage = @{ status = 'Evaluated'; reasons = @() }
                    pools = @(@{ kind = 'Named'; name = 'Linux-SelfHosted'; file = 'a.yml'; line = 1 }); persistCredentials = $true
                    variablesInSinks = @('target'); untrustedSinkFindings = 2
                }
                foreach ($key in $Pipeline.Keys) { $facts[$key] = $Pipeline[$key] }
                $collections = @{
                    Projects               = @{ Status = 'Ok'; Items = @($project) }
                    BuildDefinitions       = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $project; process = @{ type = 2; yamlFilename = '/pipelines/release.yml' }; repository = @{ type = 'TfsGit'; id = $script:repo }; queue = $Queue
                                variables = @{ Target = @{ isSecret = $false; allowOverride = $true }; Region = @{ isSecret = $false; allowOverride = $true } } }) }
                    EnvironmentDeployments = @{ Status = 'Ok'; Items = @(@{ id = 7; name = $Environment; _project = $project; _deploymentsTruncated = $false
                                _deployments = @(@{ planType = 'Build'; definitionId = 8; time = '2026-12-07T00:00:00Z'; result = 'succeeded' }) }) }
                    QueuePermissions       = @{ Status = 'Ok'; Items = @($SelfHosted | ForEach-Object { @{ id = 1; name = $_; pool = @{ id = 1; name = $_; isHosted = $false }; _project = $project } }) }
                }
                if (-not $NoFacts) { $collections.PipelineFacts = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = $script:repo; revision = 'abc123' }; pipelines = @($facts) }) } }
                Invoke-AdoScopeCheck -Context @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = $collections } -Check @($script:catalog | Where-Object Id -eq $Id)
            }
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
                ((Invoke-FactCheck -Id PIP009 -Pipeline @{ coverage = @{ status = 'Partial'; reasons = @('ExternalTemplate') } }).Findings | Where-Object Key -eq 'Target').Severity | Should -Be 'High'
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
            It 'never reports a raised finding above a lowered check severity' {
                $check = ($script:catalog | Where-Object Id -eq 'PIP009').Clone(); $check.Severity = 'Low'
                $project = @{ id = $script:guid; name = 'web' }
                $context = @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = @{
                        Projects = @{ Status = 'Ok'; Items = @($project) }; EnvironmentDeployments = @{ Status = 'Ok'; Items = @() }
                        BuildDefinitions = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $project; process = @{ type = 2; yamlFilename = 'a.yml' }; repository = @{ id = $script:repo }; variables = @{ Target = @{ allowOverride = $true } } }) }
                        PipelineFacts = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = $script:repo; revision = $null }; pipelines = @(@{ entryPoint = 'a.yml'; variablesInSinks = @('Target') }) }) }
                    } }
                (Invoke-AdoScopeCheck -Context $context -Check $check -Parameters @{ PIP009 = @{ criticalPipelines = @("$script:guid/definition/8") } }).Findings.Severity | Should -Be 'Low'
            }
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
            ) {
                $r = Invoke-FactCheck -Id PIP010 @Splat
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
            }
            It 'is Partial, never clean, when <Case>' -ForEach @(
                @{ Case = 'incomplete facts show no untrusted input'; Pipeline = @{ untrustedSinkFindings = 0; coverage = @{ status = 'Partial'; reasons = @('DynamicValue') } }; Reason = 'not fully evaluated' }
                @{ Case = 'YML001 was disabled in the adotaint run'; Pipeline = @{ untrustedSinkFindings = $null }; Reason = 'YML001 disabled' }
            ) {
                $r = Invoke-FactCheck -Id PIP010 -Pipeline $Pipeline
                $r.Checks.Status | Should -Be 'Partial'; $r.Checks.Message | Should -Match $Reason
                $r.Findings.Count | Should -Be 0
            }
            It 'is NotEvaluated without facts' {
                $r = Invoke-FactCheck -Id PIP010 -NoFacts
                $r.Checks.Status | Should -Be 'NotEvaluated'; $r.Checks.Message | Should -Match 'PipelineFacts \(no -PipelineFactsPath given\)'
            }
            It 'notes production pipelines whose definition has no matching facts' {
                $r = Invoke-FactCheck -Id PIP010 -EntryPoint 'other.yml'
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
                $r.Checks.Message | Should -Match '1 of 1 YAML pipeline definition\(s\) have no matching adotaint facts'
            }
        }

        Context 'AGT005' {
            It 'reports a self-hosted pool of a pipeline persisting credentials (names compared case-insensitively)' {
                $r = Invoke-FactCheck -Id AGT005
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings.Key | Should -Be 'Linux-SelfHosted'
                $r.Findings.Severity | Should -Be 'Medium'
                $r.Findings.Detail | Should -Match "persistCredentials: true in 'pipelines/release.yml', adotaint revision abc123"
            }
            It 'resolves a job without pool to the default queue when <Case>' -ForEach @(
                @{ Case = 'the queue is a self-hosted queue of the project'; Queue = @{ id = 1; name = 'linux-selfhosted' }; Key = 'linux-selfhosted' }
                @{ Case = 'the queue says its pool is not hosted'; Queue = @{ id = 5; name = 'build'; pool = @{ id = 9; name = 'build-pool'; isHosted = $false } }; Key = 'build-pool' }
            ) {
                $r = Invoke-FactCheck -Id AGT005 -Queue $Queue -Pipeline @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings.Key | Should -Be $Key
            }
            It 'reports nothing when <Case>' -ForEach @(
                @{ Case = 'credentials are not persisted'; Pipeline = @{ persistCredentials = $false }; Queue = $null }
                @{ Case = 'the pool is Microsoft-hosted'; Pipeline = @{ pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) }; Queue = $null }
                @{ Case = 'persisting is unknown but every pool is Microsoft-hosted'; Pipeline = @{ persistCredentials = $null; pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) }; Queue = $null }
                @{ Case = 'the default queue is Microsoft-hosted'; Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }; Queue = @{ id = 7; name = 'Azure Pipelines'; pool = @{ id = 2; name = 'Azure Pipelines'; isHosted = $true } } }
            ) {
                $r = Invoke-FactCheck -Id AGT005 -Pipeline $Pipeline -Queue $Queue
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
            }
            It 'is Partial, never clean, when <Case>' -ForEach @(
                @{ Case = 'a pool name is not a self-hosted queue of the project'; Splat = @{ SelfHosted = @('other') }; Reason = 'not among the project' }
                @{ Case = 'a pool is an expression'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Unknown'; name = $null; file = 'a.yml'; line = 1 }) } }; Reason = 'expressions' }
                @{ Case = 'the facts list no pool (unexpected)'; Splat = @{ Pipeline = @{ pools = @() } }; Reason = 'list no pool' }
                @{ Case = 'a job runs on a default queue that is not read'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) } }; Reason = 'default queue' }
                @{ Case = 'a job runs on a default queue neither listed nor described'; Splat = @{ Pipeline = @{ pools = @(@{ kind = 'Default'; name = $null; file = 'a.yml'; line = 3 }) }; Queue = @{ id = 5; name = 'mystery' } }; Reason = 'default queue' }
                @{ Case = 'persisting is unknown on a self-hosted pool'; Splat = @{ Pipeline = @{ persistCredentials = $null } }; Reason = 'could not tell' }
                @{ Case = 'incomplete facts show only hosted pools'; Splat = @{ Pipeline = @{ coverage = @{ status = 'Partial'; reasons = @() }; pools = @(@{ kind = 'Hosted'; name = $null; file = 'a.yml'; line = 1 }) } }; Reason = 'not fully evaluated' }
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
        $text | Should -Match 'pipeline facts: \d+ YAML pipeline definition\(s\) without matching facts'
    }

    It 'has no facts provenance without -PipelineFactsPath, and ignores facts inside a context file' {
        $context = Get-Content (Join-Path $fixtures 'Context/org.json') -Raw | ConvertFrom-Json -AsHashtable
        $context.Collections.PipelineFacts = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = 'x' } }) }
        $path = Join-Path $TestDrive 'with-facts.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        $r = Invoke-AdoScope -ContextPath $path -Quiet -PassThru -WarningAction SilentlyContinue
        $r.Scope.PipelineFacts | Should -BeNullOrEmpty
        ($r.Checks | Where-Object CheckId -eq 'PIP010').Status | Should -Be 'NotEvaluated'
    }
}
