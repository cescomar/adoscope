BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'Run references for service connections and environments' {
    It 'keeps recent runs of a connection and of an environment, and marks malformed or unreadable lists' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*environments') { @(@{ id = 1; name = 'production' }, @{ id = 2; name = 'odd' }, @{ id = 3; name = 'denied' }); return }
            @(@{ id = 'e1'; name = 'used' }, @{ id = 'e2'; name = 'odd' }, @{ id = 'e3'; name = 'timeless' }, @{ id = 'e4'; name = 'garbled' })
        }
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            # The run number (owner name) may hold who requested the run: never kept.
            $record = @{ planType = 'Build'; owner = @{ id = 20; name = '20261207.SENTINEL' }; definition = @{ id = 8; name = 'deploy' }; finishTime = '2026-12-07T13:13:15Z'
                stageName = 'prod'; result = 'succeeded'; requestedFor = @{ uniqueName = 'SENTINEL' } }
            # Invoke-AdoScopeRequest returns Content and ContinuationToken.
            $content = switch -Wildcard ($Uri.AbsolutePath) {
                '*/e1/executionhistory' { @{ value = @(@{ data = $record }) } }
                '*/e3/executionhistory' { @{ value = @(@{}) } }   # a use without data: not "no recorded use"
                '*/e4/executionhistory' { @{ value = @(@{ data = @{ finishTime = 'soon' } }) } }
                '*/1/environmentdeploymentrecords' { @{ value = @($record) } }
                '*/3/environmentdeploymentrecords' { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
                default { @{ count = 0 } }   # no 'value': malformed, never "no runs"
            }
            @{ Content = $content; ContinuationToken = $null }
        }
        $context = InModuleScope adoscope {
            Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'ServiceConnectionUsage', 'EnvironmentDeployments' -WarningAction SilentlyContinue
        }
        $uses = @{}; foreach ($i in $context.Collections.ServiceConnectionUsage.Items) { $uses[$i.name] = $i }
        $uses.used._runs[0].ownerId | Should -Be 20
        $uses.used._runs[0].pipeline | Should -Be 'deploy'
        $uses.used._runsTruncated | Should -BeFalse
        $uses.used._lastUse.pipeline | Should -Be 'deploy'
        foreach ($name in 'odd', 'timeless', 'garbled') {
            $null -eq $uses[$name]._runs | Should -BeTrue
            $null -eq $uses[$name]._lastUse | Should -BeTrue
            $uses[$name]._error | Should -Match 'execution history'
        }
        $targets = @{}; foreach ($i in $context.Collections.EnvironmentDeployments.Items) { $targets[$i.name] = $i }
        $targets.production._deployments[0].ownerId | Should -Be 20
        $targets.production._deployments[0].stage | Should -Be 'prod'
        $targets.production._deploymentsTruncated | Should -BeFalse
        $null -eq $targets.odd._deployments | Should -BeTrue
        $targets.denied._error | Should -Match 'deployment records'
        $context.Collections.EnvironmentDeployments.Status | Should -Be 'Partial'
        ($context | ConvertTo-Json -Depth 8) | Should -Not -Match 'SENTINEL'
    }
    It 'flags a list cut at the read limit, or followed by a continuation token: <Case>' -ForEach @(
        @{ Case = '50 records'; Count = 50; Token = $null }
        @{ Case = 'a short page with a token'; Count = 1; Token = 'next' }
    ) {
        $script:page = @{ Count = $Count; Token = $Token }
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope { @(@{ id = 1; name = 'production' }) }
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            @{ ContinuationToken = $script:page.Token; Content = @{ value = @(1..$script:page.Count | ForEach-Object { @{ planType = 'Build'; owner = @{ id = $_ }; finishTime = '2026-12-07T00:00:00Z' } }) } }
        }
        $context = InModuleScope adoscope { Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'EnvironmentDeployments' }
        $context.Collections.EnvironmentDeployments.Items[0]._deploymentsTruncated | Should -BeTrue
    }
}

Describe 'Declared production targets outside the project inventory' {
    InModuleScope adoscope {
        It '<Id> ignores a missing project only with an explicit project filter' -ForEach @(
            @{ Id = 'SEC019'; Options = @{ productionEnvironments = @('00000000-0000-0000-0000-0000000000b9/environment/7') } }
            @{ Id = 'PIP009'; Options = @{ criticalPipelines = @('00000000-0000-0000-0000-0000000000b9/definition/8') } }
            @{ Id = 'PIP010'; Options = @{ productionEnvironments = @('00000000-0000-0000-0000-0000000000b9/environment/7') } }
        ) {
            $check = Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq $Id
            $projects = @{ Status = 'Ok'; Items = @(@{ id = '00000000-0000-0000-0000-0000000000a1'; name = 'web' }) }
            $context = @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = @{ Projects = $projects } }
            foreach ($name in 'ServiceConnections', 'ServiceConnectionUsage', 'EnvironmentDeployments', 'BuildDefinitions', 'BuildGeneralSettings', 'PipelineFacts') {
                $context.Collections[$name] = @{ Status = 'Ok'; Items = @() }
            }
            $context.Collections.BuildGeneralSettings.Items = @(@{ _project = $projects.Items[0]; enforceSettableVar = $true })
            foreach ($filtered in $true, $false, $null) {
                if ($null -eq $filtered) { $projects.Remove('Filtered') } else { $projects.Filtered = $filtered }
                $r = Invoke-AdoScopeCheck -Context $context -Check $check -Parameters @{ $Id = $Options }
                $r.Findings.Count | Should -Be 0
                if ($filtered) { $r.Checks.Status | Should -Be 'Evaluated' }
                else {
                    $r.Checks.Status | Should -Be 'Partial'
                    $r.Checks.Message | Should -Match 'not found in the audited projects'
                }
            }
        }
    }
}

Describe 'SEC019 service connection open to all pipelines used by a run that deployed to production' {
    InModuleScope adoscope {
        BeforeAll {
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC019')
            function Get-Run { param($Owner = 20, $Time = '2026-12-07T13:13:15Z') @{ planType = 'Build'; ownerId = $Owner; pipeline = 'deploy'; time = $Time; result = 'succeeded' } }
            # Runs and Deployments: run ids (Build, recent), whole records, or 'unreadable' for $null.
            function Invoke-Sec019 {
                param([object[]]$Runs = @(20), [object[]]$Deployments = @(20), [string]$Environment = 'production', [bool]$Open = $true, [hashtable]$Parameters = @{},
                    [switch]$OldContext, $RunsTruncated = $false, $DeploymentsTruncated = $false)
                $records = { param($list) if ($list -contains 'unreadable') { return $null }; , @($list | ForEach-Object { if ($_ -is [hashtable]) { $_ } else { Get-Run $_ } }) }
                $project = @{ id = 'p1'; name = 'web' }
                $usage = @{ id = 'c1'; name = 'conn'; _project = $project }
                if (-not $OldContext) { $usage._runs = & $records $Runs; $usage._runsTruncated = $RunsTruncated }
                $context = @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = @{
                        Projects               = @{ Status = 'Ok'; Items = @($project) }
                        ServiceConnections     = @{ Status = 'Ok'; Items = @(@{ id = 'c1'; name = 'conn'; _project = $project; _pipelinePermissions = @{ allPipelines = @{ authorized = $Open } } }) }
                        ServiceConnectionUsage = @{ Status = 'Ok'; Items = @($usage) }
                        EnvironmentDeployments = @{ Status = 'Ok'; Items = @(@{ id = 7; name = $Environment; _project = $project; _deployments = & $records $Deployments; _deploymentsTruncated = $DeploymentsTruncated }) }
                    } }
                Invoke-AdoScopeCheck -Context $context -Check $check -Parameters @{ SEC019 = $Parameters }
            }
        }
        It 'reports the path with the latest run, and how production was recognized' {
            $r = Invoke-Sec019 -Runs 21, 20 -Deployments 21, 20
            $r.Checks.Status | Should -Be 'Evaluated'
            $r.Findings.Resource | Should -Be 'conn -> production'
            $r.Findings.Key | Should -Be '7'
            $r.Findings.Detail | Should -Match "Run 21 .*production by name; succeeded\) on 2026-12-07"
            (Invoke-Sec019 -Environment 'blue' -Parameters @{ productionEnvironments = @('p1/environment/7') }).Findings.Detail | Should -Match 'declared production'
        }
        It 'reports nothing when <Case>' -ForEach @(
            @{ Case = 'the connection is not open to all pipelines'; Splat = @{ Open = $false } }
            @{ Case = 'the environment is not production'; Splat = @{ Environment = 'staging' } }
            @{ Case = 'the deployment was another run'; Splat = @{ Deployments = @(99) } }
            @{ Case = 'the same id belongs to another kind of run'; Splat = @{ Deployments = @(@{ planType = 'Release'; ownerId = 20; time = '2026-12-07T00:00:00Z' }) } }
            @{ Case = 'the deployment was skipped, even without a time'; Splat = @{ Deployments = @(@{ planType = 'Build'; ownerId = 20; time = '2026-12-07T00:00:00Z'; result = 'skipped' }, @{ result = 'skipped' }) } }
            @{ Case = 'the connection has no recorded use'; Splat = @{ Runs = @() } }
            @{ Case = 'the run is older than the window'; Splat = @{ Runs = @(@{ planType = 'Build'; ownerId = 20; time = '2026-01-01T00:00:00Z' }) } }
            @{ Case = 'cut lists still reach back past the window'; Splat = @{ RunsTruncated = $true; DeploymentsTruncated = $true
                    Runs = @(99, @{ planType = 'Build'; ownerId = 98; time = '2026-01-01T00:00:00Z' }); Deployments = @(97, @{ planType = 'Build'; ownerId = 96; time = '2026-01-01T00:00:00Z' }) } }
        ) {
            $r = Invoke-Sec019 @Splat
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
        }
        It 'is Partial, never clean, when <Case>' -ForEach @(
            @{ Case = 'the context was collected before runs were'; Splat = @{ OldContext = $true } }
            @{ Case = 'the production deployments are unreadable'; Splat = @{ Deployments = @('unreadable') } }
            @{ Case = 'a use has no run to link'; Splat = @{ Runs = @($null) } }
            @{ Case = 'a production deployment has no run to link'; Splat = @{ Deployments = @($null) } }
            @{ Case = 'uses were cut inside the window'; Splat = @{ Runs = @(99); RunsTruncated = $true } }
            @{ Case = 'deployments were cut inside the window'; Splat = @{ Deployments = @(99); DeploymentsTruncated = $true } }
            @{ Case = 'a context without the cut flag'; Splat = @{ Runs = @(99); RunsTruncated = $null } }
            @{ Case = 'a use without a readable time'; Splat = @{ Runs = @(@{ planType = 'Build'; ownerId = 20; time = 'soon' }) } }
            @{ Case = 'a declared production environment is missing'; Splat = @{ Deployments = @(99); Parameters = @{ productionEnvironments = @('p1/environment/8') } } }
        ) {
            $r = Invoke-Sec019 @Splat
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
        }
        It 'still reports what was read when a list was cut: <Side>' -ForEach @(
            @{ Side = 'uses'; Splat = @{ RunsTruncated = $true } }
            @{ Side = 'deployments'; Splat = @{ DeploymentsTruncated = $true } }
        ) {
            $r = Invoke-Sec019 @Splat
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Resource | Should -Be 'conn -> production'
        }
        It 'rejects a malformed productionEnvironments entry' {
            @(& $check[0].Validate @{ productionPatterns = @(); productionEnvironments = @('web/production') }) | Should -Match 'is not'
        }
    }
}
