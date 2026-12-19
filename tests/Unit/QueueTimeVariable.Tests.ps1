BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'Queue-time variables in the variable summary' {
    InModuleScope adoscope {
        It 'keeps allowOverride only as a strict boolean, never the value' {
            $summary = ConvertTo-AdoScopeVariableSummary -Variable @{
                Target = @{ value = 'SENTINEL'; allowOverride = $true }
                Plain  = @{ value = 'x' }                                  # the API omits allowOverride when false (observed live)
                Odd    = @{ value = 'x'; allowOverride = 'true' }
            }
            $summary.Target.allowOverride | Should -BeTrue
            $summary.Plain.allowOverride | Should -BeFalse
            $summary.Odd.allowOverride | Should -BeFalse
            ($summary | ConvertTo-Json -Depth 4) | Should -Not -Match 'SENTINEL'
        }
        It 'keeps the pipeline id of a deployment record' {
            (ConvertTo-AdoScopeRunReference -Record @{ planType = 'Build'; owner = @{ id = 20 }; definition = @{ id = 8; name = 'deploy' } }).definitionId | Should -Be 8
        }
    }
}

Describe 'PIP009 variable settable at queue time on a pipeline that deploys to production' {
    InModuleScope adoscope {
        BeforeAll {
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'PIP009')
            $script:guid = '875a82c7-875c-4866-8d69-e23b899cc5a9'
            # Deployments: definition ids deployed recently, whole records, or 'unreadable'. Variables: name -> allowOverride ($null: old context).
            function Invoke-Pip009 {
                param([object[]]$Deployments = @(8), [string]$Environment = 'production', [hashtable]$Variables = @{ Target = $true }, [hashtable]$Parameters = @{}, $Truncated = $false, $SettableVar = $true)
                $project = @{ id = $script:guid; name = 'web' }
                $vars = @{}
                foreach ($n in $Variables.Keys) { $vars[$n] = if ($null -eq $Variables[$n]) { @{ isSecret = $false } } else { @{ isSecret = $false; allowOverride = $Variables[$n] } } }
                $records = if ($Deployments -contains 'unreadable') { $null } else {
                    , @($Deployments | ForEach-Object { if ($_ -is [hashtable]) { $_ } else { @{ planType = 'Build'; ownerId = 1; definitionId = $_; time = '2026-12-07T00:00:00Z'; result = 'succeeded' } } })
                }
                $context = @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = @{
                        Projects               = @{ Status = 'Ok'; Items = @($project) }
                        # 9 deploys to production too but has no variables: present, so its records are covered.
                        BuildDefinitions       = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $project; variables = $vars }, @{ id = 9; name = 'other'; project = $project; variables = @{} }) }
                        EnvironmentDeployments = @{ Status = 'Ok'; Items = @(@{ id = 7; name = $Environment; _project = $project; _deployments = $records; _deploymentsTruncated = $Truncated }) }
                        BuildGeneralSettings   = @{ Status = 'Ok'; Items = @(@{ enforceSettableVar = $SettableVar; _project = $project }) }
                    } }
                Invoke-AdoScopeCheck -Context $context -Check $check -Parameters @{ PIP009 = $Parameters }
            }
        }
        It 'reports each settable variable of a pipeline that deployed to production' {
            $r = Invoke-Pip009 -Variables @{ Target = $true; Region = $true; Fixed = $false }
            $r.Checks.Status | Should -Be 'Evaluated'
            @($r.Findings.Key | Sort-Object) | Should -Be 'Region', 'Target'
            $r.Findings[0].Resource | Should -Be 'deploy'
            $r.Findings[0].Detail | Should -Match "deployment record on environment 'production' \(production by name\)"
        }
        It 'reports a declared critical pipeline or a declared production environment' {
            (Invoke-Pip009 -Deployments @() -Parameters @{ criticalPipelines = @("$script:guid/definition/8") }).Findings.Detail | Should -Match 'declared critical'
            (Invoke-Pip009 -Environment 'blue' -Parameters @{ productionEnvironments = @("$script:guid/environment/7") }).Findings.Detail | Should -Match 'declared production'
        }
        It 'reports nothing when <Case>' -ForEach @(
            @{ Case = 'the pipeline deployed only outside production'; Splat = @{ Environment = 'staging' } }
            @{ Case = 'another pipeline deployed to production'; Splat = @{ Deployments = @(9) } }
            @{ Case = 'no variable is settable'; Splat = @{ Variables = @{ Target = $false } } }
            @{ Case = 'the production deployment is older than the window'; Splat = @{ Deployments = @(@{ planType = 'Build'; definitionId = 8; time = '2026-01-01T00:00:00Z' }) } }
            @{ Case = 'the production deployment was skipped'; Splat = @{ Deployments = @(@{ planType = 'Build'; definitionId = 8; time = '2026-12-07T00:00:00Z'; result = 'skipped' }) } }
            @{ Case = 'a cut list still reaches back past the window'; Splat = @{ Truncated = $true; Deployments = @(9, @{ planType = 'Build'; definitionId = 9; time = '2026-01-01T00:00:00Z' }) } }
        ) {
            $r = Invoke-Pip009 @Splat
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
        }
        It 'is Partial, never clean, when <Case>' -ForEach @(
            @{ Case = 'production deployments are unreadable'; Splat = @{ Deployments = @('unreadable') } }
            @{ Case = 'a production deployment has no pipeline id'; Splat = @{ Deployments = @($null) } }
            @{ Case = 'a production deployment has no readable time'; Splat = @{ Deployments = @(@{ planType = 'Build'; definitionId = 9; time = 'soon' }) } }
            @{ Case = 'a production deployment is not from a YAML pipeline'; Splat = @{ Deployments = @(@{ planType = 'Release'; definitionId = 9; time = '2026-12-07T00:00:00Z' }) } }
            @{ Case = 'the deployment list was cut inside the window'; Splat = @{ Deployments = @(9); Truncated = $true } }
            @{ Case = 'a context without the cut flag'; Splat = @{ Deployments = @(9); Truncated = $null } }
            @{ Case = 'a variable predates the queue-time setting'; Splat = @{ Variables = @{ Target = $null } } }
            @{ Case = 'a declared critical pipeline is missing'; Splat = @{ Parameters = @{ criticalPipelines = @('875a82c7-875c-4866-8d69-e23b899cc5a9/definition/99') } } }
        ) {
            (Invoke-Pip009 @Splat).Checks.Status | Should -Be 'Partial'
        }
        It 'still reports what was read when the deployment list was cut' {
            $r = Invoke-Pip009 -Truncated $true
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Key | Should -Be 'Target'
        }
        It 'rejects a malformed criticalPipelines entry and an unknown unconfirmedSeverity' {
            @(& $check[0].Validate @{ productionPatterns = @(); productionEnvironments = @(); criticalPipelines = @('web/deploy'); unconfirmedSeverity = 'Medium' }) | Should -Match 'is not'
            @(& $check[0].Validate @{ productionPatterns = @(); productionEnvironments = @(); criticalPipelines = @(); unconfirmedSeverity = 'medium' }) | Should -Match 'unconfirmedSeverity must be'
        }
    }
}
