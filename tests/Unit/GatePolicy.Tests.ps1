BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
}

Describe 'PIP008 gate profiles' {
    InModuleScope adoscope {
        BeforeAll {
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'PIP008')
            function Invoke-GateCheck { param([hashtable]$Options = @{})
                Invoke-AdoScopeCheck -Context $script:gatePolicyContext -Check $check -Parameters @{ PIP008 = $Options }
            }
        }
        BeforeEach {
            $project = @{ id = '00000000-0000-0000-0000-0000000000a1'; name = 'web' }
            $env = @{ id = 21; name = 'production'; resourceType = 'environment'; _project = $project; _checks = @() }
            # Same numeric id as the environment; production only through its pool name.
            $queue = @{ id = 21; name = 'deploy'; poolName = 'prod-agents'; resourceType = 'queue'; _project = $project; _checks = @(@{ kind = 'approval'; state = 'pass' }) }
            $dev = @{ id = 24; name = 'staging'; resourceType = 'environment'; _project = $project; _checks = @() }
            $gates = @{ Status = 'Ok'; Items = @($env, $queue, $dev) }
            $script:gatePolicyContext = @{ Collections = @{ Projects = @{ Status = 'Ok'; Items = @($project) }; GateProfiles = $gates } }
        }
        It 'reports a production name without an approval once, by type-qualified id and gate' {
            $r = Invoke-GateCheck
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 1
            $f = $r.Findings[0]
            "$($f.Project) $($f.ProjectId) $($f.Resource) $($f.ResourceId) $($f.Key)" |
                Should -Be 'web 00000000-0000-0000-0000-0000000000a1 production 00000000-0000-0000-0000-0000000000a1/environment/21 approval'
            $f.Detail | Should -Be "Profile 'production' requires a qualifying approval gate; environment 'production' has no enabled approval gate."
        }
        It 'tells a gate below the bar from an absent one; other kinds never make it present' {
            $env._checks = @(@{ kind = 'other'; state = 'unknown' }, @{ kind = 'template'; state = 'fail' })
            (Invoke-GateCheck).Findings.Detail | Should -BeLike '*has no enabled approval gate.'
            $env._checks += @{ kind = 'approval'; state = 'fail' }
            (Invoke-GateCheck).Findings.Detail | Should -BeLike '*has an enabled approval gate, but none meets the requirements.'
        }
        It 'evaluates the required gate from normalized evidence: <Case>' -ForEach @(
            @{ Case = 'a confirmed pass wins over fail and unknown'; Checks = @(@{ kind = 'approval'; state = 'fail' }, @{ kind = 'approval'; state = 'unknown' }, @{ kind = 'approval'; state = 'pass' }); Count = 0; Status = 'Evaluated' }
            @{ Case = 'only a failing gate'; Checks = @(@{ kind = 'approval'; state = 'fail' }); Count = 1; Status = 'Evaluated' }
            @{ Case = 'an unclear gate of the kind'; Checks = @(@{ kind = 'approval'; state = 'unknown' }); Count = 0; Status = 'Partial' }
            @{ Case = 'an unknown kind may be the gate'; Checks = @(@{ kind = 'unknown'; state = 'unknown' }); Count = 0; Status = 'Partial' }
            @{ Case = 'an unknown kind reported as passing'; Checks = @(@{ kind = 'unknown'; state = 'pass' }); Count = 0; Status = 'Partial' }
            @{ Case = 'a malformed entry'; Checks = @('approval'); Count = 0; Status = 'Partial' }
            @{ Case = 'an unexpected kind spelling'; Checks = @(@{ kind = 'Approval'; state = 'pass' }); Count = 0; Status = 'Partial' }
            @{ Case = 'an unexpected state'; Checks = @(@{ kind = 'approval'; state = 'enabled' }); Count = 0; Status = 'Partial' }
        ) {
            $env._checks = $Checks
            $r = Invoke-GateCheck
            $r.Checks.Status | Should -Be $Status; $r.Findings.Count | Should -Be $Count
        }
        It 'treats unreadable or malformed gate data as unknown, not absent: <Case>' -ForEach @(
            @{ Case = 'read error'; Change = { $env._error = 'HTTP 403'; $env._checks = $null } }
            @{ Case = 'missing projection'; Change = { $env.Remove('_checks') } }
            @{ Case = 'malformed projection'; Change = { $env._checks = @{ kind = 'approval'; state = 'fail' } } }
            @{ Case = 'missing project'; Change = { $env.Remove('_project') } }
            @{ Case = 'not an item'; Change = { $gates.Items = @('production', $queue, $dev) } }
            @{ Case = 'unknown resource type'; Change = { $env.resourceType = 'Environment' } }
        ) {
            . $Change
            $r = Invoke-GateCheck
            $r.Checks.Status | Should -Be 'Partial'; @($r.Findings | Where-Object ResourceId -eq '00000000-0000-0000-0000-0000000000a1/environment/21').Count | Should -Be 0
        }
        It 'skips unreadable data outside every profile' {
            $dev._error = 'HTTP 403'; $dev._checks = $null
            (Invoke-GateCheck).Checks.Status | Should -Be 'Evaluated'
        }
        It 'keeps confirmed gaps in a partial collection' {
            $gates.Status = 'Partial'
            $r = Invoke-GateCheck
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.ResourceId | Should -Be '00000000-0000-0000-0000-0000000000a1/environment/21'
        }
        It 'does not evaluate old contexts, and reads gates only from the projection' {
            # Raw checks and deployment history are not gate evidence.
            $script:gatePolicyContext.Collections.Environments = @{ Status = 'Ok'; Items = @(@{ id = 21; name = 'production'; _project = $project; _checks = @(@{ id = 1; type = @{ name = 'Approval' }; isDisabled = $false }) }) }
            $script:gatePolicyContext.Collections.Builds = @{ Status = 'Ok'; Items = @(@{ id = 1; _project = $project; result = 'succeeded'; _approvedBy = 'someone' }) }
            (Invoke-GateCheck).Findings.ResourceId | Should -Be '00000000-0000-0000-0000-0000000000a1/environment/21'
            $script:gatePolicyContext.Collections.Remove('GateProfiles')
            $r = Invoke-GateCheck
            $r.Checks.Status | Should -Be 'NotEvaluated'; $r.Findings.Count | Should -Be 0
        }
        It 'separates an environment and a queue with the same numeric id' {
            $queue._checks = @(); $env._checks = @(@{ kind = 'approval'; state = 'pass' })
            (Invoke-GateCheck).Findings.ResourceId | Should -Be '00000000-0000-0000-0000-0000000000a1/queue/21'
            $queue._checks = @()
            $env._checks = @()
            $r = Invoke-GateCheck
            ($r.Findings.ResourceId | Sort-Object) | Should -Be '00000000-0000-0000-0000-0000000000a1/environment/21', '00000000-0000-0000-0000-0000000000a1/queue/21'
            @($r.Findings.Fingerprint | Sort-Object -Unique).Count | Should -Be 2
            $r = Invoke-GateCheck @{ resourceProfiles = @{ exclude = @('00000000-0000-0000-0000-0000000000A1/environment/21') } }
            $r.Findings.ResourceId | Should -Be '00000000-0000-0000-0000-0000000000a1/queue/21'
        }
        It 'lets an explicit target override names, on production and non-production resources' {
            $opts = @{
                profiles         = @{ production = @('approval'); critical = @('approval', 'branchControl', 'template'); templateOnly = @('template') }
                resourceProfiles = @{ critical = @('00000000-0000-0000-0000-0000000000a1/environment/24'); templateOnly = @('00000000-0000-0000-0000-0000000000a1/environment/21') }
            }
            $r = Invoke-GateCheck $opts
            ($r.Findings | ForEach-Object { "$($_.ResourceId) $($_.Key)" } | Sort-Object) |
                Should -Be '00000000-0000-0000-0000-0000000000a1/environment/21 template', '00000000-0000-0000-0000-0000000000a1/environment/24 approval', '00000000-0000-0000-0000-0000000000a1/environment/24 branchControl', '00000000-0000-0000-0000-0000000000a1/environment/24 template'
            $dev._checks = @(@{ kind = 'approval'; state = 'pass' }, @{ kind = 'branchControl'; state = 'pass' }, @{ kind = 'template'; state = 'fail' })
            (Invoke-GateCheck $opts).Findings.Key | Should -Be 'template', 'template'
            (Invoke-GateCheck @{ productionPatterns = @() }).Findings.Count | Should -Be 0
        }
        It 'distinguishes hidden projects from deliberate project filters for declared endpoints' {
            Mock Get-AdoProject { @{ id = '00000000-0000-0000-0000-0000000000a1'; name = 'web' } }
            $target = '00000000-0000-0000-0000-0000000000b9/endpoint/e351e60e-22a3-42c7-ba9d-4063cffc64e0'
            $options = @{ resourceProfiles = @{ production = @($target) } }
            $gates.Items = @()
            foreach ($filter in '', 'web') {
                $context = Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection @() -Project @($filter | Where-Object { $_ })
                $script:gatePolicyContext.Collections.Projects = $context.Collections.Projects
                $r = Invoke-GateCheck $options
                if ($filter) { $r.Checks.Status | Should -Be 'Evaluated' }
                else {
                    $r.Checks.Status | Should -Be 'Partial'
                    $r.Checks.Message | Should -BeLike "*explicit target '$target'*"
                }
            }
        }
        It 'reports an explicit target missing from a visible project as unknown' {
            $r = Invoke-GateCheck @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/environment/29') } }
            $r.Checks.Status | Should -Be 'Partial'; $r.Checks.Message | Should -BeLike "*explicit target '00000000-0000-0000-0000-0000000000a1/environment/29'*"
            $r.Findings.ResourceId | Should -Be '00000000-0000-0000-0000-0000000000a1/environment/21'
            # Excluded, owners-only and out-of-scope project targets are not requirements.
            $script:gatePolicyContext.Collections.Projects.Filtered = $true
            $r = Invoke-GateCheck @{ resourceProfiles = @{ exclude = @('00000000-0000-0000-0000-0000000000a1/environment/29'); production = @('00000000-0000-0000-0000-0000000000b9/environment/1') }; owners = @{ ops = @('00000000-0000-0000-0000-0000000000a1/queue/9') } }
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Checks.Message | Should -BeNullOrEmpty
        }
        It 'checks a service connection only when declared by id, whatever its name' {
            $sc = @{ id = 'e351e60e-22a3-42c7-ba9d-4063cffc64e0'; name = 'prod-deploy'; resourceType = 'endpoint'; _project = $project; _checks = @(@{ kind = 'approval'; state = 'fail' }) }
            $script:gatePolicyContext.Collections.GateProfiles.Items += $sc
            @((Invoke-GateCheck).Findings.ResourceId) | Should -Be '00000000-0000-0000-0000-0000000000a1/environment/21'   # production name, not declared: skipped
            $r = Invoke-GateCheck @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/endpoint/E351E60E-22A3-42C7-BA9D-4063CFFC64E0') } }
            $f = $r.Findings | Where-Object ResourceId -like '*/endpoint/*'
            $f.Key | Should -Be 'approval'
            $f.Detail | Should -Be "Profile 'production' requires a qualifying approval gate; service connection 'prod-deploy' has an enabled approval gate, but none meets the requirements."
            $sc._checks = $null; $sc._error = 'HTTP 403'
            (Invoke-GateCheck @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/endpoint/e351e60e-22a3-42c7-ba9d-4063cffc64e0') } }).Checks.Message | Should -BeLike "*service connection 'prod-deploy' could not be read*"
            # Declared but absent from the inventory (a context saved under another configuration): unknown, never clean.
            (Invoke-GateCheck @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/endpoint/11111111-2222-3333-4444-555555555555') } }).Checks.Status | Should -Be 'Partial'
        }
        It 'notes, without failing, when no readable resource matched a profile' {
            $r = Invoke-GateCheck @{ productionPatterns = @() }
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
            $r.Checks.Message | Should -BeLike '*matched a profile*'
            (Invoke-GateCheck @{ resourceProfiles = @{ exclude = @('00000000-0000-0000-0000-0000000000a1/environment/21', '00000000-0000-0000-0000-0000000000a1/queue/21') } }).Checks.Message | Should -BeLike '*matched a profile*'
            (Invoke-GateCheck).Checks.Message | Should -BeNullOrEmpty
        }
        It 'names owners in the detail without changing the finding identity' {
            $plain = (Invoke-GateCheck).Findings[0]
            $owned = (Invoke-GateCheck @{ owners = @{ 'Team Payments' = @('00000000-0000-0000-0000-0000000000a1/environment/21'); ops = @('00000000-0000-0000-0000-0000000000A1/environment/21', '00000000-0000-0000-0000-0000000000a1/queue/21') } }).Findings[0]
            $owned.Detail | Should -BeLike '* Owners: ops, Team Payments.'
            $owned.Fingerprint | Should -Be $plain.Fingerprint
        }
        It 'loads the documented config syntax' {
            $path = Join-Path $TestDrive 'gates.psd1'
            Set-Content -LiteralPath $path -Value @'
@{ Checks = @{ Parameters = @{ PIP008 = @{
    profiles         = @{ production = @('approval'); critical = @('approval', 'branchControl', 'template') }
    resourceProfiles = @{ critical = @('00000000-0000-0000-0000-0000000000a1/environment/24'); exclude = @('00000000-0000-0000-0000-0000000000a1/environment/21') }
    owners           = @{ 'Team Payments <payments@contoso.example>' = @('00000000-0000-0000-0000-0000000000a1/environment/24') }
} } } }
'@
            $config = Import-AdoScopeConfig -Path $path -Check $check
            $r = Invoke-AdoScopeCheck -Context $script:gatePolicyContext -Check $check -Parameters $config.Parameters
            ($r.Findings.Key | Sort-Object) | Should -Be 'approval', 'branchControl', 'template'
            $r.Findings.Detail | Should -BeLike "Profile 'critical' *environment 'staging'* Owners: Team Payments <payments@contoso.example>."
        }
        It 'accepts the config example of the remediation as written' {
            $path = Join-Path $TestDrive 'example.psd1'
            Set-Content -LiteralPath $path -Value "@{ $(($check[0].Remediation -split 'e\.g\. ', 2)[1].TrimEnd('.')) }"
            $config = Import-AdoScopeConfig -Path $path -Check $check
            $config.Parameters.PIP008.owners['Payments team'] | Should -Be '6ce954b1-ce1f-45d1-b94d-e6bf2464ba2c/environment/12'
        }
        It 'rejects <Case>' -ForEach @(
            @{ Case = 'a non-table profiles value'; Override = @{ profiles = 'approval' }; Expected = '*table of string lists*' }
            @{ Case = 'a non-string gate'; Override = @{ profiles = @{ production = @(1) } }; Expected = '*table of string lists*' }
            @{ Case = 'an invalid profile name'; Override = @{ profiles = @{ production = @('approval'); 'high risk' = @('approval') } }; Expected = "*name 'high risk' is invalid*" }
            @{ Case = 'the reserved exclude profile'; Override = @{ profiles = @{ production = @('approval'); Exclude = @('approval') } }; Expected = '*reserved*' }
            @{ Case = 'an unknown gate'; Override = @{ profiles = @{ production = @('Approval') } }; Expected = "*unknown gate 'Approval'*" }
            @{ Case = 'a profile without gates'; Override = @{ profiles = @{ production = @() } }; Expected = '*at least one gate*' }
            @{ Case = 'a repeated gate'; Override = @{ profiles = @{ production = @('approval', 'approval') } }; Expected = '*gate twice*' }
            @{ Case = 'fallback without a production profile'; Override = @{ profiles = @{ critical = @('approval') } }; Expected = "*'production' profile*" }
            @{ Case = 'an invalid wildcard'; Override = @{ productionPatterns = @('prod[') }; Expected = '*invalid wildcard*' }
            @{ Case = 'an undefined profile'; Override = @{ resourceProfiles = @{ critical = @('00000000-0000-0000-0000-0000000000a1/environment/21') } }; Expected = "*undefined profile 'critical'*" }
            @{ Case = 'an unknown resource type'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/environments/21') } }; Expected = '*<project GUID>/<environment|queue>/<resource id>*' }
            @{ Case = 'a name instead of an id'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/environment/prod') } }; Expected = '*<project GUID>/<environment|queue>/<resource id>*' }
            @{ Case = 'a numeric service connection id'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/endpoint/21') } }; Expected = '*<project GUID>/endpoint/<service connection GUID>*' }
            @{ Case = 'a service connection name'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/endpoint/prod-deploy') } }; Expected = '*<project GUID>/endpoint/<service connection GUID>*' }
            @{ Case = 'a project name instead of its id'; Override = @{ resourceProfiles = @{ production = @('web/environment/21') } }; Expected = '*<project GUID>*' }
            @{ Case = 'an undashed project id'; Override = @{ resourceProfiles = @{ production = @('000000000000000000000000000000a1/environment/21') } }; Expected = '*<project GUID>*' }
            @{ Case = 'a braced project id'; Override = @{ resourceProfiles = @{ production = @('{00000000-0000-0000-0000-0000000000a1}/environment/21') } }; Expected = '*<project GUID>*' }
            @{ Case = 'a leading zero'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/environment/021') } }; Expected = '*<project GUID>*' }
            @{ Case = 'a zero id'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/queue/0') } }; Expected = '*<project GUID>*' }
            @{ Case = 'a negative id'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/queue/-21') } }; Expected = '*<project GUID>*' }
            @{ Case = 'non-ASCII digits'; Override = @{ resourceProfiles = @{ production = @("00000000-0000-0000-0000-0000000000a1/queue/2$([char]0x0661)") } }; Expected = '*<project GUID>*' }
            @{ Case = 'a duplicate target'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/environment/21', '00000000-0000-0000-0000-0000000000A1/environment/21') } }; Expected = '*twice*' }
            @{ Case = 'a conflicting target'; Override = @{ resourceProfiles = @{ production = @('00000000-0000-0000-0000-0000000000a1/environment/21'); exclude = @('00000000-0000-0000-0000-0000000000A1/environment/21') } }; Expected = '*under both*' }
            @{ Case = 'a malformed owner target'; Override = @{ owners = @{ ops = @('web/production') } }; Expected = '*owners.ops target*' }
        ) {
            { Assert-AdoScopeParameterValue -Check $check[0] -Override $Override -Where 'cfg' } | Should -Throw $Expected
        }
        It 'accepts disabled name fallback without a production profile' {
            { Assert-AdoScopeParameterValue -Check $check[0] -Override @{ productionPatterns = @(); profiles = @{ critical = @('approval') } } -Where 'cfg' } | Should -Not -Throw
        }
    }
}
