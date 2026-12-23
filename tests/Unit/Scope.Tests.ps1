BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
}

Describe 'Scoped trust and administrator checks' {
    It 'marks an absent trust-group project unknown while retaining known pool findings' {
        $result = InModuleScope adoscope {
            $context = @{ Organization = 'o'; Collections = @{
                    Projects = @{ Status = 'Ok'; Items = @(@{ id = 'a'; name = 'alpha' }, @{ id = 'b'; name = 'beta' }) }
                    AgentQueues = @{ Status = 'Ok'; Items = @(
                            @{ pool = @{ id = 1; name = 'shared'; isHosted = $false }; _project = @{ name = 'alpha' } }
                            @{ pool = @{ id = 1; name = 'shared'; isHosted = $false }; _project = @{ name = 'beta' } }
                        ) }
                } }
            $checks = @(Import-AdoScopeCheck -Path (Join-Path $ExecutionContext.SessionState.Module.ModuleBase 'src/Checks') | Where-Object Id -eq AGT001)
            Invoke-AdoScopeCheck -Check $checks -Context $context -Parameters @{
                AGT001 = @{ trustGroups = @{ high = @('alpha'); low = @('beta', 'outside') } }
            }
        }
        $result.Checks.Status | Should -Be 'Partial'
        $result.Checks.Message | Should -Match 'outside'
        @($result.Findings).Count | Should -Be 1
        $result.Findings.Resource | Should -Be 'shared'
    }

    It 'excludes outside project admins but retains <Scope> admins' -ForEach @(
        @{ Scope = 'project' }, @{ Scope = 'organization' }
    ) {
        $result = InModuleScope adoscope -Parameters @{ Scope = $Scope } {
            param($Scope)
            $member = @{ descriptor = 'guest'; principalName = 'guest@example.test'; metaType = 'guest'; origin = 'msa' }
            $context = @{ Organization = 'o'; Collections = @{
                    Projects = @{ Status = 'Ok'; Items = @(@{ id = 'a'; name = 'alpha' }) }
                    AdminGroups = @{ Status = 'Ok'; Items = @(
                            @{ scope = 'organization'; project = $null; descriptor = 'pca'; principalName = '[o]\Project Collection Administrators'; members = @() }
                            @{ scope = 'project'; project = 'outside'; descriptor = 'outside'; principalName = '[outside] Admins'; members = @($member) }
                        ) }
                } }
            $checks = @(Import-AdoScopeCheck -Path (Join-Path $ExecutionContext.SessionState.Module.ModuleBase 'src/Checks') | Where-Object Id -in IAM003, IAM004, IAM005)
            $empty = Invoke-AdoScopeCheck -Check $checks -Context $context -Parameters @{ IAM004 = @{ maxMembers = 0 } }
            @($empty.Findings).Count | Should -Be 0
            @($empty.Checks | Where-Object Status -ne Evaluated).Count | Should -Be 0
            $context.Collections.AdminGroups.Items += @{ scope = $Scope; project = 'alpha'; descriptor = 'inside'; principalName = '[inside] Admins'; members = @($member) }
            Invoke-AdoScopeCheck -Check $checks -Context $context -Parameters @{ IAM004 = @{ maxMembers = 0 } }
        }
        $result.Findings.CheckId | Should -Contain IAM003
        $result.Findings.CheckId | Should -Contain IAM005
        if ($Scope -eq 'project') { $result.Findings.CheckId | Should -Contain IAM004 }
        else { $result.Findings.CheckId | Should -Not -Contain IAM004 }
    }
}
