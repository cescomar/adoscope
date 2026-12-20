Describe 'Enterprise evidence contract' {
    BeforeAll {
        $script:validator = Join-Path $PSScriptRoot '../../tools/Assert-AdoScopeEvidence.ps1'
        $script:project = '00000000-0000-0000-0000-000000000001'
        $script:actor = '00000000-0000-0000-0000-000000000002'
        $script:repo = '00000000-0000-0000-0000-000000000003'
    }
    BeforeEach {
        $time = [datetime]::UtcNow.AddMinutes(-2)
        $policy = @{
            Organization = 'example'; Inventory = @{ ActorId = $actor; Projects = @($project) }
            Checks = @{ SEC001 = 'High' }; MaxAgeMinutes = 30
        }
        $context = @{
            Organization = 'example'; CollectedAt = $time
            Collections = @{ Projects = @{ Status = 'Ok'; Items = @(@{ id = $project }) } }
        }
        $fact = @{ RepositoryId = $repo; Revision = 'a' * 40; GeneratedAt = $time }
        $report = @{
            Organization = 'example'; GeneratedAt = $time
            Scope = @{ Mode = 'Live'; CollectedAt = $time; ProjectIds = @($project); PipelineFacts = @{ Files = @($fact) } }
            Checks = @(@{ CheckId = 'SEC001'; Status = 'Evaluated' })
            Rules = @(@{ Id = 'SEC001'; Severity = 'High' })
        }
        $script:audit = @{ Policy = $policy; Context = $context; ActorId = $actor; Report = $report; Revisions = @{ $repo = 'a' * 40 } }
    }
    It 'rejects <Case> after checking the matching evidence' -ForEach @(
        @{ Case = 'empty policy'; Change = { $policy.Checks = @{} }; Reason = '*at least one*' }
        @{ Case = 'missing rule'; Change = { $report.Rules = @() }; Reason = '*severity*' }
        @{ Case = 'disabled check'; Change = { $report.Checks[0].Status = 'Disabled' }; Reason = '*not fully*' }
        @{ Case = 'missing check'; Change = { $report.Checks = @() }; Reason = '*not fully*' }
        @{ Case = 'severity downgrade'; Change = { $report.Rules[0].Severity = 'Medium' }; Reason = '*severity*' }
        @{ Case = 'other check partial even with blocking findings'; Change = { $report.Findings = @(@{ Severity = 'High' }); $report.Checks += @{ CheckId = 'SEC002'; Status = 'Partial' } }; Reason = '*Incomplete coverage*' }
        @{ Case = 'different org'; Change = { $report.Organization = 'other' }; Reason = '*organization*' }
        @{ Case = 'different scope'; Change = { $report.Scope.ProjectIds = @($repo) }; Reason = '*projects differ*' }
        @{ Case = 'offline replay'; Change = { $report.Scope.Mode = 'Offline' }; Reason = '*live audit*' }
        @{ Case = 'expired context'; Change = { $context.CollectedAt = $time.AddHours(-1) }; Reason = '*timestamp*' }
        @{ Case = 'future report'; Change = { $report.GeneratedAt = $time.AddHours(1) }; Reason = '*timestamp*' }
        @{ Case = 'future facts'; Change = { $fact.GeneratedAt = $time.AddHours(1) }; Reason = '*timestamp*' }
        @{ Case = 'stale facts'; Change = { $fact.GeneratedAt = $time.AddDays(-1) }; Reason = '*timestamp*' }
        @{ Case = 'other commit'; Change = { $fact.Revision = 'b' * 40 }; Reason = '*revision*' }
        @{ Case = 'missing facts'; Change = { $report.Scope.PipelineFacts = $null }; Reason = '*missing pipeline facts*' }
        @{ Case = 'other repository'; Change = { $fact.RepositoryId = $project }; Reason = '*revision*' }
    ) {
        & $validator @audit
        & $Change
        { & $validator @audit } | Should -Throw $Reason
    }
}
