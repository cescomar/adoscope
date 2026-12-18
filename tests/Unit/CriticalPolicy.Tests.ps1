BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
}

Describe 'SEC017 critical branches' {
    InModuleScope adoscope {
        BeforeAll {
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC017')
            function Invoke-BranchCheck { param([hashtable]$Options = @{})
                # The default branch is checked by default; these cases are about release branches.
                if (-not $Options.ContainsKey('includeDefaultBranch')) { $Options = $Options.Clone(); $Options.includeDefaultBranch = $false }
                Invoke-AdoScopeCheck -Context $ctx -Check $check -Parameters @{ SEC017 = $Options }
            }
        }
        BeforeEach {
            $project = @{ id = 'p'; name = 'project' }
            $branch = 'refs/heads/release/v1'
            $repo = @{ id = 'r'; name = 'repo'; _project = $project; defaultBranch = 'refs/heads/main'; refs = @($branch, 'refs/heads/main', 'refs/heads/feature/test') }
            $review = @{ type = @{ id = 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' }; _project = $project; isEnabled = $true; isBlocking = $true
                settings = @{ minimumApproverCount = 1; creatorVoteCounts = $false; scope = @(@{ repositoryId = $null; matchKind = 'Prefix'; refName = 'refs/heads/release/' }) } }
            $build = @{ type = @{ id = '0609b952-1397-4640-95ec-e00a01b2c241' }; _project = $project; isEnabled = $true; isBlocking = $true
                settings = @{ buildDefinitionId = 42; manualQueueOnly = $false; scope = @(@{ repositoryId = 'r'; matchKind = 'Exact'; refName = $branch }) } }
            $policies = @{ Status = 'Ok'; Items = @($review, $build) }
            $ctx = @{ Collections = @{ BranchRefs = @{ Status = 'Ok'; Items = @($repo) }; Policies = $policies } }
            $ctx.Collections.Projects = @{ Status = 'Ok'; Items = @($project) }
        }
        It 'accepts a project-wide review policy and a repo-specific build on the selected release branch' {
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 0
        }
        It 'does not accept an array match kind starting with <First>' -ForEach @(
            @{ First = 'Exact'; Last = 'nonsense' }
            @{ First = 'nonsense'; Last = 'Exact' }
        ) {
            $build.settings.scope[0].matchKind = @($First, $Last)
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Partial'
            $r.Findings | Should -BeNullOrEmpty
        }
        It 'distinguishes build and review gaps: <Case>' -ForEach @(
            @{ Case = 'optional build'; Change = { $build.isBlocking = $false }; Kind = 'build' }
            @{ Case = 'disabled validation'; Change = { $build.isEnabled = $false }; Kind = 'build' }
            @{ Case = 'manual build'; Change = { $build.settings.manualQueueOnly = $true }; Kind = 'build' }
            @{ Case = 'wrong repo'; Change = { $build.settings.scope[0].repositoryId = 'other' }; Kind = 'build' }
            @{ Case = 'other project'; Change = { $review._project = @{ id = 'other' } }; Kind = 'review' }
            @{ Case = 'default only'; Change = { $build.settings.scope[0].matchKind = 'DefaultBranch' }; Kind = 'build' }
            @{ Case = 'self approval'; Change = { $review.settings.creatorVoteCounts = $true }; Kind = 'review' }
        ) {
            . $Change
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings.Count | Should -Be 1
            $r.Findings[0].Key | Should -BeLike "${Kind}:*"; $r.Findings[0].Resource | Should -Be "repo: $branch"
        }
        It 'marks case-only <MatchKind> scope matches uncertain, without hiding the independent requirement' -ForEach @(
            @{ MatchKind = 'Exact'; Ref = 'refs/heads/Release/v1' }
            @{ MatchKind = 'Prefix'; Ref = 'refs/heads/Release/' }
        ) {
            $build.settings.scope[0].matchKind = $MatchKind; $build.settings.scope[0].refName = $Ref
            $review.isEnabled = $false
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 1
            $r.Findings[0].Key | Should -BeLike 'review:*'
            $build.settings.scope += @{ repositoryId = 'r'; refName = $branch; matchKind = 'Exact' }
            (Invoke-BranchCheck).Checks.Status | Should -Be 'Evaluated'
        }
        It 'distinguishes no selected head from confirmed coverage without failing the gate' {
            $repo.refs = @('refs/heads/Release/v1')
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Evaluated'; $r.Checks.Message | Should -Not -BeNullOrEmpty
            $r.Findings.Count | Should -Be 0
            $repo.refs = @($branch)
            (Invoke-BranchCheck).Checks.Message | Should -BeNullOrEmpty
        }
        It 'indexes ambiguous scopes without losing confirmed siblings or inventing coverage' {
            $build.settings.scope = @(@{ repositoryId = 'other'; refName = $branch; matchKind = 'Exact' }, @{ refName = $branch })
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
            $build.settings.scope = @(@{ repositoryId = 'r'; refName = $branch; matchKind = 'Exact' })
            $build.Remove('_project')
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
        }
        It 'can require a higher count and vote reset on a custom ref' {
            $repo.refs = @('refs/heads/production'); $repo.defaultBranch = $repo.refs[0]
            $review.settings.scope[0].matchKind = 'DefaultBranch'; $build.settings.scope[0].refName = $repo.defaultBranch
            $opts = @{ branchPatterns = @($repo.defaultBranch); minimumApprovers = 2; requireVoteReset = $true }
            (Invoke-BranchCheck $opts).Findings.Key | Should -BeLike 'review:*'
            $review.settings.minimumApproverCount = 2; $review.settings.resetOnSourcePush = $false
            (Invoke-BranchCheck $opts).Findings.Key | Should -BeLike 'review:*'
            $review.settings.resetOnSourcePush = $true
            (Invoke-BranchCheck $opts).Findings.Count | Should -Be 0
        }
        It 'reports independent findings for case-distinct branches' {
            $policies.Items = @(); $repo.refs = @($branch, 'refs/heads/release/V1', 'refs/heads/Release/v1')
            $r = Invoke-BranchCheck
            $r.Findings.Count | Should -Be 4; @($r.Findings.Fingerprint | Sort-Object -Unique).Count | Should -Be 4
        }
        It 'does not turn a path filter or unreadable scope into an absent policy' {
            $build.settings.filenamePatterns = @('/src/*'); $review.settings.scope[0].matchKind = 'Unexpected'
            $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
        }
        It 'does not infer absence in an unread project or with old partial metadata' {
            $policies.Status = 'Partial'; $policies.Items = @()
            foreach ($unread in $false, $true) {
                if ($unread) { $policies.UnreadProjects = @('project') }
                $r = Invoke-BranchCheck
                $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
            }
        }
        It 'does not evaluate old contexts without refs' {
            $ctx.Collections.Remove('BranchRefs'); $r = Invoke-BranchCheck
            $r.Checks.Status | Should -Be 'NotEvaluated'; $r.Findings.Count | Should -Be 0
        }
    }
}
