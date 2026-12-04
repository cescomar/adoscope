BeforeAll {
    $root = Join-Path $PSScriptRoot '../..'
    Import-Module (Join-Path $root 'adoscope.psd1') -Force
    $script:Lab = Import-PowerShellDataFile (Join-Path $root 'lab/critical-branches.psd1')
    $script:ProbePath = Join-Path $root 'lab/Test-AdoScopeLabPolicyMatch.ps1'
    # The initializer writes to Azure when run; load only its functions, never its main body.
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'lab/Initialize-AdoScopeLab.ps1'), [ref]$null, [ref]$null)
    foreach ($function in $ast.EndBlock.Statements | Where-Object Name -in 'Invoke-LabApi', 'ConvertTo-LabTable', 'Get-LabCriticalPolicyDrift', 'Initialize-LabCriticalBranch') {
        . ([scriptblock]::Create($function.Extent.Text))
    }
    $script:Project = [pscustomobject]@{ id = 'p1'; name = 'adoscope-lab' }
    $script:Repo = [pscustomobject]@{ id = 'r1'; name = 'adoscope-lab' }
    $script:BuildType = '0609b952-1397-4640-95ec-e00a01b2c241'

    function Get-SeededPolicy([int]$Id = 41, [string]$CasePrefix = $script:Lab.CasePrefix, [bool]$ManualQueueOnly = $false) {
        @{
            id = $Id; isEnabled = $true; isBlocking = $true; type = @{ id = $script:BuildType }
            settings = @{ buildDefinitionId = 7; displayName = $script:Lab.PolicyName; manualQueueOnly = $ManualQueueOnly
                scope = @(
                    @{ repositoryId = 'r1'; refName = $script:Lab.ExactBranch; matchKind = 'Exact' }
                    @{ repositoryId = 'r1'; refName = $CasePrefix; matchKind = 'Prefix' }
                ) }
        }
    }
}

Describe 'Initialize-LabCriticalBranch' {
    BeforeAll {
        function Initialize-FakeAzure([string[]]$Heads = @('refs/heads/main'), [hashtable[]]$Policies = @()) {
            $script:Azure = @{
                Heads = [Collections.Generic.List[string]]$Heads; Policies = [Collections.Generic.List[hashtable]]$Policies
                Writes = [Collections.Generic.List[object]]::new(); RefResult = $null; Store = $null; DefinitionRepo = 'r1'
            }
        }
        # Answers like Invoke-RestMethod: JSON objects, stored state, every write recorded.
        Mock Invoke-LabApi {
            $a = $script:Azure
            $json = { param($Value) ConvertTo-Json -InputObject $Value -Depth 20 | ConvertFrom-Json }
            if ($Method -ne 'GET') { $a.Writes.Add([pscustomobject]@{ Method = $Method; Path = $Path; Body = $Body }) }
            switch -Regex ("$Method $Path") {
                '^GET p1/_apis/git/repositories/r1/refs\?filter=heads/$' { return & $json @{ value = @($a.Heads | ForEach-Object { @{ name = $_; objectId = 'a' * 40 } }) } }
                '^POST p1/_apis/git/repositories/r1/refs$' {
                    if ($a.RefResult) { return & $json $a.RefResult }
                    $a.Heads.Add($Body[0].name)
                    return & $json @{ value = @(@{ name = $Body[0].name; success = $true; updateStatus = 'succeeded' }) }
                }
                '^GET p1/_apis/build/definitions\?name=lab-yaml$' { return & $json @{ value = @(@{ id = 7; name = 'lab-yaml' }) } }
                '^GET p1/_apis/build/definitions/7$' { return & $json @{ id = 7; repository = @{ id = $a.DefinitionRepo } } }
                '^GET p1/_apis/policy/configurations$' { return & $json @{ value = @($a.Policies) } }
                '^POST p1/_apis/policy/configurations$' {
                    $stored = ConvertTo-Json -InputObject $Body -Depth 20 | ConvertFrom-Json -AsHashtable
                    $stored.id = 41 + $a.Policies.Count
                    if ($a.Store) { & $a.Store $stored }
                    $a.Policies.Add($stored)
                    return & $json $stored
                }
                '^GET p1/_apis/policy/configurations/(\d+)$' { return & $json @($a.Policies | Where-Object { $_.id -eq [int]$Matches[1] })[0] }
            }
            throw "unexpected $Method $Path"
        }
    }

    It 'seeds both heads from main and one verified policy, then reruns without writing' {
        Initialize-FakeAzure
        $out = Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false
        $out | Should -Be "created branch $($Lab.ExactBranch)", "created branch $($Lab.CaseBranch)", "created build validation policy 41 on $($Lab.ExactBranch) and prefix $($Lab.CasePrefix)"
        $refWrites = @($Azure.Writes | Where-Object Path -like '*/refs')
        $refWrites.Count | Should -Be 2
        foreach ($write in $refWrites) {
            $write.Body.Count | Should -Be 1
            $write.Body[0].oldObjectId | Should -Be ('0' * 40)
            $write.Body[0].newObjectId | Should -Be ('a' * 40)
        }
        $policy = $Azure.Policies[0]
        $policy.isBlocking | Should -BeTrue
        $policy.settings.buildDefinitionId | Should -Be 7
        $policy.settings.manualQueueOnly | Should -BeFalse
        Get-LabCriticalPolicyDrift -Policy $policy -Lab $Lab -DefinitionId 7 -RepositoryId 'r1' | Should -BeNullOrEmpty

        $Azure.Writes.Clear()
        Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false | Should -BeNullOrEmpty
        $Azure.Writes.Count | Should -Be 0
    }

    It 'creates only what a partial lab lacks' {
        Initialize-FakeAzure -Heads 'refs/heads/main', $Lab.ExactBranch
        $null = Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false
        @($Azure.Writes | ForEach-Object { if ($_.Path -like '*/refs') { $_.Body[0].name } else { $_.Path } }) |
            Should -Be $Lab.CaseBranch, 'p1/_apis/policy/configurations'
    }

    It 'writes nothing with -WhatIf' {
        Initialize-FakeAzure
        $null = Initialize-LabCriticalBranch $Project $Repo $Lab -WhatIf
        $Azure.Writes.Count | Should -Be 0
    }

    It 'refuses to adopt a branch that differs only by case' {
        Initialize-FakeAzure -Heads 'refs/heads/main', 'refs/heads/Release/adoscope-exact'
        { Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false } | Should -Throw '*only by case*'
        $Azure.Writes.Count | Should -Be 0
    }

    It 'stops before the policy when Azure does not confirm the branch: <Case>' -ForEach @(
        @{ Case = 'rejected'; Result = @{ value = @(@{ name = 'refs/heads/release/adoscope-exact'; success = $false; updateStatus = 'rejectedByPolicy' }) }; Message = '*rejectedByPolicy*' }
        @{ Case = 'no result list'; Result = @{ count = 0 }; Message = '*not created*' }
        @{ Case = 'other ref updated'; Result = @{ value = @(@{ name = 'refs/heads/main'; success = $true }) }; Message = '*not created*' }
    ) {
        Initialize-FakeAzure
        $Azure.RefResult = $Result
        { Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false } | Should -Throw $Message
        @($Azure.Writes | Where-Object Path -like '*/policy/*').Count | Should -Be 0
    }

    It 'fails when Azure stores something else than was sent: <Case>' -ForEach @(
        @{ Case = 'case-normalized prefix'; Store = { param($p) $p.settings.scope[1].refName = $p.settings.scope[1].refName.ToLowerInvariant() }; Message = '*case-normalized*' }
        @{ Case = 'dropped scope'; Store = { param($p) $p.settings.scope = @($p.settings.scope[0]) }; Message = '*1 scopes*' }
        @{ Case = 'not blocking'; Store = { param($p) $p.isBlocking = $false }; Message = '*enabled and blocking*' }
    ) {
        Initialize-FakeAzure -Heads 'refs/heads/main', $Lab.ExactBranch, $Lab.CaseBranch
        $Azure.Store = $Store
        { Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false } | Should -Throw $Message
    }

    It 'never modifies an existing calibration policy: <Case>' -ForEach @(
        @{ Case = 'drifted'; Policies = { , @(Get-SeededPolicy -ManualQueueOnly $true) }; Message = '*automatic validation*' }
        @{ Case = 'duplicated'; Policies = { , @((Get-SeededPolicy), (Get-SeededPolicy -Id 42)) }; Message = '*2*policies*' }
    ) {
        Initialize-FakeAzure -Heads 'refs/heads/main', $Lab.ExactBranch, $Lab.CaseBranch -Policies (& $Policies)
        { Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false } | Should -Throw $Message
        $Azure.Writes.Count | Should -Be 0
    }

    It 'requires lab-yaml to build the lab repository' {
        Initialize-FakeAzure -Heads 'refs/heads/main', $Lab.ExactBranch, $Lab.CaseBranch
        $Azure.DefinitionRepo = 'other'
        { Initialize-LabCriticalBranch $Project $Repo $Lab -Confirm:$false } | Should -Throw '*real lab definition*'
        $Azure.Writes.Count | Should -Be 0
    }

    It 'keeps the calibration branches out of the nightly SEC017 selection' {
        $patterns = (Import-PowerShellDataFile (Join-Path $PSScriptRoot '../../lab/lab.config.psd1')).Checks.Parameters.SEC017.branchPatterns
        foreach ($branch in $Lab.ExactBranch, $Lab.CaseBranch) {
            foreach ($pattern in $patterns) { $branch -like $pattern | Should -BeFalse }
        }
    }
}

Describe 'Test-AdoScopeLabPolicyMatch.ps1' {
    BeforeAll {
        Mock Resolve-AdoScopeAuth -ModuleName adoscope { [pscustomobject]@{ Scheme = 'Basic'; Secret = $null; Source = 'test' } }
        # The probe runs as its own script, so $script: in a mock body is the probe's scope: keep the fake in the module.
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            $a = & (Get-Module adoscope) { $script:LabProbeFake }
            $path = $Uri.AbsolutePath
            if ($a.Fail -and $path -like $a.Fail.Path -and ($Uri.Query -match 'continuationToken=') -eq [bool]$a.Fail.Paged) { return [pscustomobject]@{ Content = $a.Fail.Content; ContinuationToken = $a.Fail.Token } }
            $content = switch -Wildcard ($path) {
                '*/_apis/git/repositories' { @{ value = @(@{ id = 'r1'; name = 'adoscope-lab' }, @{ id = 'r2'; name = 'lab-protected' }) }; break }
                '*/_apis/git/repositories/r1/refs' { @{ value = @($a.Heads | ForEach-Object { @{ name = $_ } }) }; break }
                '*/_apis/policy/configurations' { @{ value = @($a.Policies) }; break }
                '*/_apis/git/policy/configurations' {
                    $ref = [Web.HttpUtility]::ParseQueryString($Uri.Query)['refName']
                    @{ value = @(foreach ($id in $a.Applied[$ref]) { @{ id = $id } }) }; break
                }
                default { throw "unexpected GET $path" }
            }
            [pscustomobject]@{ Content = $content; ContinuationToken = $null }
        }
        # Policy ids Azure lists for each ref; ordinal keys, so the fake never folds case on Azure's behalf.
        function Invoke-Probe([int[]]$Main, [int[]]$Exact, [int[]]$Prefix, [int[]]$Case, [hashtable[]]$Policies = @(Get-SeededPolicy), [string[]]$Heads, [hashtable]$Fail) {
            if (-not $Heads) { $Heads = 'refs/heads/main', $Lab.ExactBranch, $Lab.CaseBranch }
            $byRef = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
            $byRef['refs/heads/main'] = $Main; $byRef[$Lab.ExactBranch] = $Exact; $byRef[$Lab.CasePrefix] = $Prefix; $byRef[$Lab.CaseBranch] = $Case
            & (Get-Module adoscope) { param($State) $script:LabProbeFake = $State } @{ Heads = $Heads; Policies = $Policies; Applied = $byRef; Fail = $Fail }
            $out = & $ProbePath -Organization fabrikam 2>$null
            [pscustomobject]@{ Exit = $LASTEXITCODE; Output = $out -join "`n" }
        }
    }
    AfterAll { & (Get-Module adoscope) { Remove-Variable LabProbeFake -Scope Script -ErrorAction Ignore } }

    It 'reports <Verdict> only when all controls hold' -ForEach @(
        @{ Verdict = 'CaseSensitive'; Case = @(99) }
        @{ Verdict = 'CaseInsensitive'; Case = @(41) }
    ) {
        $result = Invoke-Probe -Main 98 -Exact 98, 41 -Prefix 41 -Case $Case
        $result.Exit | Should -Be 0
        $result.Output | Should -Match "verdict: $Verdict "
        $result.Output | Should -Match 'exact control +refs/heads/release/adoscope-exact +applied: True'
        $result.Output | Should -Match 'prefix control +refs/heads/Release/adoscope-case +applied: True'
    }

    It 'stays inconclusive when <Case>' -ForEach @(
        @{ Case = 'nothing is listed (unsupported or invisible)'; Ids = @{}; Message = 'Exact branch' }
        @{ Case = 'only the case branch is listed'; Ids = @{ Prefix = 41; Case = 41 }; Message = 'Exact branch' }
        @{ Case = 'the branch filter is ignored'; Ids = @{ Main = 41; Exact = 41; Prefix = 41; Case = 41 }; Message = 'filter was ignored' }
        @{ Case = 'Prefix scopes are not plain prefixes'; Ids = @{ Exact = 41 }; Message = 'not plain prefixes' }
    ) {
        $result = Invoke-Probe @Ids
        $result.Exit | Should -Be 2
        $result.Output | Should -Match "verdict: Inconclusive .*$Message"
    }

    It 'does not probe a lab that is not seeded as specified: <Case>' -ForEach @(
        @{ Case = 'missing branch'; Heads = @('refs/heads/main', 'refs/heads/release/adoscope-exact'); Policies = $null; Message = 'missing' }
        @{ Case = 'normalized prefix'; Heads = $null; Policies = 'normalized'; Message = 'case-normalized' }
        @{ Case = 'no policy'; Heads = $null; Policies = 'none'; Message = 'found 0' }
    ) {
        $policies = switch ($Policies) { 'normalized' { , @(Get-SeededPolicy -CasePrefix $Lab.CaseBranch) } 'none' { , @() } default { , @(Get-SeededPolicy) } }
        $result = Invoke-Probe -Exact 41 -Prefix 41 -Heads $Heads -Policies $policies
        $result.Exit | Should -Be 2
        $result.Output | Should -Match "Inconclusive .*$Message"
        $result.Output | Should -Not -Match 'applied:'
    }

    It 'fails without a verdict on an invalid or partial response: <Case>' -ForEach @(
        @{ Case = 'list without value'; Fail = @{ Path = '*/_apis/git/policy/configurations'; Content = @{ count = 2 } } }
        @{ Case = 'item without id'; Fail = @{ Path = '*/_apis/git/policy/configurations'; Content = @{ value = @(@{ name = 'x' }) } } }
        @{ Case = 'item not an object'; Fail = @{ Path = '*/_apis/policy/configurations'; Content = @{ value = @('41') } } }
        @{ Case = 'second page fails'; Fail = @{ Path = '*/_apis/git/policy/configurations'; Paged = $false; Content = @{ value = @(@{ id = 41 }) }; Token = 'next' } }
    ) {
        if ($Case -eq 'second page fails') {
            Mock Invoke-AdoScopeRequest -ModuleName adoscope -ParameterFilter { $Uri.Query -match 'continuationToken=' } { throw 'GET page 2 returned HTTP 500' }
        }
        $result = Invoke-Probe -Exact 41 -Prefix 41 -Fail $Fail
        $result.Exit | Should -Be 3
        $result.Output | Should -Not -Match 'verdict'
    }
}
