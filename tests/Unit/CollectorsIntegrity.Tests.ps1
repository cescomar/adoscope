BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    function script:Get-Collection([string]$Name) {
        InModuleScope adoscope -Parameters @{ C = $Name } {
            param($C) (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection $C -WarningAction SilentlyContinue).Collections[$C]
        }
    }
}

Describe 'Items a collector cannot identify are unread, never dropped' {
    It 'PersonalAccessTokens: a licensed user without descriptor makes the collection Partial' {
        Mock Get-AdoProject -ModuleName adoscope { @() }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*userentitlements*') {
                @{ user = @{ principalName = 'a@contoso.example'; descriptor = 'aad.a' } }
                @{ id = 'entitlement-2'; user = @{ principalName = 'b@contoso.example' } }
            }
            else { @{ authorizationId = 'x'; displayName = 'ci'; scope = 'app_token'; validTo = '2026-02-01'; isValid = $true; targetAccounts = $null } }
        }
        $collection = Get-Collection 'PersonalAccessTokens'
        $collection.Status | Should -Be 'Partial'
        ($collection.Items | Where-Object user -eq 'b@contoso.example')._error | Should -Match 'no descriptor'
        ($collection.Items | Where-Object authorizationId -eq 'x').user | Should -Be 'a@contoso.example'
    }

    It 'PersonalAccessTokens: when no user can be identified the collection is not read at all' {
        Mock Get-AdoProject -ModuleName adoscope { @() }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope { @{ id = 'entitlement-1'; user = @{ principalName = 'b@contoso.example' } } }
        (Get-Collection 'PersonalAccessTokens').Status | Should -BeIn 'Failed', 'Forbidden'
    }

    It 'QueuePermissions: a queue without pool metadata is kept as unknown hosting' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            @{ id = 1; name = 'production' }
            @{ id = 2; name = 'hosted'; pool = @{ id = 9; name = 'Azure Pipelines'; isHosted = $true } }
        }
        Mock Get-AdoPipelinePermission -ModuleName adoscope { throw 'must not be called for a queue without pool' }
        $collection = Get-Collection 'QueuePermissions'
        $collection.Status | Should -Be 'Partial'
        ($collection.Items | Where-Object name -eq 'production')._error | Should -Match 'hosting unknown'
        @($collection.Items | Where-Object name -eq 'hosted').Count | Should -Be 0
    }

    It 'RepositoryActivity reads commits once per active repository' {
        Mock Get-AdoProject -ModuleName adoscope { @{ id = 'p1'; name = 'web' } }
        Mock Get-AdoRepository -ModuleName adoscope { @{ id = 'r1'; name = 'app'; defaultBranch = 'refs/heads/main' } }
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            @{ Content = @{ value = @(@{ committer = @{ date = '2026-11-01T00:00:00Z' } }) } }
        }
        $collection = Get-Collection 'RepositoryActivity'
        $collection.Items[0].lastCommitDate | Should -Be '2026-11-01T00:00:00Z'
        Should -Invoke Invoke-AdoScopeRequest -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { $Uri.AbsolutePath -like '*/r1/commits' }
    }

    It 'RepositoryActivity: one unreadable repository does not stop the others' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
        Mock Get-AdoRepository -ModuleName adoscope {
            @{ id = 'r1'; name = 'denied'; defaultBranch = 'refs/heads/main' }
            @{ id = 'r2'; name = 'readable'; defaultBranch = 'refs/heads/main' }
        }
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*/r1/commits') { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
            [pscustomobject]@{ Content = @{ value = @(@{ committer = @{ date = '2026-11-01T00:00:00Z' } }) }; ContinuationToken = $null }
        }
        $collection = Get-Collection 'RepositoryActivity'
        $collection.Status | Should -Be 'Partial'
        $collection.UnreadProjects | Should -BeNullOrEmpty
        ($collection.Items | Where-Object name -eq 'denied')._error | Should -Match 'HTTP 403'
        ($collection.Items | Where-Object name -eq 'readable').lastCommitDate | Should -Not -BeNullOrEmpty
    }
}
