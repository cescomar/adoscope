BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'BranchRefs collection' {
    InModuleScope adoscope {
        It 'keeps paged head names only and isolates an unread repository' {
            Mock Get-AdoRepository {
                @{ id = 'a'; name = 'active'; defaultBranch = 'refs/heads/main' }
                @{ id = 'b'; name = 'forbidden' }
                @{ id = 'c'; name = 'archived'; isDisabled = $true }
                @{ id = 'd'; name = 'empty' }
            }
            Mock Invoke-AdoScopeRequest {
                if ($Uri.AbsolutePath -like '*/b/refs') { throw 'HTTP 403' }
                if ($Uri.AbsolutePath -like '*/d/refs') { return [pscustomobject]@{ Content = @{ value = @() }; ContinuationToken = $null } }
                if ($Uri.AbsolutePath -notlike '*/a/refs' -or [uri]::UnescapeDataString($Uri.Query) -notmatch 'filter=heads/') { throw 'Unexpected refs query' }
                if ($Uri.Query -match 'continuationToken=') { return [pscustomobject]@{ Content = @{ value = @(@{ name = 'refs/heads/release/v1' }) }; ContinuationToken = $null } }
                [pscustomobject]@{ Content = @{ value = @(@{ name = 'refs/heads/main'; creator = 'private metadata'; objectId = 'private oid' }) }; ContinuationToken = 'next' }
            }
            $items = @(Get-AdoBranchRef -Project @{ id = 'p'; name = 'Project' } -Organization org -Auth ([pscustomobject]@{}))
            $items.Count | Should -Be 3
            $items[0].refs | Should -Be 'refs/heads/main', 'refs/heads/release/v1'
            ($items | ConvertTo-Json -Depth 6) | Should -Not -Match 'private metadata|private oid'
            $items[1]._error | Should -Match '403'; $items[1].refs | Should -BeNullOrEmpty
            $items[2].ContainsKey('_error') | Should -BeFalse; $items[2].refs.Count | Should -Be 0
        }
        It 'discards a repository inventory if a later page has a malformed ref' {
            Mock Get-AdoRepository { @{ id = 'r'; name = 'repo' } }
            Mock Invoke-AdoScopeRequest {
                if ($Uri.Query -match 'continuationToken=') { return [pscustomobject]@{ Content = @{ value = @(@{ objectId = 'no name' }) }; ContinuationToken = $null } }
                [pscustomobject]@{ Content = @{ value = @(@{ name = 'refs/heads/main' }) }; ContinuationToken = 'page2' }
            }
            $item = Get-AdoBranchRef -Project @{ id = 'p'; name = 'Project' } -Organization org -Auth ([pscustomobject]@{})
            $item.refs | Should -BeNullOrEmpty; $item._error | Should -Not -BeNullOrEmpty
        }
        It 'never reads a count-less null ref list as an empty inventory' {
            Mock Get-AdoRepository { @{ id = 'r'; name = 'repo' } }
            Mock Invoke-AdoScopeRequest { [pscustomobject]@{ Content = @{ value = $null }; ContinuationToken = $null } }
            $item = Get-AdoBranchRef -Project @{ id = 'p'; name = 'Project' } -Organization org -Auth ([pscustomobject]@{})
            $item.refs | Should -BeNullOrEmpty; $item._error | Should -Match 'invalid list'
        }
        It 'fails the inventory when the repository list has a null placeholder' {
            Mock Invoke-AdoScopeRequest { [pscustomobject]@{ Content = @{ count = 2; value = @(@{ id = 'r'; name = 'repo' }, $null) }; ContinuationToken = $null } }
            { @(Get-AdoBranchRef -Project @{ id = 'p'; name = 'Project' } -Organization org -Auth ([pscustomobject]@{})) } | Should -Throw '*invalid list*'
        }
    }
}
