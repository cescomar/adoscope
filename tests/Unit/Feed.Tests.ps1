BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:feedChecks = InModuleScope adoscope -Parameters @{ Path = (Join-Path $PSScriptRoot '../../src/Checks/Security') } {
        param($Path)
        Import-AdoScopeCheck -Path $Path | Where-Object Id -in 'SEC021', 'SEC022'
    }

    function Invoke-FeedCheck {
        param([string]$Id, [object[]]$Feeds)
        InModuleScope adoscope -Parameters @{ Check = ($script:feedChecks | Where-Object Id -eq $Id); Feeds = $Feeds } {
            param($Check, $Feeds)
            $context = @{ CollectedAt = '2026-12-07T00:00:00Z'; Collections = @{
                    Projects        = @{ Status = 'Ok'; Items = @(@{ id = 'p1'; name = 'p' }) }
                    Feeds           = @{ Status = 'Ok'; Items = $Feeds }
                    FeedPermissions = @{ Status = 'Ok'; Items = $Feeds } } }
            Invoke-AdoScopeCheck -Check $Check -Context $context
        }
    }
}

Describe 'Get-AdoFeed and Get-AdoFeedPermission' {
    It 'lists feeds on the feeds host, reads project feed permissions under the project, keeps no package data' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            $Uri.Host | Should -Be 'feeds.dev.azure.com'
            switch -Wildcard ($Uri.AbsolutePath) {
                '/o/_apis/packaging/feeds' {
                    @{ id = 'f1'; name = 'lab-feed'; isEnabled = $true; upstreamEnabled = $true; url = 'https://feeds.dev.azure.com/o/x'
                        project = @{ id = 'p1'; name = 'p'; visibility = 'Private' }
                        upstreamSources = @(@{ id = 'u1'; name = 'npmjs'; protocol = 'npm'; location = 'https://registry.npmjs.org/'; displayLocation = 'x'; upstreamSourceType = 'public'; status = 'ok' }) }
                    @{ id = 'f0'; name = 'org-feed' }
                }
                '/o/p1/_apis/packaging/feeds/f1/permissions' {
                    $Uri.Query | Should -Match 'includeIds=true'
                    @{ role = 'contributor'; displayName = '[p]\Contributors'; isInheritedRole = $false; identityDescriptor = 'Microsoft.TeamFoundation.Identity;S-1' }
                }
                '/o/_apis/packaging/feeds/f0/permissions' { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
                default { throw "unexpected $($Uri.AbsolutePath)" }
            }
        }
        $feeds = @(InModuleScope adoscope { Get-AdoFeedPermission -Organization 'o' -Auth ([pscustomobject]@{}) })
        $feeds[0]._project.name | Should -Be 'p'
        @($feeds[0].Keys | Sort-Object) | Should -Be '_permissions', '_project', 'id', 'isEnabled', 'name', 'upstreamEnabled', 'upstreamSources'
        @($feeds[0].upstreamSources[0].Keys | Sort-Object) | Should -Be 'location', 'name', 'protocol', 'status', 'upstreamSourceType'
        @($feeds[0]._permissions).Count | Should -Be 1
        $feeds[0]._permissions[0].displayName | Should -Be '[p]\Contributors'
        $feeds[1].ContainsKey('_project') | Should -BeFalse
        $feeds[1]._permissions | Should -BeNullOrEmpty
        $feeds[1]._error | Should -Match 'feed permissions of .org-feed.: HTTP 403'
        # The feed list alone never calls the permissions API (a 403 there must not weaken SEC021).
        @(InModuleScope adoscope { Get-AdoFeed -Organization 'o' -Auth ([pscustomobject]@{}) }).ForEach({ $_.ContainsKey('_permissions') }) | Should -Be $false, $false
    }
}

Describe 'SEC021 feed upstream sources' {
    It 'reports a public mirror, keeps unknown source types uncertain and skips feeds outside the scope' {
        $feed = @{ id = 'f1'; name = 'lab-feed'; _project = @{ id = 'p1'; name = 'p' }; upstreamSources = @(
                @{ name = 'yarnpkg'; protocol = 'npm'; location = 'https://registry.yarnpkg.com/'; upstreamSourceType = 'public' }
                @{ name = 'odd'; protocol = 'npm'; location = 'https://x.example/'; upstreamSourceType = 'custom' }) }
        $outside = @{ id = 'f9'; name = 'elsewhere'; _project = @{ id = 'p9'; name = 'q' }; upstreamSources = @(
                @{ name = 'mirror'; protocol = 'npm'; location = 'https://npm.mirror.example/'; upstreamSourceType = 'public' }) }
        $r = Invoke-FeedCheck -Id SEC021 -Feeds @($feed, $outside)
        $r.Checks.Status | Should -Be 'Partial'
        $r.Findings.Key | Should -Be 'yarnpkg'
        $r.Findings.Project | Should -Be 'p'
        $r.Findings.ResourceId | Should -Be 'feed/f1'
    }
}

Describe 'SEC022 feed permissions' {
    It 'reports broad publishers and build owners, not build publishers, and a nameless publisher as uncertain' {
        $feed = @{ id = 'f1'; name = 'org-feed'; _permissions = @(
                @{ role = 'contributor'; displayName = '[o]\Project Collection Valid Users'; isInheritedRole = $true }
                @{ role = 'collaborator'; displayName = '[o]\Contributors' }
                @{ role = 'contributor'; displayName = 'p Build Service (o)' }
                @{ role = 'administrator'; displayName = 'Project Collection Build Service (o)' }
                @{ role = 'administrator'; displayName = $null }) }
        $r = Invoke-FeedCheck -Id SEC022 -Feeds @($feed)
        $r.Checks.Status | Should -Be 'Partial'
        @($r.Findings.Key | Sort-Object) | Should -Be '[o]\Project Collection Valid Users', 'Project Collection Build Service (o)'
        ($r.Findings | Where-Object Key -eq '[o]\Project Collection Valid Users').Detail | Should -Match 'Feed Publisher \(Contributor\).*\(inherited\)'
    }
}
