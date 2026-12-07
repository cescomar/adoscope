BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'SEC018 pull requests completed with a bypass' {
    InModuleScope adoscope {
        BeforeAll {
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC018')
            function Invoke-Bypass { param([object[]]$Items, [hashtable]$Options = @{})
                $context = @{ CollectedAt = '2026-06-01T00:00:00Z'; Collections = @{ PullRequests = @{ Status = 'Ok'; Items = $Items } } }
                Invoke-AdoScopeCheck -Context $context -Check $check -Parameters @{ SEC018 = $Options }
            }
            function Get-PrFixture { param([hashtable]$Override = @{})
                $pr = @{ id = 7; repository = @{ id = 'r'; name = 'repo' }; targetRefName = 'refs/heads/main'; closedDate = '2026-05-30T00:00:00Z'
                    bypassPolicy = $true; hasBypassReason = $false; _project = @{ id = 'p'; name = 'proj' } }
                foreach ($k in $Override.Keys) { $pr[$k] = $Override[$k] }
                $pr
            }
        }
        It 'reports a bypass in the window, says whether a reason was recorded, and keys it by repository and id' {
            $r = Invoke-Bypass @((Get-PrFixture), (Get-PrFixture @{ id = 8; hasBypassReason = $true }))
            $r.Checks.Status | Should -Be 'Evaluated'
            $r.Findings.ResourceId | Should -Be 'r/7', 'r/8'
            $r.Findings[0].Detail | Should -Match 'no reason was recorded'
            $r.Findings[1].Detail | Should -Match 'a reason was recorded'
        }
        It 'honours the window, at the boundary and with a longer configured window' {
            $old = Get-PrFixture @{ closedDate = '2026-04-20T00:00:00Z' }
            (Invoke-Bypass @($old)).Findings.Count | Should -Be 0
            (Invoke-Bypass @($old) @{ days = 60 }).Findings.Count | Should -Be 1
            (Invoke-Bypass @(Get-PrFixture @{ closedDate = '2026-05-02T00:00:00Z' })).Findings.Count | Should -Be 1   # exactly 30 days
            (Invoke-Bypass @(Get-PrFixture @{ closedDate = '2026-06-01T00:00:00Z' })).Findings.Count | Should -Be 1   # at collection time
            (Invoke-Bypass @(Get-PrFixture @{ closedDate = '2026-06-01T03:00:00Z' })).Findings.Count | Should -Be 0   # after the snapshot
        }
        It 'keeps a confirmed bypass whose reason evidence is unknown' {
            (Invoke-Bypass @(Get-PrFixture @{ hasBypassReason = 'yes' })).Findings.Detail | Should -Match 'reason was recorded is unknown'
        }
        It 'never reads incomplete evidence as no bypass: <Case>' -ForEach @(
            @{ Case = 'unreadable detail'; Override = @{ bypassPolicy = $null; _error = 'HTTP 403' } }
            @{ Case = 'malformed flag'; Override = @{ bypassPolicy = 'true' } }
            @{ Case = 'missing flag'; Override = @{ bypassPolicy = $null } }
            @{ Case = 'no closing date'; Override = @{ closedDate = $null } }
            @{ Case = 'no pull request id'; Override = @{ id = $null } }
            @{ Case = 'no repository id'; Override = @{ repository = @{ name = 'repo' } } }
        ) {
            $r = Invoke-Bypass @(Get-PrFixture $Override)
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
        }
        It 'rejects a window longer than the collected 90 days' {
            { Assert-AdoScopeParameterValue -Check $check[0] -Override @{ days = 91 } -Where 'Config' } | Should -Throw '*at most 90*'
        }
    }
}

Describe 'Get-AdoPullRequest' {
    InModuleScope adoscope {
        It 'pages with skip until empty, keeps bypass evidence only and reads the options of a pull request listed without them' {
            $script:prRequests = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-AdoScopeRequest {
                $script:prRequests.Add("$($Uri.AbsolutePath)?$([uri]::UnescapeDataString($Uri.Query))")
                # Shape observed live for a bypass with a reason: bypassReason kept, no bypassPolicy.
                if ($Uri.AbsolutePath -like '*/pullrequests/2') {
                    return [pscustomobject]@{ Content = @{ pullRequestId = 2; completionOptions = @{ bypassReason = 'hotfix'; mergeStrategy = 'noFastForward' } } }
                }
                # Malformed values must not be copied into the context.
                if ($Uri.AbsolutePath -like '*/pullrequests/3') { return [pscustomobject]@{ Content = @{ pullRequestId = 3; completionOptions = @{ bypassPolicy = 'SENTINEL-flag'; bypassReason = @{ x = 'SENTINEL-reason' } } } } }
                $items = @(if ($Uri.Query -match '\$skip=0') {
                    @(@{ pullRequestId = 1; title = 'secret title'; createdBy = @{ uniqueName = 'a@b' }; repository = @{ id = 'r'; name = 'repo' }; targetRefName = 'refs/heads/main'
                            closedDate = '2026-05-30T00:00:00Z'; completionOptions = @{ deleteSourceBranch = $true } },
                        @{ pullRequestId = 2; repository = @{ id = 'r'; name = 'repo' }; closedDate = '2026-05-30T00:00:00Z' })
                }
                elseif ($Uri.Query -match '\$skip=2') { @(@{ pullRequestId = 3; repository = @{ id = 'r'; name = 'repo' }; closedDate = '2026-05-30T00:00:00Z' }) }
                else { @() })
                [pscustomobject]@{ Content = @{ value = $items }; ContinuationToken = $null }
            }
            $items = @(Get-AdoPullRequest -Organization o -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'proj' })
            $items.Count | Should -Be 3
            ($items | ConvertTo-Json -Depth 5) | Should -Not -Match 'secret title|a@b|hotfix|SENTINEL'
            $items[0].bypassPolicy | Should -BeFalse            # normal completion (observed): options without flag or reason
            @($script:prRequests | Where-Object { $_ -like '*/pullrequests/1?*' }).Count | Should -Be 0   # no extra read for it
            $items[1].bypassPolicy | Should -BeTrue; $items[1].hasBypassReason | Should -BeTrue
            $null -eq $items[2].bypassPolicy | Should -BeTrue   # malformed on the full object: unknown
            $null -eq $items[2].hasBypassReason | Should -BeTrue
            $script:prRequests[0] | Should -Match 'searchCriteria.status=completed'
            $script:prRequests[0] | Should -Match 'searchCriteria.queryTimeRangeType=closed'
            $script:prRequests[0] | Should -Match 'searchCriteria.maxTime='
            @($script:prRequests | Where-Object { $_ -match '\$skip=3' }).Count | Should -Be 1   # read until an empty page
        }
        It 'reads the observed completion options: <Case>' -ForEach @(
            @{ Case = 'bypass without reason'; Options = @{ bypassPolicy = $true; mergeStrategy = 'noFastForward' }; Bypass = $true; Reason = $false }
            @{ Case = 'bypass with reason, flag dropped'; Options = @{ bypassReason = 'emergency' }; Bypass = $true; Reason = $true }
            @{ Case = 'normal completion'; Options = @{ deleteSourceBranch = $true }; Bypass = $false; Reason = $false }
            @{ Case = 'explicit false'; Options = @{ bypassPolicy = $false }; Bypass = $false; Reason = $false }
            @{ Case = 'malformed flag'; Options = @{ bypassPolicy = 'yes' }; Bypass = $null; Reason = $false }
            @{ Case = 'malformed reason'; Options = @{ bypassReason = @{ x = 1 } }; Bypass = $null; Reason = $null }
            @{ Case = 'malformed reason, flag set'; Options = @{ bypassPolicy = $true; bypassReason = 7 }; Bypass = $true; Reason = $null }
            @{ Case = 'explicit null flag'; Options = @{ bypassPolicy = $null }; Bypass = $null; Reason = $false }
            @{ Case = 'explicit null reason'; Options = @{ bypassReason = $null }; Bypass = $null; Reason = $null }
            @{ Case = 'malformed flag, valid reason'; Options = @{ bypassPolicy = 'yes'; bypassReason = 'emergency' }; Bypass = $true; Reason = $true }
            @{ Case = 'string "true" flag without reason'; Options = @{ bypassPolicy = 'true' }; Bypass = $null; Reason = $false }
            @{ Case = 'numeric flag without reason'; Options = @{ bypassPolicy = 1 }; Bypass = $null; Reason = $false }
        ) {
            $pr = @{ pullRequestId = 4; repository = @{ id = 'r' }; completionOptions = $Options }
            $item = ConvertTo-AdoScopePullRequest -PullRequest $pr -Organization o -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'proj' }
            $item.bypassPolicy | Should -Be $Bypass
            $item.hasBypassReason | Should -Be $Reason
        }
        It 'keeps no server text for an unreadable or empty pull request, and fails on a repeated page' {
            Mock Invoke-AdoScopeRequest {
                if ($Uri.AbsolutePath -like '*/pullrequests/2') { throw [System.Net.Http.HttpRequestException]::new('SENTINEL user@contoso.example denied', $null, [System.Net.HttpStatusCode]::Forbidden) }
                if ($Uri.AbsolutePath -like '*/pullrequests/5') { return [pscustomobject]@{ Content = @{ pullRequestId = 5 } } }
                $items = @(if ($Uri.Query -match '\$skip=0') { @(@{ pullRequestId = 2; repository = @{ id = 'r' }; closedDate = '2026-05-30T00:00:00Z' }, @{ pullRequestId = 5; repository = @{ id = 'r' } }) } else { @() })
                [pscustomobject]@{ Content = @{ value = $items }; ContinuationToken = $null }
            }
            $denied, $empty = @(Get-AdoPullRequest -Organization o -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'proj' })
            $denied._error | Should -Match 'HTTP 403'; $denied._error | Should -Not -Match 'SENTINEL|contoso'
            $null -eq $denied.bypassPolicy | Should -BeTrue
            $null -eq $empty.bypassPolicy | Should -BeTrue      # full object without options: unknown, not "no bypass"
            Mock Invoke-AdoScopeRequest { [pscustomobject]@{ Content = @{ value = @(@{ pullRequestId = 1; repository = @{ id = 'r' }; completionOptions = @{} }) }; ContinuationToken = $null } }
            { @(Get-AdoPullRequest -Organization o -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'proj' }) } | Should -Throw '*two pages*'
        }
        It 'anchors the window on the context snapshot, so a project collected later still covers it' {
            $script:prRequests = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-AdoScopeRequest {
                $script:prRequests.Add([uri]::UnescapeDataString($Uri.Query))
                [pscustomobject]@{ Content = @{ value = @() }; ContinuationToken = $null }
            }
            $snapshot = [datetime]::UtcNow.AddHours(-30)
            $null = Get-AdoScopeProjectData -Organization o -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'proj' } -Collection 'PullRequests' -CollectedAt $snapshot
            $min = [datetime]::Parse(($script:prRequests[0] -replace '^.*searchCriteria.minTime=([^&]+).*$', '$1'), [cultureinfo]::InvariantCulture).ToUniversalTime()
            $min | Should -BeLessThan $snapshot.AddDays(-90)
            $script:CollectionTime | Should -BeNullOrEmpty   # cleared after the project
        }
        It 'keeps no server text or malformed values anywhere in the collected context' {
            Mock Get-AdoProject { @{ id = 'p1'; name = 'denied' }, @{ id = 'p2'; name = 'odd' } }
            Mock Invoke-AdoScopeRequest {
                if ($Uri.AbsolutePath -like '/o/p1/*') { throw [System.Net.Http.HttpRequestException]::new('SENTINEL-list user@contoso.example', $null, [System.Net.HttpStatusCode]::Forbidden) }
                $items = @(if ($Uri.Query -match '\$skip=0') { @(@{ pullRequestId = 9; repository = @{ id = 'r'; name = 'repo' }; closedDate = 'SENTINEL-date'; completionOptions = @{ bypassPolicy = $true } }) })
                [pscustomobject]@{ Content = @{ value = $items }; ContinuationToken = $null }
            }
            $context = Get-AdoScopeContext -Organization o -Auth ([pscustomobject]@{}) -Collection 'PullRequests' -WarningAction SilentlyContinue
            ($context | ConvertTo-Json -Depth 10) | Should -Not -Match 'SENTINEL|contoso'
            $context.Collections.PullRequests.Error | Should -Match 'HTTP 403'
            $null -eq $context.Collections.PullRequests.Items[0].closedDate | Should -BeTrue
        }
    }
}
