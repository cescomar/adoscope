BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'Service identities in groups with Git permissions' {
    InModuleScope adoscope {
        It 'expands privileged <Permission> groups only when not denied and reads their service members and groups' -ForEach @(
            @{ Permission = 'ForcePush'; Bit = 8 }
            @{ Permission = 'EditPolicies'; Bit = 2048 }
        ) {
            $script:grantBit = $Bit
            $script:identityQueries = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-AdoScopeListRequest {
                if ($Uri.AbsolutePath -like '*accesscontrollists*') {
                    @{ token = 'repoV2/p1'; acesDictionary = @{
                            'g;force'  = @{ descriptor = 'g;force'; allow = $script:grantBit; deny = 0 }
                            'g;denied' = @{ descriptor = 'g;denied'; allow = $script:grantBit; deny = $script:grantBit }
                            'g;read'   = @{ descriptor = 'g;read'; allow = 2; deny = 0 } } }
                    return
                }
                $q = [uri]::UnescapeDataString($Uri.Query)
                $script:identityQueries.Add($q)
                if ($q -match 'Expanded' -and $q -match 'ServiceIdentity;b1') { @{ descriptor = 'svc'; memberOf = @(@{ identityType = 'Microsoft.TeamFoundation.Identity'; identifier = 'S-1-9-deny' }) }; return }
                if ($q -match 'Expanded') {
                    # Members as observed (strings) and as documented (descriptor objects).
                    @{ descriptor = 'g;force'; isContainer = $true; members = @('Microsoft.IdentityModel.Claims.ClaimsIdentity;user@contoso.example',
                            @{ identityType = 'Microsoft.TeamFoundation.ServiceIdentity'; identifier = 'b1' }) }
                    return
                }
                if ($q -match 'ServiceIdentity;b1') { @{ descriptor = 'Microsoft.TeamFoundation.ServiceIdentity;b1'; providerDisplayName = 'p1'; customDisplayName = 'p1 Build Service (o)' }; return }
                @{ descriptor = 'g;force'; providerDisplayName = '[p]\Release Managers'; isContainer = $true }
                @{ descriptor = 'g;denied'; providerDisplayName = '[p]\Denied'; isContainer = $true }
                @{ descriptor = 'g;read'; providerDisplayName = '[p]\Readers'; isContainer = $true }
            }
            $items = @(Get-AdoGitPermission -Organization o -Auth ([pscustomobject]@{}))
            $force = $items | Where-Object descriptor -eq 'g;force'
            $force.serviceMembers.Count | Should -Be 1
            $force.serviceMembers[0].name | Should -Be 'p1 Build Service (o)'
            $force.serviceMembers[0].memberOf | Should -Be 'Microsoft.TeamFoundation.Identity;S-1-9-deny'
            ($items | Where-Object descriptor -eq 'g;read').ContainsKey('serviceMembers') | Should -BeFalse     # no SEC016 permission
            ($items | Where-Object descriptor -eq 'g;denied').ContainsKey('serviceMembers') | Should -BeFalse   # allow cancelled by its deny
            @($script:identityQueries | Where-Object { $_ -match 'Expanded' }).Count | Should -Be 2           # one group, one member
            ($items | ConvertTo-Json -Depth 6) | Should -Not -Match 'contoso'                                   # users are not kept
        }
        It 'marks only the membership as unknown, without server text, for <Case>' -ForEach @(
            @{ Case = 'a failed read'; Fail = $true; Members = $null }
            @{ Case = 'a member that is not a descriptor'; Fail = $false; Members = @(42) }
        ) {
            $script:case = @{ Fail = $Fail; Members = $Members }
            Mock Invoke-AdoScopeListRequest {
                if ($Uri.AbsolutePath -like '*accesscontrollists*') { @{ token = 'repoV2'; acesDictionary = @{ 'g;bg' = @{ descriptor = 'g;bg'; allow = 32768; deny = 0 } } }; return }
                if ([uri]::UnescapeDataString($Uri.Query) -match 'Expanded') {
                    if ($script:case.Fail) { throw [System.Net.Http.HttpRequestException]::new('SENTINEL detail', $null, [System.Net.HttpStatusCode]::Forbidden) }
                    @{ descriptor = 'g;bg'; members = $script:case.Members }; return
                }
                @{ descriptor = 'g;bg'; providerDisplayName = '[o]\Break Glass'; isContainer = $true }
            }
            $item = Get-AdoGitPermission -Organization o -Auth ([pscustomobject]@{})
            $null -eq $item.serviceMembers | Should -BeTrue
            $item.serviceMembersError | Should -Not -BeNullOrEmpty
            $item.serviceMembersError | Should -Not -Match 'SENTINEL'
            $item.ContainsKey('_error') | Should -BeFalse   # the GitPermissions collection (and SEC015) stay complete
        }
    }
}

Describe 'SEC016 grants received through a group' {
    InModuleScope adoscope {
        BeforeAll {
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC016')
            function Invoke-Sec016 { param([object[]]$Items)
                $context = @{ Collections = @{ Projects = @{ Status = 'Ok'; Items = @(@{ id = 'p1'; name = 'proj' }) }; GitPermissions = @{ Status = 'Ok'; Items = $Items } } }
                Invoke-AdoScopeCheck -Context $context -Check $check
            }
            function Get-GroupEntry { param($Members, [long]$Allow = 8, [string]$Descriptor = 'g;rm', [long]$Deny = 0)
                $e = @{ token = 'repoV2/p1'; projectId = 'p1'; repositoryId = $null; branch = $null; descriptor = $Descriptor; allow = $Allow; deny = $Deny; effectiveAllow = $Allow; effectiveDeny = $Deny
                    identity = @{ name = "[proj]\$Descriptor"; isContainer = $true } }
                if ($PSBoundParameters.ContainsKey('Members')) { $e.serviceMembers = $Members }
                $e
            }
            function Get-BuildMember { param($MemberOf = @('g;rm'), $Name = 'proj Build Service (o)', $Provider = 'p1')
                @{ descriptor = 'svc;b'; name = $Name; providerName = $Provider; memberOf = $MemberOf }
            }
        }
        It 'reports direct EditPolicies like PolicyExempt, except on branches or with a deny' {
            $own = @{ token = 'repoV2/p1'; projectId = 'p1'; branch = $null; descriptor = 'svc;b'; allow = 2048; deny = 0; effectiveAllow = 2048; effectiveDeny = 0; identity = @{ name = 'proj Build Service (o)' } }
            $r = Invoke-Sec016 @($own)
            @($r.Findings | ForEach-Object Key) | Should -Be 'svc;b|EditPolicies'
            $r.Findings.Severity | Should -Be 'High'
            $own.effectiveDeny = 2048
            (Invoke-Sec016 @($own)).Findings.Count | Should -Be 0
            $own.effectiveDeny = 0; $own.branch = 'refs/heads/main'
            (Invoke-Sec016 @($own)).Findings.Count | Should -Be 0
        }
        It 'reports EditPolicies through a group unless denied at the same scope' {
            $group = Get-GroupEntry -Allow 2048 -Members @(Get-BuildMember -MemberOf @('g;rm', 'g;deny'))
            $r = Invoke-Sec016 @($group)
            @($r.Findings | ForEach-Object Key) | Should -Be 'svc;b|g;rm|EditPolicies'
            $deny = Get-GroupEntry -Descriptor 'g;deny' -Allow 0 -Deny 2048
            $denied = Invoke-Sec016 @($group, $deny)
            $denied.Checks.Status | Should -Be 'Evaluated'
            $denied.Findings.Count | Should -Be 0
        }
        It 'keeps an EditPolicies group without saved membership Partial' {
            (Invoke-Sec016 @(Get-GroupEntry -Allow 2048)).Checks.Status | Should -Be 'Partial'
        }
        It 'reports the build service and the group to act on' {
            $r = Invoke-Sec016 @(Get-GroupEntry -Members @(Get-BuildMember))
            $r.Checks.Status | Should -Be 'Evaluated'
            $r.Findings.Resource | Should -Be '(all repositories) :: proj Build Service (o) (via [proj]\g;rm)'
            $r.Findings.Key | Should -Be 'svc;b|g;rm|ForcePush'
            $r.Findings.Detail | Should -Match 'through group'
        }
        It 'skips it when a deny reaches the build service at that scope: <Case>' -ForEach @(
            @{ Case = 'on the build service itself'; Extra = @{ descriptor = 'svc;b'; allow = 0; deny = 0; effectiveDeny = 8 }; MemberOf = @('g;rm') }
            @{ Case = 'through another group it is in'; Extra = @{ descriptor = 'g;deny'; allow = 0; deny = 8; effectiveDeny = 8; identity = @{ name = '[proj]\No push'; isContainer = $true } }; MemberOf = @('g;rm', 'g;deny') }
            @{ Case = 'through a well-known group, listed in the ACL under another descriptor'; MemberOf = @('g;rm', 'real;deny')
                Extra = @{ descriptor = 'S-1-9-wellknown'; allow = 0; deny = 8; effectiveDeny = 8; identity = @{ name = '[o]\No push'; isContainer = $true; descriptor = 'real;deny' } } }
        ) {
            $Extra.token = 'repoV2/p1'; $Extra.projectId = 'p1'; $Extra.branch = $null; $Extra.effectiveAllow = 0
            (Invoke-Sec016 @((Get-GroupEntry -Members @(Get-BuildMember -MemberOf $MemberOf)), $Extra)).Findings.Count | Should -Be 0
        }
        It 'reports a direct grant once, not again through the group' {
            $own = @{ token = 'repoV2/p1'; projectId = 'p1'; branch = $null; descriptor = 'svc;b'; allow = 8; deny = 0; effectiveAllow = 8; effectiveDeny = 0; identity = @{ name = 'proj Build Service (o)' } }
            (Invoke-Sec016 @((Get-GroupEntry -Members @(Get-BuildMember)), $own)).Findings.Key | Should -Be 'svc;b|ForcePush'
        }
        It 'is Partial, never clean, when it cannot tell: <Case>' -ForEach @(
            @{ Case = 'context collected before members were'; Omit = $true; Members = $null }
            @{ Case = 'members unreadable'; Omit = $false; Members = $null }
            @{ Case = 'unnamed service member'; Omit = $false; Members = @(@{ descriptor = 'svc;x'; name = $null; providerName = $null; memberOf = @() }) }
            @{ Case = 'service member known only by a GUID'; Omit = $false; Members = @(@{ descriptor = 'svc;x'; name = '875a82c7-875c-4866-8d69-e23b899cc5a9'; providerName = '875a82c7-875c-4866-8d69-e23b899cc5a9'; memberOf = @() }) }
            @{ Case = 'build service whose groups could not be read'; Omit = $false; Members = @(@{ descriptor = 'svc;b'; name = 'proj Build Service (o)'; providerName = 'p1'; memberOf = $null }) }
            @{ Case = 'renamed service member with a GUID provider name'; Omit = $false; Members = @(@{ descriptor = 'svc;x'; name = 'Release Bot'; providerName = '875a82c7-875c-4866-8d69-e23b899cc5a9'; memberOf = @() }) }
        ) {
            $entry = if ($Omit) { Get-GroupEntry } else { Get-GroupEntry -Members $Members }
            $r = Invoke-Sec016 @($entry)
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
        }
        It 'is Partial when a deny inherited from a parent scope may cancel the group grant' {
            $parentDeny = @{ token = 'repoV2'; projectId = $null; branch = $null; descriptor = 'g;deny'; allow = 0; deny = 8; effectiveAllow = 0; effectiveDeny = 8; identity = @{ name = '[o]\No push'; isContainer = $true } }
            $r = Invoke-Sec016 @((Get-GroupEntry -Members @(Get-BuildMember -MemberOf @('g;rm', 'g;deny'))), $parentDeny)
            $r.Checks.Status | Should -Be 'Partial'; $r.Findings.Count | Should -Be 0
        }
        It 'is Partial for a direct grant to a service identity with a GUID name and no build service name: <Name>' -ForEach @(
            @{ Name = '875a82c7-875c-4866-8d69-e23b899cc5a9' }
            @{ Name = 'Release Bot' }
        ) {
            $svc = @{ token = 'repoV2/p1'; projectId = 'p1'; branch = $null; descriptor = 'Microsoft.TeamFoundation.ServiceIdentity;x'; allow = 8; deny = 0; effectiveAllow = 8; effectiveDeny = 0
                identity = @{ name = $Name; providerName = '875a82c7-875c-4866-8d69-e23b899cc5a9' } }
            (Invoke-Sec016 @($svc)).Checks.Status | Should -Be 'Partial'
        }
        It 'ignores named service identities that are not build services, and groups without such members' {
            (Invoke-Sec016 @(Get-GroupEntry -Members @(@{ descriptor = 'svc;pool'; name = 'Agent Pool Service (3)'; providerName = 'x'; memberOf = @() }))).Checks.Status | Should -Be 'Evaluated'
            (Invoke-Sec016 @(Get-GroupEntry -Members @())).Findings.Count | Should -Be 0
        }
    }
}
