BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    # Every built-in check against one synthetic org with compliant, non-compliant and
    # incomplete resources; also proves the catalog loads.
    $script:result = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
        param($Root)
        $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
        Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks')) -Context $context
    }
}

Describe 'Built-in checks' {
    It '<Id> flags exactly the non-compliant resources' -ForEach @(
        @{ Id = 'SEC001'; Expected = @('api-generic', 'web-azure-secret'); Status = 'Partial' }   # api-minimal: no permission summary, unknown
        @{ Id = 'SEC002'; Expected = @('web-azure-legacy', 'web-azure-secret') }   # shared connection reported once
        @{ Id = 'SEC003'; Expected = @('api-gw', 'api-svc', 'web-lib') }           # not blocking / self-approval / other project's policy
        @{ Id = 'SEC004'; Expected = @('data') }
        @{ Id = 'SEC005'; Expected = @('Pipeline settings', 'Pipeline settings', 'Pipeline settings') }   # one per disabled setting: api x2, web x1
        @{ Id = 'SEC006'; Expected = @('api-never-old'); Status = 'Partial' }   # web-ci lacks fork protection evidence; ops-pr lacks settings
        @{ Id = 'SEC007'; Expected = @('web-azure-cert') }
        @{ Id = 'SEC008'; Expected = @('api-kv', 'web-secrets') }                 # open group without secrets is fine
        @{ Id = 'SEC009'; Expected = @('api-config', 'api-config') }               # one finding per exposed variable
        @{ Id = 'SEC010'; Expected = @('signing.pfx'); Status = 'Partial' }   # minimal.key: no permission summary, unknown
        @{ Id = 'SEC011'; Expected = @('api-never-new', 'web-ci') }              # secret NugetKey and plain BuildConfig not flagged
        @{ Id = 'SEC012'; Expected = @('web-release', 'web-release') }           # definition and stage variables; secret and TokenUrl skipped
        @{ Id = 'SEC013'; Expected = @('Api Proxy', 'Auto Merge', 'Extension Admin') }   # extension_manage and user_impersonation count; read-only, data-store, disabled, built-in and trusted skipped
        @{ Id = 'SEC014'; Expected = @('api-generic', 'web-azure-cert', 'web-azure-legacy') }   # exactly 90 days counts; used 10 days ago and no usage data skipped
        # Organization scope kept; denied, other-project and plain Contribute entries skipped; unresolved principal kept by descriptor.
        @{ Id = 'SEC015'; Expected = @('(all projects) :: [contoso-sample]\Break Glass', 'api-svc :: Alice Example', 'web-lib :: Microsoft.TeamFoundation.Identity;S-1-9-1-unknown') }
        @{ Id = 'PIP001'; Expected = @('live', 'production') }                  # disabled check does not count; unreadable checks (prod-unreadable) are not "missing"
        @{ Id = 'PIP002'; Expected = @('live', 'prod-eu', 'production') }
        @{ Id = 'PIP003'; Expected = @('web-classic') }
        @{ Id = 'PIP004'; Expected = @('web-release/Production') }               # Dev is not production; live has gates; unreadable definition skipped
        @{ Id = 'PIP005'; Expected = @('api-release/prod-eu', 'api-release/prod-us') }   # prod-eu: creator approves; prod-us: skip if previous approved (own key)
        @{ Id = 'AGT002'; Expected = @('shared-linux/linux-01', 'shared-linux/linux-02') }   # v3 and v4 below 5.0.0; v5 ok; hosted and elastic skipped
        @{ Id = 'AGT003'; Expected = @('shared-linux/linux-02') }
        @{ Id = 'HYG001'; Expected = @('api-never-old', 'web-stale') }
        @{ Id = 'HYG002'; Expected = @('web-lib') }
        @{ Id = 'CST001'; Expected = @('bob@contoso.example', 'carol@contoso.example') }   # msdn and stakeholder skipped
        @{ Id = 'REL001'; Expected = @('web-ci') }
        @{ Id = 'IAM001'; Expected = @('[contoso-sample]\Project Collection Administrators') }   # 6 > 5, nested member counted
        @{ Id = 'IAM002'; Expected = @('bob@contoso.example', 'carol@contoso.example') }        # service principal out of scope; active admins skipped
        @{ Id = 'IAM003'; Expected = @('dan@partner.example') }                                 # one finding across two groups
        @{ Id = 'IAM004'; Expected = @('[api]\Project Administrators') }
        @{ Id = 'IAM005'; Expected = @('contoso-sample') }
        @{ Id = 'IAM006'; Expected = @('alice@contoso.example/deploy-script') }  # expired, revoked and unreadable tokens skipped
        @{ Id = 'IAM007'; Expected = @('alice@contoso.example/code-read') }      # 365 days; deploy-script is 60
        @{ Id = 'IAM008'; Expected = @('alice@contoso.example/code-read') }
        @{ Id = 'AGT004'; Expected = @('deploy', 'prod-agents', 'prod-scaleset'); Status = 'Partial' }   # pool or queue name; scale set at 0 counts; restricted, empty, unreadable and non-production skipped
        @{ Id = 'PIP006'; Expected = @('live', 'production'); Status = 'Partial' }      # restricted, non-production, unreadable and missing (prod-legacy) skipped
        @{ Id = 'PIP008'; Expected = @('deploy', 'production'); Status = 'Partial' }   # independent approval, including pool-name scope; incomplete approval settings stay unknown
        @{ Id = 'SEC018'; Expected = @('api-svc!102', 'web-app!101') }   # with and without reason; outside the 30-day window and not bypassed skipped
        # Open connection used by the run that deployed to production; staging is not production; api-generic's run
        # deployed nowhere; prod-eu's record has the same run id in another project, where the connection is not open.
        @{ Id = 'SEC019'; Expected = @('web-azure-secret -> production'); Status = 'Partial' }   # api-minimal: as SEC001
        # web-ci deployed to production: BuildConfig only (the others are not settable); web-stale's settable variable is
        # not reported (it deployed to staging only); api-never-new deployed to prod-eu but its variable predates the setting.
        @{ Id = 'PIP009'; Expected = @('web-ci'); Status = 'Partial' }
        @{ Id = 'SEC020'; Expected = @('Audit stream 2 (AzureMonitorLogs)') }   # Splunk delivers, so "no stream" is not reported; deleted stream ignored
        # Official, internal and disabled upstreams allowed; upstreams off (api-feed), disabled feed (data-feed) and
        # other project's feed skipped. Unreadable feed permissions (FeedPermissions Partial) do not weaken it.
        @{ Id = 'SEC021'; Expected = @('web-feed') }
        # [web]\Contributors publishes; api build service owns api-feed; build service as publisher and readers are fine.
        @{ Id = 'SEC022'; Expected = @('api-feed', 'web-feed'); Status = 'Partial' }
        # Phase 2 (0.12.0). The minimal items (no scheme, no contributions, no hosting) make each Partial.
        @{ Id = 'SEC023'; Expected = @('api-allpipelines-false', 'api-generic'); Status = 'Partial' }   # azurerm is SEC002/SEC007's
        @{ Id = 'SEC024'; Expected = @('Auto Merge'); Status = 'Partial' }   # built-in and disabled decorators skipped
        @{ Id = 'AGT006'; Expected = @('shared-linux'); Status = 'Partial' }   # hosted and elastic skipped
        @{ Id = 'AGT007'; Expected = @('shared-linux'); Status = 'Partial' }
        @{ Id = 'IAM010'; Expected = @('[contoso-sample]\Project Collection Administrators') }   # build service through a nested group; agent pool service ignored
    ) {
        ($result.Checks | Where-Object CheckId -eq $Id).Status | Should -Be ($Status ?? 'Evaluated')
        (@($result.Findings | Where-Object CheckId -eq $Id | ForEach-Object Resource | Sort-Object) -join ', ') | Should -Be ($Expected -join ', ')
    }

    It 'SEC005 reports each disabled setting, and only in the projects that have it off' {
        $f = @($result.Findings | Where-Object CheckId -eq 'SEC005' | Sort-Object Project, Key)
        ($f | ForEach-Object { "$($_.Project):$($_.Key)" }) | Should -Be 'api:enforceJobAuthScope', 'api:enforceSettableVar', 'web:enforceJobAuthScopeForReleases'
        $f[0].Detail | Should -Be "Setting 'enforceJobAuthScope' is disabled."
    }

    It 'SEC016 reports direct and group grants to build identities and is Partial when a principal has no name' {
        # ForcePush and ManagePermissions on the project, one finding each, recognized by the provider name under a custom
        # display name; the branch-scope grant (creator default) is skipped; the nameless principal could be a build service.
        # Through [data]\Release Managers: the data build service is reported, the collection build service is denied there,
        # the agent pool service is not a build service.
        $check = $result.Checks | Where-Object CheckId -eq 'SEC016'
        $check.Status | Should -Be 'Partial'
        $check.Message | Should -Match 'could not be read'
        @($result.Findings | Where-Object CheckId -eq 'SEC016' | ForEach-Object { "$($_.Resource) $($_.Key -replace '^.*\|')" } | Sort-Object) |
            Should -Be '(all repositories) :: data Build Service (contoso-sample) (via [data]\Release Managers) ForcePush', '(all repositories) :: Release Bot ForcePush', '(all repositories) :: Release Bot ManagePermissions'
    }

    It 'one finding per exposed variable: <Id> <Key>' -ForEach @(
        @{ Id = 'SEC009'; Key = 'ApiToken'; Detail = "Variable 'ApiToken' is not marked secret (name suggests a credential)." }
        @{ Id = 'SEC009'; Key = 'Endpoint'; Detail = "Variable 'Endpoint' is not marked secret (value matches a credential format)." }
        @{ Id = 'SEC012'; Key = 'DeployPassword'; Detail = "Variable 'DeployPassword' is not marked secret (name suggests a credential)." }
    ) {
        ($result.Findings | Where-Object { $_.CheckId -eq $Id -and $_.Key -eq $Key }).Detail | Should -Be $Detail
    }

    It 'a credential recognized by name alone is reported at nameOnlySeverity, a credential-shaped value at the check severity: <Id> <Key>' -ForEach @(
        @{ Id = 'SEC009'; Key = 'ApiToken'; Severity = 'High' }
        @{ Id = 'SEC009'; Key = 'Endpoint'; Severity = 'Critical' }
        @{ Id = 'SEC012'; Key = 'DeployPassword'; Severity = 'High' }
    ) {
        ($result.Findings | Where-Object { $_.CheckId -eq $Id -and $_.Key -eq $Key }).Severity | Should -Be $Severity
    }

    It 'nameOnlySeverity follows the config, never rises above the check severity, and rejects a misspelled severity' {
        $r = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
            $check = Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'SEC009'
            { Assert-AdoScopeParameterValue -Check $check -Override @{ nameOnlySeverity = 'high' } -Where 'Config' } | Should -Throw '*nameOnlySeverity must be one of*'
            $medium = (Invoke-AdoScopeCheck -Check $check -Context $context -Parameters @{ SEC009 = @{ nameOnlySeverity = 'Medium' } }).Findings
            $check.Severity = 'Low'   # Checks.Severity.SEC009 = 'Low' in a config
            $low = (Invoke-AdoScopeCheck -Check $check -Context $context).Findings
            [pscustomobject]@{ Medium = $medium; Low = $low }
        }
        ($r.Medium | Where-Object Key -eq 'ApiToken').Severity | Should -Be 'Medium'
        ($r.Medium | Where-Object Key -eq 'Endpoint').Severity | Should -Be 'Critical'
        @($r.Low.Severity | Sort-Object -Unique) | Should -Be 'Low'
    }

    It 'PIP006 treats an environment without permissions data as unknown, not restricted' {
        ($result.Checks | Where-Object CheckId -eq 'PIP006').Message | Should -Match "environment 'prod-legacy' are missing"
    }

    It 'SEC001 names the other projects a shared connection serves' {
        ($result.Findings | Where-Object { $_.CheckId -eq 'SEC001' -and $_.Resource -eq 'web-azure-secret' }).Detail |
            Should -Be "Service connection 'web-azure-secret' (type azurerm) is open to every pipeline in the project. It is also shared with project(s): api."
    }

    It 'SEC003 does not report repositories of a project whose policies could not be read (<Case>)' -ForEach @(
        @{ Case = 'UnreadProjects recorded'; Recorded = $true }
        @{ Case = 'context saved before UnreadProjects'; Recorded = $false }
    ) {
        $r = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..'); Recorded = $Recorded } {
            param($Root, $Recorded)
            $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
            $policies = $context.Collections.Policies
            $policies.Status = 'Partial'
            if ($Recorded) { $policies.UnreadProjects = @('api') }
            $policies.Items = @($policies.Items | Where-Object { $_['_project']?['name'] -ne 'api' })
            Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'SEC003') -Context $context
        }
        $r.Checks[0].Status | Should -Be 'Partial'
        @($r.Findings.Resource) | Should -Be 'web-lib'   # api-gw and api-svc are unknown, not unprotected
    }

    It 'SEC012 keys a stage variable by stage id, apart from a release variable of the same name' {
        $stage = @($result.Findings | Where-Object { $_.CheckId -eq 'SEC012' -and $_.Key -like 'stage:*' })
        $stage.Key | Should -Match '^stage:[^/]+/Endpoint$'
        $stage.Detail | Should -Be "Variable 'Endpoint' of stage 'Production' is not marked secret (value matches a credential format)."
    }

    It 'a check that cannot interpret its data is Partial, not Evaluated and clean' {
        # SEC005: settings without any of the expected fields (an API change, an unexpected payload).
        $r = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
            $context.Collections.BuildGeneralSettings.Items += @{ somethingElse = $true; _project = @{ id = 'p9'; name = 'odd' } }
            Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'SEC005') -Context $context
        }
        $r.Checks[0].Status | Should -Be 'Partial'
        $r.Checks[0].Message | Should -Match "project 'odd'"
        @($r.Findings).Count | Should -Be 3   # the readable projects are still reported
    }

    It 'IAM002 is Partial, not clean, for an administrator whose activity cannot be read' {
        # A person without a license record is unknown; the service principal of the fixture stays out of scope.
        $r = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
            $pca = $context.Collections.AdminGroups.Items | Where-Object { $_['principalName'] -like '*Project Collection Administrators' }
            $pca.members += @{ descriptor = 'aad.zoe'; principalName = 'zoe@contoso.example'; subjectKind = 'user'; via = 'direct' }
            Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'IAM002') -Context $context
        }
        $r.Checks[0].Status | Should -Be 'Partial'
        $r.Checks[0].Message | Should -Match "zoe@contoso\.example"
        $r.Checks[0].Message | Should -Not -Match 'aadsp'
        @($r.Findings).Resource | Should -Be 'bob@contoso.example', 'carol@contoso.example'
    }

    It 'identity details name the evidence: <Id>' -ForEach @(
        @{ Id = 'IAM002'; Resource = 'carol@contoso.example'; Detail = 'Never signed in (added 137 days ago); threshold 90 days. Administrator in: [contoso-sample]\Project Collection Administrators.' }
        @{ Id = 'IAM002'; Resource = 'bob@contoso.example'; Detail = 'Last access 151 days ago; threshold 90 days. Administrator in: [contoso-sample]\Project Collection Administrators.' }
        @{ Id = 'IAM003'; Resource = 'dan@partner.example'; Detail = 'Guest account is administrator in: [contoso-sample]\Project Collection Administrators, [web]\Project Administrators.' }
        @{ Id = 'IAM005'; Resource = 'contoso-sample'; Detail = '1 administrator(s) sign in with a personal Microsoft account; the organization is not backed by Entra ID.' }
        @{ Id = 'IAM006'; Resource = 'alice@contoso.example/deploy-script'; Detail = "Token 'deploy-script' of alice@contoso.example has full access; valid until 2026-06-30." }
        @{ Id = 'IAM007'; Resource = 'alice@contoso.example/code-read'; Detail = "Token 'code-read' of alice@contoso.example is valid for 365 days (until 2027-01-01); maximum 90." }
    ) {
        ($result.Findings | Where-Object { $_.CheckId -eq $Id -and $_.Resource -eq $Resource }).Detail | Should -Be $Detail
    }

    It 'HYG001 measures age from collection time' {
        ($result.Findings | Where-Object { $_.CheckId -eq 'HYG001' -and $_.Resource -eq 'web-stale' }).Detail | Should -Be 'Last run 151 days ago. Threshold: 90 days.'
        ($result.Findings | Where-Object { $_.CheckId -eq 'HYG001' -and $_.Resource -eq 'api-never-old' }).Detail | Should -Be 'Never run; created 182 days ago. Threshold: 90 days.'
    }

    It 'details explain the decision: <Id>' -ForEach @(
        @{ Id = 'SEC006'; Resource = 'api-never-old'; Detail = 'Fork pull request builds receive: full-access token.' }   # secrets enforced off at project level
        @{ Id = 'REL001'; Resource = 'web-ci'; Detail = '3 of the last 5 runs failed (60%); threshold 30%.' }                 # canceled ignored
        @{ Id = 'CST001'; Resource = 'carol@contoso.example'; Detail = 'Never signed in; license assigned 137 days ago. License: Basic + Test Plans; threshold 90 days.' }
        @{ Id = 'AGT003'; Resource = 'shared-linux/linux-02'; Detail = "Agent 'linux-02' in pool 'shared-linux' has been offline for 92 days; threshold 30." }
        @{ Id = 'SEC014'; Resource = 'web-azure-legacy'; Detail = "Last used 182 days ago by 'web-deploy'; threshold 90 days." }
        @{ Id = 'SEC014'; Resource = 'web-azure-cert'; Detail = 'No recorded use; threshold 90 days.' }
    ) {
        ($result.Findings | Where-Object { $_.CheckId -eq $Id -and $_.Resource -eq $Resource }).Detail | Should -Be $Detail
    }

    It 'SEC014 treats unreadable history as unknown, not unused' {
        $result = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
            $context.Collections.ServiceConnectionUsage = @{ Status = 'Partial'; Error = 'web: HTTP 403'; Items = @(
                    @{ id = 'e9'; name = 'denied'; _project = @{ name = 'web' }; _lastUse = $null; _error = "execution history of 'denied': HTTP 403" }
                    @{ id = 'e10'; name = 'idle'; _project = @{ name = 'web' }; _lastUse = @{ time = $null } }
                ) }
            Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'SEC014') -Context $context
        }
        $result.Checks.Status | Should -Be 'Partial'
        $result.Findings.Resource | Should -Be 'idle'
    }

    It 'writes dates in details the same way whatever the host culture (th-TH uses the Buddhist calendar)' {
        $saved = [cultureinfo]::CurrentCulture
        try {
            [cultureinfo]::CurrentCulture = 'th-TH'
            $findings = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
                param($Root)
                $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
                (Invoke-AdoScopeCheck -Check @(Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -in 'IAM006', 'IAM007') -Context $context).Findings
            }
        }
        finally { [cultureinfo]::CurrentCulture = $saved }
        ($findings | Where-Object CheckId -eq 'IAM006').Detail | Should -BeLike '*valid until 2026-06-30.'
        ($findings | Where-Object CheckId -eq 'IAM007').Detail | Should -BeLike '*(until 2027-01-01)*'
    }

    It 'AGT001 is NotEvaluated, not clean, when no trust groups are configured' {
        $check = $result.Checks | Where-Object CheckId -eq 'AGT001'
        $check.Status | Should -Be 'NotEvaluated'
        $check.Message | Should -BeLike '*Checks.Parameters.AGT001.trustGroups*'
    }

    It 'AGT001 flags a self-hosted pool shared by different trust groups, never a hosted one' {
        $findings = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            $context = Import-AdoScopeContext -Path (Join-Path $Root 'tests/Fixtures/Context/org.json')
            $check = Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'AGT001'
            $groups = @{ AGT001 = @{ trustGroups = @{ prod = @('web'); dev = @('api') } } }
            (Invoke-AdoScopeCheck -Check $check -Context $context -Parameters $groups).Findings
        }
        $findings.Resource | Should -Be 'shared-linux'
        $findings.Detail | Should -Be "Pool 'shared-linux' is used by trust groups dev, prod (projects: api, data, web)."
    }

    It 'AGT001 counts an idle elastic pool across trust groups but not an empty ordinary pool' {
        InModuleScope adoscope {
            $check = Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'AGT001'
            $projects = @(@{ name = 'web' }, @{ name = 'api' })
            $queues = foreach ($project in $projects) {
                @{ _project = $project; pool = @{ id = 1; name = 'elastic'; isHosted = $false; options = 'elasticPool'; size = 0 } }
                @{ _project = $project; pool = @{ id = 2; name = 'Default'; isHosted = $false; size = 0 } }
            }
            $context = @{ Collections = @{ Projects = @{ Status = 'Ok'; Items = $projects }; AgentQueues = @{ Status = 'Ok'; Items = $queues } } }
            $groups = @{ AGT001 = @{ trustGroups = @{ prod = @('web'); dev = @('api') } } }
            $r = Invoke-AdoScopeCheck -Check $check -Context $context -Parameters $groups
            $r.Checks.Status | Should -Be 'Evaluated'
            @($r.Findings | ForEach-Object Resource) | Should -Be 'elastic'
        }
    }

    It 'every security, identity, pipeline and agent check maps to an OWASP CI/CD risk' {
        InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            foreach ($check in Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Category -in 'Security', 'Identity', 'Pipelines', 'Agents') {
                @($check.Standards).Count | Should -BeGreaterThan 0 -Because "$($check.Id) is a security check"
            }
        }
    }

    It 'every built-in check has complete metadata for reports' {
        InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root)
            foreach ($check in Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks')) {
                $check.Rationale.Length | Should -BeGreaterThan 40 -Because "$($check.Id) needs a real rationale"
                $check.Remediation.Length | Should -BeGreaterThan 40 -Because "$($check.Id) needs actionable remediation"
            }
        }
    }
}

Describe 'Credential detection in variables (SEC009, SEC011)' {
    It '<Name> -> <Expected>' -ForEach @(
        @{ Name = 'ApiToken'; Looks = $false; Expected = 'ApiToken (name suggests a credential)' }
        @{ Name = 'DbPassword'; Looks = $false; Expected = 'DbPassword (name suggests a credential)' }
        @{ Name = 'TokenEndpoint'; Looks = $false; Expected = $null }          # points to a credential, does not hold it
        @{ Name = 'PasswordPolicyUrl'; Looks = $false; Expected = $null }
        @{ Name = 'ClientSecretId'; Looks = $false; Expected = $null }
        @{ Name = 'TokenUrl'; Looks = $true; Expected = 'TokenUrl (value matches a credential format)' }   # the value always wins
    ) {
        $check = InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..') } {
            param($Root) Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks') | Where-Object Id -eq 'SEC009'
        }
        $variables = @{ $Name = @{ isSecret = $false; _valueLooksLikeCredential = $Looks } }
        $found = InModuleScope adoscope -Parameters @{ V = $variables; P = $check.Parameters } {
            param($V, $P) Get-AdoScopeExposedVariable -Variable $V -NamePattern $P.namePatterns -NameExclusion $P.nameExclusions
        }
        ($found | ForEach-Object { "$($_.Name) ($($_.Reason))" }) | Should -Be $Expected
    }
}
