BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
}

Describe 'Get-AdoVariableGroup' {
    It 'never keeps variable values, only whether they look like credentials' {
        # Synthetic credential-shaped value (legacy PAT format), not a real token.
        $script:fakePat = 'abcd2345' * 6 + 'abcd'
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            @{ id = 7; name = 'g'; type = 'Vsts'; variables = @{
                    Plain  = @{ value = 'eu-west' }
                    Leaked = @{ value = "token=$script:fakePat" }
                    Locked = @{ value = $null; isSecret = $true }
                } }
        }
        Mock Get-AdoPipelinePermission -ModuleName adoscope { @{ pipelines = @() } }

        $group = InModuleScope adoscope {
            Get-AdoVariableGroup -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'p' }
        }
        ($group | ConvertTo-Json -Depth 10) | Should -Not -Match "eu-west|$script:fakePat"
        $group.variables.Leaked._valueLooksLikeCredential | Should -BeTrue
        $group.variables.Plain._valueLooksLikeCredential | Should -BeFalse
        $group.variables.Locked.isSecret | Should -BeTrue
    }
}

Describe 'Get-AdoBuildDefinition' {
    It 'preserves unreadable trigger positions for SEC006 without keeping their contents' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            @{ id = 1; name = 'mixed'; triggers = @('sensitive', @{ triggerType = 'continuousIntegration' }, $null) }
            @{ id = 2; name = 'absent' }
            @{ id = 3; name = 'empty'; triggers = @() }
        }
        InModuleScope adoscope {
            $project = @{ id = 'p'; name = 'web' }
            $definitions = @(Get-AdoBuildDefinition -Organization 'o' -Auth ([pscustomobject]@{}) -Project $project)
            $definitions[0].triggers.Count | Should -Be 3
            $definitions[0].triggers[0]._malformed | Should -BeTrue
            $definitions[0].triggers[2]._malformed | Should -BeTrue
            ($definitions | ConvertTo-Json -Depth 10) | Should -Not -Match 'sensitive'
            $check = @(Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC006')
            $ctx = @{ Collections = @{
                    BuildDefinitions = @{ Status = 'Ok'; Items = $definitions }
                    BuildGeneralSettings = @{ Status = 'Ok'; Items = @(@{ _project = $project; forkProtectionEnabled = $false }) }
                } }
            $r = Invoke-AdoScopeCheck -Context $ctx -Check $check
            $r.Checks.Status | Should -Be 'Partial'
            $r.Checks.Message | Should -Match 'mixed'
            $r.Findings | Should -BeNullOrEmpty
            $ctx.Collections.BuildDefinitions.Items = $definitions[1..2]
            (Invoke-AdoScopeCheck -Context $ctx -Check $check).Checks.Status | Should -Be 'Evaluated'
        }
    }

    It 'keeps only what checks use: no variable values, no classic task inputs' {
        # Synthetic credential-shaped value (legacy PAT format), not a real token.
        $script:fakePat = 'wxyz2345' * 6 + 'wxyz'
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            @{
                id = 9; name = 'classic'; createdDate = '2026-01-01T00:00:00Z'
                process   = @{ type = 1; yamlFilename = '/ci.yml'; phases = @(@{ steps = @(@{ inputs = @{ script = "curl -u ci:$script:fakePat https://example.invalid" } }) }) }
                repository = @{ id = 'r1'; type = 'TfsGit'; url = 'https://example.invalid/r1'; defaultBranch = 'refs/heads/main' }
                queue     = @{ id = 4; name = 'Default'; url = 'https://example.invalid/q4'; _links = @{}; pool = @{ id = 1; name = 'Default'; isHosted = $false; size = 3 } }
                variables = @{ DeployToken = @{ value = $script:fakePat }; Region = @{ value = 'eu-west' }; Locked = @{ isSecret = $true } }
                triggers  = @(@{ triggerType = 'pullRequest'; branchFilters = @('+main'); forks = @{ enabled = $true; allowSecrets = $true } })
            }
        }
        $definition = InModuleScope adoscope { Get-AdoBuildDefinition -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'web' } }
        ($definition | ConvertTo-Json -Depth 20) | Should -Not -Match "$script:fakePat|eu-west|curl"
        $definition.process.type | Should -Be 1
        # adotaint facts matching: yamlFilename and repository.id, nothing else of the repository.
        $definition.process.yamlFilename | Should -Be '/ci.yml'
        @($definition.repository.Keys | Sort-Object) | Should -Be 'id', 'type'
        $definition.repository.id | Should -Be 'r1'
        # Default queue for adotaint 'Default' pools: ids, names and isHosted only.
        $definition.queue.id | Should -Be 4
        @($definition.queue.Keys | Sort-Object) | Should -Be 'id', 'name', 'pool'
        @($definition.queue.pool.Keys | Sort-Object) | Should -Be 'id', 'isHosted', 'name'
        $definition.queue.pool.isHosted | Should -BeFalse
        $definition.triggers[0].forks.allowSecrets | Should -BeTrue
        $definition.variables.DeployToken._valueLooksLikeCredential | Should -BeTrue
        $definition.variables.Locked.isSecret | Should -BeTrue
    }
}

Describe 'Get-AdoServiceConnection' {
    It 'keeps only what checks use: no endpoint data, no authorization parameters but authenticationType' {
        # Synthetic secret, not a real credential.
        $script:fakeSecret = 'svcSecret' + ('q7' * 12)
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            @{
                id = 'e1'; name = 'azure-prod'; type = 'azurerm'; url = 'https://management.azure.com/'
                data          = @{ subscriptionId = 'sub-1'; environment = 'AzureCloud' }
                authorization = @{ scheme = 'ServicePrincipal'; parameters = @{ authenticationType = 'spnKey'; serviceprincipalkey = $script:fakeSecret; tenantid = 't-1' } }
                # The references include the listing project itself.
                serviceEndpointProjectReferences = @(@{ name = 'azure-prod'; projectReference = @{ id = 'p'; name = 'web' } }, @{ name = 'azure-prod'; projectReference = @{ id = 'p2'; name = 'api' } })
            }
        }
        Mock Get-AdoPipelinePermission -ModuleName adoscope { @{ allPipelines = @{ authorized = $true } } }

        $endpoint = InModuleScope adoscope { Get-AdoServiceConnection -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'web' } }
        ($endpoint | ConvertTo-Json -Depth 10) | Should -Not -Match "$script:fakeSecret|sub-1|t-1|management\.azure"
        $endpoint.authorization.scheme | Should -Be 'ServicePrincipal'
        $endpoint.authorization.parameters.authenticationType | Should -Be 'spnKey'
        $endpoint._pipelinePermissions.allPipelines.authorized | Should -BeTrue
        $endpoint._project.name | Should -Be 'web'
        $endpoint.sharedWith | Should -Be 'api'
    }
}

Describe 'Get-AdoServiceConnectionUsage' {
    It 'keeps the latest use, tells "no record" from "unreadable", and makes the collection Partial' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope { @(@{ id = 'e1'; name = 'used' }, @{ id = 'e2'; name = 'idle' }, @{ id = 'e3'; name = 'denied' }) }
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            switch -Wildcard ($Uri.AbsolutePath) {
                '*/e1/executionhistory' {
                    @{ ContinuationToken = $null; Content = @{ count = 1; value = @(@{ endpointId = 'e1'; data = @{ startTime = '2026-05-01T10:00:00Z'; finishTime = '2026-05-01T10:05:00Z'; planType = 'Build'; definition = @{ id = 7; name = 'web-ci' } } }) } }
                }
                '*/e2/executionhistory' { @{ ContinuationToken = $null; Content = @{ count = 0; value = @() } } }
                default { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
            }
        }
        $collection = InModuleScope adoscope {
            (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'ServiceConnectionUsage' -WarningAction SilentlyContinue).Collections.ServiceConnectionUsage
        }
        $collection.Status | Should -Be 'Partial'
        $byName = @{}; foreach ($i in $collection.Items) { $byName[$i.name] = $i }
        $byName.used._lastUse.time | Should -Be '2026-05-01T10:05:00Z'
        $byName.used._lastUse.pipeline | Should -Be 'web-ci'
        $byName.idle._lastUse.time | Should -BeNullOrEmpty
        $byName.idle.ContainsKey('_error') | Should -BeFalse
        $byName.denied._error | Should -Match 'execution history'
    }
}

Describe 'Get-AdoEnvironmentPermission and Get-AdoQueuePermission' {
    It 'read pipeline permissions per <Collection> item, skip hosted queues, and isolate an unreadable item' -ForEach @(
        @{ Collection = 'EnvironmentPermissions'; Type = 'environment' }
        @{ Collection = 'QueuePermissions'; Type = 'queue' }
    ) {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            @{ id = 1; name = 'open'; pool = @{ id = 5; name = 'prod'; isHosted = $false } }
            @{ id = 2; name = 'denied'; pool = @{ id = 5; name = 'prod'; isHosted = $false } }
            @{ id = 3; name = 'hosted'; pool = @{ id = 9; name = 'Azure Pipelines'; isHosted = $true } }
        }
        Mock Get-AdoPipelinePermission -ModuleName adoscope {
            if ($ResourceId -eq '2') { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
            @{ allPipelines = @{ authorized = $true } }
        }
        $collection = InModuleScope adoscope -Parameters @{ C = $Collection } {
            param($C) (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection $C -WarningAction SilentlyContinue).Collections[$C]
        }
        $collection.Status | Should -Be 'Partial'
        $collection.UnreadProjects | Should -BeNullOrEmpty   # one item failed, the project's list did not
        ($collection.Items | Where-Object name -eq 'open')._pipelinePermissions.allPipelines.authorized | Should -BeTrue
        ($collection.Items | Where-Object name -eq 'denied')._error | Should -Match "pipeline permissions of 'denied': HTTP 403"
        Should -Invoke Get-AdoPipelinePermission -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { $ResourceId -eq '1' -and $ResourceType -eq $Type }
        $hostedKept = ($collection.Items | Where-Object name -eq 'hosted') -as [bool]
        $hostedKept | Should -Be ($Type -eq 'environment')   # queues: a Microsoft-hosted queue is not read at all
    }
}

Describe 'Get-AdoPipelinePermission' {
    It 'keeps only whether every pipeline is authorized, never who authorized what' {
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            [pscustomobject]@{ Content = @{
                    allPipelines = @{ authorized = $true; authorizedBy = @{ displayName = 'Alice Example'; uniqueName = 'alice@contoso.example' }; authorizedOn = '2026-01-01T00:00:00Z' }
                    pipelines    = @(@{ id = 7; authorized = $true; authorizedBy = @{ uniqueName = 'bob@contoso.example' } })
                } }
        }
        $p = InModuleScope adoscope { Get-AdoPipelinePermission -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p' } -ResourceType environment -ResourceId '1' }
        ($p | ConvertTo-Json -Depth 10) | Should -Not -Match 'contoso|Alice|2026'
        $p.allPipelines.authorized | Should -BeTrue
    }

    It 'reports <Case> as unreadable, not as restricted' -ForEach @(
        @{ Case = 'a response without an object'; Content = $null; Message = '*returned no object*' }
        @{ Case = 'allPipelines without a boolean'; Content = @{ allPipelines = @{} }; Message = '*unexpected allPipelines*' }
    ) {
        $script:content = $Content
        Mock Invoke-AdoScopeRequest -ModuleName adoscope { [pscustomobject]@{ Content = $script:content } }
        { InModuleScope adoscope { Get-AdoPipelinePermission -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p' } -ResourceType queue -ResourceId '1' } } |
            Should -Throw $Message
    }
}

Describe 'Get-AdoReleaseDefinition' {
    It 'keeps stage approvals without variable values, and isolates an unreadable definition' {
        # Synthetic credential-shaped value (legacy PAT format), not a real token.
        $script:fakePat = 'rstu2345' * 6 + 'rstu'
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope { @{ id = 1; name = 'ok' }; @{ id = 2; name = 'denied' } }
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*/definitions/2') { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
            [pscustomobject]@{ Content = @{
                    variables    = @{ DeployToken = @{ value = $script:fakePat } }
                    environments = @(@{ id = 7; name = 'Prod'; variables = @{ Region = @{ value = 'eu-west' } }
                            preDeployApprovals = @{ approvals = @(@{ isAutomated = $false; approver = @{ uniqueName = 'someone@contoso.example' } })
                                approvalOptions = @{ releaseCreatorCanBeApprover = $true } }
                            preDeploymentGates = @{ gates = @() } }
                        @{ id = 8; name = 'GatesOff'; preDeploymentGates = @{ gates = @(@{ tasks = @() }); gatesOptions = @{ isEnabled = $false } } }
                        @{ id = 9; name = 'GatesOn'; preDeploymentGates = @{ gates = @(@{ tasks = @() }); gatesOptions = @{ isEnabled = $true } } })
                } }
        }
        $items = InModuleScope adoscope { @(Get-AdoReleaseDefinition -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'web' }) }
        ($items | ConvertTo-Json -Depth 20) | Should -Not -Match "$script:fakePat|eu-west|someone@"
        $ok = $items | Where-Object name -eq 'ok'
        $ok.variables.DeployToken._valueLooksLikeCredential | Should -BeTrue
        $ok.environments[0].approvals[0].isAutomated | Should -BeFalse
        $ok.environments[0].releaseCreatorCanBeApprover | Should -BeTrue
        ($ok.environments | Where-Object name -eq 'GatesOff').gates | Should -Be 0   # configured but switched off: no protection
        ($ok.environments | Where-Object name -eq 'GatesOn').gates | Should -Be 1
        ($items | Where-Object name -eq 'denied')._error | Should -Match "release definition of 'denied': HTTP 403"
    }
}

Describe 'Get-AdoGitPermission' {
    It 'flattens access control entries, decodes branch tokens and names principals' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*accesscontrollists*') {
                $Uri.Query | Should -Match 'token=repoV2'
                $Uri.Query | Should -Match 'recurse=true'
                @{ token = 'repoV2/p1/r1/refs/heads/6d00610069006e00/'; acesDictionary = @{
                        'd;group' = @{ descriptor = 'd;group'; allow = 32768; deny = 0; extendedInfo = @{ effectiveAllow = 32768 } } } }
                @{ token = 'repoV2/p1'; acesDictionary = @{
                        'd;nobody' = @{ descriptor = 'd;nobody'; allow = 128; deny = 0 } } }   # no extendedInfo: own bits
            }
            else {
                $Uri.Host | Should -Be 'vssps.dev.azure.com'
                # Another requested principal, in other casing: must not name 'd;nobody' on its single read.
                @{ descriptor = $(if ($Uri.Query -match 'nobody') { 'D;GROUP' } else { 'd;group' }); providerDisplayName = '[p]\Contributors'; isContainer = $true }
            }
        }
        $items = @(InModuleScope adoscope { Get-AdoGitPermission -Organization 'o' -Auth ([pscustomobject]@{}) })
        $branch = $items | Where-Object descriptor -eq 'd;group'
        $branch.branch | Should -Be 'refs/heads/main'
        $branch.repositoryId | Should -Be 'r1'
        $branch.identity.name | Should -Be '[p]\Contributors'
        $branch.effectiveDeny | Should -Be 0                      # omitted zero field
        ($items | Where-Object descriptor -eq 'd;nobody').effectiveAllow | Should -Be 128
        ($items | Where-Object descriptor -eq 'd;nobody').identity | Should -BeNullOrEmpty   # unresolved stays unnamed
    }

    It 'names a well-known group returned under another descriptor by reading it alone' {
        # Observed live: an ACL holds S-1-9-...-0-0-0-0-1, the identities API answers with the group's own descriptor.
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*accesscontrollists*') {
                @{ token = 'repoV2'; acesDictionary = @{ 'd;wk' = @{ descriptor = 'd;wk'; allow = 32768; deny = 0 } } }
            }
            else { @{ descriptor = 'd;real'; providerDisplayName = '[o]\Project Collection Administrators'; isContainer = $true } }
        }
        $items = @(InModuleScope adoscope { Get-AdoGitPermission -Organization 'o' -Auth ([pscustomobject]@{}) })
        $items[0].identity.name | Should -Be '[o]\Project Collection Administrators'
        # ACLs, batch, single read, then the members of this group (it grants a bypass).
        Should -Invoke Invoke-AdoScopeListRequest -ModuleName adoscope -Times 4 -Exactly
    }

    It 'keeps the entries, marked, when principal names cannot be read' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*accesscontrollists*') {
                @{ token = 'repoV2'; acesDictionary = @{ 'd;g' = @{ descriptor = 'd;g'; allow = 32768; deny = 0 } } }
            }
            else { throw 'HTTP 403 Forbidden' }
        }
        $items = @(InModuleScope adoscope { Get-AdoGitPermission -Organization 'o' -Auth ([pscustomobject]@{}) })
        $items.Count | Should -Be 1
        $items[0].effectiveAllow | Should -Be 32768
        $items[0].identity | Should -BeNullOrEmpty
        $items[0]._error | Should -Match 'HTTP 403'
    }

    It 'names resolved principals when the identities page mixes in null placeholders' {
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            $content = if ($Uri.AbsolutePath -like '*accesscontrollists*') {
                @{ count = 1; value = @(@{ token = 'repoV2/p1'; acesDictionary = @{
                                'd;known' = @{ descriptor = 'd;known'; allow = 8; deny = 0 }
                                'd;gone'  = @{ descriptor = 'd;gone'; allow = 8192; deny = 0 } } }) }
            }
            else { @{ count = 2; value = @(@{ descriptor = 'd;known'; providerDisplayName = '[p]\Readers' }, $null) } }
            [pscustomobject]@{ Content = $content; ContinuationToken = $null }
        }
        $items = @(InModuleScope adoscope { Get-AdoGitPermission -Organization 'o' -Auth ([pscustomobject]@{}) })
        $items.Count | Should -Be 2
        ($items | Where-Object descriptor -eq 'd;known').identity.name | Should -Be '[p]\Readers'
        ($items | Where-Object descriptor -eq 'd;gone').identity | Should -BeNullOrEmpty
        @($items | Where-Object { $_.ContainsKey('_error') }).Count | Should -Be 0
    }
}

Describe 'Get-AdoPolicy' {
    It 'fails instead of dropping a malformed configuration' {
        Mock Invoke-AdoScopeRequest -ModuleName adoscope { [pscustomobject]@{ Content = @{ count = 2; value = @(@{ id = 1 }, $null) }; ContinuationToken = $null } }
        { InModuleScope adoscope { @(Get-AdoPolicy -Organization 'o' -Auth ([pscustomobject]@{}) -Project @{ id = 'p'; name = 'p' }) } } |
            Should -Throw '*invalid list*'
    }
}

Describe 'Get-AdoPersonalAccessToken' {
    It 'keeps metadata only, and turns an unreadable user into a Partial collection' {
        # Synthetic credential-shaped value (legacy PAT format), not a real token.
        $script:fakePat = 'mnop2345' * 6 + 'mnop'
        Mock Get-AdoProject -ModuleName adoscope { @() }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*userentitlements*') {
                @{ user = @{ principalName = 'a@contoso.example'; descriptor = 'aad.a' } }
                @{ user = @{ principalName = 'b@contoso.example'; descriptor = 'aad.b' } }
            }
            elseif ($Uri.AbsolutePath -like '*/aad.b') { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
            else {
                @{ authorizationId = 'x'; displayName = 'ci'; scope = 'app_token'; validFrom = '2026-01-01'; validTo = '2026-02-01'; isValid = $true
                    token = $script:fakePat; alternateToken = $script:fakePat; targetAccounts = $null }
                @{ authorizationId = 'unknown'; scope = @('vso.code_write') }
            }
        }
        $collection = InModuleScope adoscope {
            (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'PersonalAccessTokens' -WarningAction SilentlyContinue).Collections.PersonalAccessTokens
        }
        ($collection | ConvertTo-Json -Depth 10) | Should -Not -Match $script:fakePat
        $collection.Status | Should -Be 'Partial'
        ($collection.Items | Where-Object authorizationId -eq 'x').allOrganizations | Should -BeTrue
        $null -eq ($collection.Items | Where-Object authorizationId -eq 'unknown').isValid | Should -BeTrue
        $null -eq ($collection.Items | Where-Object authorizationId -eq 'unknown').scope | Should -BeTrue
        ($collection.Items | Where-Object user -eq 'b@contoso.example')._error | Should -Match 'HTTP 403'
    }

    It 'marks the collection Forbidden, not Partial, when no user''s tokens can be read' {
        # An identity that is not an organization administrator gets 403 for every user.
        Mock Get-AdoProject -ModuleName adoscope { @() }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            if ($Uri.AbsolutePath -like '*userentitlements*') {
                @{ user = @{ principalName = 'a@contoso.example'; descriptor = 'aad.a' } }
                @{ user = @{ principalName = 'b@contoso.example'; descriptor = 'aad.b' } }
            }
            else { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
        }
        $collection = InModuleScope adoscope {
            (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'PersonalAccessTokens' -WarningAction SilentlyContinue).Collections.PersonalAccessTokens
        }
        $collection.Status | Should -Be 'Forbidden'
        @($collection.Items).Count | Should -Be 0
    }
}

Describe 'Get-AdoScopeContext organization-wide collections' {
    It 'marks an organization collection Forbidden when the call is denied, without failing the run' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'alpha' }) }
        Mock Get-AdoUserEntitlement -ModuleName adoscope {
            throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden)
        }
        $context = InModuleScope adoscope {
            Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'UserEntitlements' -WarningAction SilentlyContinue
        }
        $context.Collections.UserEntitlements.Status | Should -Be 'Forbidden'
        $context.Collections.UserEntitlements.Error | Should -Match '\(organization\): HTTP 403'
    }

    It 'keeps every agent pool when the agents of one cannot be read (collection Partial)' {
        Mock Get-AdoProject -ModuleName adoscope { @() }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            switch -Wildcard ($Uri.AbsolutePath) {
                '*/pools/1/agents' { @{ id = 10; name = 'a1'; version = '5.0.0' } }
                '*/pools/2/agents' { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
                default { @{ id = 1; name = 'readable' }, @{ id = 2; name = 'project-scoped' } }
            }
        }
        $pools = InModuleScope adoscope {
            (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'AgentPools' -WarningAction SilentlyContinue).Collections.AgentPools
        }
        $pools.Status | Should -Be 'Partial'
        ($pools.Items | Where-Object name -eq 'readable')._agents.name | Should -Be 'a1'
        ($pools.Items | Where-Object name -eq 'project-scoped')._error | Should -Match 'HTTP 403'
    }
}

Describe 'Get-AdoAdminGroup' {
    It 'expands nested groups once, survives cycles, and drops built-in service identities' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            switch -Wildcard ($Uri.AbsolutePath) {
                '*/graph/groups' {
                    @{ descriptor = 'vssgp.pca'; principalName = '[o]\Project Collection Administrators'; domain = 'vstfs:///Framework/IdentityDomain/x' }
                    @{ descriptor = 'vssgp.nested'; principalName = '[o]\Ops'; domain = 'vstfs:///Framework/IdentityDomain/x' }
                }
                '*/graph/users' {
                    @{ descriptor = 'aad.a'; principalName = 'a@contoso.example'; origin = 'aad'; subjectKind = 'user' }
                    @{ descriptor = 'aad.b'; principalName = 'b@contoso.example'; origin = 'aad'; subjectKind = 'user' }
                    @{ descriptor = 'svc.build'; principalName = 'Build Service'; origin = 'vsts'; subjectKind = 'user' }
                }
                '*/Memberships/vssgp.pca' { @{ memberDescriptor = 'aad.a' }; @{ memberDescriptor = 'vssgp.nested' }; @{ memberDescriptor = 'svc.build' } }
                # Cycle back to the parent, plus a duplicate of a direct member.
                '*/Memberships/vssgp.nested' { @{ memberDescriptor = 'vssgp.pca' }; @{ memberDescriptor = 'aad.b' }; @{ memberDescriptor = 'aad.a' } }
            }
        }
        $group = InModuleScope adoscope { Get-AdoAdminGroup -Organization 'o' -Auth ([pscustomobject]@{}) }
        $group.scope | Should -Be 'organization'
        @($group.members.principalName | Sort-Object) | Should -Be 'a@contoso.example', 'b@contoso.example'
        ($group.members | Where-Object descriptor -eq 'aad.b').via | Should -Be '[o]\Ops'
        Should -Invoke Invoke-AdoScopeListRequest -ModuleName adoscope -Times 2 -Exactly -ParameterFilter { $Uri.AbsolutePath -like '*/Memberships/*' }
    }
}

Describe 'Per-resource failures' {
    It 'keeps every service connection when the permissions of one cannot be read' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'alpha' }) }
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope { @(@{ id = 'e1'; name = 'readable' }, @{ id = 'e2'; name = 'denied' }) }
        Mock Get-AdoPipelinePermission -ModuleName adoscope {
            if ($ResourceId -eq 'e2') { throw [System.Net.Http.HttpRequestException]::new('HTTP 403', $null, [System.Net.HttpStatusCode]::Forbidden) }
            @{ allPipelines = @{ authorized = $true } }
        }
        $collection = InModuleScope adoscope {
            (Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'ServiceConnections' -WarningAction SilentlyContinue).Collections.ServiceConnections
        }
        $collection.Status | Should -Be 'Partial'
        $collection.Items.name | Should -Be 'readable', 'denied'
        ($collection.Items | Where-Object name -eq 'readable')._pipelinePermissions.allPipelines.authorized | Should -BeTrue
        ($collection.Items | Where-Object name -eq 'denied')._error | Should -Match "pipeline permissions of 'denied': HTTP 403"
        $collection.Error | Should -Match 'alpha: pipeline permissions'
    }
}
