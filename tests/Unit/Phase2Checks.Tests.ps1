BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'Phase 2 checks' {
    InModuleScope adoscope {
        BeforeAll {
            $script:catalog = @(Import-AdoScopeCheck -Path $script:CheckRoot)
            function Invoke-One([string]$Id, [hashtable]$Collections, [hashtable]$Parameters = @{}) {
                Invoke-AdoScopeCheck -Context @{ CollectedAt = '2026-12-08T00:00:00Z'; Collections = $Collections } -Check @($script:catalog | Where-Object Id -eq $Id) -Parameters @{ $Id = $Parameters }
            }
            $script:project = @{ id = '875a82c7-875c-4866-8d69-e23b899cc5a9'; name = 'web' }
        }

        Context 'PIP009 with "Limit variables that can be set at queue time" off' {
            BeforeAll {
                function Invoke-Settable([hashtable]$Pipeline = @{ undefinedVariablesInCodeSinks = @('DeployTarget', 'Build.SourceBranch', 'region') }, $Settable = $false, [switch]$NoFacts, [hashtable]$Variables = @{ Region = @{ isSecret = $false; allowOverride = $true } }, [switch]$Classic) {
                    $facts = @{ entryPoint = 'deploy.yml'; coverage = @{ status = 'Partial'; reasons = @('ExternalTemplate') }; pools = @(); persistCredentials = $null; variablesInSinks = @(); untrustedSinkFindings = 0 }
                    foreach ($k in $Pipeline.Keys) { $facts[$k] = $Pipeline[$k] }
                    $c = @{
                        Projects               = @{ Status = 'Ok'; Items = @($script:project) }
                        BuildDefinitions       = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'deploy'; project = $script:project; process = @{ type = 2; yamlFilename = 'deploy.yml' }; repository = @{ type = 'TfsGit'; id = 'repo1' }; variables = $Variables }) }
                        EnvironmentDeployments = @{ Status = 'Ok'; Items = @(@{ id = 7; name = 'production'; _project = $script:project; _deploymentsTruncated = $false; _deployments = @(@{ planType = 'Build'; definitionId = 8; time = '2026-12-07T00:00:00Z'; result = 'succeeded' }) }) }
                        BuildGeneralSettings   = @{ Status = 'Ok'; Items = @(@{ enforceSettableVar = $Settable; _project = $script:project }) }
                    }
                    if (-not $NoFacts) { $c.PipelineFacts = @{ Status = 'Ok'; Items = @(@{ repository = @{ repositoryId = 'repo1'; revision = 'abc' }; pipelines = @($facts) }) } }
                    if ($Classic) { $c.BuildDefinitions.Items[0].process = @{ type = 1 } }
                    Invoke-One PIP009 $c
                }
            }
            It 'keeps known undefined names at High on Partial facts without claiming full coverage' {
                $r = Invoke-Settable
                $r.Checks.Status | Should -Be 'Partial'
                @($r.Findings.Key | Sort-Object) | Should -Be 'DeployTarget', 'Region'
                ($r.Findings | Where-Object Key -eq 'DeployTarget').Severity | Should -Be 'High'
                ($r.Findings | Where-Object Key -eq 'DeployTarget').Detail | Should -Match 'does not limit the variables'
            }
            It 'keeps known positives without treating an open or legacy scope as complete' -ForEach @(
                @{ Extra = @{ undefinedVariablesInCodeSinksComplete = $false }; Reason = 'open variable scope' }
                @{ Extra = @{}; Reason = 'regenerate adotaint facts' }
            ) {
                $pipeline = @{ coverage = @{ status = 'Evaluated' }; variablesInCodeSinks = @('Known', 'Maybe'); undefinedVariablesInCodeSinks = @('Known') } + $Extra
                $r = Invoke-Settable -Pipeline $pipeline -Variables @{}
                $r.Checks.Status | Should -Be 'Partial'
                $r.Checks.Message | Should -Match $Reason
                $r.Findings.Key | Should -Be 'Known'
                $r.Findings.Severity | Should -Be 'High'
            }
            It 'accepts legacy facts with only predefined code reads but not mixed names' {
                $pipeline = @{ coverage = @{ status = 'Evaluated' }; undefinedVariablesInCodeSinks = @(); variablesInCodeSinks = @('Build.BuildId', 'system.DefinitionId', 'Common.X', 'Release.X') }
                $r = Invoke-Settable -Pipeline $pipeline -Variables @{}
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings | Should -BeNullOrEmpty
                $pipeline.variablesInCodeSinks += 'BuildTarget'
                (Invoke-Settable -Pipeline $pipeline -Variables @{}).Checks.Status | Should -Be 'Partial'
            }
            It 'distinguishes an empty legacy list of code reads from a missing one' {
                $pipeline = @{ coverage = @{ status = 'Evaluated' }; undefinedVariablesInCodeSinks = @() }
                (Invoke-Settable -Pipeline $pipeline).Checks.Status | Should -Be 'Partial'
                $pipeline.variablesInCodeSinks = @()
                (Invoke-Settable -Pipeline $pipeline).Checks.Status | Should -Be 'Evaluated'
            }
            It 'keeps UI findings on classic pipelines and asks for manual review, not YAML facts' {
                $r = Invoke-Settable -Classic -NoFacts
                $r.Findings.Key | Should -Be 'Region'
                $r.Checks.Status | Should -Be 'Partial'
                $r.Checks.Message | Should -Match 'classic.*review.*manually'
                $r.Checks.Message | Should -Not -Match 'no adotaint.*facts'
                (Invoke-Settable -Classic -NoFacts -Settable $true).Checks.Status | Should -Be 'Evaluated'
            }
            It 'reports nothing new when the project limits queue-time variables' {
                @((Invoke-Settable -Settable $true).Findings.Key) | Should -Be 'Region'
            }
            It 'is Partial, not clean, when the setting is off and facts cannot list the names' {
                $r = Invoke-Settable -NoFacts -Variables @{}
                $r.Checks.Status | Should -Be 'Partial'
                $r.Checks.Message | Should -Match 'no adotaint v0.6.0\+ facts'
                (Invoke-Settable -Pipeline @{} -Variables @{}).Checks.Status | Should -Be 'Partial'   # facts older than v0.6.0
            }
            It 'is Partial when the setting is unreadable' {
                (Invoke-Settable -Settable 'yes').Checks.Status | Should -Be 'Partial'
            }
        }

        Context 'SEC003 vote reset and last pusher' {
            BeforeAll {
                function Invoke-Reviewer([hashtable]$Settings, [hashtable]$Parameters = @{}) {
                    $s = @{ minimumApproverCount = 2; creatorVoteCounts = $false; resetOnSourcePush = $true; blockLastPusherVote = $true; scope = @(@{ repositoryId = $null }) }
                    foreach ($k in $Settings.Keys) { if ($null -eq $Settings[$k]) { $s.Remove($k) } else { $s[$k] = $Settings[$k] } }
                    $policy = @{ type = @{ id = 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' }; _project = $script:project; isEnabled = $true; isBlocking = $true; settings = $s }
                    Invoke-One SEC003 @{
                        Repositories = @{ Status = 'Ok'; Items = @(@{ id = 'r1'; name = 'app'; defaultBranch = 'refs/heads/main'; project = $script:project }) }
                        Policies     = @{ Status = 'Ok'; Items = @($policy) }
                    } -Parameters $Parameters
                }
            }
            It 'accepts a policy that resets votes and blocks the last pusher' {
                $r = Invoke-Reviewer @{}
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings | Should -BeNullOrEmpty
            }
            It 'does not infer reviewer protection from <Case>' -ForEach @(
                @{ Case = 'text'; Settings = @{ resetOnSourcePush = 'true' } }
                @{ Case = 'number'; Settings = @{ blockLastPusherVote = 1 } }
                @{ Case = 'array'; Settings = @{ resetOnSourcePush = @($true) } }
                @{ Case = 'missing repository id'; Settings = @{ scope = @(@{}) } }
                @{ Case = 'array starting with Exact'; Settings = @{ scope = @(@{ repositoryId = 'r1'; refName = 'refs/heads/main'; matchKind = @('Exact', 'nonsense') }) } }
                @{ Case = 'array ending with Exact'; Settings = @{ scope = @(@{ repositoryId = 'r1'; refName = 'refs/heads/main'; matchKind = @('nonsense', 'Exact') }) } }
                @{ Case = 'missing scope'; Settings = @{ scope = $null } }
            ) {
                $r = Invoke-Reviewer $Settings
                $r.Checks.Status | Should -Be 'Partial'
                $r.Findings | Should -BeNullOrEmpty
            }
            It 'reports each missing requirement under its own key; a fresh vote on the last iteration is not a reset' {
                $r = Invoke-Reviewer @{ resetOnSourcePush = $false; blockLastPusherVote = $false; requireVoteOnLastIteration = $true }
                @($r.Findings.Key | Sort-Object) | Should -Be 'last-pusher', 'vote-reset'
            }
            It 'is Partial when a requirement field is missing, and silent when the requirement is off' {
                (Invoke-Reviewer @{ blockLastPusherVote = $null }).Checks.Status | Should -Be 'Partial'
                (Invoke-Reviewer @{ blockLastPusherVote = $null; resetOnSourcePush = $false } @{ blockLastPusher = $false; requireVoteReset = $false }).Checks.Status | Should -Be 'Evaluated'
            }
            It 'keeps the base finding alone (key null) when there is no reviewer policy' {
                $r = Invoke-One SEC003 @{ Repositories = @{ Status = 'Ok'; Items = @(@{ id = 'r1'; name = 'app'; defaultBranch = 'refs/heads/main'; project = $script:project }) }; Policies = @{ Status = 'Ok'; Items = @() } }
                @($r.Findings).Count | Should -Be 1
                $r.Findings[0].Key | Should -BeNullOrEmpty
            }
        }

        Context 'SEC017 default branch' {
            BeforeAll {
                function Invoke-Default([object]$Default = 'refs/heads/main', [object[]]$Refs = @('refs/heads/main'), [hashtable]$Parameters = @{}) {
                    Invoke-One SEC017 @{
                        BranchRefs = @{ Status = 'Ok'; Items = @(@{ id = 'r1'; name = 'app'; defaultBranch = $Default; refs = $Refs; _project = $script:project }) }
                        Policies   = @{ Status = 'Ok'; Items = @() }
                        Projects   = @{ Status = 'Ok'; Items = @($script:project) }
                    } -Parameters $Parameters
                }
            }
            It 'does not equate distinct Git refs with canonically equivalent Unicode' {
                $r = Invoke-Default -Default "refs/heads/`u{e9}" -Refs @("refs/heads/e`u{301}")
                $r.Checks.Status | Should -Be 'Partial'
                $r.Checks.Message | Should -Match 'not in its branch inventory'
            }
            It 'checks only build validation on the default branch (reviewers are SEC003)' {
                $r = Invoke-Default
                @($r.Findings.Key | ForEach-Object { ($_ -split ':')[0] }) | Should -Be 'build'
            }
            It 'checks both when the patterns select the default branch too' {
                @((Invoke-Default -Parameters @{ branchPatterns = @('refs/heads/main') }).Findings).Count | Should -Be 2
            }
            It 'still notes patterns that select nothing when only the default branch was checked' {
                (Invoke-Default).Checks.Message | Should -Match 'No branch in the readable inventory matched'
                (Invoke-Default -Parameters @{ branchPatterns = @() }).Checks.Message | Should -BeNullOrEmpty
            }
            It 'is Partial when the default branch is unknown or missing from the inventory, and silent for an empty repository' {
                (Invoke-Default -Default $null).Checks.Status | Should -Be 'Partial'
                (Invoke-Default -Default 'refs/heads/Main').Checks.Status | Should -Be 'Partial'
                (Invoke-Default -Refs @()).Checks.Status | Should -Be 'Partial'
                $r = Invoke-Default -Default $null -Refs @()
                $r.Checks.Status | Should -Be 'Evaluated'; $r.Findings | Should -BeNullOrEmpty
            }
        }

        Context 'SEC023, SEC024, AGT006, AGT007' {
            It 'SEC023 identifies <Type> <Scheme> only with the credential discriminator' -ForEach @(
                @{ Type = 'dockerregistry'; Scheme = 'ServicePrincipal'; Params = @{ authenticationType = 'spnKey' } }
                @{ Type = 'externalnugetfeed'; Scheme = 'None'; Params = @{ nugetkey = $null } }
            ) {
                Mock Invoke-AdoScopeListRequest { @{ id = 'e'; name = 'feed'; type = $Type; authorization = @{ scheme = $Scheme; parameters = $Params } } }
                Mock Get-AdoPipelinePermission { @{} }
                $item = Get-AdoServiceConnection -Organization o -Auth ([pscustomobject]@{}) -Project $script:project
                $c = @{ ServiceConnections = @{ Status = 'Ok'; Items = @($item) } }
                $r = Invoke-One SEC023 $c
                $r.Findings | Should -HaveCount 1
                $r.Findings.ResourceId | Should -Be 'e'
                (Invoke-One SEC023 $c -Parameters @{ credentialSchemes = @('Token') }).Findings | Should -BeNullOrEmpty
                $item.authorization.parameters.ContainsKey('nugetkey') | Should -BeFalse
            }
            It 'SEC023 does not infer a key when <Type> lacks its discriminator' -ForEach @(
                @{ Type = 'dockerregistry'; Scheme = 'ServicePrincipal' }
                @{ Type = 'externalnugetfeed'; Scheme = 'None' }
            ) {
                $item = @{ id = 'old'; name = 'old'; type = $Type; authorization = @{ scheme = $Scheme } }
                $r = Invoke-One SEC023 @{ ServiceConnections = @{ Status = 'Ok'; Items = @($item) } }
                $r.Findings | Should -BeNullOrEmpty
                $r.Checks.Status | Should -Be Partial
            }
            It 'SEC023 keeps an anonymous NuGet feed (no nugetkey parameter) clean' {
                Mock Invoke-AdoScopeListRequest { @{ id = 'anon'; name = 'public'; type = 'externalnugetfeed'; authorization = @{ scheme = 'None'; parameters = @{} } } }
                Mock Get-AdoPipelinePermission { @{} }
                $item = Get-AdoServiceConnection -Organization o -Auth ([pscustomobject]@{}) -Project $script:project
                $r = Invoke-One SEC023 @{ ServiceConnections = @{ Status = 'Ok'; Items = @($item) } }
                $r.Findings | Should -BeNullOrEmpty
                $r.Checks.Status | Should -Be Evaluated
            }
            It 'SEC023 excludes keyless Docker and unrelated schemes and still recognizes NuGet Basic and Token' {
                $items = @(
                    @{ id = 'a'; type = 'dockerregistry'; authorization = @{ scheme = 'ManagedServiceIdentity' } }
                    @{ id = 'b'; type = 'dockerregistry'; authorization = @{ scheme = 'WorkloadIdentityFederation' } }
                    @{ id = 'c'; type = 'generic'; authorization = @{ scheme = 'None' } }
                    @{ id = 'd'; type = 'generic'; authorization = @{ scheme = 'ServicePrincipal'; parameters = @{ authenticationType = 'spnKey' } } }
                    @{ id = 'e'; name = 'basic'; type = 'externalnugetfeed'; authorization = @{ scheme = 'UsernamePassword' } }
                    @{ id = 'f'; name = 'pat'; type = 'externalnugetfeed'; authorization = @{ scheme = 'Token' } }
                )
                $r = Invoke-One SEC023 @{ ServiceConnections = @{ Status = 'Ok'; Items = $items } }
                $r.Checks.Status | Should -Be Evaluated
                $r.Findings.ResourceId | Should -Be @('e', 'f')
            }
            It '<_> cannot classify ARM without a scheme but accepts WIF' -ForEach 'SEC002','SEC007','SEC023' {
                $arm = @{ id = 'arm'; name = 'azure'; type = 'azurerm'; authorization = @{} }
                $c = @{ ServiceConnections = @{ Status = 'Ok'; Items = @($arm) } }
                $r = Invoke-One $_ $c
                $r.Findings | Should -BeNullOrEmpty
                $r.Checks.Status | Should -Be Partial
                $arm.authorization.scheme = 'WorkloadIdentityFederation'
                (Invoke-One $_ $c).Checks.Status | Should -Be Evaluated
            }
            It 'SEC023 reports a known credential scheme once per connection, is Partial on a missing scheme, ignores azurerm and federated schemes' {
                $items = @(
                    @{ id = 'e1'; name = 'nexus'; type = 'generic'; authorization = @{ scheme = 'UsernamePassword' }; _project = $script:project }
                    @{ id = 'e1'; name = 'nexus'; type = 'generic'; authorization = @{ scheme = 'UsernamePassword' }; _project = @{ id = 'p2'; name = 'other' } }
                    @{ id = 'e2'; name = 'gh'; type = 'github'; authorization = @{ scheme = 'InstallationToken' }; _project = $script:project }
                    @{ id = 'e3'; name = 'arm'; type = 'azurerm'; authorization = @{ scheme = 'ServicePrincipal' }; _project = $script:project }
                )
                $r = Invoke-One SEC023 @{ ServiceConnections = @{ Status = 'Ok'; Items = $items } }
                $r.Checks.Status | Should -Be 'Evaluated'
                @($r.Findings.ResourceId) | Should -Be 'e1'
                $r.Findings[0].Severity | Should -Be 'Low'
                (Invoke-One SEC023 @{ ServiceConnections = @{ Status = 'Ok'; Items = @(@{ id = 'e4'; name = 'x'; type = 'generic'; authorization = @{} }) } }).Checks.Status | Should -Be 'Partial'
            }
            It 'SEC024 reports an active third-party decorator, not a disabled or trusted one, and is Partial without contribution types' {
                $ext = {
                    param($Publisher, $Types, $Install = 'none', $Flags = 'none')
                    @{ publisherId = $Publisher; extensionId = 'guard'; extensionName = 'Guard'; publisherName = $Publisher; flags = $Flags; installFlags = $Install; scopes = @(); contributionTypes = $Types }
                }
                $items = @(
                    (& $ext 'vendor' @('ms.azure-pipelines.pipeline-decorator', 'ms.vss-web.hub'))
                    (& $ext 'off' @('ms.azure-pipelines.pipeline-decorator') 'disabled')
                    (& $ext 'ms' @('ms.azure-pipelines.pipeline-decorator') 'none' 'builtIn, trusted')
                    (& $ext 'tasks' @('ms.vss-distributed-task.task'))
                )
                $r = Invoke-One SEC024 @{ Extensions = @{ Status = 'Ok'; Items = $items } }
                @($r.Findings.ResourceId) | Should -Be 'vendor.guard'
                (Invoke-One SEC024 @{ Extensions = @{ Status = 'Ok'; Items = $items } } -Parameters @{ trustedPublishers = @('vendor') }).Findings | Should -BeNullOrEmpty
                (Invoke-One SEC024 @{ Extensions = @{ Status = 'Ok'; Items = @(& $ext 'old' $null) } }).Checks.Status | Should -Be 'Partial'
            }
            It 'AGT006 and AGT007 read the pool policies of self-hosted pools only, Partial when a field is missing' {
                $pools = @(
                    @{ id = 1; name = 'Default'; isHosted = $false; poolType = 'automation'; autoProvision = $true; autoUpdate = $false; options = 'none' }
                    @{ id = 2; name = 'Azure Pipelines'; isHosted = $true; poolType = 'automation'; autoProvision = $true; autoUpdate = $true; options = 'none' }
                    @{ id = 3; name = 'vmss'; isHosted = $false; poolType = 'automation'; autoProvision = $false; autoUpdate = $false; options = 'elasticPool' }
                )
                @((Invoke-One AGT006 @{ AgentPools = @{ Status = 'Ok'; Items = $pools } }).Findings.ResourceId) | Should -Be '1'
                @((Invoke-One AGT007 @{ AgentPools = @{ Status = 'Ok'; Items = $pools } }).Findings.ResourceId) | Should -Be '1'
                $old = @(@{ id = 4; name = 'old'; isHosted = $false; options = 'none' })
                (Invoke-One AGT006 @{ AgentPools = @{ Status = 'Ok'; Items = $old } }).Checks.Status | Should -Be 'Partial'
                (Invoke-One AGT007 @{ AgentPools = @{ Status = 'Ok'; Items = $old } }).Checks.Status | Should -Be 'Partial'
            }
        }

        Context 'SEC006 fork builds without a required comment' {
            BeforeAll {
                function Invoke-Fork([hashtable]$Settings, $TriggerComment = $false) {
                    $s = @{ forkProtectionEnabled = $true; buildsEnabledForForks = $true; enforceNoAccessToSecretsFromForks = $true; enforceJobAuthScopeForForks = $true; isCommentRequiredForPullRequest = $false; _project = $script:project }
                    foreach ($k in $Settings.Keys) { if ($null -eq $Settings[$k]) { $s.Remove($k) } else { $s[$k] = $Settings[$k] } }
                    $triggers = foreach ($comment in $TriggerComment) {
                        $trigger = @{ triggerType = 'pullRequest'; forks = @{ enabled = $true; allowSecrets = $false; allowFullAccessToken = $false } }
                        if ('absent' -ne $comment) { $trigger.isCommentRequiredForPullRequest = $comment }
                        $trigger
                    }
                    Invoke-One SEC006 @{
                        BuildDefinitions     = @{ Status = 'Ok'; Items = @(@{ id = 8; name = 'ci'; project = $script:project; triggers = @($triggers) }) }
                        BuildGeneralSettings = @{ Status = 'Ok'; Items = @($s) }
                    }
                }
            }
            It 'needs central settings only where a local control does not prove safety' {
                $r = Invoke-Fork @{ forkProtectionEnabled = $null } $true
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings | Should -BeNullOrEmpty
                (Invoke-Fork @{ buildsEnabledForForks = $null } $true).Checks.Status | Should -Be 'Evaluated'
                (Invoke-Fork @{ forkProtectionEnabled = $null } $false).Checks.Status | Should -Be 'Partial'
            }
            It 'checks every fork trigger and keeps proven gaps alongside unknowns' {
                $settings = @{ forkProtectionEnabled = $false }
                $r = Invoke-Fork $settings @($false, $true, $false)
                $r.Checks.Status | Should -Be 'Evaluated'
                @($r.Findings.Key) | Should -Be @('fork-no-comment')
                $r = Invoke-Fork $settings @($true, 'absent', $false)
                $r.Checks.Status | Should -Be 'Partial'
                $r.Findings.Key | Should -Be 'fork-no-comment'
                (Invoke-Fork $settings @($true, 'true')).Checks.Status | Should -Be 'Partial'
                (Invoke-Fork @{ isCommentRequiredForPullRequest = 1 }).Checks.Status | Should -Be 'Partial'
                (Invoke-Fork @{ isCommentRequiredForPullRequest = $true } @($false, 'absent')).Checks.Status | Should -Be 'Evaluated'
            }
            It 'reports fork builds with no comment required centrally or by the trigger, at Medium under its own key' {
                $r = Invoke-Fork @{}
                $r.Findings.Key | Should -Be 'fork-no-comment'
                $r.Findings.Severity | Should -Be 'Medium'
            }
            It 'accepts a comment required centrally or by the trigger, and fork builds disabled' {
                (Invoke-Fork @{ isCommentRequiredForPullRequest = $true }).Findings | Should -BeNullOrEmpty
                (Invoke-Fork @{} -TriggerComment $true).Findings | Should -BeNullOrEmpty
                (Invoke-Fork @{ buildsEnabledForForks = $false }).Findings | Should -BeNullOrEmpty
            }
            It 'is Partial when the trigger or the protected setting does not say' {
                (Invoke-Fork @{} -TriggerComment 'absent').Checks.Status | Should -Be 'Partial'
                (Invoke-Fork @{ isCommentRequiredForPullRequest = $null }).Checks.Status | Should -Be 'Partial'
            }
        }

        Context 'PIP005 approval skip' {
            It 'reports the skip on a production stage independently of the creator setting, and is Partial when missing' {
                $stage = { param($Skip) @{ id = 3; name = 'prod'; approvals = @(@{ isAutomated = $false }); releaseCreatorCanBeApprover = $false; skipIfPreviousApproved = $Skip } }
                $one = { param($Stage) @{ ReleaseDefinitions = @{ Status = 'Ok'; Items = @(@{ id = 1; name = 'rel'; project = $script:project; environments = @($Stage) }) } } }
                $r = Invoke-One PIP005 (& $one (& $stage $true))
                $r.Findings.Key | Should -Be 'skip-if-previous-approved'
                (Invoke-One PIP005 (& $one (& $stage $false))).Findings | Should -BeNullOrEmpty
                $missing = & $stage $false; $missing.Remove('skipIfPreviousApproved')
                (Invoke-One PIP005 (& $one $missing)).Checks.Status | Should -Be 'Partial'
            }
        }

        Context 'IAM010, Entra groups, service principals' {
            BeforeAll {
                function Get-AdminContext([object[]]$Services, $Entra = 0) {
                    @{
                        AdminGroups = @{ Status = 'Ok'; Items = @(@{ descriptor = 'vssgp.pca'; principalName = '[o]\Project Collection Administrators'; scope = 'organization'; project = $null
                                    members = @(@{ descriptor = 'aadsp.robot'; subjectKind = $null }); serviceMembers = $Services; entraGroups = $Entra }) }
                        Projects    = @{ Status = 'Ok'; Items = @($script:project) }
                    }
                }
            }
            It '<_> cannot assess an empty administrator inventory' -ForEach 'IAM001','IAM002','IAM003','IAM004','IAM005','IAM010' {
                $c = Get-AdminContext @()
                $c.AdminGroups.Items[0].members = @()
                $c.UserEntitlements = @{ Status = 'Ok'; Items = @(@{ id = 'u1'; user = @{ descriptor = 'aad.other' } }) }
                (Invoke-One $_ $c).Checks.Status | Should -Be Evaluated
                $c.AdminGroups.Items = @()
                (Invoke-One $_ $c).Checks.Status | Should -Be Partial
            }
            It '<_> distinguishes an unresolved administrator from a service principal and an Entra member' -ForEach 'IAM003','IAM005' {
                $c = Get-AdminContext @()
                $c.AdminGroups.Items[0].members += @{ descriptor = 'aad.user'; origin = 'aad'; metaType = 'member' }
                $r = Invoke-One $_ $c
                $r.Checks.Status | Should -Be Evaluated
                $r.Findings | Should -BeNullOrEmpty
                $c.AdminGroups.Items[0].members += @{ descriptor = 'aad.missing'; origin = $null; metaType = $null; subjectKind = $null }
                $r = Invoke-One $_ $c
                $r.Findings | Should -BeNullOrEmpty
                $r.Checks.Status | Should -Be Partial
            }
            It 'reports a build service identity in an administrator group, ignores other service identities, is Partial on an unnamed one' {
                $r = Invoke-One IAM010 (Get-AdminContext @(
                        @{ descriptor = 'svc.b1'; name = 'Project Collection Build Service (o)'; via = '[o]\Ops' }
                        @{ descriptor = 'svc.pool'; name = 'Agent Pool Service (1)'; via = 'direct' }))
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings.Key | Should -Be 'svc.b1'
                $r.Findings.Detail | Should -Match 'through \[o\]\\Ops'
                (Invoke-One IAM010 (Get-AdminContext @(@{ descriptor = 'svc.x'; name = $null; via = 'direct' }))).Checks.Status | Should -Be 'Partial'
                $old = Get-AdminContext @(); $old.AdminGroups.Items[0].Remove('serviceMembers')
                (Invoke-One IAM010 $old).Checks.Status | Should -Be 'Partial'
            }
            It 'notes Entra groups without making the check Partial, and skips aadsp. members for inactivity' {
                $c = Get-AdminContext @() 2
                $c.UserEntitlements = @{ Status = 'Ok'; Items = @(@{ id = 'u1'; user = @{ descriptor = 'aad.other' } }) }
                $r = Invoke-One IAM002 $c
                $r.Checks.Status | Should -Be 'Evaluated'
                $r.Findings | Should -BeNullOrEmpty
                $r.Checks.Message | Should -Match 'Entra ID groups'
            }
        }
    }
}

Describe 'Collectors for phase 2' {
    It 'Get-AdoAdminGroup keeps service identities apart, names them by subject descriptor, and counts Entra groups' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            switch -Wildcard ($Uri.AbsolutePath) {
                '*/graph/groups' { @{ descriptor = 'vssgp.pca'; principalName = '[o]\Project Collection Administrators'; domain = 'x' } }
                '*/graph/users' { @{ descriptor = 'aad.a'; principalName = 'a@contoso.example'; origin = 'aad'; subjectKind = 'user' } }
                '*/Memberships/vssgp.pca' { @{ memberDescriptor = 'aad.a' }; @{ memberDescriptor = 'svc.one' }; @{ memberDescriptor = 'svc.two' }; @{ memberDescriptor = 'aadgp.team' } }
                '*/Memberships/aadgp.team' { }
                # Answers in another order than asked, and only for one of them: matched by subjectDescriptor.
                '*/_apis/identities' { @{ subjectDescriptor = 'svc.two'; providerDisplayName = 'Agent Pool Service (1)' }; @{ subjectDescriptor = 'svc.one'; providerDisplayName = 'Project Collection Build Service (o)' } }
            }
        }
        $group = InModuleScope adoscope { Get-AdoAdminGroup -Organization 'o' -Auth ([pscustomobject]@{}) }
        @($group.members.descriptor) | Should -Be 'aad.a'
        ($group.serviceMembers | Where-Object descriptor -eq 'svc.one').name | Should -Be 'Project Collection Build Service (o)'
        ($group.serviceMembers | Where-Object descriptor -eq 'svc.two').name | Should -Be 'Agent Pool Service (1)'
        $group.entraGroups | Should -Be 1
        Should -Invoke Invoke-AdoScopeListRequest -ModuleName adoscope -ParameterFilter { $Uri.Query -match 'subjectDescriptors=' } -Times 1 -Exactly
    }
    It 'Get-AdoAdminGroup returns nothing, without failing, when no administrator group is listed' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope { if ($Uri.AbsolutePath -like '*/graph/groups') { @{ descriptor = 'vssgp.x'; principalName = '[o]\Readers' } } }
        @(InModuleScope adoscope { Get-AdoAdminGroup -Organization 'o' -Auth ([pscustomobject]@{}) }).Count | Should -Be 0
    }
    It 'Get-AdoScopeContext makes project collections and Projects Partial for an expected project the identity cannot see' {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'alpha' }) }
        Mock Get-AdoBuildDefinition -ModuleName adoscope { @{ id = 1; name = 'def' } }
        $context = InModuleScope adoscope { Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'BuildDefinitions' -ExpectedProject 'alpha', 'beta' -WarningAction SilentlyContinue }
        $context.Collections.Projects.Status | Should -Be 'Partial'
        $context.Collections.Projects.UnreadProjects | Should -Be 'beta'
        $context.Collections.BuildDefinitions.Status | Should -Be 'Partial'
        $context.Collections.BuildDefinitions.UnreadProjects | Should -Be 'beta'
        # Found by GUID too; an explicit -Project scope is already enforced, so expectations outside it are ignored.
        (InModuleScope adoscope { Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'BuildDefinitions' -ExpectedProject 'p1' }).Collections.Projects.Status | Should -Be 'Ok'
        (InModuleScope adoscope { Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'BuildDefinitions' -Project 'alpha' -ExpectedProject 'beta' }).Collections.Projects.Status | Should -Be 'Ok'
    }
}
