BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
}

Describe 'ConvertTo-AdoScopeGateCheck' {
    BeforeAll {
        $script:approvalType = @{ id = '8C6F20A7-A545-4486-9777-F762FAFE0D4D'; name = 'Approval' }
        $script:taskType = @{ id = 'fe1de3ee-a436-41b4-bb20-f6eb4cb879a7'; name = 'Task Check' }
        $script:templateType = @{ id = '4020e66e-b0f3-47e1-bc88-48f3cc59b5f3'; name = 'ExtendsCheck' }
        $script:branchRef = @{ id = '86b05a0c-73e6-4f7d-b3cf-e38f3b39a75b'; name = 'evaluatebranchProtection'; version = '0.0.1' }
        $script:approver = @{ id = '00000000-0000-0000-0000-00000000000a'; displayName = 'Synthetic Approver' }
        $script:template = @{ repositoryType = 'git'; repositoryName = 'platform/templates'; repositoryRef = 'refs/heads/main'; templatePath = 'deploy.yml' }
    }

    It '<Case>: <Kind>/<State>' -ForEach @(
        @{ Case = 'approval excluding the requester, all approvers (min 0)'; Kind = 'approval'; State = 'pass'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = 0; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval the requester may give'; Kind = 'approval'; State = 'fail'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = 1; requesterCannotBeApprover = $false } } } }
        @{ Case = 'approval without approvers'; Kind = 'approval'; State = 'fail'; Check = { @{ type = $approvalType; settings = @{ approvers = @(); minRequiredApprovers = 0; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval requester setting as a string'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = 0; requesterCannotBeApprover = 'true' } } } }
        @{ Case = 'approval minimum above the approvers'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = 2; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval read without settings'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType } } }
        @{ Case = 'approval with null settings'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = $null } } }
        @{ Case = 'approval settings omitting the requester flag (service omits false)'; Kind = 'approval'; State = 'fail'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = 0 } } } }
        @{ Case = 'approval settings omitting the minimum (0: all approvers)'; Kind = 'approval'; State = 'pass'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval with a null minimum'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = $null; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval with a string minimum'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = '0'; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval with a negative minimum'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = -1; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval with a null requester flag'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver); minRequiredApprovers = 0; requesterCannotBeApprover = $null } } } }
        @{ Case = 'partial approval settings without approvers'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ requesterCannotBeApprover = $true; minRequiredApprovers = 0 } } } }
        @{ Case = 'partial approval settings with nothing in them'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{} } } }
        @{ Case = 'approval with an approver lacking an id'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; settings = @{ approvers = @($approver, @{ displayName = 'x' }); minRequiredApprovers = 0; requesterCannotBeApprover = $true } } } }
        @{ Case = 'approval in the lab shape (zero minimum, order, blocked list) excluding the requester'; Kind = 'approval'; State = 'pass'; Check = { @{ type = $approvalType; settings = @{ approvers = @(@{ id = $approver.id }); requesterCannotBeApprover = $true; executionOrder = 'anyOrder'; minRequiredApprovers = 0; blockedApprovers = @() } } } }
        @{ Case = 'approval in the lab shape as sent (requester may approve)'; Kind = 'approval'; State = 'fail'; Check = { @{ type = $approvalType; settings = @{ approvers = @(@{ id = $approver.id }); requesterCannotBeApprover = $false; executionOrder = 'anyOrder'; minRequiredApprovers = 0; blockedApprovers = @() } } } }
        @{ Case = 'approval named check of another type id'; Kind = 'unknown'; State = 'unknown'; Check = { @{ type = @{ id = '11111111-1111-1111-1111-111111111111'; name = 'Approval' }; settings = @{ approvers = @($approver); minRequiredApprovers = 0; requesterCannotBeApprover = $true } } } }
        @{ Case = 'branch control on protected qualified branches'; Kind = 'branchControl'; State = 'pass'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; displayName = 'Branch control'; inputs = @{ allowedBranches = 'refs/heads/main, refs/heads/release/v1'; ensureProtectionOfBranch = 'true' } } } } }
        @{ Case = 'branch control allowing every branch'; Kind = 'branchControl'; State = 'fail'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = '*'; ensureProtectionOfBranch = 'true'; allowUnknownStatusBranch = 'false' } } } } }
        @{ Case = 'branch control with a short branch name'; Kind = 'branchControl'; State = 'unknown'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = 'main'; ensureProtectionOfBranch = 'true' } } } } }
        @{ Case = 'branch control with a non-string branch list'; Kind = 'branchControl'; State = 'unknown'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = @('refs/heads/main'); ensureProtectionOfBranch = 'true' } } } } }
        @{ Case = 'branch control with an undecodable unknown-status input'; Kind = 'branchControl'; State = 'unknown'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = 'refs/heads/main'; ensureProtectionOfBranch = 'true'; allowUnknownStatusBranch = 'yes' } } } } }
        @{ Case = 'branch control on all branches, even without the protection input'; Kind = 'branchControl'; State = 'fail'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = 'refs/heads/*' } } } } }
        @{ Case = 'branch control not requiring protection'; Kind = 'branchControl'; State = 'fail'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = 'refs/heads/main'; ensureProtectionOfBranch = 'false' } } } } }
        @{ Case = 'branch control passing unknown protection'; Kind = 'branchControl'; State = 'fail'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = 'refs/heads/main'; ensureProtectionOfBranch = 'true'; allowUnknownStatusBranch = 'True' } } } } }
        @{ Case = 'branch control without the protection input'; Kind = 'branchControl'; State = 'unknown'; Check = { @{ type = $taskType; settings = @{ definitionRef = $branchRef; inputs = @{ allowedBranches = 'refs/heads/main' } } } } }
        @{ Case = 'branch control of an unsupported version'; Kind = 'branchControl'; State = 'unknown'; Check = { @{ type = $taskType; settings = @{ definitionRef = @{ id = $branchRef.id; version = '0.0.2' }; inputs = @{ allowedBranches = 'refs/heads/main'; ensureProtectionOfBranch = 'true' } } } } }
        @{ Case = 'business hours labelled as branch control'; Kind = 'other'; State = 'unknown'; Check = { @{ type = $taskType; settings = @{ definitionRef = @{ id = '445fde2f-6c39-441c-807f-8a59ff2e075f'; version = '0.0.1' }; displayName = 'Branch control'; inputs = @{} } } } }
        @{ Case = 'task check without settings'; Kind = 'unknown'; State = 'unknown'; Check = { @{ type = $taskType } } }
        @{ Case = 'required template naming repository, ref and path'; Kind = 'template'; State = 'pass'; Check = { @{ type = $templateType; settings = @{ extendsChecks = @($template) } } } }
        @{ Case = 'required template without a ref'; Kind = 'template'; State = 'unknown'; Check = { @{ type = $templateType; settings = @{ extendsChecks = @(@{ repositoryType = 'git'; repositoryName = 'r'; templatePath = 'deploy.yml' }) } } } }
        @{ Case = 'required template list empty'; Kind = 'template'; State = 'fail'; Check = { @{ type = $templateType; settings = @{ extendsChecks = @() } } } }
        @{ Case = 'exclusive lock'; Kind = 'other'; State = 'unknown'; Check = { @{ type = @{ id = '2ef31ad6-baa0-403a-8b45-2cbc9b4e5563'; name = 'ExclusiveLock' }; settings = @{} } } }
        @{ Case = 'approval with an undecodable disabled flag'; Kind = 'approval'; State = 'unknown'; Check = { @{ type = $approvalType; isDisabled = 'false'; settings = @{ approvers = @($approver); minRequiredApprovers = 0; requesterCannotBeApprover = $true } } } }
    ) {
        $check = & $Check
        $result = InModuleScope adoscope -Parameters @{ C = $check } { param($C) ConvertTo-AdoScopeGateCheck -Check $C }
        $result.kind | Should -Be $Kind
        $result.state | Should -Be $State
    }

    It 'classifies allowed branches <Value> as <Scope>' -ForEach @(
        @{ Value = 'refs/heads/main'; Scope = 'restricted' }
        @{ Value = 'refs/heads/main,refs/heads/releases/*'; Scope = 'restricted' }
        @{ Value = 'refs/heads/release-*'; Scope = 'restricted' }
        @{ Value = 'refs/heads/releases/*/hotfix'; Scope = 'restricted' }
        @{ Value = '*'; Scope = 'all' }
        @{ Value = 'refs/*'; Scope = 'all' }
        @{ Value = 'refs/heads/*'; Scope = 'all' }
        @{ Value = 'refs/heads/**'; Scope = 'all' }
        @{ Value = 'refs/heads*'; Scope = 'all' }
        @{ Value = 'refs/heads/main, *'; Scope = 'all' }
        @{ Value = 'refs/heads/main, main'; Scope = 'unknown' }
        @{ Value = 'releases/*'; Scope = 'unknown' }
        @{ Value = '*/main'; Scope = 'unknown' }
        @{ Value = 'refs/heads/*/hotfix'; Scope = 'unknown' }
        @{ Value = 'refs/heads/rel?'; Scope = 'unknown' }
        @{ Value = 'refs/tags/v1'; Scope = 'unknown' }
        @{ Value = 'refs/heads/'; Scope = 'unknown' }
        @{ Value = 'refs/heads//main'; Scope = 'unknown' }
        @{ Value = 'refs/heads/a..b'; Scope = 'unknown' }
        @{ Value = 'REFS/HEADS/*'; Scope = 'unknown' }
        @{ Value = ' , '; Scope = 'unknown' }
        @{ Value = ''; Scope = 'unknown' }
    ) {
        InModuleScope adoscope -Parameters @{ V = $Value } { param($V) Get-AdoScopeAllowedBranchScope -Value $V } | Should -Be $Scope
    }

    It 'passes branch control on scoped wildcards only with protection required and unknown status refused' {
        $state = InModuleScope adoscope -Parameters @{ R = $branchRef } {
            param($R) foreach ($allowUnknown in 'false', 'true') {
                (ConvertTo-AdoScopeGateCheck -Check @{ type = @{ id = 'fe1de3ee-a436-41b4-bb20-f6eb4cb879a7' }; settings = @{ definitionRef = $R
                            inputs = @{ allowedBranches = 'refs/heads/releases/*'; ensureProtectionOfBranch = 'true'; allowUnknownStatusBranch = $allowUnknown } } }).state
            }
        }
        $state | Should -Be @('pass', 'fail')
    }

    It 'drops a disabled check' {
        InModuleScope adoscope { ConvertTo-AdoScopeGateCheck -Check @{ isDisabled = $true; type = @{ id = '8c6f20a7-a545-4486-9777-f762fafe0d4d' } } } | Should -BeNullOrEmpty
    }
}

Describe 'Get-AdoGateProfile' {
    BeforeAll {
        # Synthetic, never a real token.
        $script:auth = InModuleScope adoscope {
            [pscustomobject]@{ Scheme = 'Basic'; Secret = (ConvertTo-AdoScopeSecureString -Value 'synthetic-pat'); Source = 'test' }
        }
        $script:approverId = '00000000-0000-0000-0000-0000000000aa'
        $script:routes = @{
            'environments' = @{ count = 2; value = @(@{ id = 1; name = 'prod' }, @{ id = 2; name = 'drifted' }) }
            'queues'       = @{ count = 3; value = @(
                    @{ id = 10; name = 'prod-q'; pool = @{ id = 5; name = 'prod-pool'; isHosted = $false } }
                    @{ id = 11; name = 'Azure Pipelines'; pool = @{ id = 9; name = 'Azure Pipelines'; isHosted = $true } }
                    @{ id = 12; name = 'unclassified'; pool = @{ id = 6; name = 'other-pool' } }
                ) }
            'environment/1' = @{ count = 1; value = @(@{ id = 7; type = @{ id = '8c6f20a7-a545-4486-9777-f762fafe0d4d'; name = 'Approval' }
                        resource = @{ type = 'environment'; id = '1'; name = 'prod' }
                        settings = @{ approvers = @(@{ id = $approverId; displayName = 'Synthetic Approver'; uniqueName = 'approver@contoso.example' }); minRequiredApprovers = 0; requesterCannotBeApprover = $true; instructions = 'call ops' } }) }
            # The API answering with another resource's check must not be credited to this one.
            'environment/2' = @{ count = 1; value = @(@{ id = 8; type = @{ id = '8c6f20a7-a545-4486-9777-f762fafe0d4d' }; resource = @{ type = 'environment'; id = '99' }; settings = @{} }) }
            'queue/10'      = @{ count = 0; value = @() }
        }
        function script:Get-Route([uri]$Uri) {
            if ($Uri.AbsolutePath -like '*/checks/configurations') {
                $q = [System.Web.HttpUtility]::ParseQueryString($Uri.Query)
                if ($q['$expand'] -ne 'settings') { throw "settings not expanded: $Uri" }
                return "$($q['resourceType'])/$($q['resourceId'])"
            }
            $Uri.Segments[-1]
        }
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'web' }) }
    }

    It 'reduces environment and self-hosted queue checks to states, isolating unreadable resources' {
        Mock Invoke-WebRequest -ModuleName adoscope {
            [pscustomobject]@{ StatusCode = 200; Content = ($script:routes[(Get-Route $Uri)] | ConvertTo-Json -Depth 10); Headers = @{ 'Content-Type' = @('application/json') } }
        }
        $context = InModuleScope adoscope -Parameters @{ A = $auth } {
            param($A) Get-AdoScopeContext -Organization 'o' -Auth $A -Collection 'Environments', 'GateProfiles' -WarningAction SilentlyContinue
        }
        $gates = $context.Collections.GateProfiles
        $gates.Status | Should -Be 'Partial'
        $byName = @{}; foreach ($i in $gates.Items) { $byName[$i.name] = $i }
        $byName.Keys | Sort-Object | Should -Be @('drifted', 'prod', 'prod-q', 'unclassified')   # hosted queue skipped
        $byName.prod.resourceType | Should -Be 'environment'
        $byName.prod._checks.kind | Should -Be 'approval'
        $byName.prod._checks.state | Should -Be 'pass'
        $byName.drifted._checks | Should -BeNullOrEmpty
        $byName.drifted._error | Should -Match 'not configured on environment 2'
        $byName['prod-q'].poolName | Should -Be 'prod-pool'
        $byName['prod-q']._checks.Count | Should -Be 0
        $byName['prod-q'].ContainsKey('_error') | Should -BeFalse
        $byName.unclassified._checks | Should -BeNullOrEmpty
        $byName.unclassified._error | Should -Match 'Microsoft-hosted'
        ($gates.Items | ConvertTo-Json -Depth 10) | Should -Not -Match "$approverId|Synthetic Approver|contoso|call ops"
        # Environments and GateProfiles share one read of each list and of each environment's checks.
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { (Get-Route $Uri) -eq 'environment/1' }
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { (Get-Route $Uri) -eq 'environments' }
    }

    It 'keeps self-hosted queues when the environment list is denied, and marks the project unread' {
        Mock Invoke-WebRequest -ModuleName adoscope {
            $route = Get-Route $Uri
            if ($route -eq 'environments') { return [pscustomobject]@{ StatusCode = 403; Content = '{"message":"denied"}'; Headers = @{ 'Content-Type' = @('application/json') } } }
            [pscustomobject]@{ StatusCode = 200; Content = ($script:routes[$route] | ConvertTo-Json -Depth 10); Headers = @{ 'Content-Type' = @('application/json') } }
        }
        $gates = InModuleScope adoscope -Parameters @{ A = $auth } {
            param($A) (Get-AdoScopeContext -Organization 'o' -Auth $A -Collection 'GateProfiles' -WarningAction SilentlyContinue).Collections.GateProfiles
        }
        $gates.Status | Should -Be 'Partial'
        $gates.UnreadProjects | Should -Be 'web'
        $gates.Error | Should -Match 'HTTP 403'
        @($gates.Items.resourceType | Sort-Object -Unique) | Should -Be @('queue')
        ($gates.Items | Where-Object name -eq 'prod-q')._checks.Count | Should -Be 0
    }

    It 'reads gates of declared service connections only, by id, and keeps no settings' {
        $sc = '6f1d6d3e-0000-4000-8000-0000000000e1'
        $script:routes.endpoints = @{ count = 2; value = @(@{ id = $sc; name = 'prod-deploy' }, @{ id = '6f1d6d3e-0000-4000-8000-0000000000e2'; name = 'other' }) }
        $script:routes["endpoint/$sc"] = @{ count = 1; value = @(@{ id = 9; type = @{ id = '8c6f20a7-a545-4486-9777-f762fafe0d4d' }; resource = @{ type = 'endpoint'; id = $sc }
                    settings = @{ approvers = @(@{ id = $approverId; displayName = 'Synthetic Approver' }); minRequiredApprovers = 0 } }) }
        Mock Invoke-WebRequest -ModuleName adoscope {
            [pscustomobject]@{ StatusCode = 200; Content = ($script:routes[(Get-Route $Uri)] | ConvertTo-Json -Depth 10); Headers = @{ 'Content-Type' = @('application/json') } }
        }
        $gates = InModuleScope adoscope -Parameters @{ A = $auth; T = "p1/endpoint/$($sc.ToUpperInvariant())" } {
            param($A, $T) (Get-AdoScopeContext -Organization 'o' -Auth $A -Collection 'GateProfiles' -GateEndpoint $T, 'p2/endpoint/6f1d6d3e-0000-4000-8000-0000000000e2' -WarningAction SilentlyContinue).Collections.GateProfiles
        }
        $endpoint = @($gates.Items | Where-Object resourceType -eq 'endpoint')
        $endpoint.name | Should -Be 'prod-deploy'   # the other connection is declared in another project only
        $endpoint._checks.kind | Should -Be 'approval'
        $endpoint._checks.state | Should -Be 'fail'   # requesterCannotBeApprover omitted: the requester can approve
        ($gates.Items | ConvertTo-Json -Depth 10) | Should -Not -Match "$approverId|Synthetic Approver"
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 0 -Exactly -ParameterFilter { (Get-Route $Uri) -like 'endpoint/*e2' }
    }

    It 'Invoke-AdoScope asks for the service connections PIP008 declares, and none when PIP008 is disabled' {
        $target = '875a82c7-875c-4866-8d69-e23b899cc5a9/endpoint/e351e60e-22a3-42c7-ba9d-4063cffc64e0'
        Mock Resolve-AdoScopeAuth -ModuleName adoscope { [pscustomobject]@{ Scheme = 'Basic'; Secret = $null; Source = 'test' } }
        Mock Get-AdoScopeContext -ModuleName adoscope { @{ SchemaVersion = 1; Organization = 'o'; CollectedAt = [datetime]'2026-12-13'; Collections = @{} } }
        $config = Join-Path $TestDrive 'pip008.psd1'
        "@{ Checks = @{ Parameters = @{ PIP008 = @{ resourceProfiles = @{ production = @('$target'); exclude = @('875a82c7-875c-4866-8d69-e23b899cc5a9/endpoint/11111111-2222-3333-4444-555555555555', '875a82c7-875c-4866-8d69-e23b899cc5a9/environment/3') } } } } }" | Set-Content $config
        Invoke-AdoScope -Organization 'o' -ConfigPath $config -Quiet -WarningAction SilentlyContinue
        Should -Invoke Get-AdoScopeContext -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { "$GateEndpoint" -eq $target }
        "@{ Checks = @{ Disabled = @('PIP008'); Parameters = @{ PIP008 = @{ resourceProfiles = @{ production = @('$target') } } } } }" | Set-Content $config
        Invoke-AdoScope -Organization 'o' -ConfigPath $config -Quiet -WarningAction SilentlyContinue
        Should -Invoke Get-AdoScopeContext -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { -not $GateEndpoint }
    }
}
