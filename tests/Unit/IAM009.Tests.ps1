BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:iam009 = InModuleScope adoscope -Parameters @{ Path = (Join-Path $PSScriptRoot '../../src/Checks/Identity') } {
        param($Path)
        Import-AdoScopeCheck -Path $Path | Where-Object Id -eq 'IAM009'
    }

    function New-IAM009Token {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns synthetic token metadata; does not issue a credential.')]
        param([hashtable]$Override = @{})
        $token = @{
            authorizationId = 'pat-1'; user = 'owner@example.test'; displayName = 'automation'
            isValid = $true; validFrom = '2026-01-01T00:00:00Z'; validTo = '2026-07-01T00:00:00Z'
            scope = 'vso.code_write'; token = 'never-emit-token-value'; alternateToken = 'never-emit-alternate-value'
        }
        foreach ($key in $Override.Keys) { $token[$key] = $Override[$key] }
        $token
    }

    function Invoke-IAM009Test {
        param([object[]]$Tokens = @(), [hashtable]$Overrides = @{}, [string]$Status = 'Ok')
        InModuleScope adoscope -Parameters @{ Check = $script:iam009; Tokens = $Tokens; Overrides = $Overrides; Status = $Status } {
            param($Check, $Tokens, $Overrides, $Status)
            $context = @{
                CollectedAt = '2026-06-01T00:00:00Z'
                Collections = @{ PersonalAccessTokens = @{ Status = $Status; Items = $Tokens } }
            }
            if ($Status -eq 'Missing') { $context.Collections.Clear() }
            Invoke-AdoScopeCheck -Check $Check -Context $context -Parameters @{ IAM009 = $Overrides }
        }
    }
}

Describe 'IAM009 scoped personal access tokens' {
    It 'reports each distinct sensitive scope without blanket read-scope alerts' {
        $token = New-IAM009Token @{ scope = " vso.code vso.build vso.packaging vso.project vso.variablegroups_read vso.serviceendpoint vso.extension.data_write VSO.CODE_WRITE`tvso.code_write`nvso.securefiles_read vso.security_manage " }
        $result = Invoke-IAM009Test -Tokens @($token)
        $result.Checks.Status | Should -Be 'Evaluated'
        @($result.Findings.Key) | Should -Be @('vso.code_write', 'vso.securefiles_read', 'vso.security_manage')
        @($result.Findings.ResourceId | Sort-Object -Unique) | Should -Be @('pat-1')
        $json = $result | ConvertTo-Json -Depth 10
        $json | Should -Not -Match 'never-emit-token-value|never-emit-alternate-value'
    }

    It 'skips revoked, expired, not-yet-valid and exact full-access tokens' {
        $tokens = @(
            (New-IAM009Token @{ isValid = $false; validTo = $null })
            (New-IAM009Token @{ validTo = '2026-05-01T00:00:00Z' })
            (New-IAM009Token @{ validTo = '2026-06-01T00:00:00Z' })
            (New-IAM009Token @{ validFrom = '2026-06-02T00:00:00Z' })
            (New-IAM009Token @{ scope = 'app_token' })
        )
        $result = Invoke-IAM009Test -Tokens $tokens
        $result.Checks.Status | Should -Be 'Evaluated'
        $result.Findings | Should -BeNullOrEmpty
    }

    It 'marks unsupported full-access representation <Scope> unknown and retains recognized sensitive scopes' -ForEach @(
        @{ Scope = 'vso.code_write APP_TOKEN'; Expected = @('vso.code_write') }
        @{ Scope = 'user_impersonation vso.code_write'; Expected = @('vso.code_write') }
        @{ Scope = 'user_impersonation'; Expected = @() }
        @{ Scope = ' app_token '; Expected = @() }
        @{ Scope = 'app_token app_token'; Expected = @() }
    ) {
        $result = Invoke-IAM009Test -Tokens @((New-IAM009Token @{ scope = $Scope }))
        $result.Checks.Status | Should -Be 'Partial'
        $result.Findings.Count | Should -Be $Expected.Count
        if ($Expected.Count) { @($result.Findings.Key) | Should -Be $Expected }
    }

    It 'uses exact configurable scopes and authorization ID exemptions rather than token names' {
        $tokens = @(
            (New-IAM009Token @{ authorizationId = 'approved'; scope = 'vso.code_write vso.wiki_write' })
            (New-IAM009Token @{ authorizationId = 'pat-2'; scope = 'vso.code_write vso.code_manage vso.wiki_write vso.wiki_write_extra' })
        )
        $result = Invoke-IAM009Test -Tokens $tokens -Overrides @{
            sensitiveScopes = @('vso.code_write', 'vso.code_manage', 'vso.wiki_write')
            allowedScopes = @('VSO.CODE_WRITE')
            exemptTokenIds = @('approved')
        }
        $result.Checks.Status | Should -Be 'Evaluated'
        @($result.Findings.Key) | Should -Be @('vso.code_manage', 'vso.wiki_write')
        @($result.Findings.ResourceId | Sort-Object -Unique) | Should -Be @('pat-2')
    }

    It 'preserves fingerprint identity across display-name and scope ordering changes' {
        $first = Invoke-IAM009Test -Tokens @((New-IAM009Token @{ scope = 'vso.code_write vso.build_execute' }))
        $second = Invoke-IAM009Test -Tokens @((New-IAM009Token @{ displayName = 'renamed'; user = 'renamed@example.test'; scope = 'VSO.BUILD_EXECUTE vso.code_write vso.code_write' }))
        @($first.Findings.Fingerprint) | Should -Be @($second.Findings.Fingerprint)
        @($first.Findings.Fingerprint | Sort-Object -Unique).Count | Should -Be 2
        $second.Findings[0].Resource | Should -Be 'renamed@example.test/renamed'
    }

    It 'keeps known findings while marking <Case> unknown' -ForEach @(
        @{ Case = 'unreadable metadata'; Override = @{ _error = 'never-emit-token-value' } }
        @{ Case = 'missing validity'; Override = @{ isValid = $null } }
        @{ Case = 'string validity'; Override = @{ isValid = 'true' } }
        @{ Case = 'missing expiry'; Override = @{ validTo = $null } }
        @{ Case = 'malformed expiry'; Override = @{ validTo = 'not-a-date' } }
        @{ Case = 'missing start'; Override = @{ validFrom = $null } }
        @{ Case = 'malformed start'; Override = @{ validFrom = 'not-a-date' } }
        @{ Case = 'reversed interval'; Override = @{ validFrom = '2026-08-01T00:00:00Z' } }
        @{ Case = 'missing scope'; Override = @{ scope = $null } }
        @{ Case = 'empty scope'; Override = @{ scope = '   ' } }
        @{ Case = 'wrong scope type'; Override = @{ scope = @('vso.code_write') } }
        @{ Case = 'malformed scope delimiters'; Override = @{ scope = 'vso.code_write,vso.build_execute' } }
        @{ Case = 'missing authorization ID'; Override = @{ authorizationId = $null } }
    ) {
        $result = Invoke-IAM009Test -Tokens @((New-IAM009Token), (New-IAM009Token $Override))
        $result.Checks.Status | Should -Be 'Partial'
        $result.Findings.Count | Should -Be 1
        $result.Findings[0].Key | Should -Be 'vso.code_write'
        ($result | ConvertTo-Json -Depth 10) | Should -Not -Match 'never-emit-token-value|never-emit-alternate-value'
    }

    It 'retains a known sensitive scope when a sibling scope is malformed without emitting the raw value' {
        $result = Invoke-IAM009Test -Tokens @((New-IAM009Token @{ scope = 'vso.code_write never-emit-token-value' }))
        $result.Checks.Status | Should -Be 'Partial'
        @($result.Findings.Key) | Should -Be @('vso.code_write')
        ($result | ConvertTo-Json -Depth 10) | Should -Not -Match 'never-emit-token-value'
    }

    It 'handles malformed records without losing a valid sibling finding' {
        $result = Invoke-IAM009Test -Tokens @($null, 'never-emit-token-value', (New-IAM009Token))
        $result.Checks.Status | Should -Be 'Partial'
        $result.Findings.Count | Should -Be 1
        ($result | ConvertTo-Json -Depth 10) | Should -Not -Match 'never-emit-token-value'
    }

    It 'uses authorization ID when optional display metadata is absent' {
        $result = Invoke-IAM009Test -Tokens @((New-IAM009Token @{ displayName = $null; user = $null }))
        $result.Checks.Status | Should -Be 'Evaluated'
        $result.Findings[0].Resource | Should -Be 'pat-1'
    }

    It 'does not claim complete coverage for collection status <Status>' -ForEach @(
        @{ Status = 'Partial'; Expected = 'Partial' }
        @{ Status = 'Forbidden'; Expected = 'NotEvaluated' }
        @{ Status = 'Failed'; Expected = 'NotEvaluated' }
        @{ Status = 'Missing'; Expected = 'NotEvaluated' }
    ) {
        $result = Invoke-IAM009Test -Status $Status
        $result.Checks.Status | Should -Be $Expected
        $result.Findings | Should -BeNullOrEmpty
    }

    It 'evaluates an explicitly empty successful inventory without findings' {
        $result = Invoke-IAM009Test
        $result.Checks.Status | Should -Be 'Evaluated'
        $result.Findings | Should -BeNullOrEmpty
    }

    It 'rejects wildcard profiles and exemptions before evaluation' {
        InModuleScope adoscope -Parameters @{ Check = $script:iam009 } {
            param($Check)
            $argsForCheck = @{ Check = $Check; Where = 'Config' }
            { Assert-AdoScopeParameterValue @argsForCheck -Override @{ sensitiveScopes = @('vso.*_write') } } | Should -Throw '*exact*scope names*'
            { Assert-AdoScopeParameterValue @argsForCheck -Override @{ allowedScopes = @('vso.code*') } } | Should -Throw '*exact*scope names*'
            { Assert-AdoScopeParameterValue @argsForCheck -Override @{ exemptTokenIds = @('pat-*') } } | Should -Throw '*exact authorization IDs*'
        }
    }
}
