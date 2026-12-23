BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:fixtures = Join-Path $PSScriptRoot '../Fixtures'
}

Describe 'Invoke-AdoScope with a config file' {
    BeforeAll {
        $script:report = Invoke-AdoScope -ContextPath "$fixtures/Context/org.json" -ConfigPath "$fixtures/Config/org.config.psd1" `
            -Quiet -PassThru
        function script:Get-Finding($Check, $Resource) { $report.Findings | Where-Object { $_.CheckId -eq $Check -and $_.Resource -eq $Resource } }
    }

    It 'skips disabled checks and lists them as Disabled' {
        ($report.Checks | Where-Object CheckId -eq 'SEC007').Status | Should -Be 'Disabled'
        $report.Findings.CheckId | Should -Not -Contain 'SEC007'
    }

    It 'applies parameter and severity overrides' {
        @($report.Findings | Where-Object CheckId -eq 'HYG001').Resource | Should -Be 'api-never-old'
        (Get-Finding 'PIP003' 'web-classic').Severity | Should -Be 'Medium'
    }

    It 'suppresses only what an active suppression matches' {
        (Get-Finding 'SEC001' 'api-generic').Suppressed | Should -BeTrue
        (Get-Finding 'SEC001' 'api-generic').SuppressionReason | Should -Be 'Accepted risk: read-only mirror credential.'
        (Get-Finding 'SEC001' 'web-azure-secret').Suppressed | Should -BeFalse
        (Get-Finding 'SEC002' 'web-azure-legacy').Suppressed | Should -BeFalse   # expired
    }

    It 'reports each suppression as Active, Expired or Unmatched' {
        ($report.Suppressions | ForEach-Object { "$($_.Check)=$($_.Status)" }) | Should -Be 'SEC001=Active', 'SEC002=Expired', 'PIP003=Unmatched'
    }

    It 'shows suppressed count and stale suppressions on the console' {
        $text = Invoke-AdoScope -ContextPath "$fixtures/Context/org.json" -ConfigPath "$fixtures/Config/org.config.psd1" 6>&1 | Out-String
        $text | Should -Not -Match '\[SEC001\].*api/api-generic'
        $text | Should -Match '\[SEC002\] Expired'
        $text | Should -Match '\[PIP003\] Unmatched'
        $text | Should -Match 'suppressed: 1 \| checks: \d+/\d+ fully evaluated'
    }
}

Describe 'ProductionPatterns' {
    BeforeAll {
        $script:context = Get-Content "$fixtures/Context/org.json" -Raw | ConvertFrom-Json -AsHashtable
        $project = @{ id = '00000000-0000-0000-0000-0000000000a1'; name = 'web' }
        $id = 100
        $context.Collections.Environments.Items = @(foreach ($name in 'Prod EU', 'prod1', 'eu_prd', 'prod-ok', 'staging', 'product-catalog', 'delivery', 'pre prod', 'pre-product', 'Pre Prod / Live', 'Esercizio') {
                @{ id = ($id++); name = $name; _project = $project; _checks = @() }
            })
        $script:path = Join-Path $TestDrive 'names.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        function script:Invoke-Named([string]$Config) {
            $arguments = @{ ContextPath = $path; Quiet = $true; PassThru = $true; WarningAction = 'SilentlyContinue' }
            if ($Config) { $arguments.ConfigPath = Join-Path $TestDrive 'names.psd1'; Set-Content $arguments.ConfigPath $Config }
            Invoke-AdoScope @arguments
        }
    }

    It 'names production-like environments that match no pattern, and only those' {
        $report = Invoke-Named
        @($report.Findings | Where-Object CheckId -eq 'PIP001').Resource | Should -Be 'prod-ok'
        $check = $report.Checks | Where-Object CheckId -eq 'PIP001'
        $check.Status | Should -Be 'Evaluated'
        $check.Message | Should -Match "^4 environments .*: 'eu_prd', 'Pre Prod / Live', 'Prod EU', 'prod1'\. If they"
    }

    It 'applies one list to every check with the parameter; the override of a check wins' {
        $report = Invoke-Named "@{ ProductionPatterns = @('Esercizio'); Checks = @{ Parameters = @{ PIP002 = @{ productionPatterns = @('staging') } } } }"
        @($report.Findings | Where-Object CheckId -eq 'PIP001').Resource | Should -Be 'Esercizio'
        @($report.Findings | Where-Object CheckId -eq 'PIP002').Resource | Should -Be 'staging'
        $rules = @($report.Rules | Where-Object { $_.Parameters.ContainsKey('productionPatterns') -and $_.Id -ne 'PIP002' })
        # PIP010 is NotEvaluated here (no facts) but still gets the list.
        $rules.Count | Should -Be 9
        @($rules | ForEach-Object { $_.Parameters.productionPatterns } | Sort-Object -Unique) | Should -Be 'Esercizio'
    }
}

Describe 'Import-AdoScopeConfig validation' {
    It 'rejects <Case>' -ForEach @(
        @{ Case = 'an unknown top-level key'; Body = "@{ Organisation = 'x' }"; Expected = '*unknown key(s): Organisation*' }
        @{ Case = 'an unknown check in Disabled'; Body = "@{ Checks = @{ Disabled = @('SEC999') } }"; Expected = "*unknown check 'SEC999'*" }
        @{ Case = 'a misspelled parameter'; Body = '@{ Checks = @{ Parameters = @{ HYG001 = @{ day = 30 } } } }'; Expected = '*unknown key(s): day*' }
        @{ Case = 'an invalid severity'; Body = "@{ Checks = @{ Severity = @{ PIP003 = 'Urgent' } } }"; Expected = "*invalid severity 'Urgent'*" }
        # Lowercase passed a case-insensitive check, then dropped out of the CI gate and the HTML order.
        @{ Case = 'a severity in the wrong case'; Body = "@{ Checks = @{ Severity = @{ PIP003 = 'critical' } } }"; Expected = "*invalid severity 'critical'*" }
        @{ Case = 'a suppression without Reason'; Body = "@{ Suppressions = @(@{ Check = 'SEC001'; ResourceId = 'x'; Expires = '2099-01-01' }) }"; Expected = '*needs a Reason*' }
        @{ Case = 'a suppression without target'; Body = "@{ Suppressions = @(@{ Check = 'SEC001'; Reason = 'r'; Expires = '2099-01-01' }) }"; Expected = '*Fingerprint or a ResourceId*' }
        @{ Case = 'a suppression with both Fingerprint and ResourceId'; Body = "@{ Suppressions = @(@{ Check = 'SEC001'; Fingerprint = 'f'; ResourceId = 'x'; Reason = 'r'; Expires = '2099-01-01' }) }"; Expected = '*either Fingerprint or ResourceId*' }
        @{ Case = 'a non-ISO expiry'; Body = "@{ Suppressions = @(@{ Check = 'SEC001'; ResourceId = 'x'; Reason = 'r'; Expires = '31/12/2099' }) }"; Expected = "*yyyy-MM-dd*" }
        @{ Case = 'negative days'; Body = '@{ Checks = @{ Parameters = @{ HYG001 = @{ days = -30 } } } }'; Expected = "*HYG001.days has invalid value '-30': expected a whole number >= 1*" }
        @{ Case = 'days as text'; Body = "@{ Checks = @{ Parameters = @{ HYG001 = @{ days = '30' } } } }"; Expected = '*HYG001.days*whole number*' }
        @{ Case = 'a non-boolean switch'; Body = "@{ Checks = @{ Parameters = @{ SEC003 = @{ allowSelfApproval = 'no' } } } }"; Expected = '*SEC003.allowSelfApproval*$true or $false*' }
        @{ Case = 'an unparsable version'; Body = "@{ Checks = @{ Parameters = @{ AGT002 = @{ minimumVersion = 'latest' } } } }"; Expected = '*minimumVersion must be a version*' }
        @{ Case = 'incoherent run counts'; Body = '@{ Checks = @{ Parameters = @{ REL001 = @{ runs = 5; minimumRuns = 10 } } } }'; Expected = '*minimumRuns (10) must not exceed runs (5)*' }
        @{ Case = 'a failure rate of 100% or more'; Body = '@{ Checks = @{ Parameters = @{ REL001 = @{ maxFailureRate = 30 } } } }'; Expected = '*fraction below 1*' }
        @{ Case = 'a project in two trust groups'; Body = "@{ Checks = @{ Parameters = @{ AGT001 = @{ trustGroups = @{ prod = @('web'); dev = @('web', 'api') } } } } }"; Expected = "*project 'web' is in trust groups*" }
        @{ Case = 'an empty ProductionPatterns'; Body = '@{ ProductionPatterns = @() }'; Expected = '*ProductionPatterns must list at least one*' }
        @{ Case = 'an invalid ProductionPatterns wildcard'; Body = "@{ ProductionPatterns = @('prod[') }"; Expected = '*ProductionPatterns*invalid wildcard*' }
        @{ Case = 'a single trust group'; Body = "@{ Checks = @{ Parameters = @{ AGT001 = @{ trustGroups = @{ prod = @('web') } } } } }"; Expected = '*at least two groups*' }
    ) {
        $path = Join-Path $TestDrive 'bad.config.psd1'
        Set-Content -LiteralPath $path -Value $Body
        { Invoke-AdoScope -ContextPath "$fixtures/Context/org.json" -ConfigPath $path 6>$null } | Should -Throw $Expected
    }
}

Describe 'Resolve-AdoScopeSuppression' {
    BeforeAll {
        $script:newFinding = {
            InModuleScope adoscope {
                $f = New-AdoScopeFinding -Project 'web' -Resource 'r' -ResourceId 'id-1' -Detail 'd'
                $f.CheckId = 'SEC001'
                $f.Fingerprint = Get-AdoScopeFingerprint -CheckId 'SEC001' -Project 'web' -ResourceId 'id-1'
                $f
            }
        }
    }

    It 'matches by fingerprint and stays active through the expiry day' {
        $finding = & $newFinding
        $status = InModuleScope adoscope -Parameters @{ F = $finding } {
            param($F)
            $s = @{ Check = 'SEC001'; Fingerprint = $F.Fingerprint; Reason = 'ok'; Expires = [datetime]'2026-06-30' }
            Resolve-AdoScopeSuppression -Finding $F -Suppression $s -Today ([datetime]'2026-06-30')
        }
        $status.Status | Should -Be 'Active'
        $finding.Suppressed | Should -BeTrue
    }

    It 'expires the day after Expires' {
        $finding = & $newFinding
        $status = InModuleScope adoscope -Parameters @{ F = $finding } {
            param($F)
            $s = @{ Check = 'SEC001'; Fingerprint = $F.Fingerprint; Reason = 'ok'; Expires = [datetime]'2026-06-30' }
            Resolve-AdoScopeSuppression -Finding $F -Suppression $s -Today ([datetime]'2026-07-01')
        }
        $status.Status | Should -Be 'Expired'
        $finding.Suppressed | Should -BeFalse
    }

    It 'does not match a ResourceId in another project' {
        $finding = & $newFinding
        $status = InModuleScope adoscope -Parameters @{ F = $finding } {
            param($F)
            $s = @{ Check = 'SEC001'; Project = 'api'; ResourceId = 'id-1'; Reason = 'ok'; Expires = [datetime]'2099-01-01' }
            Resolve-AdoScopeSuppression -Finding $F -Suppression $s
        }
        $status.Status | Should -Be 'Unmatched'
    }
}
