BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:fixtures = Join-Path $PSScriptRoot '../Fixtures'
    $script:runArgs = @{ ContextPath = Join-Path $script:fixtures 'Context/sample.json'; CheckPath = Join-Path $script:fixtures 'Checks'; Quiet = $true; PassThru = $true }
}

Describe 'Report writers' {
    BeforeAll { $script:report = Invoke-AdoScope @runArgs }

    It 'creates SARIF 2.1.0 with rules and findings' {
        $sarif = InModuleScope adoscope -Parameters @{ Report = $report } { param($Report) ConvertTo-AdoScopeSarifReport -Report $Report | ConvertFrom-Json -Depth 20 }
        $sarif.'$schema' | Should -Be 'https://json.schemastore.org/sarif-2.1.0.json'
        $sarif.version | Should -Be '2.1.0'
        $sarif.runs.Count | Should -Be 1
        $sarif.runs[0].tool.driver.rules.Count | Should -Be 2
        $sarif.runs[0].results[0].level | Should -Be 'error'
        $sarif.runs[0].results[0].partialFingerprints.'adoscope/v2' | Should -Be $report.Findings[0].Fingerprint
    }

    It 'scores security results by actual severity without assigning security scores to cost' {
        $fresh = Invoke-AdoScope @runArgs
        $f = $fresh.Findings[0]
        $rule = $fresh.Rules | Where-Object Id -eq $f.CheckId
        $rule.Category = 'Pipelines'
        $rule.Standards = @('CICD-SEC-4')
        $rule.Severity = 'High'
        $cost = $fresh.Rules | Where-Object Id -ne $f.CheckId
        $cost.Category = 'Cost'
        $cost.Standards = @()
        $f.Severity = 'Medium'
        $sarif = InModuleScope adoscope -Parameters @{ Report = $fresh } { param($Report) ConvertTo-AdoScopeSarifReport -Report $Report | ConvertFrom-Json -Depth 20 }
        $run = $sarif.runs[0]
        $descriptor = $run.tool.driver.rules[$run.results[0].ruleIndex]
        $descriptor.id | Should -Be $f.CheckId
        ($descriptor.properties.tags -ccontains 'security') | Should -BeTrue
        $descriptor.properties.'security-severity' | Should -Be '5.5'
        $descriptor.defaultConfiguration.level | Should -Be 'warning'
        $run.results[0].level | Should -Be 'warning'
        $run.results[0].partialFingerprints.'adoscope/v2' | Should -Be $f.Fingerprint
        $other = $run.tool.driver.rules | Where-Object id -eq $cost.Id
        $other.properties.tags | Should -Not -Contain 'security'
        $other.properties.PSObject.Properties.Name | Should -Not -Contain 'security-severity'

        $high = $f.PSObject.Copy()
        $high.Severity = 'High'
        $fresh.Findings = @($f, $high)
        $mixed = InModuleScope adoscope -Parameters @{ Report = $fresh } { param($Report) ConvertTo-AdoScopeSarifReport -Report $Report | ConvertFrom-Json -Depth 20 }
        $run = $mixed.runs[0]
        $run.results.level | Should -Be 'warning', 'error'
        $run.results.properties.severity | Should -Be 'Medium', 'High'
        $run.tool.driver.rules[$run.results[0].ruleIndex].properties.PSObject.Properties.Name | Should -Not -Contain 'security-severity'
    }

    It 'represents suppressions and incomplete checks in SARIF' {
        $report.Findings[0].Suppressed = $true
        $report.Findings[0].SuppressionReason = 'Accepted test risk.'
        $sarif = InModuleScope adoscope -Parameters @{ Report = $report } { param($Report) ConvertTo-AdoScopeSarifReport -Report $Report | ConvertFrom-Json -Depth 20 }
        $sarif.runs[0].results[0].suppressions[0].status | Should -Be 'accepted'
        $sarif.runs[0].invocations[0].toolExecutionNotifications[0].descriptor.id | Should -Be 'TST002'
        # NotEvaluated is a coverage gap, not a tool failure.
        $sarif.runs[0].invocations[0].executionSuccessful | Should -BeTrue
    }

    It 'SARIF marks the run failed when a check errored, and locates findings by project id' {
        $fresh = Invoke-AdoScope @runArgs
        $fresh.Checks = @($fresh.Checks) + [pscustomobject]@{ CheckId = 'TST009'; Status = 'Error'; Message = 'Check TST009 failed: boom' }
        $sarif = InModuleScope adoscope -Parameters @{ Report = $fresh } { param($Report) ConvertTo-AdoScopeSarifReport -Report $Report | ConvertFrom-Json -Depth 20 }
        $sarif.runs[0].invocations[0].executionSuccessful | Should -BeFalse
        $f = $fresh.Findings[0]
        $sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri | Should -Match "/$([regex]::Escape($f.ProjectId))/"
        $sarif.runs[0].results[0].locations[0].logicalLocations[0].fullyQualifiedName | Should -Be "$($f.Project)/$($f.Resource)"
    }

    It 'HTML-encodes finding values and has no external references' {
        $report.Findings[0].Resource = '<script>alert(1)</script>'
        $html = InModuleScope adoscope -Parameters @{ Report = $report } { param($Report) ConvertTo-AdoScopeHtmlReport -Report $Report }
        $html | Should -Not -Match '<script>alert\(1\)</script>'
        $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $html | Should -Not -Match 'https?://'
    }

    It 'HTML exposes selectable full fingerprints and encoded finding keys' {
        $fresh = Invoke-AdoScope @runArgs
        $fresh.Findings[0].Key = '<setting>'
        $html = InModuleScope adoscope -Parameters @{ Report = $fresh } { param($Report) ConvertTo-AdoScopeHtmlReport -Report $Report }
        $html | Should -Match "<code[^>]*>$([regex]::Escape($fresh.Findings[0].Fingerprint))</code>"
        $html | Should -Match 'Key: <code>&lt;setting&gt;</code>'
        $html | Should -Not -Match '<setting>'
    }

    It 'HTML marks findings new since the baseline and hides suppressed ones until asked' {
        $fresh = Invoke-AdoScope @runArgs
        $fresh.Baseline = [pscustomobject]@{ New = 1; Existing = 0; Resolved = 0; Removed = 0; Unverified = 0 }
        $render = { InModuleScope adoscope -Parameters @{ Report = $fresh } { param($Report) ConvertTo-AdoScopeHtmlReport -Report $Report } }
        & $render | Should -Match "<tr data-suppressed='false' data-severity='[A-Za-z]+'><td class='nowrap'>beta</td>.*<span class='tag new'>New</span>"
        $fresh.Findings[0].Suppressed = $true
        $fresh.Findings[0].SuppressionReason = 'Accepted test risk.'
        $html = & $render
        $html | Should -Match "<details class='check' id='TST001'[^>]* hidden>"   # nothing open: the whole check is hidden
        $html | Should -Match "<tr data-index='TST001' hidden>"                    # and so is its index row
        $html | Should -Match "<tr data-suppressed='true' data-severity='[A-Za-z]+' class='suppressed' hidden>.*Suppressed</span> Accepted test risk\."
    }

    It 'HTML warns when the data is more than 7 days older than the report' {
        $fresh = Invoke-AdoScope @runArgs
        $render = { InModuleScope adoscope -Parameters @{ Report = $fresh } { param($Report) ConvertTo-AdoScopeHtmlReport -Report $Report } }
        $fresh.GeneratedAt = ([datetime]$fresh.Scope.CollectedAt).ToUniversalTime().AddDays(7).ToString('o')
        & $render | Should -Not -Match 'days old'
        $fresh.GeneratedAt = ([datetime]$fresh.Scope.CollectedAt).ToUniversalTime().AddDays(8).ToString('o')
        & $render | Should -Match 'Data is 8 days old'
    }

    It 'HTML renders a report in which every check is disabled' {
        $config = Join-Path $TestDrive 'all-disabled.psd1'
        Set-Content $config "@{ Checks = @{ Disabled = @('TST001', 'TST002') } }"
        $path = Join-Path $TestDrive 'all-disabled.html'
        Invoke-AdoScope @runArgs -ConfigPath $config -HtmlPath $path
        Get-Content $path -Raw | Should -Match '<p>No findings\.</p>'
    }

    It 'prints collected names without CI logging or workflow commands' {
        # A PAT display name is free text and lands in Resource and Detail; CI agents parse console lines.
        $report.Findings[0].Resource = 'alice/##vso[task.setvariable variable=X]1'
        $report.Findings[0].Detail = "Token '##VSO[task.uploadfile]/etc/passwd' ##[error]x"
        $report.Findings[0].Suppressed = $false
        ($report.Checks | Where-Object Status -ne 'Evaluated' | Select-Object -First 1).Message = "`n::set-env name=X::1"
        $lines = @(InModuleScope adoscope -Parameters @{ Report = $report } { param($Report) Show-AdoScopeConsoleReport -Report $Report 6>&1 } |
                ForEach-Object { "$_" -split "`n" })
        ($lines -join "`n") | Should -Not -Match '##(vso)?\['
        $lines | Where-Object { $_ -match '^\s*::' } | Should -BeNullOrEmpty
        ($lines -join "`n") | Should -Match 'task\.setvariable variable=X'   # still readable
    }
}

Describe 'adoscope CI wrapper exit codes' {
    BeforeAll {
        $script:pwsh = Join-Path $PSHOME 'pwsh'
        if ($IsWindows) { $script:pwsh += '.exe' }
        $script:wrapper = Join-Path $PSScriptRoot '../../adoscope.ps1'
        $script:context = Join-Path $script:fixtures 'Context/sample.json'
        $script:checks = Join-Path $script:fixtures 'Checks'
    }

    It 'returns <Code>' -ForEach @(
        @{ Code = 0; Arguments = @('-FailOn', 'None', '-AllowIncompleteCoverage') }
        @{ Code = 1; Arguments = @('-FailOn', 'High', '-AllowIncompleteCoverage') }
        @{ Code = 2; Arguments = @('-FailOn', 'None') }
        @{ Code = 3; Arguments = @('-ContextPath', 'missing.json') }
    ) {
        param($Code, $Arguments)
        $arguments = @('-NoProfile', '-File', $wrapper, '-ContextPath', $context, '-CheckPath', $checks, '-Quiet') + $Arguments
        if ($Code -eq 3) { $arguments = @('-NoProfile', '-File', $wrapper, '-ContextPath', 'missing.json', '-Quiet') }
        & $pwsh @arguments 2>$null
        $LASTEXITCODE | Should -Be $Code
    }

    It 'reads -FailOn case-insensitively' {
        # 'critical' used to become threshold -1: any finding failed the build.
        & $pwsh -NoProfile -File $wrapper -ContextPath $context -CheckPath $checks -Quiet -FailOn critical -AllowIncompleteCoverage 2>$null
        $LASTEXITCODE | Should -Be 0   # the only finding is High
    }
}
