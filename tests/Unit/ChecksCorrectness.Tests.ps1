BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:fixture = Join-Path $PSScriptRoot '../Fixtures/Context/org.json'
    # A copy of the offline fixture changed by $Edit, audited; returns the report.
    function script:Invoke-Edited([scriptblock]$Edit, [string]$Name) {
        $context = Get-Content -LiteralPath $script:fixture -Raw | ConvertFrom-Json -AsHashtable -Depth 100
        & $Edit $context
        $path = Join-Path $TestDrive "$Name.json"
        $context | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $path
        Invoke-AdoScope -ContextPath $path -Quiet -PassThru -WarningAction SilentlyContinue
    }
    function script:Status($Report, [string]$Id) { ($Report.Checks | Where-Object CheckId -eq $Id).Status }
}

Describe 'Name matching does not depend on the culture' {
    BeforeAll {
        # Production environments named in upper case: under tr-TR, 'I' lowers to a dotless i.
        $script:upper = Join-Path $TestDrive 'upper.json'
        (Get-Content -LiteralPath $fixture -Raw) -creplace '"production"', '"PRODUCTION"' -creplace '"prod-eu"', '"PROD-EU"' | Set-Content -LiteralPath $upper
        $script:pwsh = (Get-Process -Id $PID).Path
        $script:manifest = (Resolve-Path (Join-Path $PSScriptRoot '../../adoscope.psd1')).Path
        # Each run in a fresh process: cultures in the given order, one line per culture with findings and statuses.
        function script:Invoke-InCulture([string[]]$Cultures) {
            $command = @"
`$ErrorActionPreference = 'Stop'
Import-Module '$($manifest.Replace("'", "''"))'
foreach (`$c in '$($Cultures -join "','")') {
    [cultureinfo]::CurrentCulture = `$c
    `$r = Invoke-AdoScope -ContextPath '$($upper.Replace("'", "''"))' -Quiet -PassThru -WarningAction SilentlyContinue
    (@(`$r.Findings | ForEach-Object { "`$(`$_.CheckId)/`$(`$_.Fingerprint)" } | Sort-Object) + @(`$r.Checks | ForEach-Object { "`$(`$_.CheckId)=`$(`$_.Status)" } | Sort-Object)) -join ';'
}
"@
            @(& $pwsh -NoProfile -Command $command)
        }
    }

    It 'gives the same findings and statuses under tr-TR and en-US, in either order and in a fresh process' {
        $english = @(Invoke-InCulture 'en-US')
        $turkish = @(Invoke-InCulture 'tr-TR')
        $both = Invoke-InCulture 'en-US', 'tr-TR'
        $reverse = Invoke-InCulture 'tr-TR', 'en-US'
        $english[0] | Should -Match 'PIP001/'   # the upper-case production environments are found
        $turkish[0] | Should -Be $english[0]
        $both | Should -Be $english[0], $english[0]
        $reverse | Should -Be $english[0], $english[0]
    }

    It 'restores the caller''s culture' {
        $before = [cultureinfo]::CurrentCulture
        try {
            [cultureinfo]::CurrentCulture = 'tr-TR'
            Invoke-AdoScope -ContextPath $fixture -Quiet -WarningAction SilentlyContinue
            [cultureinfo]::CurrentCulture.Name | Should -Be 'tr-TR'
        }
        finally { [cultureinfo]::CurrentCulture = $before }
    }
}

Describe 'Missing data is unknown, never clean' {
    It 'SEC005: one setting missing makes the check Partial and keeps the known findings' {
        $r = Invoke-Edited -Name 'sec005' -Edit {
            param($c)
            ($c.Collections.BuildGeneralSettings.Items | Where-Object { $_._project.name -eq 'api' }).Remove('enforceSettableVar')
        }
        Status $r 'SEC005' | Should -Be 'Partial'
        ($r.Checks | Where-Object CheckId -eq 'SEC005').Message | Should -Match "enforceSettableVar' of project 'api'"
        @($r.Findings | Where-Object CheckId -eq 'SEC005' | ForEach-Object { "$($_.Project):$($_.Key)" } | Sort-Object) |
            Should -Be 'api:enforceJobAuthScope', 'web:enforceJobAuthScopeForReleases'
    }

    It 'PIP005: a stage with manual approvals but no creator-approval flag is Partial, not compliant' {
        $r = Invoke-Edited -Name 'pip005' -Edit {
            param($c)
            foreach ($d in $c.Collections.ReleaseDefinitions.Items) { foreach ($s in @($d['environments'])) { if ($s -is [hashtable]) { $s.Remove('releaseCreatorCanBeApprover') } } }
        }
        Status $r 'PIP005' | Should -Be 'Partial'
        # The approval skip is an independent requirement: prod-us still reports it.
        @($r.Findings | Where-Object CheckId -eq 'PIP005' | ForEach-Object Key) | Should -Be 'skip-if-previous-approved'
    }

    It 'SEC008: an open-looking group with secrets but no permission summary is Partial' {
        $r = Invoke-Edited -Name 'sec008' -Edit {
            param($c)
            ($c.Collections.VariableGroups.Items | Where-Object name -eq 'web-secrets').Remove('_pipelinePermissions')
        }
        Status $r 'SEC008' | Should -Be 'Partial'
        @($r.Findings | Where-Object CheckId -eq 'SEC008' | ForEach-Object Resource) | Should -Be 'api-kv'
    }
}

Describe 'SEC003 reviewer policy evidence' {
    It 'does not count a deleted policy as protection' {
        $r = Invoke-Edited -Name 'sec003-deleted' -Edit {
            param($c)
            $policy = $c.Collections.Policies.Items | Where-Object { $_['type']?['id'] -eq 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' -and $_['settings']?['scope']?[0]?['repositoryId'] -eq '00000000-0000-0000-0000-0000000000r1' }
            $policy.isDeleted = $true
        }
        @($r.Findings | Where-Object CheckId -eq 'SEC003' | ForEach-Object Resource | Sort-Object) | Should -Be 'api-gw', 'api-svc', 'web-app', 'web-lib'
    }

    It 'reports a scope that differs from the branch only in case as unknown, not covered' {
        $r = Invoke-Edited -Name 'sec003-case' -Edit {
            param($c)
            $policy = $c.Collections.Policies.Items | Where-Object { $_['type']?['id'] -eq 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' -and $_['settings']?['scope']?[0]?['repositoryId'] -eq '00000000-0000-0000-0000-0000000000r1' }
            $policy.settings.scope[0].refName = 'refs/heads/MAIN'
        }
        Status $r 'SEC003' | Should -Be 'Partial'
        @($r.Findings | Where-Object CheckId -eq 'SEC003' | ForEach-Object Resource | Sort-Object) | Should -Be 'api-gw', 'api-svc', 'web-lib'
    }

    It 'treats a policy without creatorVoteCounts as unknown, not as forbidding self-approval' {
        $r = Invoke-Edited -Name 'sec003-vote' -Edit {
            param($c)
            $policy = $c.Collections.Policies.Items | Where-Object { $_['type']?['id'] -eq 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' -and $_['settings']?['scope']?[0]?['repositoryId'] -eq '00000000-0000-0000-0000-0000000000r1' }
            $policy.settings.Remove('creatorVoteCounts')
        }
        Status $r 'SEC003' | Should -Be 'Partial'
        @($r.Findings | Where-Object CheckId -eq 'SEC003' | ForEach-Object Resource) | Should -Not -Contain 'web-app'
    }
}
