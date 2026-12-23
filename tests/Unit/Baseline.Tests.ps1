BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:root = Join-Path $PSScriptRoot '../..'
    $script:contextPath = Join-Path $root 'tests/Fixtures/Context/org.json'
    $script:pwsh = (Get-Process -Id $PID).Path

    function script:Get-Identity([string]$CheckId, [string]$ResourceId, [string]$Project, [string]$Key) {
        InModuleScope adoscope -Parameters @{ A = @{ CheckId = $CheckId; ResourceId = $ResourceId; Project = $Project; Key = $Key } } { param($A) Get-AdoScopeFingerprint @A }
    }
    # Baseline = today's report minus the SEC009 findings (two variables), plus one finding that no
    # longer exists (SEC002 on the listed connection web-azure-wif; SEC002 is Evaluated) and one of a project outside today's scope.
    $script:web = '00000000-0000-0000-0000-0000000000a1'
    $script:fullPath = Join-Path $TestDrive 'full.json'
    Invoke-AdoScope -ContextPath $contextPath -JsonPath $fullPath -Quiet
    $baseline = Get-Content $fullPath -Raw | ConvertFrom-Json -AsHashtable
    $baseline.Findings = @($baseline.Findings | Where-Object { $_.CheckId -ne 'SEC009' }) +
    @(@{ CheckId = 'SEC002'; Project = 'web'; ProjectId = $web; Fingerprint = (Get-Identity SEC002 '00000000-0000-0000-0000-0000000000e4' $web) }, @{ CheckId = 'SEC001'; Project = 'archived'; Fingerprint = 'e' * 64 })
    $script:baselinePath = Join-Path $TestDrive 'baseline.json'
    $baseline | ConvertTo-Json -Depth 20 | Set-Content $baselinePath
}

Describe 'Invoke-AdoScope -BaselinePath' {
    It 'protects the approved baseline from <Output> via <Alias>' -ForEach @(
        @{ Output = 'JsonPath'; Alias = 'relative' }
        @{ Output = 'BaselineOutPath'; Alias = 'hardlink' }
    ) {
        $path = Join-Path $TestDrive "$Output.json"
        Copy-Item $baselinePath $path
        $before = Get-Content $path -Raw
        $destination = if ($Alias -eq 'relative') { Join-Path $TestDrive "./$Output.json" }
        else { (New-Item -ItemType HardLink -Path "$path.link" -Target $path).FullName }
        $outputs = @{ $Output = $destination }
        { Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path @outputs -Quiet } | Should -Throw '*separate output file*'
        Get-Content $path -Raw | Should -BeExactly $before
    }

    It 'can replace a separate existing output while reading the baseline' {
        $path = Join-Path $TestDrive 'separate.json'
        Set-Content $path 'old'
        Invoke-AdoScope -ContextPath $contextPath -BaselinePath $baselinePath -JsonPath $path -Quiet
        (Get-Content $path -Raw | ConvertFrom-Json).Baseline.Resolved | Should -Be 1
    }

    It 'does not resolve missing findings from a context older than the baseline' {
        $data = Get-Content $baselinePath -Raw | ConvertFrom-Json -AsHashtable
        $data.Scope.CollectedAt = ([datetimeoffset]$data.Scope.CollectedAt).AddHours(2).ToString('o')
        $path = Join-Path $TestDrive 'newer.json'
        $data | ConvertTo-Json -Depth 20 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru
        $report.Baseline.Resolved | Should -Be 0
        $report.Baseline.Unverified | Should -Be 2
    }

    It 'marks known findings, counts new and resolved ones' {
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $baselinePath -Quiet -PassThru
        @($report.Findings | Where-Object { -not $_.InBaseline }).CheckId | Should -Be 'SEC009', 'SEC009'
        $report.Baseline.New | Should -Be 2
        $report.Baseline.Resolved | Should -Be 1
        $report.Baseline.Unverified | Should -Be 1   # project 'archived' is not in scope: not proof of a fix
        $report.Baseline.Existing | Should -Be (@($report.Findings).Count - 2)
    }

    It 'counts a finding as removed, not resolved, when its resource left a list that still answers 200' {
        # The audit identity lost its role on every service connection but one; a filtered list is not an error.
        $context = Get-Content $contextPath -Raw | ConvertFrom-Json -AsHashtable
        # ServiceConnectionUsage still lists them (SEC019 reads both): only the first required collection counts.
        $context.Collections.ServiceConnections = @{ Status = 'Ok'; Error = $null; Items = @($context.Collections.ServiceConnections.Items | Where-Object { $_.id -like '*e7' }) }
        $path = Join-Path $TestDrive 'filtered.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $path -BaselinePath $fullPath -Quiet -PassThru -WarningAction SilentlyContinue
        ($report.Checks | Where-Object CheckId -eq 'SEC002').Status | Should -Be 'Evaluated'
        $report.Baseline.Resolved | Should -Be 0
        $report.Baseline.Removed | Should -BeGreaterThan 0
    }

    It 'counts a finding as resolved when its resource is still listed and now compliant' {
        $context = Get-Content $contextPath -Raw | ConvertFrom-Json -AsHashtable
        ($context.Collections.ServiceConnections.Items | Where-Object { $_.id -like '*e2' }).authorization.scheme = 'WorkloadIdentityFederation'
        $path = Join-Path $TestDrive 'fixed.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $path -BaselinePath $fullPath -Quiet -PassThru -WarningAction SilentlyContinue
        $report.Baseline.Resolved | Should -Be 1
        $report.Baseline.Removed | Should -Be 0
    }

    It 'does not resolve anything from a list that cannot be empty' {
        $context = Get-Content $contextPath -Raw | ConvertFrom-Json -AsHashtable
        $context.Collections.GitPermissions.Items = @()
        $path = Join-Path $TestDrive 'no-acl.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $path -BaselinePath $fullPath -Quiet -PassThru -WarningAction SilentlyContinue
        ($report.Checks | Where-Object CheckId -in 'SEC015', 'SEC016').Status | Should -Be 'Partial', 'Partial'
        $report.Baseline.Resolved + $report.Baseline.Removed | Should -Be 0
        $report.Baseline.Unverified | Should -BeGreaterThan 0
    }

    It 'does not resolve <CheckId> when <Case>' -ForEach @(
        @{ CheckId = 'SEC019'; Case = 'the environment of the deployment is hidden'; Change = { param($c) $c.EnvironmentDeployments.Items = @($c.EnvironmentDeployments.Items | Where-Object id -ne 21) } }
        @{ CheckId = 'PIP009'; Case = 'the environment that made the pipeline production is hidden'; Change = { param($c) $c.EnvironmentDeployments.Items = @($c.EnvironmentDeployments.Items | Where-Object id -ne 21) } }
        @{ CheckId = 'SEC017'; Case = 'the branch is gone'; Change = { param($c) foreach ($r in $c.BranchRefs.Items) { $r.refs = @($r.refs | Where-Object { $_ -notlike '*release*' }) } }
            Config = '@{ Checks = @{ Parameters = @{ SEC017 = @{ branchPatterns = @("refs/heads/release/*"); includeDefaultBranch = $false } } } }' }
        @{ CheckId = 'SEC020'; Case = 'the disabled stream is deleted'; Change = { param($c) foreach ($s in $c.AuditStreams.Items) { if ($s.status -like 'disabled*') { $s.status = 'deleted' } } } }
        @{ CheckId = 'SEC002'; Case = 'a shared connection is listed under its other project first'; Change = { param($c) $i = $c.ServiceConnections.Items; $c.ServiceConnections.Items = @($i[1], $i[0]) + @($i | Select-Object -Skip 2) } }
    ) {
        $checks = New-Item -ItemType Directory (Join-Path $TestDrive "only-$CheckId")
        Get-ChildItem (Join-Path $root 'src/Checks') -Recurse -Filter "$CheckId.ps1" | Copy-Item -Destination $checks
        $run = @{ CheckPath = $checks.FullName; Quiet = $true; PassThru = $true; WarningAction = 'SilentlyContinue' }
        if ($_['Config']) { $run.ConfigPath = Join-Path $TestDrive "$CheckId.psd1"; Set-Content $run.ConfigPath $_.Config }
        $context = Get-Content $contextPath -Raw | ConvertFrom-Json -AsHashtable
        # Complete the sample where it is incomplete on purpose, so that both runs are Evaluated.
        $c = $context.Collections
        foreach ($d in $c.BuildDefinitions.Items) { if ($d['variables'] -is [hashtable]) { foreach ($v in $d.variables.Values) { if (-not $v.ContainsKey('allowOverride')) { $v.allowOverride = $false } } } }
        foreach ($s in $c.BuildGeneralSettings.Items) { $s.enforceSettableVar = $true }
        if ($CheckId -eq 'SEC017') { $c.BranchRefs.Items = @($c.BranchRefs.Items | Select-Object -First 1); $c.Policies.Items = @() }
        $c.ServiceConnections.Items = @($c.ServiceConnections.Items | Where-Object { $_['_project'] })
        $before = Join-Path $TestDrive "$CheckId-before.json"; $after = Join-Path $TestDrive "$CheckId-after.json"; $baseline = Join-Path $TestDrive "$CheckId-baseline.json"
        $context | ConvertTo-Json -Depth 50 | Set-Content $before
        $first = Invoke-AdoScope @run -ContextPath $before -BaselineOutPath $baseline
        $first.Findings.Count | Should -BeGreaterThan 0
        & $Change $c
        $context | ConvertTo-Json -Depth 50 | Set-Content $after
        $report = Invoke-AdoScope @run -ContextPath $after -BaselinePath $baseline
        $report.Baseline.Resolved | Should -Be 0
        $report.Baseline.Removed + $report.Baseline.Unverified | Should -BeGreaterThan 0
    }

    It 'knows the resource id of every finding in the sample, so a fix can be told from a removal' {
        # A new check whose ResourceId has another form must be added to Get-AdoScopeListedResource.
        $unknown = InModuleScope adoscope -Parameters @{ Path = $contextPath } {
            param($Path)
            $context = Import-AdoScopeContext -Path $Path
            $checks = @(Import-AdoScopeCheck -Path $script:CheckRoot)
            foreach ($group in (Invoke-AdoScopeCheck -Check $checks -Context $context -WarningAction SilentlyContinue).Findings | Group-Object CheckId) {
                $check = $checks | Where-Object Id -eq $group.Name
                $listed = @(Get-AdoScopeListedResource -Context $context -Check $check -Parameters $check.Parameters)
                foreach ($f in $group.Group) {
                    if (-not @($listed | Where-Object { $_.Id -eq $f.ResourceId -and (-not $f.ProjectId -or $_.ProjectId -eq $f.ProjectId) -and ($null -eq $_.Keys -or $f.Key -in $_.Keys) })) { "$($f.CheckId) $($f.ResourceId) $($f.Key)" }
                }
            }
        }
        $unknown | Should -BeNullOrEmpty
    }

    It 'writes SARIF baselineState' {
        $sarifPath = Join-Path $TestDrive 'b.sarif'
        Invoke-AdoScope -ContextPath $contextPath -BaselinePath $baselinePath -SarifPath $sarifPath -Quiet
        $results = (Get-Content $sarifPath -Raw | ConvertFrom-Json).runs[0].results
        @($results | Where-Object baselineState -eq 'new').ruleId | Should -Be 'SEC009', 'SEC009'
        @($results | Where-Object baselineState -eq 'unchanged').Count | Should -Be ($results.Count - 2)
    }

    It 'rejects a baseline from another organization' {
        $other = Join-Path $TestDrive 'other.json'
        (Get-Content $baselinePath -Raw) -replace '"contoso-sample"', '"someone-else"' | Set-Content $other
        { Invoke-AdoScope -ContextPath $contextPath -BaselinePath $other -Quiet } | Should -Throw "*belongs to organization 'someone-else'*"
    }

    It 'rejects a file that is not an adoscope report' {
        $bad = Join-Path $TestDrive 'bad.json'
        '{ "Findings": [] }' | Set-Content $bad
        { Invoke-AdoScope -ContextPath $contextPath -BaselinePath $bad -Quiet } | Should -Throw '*not an adoscope JSON report*'
    }

    It 'does not count findings as resolved when <Case>' -ForEach @(
        @{ Case = 'their collection became unreadable (403)'; Config = $null; Forbid = 'ServiceConnections' }
        @{ Case = 'the check was disabled'; Config = "@{ Checks = @{ Disabled = @('SEC001', 'SEC002') } }"; Forbid = $null }
        @{ Case = 'a threshold changed'; Config = '@{ Checks = @{ Parameters = @{ HYG001 = @{ days = 365 } } } }'; Forbid = $null }
    ) {
        $context = Get-Content $contextPath -Raw | ConvertFrom-Json -AsHashtable
        if ($Forbid) { $context.Collections[$Forbid] = @{ Status = 'Forbidden'; Items = @(); Error = 'HTTP 403' } }
        $changedContext = Join-Path $TestDrive 'changed.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $changedContext
        $arguments = @{ ContextPath = $changedContext; BaselinePath = $fullPath; Quiet = $true; PassThru = $true; WarningAction = 'SilentlyContinue' }
        if ($Config) { $arguments.ConfigPath = Join-Path $TestDrive 'c.psd1'; Set-Content $arguments.ConfigPath $Config }
        $report = Invoke-AdoScope @arguments
        $report.Baseline.Resolved | Should -Be 0
        $report.Baseline.Unverified | Should -BeGreaterThan 0
    }

    It 'keeps SEC017 findings unverified when only the case of the branch filter changes' {
        $config = Join-Path $TestDrive 'release.psd1'
        $previous = Join-Path $TestDrive 'release.json'
        $settings = '@{ Checks = @{ Parameters = @{ SEC017 = @{ branchPatterns = @("refs/heads/release/*"); includeDefaultBranch = $false } } } }'
        Set-Content $config $settings
        $before = Invoke-AdoScope -ContextPath $contextPath -ConfigPath $config -JsonPath $previous -Quiet -PassThru
        $release = @($before.Findings | Where-Object CheckId -eq 'SEC017')
        $release.Count | Should -BeGreaterThan 0
        Set-Content $config ($settings.Replace('heads/release/', 'heads/Release/'))
        $report = Invoke-AdoScope -ContextPath $contextPath -ConfigPath $config -BaselinePath $previous -Quiet -PassThru
        $report.Baseline.Resolved | Should -Be 0
        $report.Baseline.Unverified | Should -Be $release.Count
    }

    It 'does not resolve a finding that lost its project because the id is listed in some project' {
        $data = Get-Content $baselinePath -Raw | ConvertFrom-Json -AsHashtable
        $data.Findings += @{ CheckId = 'SEC002'; Fingerprint = (Get-Identity SEC002 '00000000-0000-0000-0000-0000000000e4') }
        $path = Join-Path $TestDrive 'projectless.json'
        $data | ConvertTo-Json -Depth 20 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru
        $report.Baseline.Resolved | Should -Be 1   # only the one with its project
        $report.Baseline.Removed | Should -Be 1
    }

    It 'does not count a finding without project as resolved when the project scope narrowed' {
        # AGT001 reports pools (no project) from project data: a narrower -Project can hide it.
        $context = Get-Content $contextPath -Raw | ConvertFrom-Json -AsHashtable
        $context.Collections.Projects.Items = @($context.Collections.Projects.Items | Where-Object { $_.name -eq 'api' })
        $narrow = Join-Path $TestDrive 'narrow.json'
        $context | ConvertTo-Json -Depth 50 | Set-Content $narrow
        $report = Invoke-AdoScope -ContextPath $narrow -BaselinePath $baselinePath -Quiet -PassThru -WarningAction SilentlyContinue
        $report.Baseline.Resolved | Should -Be 0   # projectless findings are gone, but not proven fixed
    }

    It 'does not count a suppressed finding as new, like the CI gate' {
        # api-generic (SEC001) is suppressed by the fixture config and absent from this baseline.
        # The baseline comes from a run with the same config (it raises PIP003 to Medium).
        $config = Join-Path $root 'tests/Fixtures/Config/org.config.psd1'
        $withConfig = Join-Path $TestDrive 'full-config.json'
        Invoke-AdoScope -ContextPath $contextPath -ConfigPath $config -JsonPath $withConfig -Quiet -WarningAction SilentlyContinue
        $baseline = Get-Content $withConfig -Raw | ConvertFrom-Json -AsHashtable
        $baseline.Findings = @($baseline.Findings | Where-Object { -not ($_.CheckId -eq 'SEC001' -and $_.Resource -eq 'api-generic') })
        $path = Join-Path $TestDrive 'without-suppressed.json'
        $baseline | ConvertTo-Json -Depth 20 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $contextPath -ConfigPath $config -BaselinePath $path -Quiet -PassThru -WarningAction SilentlyContinue
        $report.Baseline.New | Should -Be 0
    }

    It 'counts a suppressed finding neither as new nor as existing, so both add up to the open findings' {
        # api-generic (SEC001) is in the full baseline and suppressed by the fixture config.
        $config = Join-Path $root 'tests/Fixtures/Config/org.config.psd1'
        $report = Invoke-AdoScope -ContextPath $contextPath -ConfigPath $config -BaselinePath $fullPath -Quiet -PassThru -WarningAction SilentlyContinue
        $report.Baseline.New + $report.Baseline.Existing | Should -Be @($report.Findings | Where-Object { -not $_.Suppressed }).Count
    }

    It 'does not count a finding without project as resolved against a baseline that did not record its projects' {
        # Reports before 0.3.0 have no Scope and no SchemaVersion; their fingerprints are the schema 1 ones.
        $baseline = Get-Content $baselinePath -Raw | ConvertFrom-Json -AsHashtable
        $baseline.Remove('Scope'); $baseline.Remove('SchemaVersion')
        foreach ($f in $baseline.Findings) { if ($f['LegacyFingerprint']) { $f.Fingerprint = $f.LegacyFingerprint } }
        $path = Join-Path $TestDrive 'no-scope.json'
        $baseline | ConvertTo-Json -Depth 20 | Set-Content $path
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru -WarningAction SilentlyContinue
        $report.Baseline.Resolved | Should -Be 0
    }
}

Describe 'Baseline governance (report schema 2)' {
    BeforeAll {
        function script:Write-Baseline([scriptblock]$Change, [string]$Name) {
            $data = Get-Content $fullPath -Raw | ConvertFrom-Json -AsHashtable
            & $Change $data
            $path = Join-Path $TestDrive $Name
            $data | ConvertTo-Json -Depth 20 | Set-Content $path
            $path
        }
    }

    It 'a schema 1 baseline accepts whole resources: a new variable on a listed resource is accepted too' {
        # Schema 1 had one SEC009 finding for the group; today there is one per variable.
        $path = Write-Baseline -Name 'v1.json' -Change {
            param($d)
            $d.SchemaVersion = 1
            $d.Findings = @($d.Findings | Where-Object { -not ($_.CheckId -eq 'SEC009' -and $_.Key -eq 'Endpoint') })
            foreach ($f in $d.Findings) { $f.Fingerprint = $f.LegacyFingerprint }
        }
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru -WarningVariable warnings -WarningAction SilentlyContinue
        $report.Baseline.New | Should -Be 0
        ($warnings -join ' ') | Should -Match 'accepts whole resources'
    }

    It 'a schema 2 baseline accepts single items: a new variable on a listed resource is new' {
        $path = Write-Baseline -Name 'v2.json' -Change { param($d) $d.Findings = @($d.Findings | Where-Object { -not ($_.CheckId -eq 'SEC009' -and $_.Key -eq 'Endpoint') }) }
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru
        @($report.Findings | Where-Object { -not $_.InBaseline }).Key | Should -Be 'Endpoint'
    }

    It 'does not accept as debt a finding that was suppressed in the baseline' {
        $path = Write-Baseline -Name 'suppressed.json' -Change { param($d) ($d.Findings | Where-Object CheckId -eq 'SEC004').Suppressed = $true }
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru
        @($report.Findings | Where-Object { -not $_.InBaseline }).CheckId | Should -Be 'SEC004'
    }

    It 'BaselineExpires: valid through its day, then nothing is accepted debt' {
        $config = Join-Path $TestDrive 'expires.psd1'
        Set-Content $config "@{ BaselineExpires = '2026-06-30' }"
        foreach ($case in @(@{ Today = '2026-06-30'; New = 0; Expired = $false }, @{ Today = '2026-07-01'; New = 47; Expired = $true })) {
            $result = InModuleScope adoscope -Parameters @{ C = $case; Ctx = $contextPath; B = $fullPath; Cfg = $config } {
                param($C, $Ctx, $B, $Cfg)
                $report = Invoke-AdoScope -ContextPath $Ctx -ConfigPath $Cfg -Quiet -PassThru -WarningAction SilentlyContinue
                Resolve-AdoScopeBaseline -Report $report -Context (Import-AdoScopeContext -Path $Ctx) -Check @(Import-AdoScopeCheck -Path $script:CheckRoot) -Path $B -Expires ([datetime]'2026-06-30') -Today ([datetime]$C.Today) -WarningAction SilentlyContinue
            }
            $result.Expired | Should -Be $case.Expired
            if ($case.Expired) { $result.Existing | Should -Be 0; $result.New | Should -BeGreaterThan 0 } else { $result.New | Should -Be 0 }
        }
    }

    It '-BaselineOutPath keeps only the comparison fields, and works as a baseline' {
        $path = Join-Path $TestDrive 'baseline-out.json'
        Invoke-AdoScope -ContextPath $contextPath -BaselineOutPath $path -Quiet
        $data = Get-Content $path -Raw | ConvertFrom-Json
        $data.Kind | Should -Be 'Baseline'
        @($data.PSObject.Properties.Name) | Should -Be 'Tool', 'SchemaVersion', 'Kind', 'Version', 'Organization', 'GeneratedAt', 'Scope', 'Rules', 'Findings'
        @($data.Findings | ForEach-Object { $_.PSObject.Properties.Name } | Sort-Object -Unique) | Should -Be 'CheckId', 'Fingerprint', 'Key', 'Project', 'ProjectId', 'Severity', 'Suppressed'
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet -PassThru
        $report.Baseline.New | Should -Be 0
        $report.Baseline.Resolved + $report.Baseline.Unverified | Should -Be 0
    }

    It 'counts a finding whose severity rose since the baseline as new; a baseline without severities accepts it' {
        $finding = (Get-Content $fullPath -Raw | ConvertFrom-Json).Findings | Where-Object Severity -ne 'Info' | Select-Object -First 1
        $order = @('Info', 'Low', 'Medium', 'High', 'Critical')
        $lower = $order[$order.IndexOf([string]$finding.Severity) - 1]
        $escalated = Write-Baseline -Name 'escalated.json' -Change { param($d) ($d.Findings | Where-Object Fingerprint -eq $finding.Fingerprint).Severity = $lower }
        $report = Invoke-AdoScope -ContextPath $contextPath -BaselinePath $escalated -Quiet -PassThru
        @($report.Findings | Where-Object { -not $_.InBaseline }).Fingerprint | Should -Be $finding.Fingerprint
        $report.Baseline.New | Should -Be 1
        $noSeverity = Write-Baseline -Name 'no-severity.json' -Change { param($d) foreach ($f in $d.Findings) { $f.Remove('Severity') } }
        (Invoke-AdoScope -ContextPath $contextPath -BaselinePath $noSeverity -Quiet -PassThru).Baseline.New | Should -Be 0
    }

    It 'keeps finding identity when a project is renamed' {
        $renamed = Join-Path $TestDrive 'renamed.json'
        (Get-Content $contextPath -Raw) -replace '"name": "api"', '"name": "api-v2"' | Set-Content $renamed
        $before = Invoke-AdoScope -ContextPath $contextPath -Quiet -PassThru -WarningAction SilentlyContinue
        $after = Invoke-AdoScope -ContextPath $renamed -Quiet -PassThru -WarningAction SilentlyContinue
        $id = { param($r) @($r.Findings | Where-Object CheckId -eq 'SEC009').Fingerprint | Sort-Object }
        @(& $id $after) | Should -Be @(& $id $before)
    }

    It 'resolves by project id: a renamed project proves a fix, a new project with the old name does not' {
        # A gone SEC009 finding on group 13 of project 'api' (id ...a2); SEC009 is Evaluated in every run below.
        $path = Write-Baseline -Name 'with-gone.json' -Change {
            param($d) $d.Findings += @{ CheckId = 'SEC009'; Project = 'api'; ProjectId = '00000000-0000-0000-0000-0000000000a2'; Key = 'Gone'; Fingerprint = (Get-Identity SEC009 '13' '00000000-0000-0000-0000-0000000000a2' 'Gone') }
        }
        $renamed = Join-Path $TestDrive 'renamed2.json'
        (Get-Content $contextPath -Raw) -replace '"name": "api"', '"name": "api-v2"' | Set-Content $renamed
        # Compare with the same run without the injected row: only that row may change the count.
        $resolved = { param($Context, $Baseline) (Invoke-AdoScope -ContextPath $Context -BaselinePath $Baseline -Quiet -PassThru -WarningAction SilentlyContinue).Baseline.Resolved }
        (& $resolved $renamed $path) - (& $resolved $renamed $fullPath) | Should -Be 1
        $reused = Join-Path $TestDrive 'reused.json'
        (Get-Content $contextPath -Raw) -replace '0000000000a2', '0000000000b2' | Set-Content $reused   # same name 'api', new project
        (& $resolved $reused $path) - (& $resolved $reused $fullPath) | Should -Be 0
    }

    It 'rejects a baseline of a newer report schema' {
        $path = Write-Baseline -Name 'future.json' -Change { param($d) $d.SchemaVersion = 99 }
        { Invoke-AdoScope -ContextPath $contextPath -BaselinePath $path -Quiet } | Should -Throw "*SchemaVersion '99'*"
    }
}

Describe 'adoscope.ps1 -FailOn with a baseline' {
    It 'exits <Exit> when <Case>' -ForEach @(
        @{ Case = 'the only new finding is Critical and FailOn is High'; Baseline = 'baseline'; FailOn = 'High'; Exit = 1 }
        @{ Case = 'nothing is new'; Baseline = 'full'; FailOn = 'Low'; Exit = 0 }
    ) {
        $path = if ($Baseline -eq 'full') { $fullPath } else { $baselinePath }
        # AGT001 is NotEvaluated in this fixture (no trust groups): coverage is not what this test is about.
        & $pwsh -NoProfile -File (Join-Path $root 'adoscope.ps1') -ContextPath $contextPath -BaselinePath $path -FailOn $FailOn -AllowIncompleteCoverage -Quiet
        $LASTEXITCODE | Should -Be $Exit
    }
}
