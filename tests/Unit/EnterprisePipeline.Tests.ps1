Describe 'Protected pipeline audit' {
    BeforeAll {
        $source = (Resolve-Path "$PSScriptRoot/../..").Path
        $script:runner = "$source/tools/Invoke-AdoScopePipeline.ps1"
        $root = (New-Item -ItemType Directory "$TestDrive/engine").FullName
        Copy-Item "$source/adoscope.ps*" $root
        Copy-Item "$source/src" $root -Recurse
        $null = New-Item -ItemType Directory "$root/docs"
        Copy-Item "$source/docs/schema" "$root/docs" -Recurse
        # Isolated child process: both module imports use the same synthetic transport.
        Add-Content -LiteralPath "$root/adoscope.psm1" -Value @'

function Get-AdoScopeAzureToken { [pscustomobject]@{ Secret = ConvertTo-AdoScopeSecureString 'synthetic'; Source = 'Azure CLI' } }
function Invoke-AdoScopeRequest($Uri, $Auth) {
    # Only the renewable service-connection session may reach Azure DevOps.
    if ($Auth.Source -ne 'Azure CLI') { throw "Unexpected credential source: $($Auth.Source)" }
    $data = switch -Wildcard ($Uri.AbsolutePath) {
        '*/connectionData' { @{ authenticatedUser = @{ id = '00000000-0000-0000-0000-000000000001' } } }
        '*/projects' { @{ value = @(@{ name = 'demo'; id = '00000000-0000-0000-0000-000000000002' }) } }
        '*/serviceendpoint/endpoints' { @{ value = @(@{ id = 'abc'; name = 'test'; type = 'generic' }) } }
        '*/pipelinePermissions/endpoint/abc' { @{ allPipelines = @{ authorized = $true } } }
        default { throw "Unexpected test URI: $Uri" }
    }
    @{ Content = $data; ContinuationToken = $null }
}
'@
        $disabled = (Get-ChildItem "$root/src/Checks" -Filter '*.ps1' -Recurse | Where-Object BaseName -ne SEC001).BaseName
        $script:config = "@{ Checks = @{ Disabled = @('" + ($disabled -join "','") + "') } }"
        $script:pwsh = (Get-Process -Id $PID).Path
        # Inherited by the child: must not replace the service connection.
        $env:AZURE_DEVOPS_EXT_PAT = 'inherited'
    }
    AfterAll { Remove-Item Env:AZURE_DEVOPS_EXT_PAT -ErrorAction Ignore }
    BeforeEach {
        $work = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid()))).FullName
        Push-Location $work
        Set-Content adoscope.config.psd1 $config
        $policy = @"
@{
    Organization = 'example'; FailOn = 'High'; MaxAgeMinutes = 30
    Checks = @{ SEC001 = 'High' }; Repositories = @{}; PublishReports = `$true
    ConfigSha256 = '$((Get-FileHash adoscope.config.psd1).Hash)'
    Inventory = @{ ActorId = '00000000-0000-0000-0000-000000000001'; Projects = @('00000000-0000-0000-0000-000000000002') }
}
"@
        Set-Content adoscope.enterprise.psd1 $policy
        $script:options = @('-NoProfile','-File',$runner,'-Enterprise','-Root',$root,'-Destination',"$work/bundle",'-Organization','example','-CheckoutRoot',$work,'-FactsDirectory',"$work/facts",'-FailOn')
    }
    AfterEach { Pop-Location }
    It 'keeps a valid blocking finding, publishes only the reviewed bundle and refuses re-use' {
        $log = & $pwsh @options High 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 1 -Because $log
        $log | Should -Match 'bundleReady;.*true\]true' -Because $log
        (Get-ChildItem bundle -File).Name | Sort-Object | Should -Be 'baseline.json','evidence.json','report.html','report.json','report.sarif'
        $metadata = Get-Content bundle/evidence.json -Raw | ConvertFrom-Json
        $metadata.ReportSha256 | Should -Be (Get-FileHash bundle/report.json).Hash
        $metadata.ExitCode | Should -Be 1
        (& $pwsh @options High 2>&1 | Out-String) | Should -Not -Match 'bundleReady'
    }
    It 'keeps evidence private by default, even on a clean run' {
        Set-Content adoscope.enterprise.psd1 ($policy.Replace('PublishReports = $true', '').Replace("FailOn = 'High'", "FailOn = 'Critical'"))
        $log = & $pwsh @options Critical 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0 -Because $log
        $log | Should -Not -Match 'bundleReady'
        (Get-Content bundle/evidence.json -Raw | ConvertFrom-Json).ExitCode | Should -Be 0
    }

    It 'does not promote a truncated bundle' {
        $cli = "$root/adoscope.ps1"
        $original = Get-Content -LiteralPath $cli -Raw
        try {
            Set-Content -LiteralPath $cli -Value 'param($JsonPath) Set-Content -LiteralPath $JsonPath -Value "{"; exit 0'
            $log = & $pwsh @options High 2>&1 | Out-String
            $LASTEXITCODE | Should -Not -Be 0
            $log | Should -Not -Match 'bundleReady'
            Get-Content bundle/report.json | Should -Be '{'
            Test-Path bundle/evidence.json | Should -BeFalse
        }
        finally { Set-Content -LiteralPath $cli -Value $original }
    }

    Context 'approved repository with pipeline facts' {
        BeforeEach {
            $repoId = '00000000-0000-0000-0000-000000000009'
            git init -q app
            git -C app -c user.email=t@example.com -c user.name=t commit -q --allow-empty -m init
            $env:CHECKOUT_app = $repoId
            $env:REVISION_app = git -C app rev-parse HEAD
            Set-Content adoscope.enterprise.psd1 ($policy.Replace('Repositories = @{}', "Repositories = @{ app = '$repoId' }"))
            $null = New-Item -ItemType Directory entry-points
        }
        AfterEach { Remove-Item Env:CHECKOUT_app, Env:REVISION_app -ErrorAction Ignore }

        It 'skips a checkout without registered YAML definitions' {
            Set-Content entry-points/app.json '[]'
            $log = & $pwsh @options High 2>&1 | Out-String
            $LASTEXITCODE | Should -Be 1 -Because $log
            (Get-Content bundle/evidence.json -Raw | ConvertFrom-Json).Revisions.PSObject.Properties.Name | Should -BeNullOrEmpty
        }

        It 'stops when facts are missing for a checkout with YAML definitions' {
            Set-Content entry-points/app.json '[{"path":"azure-pipelines.yml"}]'
            $log = & $pwsh @options High 2>&1 | Out-String
            $LASTEXITCODE | Should -Not -Be 0
            $log | Should -Match "No pipeline facts for approved repository 'app'"
            Test-Path bundle | Should -BeFalse
        }
    }

    It 'blocks <Case> before publishing any evidence' -ForEach @(
        @{ Case = 'unapproved configuration'; Setup = { Add-Content adoscope.config.psd1 '# changed' }; Match = 'unapproved audit configuration' }
        @{ Case = 'unapproved baseline'; Setup = { Set-Content adoscope.baseline.json '{}' }; Match = 'unapproved baseline' }
        @{ Case = 'unapproved threshold'; Setup = {}; Match = 'FailOn differs' }
        @{ Case = 'unapproved actor'; Setup = { Set-Content adoscope.enterprise.psd1 ($policy.Replace('000001','000003')) }; Match = 'unexpected Azure DevOps' }
    ) {
        & $Setup
        $threshold = if ($Case -eq 'unapproved threshold') { 'None' } else { 'High' }
        $log = & $pwsh @options $threshold 2>&1 | Out-String
        $LASTEXITCODE | Should -Not -Be 0
        $log | Should -Match $Match
        $log | Should -Not -Match 'bundleReady'
        Test-Path bundle | Should -BeFalse
    }
}
