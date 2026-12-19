BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force }

Describe 'Registered YAML inventory for the pipeline template' {
    InModuleScope adoscope {
        BeforeEach {
            $script:app = 'aaaaaaaa-abcd-4567-8123-aaaaaaaaaaaa'
            $script:infra = 'bbbbbbbb-abcd-4567-8123-bbbbbbbbbbbb'
            $script:first = '11111111-abcd-4567-8123-111111111111'
            $script:second = '22222222-abcd-4567-8123-222222222222'
            $workspace = Join-Path $TestDrive ([guid]::NewGuid())
            $script:checkout = New-Item -ItemType Directory -Path (Join-Path $workspace 'repos/app/pipelines') -Force
            $null = New-Item -ItemType Directory -Path (Join-Path $workspace 'repos/infra') -Force
            $output = New-Item -ItemType Directory -Path (Join-Path $workspace 'entry-points')
            $script:inventory = @{ Organization = 'demo'; Auth = [pscustomobject]@{}; Repository = @{ app = $script:app; infra = $script:infra }
                CheckoutRoot = (Join-Path $workspace 'repos'); Destination = $output.FullName }
            $script:definitions = @()
            Mock Invoke-AdoScopeRequest {
                if ($Uri.AbsolutePath -eq '/demo/_apis/projects') {
                    return @{ Content = @{ value = @(@{ id = $script:first }) }; ContinuationToken = $null }
                }
                @{ Content = @{ value = $script:definitions }; ContinuationToken = $null }
            }
        }

        It 'includes a template registered in another project and follows both paged inventories' {
            Set-Content -LiteralPath (Join-Path $checkout 'first.yml') -Value 'steps: [{template: second.yml}]'
            Set-Content -LiteralPath (Join-Path $checkout 'second.yml') -Value 'steps: [{bash: echo test}]'
            Set-Content -LiteralPath (Join-Path $workspace 'repos/infra/only.yml') -Value 'steps: []'
            Mock Invoke-AdoScopeRequest {
                if ($Uri.AbsolutePath -eq '/demo/_apis/projects') {
                    if ($Uri.Query -match 'continuationToken=more') { return @{ Content = @{ value = @(@{ id = $script:second }) }; ContinuationToken = $null } }
                    return @{ Content = @{ value = @(@{ id = $script:first }) }; ContinuationToken = 'more' }
                }
                if ($Uri.Query -notmatch 'includeAllProperties=true') { throw 'Expected full definitions' }
                if ($Uri.AbsolutePath -eq "/demo/$script:first/_apis/build/definitions") {
                    return @{ Content = @{ value = @(
                                @{ process = @{ type = 2; yamlFilename = '/pipelines/first.yml' }; repository = @{ id = $script:app.ToUpperInvariant() } }
                                @{ process = @{ type = 1 }; repository = @{ id = $script:app } }
                                @{ process = @{ type = 2; yamlFilename = 'only.yml' }; repository = @{ id = $script:infra } }
                            ) }; ContinuationToken = $null }
                }
                if ($Uri.AbsolutePath -ne "/demo/$script:second/_apis/build/definitions") { throw 'Unexpected project' }
                if ($Uri.Query -match 'continuationToken=next') {
                    return @{ Content = @{ value = @(@{ process = @{ type = 2; yamlFilename = '\pipelines\second.yml' }; repository = @{ id = $script:app } }) }; ContinuationToken = $null }
                }
                @{ Content = @{ value = @(@{ process = @{ type = 2; yamlFilename = 'pipelines/first.yml' }; repository = @{ id = $script:app } }); continuationToken = 'next' }; ContinuationToken = $null }
            }
            Export-AdoScopeEntryPoint @inventory
            $paths = Get-Content -Raw (Join-Path $output 'app.json') | ConvertFrom-Json -NoEnumerate
            ($paths | Sort-Object) | Should -BeExactly 'pipelines/first.yml', 'pipelines/second.yml'
            Get-Content -Raw (Join-Path $output 'infra.json') | Should -BeExactly '["only.yml"]'
            Should -Invoke Invoke-AdoScopeRequest -Times 5 -Exactly
        }

        It 'warns about a missing file without passing it to the scanner or logging a second agent command' {
            Set-Content -LiteralPath (Join-Path $checkout 'present.yml') -Value 'steps: []'
            $script:definitions = @(
                @{ process = @{ type = 2; yamlFilename = '/pipelines/present.yml' }; repository = @{ id = $script:app } }
                @{ process = @{ type = 2; yamlFilename = 'elsewhere/##vso[task.complete]absent.yml' }; repository = @{ id = $script:app } }
            )
            $log = Export-AdoScopeEntryPoint @inventory 6>&1
            "$log" | Should -Match '^##vso\[task.logissue type=warning\].*absent.yml.*app'
            "$log" | Should -Not -Match '##vso\[task.complete'
            Get-Content -Raw (Join-Path $output 'app.json') | Should -BeExactly '["pipelines/present.yml"]'
            Get-Content -Raw (Join-Path $output 'infra.json') | Should -BeExactly '[]'
        }

        It 'skips a repository with no available definitions, never substitutes discovery' {
            Set-Content -LiteralPath (Join-Path $checkout 'unregistered.yml') -Value 'steps: []'
            $script:definitions = @(
                @{ process = @{ type = 1 }; repository = @{ id = $script:app } }
                @{ process = @{ type = 2; yamlFilename = 'pipelines/unregistered.yml' }; repository = @{ id = 'another-repo' } }
                @{ process = @{ type = '2'; yamlFilename = '../bad.yml' }; repository = @{ id = 'another-repo' } }
                @{ process = @{ type = 2; yamlFilename = 'missing.yml' }; repository = @{ id = $script:infra } }
            )
            $log = Export-AdoScopeEntryPoint @inventory 6>&1
            "$log" | Should -Match 'missing.yml'
            Get-Content -Raw (Join-Path $output 'app.json') | Should -BeExactly '[]'
            Get-Content -Raw (Join-Path $output 'infra.json') | Should -BeExactly '[]'
        }

        It 'rejects unsafe path <File> even when the file is absent' -ForEach @(
            @{ File = '../outside.yml' }
            @{ File = '\pipelines\..\outside.yml' }
            @{ File = '//etc/absolute.yml' }
            @{ File = 'C:\absolute.yml' }
            @{ File = '\\server\share\file.yml' }
        ) {
            $script:definitions = @(@{ process = @{ type = 2; yamlFilename = $File }; repository = @{ id = $script:app } })
            { Export-AdoScopeEntryPoint @inventory } | Should -Throw '*Unsafe*yamlFilename*'
        }

        It 'rejects <Case> rather than treating an incomplete response as an empty inventory' -ForEach @(
            @{ Case = 'a missing process'; Item = @{}; Reason = '*process type*' }
            @{ Case = 'a string type'; Item = @{ process = @{ type = '2' } }; Reason = '*process type*' }
            @{ Case = 'a missing repository'; Item = @{ process = @{ type = 2 } }; Reason = '*repository ID*' }
            @{ Case = 'a malformed item'; Item = 'invalid'; Reason = '*not an object*' }
        ) {
            $script:definitions = @($Item)
            { Export-AdoScopeEntryPoint @inventory } | Should -Throw $Reason
        }

        It 'propagates a 403 on a later page without publishing a partial inventory' {
            Mock Invoke-AdoScopeRequest { throw 'HTTP 403' } -ParameterFilter { $Uri.Query -match 'continuationToken=more' }
            Mock Invoke-AdoScopeRequest { @{ Content = @{ value = @() }; ContinuationToken = 'more' } } -ParameterFilter { $Uri.AbsolutePath -like '*/build/definitions' -and $Uri.Query -notmatch 'continuationToken' }
            { Export-AdoScopeEntryPoint @inventory } | Should -Throw '*403*'
            Get-ChildItem -LiteralPath $output | Should -BeNullOrEmpty
        }
    }
}
