BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force

    function Invoke-ClassicCreationCheck {
        param(
            [AllowEmptyCollection()][object[]]$Items,
            [string]$Status = 'Ok',
            [hashtable[]]$Projects = @(@{ id = 'p1'; name = 'alpha' })
        )
        InModuleScope adoscope -Parameters @{ Root = (Join-Path $PSScriptRoot '../..'); Items = $Items; Status = $Status; Projects = $Projects } {
            param($Root, $Items, $Status, $Projects)
            $context = @{ Collections = @{ Projects = @{ Status = 'Ok'; Items = $Projects } } }
            if ($Status -ne 'Missing') { $context.Collections.BuildGeneralSettings = @{ Status = $Status; Items = $Items } }
            $check = Import-AdoScopeCheck -Path (Join-Path $Root 'src/Checks/Pipelines') | Where-Object Id -eq 'PIP007'
            Invoke-AdoScopeCheck -Check $check -Context $context
        }
    }
}

Describe 'PIP007 classic pipeline creation settings' {
    It 'evaluates effective flags without inspecting existing pipelines: <Case>' -ForEach @(
        @{ Case = 'legacy allows both'; Flags = @{ disableClassicPipelineCreation = $false }; Keys = 'build,release'; Status = 'Evaluated' }
        @{ Case = 'legacy blocks both'; Flags = @{ disableClassicPipelineCreation = $true }; Keys = ''; Status = 'Evaluated' }
        @{ Case = 'split allows both'; Flags = @{ disableClassicBuildPipelineCreation = $false; disableClassicReleasePipelineCreation = $false }; Keys = 'build,release'; Status = 'Evaluated' }
        @{ Case = 'split blocks both'; Flags = @{ disableClassicBuildPipelineCreation = $true; disableClassicReleasePipelineCreation = $true }; Keys = ''; Status = 'Evaluated' }
        @{ Case = 'only build allowed'; Flags = @{ disableClassicBuildPipelineCreation = $false; disableClassicReleasePipelineCreation = $true }; Keys = 'build'; Status = 'Evaluated' }
        @{ Case = 'only release allowed'; Flags = @{ disableClassicBuildPipelineCreation = $true; disableClassicReleasePipelineCreation = $false }; Keys = 'release'; Status = 'Evaluated' }
        @{ Case = 'aggregate does not override split allow'; Flags = @{ disableClassicPipelineCreation = $true; disableClassicBuildPipelineCreation = $false; disableClassicReleasePipelineCreation = $true }; Keys = 'build'; Status = 'Evaluated' }
        @{ Case = 'aggregate does not override split block'; Flags = @{ disableClassicPipelineCreation = $false; disableClassicBuildPipelineCreation = $true; disableClassicReleasePipelineCreation = $true }; Keys = ''; Status = 'Evaluated' }
        @{ Case = 'malformed obsolete aggregate does not override split flags'; Flags = @{ disableClassicPipelineCreation = 'false'; disableClassicBuildPipelineCreation = $true; disableClassicReleasePipelineCreation = $false }; Keys = 'release'; Status = 'Evaluated' }
        @{ Case = 'missing release does not inherit legacy allow'; Flags = @{ disableClassicPipelineCreation = $false; disableClassicBuildPipelineCreation = $false }; Keys = 'build'; Status = 'Partial' }
        @{ Case = 'missing build does not inherit legacy block'; Flags = @{ disableClassicPipelineCreation = $true; disableClassicReleasePipelineCreation = $false }; Keys = 'release'; Status = 'Partial' }
        @{ Case = 'missing release is unknown even with build blocked'; Flags = @{ disableClassicBuildPipelineCreation = $true }; Keys = ''; Status = 'Partial' }
        @{ Case = 'no classic fields is unknown'; Flags = @{ enforceJobAuthScope = $true }; Keys = ''; Status = 'Partial' }
    ) {
        $settings = $Flags.Clone()
        $settings._project = @{ id = 'p1'; name = 'alpha' }
        $result = Invoke-ClassicCreationCheck -Items @($settings)
        $result.Checks[0].Status | Should -Be $Status
        (@($result.Findings.Key | Sort-Object) -join ',') | Should -Be $Keys
        foreach ($finding in $result.Findings) {
            $finding.Project | Should -Be 'alpha'
            $finding.Resource | Should -Be 'Pipeline settings'
            $finding.ResourceId | Should -Be 'p1/generalsettings'
            $finding.Detail | Should -Match "creation of new classic $($finding.Key) pipelines is allowed"
        }
    }

    It 'does not coerce malformed booleans or fall back from split flags: <Case>' -ForEach @(
        @{ Case = 'null'; Value = $null }
        @{ Case = 'false string'; Value = 'false' }
        @{ Case = 'true string'; Value = 'true' }
        @{ Case = 'zero'; Value = 0 }
        @{ Case = 'one'; Value = 1 }
        @{ Case = 'empty string'; Value = '' }
        @{ Case = 'array'; Value = @($false) }
        @{ Case = 'object'; Value = @{ value = $false } }
    ) {
        $legacy = Invoke-ClassicCreationCheck -Items @(@{ _project = @{ id = 'p1'; name = 'alpha' }; disableClassicPipelineCreation = $Value })
        $legacy.Checks[0].Status | Should -Be 'Partial'
        $legacy.Findings.Count | Should -Be 0
        foreach ($kind in 'build', 'release') {
            $other = if ($kind -eq 'build') { 'release' } else { 'build' }
            $settings = @{
                _project = @{ id = 'p1'; name = 'alpha' }
                disableClassicPipelineCreation = $false
                disableClassicBuildPipelineCreation = $false
                disableClassicReleasePipelineCreation = $false
            }
            $settings["disableClassic${kind}PipelineCreation"] = $Value
            $result = Invoke-ClassicCreationCheck -Items @($settings)
            $result.Checks[0].Status | Should -Be 'Partial'
            $result.Checks[0].Message | Should -Match "classic $kind pipeline creation setting"
            $result.Findings.Count | Should -Be 1
            $result.Findings[0].Key | Should -Be $other
        }
    }

    It 'keeps known findings when another settings item is unreadable: <Case>' -ForEach @(
        @{ Case = 'null item'; Item = $null }
        @{ Case = 'non-object item'; Item = 'invalid' }
        @{ Case = 'missing project'; Item = @{ disableClassicPipelineCreation = $false } }
        @{ Case = 'malformed project'; Item = @{ _project = 'alpha'; disableClassicPipelineCreation = $false } }
        @{ Case = 'missing project id'; Item = @{ _project = @{ name = 'alpha' }; disableClassicPipelineCreation = $false } }
        @{ Case = 'missing project name'; Item = @{ _project = @{ id = 'p1' }; disableClassicPipelineCreation = $false } }
        @{ Case = 'unreadable settings'; Item = @{ _project = @{ id = 'p1'; name = 'alpha' }; _error = 'Forbidden'; disableClassicPipelineCreation = $false } }
    ) {
        $result = Invoke-ClassicCreationCheck -Items @($Item, @{
                _project = @{ id = 'p2'; name = 'beta' }
                disableClassicBuildPipelineCreation = $true
                disableClassicReleasePipelineCreation = $false
            }) -Projects @(@{ id = 'p1'; name = 'alpha' }, @{ id = 'p2'; name = 'beta' })
        $result.Checks[0].Status | Should -Be 'Partial'
        $result.Findings.Count | Should -Be 1
        $result.Findings[0].Project | Should -Be 'beta'
        $result.Findings[0].Key | Should -Be 'release'
    }

    It 'keeps readable project findings when collection coverage is partial' {
        $result = Invoke-ClassicCreationCheck -Status Partial -Items @(@{
                _project = @{ id = 'p1'; name = 'alpha' }
                disableClassicPipelineCreation = $false
            }) -Projects @(@{ id = 'p1'; name = 'alpha' }, @{ id = 'p2'; name = 'unreadable' })
        $result.Checks[0].Status | Should -Be 'Partial'
        $result.Findings.Count | Should -Be 2
        @($result.Findings.Project | Sort-Object -Unique) | Should -Be 'alpha'
    }

    It 'does not evaluate unavailable settings: <Status>' -ForEach @(
        @{ Status = 'Missing' }
        @{ Status = 'Failed' }
        @{ Status = 'Forbidden' }
    ) {
        $result = Invoke-ClassicCreationCheck -Status $Status -Items @()
        $result.Checks[0].Status | Should -Be 'NotEvaluated'
        $result.Findings.Count | Should -Be 0
    }

    It 'keeps per-kind fingerprints across flag generations and project renames' {
        $legacy = Invoke-ClassicCreationCheck -Items @(@{
                _project = @{ id = 'p1'; name = 'alpha' }
                disableClassicPipelineCreation = $false
            })
        $split = Invoke-ClassicCreationCheck -Projects @(@{ id = 'p1'; name = 'renamed' }) -Items @(@{
                _project = @{ id = 'p1'; name = 'renamed' }
                disableClassicBuildPipelineCreation = $false
                disableClassicReleasePipelineCreation = $false
            })
        $releaseOnly = Invoke-ClassicCreationCheck -Items @(@{
                _project = @{ id = 'p1'; name = 'alpha' }
                disableClassicBuildPipelineCreation = $true
                disableClassicReleasePipelineCreation = $false
            })
        $legacy.Findings.Count | Should -Be 2
        $split.Findings.Count | Should -Be 2
        $releaseOnly.Findings.Count | Should -Be 1
        $legacy.Findings[0].Fingerprint | Should -Not -Be $legacy.Findings[1].Fingerprint
        foreach ($kind in 'build', 'release') {
            ($split.Findings | Where-Object Key -eq $kind).Fingerprint | Should -Be ($legacy.Findings | Where-Object Key -eq $kind).Fingerprint
        }
        $releaseOnly.Findings[0].Fingerprint | Should -Be ($legacy.Findings | Where-Object Key -eq 'release').Fingerprint
    }
}
