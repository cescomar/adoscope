BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
}

Describe 'Get-AdoScopeContext' {
    BeforeEach {
        Mock Get-AdoProject -ModuleName adoscope { @(@{ id = 'p1'; name = 'alpha' }, @{ id = 'p2'; name = 'beta' }) }
        Mock Get-AdoBuildDefinition -ModuleName adoscope { @{ id = 1; name = "def-$($Project.name)" } }
    }

    It 'collects only requested collections, restricted to -Project' {
        $context = InModuleScope adoscope {
            Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'BuildDefinitions' -Project 'beta'
        }
        $context.Collections.Projects.Items.name | Should -Be 'beta'
        $context.Collections.BuildDefinitions.Status | Should -Be 'Ok'
        $context.Collections.BuildDefinitions.Items.name | Should -Be 'def-beta'
        $context.Collections.ContainsKey('ServiceConnections') | Should -BeFalse
    }

    It 'rejects unknown project names' {
        { InModuleScope adoscope { Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection @() -Project 'gamma' } } |
            Should -Throw '*Unknown project*gamma*'
    }

    It 'warns when the organization returns no visible project (200 with an empty list, not 403)' {
        Mock Get-AdoProject -ModuleName adoscope { @() }
        $output = InModuleScope adoscope { Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'BuildDefinitions' 3>&1 }
        $output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | Should -Match 'no visible project'
    }

    It 'marks a collection <Expected> when <Case>' -ForEach @(
        @{ Case = 'one project is denied'; Codes = @(403, 0); Expected = 'Partial' }
        @{ Case = 'every project is denied'; Codes = @(403, 401); Expected = 'Forbidden' }
        @{ Case = 'every project fails, not all denied'; Codes = @(403, 500); Expected = 'Failed' }
    ) {
        $script:codes = @{ alpha = $Codes[0]; beta = $Codes[1] }
        Mock Get-AdoServiceConnection -ModuleName adoscope {
            $code = $script:codes[$Project.name]
            if ($code) { throw [System.Net.Http.HttpRequestException]::new("HTTP $code", $null, [System.Net.HttpStatusCode]$code) }
            @{ id = 'e1'; name = 'ok' }
        }
        $context = InModuleScope adoscope {
            Get-AdoScopeContext -Organization 'o' -Auth ([pscustomobject]@{}) -Collection 'ServiceConnections' -WarningAction SilentlyContinue
        }
        $context.Collections.ServiceConnections.Status | Should -Be $Expected
        $context.Collections.ServiceConnections.Error | Should -Match 'alpha: HTTP'
        # Projects whose whole list failed: checks must not read their absence as "none there".
        $context.Collections.ServiceConnections.UnreadProjects | Should -Be @($script:codes.Keys | Where-Object { $script:codes[$_] } | Sort-Object)
    }

    It 'records a missing project outcome as Partial (<Case>)' -ForEach @(
        @{ Case = 'the other project has items'; WithItem = $true }
        @{ Case = 'the other project answered with an empty list'; WithItem = $false }   # read, so not Failed
    ) {
        $script:withItem = $WithItem
        Mock Invoke-AdoScopeProjectBatch -ModuleName adoscope {
            $items = if ($script:withItem) { @(@{ id = 1 }) } else { @() }
            [pscustomobject]@{ Project = 'alpha'; Data = @{ BuildDefinitions = @{ Items = $items; Errors = @() } } }
        }
        $context = InModuleScope adoscope {
            Get-AdoScopeContext -Organization o -Auth ([pscustomobject]@{}) -Collection BuildDefinitions -ThrottleLimit 2 -WarningAction SilentlyContinue
        }
        $context.Collections.BuildDefinitions.Status | Should -Be 'Partial'
        $context.Collections.BuildDefinitions.Error | Should -Match 'beta: Project collector returned no outcome'
        $context.Collections.BuildDefinitions.UnreadProjects | Should -Be 'beta'
    }

    It 'lists a project literally named "(organization)" as unread when its list fails' {
        $c = InModuleScope adoscope {
            $failure = [pscustomobject]@{ Project = '(organization)'; Exception = [System.Exception]::new('HTTP 403'); Whole = $true }
            ConvertTo-AdoScopeCollection -Name Policies -Item @() -Failure $failure -ProjectCount 1 -WarningAction SilentlyContinue
        }
        $c.UnreadProjects | Should -Be '(organization)'
        $c.Status | Should -Be 'Failed'
    }

    It 'marks malformed list responses Failed rather than clean and empty' {
        Mock Invoke-AdoScopeRequest -ModuleName adoscope {
            [pscustomobject]@{ Content = @{ message = 'not a list' }; ContinuationToken = $null }
        }
        $context = InModuleScope adoscope {
            Get-AdoScopeContext -Organization o -Auth ([pscustomobject]@{}) -Collection Repositories -WarningAction SilentlyContinue
        }
        $context.Collections.Repositories.Status | Should -Be Failed
        $context.Collections.Repositories.Error | Should -Match 'invalid list'
    }

    It 'runs parallel project workers without network and returns per-project failures' {
        # An unknown collector fails before any HTTP request, inside each real child runspace.
        $outcomes = @(InModuleScope adoscope {
                $auth = [pscustomobject]@{ Scheme = 'Basic'; Source = 'test'; Secret = (ConvertTo-AdoScopeSecureString 'synthetic') }
                Invoke-AdoScopeProjectBatch -Organization o -Auth $auth -Project @(
                    @{ id = 'p1'; name = 'alpha' }, @{ id = 'p2'; name = 'beta' }
                ) -Collection NonexistentCollector -ThrottleLimit 2
            })
        $outcomes.Count | Should -Be 2
        @($outcomes.Project | Sort-Object) | Should -Be @('alpha', 'beta')
        foreach ($outcome in $outcomes) {
            $outcome.Data.NonexistentCollector.Items.Count | Should -Be 0
            $outcome.Data.NonexistentCollector.Errors.Count | Should -Be 1
            $outcome.Data.NonexistentCollector.Errors[0].Project | Should -Be $outcome.Project
        }
    }
}
