BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    # Synthetic, never a real token.
    $script:auth = InModuleScope adoscope {
        [pscustomobject]@{ Scheme = 'Basic'; Secret = (ConvertTo-AdoScopeSecureString -Value 'synthetic-pat'); Source = 'test' }
    }
    $script:uri = [uri]'https://dev.azure.com/fabrikam-sample/_apis/projects?api-version=7.1'
    function script:New-Response([int]$Status, [string]$Body = '{}', [hashtable]$Headers = @{}) {
        $h = @{ 'Content-Type' = @('application/json; charset=utf-8') }
        foreach ($k in $Headers.Keys) { $h[$k] = @($Headers[$k]) }
        [pscustomobject]@{ StatusCode = $Status; Content = $Body; Headers = $h }
    }
    function script:Send([pscustomobject]$Auth = $script:auth, [switch]$Cache) {
        InModuleScope adoscope -Parameters @{ U = $script:uri; A = $Auth; C = [bool]$Cache } { param($U, $A, $C) Invoke-AdoScopeRequest -Uri $U -Auth $A -Cache:$C }
    }
}

Describe 'Transient failures are retried (GET is idempotent)' {
    BeforeEach {
        $script:calls = 0
        Mock Start-Sleep -ModuleName adoscope {}
        Mock Write-Warning -ModuleName adoscope {}
    }

    It 'retries HTTP <Status> and returns the next success' -ForEach @(@{ Status = 500 }, @{ Status = 502 }, @{ Status = 504 }) {
        $script:first = $Status
        Mock Invoke-WebRequest -ModuleName adoscope { $script:calls++; if ($script:calls -eq 1) { New-Response $script:first '{}' } else { New-Response 200 '{"count":1}' } }
        (Send).Content.count | Should -Be 1
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 2 -Exactly
    }

    It 'retries a <Case> and returns the next success' -ForEach @(
        @{ Case = 'timeout'; Error = { [System.Threading.Tasks.TaskCanceledException]::new('The request was canceled due to the configured HttpClient.Timeout') } }
        @{ Case = 'connection reset'; Error = { [System.Net.Http.HttpRequestException]::new('An error occurred while sending the request.', [System.IO.IOException]::new('reset')) } }
    ) {
        $script:error1 = & $Error
        Mock Invoke-WebRequest -ModuleName adoscope { $script:calls++; if ($script:calls -eq 1) { throw $script:error1 } else { New-Response 200 '{"count":1}' } }
        (Send).Content.count | Should -Be 1
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 2 -Exactly
    }

    It 'does not retry a TLS failure' {
        Mock Invoke-WebRequest -ModuleName adoscope {
            throw [System.Net.Http.HttpRequestException]::new('The SSL connection could not be established.', [System.Security.Authentication.AuthenticationException]::new('certificate'))
        }
        { Send } | Should -Throw '*SSL*'
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 1 -Exactly
    }

    It 'does not retry HTTP <Status>' -ForEach @(@{ Status = 400 }, @{ Status = 403 }, @{ Status = 404 }) {
        $script:status = $Status
        Mock Invoke-WebRequest -ModuleName adoscope { New-Response $script:status '{"message":"no"}' }
        { Send } | Should -Throw "*HTTP $Status*"
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 1 -Exactly
    }

    It 'never waits less than Retry-After; without it the backoff has at most 25% jitter' {
        Mock Invoke-WebRequest -ModuleName adoscope { $script:calls++; if ($script:calls -eq 1) { New-Response 502 '{}' @{ 'Retry-After' = '7' } } elseif ($script:calls -eq 2) { New-Response 502 '{}' } else { New-Response 200 '{}' } }
        Send | Out-Null
        Should -Invoke Start-Sleep -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { $Seconds -eq 7 }
        Should -Invoke Start-Sleep -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { $Seconds -ge 4 -and $Seconds -le 5 }
    }
}

Describe 'Response cache' {
    It 'keeps no reference to the request or its Authorization header, and serves the same content' {
        Mock Invoke-WebRequest -ModuleName adoscope {
            # The real response object references its request, which carries the header.
            $r = New-Response 200 '{"value":[{"id":1}]}' @{ 'x-ms-continuationtoken' = 'next' }
            $r | Add-Member -NotePropertyName BaseResponse -NotePropertyValue ([pscustomobject]@{ RequestMessage = [pscustomobject]@{ Headers = @{ Authorization = $Headers.Authorization } } })
            $r
        }
        $result = InModuleScope adoscope -Parameters @{ U = $uri; A = $auth } {
            param($U, $A)
            $script:ResponseCache = New-AdoScopeResponseCache
            try {
                $first = Invoke-AdoScopeRequest -Uri $U -Auth $A -Cache
                $second = Invoke-AdoScopeRequest -Uri $U -Auth $A -Cache
                @{ Cached = ($script:ResponseCache.Values | ConvertTo-Json -Depth 10); First = $first; Second = $second }
            }
            finally { $script:ResponseCache = $null }
        }
        Should -Invoke Invoke-WebRequest -ModuleName adoscope -Times 1 -Exactly
        $result.Cached | Should -Not -Match 'Basic|Authorization|RequestMessage'
        $result.Second.Content.value[0].id | Should -Be 1
        $result.Second.ContinuationToken | Should -Be 'next'
    }
}

Describe 'Strict lists' {
    It 'rejects a page whose count contradicts its items' {
        Mock Invoke-AdoScopeRequest -ModuleName adoscope { [pscustomobject]@{ Content = @{ count = 1; value = @() }; ContinuationToken = $null } }
        { InModuleScope adoscope { Invoke-AdoScopeListRequest -Uri 'https://dev.azure.com/o/_apis/x' -Auth ([pscustomobject]@{}) -Strict } } |
            Should -Throw '*count 1, 0 item(s)*'
    }

    It 'accepts a consistent page, and a count-less page as before' {
        Mock Invoke-AdoScopeRequest -ModuleName adoscope { [pscustomobject]@{ Content = @{ count = 2; value = @(@{ id = 1 }, @{ id = 2 }) }; ContinuationToken = $null } }
        @(InModuleScope adoscope { Invoke-AdoScopeListRequest -Uri 'https://dev.azure.com/o/_apis/x' -Auth ([pscustomobject]@{}) -Strict }).Count | Should -Be 2
        Mock Invoke-AdoScopeRequest -ModuleName adoscope { [pscustomobject]@{ Content = @{ value = @(@{ id = 1 }) }; ContinuationToken = $null } }
        @(InModuleScope adoscope { Invoke-AdoScopeListRequest -Uri 'https://dev.azure.com/o/_apis/x' -Auth ([pscustomobject]@{}) -Strict }).Count | Should -Be 1
    }
}

Describe 'Token refresh' {
    It 'refreshes from the source the audit started with, and only once per run after a failure' {
        $cliAuth = InModuleScope adoscope { [pscustomobject]@{ Scheme = 'Bearer'; Secret = (ConvertTo-AdoScopeSecureString -Value 'old-token'); Source = 'Az PowerShell' } }
        Mock Get-AdoScopeAzureToken -ModuleName adoscope { $null }
        Mock Invoke-WebRequest -ModuleName adoscope { New-Response 401 '{"message":"expired"}' }
        { Send -Auth $cliAuth } | Should -Throw '*authentication failed*'
        { Send -Auth $cliAuth } | Should -Throw '*authentication failed*'
        Should -Invoke Get-AdoScopeAzureToken -ModuleName adoscope -Times 1 -Exactly -ParameterFilter { $Source -eq 'Az PowerShell' }
    }
}

Describe 'Projects and files' {
    It '-Project with no visible project names the visibility problem, not a StrictMode error' {
        Mock Get-AdoProject -ModuleName adoscope { }
        { InModuleScope adoscope -Parameters @{ A = $auth } { param($A) Get-AdoScopeContext -Organization 'fabrikam-sample' -Auth $A -Collection @() -Project 'web' } } |
            Should -Throw "*Unknown project(s)*web*no visible project*"
    }

    It 'Invoke-AdoScope stops when a report cannot be written' {
        $context = Join-Path $PSScriptRoot '../Fixtures/Context/org.json'
        $missing = Join-Path $TestDrive 'missing-dir/report.json'
        { Invoke-AdoScope -ContextPath $context -JsonPath $missing -Quiet -WarningAction SilentlyContinue } | Should -Throw
    }

    It 'the module loads from a path with brackets' {
        $root = Join-Path $PSScriptRoot '../..'
        $copy = Join-Path $TestDrive 'lib [x]/adoscope'
        $null = [System.IO.Directory]::CreateDirectory($copy)
        foreach ($item in 'adoscope.psd1', 'adoscope.psm1', 'src') { Copy-Item -LiteralPath (Join-Path $root $item) -Destination $copy -Recurse }
        $pwsh = (Get-Process -Id $PID).Path
        $exported = & $pwsh -NoProfile -Command "Import-Module -Name '$((Join-Path $copy 'adoscope.psd1').Replace("'", "''"))' -ErrorAction Stop; (Get-Module adoscope).ExportedFunctions.Keys"
        $exported | Should -Contain 'Invoke-AdoScope'
    }
}
