BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:sec020 = InModuleScope adoscope -Parameters @{ Path = (Join-Path $PSScriptRoot '../../src/Checks/Security') } {
        param($Path)
        Import-AdoScopeCheck -Path $Path | Where-Object Id -eq 'SEC020'
    }

    function Invoke-SEC020Test {
        param([object[]]$Streams = @(), [hashtable]$Parameters = @{})
        InModuleScope adoscope -Parameters @{ Check = $script:sec020; Streams = $Streams; Parameters = $Parameters } {
            param($Check, $Streams, $Parameters)
            $context = @{ CollectedAt = '2026-12-07T00:00:00Z'; Collections = @{ AuditStreams = @{ Status = 'Ok'; Items = $Streams } } }
            Invoke-AdoScopeCheck -Check $Check -Context $context -Parameters @{ SEC020 = $Parameters }
        }
    }
}

Describe 'Get-AdoAuditStream' {
    It 'reads numeric and named statuses on auditservice and never keeps the destination or its credentials' {
        Mock Invoke-AdoScopeListRequest -ModuleName adoscope {
            $Uri.Host | Should -Be 'auditservice.dev.azure.com'
            @{ id = 1; consumerType = 'Splunk'; status = 1; displayName = 'https://splunk.example:8088'
                consumerInputs = @{ SplunkUrl = 'https://splunk.example:8088'; SplunkEventCollectorToken = '****' } }
            @{ id = 2; consumerType = 'AzureMonitorLogs'; status = 'disabledBySystem'; statusReason = 'Invalid credentials' }
            @{ id = 3; consumerType = 'Splunk'; status = 42 }
        }
        $streams = @(InModuleScope adoscope { Get-AdoAuditStream -Organization 'o' -Auth ([pscustomobject]@{}) })
        $streams.status | Should -Be 'enabled', 'disabledBySystem', '42'
        $streams[1].statusReason | Should -Be 'Invalid credentials'
        @($streams | ForEach-Object { $_.Keys } | Sort-Object -Unique) | Should -Be 'consumerType', 'id', 'status', 'statusReason'
    }
}

Describe 'SEC020 audit streams' {
    It 'reports an organization without any stream' {
        $r = Invoke-SEC020Test
        $r.Checks.Status | Should -Be 'Evaluated'
        $r.Findings.Resource | Should -Be 'Audit streams'
    }

    It 'reports each disabled stream, and no delivering stream, ignoring deleted ones' {
        $r = Invoke-SEC020Test -Streams @(
            @{ id = 4; consumerType = 'Splunk'; status = 'disabledByUser' }
            @{ id = 5; consumerType = 'Splunk'; status = 'deleted' })
        @($r.Findings.Resource | Sort-Object) | Should -Be 'Audit stream 4 (Splunk)', 'Audit streams'
    }

    It 'counts a backfilling stream as delivering' {
        (Invoke-SEC020Test -Streams @(@{ id = 1; consumerType = 'Splunk'; status = 'backfilling' })).Findings | Should -BeNullOrEmpty
    }

    It 'reports each required consumer type without a delivering stream' {
        $r = Invoke-SEC020Test -Streams @(@{ id = 1; consumerType = 'splunk'; status = 'enabled' }) -Parameters @{ requiredConsumerTypes = @('Splunk', 'AzureMonitorLogs') }
        $r.Findings.Key | Should -Be 'AzureMonitorLogs'
    }

    It 'is Partial, not "no stream", when a stream status is uncertain' {
        $r = Invoke-SEC020Test -Streams @(@{ id = 7; consumerType = 'Splunk'; status = 'unknown' }) -Parameters @{ requiredConsumerTypes = @('Splunk') }
        $r.Checks.Status | Should -Be 'Partial'
        $r.Checks.Message | Should -Match "audit stream 7 \(Splunk\) has status 'unknown'"
        $r.Findings | Should -BeNullOrEmpty
    }
}
