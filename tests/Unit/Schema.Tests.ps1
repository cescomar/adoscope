BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    $script:schemaRoot = Join-Path $PSScriptRoot '../../docs/schema'
    $arguments = @{
        ContextPath = Join-Path $PSScriptRoot '../Fixtures/Context/org.json'
        ConfigPath = Join-Path $PSScriptRoot '../Fixtures/Config/org.config.psd1'
        Quiet = $true
    }
    $baselinePath = Join-Path $TestDrive 'baseline.json'
    $reportPath = Join-Path $TestDrive 'report.json'
    Invoke-AdoScope @arguments -BaselineOutPath $baselinePath
    $script:report = Invoke-AdoScope @arguments -BaselinePath $baselinePath -JsonPath $reportPath -PassThru
    $script:reportJson = Get-Content -LiteralPath $reportPath -Raw
    $script:baselineJson = Get-Content -LiteralPath $baselinePath -Raw
}

Describe 'Published JSON schemas' {
    It 'validates a real report with baseline and suppression summaries' {
        $report.Baseline | Should -Not -BeNullOrEmpty
        @($report.Suppressions).Count | Should -BeGreaterThan 0
        @($report.Findings).Count | Should -BeGreaterThan 0
        Test-Json -Json $reportJson -SchemaFile (Join-Path $schemaRoot 'report.schema.json') | Should -BeTrue
    }

    It 'validates a generated baseline' {
        Test-Json -Json $baselineJson -SchemaFile (Join-Path $schemaRoot 'baseline.schema.json') | Should -BeTrue
    }

    It 'rejects a report with an invalid finding severity' {
        $invalid = $reportJson | ConvertFrom-Json -Depth 100
        $invalid.Findings[0].Severity = 'Unknown'
        Test-Json -Json ($invalid | ConvertTo-Json -Depth 100) -SchemaFile (Join-Path $schemaRoot 'report.schema.json') -ErrorAction SilentlyContinue | Should -BeFalse
    }

    It 'rejects a baseline with a different schema version' {
        $invalid = $baselineJson | ConvertFrom-Json -Depth 100
        $invalid.SchemaVersion = 1
        Test-Json -Json ($invalid | ConvertTo-Json -Depth 100) -SchemaFile (Join-Path $schemaRoot 'baseline.schema.json') -ErrorAction SilentlyContinue | Should -BeFalse
    }
}
