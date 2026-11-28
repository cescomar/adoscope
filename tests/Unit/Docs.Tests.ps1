Describe 'Generated docs' {
    BeforeAll {
        $script:root = Join-Path $PSScriptRoot '../..'
        & (Join-Path $root 'tools/Update-CheckDoc.ps1') -Path (Join-Path $TestDrive 'checks.md') -SamplePath (Join-Path $TestDrive 'sample-report.html')
    }

    It '<File> is up to date (run ./tools/Update-CheckDoc.ps1)' -ForEach @(@{ File = 'checks.md' }, @{ File = 'sample-report.html' }) {
        # Compare content, not line endings: git on Windows checks files out with CRLF (core.autocrlf).
        $committed = (Get-Content -LiteralPath (Join-Path $root "docs/$File") -Raw) -replace "`r`n", "`n"
        $committed | Should -BeExactly ((Get-Content -LiteralPath (Join-Path $TestDrive $File) -Raw) -replace "`r`n", "`n")
    }
}
