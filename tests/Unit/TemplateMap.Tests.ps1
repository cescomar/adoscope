Describe 'Pipeline template repository mapping' {
    BeforeAll {
        $template = Get-Content -Raw (Join-Path $PSScriptRoot '../../templates/azure-pipelines.yml')
        $fragment = [regex]::Match($template, '(?ms)^ +set -u\s*\n.*?(?=^ +displayName:)').Value
        $fragment | Should -Not -BeNullOrEmpty
        $fragment = $fragment.Replace('$(Pipeline.Workspace)', '/workspace').Replace("`r", '')
        $fragment = $fragment.Replace('"$(Agent.TempDirectory)/adotaint"', 'record_scan').Replace('$(Agent.TempDirectory)', '.')
        # Exercise the actual scan arguments, including the empty-array case under set -u.
        $fragment = 'record_scan() { printf "%s\n" "$@" > scanned; }' + "`n" + $fragment
    }

    It 'converts <Case> before scanning' -ForEach @(
        @{ Case = 'two mappings'; Map = '{"app":{"one":"repo-a","two":"repo_b"}}'; Code = 0; Expected = '--repository one=/workspace/templates/repo-a --repository two=/workspace/templates/repo_b' }
        @{ Case = 'no consumer'; Map = '{}'; Code = 0; Expected = '' }
        @{ Case = 'no registered YAML'; Map = '{}'; Code = 0; SkipScan = $true }
        @{ Case = 'missing inventory'; Map = '{}'; Code = 3; Missing = $true }
        @{ Case = 'malformed JSON'; Map = '{'; Code = 3 }
        @{ Case = 'scalar consumer'; Map = '{"app":false}'; Code = 3 }
        @{ Case = 'array consumer'; Map = '{"app":["repo"]}'; Code = 3 }
        @{ Case = 'invalid checkout'; Map = '{"app":{"one":"repo","two":"../other"}}'; Code = 3 }
    ) {
        $bash = if ($IsWindows) { Join-Path $env:ProgramFiles 'Git/bin/bash.exe' } else { 'bash' }
        if (-not (Get-Command jq -ErrorAction SilentlyContinue) -or -not (Get-Command $bash -ErrorAction SilentlyContinue)) {
            Set-ItResult -Skipped -Because 'The Linux pipeline fragment requires Bash and jq.'
            return
        }
        $start = [Diagnostics.ProcessStartInfo]::new($bash)
        $start.WorkingDirectory = Join-Path $TestDrive $Case
        $inventory = Join-Path $start.WorkingDirectory 'entry-points/app.json'
        $null = New-Item -ItemType Directory -Path (Split-Path $inventory) -Force
        if (-not $Missing) {
            $paths = if ($SkipScan) { '[]' } else { '["first.yml","second.yml"]' }
            Set-Content -LiteralPath $inventory -Value $paths -NoNewline
        }
        $start.Environment['REPOSITORY_ID'] = 'repo-id'
        $start.Environment['REVISION'] = 'revision'
        $start.Environment['ALIAS'] = 'app'
        $start.Environment['TEMPLATE_MAP'] = $Map
        $start.ArgumentList.Add('-c')
        $start.ArgumentList.Add($fragment)
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            $output = $process.StandardOutput.ReadToEnd().Trim()
            $diagnostic = $process.StandardError.ReadToEnd()
            $process.WaitForExit()
            $process.ExitCode | Should -Be $Code -Because $diagnostic
            $record = Join-Path $start.WorkingDirectory 'scanned'
            if ($Code -or $SkipScan) {
                Test-Path -LiteralPath $record | Should -BeFalse
                if ($Missing) { $diagnostic | Should -Match 'Missing YAML inventory' }
                elseif ($SkipScan) { $output | Should -Match 'skipping adotaint' }
                else { $diagnostic | Should -Match 'invalid templateRepositories.*app' }
            }
            else {
                $arguments = @(Get-Content -LiteralPath $record)
                $arguments[0] | Should -Be 'scan'
                $index = [array]::IndexOf($arguments, '--entry-points')
                $index | Should -BeGreaterThan 0
                $arguments[$index + 1] | Should -BeExactly './entry-points/app.json'
                @($arguments | Where-Object { $_ -eq '--entry-points' }).Count | Should -Be 1
                $mapped = @($arguments | Where-Object { $_ -eq '--repository' -or $_ -like '*=/workspace/templates/*' })
                ($mapped -join ' ') | Should -BeExactly $Expected
            }
        }
        finally { $process.Dispose() }
    }
}
