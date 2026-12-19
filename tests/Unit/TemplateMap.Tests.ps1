Describe 'Pipeline template repository mapping' {
    BeforeAll {
        $template = Get-Content -Raw (Join-Path $PSScriptRoot '../../templates/azure-pipelines.yml')
        $fragment = [regex]::Match($template, '(?ms)^ +set -u\s*\n.*?(?=^ +# Exit 0)').Value
        $fragment | Should -Not -BeNullOrEmpty
        $fragment = $fragment.Replace('$(Pipeline.Workspace)', '/workspace').Replace("`r", '')
    }

    It 'converts <Case> before scanning' -ForEach @(
        @{ Case = 'two mappings'; Map = '{"app":{"one":"repo-a","two":"repo_b"}}'; Code = 0; Expected = '--repository one=/workspace/templates/repo-a --repository two=/workspace/templates/repo_b' }
        @{ Case = 'no consumer'; Map = '{}'; Code = 0; Expected = '' }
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
        $start.Environment['ALIAS'] = 'app'
        $start.Environment['TEMPLATE_MAP'] = $Map
        $start.ArgumentList.Add('-c')
        $start.ArgumentList.Add($fragment + 'echo "${mapped[*]-}"')
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            $output = $process.StandardOutput.ReadToEnd().Trim()
            $diagnostic = $process.StandardError.ReadToEnd()
            $process.WaitForExit()
            $process.ExitCode | Should -Be $Code -Because $diagnostic
            if ($Code) { $diagnostic | Should -Match 'invalid templateRepositories.*app' }
            else { $output | Should -BeExactly $Expected }
        }
        finally { $process.Dispose() }
    }
}
