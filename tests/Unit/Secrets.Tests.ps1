BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../adoscope.psd1') -Force
    function script:Protect([string]$Text) { InModuleScope adoscope -Parameters @{ T = $Text } { param($T) Protect-AdoScopeText $T } }
    function script:LogText([string]$Text) { InModuleScope adoscope -Parameters @{ T = $Text } { param($T) ConvertTo-AdoScopeLogText $T } }
}

# Synthetic values in the documented formats only; none is a real credential.
Describe 'Protect-AdoScopeText: credential formats' {
    It 'redacts a whole PEM private key block, header to footer' {
        $key = "-----BEGIN RSA PRIVATE KEY-----`nMIIEowIBAAKCAQEAsynthetic0body0line0one`nc3ludGhldGljIGtleSBib2R5`n-----END RSA PRIVATE KEY-----"
        Protect "before $key after" | Should -Be 'before [REDACTED] after'
    }

    It 'redacts a PEM block without footer to the end of the text' {
        Protect "x -----BEGIN PRIVATE KEY-----`nMIIEvQIBADANBgkqhkiG9w0BAQEFAAS" | Should -Be 'x [REDACTED]'
    }

    It 'redacts <Case>' -ForEach @(
        @{ Case = 'an Entra ID client secret'; Secret = 'abc8Q~' + ('Ab1_~.-' * 4) + 'Ab1_~' }
        @{ Case = 'a fine-grained GitHub token'; Secret = 'github_pat_' + ('A1b2C3d4E5' * 8) + 'Zz' }
        @{ Case = 'a SAS query'; Secret = 'sv=2022-11-02&ss=b&srt=sco&sp=rl&se=2027-01-01T00:00:00Z&sig=c3ludGhldGljc2lnbmF0dXJlMDEy%3D' }
        @{ Case = 'a SAS query, signature first'; Secret = 'sig=c3ludGhldGljc2lnbmF0dXJlMDEy%3D&sv=2022-11-02&sp=r' }
        @{ Case = 'a Slack bot token'; Secret = 'xoxb-' + 'c3ludGhldGlj-0123456789' }
        @{ Case = 'a Slack token after an underscore'; Secret = 'prod1_xoxb-' + 'c3ludGhldGlj-0123456789' }
        @{ Case = 'a Slack app token'; Secret = 'xapp-1-' + 'c3ludGhldGlj0123456789' }
        @{ Case = 'an npm token'; Secret = 'npm_' + 'c3ludGhldGlj' * 3 }
        @{ Case = 'a Google API key'; Secret = 'AIza' + 'c3ludGhldGlj' * 2 + 'A1b2C3d4E5f' }
        @{ Case = 'a password in a URL'; Secret = 'https://deploy:c3ludGhldGlj@host.example/x' }
        @{ Case = 'a percent-encoded password in a URL'; Secret = 'https://deploy:%2F%2Fc3ludGhldGlj@host.example/x' }
    ) {
        Protect "value $Secret end" | Should -Match '^value .*\[REDACTED\].* end$'
        Protect "value $Secret end" | Should -Not -Match 'c3ludGhldGlj|Q~Ab1|github_pat_'
    }

    It 'leaves <Case> alone' -ForEach @(
        @{ Case = 'a signed URL without SAS service version'; Text = 'https://example.com/release.zip?expires=1700000000&sig=abcdef0123456789abcdef' }
        @{ Case = 'a public key block'; Text = '-----BEGIN PUBLIC KEY----- MIIBIjANBgkqhkiG9w0BAQEFAAOC -----END PUBLIC KEY-----' }
        @{ Case = 'a tilde in ordinary text'; Text = 'cost ~3Q~ maybe, version 1.2.3Q~beta' }
        @{ Case = 'a URL with a user only'; Text = 'https://fabrikam@dev.azure.com/fabrikam/web/_git/app' }
        @{ Case = 'a port and an @ in a URL query'; Text = 'https://host.example:8443?user=a@b.example' }
        @{ Case = 'pipeline macros in a URL'; Text = 'https://$(user):$(password)@host.example/x' }
        @{ Case = 'a masked password in a URL'; Text = 'https://user:***@host.example/x' }
        @{ Case = 'a redacted password in a URL'; Text = 'https://user:[REDACTED]@host.example/x' }
        @{ Case = 'a template expression in a URL'; Text = 'https://user:${{ parameters.password }}@host.example/x' }
        @{ Case = 'a name that starts like a Slack token'; Text = 'xoxb-deployment-stage and xapp-1-preview-environment' }
    ) {
        Protect $Text | Should -Be $Text
    }

    It 'marks a variable holding <Case> as a credential' -ForEach @(
        @{ Case = 'a PEM key'; Value = "-----BEGIN OPENSSH PRIVATE KEY-----`nb3BlbnNzaC1rZXktdjEAAAAA`n-----END OPENSSH PRIVATE KEY-----" }
        @{ Case = 'an Entra ID client secret'; Value = 'Xy19Q~' + ('aB3' * 11) }
    ) {
        $summary = InModuleScope adoscope -Parameters @{ V = $Value } { param($V) ConvertTo-AdoScopeVariableSummary -Variable @{ Key = @{ value = $V; isSecret = $false } } }
        $summary['Key']['_valueLooksLikeCredential'] | Should -BeTrue
    }
}

Describe 'Connection strings in non-secret variables' {
    It 'SEC011 recognizes a quoted <Key> but not ordinary settings or empty credentials' -ForEach @(
        @{ Key = 'Password'; Value = 'Server=db;User Id=demo;Password="demo;only"' }
        @{ Key = 'Pwd'; Value = "Server=db;Pwd = 'demo''s phrase;only';Database=app" }
        @{ Key = 'AccountKey'; Value = 'AccountKey="demo""key";EndpointSuffix=example' }
        @{ Key = 'SharedAccessKey'; Value = "Endpoint=sb://example;SharedAccessKey='demo'" }
        @{ Key = 'ClientSecret'; Value = 'ClientSecret="demo phrase"' }
    ) {
        InModuleScope adoscope -Parameters @{ V = $Value } {
            param($V)
            $check = Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC011'
            $variables = ConvertTo-AdoScopeVariableSummary -Variable @{
                DB = @{ value = $V }
                Settings = @{ value = 'Server=db;Description="demo;only";Password="";Pwd=''''' }
                Hosts = @{ value = 'one;two;three' }
            }
            $definition = @{ id = 1; name = 'ci'; project = @{ name = 'web' }; variables = $variables }
            $context = @{ Collections = @{ BuildDefinitions = @{ Status = 'Ok'; Items = @($definition) } } }
            $r = Invoke-AdoScopeCheck -Context $context -Check $check
            $r.Checks.Status | Should -Be 'Evaluated'
            @($r.Findings | ForEach-Object Key) | Should -Be 'DB'
            $r.Findings.Severity | Should -Be 'Critical'
            ($context | ConvertTo-Json -Depth 10) | Should -Not -Match 'demo'
        }
    }
}

Describe 'Credential name heuristics (SEC009, SEC011, SEC012)' {
    It '<Check> reports <Name> by name: <Expected>' -ForEach @(
        foreach ($check in 'SEC009', 'SEC011', 'SEC012') {
            @{ Check = $check; Name = 'ServiceCredential'; Expected = $true }
            @{ Check = $check; Name = 'SigningPassphrase'; Expected = $true }
            @{ Check = $check; Name = 'TokenLifetime'; Expected = $false }
            @{ Check = $check; Name = 'TokenTtl'; Expected = $false }
            @{ Check = $check; Name = 'SortKey'; Expected = $false }
            @{ Check = $check; Name = 'KansasOffice'; Expected = $false }
        }
    ) {
        $found = InModuleScope adoscope -Parameters @{ C = $Check; N = $Name } {
            param($C, $N)
            $parameters = (Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq $C).Parameters
            $variables = ConvertTo-AdoScopeVariableSummary -Variable @{ $N = @{ value = 'plain value'; isSecret = $false } }
            @(Get-AdoScopeExposedVariable -Variable $variables -NamePattern $parameters.namePatterns -NameExclusion $parameters.nameExclusions).Count -gt 0
        }
        $found | Should -Be $Expected
    }

    It 'a name exclusion never hides a value in a credential format' {
        $found = InModuleScope adoscope {
            $parameters = (Import-AdoScopeCheck -Path $script:CheckRoot | Where-Object Id -eq 'SEC009').Parameters
            $variables = ConvertTo-AdoScopeVariableSummary -Variable @{ TokenLifetime = @{ value = 'github_pat_' + ('A1b2C3d4E5' * 8) + 'Zz'; isSecret = $false } }
            Get-AdoScopeExposedVariable -Variable $variables -NamePattern $parameters.namePatterns -NameExclusion $parameters.nameExclusions
        }
        $found.ByName | Should -BeFalse
    }
}

Describe 'ConvertTo-AdoScopeLogText: control characters' {
    It 'neutralizes a workflow command after a lone carriage return' {
        $out = LogText "repo`r::error file=x::spoofed"
        $out | Should -Not -Match "`r"
        $out | Should -Not -Match '(?m)^::'
        $out | Should -Be 'repo?::error file=x::spoofed'
    }

    It 'replaces escape, NEL and line separators, keeps line feeds, tabs and CRLF line ends' {
        LogText "a`e[2Kb`u{0085}c`u{2028}d`u{2029}e`tf`r`ng`nh" | Should -Be "a?[2Kb?c?d?e`tf`ng`nh"
    }

    It 'still breaks up logging commands' {
        LogText "x ##vso[task.setvariable variable=a]b" | Should -Be 'x ## vso[task.setvariable variable=a]b'
    }
}
