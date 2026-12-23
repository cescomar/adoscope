function Protect-AdoScopeText {
    <#
    .SYNOPSIS
        Redacts anything that looks like a credential before text reaches a log,
        warning, exception or report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Text
    )

    if (-not $Text) { return $Text }
    $patterns = @(
        '(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}'   # Authorization header values (not prose like "Basic + Test Plans")
        '\beyJ[\w-]+\.[\w-]+\.[\w-]*'                   # JWT (Entra access tokens)
        '\b[A-Za-z0-9]{84}\b'                           # Azure DevOps PAT (current format)
        '\b[a-z2-7]{52}\b'                              # Azure DevOps PAT (legacy base32)
        '\bgh[pousr]_[A-Za-z0-9]{36,}\b'                # GitHub tokens
        '\bAKIA[0-9A-Z]{16}\b'                          # AWS access key id
        '[A-Za-z0-9+/]{86}=='                           # Azure storage account key
        '(?i)\b(password|pwd|accountkey|sharedaccesskey|clientsecret)\s*=\s*[^;\s"'']+'   # connection strings
        # user:password@ in a URL; not a placeholder in the password's place: $(x), ${x}, ${{ x }}, $[x], $NAME,
        # {x}, <x>, %NAME%, ***, [REDACTED]. A percent-encoded password (%40...) is one.
        '(?<=://)[^\s/?#:@]*:(?!(?:\$\([^@\s]*\)|\$?\{[^@]*\}|\$\[[^@]*\]|(?-i:\$[A-Z_][A-Z0-9_]*)|<[^@\s]*>|%[A-Za-z_]\w*%|\*+|\[REDACTED\])@)[^\s/?#@]+(?=@)'
    )
    foreach ($pattern in $patterns) { $Text = $Text -replace $pattern, '[REDACTED]' }
    # Case-sensitive formats, with boundaries so that ordinary words and identifiers do not match.
    $exact = @(
        '(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)'   # PEM key block, header to footer (or to the end)
        '(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])'   # Entra ID client secret
        '\bgithub_pat_[A-Za-z0-9_]{82}\b'                                                          # GitHub fine-grained token
        '(?<![A-Za-z0-9])xox[abeoprs]-(?=[A-Za-z-]*[0-9])[A-Za-z0-9-]{10,}'                                      # Slack tokens (they contain digits)
        '(?<![A-Za-z0-9])xapp-[0-9]-(?=[A-Za-z-]*[0-9])[A-Za-z0-9-]{10,}'                                        # Slack app-level token
        '(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}\b'                                                                  # npm access token
        '(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])'                                 # Google API key
        '(?i)\bsv=[0-9]{4}-[0-9]{2}-[0-9]{2}\b[^\s"''<>]*?\bsig=[A-Za-z0-9%+/=]+'                 # SAS: a signature after its service version
        '(?i)\bsig=[A-Za-z0-9%+/=]+(?=[^\s"''<>]*?\bsv=[0-9]{4}-[0-9]{2}-[0-9]{2}\b)'             # SAS: the same, signature first
    )
    foreach ($pattern in $exact) { $Text = $Text -creplace $pattern, '[REDACTED]' }
    $Text
}

function ConvertTo-AdoScopeLogText {
    <#
    .SYNOPSIS
        Protect-AdoScopeText for text written to a console or CI log. Collected names
        (PAT display names, agents, repositories) are free text: '##vso[' or '##[' anywhere
        in a line is read by the Azure Pipelines agent as a logging command, and '::' at the
        start of a line by the GitHub Actions runner as a workflow command. Both are broken up.
        Control characters other than line feed and tab (a lone carriage return starts a new line
        for some runners, escape sequences rewrite the terminal) become '?' first.
        Not for comparisons: Protect-AdoScopeText alone decides what looks like a credential.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Text
    )

    (Protect-AdoScopeText $Text) -replace '\r\n', "`n" -replace '[\p{Cc}\u0085\u2028\u2029-[\n\t]]', '?' -replace '##(?=(vso)?\[)', '## ' -replace '(?m)^(\s*)::', '$1: :'
}
