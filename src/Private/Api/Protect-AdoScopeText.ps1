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
    )
    foreach ($pattern in $patterns) { $Text = $Text -replace $pattern, '[REDACTED]' }
    $Text
}

function ConvertTo-AdoScopeLogText {
    <#
    .SYNOPSIS
        Protect-AdoScopeText for text written to a console or CI log. Collected names
        (PAT display names, agents, repositories) are free text: '##vso[' or '##[' anywhere
        in a line is read by the Azure Pipelines agent as a logging command, and '::' at the
        start of a line by the GitHub Actions runner as a workflow command. Both are broken up.
        Not for comparisons: Protect-AdoScopeText alone decides what looks like a credential.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Text
    )

    (Protect-AdoScopeText $Text) -replace '##(?=(vso)?\[)', '## ' -replace '(?m)^(\s*)::', '$1: :'
}
