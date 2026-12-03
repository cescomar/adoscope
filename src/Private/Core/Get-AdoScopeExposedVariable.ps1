function Get-AdoScopeExposedVariable {
    <#
    .SYNOPSIS
        Non-secret variables that hold or are named like a credential, as { Name; Reason; ByName }
        sorted by name. ByName: only the name points to a credential (the value did not match a
        credential format), weaker evidence. Input is a ConvertTo-AdoScopeVariableSummary result (no values).
        Shared by SEC009 (variable groups), SEC011 (pipeline definitions) and SEC012 (releases).
        The value always wins; a name only counts when it does not describe *where* or
        *which* credential (TokenEndpoint, PasswordPolicyUrl, ClientSecretId).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()][object]$Variable,
        [Parameter(Mandatory)][string[]]$NamePattern,
        [string[]]$NameExclusion = @()
    )

    if ($Variable -isnot [hashtable]) { return }
    $exposed = foreach ($name in $Variable.Keys) {
        if ($Variable[$name]?['isSecret'] -eq $true) { continue }
        if ($Variable[$name]?['_valueLooksLikeCredential'] -eq $true) { [pscustomobject]@{ Name = [string]$name; Reason = 'value matches a credential format'; ByName = $false }; continue }
        $byName = @($NamePattern | Where-Object { $name -like $_ }).Count -and -not @($NameExclusion | Where-Object { $name -like $_ }).Count
        if ($byName) { [pscustomobject]@{ Name = [string]$name; Reason = 'name suggests a credential'; ByName = $true } }
    }
    $exposed | Sort-Object Name
}
