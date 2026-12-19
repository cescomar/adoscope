function ConvertTo-AdoScopeVariableSummary {
    <#
    .SYNOPSIS
        Reduces Azure DevOps variables (variable groups, pipeline definitions) to what checks
        need, WITHOUT VALUES: the API returns non-secret values in clear text, and a saved
        context must never contain credentials. Per variable:
          isSecret, _valueLooksLikeCredential (the value matched a credential pattern),
          allowOverride (settable when a run is queued; the API omits it when false, observed live)
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()][object]$Variable)

    $summary = @{}
    if ($Variable -isnot [hashtable]) { return $summary }
    # Connection strings can quote non-empty credentials, doubling the quote to escape it.
    $quotedCredential = '(?:^|;)\s*(?:password|pwd|accountkey|sharedaccesskey|clientsecret)\s*=\s*(?:"(?:[^"]|"")+"|''(?:[^'']|'''')+'')\s*(?:;|$)'
    foreach ($name in $Variable.Keys) {
        $value = [string]$Variable[$name]?['value']
        $override = $Variable[$name]?['allowOverride']
        $summary[$name] = @{
            isSecret                  = $Variable[$name]?['isSecret'] -eq $true
            _valueLooksLikeCredential = [bool]$value -and ($value -match $quotedCredential -or (Protect-AdoScopeText $value) -ne $value)
            allowOverride             = $override -is [bool] -and $override
        }
    }
    $summary
}
