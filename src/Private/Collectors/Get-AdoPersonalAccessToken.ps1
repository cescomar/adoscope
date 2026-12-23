function Get-AdoPersonalAccessToken {
    <#
    .SYNOPSIS
        Personal access tokens of every licensed user (Token Admin API, vssps), reduced to
        metadata: name, scope, validity, target organizations. Token values are never kept;
        the API returned them empty when observed, and the allow-list keeps it that way.
        A user whose tokens cannot be read is marked (_error), not dropped silently. If no
        user's tokens can be read (typically: the identity is not an organization
        administrator), the first error is thrown, so the collection is Forbidden or Failed:
        "Partial with one placeholder per user" would let IAM006-IAM008 look almost clean.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    $usersUri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/userentitlements' -Service vsaex `
        -ApiVersion $script:PreviewApiVersion.UserEntitlements
    $users = 0; $failed = 0; $firstError = $null
    foreach ($entitlement in Invoke-AdoScopeListRequest -Uri $usersUri -Auth $Auth -ItemProperty 'members' -Cache) {
        $descriptor = $entitlement['user']?['descriptor']
        $users++
        if (-not $descriptor) {
            # A licensed user whose tokens cannot be asked for: unread, never "no tokens".
            $user = [string]($entitlement['user']?['principalName'] ?? $entitlement['id'] ?? 'a licensed user')
            $failed++
            $message = "personal access tokens of '$user': the user entitlement has no descriptor"
            if (-not $firstError) { $firstError = $message }
            @{ user = $user; userDescriptor = $null; _error = $message }
            continue
        }
        $user = [string]($entitlement['user']?['principalName'] ?? $descriptor)
        $uri = Get-AdoScopeApiUri -Organization $Organization -Path "_apis/tokenadmin/personalaccesstokens/$([uri]::EscapeDataString($descriptor))" -Service vssps
        try { $tokens = @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) }
        catch {
            $failed++
            if (-not $firstError) { $firstError = $_ }
            @{ user = $user; userDescriptor = $descriptor; _error = "personal access tokens of '$user': $(Protect-AdoScopeText $_.Exception.Message)" }
            continue
        }
        foreach ($t in $tokens) {
            $targets = $t['targetAccounts']
            @{
                user             = $user
                userDescriptor   = $descriptor
                authorizationId  = [string]$t['authorizationId']
                displayName      = $t['displayName']
                scope            = if ($t['scope'] -is [string]) { $t.scope } else { $null }
                validFrom        = $t['validFrom']
                validTo          = $t['validTo']
                isValid          = if ($t['isValid'] -is [bool]) { $t.isValid } else { $null }
                # No target list means the token works in every organization the user can access.
                allOrganizations = $null -eq $targets -or @($targets).Count -eq 0
            }
        }
    }
    # No user at all is a hidden list, not an organization without tokens.
    if (-not $users) { throw 'No licensed user was returned: personal access tokens cannot be listed.' }
    # The caller collects the output with @(...): the throw discards the placeholders above.
    if ($users -and $failed -eq $users) { throw $firstError }
}
