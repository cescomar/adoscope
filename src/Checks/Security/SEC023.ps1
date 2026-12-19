@{
    Id          = 'SEC023'
    Title       = 'Service connection with a credential-based authentication scheme'
    Category    = 'Security'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Low'
    Rationale   = 'A service connection whose scheme takes a user name and password, a token or a certificate keeps whatever credential was entered until someone replaces it: it does not expire with the job, and it works from anywhere it leaks. The scheme shows the kind of credential the connection is configured for; whether one was entered and how long it lives is not visible through the API.'
    Remediation = 'Where the target service supports it, use workload identity federation, a managed identity or an OAuth or app installation scheme instead. Otherwise store a credential with the narrowest scope and a short expiry, record its owner, and rotate it.'
    # Schemes that carry a credential entered by a person. azurerm connections are SEC002/SEC007's.
    Parameters  = @{ credentialSchemes = @('UsernamePassword', 'Token', 'PersonalAccessToken', 'Certificate', 'ServicePrincipal', 'None') }
    Requires    = @('ServiceConnections')
    Test        = {
        param($Context, $Parameters)
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($endpoint in $Context.Collections.ServiceConnections.Items) {
            if ($endpoint -isnot [hashtable]) { continue }
            if (-not $seen.Add([string]$endpoint['id'])) { continue }   # shared across projects: report once
            $scheme = $endpoint['authorization']?['scheme']
            if ($scheme -isnot [string] -or [string]::IsNullOrWhiteSpace($scheme)) { New-AdoScopeUnknown -Reason "authentication scheme of service connection '$($endpoint['name'])' is missing"; continue }
            if ($endpoint['type'] -eq 'azurerm' -or $scheme -notin $Parameters.credentialSchemes) { continue }
            if ($scheme -eq 'ServicePrincipal') {
                if ($endpoint['type'] -ne 'dockerregistry') { continue }
                $mode = $endpoint['authorization']['parameters']?['authenticationType']
                if ($mode -isnot [string] -or [string]::IsNullOrWhiteSpace($mode)) { New-AdoScopeUnknown -Reason "authentication type of Docker registry '$($endpoint['name'])' is missing"; continue }
                if ($mode -ne 'spnKey') { continue }
                $scheme = 'ServicePrincipal (spnKey)'
            }
            elseif ($scheme -eq 'None') {
                if ($endpoint['type'] -ne 'externalnugetfeed') { continue }
                $hasKey = $endpoint['authorization']['hasNuGetKeyParameter']
                if ($hasKey -isnot [bool]) {
                    New-AdoScopeUnknown -Reason "API key authentication of NuGet feed '$($endpoint['name'])' could not be verified"
                    continue
                }
                if (-not $hasKey) { continue }
                $scheme = 'None (NuGet API key)'
            }
            New-AdoScopeFinding -Project $endpoint['_project']?['name'] -Resource $endpoint['name'] -ResourceId $endpoint['id'] `
                -Detail "Service connection '$($endpoint['name'])' (type $($endpoint['type'])) uses the credential-based scheme $scheme."
        }
    }
}
