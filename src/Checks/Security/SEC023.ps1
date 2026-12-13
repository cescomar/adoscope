@{
    Id          = 'SEC023'
    Title       = 'Service connection with a credential-based authentication scheme'
    Category    = 'Security'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Low'
    Rationale   = 'A service connection whose scheme takes a user name and password, a token or a certificate keeps whatever credential was entered until someone replaces it: it does not expire with the job, and it works from anywhere it leaks. The scheme shows the kind of credential the connection is configured for; whether one was entered and how long it lives is not visible through the API.'
    Remediation = 'Where the target service supports it, use workload identity federation, a managed identity or an OAuth or app installation scheme instead. Otherwise store a credential with the narrowest scope and a short expiry, record its owner, and rotate it.'
    # Schemes that carry a credential entered by a person. azurerm connections are SEC002/SEC007's.
    Parameters  = @{ credentialSchemes = @('UsernamePassword', 'Token', 'PersonalAccessToken', 'Certificate') }
    Requires    = @('ServiceConnections')
    Test        = {
        param($Context, $Parameters)
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($endpoint in $Context.Collections.ServiceConnections.Items) {
            if ($endpoint -isnot [hashtable] -or $endpoint['type'] -eq 'azurerm') { continue }
            if (-not $seen.Add([string]$endpoint['id'])) { continue }   # shared across projects: report once
            $scheme = $endpoint['authorization']?['scheme']
            if ($scheme -isnot [string] -or -not $scheme) { New-AdoScopeUnknown -Reason "authentication scheme of service connection '$($endpoint['name'])' is missing"; continue }
            if ($scheme -notin $Parameters.credentialSchemes) { continue }
            New-AdoScopeFinding -Project $endpoint['_project']?['name'] -Resource $endpoint['name'] -ResourceId $endpoint['id'] `
                -Detail "Service connection '$($endpoint['name'])' (type $($endpoint['type'])) uses the credential-based scheme $scheme."
        }
    }
}
