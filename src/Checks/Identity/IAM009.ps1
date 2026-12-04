@{
    Id          = 'IAM009'
    Title       = 'Personal access token with sensitive scopes outside the allowed profile'
    Category    = 'Identity'
    Standards   = @('CICD-SEC-6')
    Severity    = 'High'
    Rationale   = 'A scoped token can still change code, execute pipelines, manage permissions or retrieve secure files. A leak exposes those capabilities for the remaining lifetime of the token, even without full access.'
    Remediation = 'Revoke the token and replace it with only the scopes required by its workload, preferably using Microsoft Entra authentication instead. Review allowedScopes as the organization-wide profile; exemptTokenIds should contain only explicitly approved authorization IDs. Full-access tokens are covered by IAM006.'
    # Exact OAuth scope names, not suffix or wildcard rules. Secure-file read is sensitive because it retrieves secrets;
    # ordinary code, build, packaging and project read scopes are not included. Scope inheritance is not expanded.
    Parameters  = @{
        sensitiveScopes = @(
            'vso.agentpools_manage', 'vso.environment_manage', 'vso.auditstreams_manage',
            'vso.build_execute', 'vso.code_write', 'vso.code_manage', 'vso.code_full',
            'vso.extension_manage', 'vso.graph_manage', 'vso.identity_manage',
            'vso.machinegroup_manage', 'vso.memberentitlementmanagement_write',
            'vso.packaging_write', 'vso.packaging_manage', 'vso.pipelineresources_use',
            'vso.pipelineresources_manage', 'vso.project_manage', 'vso.release_execute',
            'vso.release_manage', 'vso.securefiles_read', 'vso.securefiles_write',
            'vso.securefiles_manage', 'vso.security_manage', 'vso.serviceendpoint_manage',
            'vso.taskgroups_manage', 'vso.tokens', 'vso.tokenadministration',
            'vso.variablegroups_write', 'vso.variablegroups_manage'
        )
        allowedScopes   = @()
        exemptTokenIds  = @()
    }
    Validate    = {
        param($Parameters)
        foreach ($name in 'sensitiveScopes', 'allowedScopes') {
            foreach ($scope in $Parameters[$name]) {
                if ($scope -notmatch '^vso\.[a-z][a-z0-9_.]*$') { "$name must contain exact vso.* scope names, not patterns or full-access scopes" }
            }
        }
        foreach ($id in $Parameters.exemptTokenIds) {
            if ([string]::IsNullOrWhiteSpace($id) -or $id -match '[*?\[\]\s]') { 'exemptTokenIds must contain exact authorization IDs, not patterns' }
        }
    }
    Requires    = @('PersonalAccessTokens')
    Test        = {
        param($Context, $Parameters)
        $now = ([datetime]$Context.CollectedAt).ToUniversalTime()
        foreach ($token in $Context.Collections.PersonalAccessTokens.Items) {
            if ($token -isnot [hashtable] -or $token['_error']) {
                New-AdoScopeUnknown -Reason 'personal access token metadata could not be read'
                continue
            }
            $id = $token['authorizationId']
            if ($id -is [string] -and $id -in $Parameters.exemptTokenIds) { continue }
            if ($token['isValid'] -isnot [bool]) {
                New-AdoScopeUnknown -Reason 'personal access token validity is missing or malformed'
                continue
            }
            if (-not $token['isValid']) { continue }
            $to = $token['validTo'] -as [datetime]
            if (-not $to) {
                New-AdoScopeUnknown -Reason 'personal access token expiry is missing or malformed'
                continue
            }
            if ($to.ToUniversalTime() -le $now) { continue }
            $from = $token['validFrom'] -as [datetime]
            if (-not $from -or $from -ge $to) {
                New-AdoScopeUnknown -Reason 'personal access token validity interval is missing or malformed'
                continue
            }
            if ($from.ToUniversalTime() -gt $now) { continue }
            if ($token['scope'] -isnot [string] -or [string]::IsNullOrWhiteSpace($token['scope'])) {
                New-AdoScopeUnknown -Reason 'personal access token scopes are missing or malformed'
                continue
            }
            $scopes = @($token['scope'].Trim().ToLowerInvariant() -split '\s+' | Sort-Object -Unique)
            if ($token['scope'] -eq 'app_token') { continue } # Only this representation is covered by IAM006.
            if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id)) {
                New-AdoScopeUnknown -Reason 'personal access token authorization ID is missing or malformed'
                continue
            }
            foreach ($scope in $scopes) {
                if ($scope -notmatch '^vso\.[a-z][a-z0-9_.]*$') {
                    New-AdoScopeUnknown -Reason 'personal access token scope list contains a malformed scope'
                    continue
                }
                if ($scope -notin $Parameters.sensitiveScopes -or $scope -in $Parameters.allowedScopes) { continue }
                $label = if ($token['displayName']) { [string]$token['displayName'] } else { $id }
                if ($token['user']) { $label = "$($token['user'])/$label" }
                New-AdoScopeFinding -Resource $label -ResourceId $id -Key $scope `
                    -Detail "Token has sensitive scope '$scope' outside the allowed profile; valid until $($to.ToUniversalTime().ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))."
            }
        }
    }
}
