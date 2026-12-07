$script:GitNamespaceId = '2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87'
# Git Repositories namespace bits (security namespace 2e9eb7ed-..., api-version 7.1).
$script:GitPermissionBit = [ordered]@{ ForcePush = 8; PolicyExempt = 128; ManagePermissions = 8192; PullRequestBypassPolicy = 32768 }

function Get-AdoGitPermission {
    <#
    .SYNOPSIS
        Access control entries of the Git Repositories security namespace for the whole
        organization (token repoV2, recursive: organization, project, repository and branch
        scopes), one item per entry, with the principal's display name. Checks filter by the
        projects in scope. Only entries are read: group membership is not expanded.
        https://learn.microsoft.com/en-us/rest/api/azure/devops/security/access-control-lists/query
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "_apis/accesscontrollists/$script:GitNamespaceId" `
        -Query @{ token = 'repoV2'; recurse = 'true'; includeExtendedInfo = 'true' }
    $entries = foreach ($acl in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) {
        $scope = ConvertFrom-AdoScopeGitToken -Token ([string]$acl['token'])
        $aces = $acl['acesDictionary']
        if ($aces -isnot [hashtable]) { continue }
        foreach ($ace in $aces.Values) {
            $info = $ace['extendedInfo']
            # Missing extended info is not "nothing effective": fall back to the entry's own bits.
            $effective = $info -is [hashtable]
            @{
                token          = [string]$acl['token']
                projectId      = $scope.ProjectId
                repositoryId   = $scope.RepositoryId
                branch         = $scope.Branch
                descriptor     = [string]$ace['descriptor']
                allow          = [long]($ace['allow'] ?? 0)
                deny           = [long]($ace['deny'] ?? 0)
                effectiveAllow = if ($effective) { [long]($info['effectiveAllow'] ?? 0) } else { [long]($ace['allow'] ?? 0) }
                effectiveDeny  = if ($effective) { [long]($info['effectiveDeny'] ?? 0) } else { [long]($ace['deny'] ?? 0) }
            }
        }
    }
    $entries = @($entries)
    $names = Resolve-AdoScopeIdentity -Organization $Organization -Auth $Auth -Descriptor @($entries | ForEach-Object descriptor | Sort-Object -Unique)
    foreach ($e in $entries) {
        $identity = $names[$e.descriptor]
        # A failed name lookup keeps the entry (SEC015 still reports it by descriptor) and makes the collection Partial.
        if ($identity -is [hashtable] -and $identity['_error']) { $e._error = $identity._error; $identity = $null }
        $e.identity = $identity
        $e
    }
}

function Resolve-AdoScopeIdentity {
    <#
    .SYNOPSIS
        Display names of legacy identity descriptors (as used in ACLs), in batches. An identity
        the API does not return maps to $null: callers keep the descriptor. A failed batch maps
        its descriptors to @{ _error } instead of failing the ACLs already read.
        name is the custom display name if set (shown), providerName the provider's (classified).
        Well-known group SIDs in ACLs (S-1-9-...-0-0-0-0-n) come back under the group's real
        descriptor (observed live 2026-12-07), so a batch cannot match them by descriptor: each
        unmatched one is read alone and mapped when exactly one identity comes back.
        https://learn.microsoft.com/en-us/rest/api/azure/devops/ims/identities/read-identities
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Descriptor
    )

    $names = @{}
    # ponytail: fixed batch of 20 descriptors (~100 chars each) keeps URLs short; no documented limit.
    for ($i = 0; $i -lt $Descriptor.Count; $i += 20) {
        $batch = $Descriptor[$i..([math]::Min($i + 19, $Descriptor.Count - 1))]
        $uri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/identities' -Service vssps `
            -Query @{ descriptors = ($batch -join ','); queryMembership = 'None' }
        try { $identities = @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) }
        catch {
            $message = "names of $($batch.Count) Git permission principal(s): $(Protect-AdoScopeText $_.Exception.Message)"
            foreach ($d in $batch) { $names[$d] = @{ _error = $message } }
            continue
        }
        foreach ($identity in $identities) {
            $entry = ConvertTo-AdoScopeIdentityName -Identity $identity
            if ($entry) { $names[[string]$identity.descriptor] = $entry }
        }
        foreach ($d in $batch | Where-Object { -not $names.ContainsKey($_) }) {
            $uri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/identities' -Service vssps -Query @{ descriptors = $d; queryMembership = 'None' }
            try { $single = @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) }
            catch { $names[$d] = @{ _error = "name of a Git permission principal: $(Protect-AdoScopeText $_.Exception.Message)" }; continue }
            # The answer must be a different form of this principal, not another principal we asked for
            # (compared ignoring case, like the $names table; a match on $d itself was already taken above).
            if ($single.Count -eq 1 -and $single[0] -is [hashtable] -and $Descriptor -notcontains [string]$single[0]['descriptor'] -and
                ($entry = ConvertTo-AdoScopeIdentityName -Identity $single[0])) { $names[$d] = $entry }
        }
    }
    $names
}

function ConvertTo-AdoScopeIdentityName {
    <# name (custom display name if set, else the provider's), providerName and isContainer of one identity; $null if it has none. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()][object]$Identity)

    if ($Identity -isnot [hashtable] -or -not $Identity['descriptor']) { return }
    $provider = [string]$Identity['providerDisplayName']
    $name = if ($Identity['customDisplayName']) { [string]$Identity.customDisplayName } else { $provider }
    @{ name = $name; providerName = $provider; isContainer = $Identity['isContainer'] -eq $true }
}

function ConvertFrom-AdoScopeGitToken {
    <#
    .SYNOPSIS
        Splits a Git security token: repoV2 / {projectId} / {repositoryId} / refs/heads/<branch>/.
        Branch names are stored as hex UTF-16LE per path segment.
        https://devblogs.microsoft.com/devops/git-repo-tokens-for-the-security-service/
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Token)

    $parts = $Token.TrimEnd('/') -split '/'
    $branch = $null
    if ($parts.Count -gt 3) {
        $branch = (@($parts[3..($parts.Count - 1)]) | ForEach-Object {
                if ($_ -cmatch '^(?:[0-9a-f]{4})+$') {
                    $bytes = [byte[]]::new($_.Length / 2)
                    for ($b = 0; $b -lt $bytes.Length; $b++) { $bytes[$b] = [Convert]::ToByte($_.Substring($b * 2, 2), 16) }
                    [System.Text.Encoding]::Unicode.GetString($bytes)
                }
                else { $_ }
            }) -join '/'
    }
    [pscustomobject]@{
        ProjectId    = if ($parts.Count -gt 1) { $parts[1] } else { $null }
        RepositoryId = if ($parts.Count -gt 2) { $parts[2] } else { $null }
        Branch       = $branch
    }
}
