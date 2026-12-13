function Get-AdoAdminGroup {
    <#
    .SYNOPSIS
        Administrator groups with their effective members: Project Collection Administrators
        (scope organization) and each project's Project Administrators (scope project).
        Nested groups are expanded. Each member records the group it was reached through (via).
        Built-in service identities (origin vsts or svc. descriptors: build service, agent pool
        service) are not members (they are not people) but are kept in serviceMembers with their
        name, for IAM010. entraGroups counts the Entra ID groups reached: their members appear in
        Azure DevOps only once they have signed in.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    $groups = @{}
    $users = @{}
    $groupsUri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/graph/groups' -Service vssps -ApiVersion $script:PreviewApiVersion.Graph
    $usersUri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/graph/users' -Service vssps -ApiVersion $script:PreviewApiVersion.Graph
    foreach ($g in Invoke-AdoScopeListRequest -Uri $groupsUri -Auth $Auth) { $groups[$g.descriptor] = $g }
    foreach ($u in Invoke-AdoScopeListRequest -Uri $usersUri -Auth $Auth) { $users[$u.descriptor] = $u }

    $items = foreach ($group in $groups.Values) {
        $name = [string]$group['principalName']
        $scope = $null
        if ($name -like '*\Project Collection Administrators') { $scope = 'organization' }
        elseif ($name -like '*\Project Administrators' -and [string]$group['domain'] -like '*/TeamProject/*') { $scope = 'project' }
        if (-not $scope) { continue }
        $expanded = Get-AdoScopeGroupMember -Organization $Organization -Auth $Auth -Descriptor $group.descriptor -Group $groups -User $users
        @{
            descriptor     = $group.descriptor
            principalName  = $name
            scope          = $scope
            project        = if ($scope -eq 'project') { $name -replace '^\[(.+)\]\\.*$', '$1' } else { $null }
            members        = @($expanded.Members)
            serviceMembers = @($expanded.Services)
            entraGroups    = $expanded.EntraGroups
        }
    }
    # Service identities without a Graph user record (svc. descriptors) are named in one batch lookup.
    $unnamed = @($items | Where-Object { $_ } | ForEach-Object { $_.serviceMembers } | Where-Object { -not $_.name } | ForEach-Object { $_.descriptor } | Sort-Object -Unique)
    if ($unnamed) {
        $names = Resolve-AdoScopeSubjectName -Organization $Organization -Auth $Auth -Descriptor $unnamed
        foreach ($s in @($items | ForEach-Object { $_.serviceMembers } | Where-Object { -not $_.name })) {
            $entry = $names[$s.descriptor]
            if ($entry -is [hashtable]) { $s._error = $entry._error } elseif ($entry) { $s.name = $entry }
        }
    }
    $items
}

function Resolve-AdoScopeSubjectName {
    <#
    .SYNOPSIS
        Display names of Graph subject descriptors (svc., aad., ...), in batches, through the
        identities API with subjectDescriptors (not descriptors, which takes ACL identity
        descriptors). Matched by the subjectDescriptor each identity returns, never by position.
        A descriptor the API does not return maps to nothing; a failed batch maps its
        descriptors to @{ _error }.
        https://learn.microsoft.com/en-us/rest/api/azure/devops/ims/identities/read-identities
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][string[]]$Descriptor
    )

    $names = @{}
    # ponytail: fixed batch of 20 descriptors keeps URLs short; no documented limit.
    for ($i = 0; $i -lt $Descriptor.Count; $i += 20) {
        $batch = $Descriptor[$i..([math]::Min($i + 19, $Descriptor.Count - 1))]
        $uri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/identities' -Service vssps -Query @{ subjectDescriptors = ($batch -join ','); queryMembership = 'None' }
        try {
            foreach ($identity in @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) | Where-Object { $_ -is [hashtable] }) {
                $name = if ($identity['customDisplayName']) { $identity.customDisplayName } else { $identity['providerDisplayName'] }
                if ($identity['subjectDescriptor'] -is [string] -and $name -is [string] -and $name) { $names[$identity.subjectDescriptor] = $name }
            }
        }
        catch {
            $message = "names of $($batch.Count) service identities in administrator groups: $(Protect-AdoScopeText $_.Exception.Message)"
            foreach ($d in $batch) { $names[$d] = @{ _error = $message } }
        }
    }
    $names
}

function Get-AdoScopeGroupMember {
    <#
    .SYNOPSIS
        Effective members of a group: breadth-first through nested groups, each group visited
        once. Returns Members (people and service principals), Services (built-in service
        identities, named when Graph lists them) and EntraGroups (Entra ID groups reached).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][string]$Descriptor,
        [Parameter(Mandatory)][hashtable]$Group,
        [Parameter(Mandatory)][hashtable]$User
    )

    $visited = [System.Collections.Generic.HashSet[string]]::new()
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $queue.Enqueue(@{ Descriptor = $Descriptor; Via = 'direct' })
    $found = [ordered]@{}
    $services = [ordered]@{}
    $entra = 0
    while ($queue.Count) {
        $current = $queue.Dequeue()
        if (-not $visited.Add($current.Descriptor)) { continue }   # cycles and shared nested groups
        if ($current.Descriptor -like 'aadgp.*') { $entra++ }
        $uri = Get-AdoScopeApiUri -Organization $Organization -Path "_apis/graph/Memberships/$([uri]::EscapeDataString($current.Descriptor))" -Query @{ direction = 'down' } `
            -Service vssps -ApiVersion $script:PreviewApiVersion.Graph
        foreach ($membership in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth) {
            $d = [string]$membership['memberDescriptor']
            if ($d -match '^(vssgp|aadgp)\.') {
                $via = if ($Group.ContainsKey($d)) { [string]$Group[$d]['principalName'] } else { $d }
                $queue.Enqueue(@{ Descriptor = $d; Via = $via })
                continue
            }
            $u = $User[$d]
            if ($d -like 'svc.*' -or ($u -and $u['origin'] -eq 'vsts')) {   # built-in service identity
                if (-not $services.Contains($d)) {
                    $services[$d] = @{ descriptor = $d; name = if ($u) { [string]($u['displayName'] ?? $u['principalName']) } else { $null }; via = $current.Via }
                }
                continue
            }
            if ($found.Contains($d)) { continue }
            $found[$d] = @{
                descriptor    = $d
                displayName   = if ($u) { $u['displayName'] } else { $null }
                principalName = if ($u) { $u['principalName'] } else { $null }
                origin        = if ($u) { $u['origin'] } else { $null }
                subjectKind   = if ($u) { $u['subjectKind'] } else { $null }
                metaType      = if ($u) { $u['metaType'] } else { $null }
                via           = $current.Via
            }
        }
    }
    @{ Members = @($found.Values); Services = @($services.Values); EntraGroups = $entra }
}
