function Get-AdoScopeOversizedAdminGroup {
    <#
    .SYNOPSIS
        Admin groups of one scope (organization or project) with more effective members than
        allowed, each with a ready-to-report detail (first 10 names, sorted). Shared by
        IAM001 (organization) and IAM004 (project).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Group,
        [Parameter(Mandatory)][ValidateSet('organization', 'project')][string]$Scope,
        [Parameter(Mandatory)][int]$MaxMembers
    )

    foreach ($g in $Group | Where-Object { $_ -is [hashtable] -and $_['scope'] -eq $Scope }) {
        $members = @($g['members'] | Where-Object { $_ -is [hashtable] })
        if ($members.Count -le $MaxMembers) { continue }
        $names = @($members | ForEach-Object { if ($_['principalName']) { $_.principalName } else { $_.descriptor } } | Sort-Object)
        $more = if ($names.Count -gt 10) { " (+$($names.Count - 10) more)" } else { '' }
        [pscustomobject]@{
            Group  = $g
            Detail = "$($members.Count) members, maximum ${MaxMembers}: $(($names | Select-Object -First 10) -join ', ')$more."
        }
    }
}

function Get-AdoScopeScopedAdminGroup {
    <#
    .SYNOPSIS
        Keeps organization groups and project groups inside the collected project scope.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable]$Context)

    $projects = @($Context.Collections.Projects.Items | ForEach-Object { $_['name'] })
    $Context.Collections.AdminGroups.Items | Where-Object {
        $_ -is [hashtable] -and ($_['scope'] -ne 'project' -or $_['project'] -in $projects)
    }
}

function Get-AdoScopeEntraNote {
    <#
    .SYNOPSIS
        A note when administrator groups include Entra ID groups: Azure DevOps lists a member of
        an Entra group only after that person has signed in, so counts and lists cover the
        identities visible to Azure DevOps, not the Entra group. A platform limit, not a gap.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Group)

    $with = @($Group | Where-Object { $_ -is [hashtable] -and ($_['entraGroups'] -as [int]) -gt 0 })
    if ($with) {
        [pscustomobject]@{ PSTypeName = 'AdoScope.Note'; Message = "$($with.Count) administrator group(s) include Entra ID groups: only their members who have signed in to Azure DevOps are visible here, not the whole Entra group." }
    }
}
