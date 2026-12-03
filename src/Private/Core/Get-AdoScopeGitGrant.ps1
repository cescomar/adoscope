function Get-AdoScopeGitGrant {
    <#
    .SYNOPSIS
        Allowed (and not denied) Git permissions from the GitPermissions collection, one object per
        entry and permission name: Project, Resource label, token, descriptor, principal name.
        Entries of projects outside the collected scope are skipped; organization-wide entries
        (token repoV2) are kept. Shared by SEC015 and SEC016.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][hashtable]$Context,
        [Parameter(Mandatory)][string[]]$Permission
    )

    $projects = @{}; foreach ($p in @($Context.Collections.Projects.Items)) { if ($p -is [hashtable] -and $p['id']) { $projects[[string]$p.id] = [string]$p['name'] } }
    $repositories = @{}
    foreach ($r in @($Context.Collections['Repositories']?['Items'])) { if ($r -is [hashtable] -and $r['id']) { $repositories[[string]$r.id] = [string]$r['name'] } }
    foreach ($e in @($Context.Collections.GitPermissions.Items)) {
        if ($e -isnot [hashtable]) { continue }
        if ($e['projectId'] -and -not $projects.ContainsKey([string]$e.projectId)) { continue }   # outside the audit scope
        $identity = if ($e['identity'] -is [hashtable]) { $e.identity } else { @{} }
        # Shown: custom name if set. Classified: both, so a custom label cannot hide a build service.
        $names = @(@($identity['name'], $identity['providerName']) | Where-Object { $_ })
        $principal = if ($names) { $names[0] } else { $e['descriptor'] }
        $where = if (-not $e['projectId']) { '(all projects)' }
        elseif (-not $e['repositoryId']) { '(all repositories)' }
        elseif ($repositories.ContainsKey([string]$e.repositoryId)) { $repositories[[string]$e.repositoryId] }
        else { [string]$e.repositoryId }
        if ($e['branch']) { $where += "/$($e.branch -replace '^refs/heads/')" }
        foreach ($name in $Permission) {
            $bit = $script:GitPermissionBit[$name]
            if (($e['effectiveAllow'] -band $bit) -and -not ($e['effectiveDeny'] -band $bit)) {
                [pscustomobject]@{
                    Project = if ($e['projectId']) { $projects[[string]$e.projectId] } else { $null }
                    Resource = "$where :: $principal"; Token = [string]$e['token']; Descriptor = [string]$e['descriptor']
                    Principal = [string]$principal; Names = $names; Permission = $name; Branch = $e['branch']; IsGroup = $identity['isContainer'] -eq $true
                    Resolved = $names.Count -gt 0
                }
            }
        }
    }
}
