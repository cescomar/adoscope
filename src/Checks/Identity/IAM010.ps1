@{
    Id          = 'IAM010'
    Title       = 'Build service identity in an administrator group'
    Category    = 'Identity'
    Standards   = @('CICD-SEC-2', 'CICD-SEC-5')
    Severity    = 'High'
    Rationale   = 'Pipelines run as a build service identity (Project Collection Build Service or <project> Build Service). In Project Collection Administrators or Project Administrators, every pipeline of the organization or project, and every script or task it runs, acts as an administrator: one changed YAML file or compromised dependency can rewrite permissions, policies and service connections.'
    Remediation = 'Remove the build service identity from the administrator group (Organization or Project settings > Permissions > the group > Members, including the groups nested in it). Grant the pipeline only the specific permissions it needs, and keep "Limit job authorization scope" on (SEC005).'
    Requires    = @('AdminGroups', 'Projects')   # project groups are kept only for projects in scope
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        foreach ($group in @(Get-AdoScopeScopedAdminGroup -Context $Context)) {
            if (-not $group.ContainsKey('serviceMembers')) { New-AdoScopeUnknown -Reason "service identities of '$($group['principalName'])' were not collected (context collected before they were kept)"; continue }
            foreach ($s in @($group.serviceMembers | Where-Object { $_ -is [hashtable] })) {
                if ($s['_error'] -or -not $s['name']) { New-AdoScopeUnknown -Reason "a service identity in '$($group.principalName)' could not be named"; continue }
                if ($s.name -notlike '* Build Service (*)') { continue }   # the agent pool service and other plumbing
                $via = if ($s['via'] -and $s.via -ne 'direct') { " (through $($s.via))" } else { '' }
                New-AdoScopeFinding -Project $(if ($group['scope'] -eq 'project') { $group['project'] }) -Resource $group.principalName -ResourceId $group.descriptor -Key $s.descriptor `
                    -Detail "Build service identity '$($s.name)' is a member of '$($group.principalName)'${via}: pipelines running as it have administrator rights."
            }
        }
    }
}
