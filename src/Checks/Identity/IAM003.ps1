@{
    Id          = 'IAM003'
    Title       = 'Guest account with administrator rights'
    Category    = 'Identity'
    Standards   = @('CICD-SEC-2')
    Severity    = 'High'
    Rationale   = 'A guest (Entra ID B2B) account is managed by another organization: its password, MFA and offboarding are outside your control. With administrator rights, a compromise or a missed offboarding on their side gives full control of your Azure DevOps.'
    Remediation = 'Remove guest accounts from administrator groups. If an external partner needs elevated access, grant the narrowest project role, time-bound, and review it regularly; consider disabling "External guest access" in Organization settings > Policies.'
    Requires    = @('AdminGroups', 'Projects')   # project groups are kept only for projects in scope
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        $guests = [ordered]@{}
        foreach ($group in Get-AdoScopeScopedAdminGroup -Context $Context) {
            foreach ($m in $group['members']) {
                if ($m -isnot [hashtable]) { continue }
                if (-not $m['metaType'] -and $m['descriptor'] -match '^(aad|msa)\.' -and $m['origin'] -ne 'msa') {
                    New-AdoScopeUnknown -Reason "guest status of administrator '$($m.descriptor)' is unknown"
                }
                if ($m['metaType'] -ne 'guest') { continue }
                if (-not $guests.Contains($m.descriptor)) { $guests[$m.descriptor] = @{ Member = $m; Groups = [System.Collections.Generic.List[string]]::new() } }
                $guests[$m.descriptor].Groups.Add([string]$group.principalName)
            }
        }
        foreach ($descriptor in $guests.Keys) {
            $member = $guests[$descriptor].Member
            $label = if ($member['principalName']) { $member.principalName } else { $descriptor }
            New-AdoScopeFinding -Resource $label -ResourceId $descriptor `
                -Detail "Guest account is administrator in: $(($guests[$descriptor].Groups | Sort-Object) -join ', ')."
        }
    }
}
