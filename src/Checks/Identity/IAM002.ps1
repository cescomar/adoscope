@{
    Id          = 'IAM002'
    Title       = 'Inactive administrator'
    Category    = 'Identity'
    Standards   = @('CICD-SEC-2')
    Severity    = 'High'
    Rationale   = 'An administrator account nobody uses keeps full rights: it typically belongs to someone who changed role or left, is rarely monitored, and is a prime target because a takeover goes unnoticed.'
    Remediation = 'Confirm with the owner and remove the account from the administrator groups (or from the organization). Use time-bound elevation, for example Entra ID Privileged Identity Management on the group, instead of standing admin rights.'
    Parameters  = @{ days = 90 }
    Requires    = @('AdminGroups', 'UserEntitlements')
    Test        = {
        param($Context, $Parameters)
        $now = ([datetime]$Context.CollectedAt).ToUniversalTime()
        $entitlementByDescriptor = @{}
        foreach ($e in $Context.Collections.UserEntitlements.Items) {
            $d = $e['user']?['descriptor']
            if ($d) { $entitlementByDescriptor[$d] = $e }
        }
        # One finding per person, listing every admin group they are in.
        $admins = [ordered]@{}
        foreach ($group in $Context.Collections.AdminGroups.Items) {
            foreach ($m in @($group['members'] | Where-Object { $_ -is [hashtable] -and $_['descriptor'] })) {
                if (-not $admins.Contains($m.descriptor)) { $admins[$m.descriptor] = @{ Member = $m; Groups = [System.Collections.Generic.List[string]]::new() } }
                $admins[$m.descriptor].Groups.Add([string]$group.principalName)
            }
        }
        foreach ($descriptor in $admins.Keys) {
            $member = $admins[$descriptor].Member
            $label = if ($member['principalName']) { $member.principalName } else { $descriptor }
            # Service principals and managed identities have no sign-in record here: out of scope, not unknown.
            # aadsp. descriptors are service principals even without a Graph user record.
            if ($member['subjectKind'] -eq 'servicePrincipal' -or $descriptor -like 'aadsp.*') { continue }
            $entitlement = $entitlementByDescriptor[$descriptor]
            # ${...}: in '$entitlement?' the '?' would be part of the variable name.
            $last = ${entitlement}?['lastAccessedDate'] -as [datetime]
            $never = -not $last -or $last.Year -le 1
            $since = if ($never) { ${entitlement}?['dateCreated'] -as [datetime] } else { $last }
            # A person whose activity cannot be read is not "active": the check is Partial, never clean.
            if (-not $since) { New-AdoScopeUnknown -Reason "no license record or access date for administrator '$label'"; continue }
            $days = [int]($now - $since.ToUniversalTime()).TotalDays
            if ($days -lt $Parameters.days) { continue }
            $when = if ($never) { "Never signed in (added $days days ago)" } else { "Last access $days days ago" }
            New-AdoScopeFinding -Resource $label -ResourceId $descriptor `
                -Detail "$when; threshold $($Parameters.days) days. Administrator in: $(($admins[$descriptor].Groups | Sort-Object) -join ', ')."
        }
        Get-AdoScopeEntraNote -Group @($Context.Collections.AdminGroups.Items)
    }
}
