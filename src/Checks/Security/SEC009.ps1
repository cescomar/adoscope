@{
    Id          = 'SEC009'
    Title       = 'Credential stored as a plain-text variable in a variable group'
    Category    = 'Security'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Critical'
    Rationale   = 'A variable not marked as secret is shown in clear text in the UI, returned by the REST API to anyone who can read the variable group, and printed unmasked in pipeline logs. If it holds a credential, that credential must be considered leaked. A finding based on the name alone ("name suggests a credential") is weaker evidence: it is reported at nameOnlySeverity and needs a look at the value first.'
    Remediation = 'If the value is a credential: revoke and rotate it now, then store the new one as a secret variable (lock icon) or, better, in Azure Key Vault linked to the variable group; prefer workload identity federation where the target supports it. If it is not (a name-only match such as a lifetime or a setting), add the name to nameExclusions in the config or suppress the finding with a reason.'
    # Name hints catch credentials whose value pattern is unknown; values are never stored by the collector.
    # Exclusions drop names that point to a credential rather than hold it (TokenEndpoint, PasswordPolicyUrl).
    Parameters  = @{
        namePatterns     = @('*pat', '*pat_*', '*password*', '*passwd*', '*pwd*', '*secret*', '*token*', '*apikey*', '*api_key*', '*connectionstring*', '*privatekey*', '*credential*', '*passphrase*')
        nameExclusions   = @('*url', '*uri', '*endpoint', '*id', '*name', '*path', '*type', '*scope', '*expiry', '*expiration', '*length', '*header', '*audience', '*issuer', '*lifetime', '*ttl')
        # Severity of a finding based on the name alone; a value in a credential format keeps the check severity.
        nameOnlySeverity = 'High'
    }
    Validate    = { param($Parameters) if ($Parameters.nameOnlySeverity -cnotin 'Info', 'Low', 'Medium', 'High', 'Critical') { 'nameOnlySeverity must be one of Info, Low, Medium, High, Critical' } }
    Requires    = @('VariableGroups')
    Test        = {
        param($Context, $Parameters)
        foreach ($group in $Context.Collections.VariableGroups.Items) {
            # One finding per variable: a credential added later is new, not hidden by an older one.
            foreach ($v in Get-AdoScopeExposedVariable -Variable $group['variables'] -NamePattern $Parameters.namePatterns -NameExclusion $Parameters.nameExclusions) {
                New-AdoScopeFinding -Project $group['_project']?['name'] -Resource $group.name -ResourceId ([string]$group.id) -Key $v.Name `
                    -Detail "Variable '$($v.Name)' is not marked secret ($($v.Reason))." -Severity $(if ($v.ByName) { $Parameters.nameOnlySeverity })
            }
        }
    }
}
