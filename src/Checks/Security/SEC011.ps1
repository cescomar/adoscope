@{
    Id          = 'SEC011'
    Title       = 'Credential stored as a plain-text variable in a pipeline definition'
    Category    = 'Security'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Critical'
    Rationale   = 'A pipeline variable not marked as secret is visible in the pipeline editor, returned by the REST API to anyone who can read the pipeline, and printed unmasked in logs. If it holds a credential, that credential must be considered leaked. A finding based on the name alone ("name suggests a credential") is weaker evidence: it is reported at nameOnlySeverity and needs a look at the value first.'
    Remediation = 'If the value is a credential: revoke and rotate it now, then store the new one as a secret pipeline variable (lock icon), in a variable group linked to Azure Key Vault, or replace it with a service connection using workload identity federation. If it is not (a name-only match such as a lifetime or a setting), add the name to nameExclusions in the config or suppress the finding with a reason.'
    # Only variables defined in the pipeline settings (UI); variables written in the YAML file itself are not read.
    Parameters  = @{
        namePatterns     = @('*pat', '*pat_*', '*password*', '*passwd*', '*pwd*', '*secret*', '*token*', '*apikey*', '*api_key*', '*connectionstring*', '*privatekey*', '*credential*', '*passphrase*')
        nameExclusions   = @('*url', '*uri', '*endpoint', '*id', '*name', '*path', '*type', '*scope', '*expiry', '*expiration', '*length', '*header', '*audience', '*issuer', '*lifetime', '*ttl')
        # Severity of a finding based on the name alone; a value in a credential format keeps the check severity.
        nameOnlySeverity = 'High'
    }
    Validate    = { param($Parameters) if ($Parameters.nameOnlySeverity -cnotin 'Info', 'Low', 'Medium', 'High', 'Critical') { 'nameOnlySeverity must be one of Info, Low, Medium, High, Critical' } }
    Requires    = @('BuildDefinitions')
    Test        = {
        param($Context, $Parameters)
        foreach ($definition in $Context.Collections.BuildDefinitions.Items) {
            foreach ($v in Get-AdoScopeExposedVariable -Variable $definition['variables'] -NamePattern $Parameters.namePatterns -NameExclusion $Parameters.nameExclusions) {
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition.name -ResourceId ([string]$definition.id) -Key $v.Name `
                    -Detail "Variable '$($v.Name)' is not marked secret ($($v.Reason))." -Severity $(if ($v.ByName) { $Parameters.nameOnlySeverity })
            }
        }
    }
}
