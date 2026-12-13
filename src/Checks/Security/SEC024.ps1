@{
    Id          = 'SEC024'
    Title       = 'Active pipeline decorator from an unapproved publisher'
    Category    = 'Security'
    Standards   = @('CICD-SEC-8')
    Severity    = 'Medium'
    Rationale   = 'A pipeline decorator injects its own steps into pipeline jobs of the organization, before or after the steps the YAML declares, with the job''s token and secrets. The pipeline code shows nothing of it, so a change by its publisher reaches every decorated job without a review in any repository. Whether a given job runs it depends on the decorator''s targets and conditions.'
    Remediation = 'In Organization settings > Extensions, confirm who publishes and maintains the extension and what its decorator injects; disable or uninstall it if not required. Add the publisher to trustedPublishers in the config once reviewed.'
    # Built-in Microsoft extensions (flags 'builtIn' or 'trusted') and disabled extensions are skipped.
    Parameters  = @{ trustedPublishers = @() }
    Requires    = @('Extensions')
    Test        = {
        param($Context, $Parameters)
        foreach ($extension in $Context.Collections.Extensions.Items) {
            if ($extension -isnot [hashtable] -or [string]$extension['flags'] -match '\b(builtIn|trusted)\b') { continue }
            if ([string]$extension['installFlags'] -match '\bdisabled\b' -or $extension['publisherId'] -in $Parameters.trustedPublishers) { continue }
            $id = "$($extension['publisherId']).$($extension['extensionId'])"
            if ($extension['contributionTypes'] -isnot [array]) { New-AdoScopeUnknown -Reason "contributions of extension '$id' were not collected"; continue }
            if ('ms.azure-pipelines.pipeline-decorator' -notin $extension.contributionTypes) { continue }
            New-AdoScopeFinding -Resource ([string]($extension['extensionName'] ?? $id)) -ResourceId $id `
                -Detail "Extension '$id' by '$($extension['publisherName'])' contributes a pipeline decorator."
        }
    }
}
