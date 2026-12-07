@{
    Id          = 'SEC020'
    Title       = 'Audit events are not streamed out of Azure DevOps'
    Category    = 'Security'
    Standards   = @('CICD-SEC-10')
    Severity    = 'Medium'
    Rationale   = 'Azure DevOps keeps audit events for 90 days, inside the organization. Without an enabled stream to a SIEM or log store, changes to permissions, policies and pipelines are not alerted on or kept longer, and a stream that stops (disabled by a user, or by the system after delivery failures) leaves a gap nobody sees.'
    Remediation = 'In Organization settings > Auditing > Streams, stream audit events to your SIEM or log store and keep the stream enabled. For a stream disabled by the system, fix the cause in its status reason (expired credentials, unreachable target) and enable it again. Auditing needs the organization to be connected to Microsoft Entra ID and turned on in Organization settings > Policies.'
    # A stream delivers when enabled or backfilling; deleted streams are ignored; a status this
    # check does not know (or 'unknown', a new stream) is uncertain: never read as missing.
    # requiredConsumerTypes: consumerType values that must each have a delivering stream (e.g. 'Splunk');
    # empty means any one delivering stream is enough.
    Parameters  = @{ requiredConsumerTypes = @() }
    Requires    = @('AuditStreams')
    Test        = {
        param($Context, $Parameters)
        $delivering = @(); $uncertain = @()
        foreach ($stream in $Context.Collections.AuditStreams.Items) {
            $id = [string]$stream['id']; $type = [string]$stream['consumerType']; $status = [string]$stream['status']
            if ($status -in 'enabled', 'backfilling') { $delivering += $type }
            elseif ($status -in 'disabledByUser', 'disabledBySystem') {
                $reason = if ($stream['statusReason']) { ": $($stream['statusReason'])" } else { '' }
                New-AdoScopeFinding -Resource "Audit stream $id ($type)" -ResourceId "auditstream/$id" `
                    -Detail "Audit stream $id to $type is $status$reason."
            }
            elseif ($status -ne 'deleted') {
                $uncertain += $type
                New-AdoScopeUnknown -Reason "audit stream $id ($type) has status '$status'"
            }
        }
        $required = @($Parameters.requiredConsumerTypes | Where-Object { $_ })
        if (-not $required) {
            if ($delivering.Count -eq 0 -and $uncertain.Count -eq 0) {
                New-AdoScopeFinding -Resource 'Audit streams' -ResourceId 'auditstreams' `
                    -Detail 'No audit stream is enabled: audit events stay only in Azure DevOps, for 90 days.'
            }
            return
        }
        foreach ($type in $required | Where-Object { $_ -notin $delivering -and $_ -notin $uncertain }) {
            New-AdoScopeFinding -Resource 'Audit streams' -ResourceId 'auditstreams' -Key $type `
                -Detail "No enabled audit stream to $type (requiredConsumerTypes)."
        }
    }
}
