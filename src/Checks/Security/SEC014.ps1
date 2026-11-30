@{
    Id          = 'SEC014'
    Title       = 'Service connection not used recently'
    Category    = 'Security'
    Standards   = @('CICD-SEC-6')
    Severity    = 'Medium'
    Rationale   = 'A credential nobody uses still grants access: it is rarely rotated or monitored, its owner may have left, and any pipeline authorized to use it can still act with its permissions. "No recorded use" also covers a connection created recently and not used yet: confirm with the owner.'
    Remediation = 'Confirm with the owner, then delete the service connection (Project settings > Service connections > the connection > Delete) and revoke the credential behind it: the secret, certificate or app registration in Entra ID, or the token on the target system.'
    Parameters  = @{ days = 90 }
    Requires    = @('ServiceConnectionUsage')
    Test        = {
        param($Context, $Parameters)
        # Measured from collection time, not now: offline re-runs give the same answer.
        $now = ([datetime]$Context.CollectedAt).ToUniversalTime()
        foreach ($endpoint in $Context.Collections.ServiceConnectionUsage.Items) {
            if ($endpoint['_error'] -or $endpoint['_lastUse'] -isnot [hashtable]) { continue }   # history unreadable: unknown, not unused (collection is Partial)
            $last = $endpoint._lastUse['time'] -as [datetime]
            if ($last) {
                $days = [int]($now - $last.ToUniversalTime()).TotalDays
                if ($days -lt $Parameters.days) { continue }
                $by = if ($endpoint._lastUse['pipeline']) { " by '$($endpoint._lastUse.pipeline)'" } else { '' }
                $detail = "Last used $days days ago$by; threshold $($Parameters.days) days."
            }
            else { $detail = "No recorded use; threshold $($Parameters.days) days." }
            New-AdoScopeFinding -Project $endpoint['_project']?['name'] -Resource $endpoint.name -ResourceId $endpoint.id -Detail $detail
        }
    }
}
