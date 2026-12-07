$script:AuditStreamStatus = @('unknown', 'enabled', 'disabledByUser', 'disabledBySystem', 'deleted', 'backfilling')

function Get-AdoAuditStream {
    <#
    .SYNOPSIS
        Audit streams of the organization (auditservice, preview API), reduced to id, consumer
        type, status and status reason. consumerInputs (destination URL, token, connection
        string) and displayName (the destination) are never kept. The status is documented as a
        name and shown as a number in the official sample: both are kept as the name.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path '_apis/audit/streams' -Service auditservice `
        -ApiVersion $script:PreviewApiVersion.Audit
    foreach ($s in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict) {
        $status = $s['status']
        if (($status -is [int] -or $status -is [long]) -and $status -ge 0 -and $status -lt $script:AuditStreamStatus.Count) {
            $status = $script:AuditStreamStatus[$status]
        }
        @{
            id           = $s['id']
            consumerType = $s['consumerType']
            status       = [string]$status
            statusReason = if ($s['statusReason']) { Protect-AdoScopeText ([string]$s['statusReason']) } else { $null }
        }
    }
}
