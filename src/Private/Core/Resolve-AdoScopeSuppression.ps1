function Resolve-AdoScopeSuppression {
    <#
    .SYNOPSIS
        Marks findings covered by an active suppression (Suppressed, SuppressionReason) and
        returns one status per suppression: Active, Expired (valid through its Expires day,
        then ignored) or Unmatched (nothing to suppress: the issue is fixed or the entry is wrong).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Finding,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable[]]$Suppression,
        [datetime]$Today = [datetime]::UtcNow.Date
    )

    foreach ($s in $Suppression) {
        $matched = @()
        $status = 'Expired'
        if ($Today -le $s.Expires) {
            $matched = @($Finding | Where-Object {
                    $_.CheckId -eq $s.Check -and (
                        ($s['Fingerprint'] -and $s['Fingerprint'] -in $_.Fingerprint, $_.LegacyFingerprint) -or
                        ($s['ResourceId'] -and $_.ResourceId -eq $s['ResourceId'] -and (-not $s['Project'] -or $_.Project -eq $s['Project'])))
                })
            # A report schema 1 fingerprint names a whole resource: it suppresses every item of it.
            if ($s['Fingerprint'] -and @($matched | Where-Object { $_.Fingerprint -ne $s['Fingerprint'] }).Count) {
                Write-Warning "Suppression for $($s.Check) uses a fingerprint from report schema 1: it suppresses all $($matched.Count) item(s) of the resource. Replace it with the fingerprint of each finding you accept."
            }
            foreach ($f in $matched) {
                $f.Suppressed = $true
                $f.SuppressionReason = $s.Reason
            }
            $status = if ($matched) { 'Active' } else { 'Unmatched' }
        }
        [pscustomobject]@{
            Check   = $s.Check
            Target  = if ($s['Fingerprint']) { $s['Fingerprint'] } else { (@($s['Project'], $s['ResourceId']) | Where-Object { $_ }) -join '/' }
            Reason  = $s.Reason
            Expires = $s.Expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
            Status  = $status
            Matched = $matched.Count
        }
    }
}
