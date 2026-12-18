$script:ApiVersion = '7.1'
# Endpoints that only exist as previews; one place to bump them.
$script:PreviewApiVersion = @{
    PipelinePermissions  = '7.1-preview.1'
    BuildGeneralSettings = '7.1-preview.1'
    CheckConfigurations  = '7.1-preview.1'
    Graph                = '7.1-preview.1'
    ExtensionManagement  = '7.1-preview.1'
    UserEntitlements     = '7.1-preview.3'
    Audit                = '7.1-preview.1'
}
$script:AllowedHosts = @('dev.azure.com', 'vsaex.dev.azure.com', 'vssps.dev.azure.com', 'vsrm.dev.azure.com', 'extmgmt.dev.azure.com', 'auditservice.dev.azure.com', 'feeds.dev.azure.com')
$script:MaxAttempts = 5
# Per-runspace counters read by tools/Measure-AdoScope.ps1 (parallel runspaces keep their own).
$script:RequestStats = @{ Requests = 0; Retries = 0; ThrottlePauses = 0; ThrottleSeconds = 0 }
# Successful responses by URI, for -Cache requests; Get-AdoScopeContext enables it ($null = off) per project
# and for the organization phase. Only status, the headers read here and the body text are kept (never the
# response object, whose request still carries the Authorization header); the body is parsed again on each
# hit, so collectors that add keys to items never see each other's changes.
$script:ResponseCache = $null

function Invoke-AdoScopeRequest {
    <#
    .SYNOPSIS
        The only function that talks to Azure DevOps. GET only, allow-listed hosts
        only, no redirects (credentials never follow a 302), retries on throttling.
        Returns @{ Content = <hashtable>; ContinuationToken = <string|null> }.
        Failures throw HttpRequestException with StatusCode set (403 -> Forbidden collection).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][uri]$Uri,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [string]$Method = 'GET',
        # Reuse an earlier successful response to the same URI (lists read by two collections).
        [switch]$Cache
    )

    if ($Method -ne 'GET') { throw "adoscope is read-only: refused $Method $($Uri.AbsolutePath)." }
    Assert-AdoScopeHost -Uri $Uri
    $useCache = $Cache -and $null -ne $script:ResponseCache
    if ($useCache -and $script:ResponseCache.ContainsKey($Uri.AbsoluteUri)) { return ConvertFrom-AdoScopeResponse -Response $script:ResponseCache[$Uri.AbsoluteUri] -Uri $Uri }
    $headers = @{ Authorization = Get-AdoScopeAuthorizationHeader -Auth $Auth; Accept = 'application/json' }
    $refreshed = $false

    for ($attempt = 1; ; $attempt++) {
        # A blocked redirect (invalid PAT -> sign-in page) only writes a non-terminating error and
        # still returns the 302 response. Connection failures and timeouts are retried like 5xx
        # (GET is idempotent); TLS/certificate failures and a caller's cancellation are not.
        try {
            $response = Invoke-WebRequest -Uri $Uri -Method Get -Headers $headers -SkipHttpErrorCheck -MaximumRedirection 0 `
                -TimeoutSec 100 -ErrorAction SilentlyContinue
        }
        catch {
            $e = $_.Exception
            $transient = $e -is [System.Threading.Tasks.TaskCanceledException] -or $e -is [System.IO.IOException] -or
                ($e -is [System.Net.Http.HttpRequestException] -and $e.InnerException -isnot [System.Security.Authentication.AuthenticationException])
            if (-not $transient -or $attempt -ge $script:MaxAttempts) { throw }
            $response = $null
        }
        $script:RequestStats.Requests++
        $status = if ($null -ne $response) { [int]$response.StatusCode } else { 0 }
        $wait = 0
        $retryAfter = if ($response) { Get-AdoScopeHeader -Response $response -Name 'Retry-After' }
        if ($retryAfter) {
            $hint = $null
            $retryAfter = $retryAfter.Trim()
            if ($retryAfter -match '^[0-9]+$') {
                # Delay-seconds has no Int32 limit. Only values up to the 300s budget need exact precision.
                $wait = [double]::Parse($retryAfter, [cultureinfo]::InvariantCulture)
            }
            elseif ([System.Net.Http.Headers.RetryConditionHeaderValue]::TryParse($retryAfter, [ref]$hint) -and $null -ne $hint.Date) {
                $wait = [math]::Ceiling(($hint.Date - [datetimeoffset]::UtcNow).TotalSeconds)
            }
            else { Write-Verbose "HTTP $status on $($Uri.AbsolutePath): ignoring invalid Retry-After." }
            if ($wait -gt 300 -and ($status -eq 429 -or $status -ge 500)) {
                throw "HTTP $status on $($Uri.AbsolutePath): Retry-After exceeds the 300-second wait budget."
            }
        }
        if ($status -in 0, 429, 500, 502, 503, 504 -and $attempt -lt $script:MaxAttempts) {
            # Never sooner than the server asked; otherwise exponential, with up to 25% jitter so
            # parallel runspaces do not retry in step.
            $delay = if ($wait -gt 0) { $wait } else { [math]::Pow(2, $attempt) * (1 + (Get-Random -Maximum 0.25)) }
            $what = if ($status) { "HTTP $status" } else { 'no response' }
            $message = "$what on $($Uri.AbsolutePath); retry $attempt in $([math]::Round($delay))s."
            if ($delay -gt 3) { Write-Warning $message } else { Write-Verbose $message }
            $script:RequestStats.Retries++
            $script:RequestStats.ThrottleSeconds += $delay
            Start-Sleep -Seconds $delay
            continue
        }
        if ($null -eq $response) { throw "GET $($Uri.AbsolutePath) returned no response." }
        # Entra tokens expire (about 1 hour); long audits outlive them. Tokens from Azure CLI or
        # Az can be re-issued: refresh from the same source (the identity must not change during
        # the audit) and retry. A failed refresh is not tried again on every later 401. A PAT
        # cannot be refreshed, so its failure stands.
        $authFailed = $status -in 401, 203 -or ($status -ge 300 -and $status -lt 400)
        if ($authFailed -and -not $refreshed -and $Auth.Source -in 'Azure CLI', 'Az PowerShell' -and -not $Auth.PSObject.Properties['RefreshFailed']) {
            $refreshed = $true
            $fresh = Get-AdoScopeAzureToken -Source $Auth.Source
            if ($fresh) {
                Write-Verbose "Access token rejected (HTTP $status); using a new token from $($fresh.Source)."
                $Auth.Secret = $fresh.Secret
                $headers.Authorization = Get-AdoScopeAuthorizationHeader -Auth $Auth
                continue
            }
            $Auth | Add-Member -NotePropertyName RefreshFailed -NotePropertyValue $true -Force
        }
        $result = ConvertFrom-AdoScopeResponse -Response $response -Uri $Uri
        if ($useCache) {
            $kept = @{}
            foreach ($name in 'Content-Type', 'x-ms-continuationtoken') { $kept[$name] = Get-AdoScopeHeader -Response $response -Name $name }
            $script:ResponseCache[$Uri.AbsoluteUri] = [pscustomobject]@{ StatusCode = $status; Headers = $kept; Content = [string]$response.Content }
        }
        # Azure DevOps announces throttling on successful responses before it starts rejecting:
        # pausing here keeps large audits from being blocked.
        if ($wait -gt 0) {
            $remaining = Get-AdoScopeHeader -Response $response -Name 'X-RateLimit-Remaining'
            $message = if ($wait -gt 300) {
                $wait = 300
                'Azure DevOps returned data with Retry-After above the 300-second budget; limiting the pause to 300s.'
            }
            else { "Azure DevOps is throttling (X-RateLimit-Remaining: $remaining); pausing ${wait}s." }
            if ($wait -gt 3) { Write-Warning $message } else { Write-Verbose $message }
            $script:RequestStats.ThrottlePauses++
            $script:RequestStats.ThrottleSeconds += $wait
            Start-Sleep -Seconds $wait
        }
        return $result
    }
}

function ConvertFrom-AdoScopeResponse {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$Response,
        [Parameter(Mandatory)][uri]$Uri
    )

    $status = [int]$Response.StatusCode
    $isJson = (Get-AdoScopeHeader -Response $Response -Name 'Content-Type') -match 'application/json'
    $where = "GET $($Uri.AbsolutePath)"

    # Invalid PAT: Azure DevOps answers 203 or a redirect with an HTML sign-in page, not 401.
    if ($status -eq 401 -or $status -eq 203 -or ($status -ge 300 -and $status -lt 400) -or ($status -eq 200 -and -not $isJson)) {
        throw [System.Net.Http.HttpRequestException]::new(
            "$where - authentication failed (HTTP $status). Check the token, its expiry and its scopes.", $null, [System.Net.HttpStatusCode]::Unauthorized)
    }
    $content = if ($isJson -and $Response.Content) { $Response.Content | ConvertFrom-Json -AsHashtable -Depth 100 } else { $null }
    if ($status -ge 400) {
        $detail = if ($content -is [hashtable] -and $content['message']) { ": $($content.message)" } else { '' }
        throw [System.Net.Http.HttpRequestException]::new(
            (Protect-AdoScopeText "$where returned HTTP $status$detail"), $null, [System.Net.HttpStatusCode]$status)
    }
    [pscustomobject]@{
        Content           = $content
        ContinuationToken = Get-AdoScopeHeader -Response $Response -Name 'x-ms-continuationtoken'
    }
}

function Invoke-AdoScopeListRequest {
    <# Follows continuation tokens (header or body) and emits every item of every page. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][uri]$Uri,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        # 'value' for most list APIs; 'members' for user entitlements.
        [string]$ItemProperty = 'value',
        # See Invoke-AdoScopeRequest -Cache.
        [switch]$Cache,
        # For inventories that prove absence: every item must be an object and a null list needs count 0.
        # The default tolerates the null placeholders and count-less null lists identity lookups return.
        [switch]$Strict
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $pageUri = $Uri
    while ($true) {
        $page = Invoke-AdoScopeRequest -Uri $pageUri -Auth $Auth -Cache:$Cache
        $content = $page.Content
        # A list page is { <ItemProperty>: [...] } (or a count-only zero); anything else is an API
        # change or an error page, and must fail the collection instead of reading as empty.
        # Read the list without a pipeline (an if-expression would unroll a one-item array).
        $items = $null; $count = $null; $has = $false
        $valid = $content -is [hashtable]
        if ($valid) { $has = $content.ContainsKey($ItemProperty); $items = $content[$ItemProperty]; $count = $content['count'] }
        $emptyCount = ($count -is [int] -or $count -is [long]) -and $count -eq 0
        $valid = $valid -and ($items -is [System.Collections.IList] -or
            ($null -eq $items -and ($emptyCount -or ($has -and -not $Strict -and -not ($count -is [ValueType] -and $count -gt 0)))))
        if (-not $valid) { throw "GET $($Uri.AbsolutePath) returned an invalid list: '$ItemProperty' is missing or not a list." }
        # In Azure DevOps list responses count is the number of items on this page: a page that
        # contradicts it is not proof of what it lists.
        $onPage = if ($null -eq $items) { 0 } else { $items.Count }
        if ($Strict -and ($count -is [int] -or $count -is [long]) -and $count -ne $onPage) {
            throw "GET $($Uri.AbsolutePath) returned an invalid list: count $count, $onPage item(s)."
        }
        foreach ($item in $items) {
            if ($Strict -and $item -isnot [hashtable]) { throw "GET $($Uri.AbsolutePath) returned an invalid list: an item is not an object." }
            if ($null -ne $item) { $item }
        }

        $token = $page.ContinuationToken
        if (-not $token -and $content -is [hashtable]) { $token = $content['continuationToken'] }
        if (-not $token) { return }
        if (-not $seen.Add($token)) { throw "Paging loop detected on GET $($Uri.AbsolutePath): continuation token repeated." }
        $separator = if ($Uri.Query) { '&' } else { '?' }
        $pageUri = [uri]"$Uri${separator}continuationToken=$([uri]::EscapeDataString($token))"
    }
}

function Assert-AdoScopeHost {
    [CmdletBinding()]
    param([Parameter(Mandatory)][uri]$Uri)

    $allowed = $Uri.Scheme -eq 'https' -and ($Uri.Host -in $script:AllowedHosts -or $Uri.Host -like '*.visualstudio.com')
    if (-not $allowed) { throw "Refused to send credentials to '$($Uri.Scheme)://$($Uri.Host)': not an Azure DevOps Services host." }
}

function Get-AdoScopeHeader {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][object]$Response,
        [Parameter(Mandatory)][string]$Name
    )

    if ($null -eq $Response.Headers -or -not $Response.Headers.ContainsKey($Name)) { return $null }
    @($Response.Headers[$Name])[0]
}

function Get-AdoScopeApiUri {
    <#
    .SYNOPSIS
        Builds an API URI. Path segments that may contain spaces (project names)
        must be escaped by the caller with [uri]::EscapeDataString.
    #>
    [CmdletBinding()]
    [OutputType([uri])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$Query = @{},
        [ValidateSet('dev', 'vsaex', 'vssps', 'vsrm', 'extmgmt', 'auditservice', 'feeds')][string]$Service = 'dev',
        [string]$ApiVersion = $script:ApiVersion
    )

    $hostName = if ($Service -eq 'dev') { 'dev.azure.com' } else { "$Service.dev.azure.com" }
    $pairs = @("api-version=$ApiVersion") + @($Query.Keys | Sort-Object | ForEach-Object {
            '{0}={1}' -f $_, [uri]::EscapeDataString([string]$Query[$_])
        })
    [uri]"https://$hostName/$Organization/$($Path.TrimStart('/'))?$($pairs -join '&')"
}

function ConvertTo-AdoScopeOrganization {
    <# Accepts 'org', 'dev.azure.com/org', 'https://dev.azure.com/org/' or 'https://org.visualstudio.com'. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Value)

    $v = $Value.Trim() -replace '^https?://', '' -replace '/+$', ''
    $name = switch -Regex ($v) {
        '^dev\.azure\.com/([^/]+)$' { $Matches[1]; break }
        '^([^./]+)\.visualstudio\.com$' { $Matches[1]; break }
        '^[^./]+$' { $v; break }
        default { $null }
    }
    if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,48}$') { throw "Invalid Azure DevOps organization '$Value'." }
    $name
}
