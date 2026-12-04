function Get-AdoPolicy {
    <# Branch policy configurations of one project, with _project. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    # List the project's complete inventory without a scope filter. The Git-specific endpoint,
    # without repositoryId and refName, returns only configurations defined at project level.
    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/policy/configurations"
    foreach ($policy in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict) {
        $policy._project = @{ id = $Project.id; name = $Project.name }
        $policy
    }
}
