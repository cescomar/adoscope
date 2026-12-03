function Get-AdoPipelinePermission {
    <#
    .SYNOPSIS
        Pipeline permissions of one protected resource in one project, reduced to what checks use:
        @{ allPipelines = @{ authorized } }, 'allPipelines' absent unless the resource is open to all.
        The response also names who authorized each pipeline (user name and e-mail): not kept.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project,
        [Parameter(Mandatory)][ValidateSet('endpoint', 'variablegroup', 'securefile', 'environment', 'queue')][string]$ResourceType,
        [Parameter(Mandatory)][string]$ResourceId
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/pipelines/pipelinePermissions/$ResourceType/$ResourceId" `
        -ApiVersion $script:PreviewApiVersion.PipelinePermissions
    $content = (Invoke-AdoScopeRequest -Uri $uri -Auth $Auth).Content
    # No object (e.g. 204) is unknown, not "restricted": the caller marks the item (_error).
    if ($content -isnot [hashtable]) { throw "pipeline permissions of $ResourceType $ResourceId returned no object." }
    # Absent = restricted. Present but not { authorized: bool } proves nothing either way: unknown, like a failure.
    $all = $content['allPipelines']
    if ($null -eq $all) { return @{} }
    if ($all -isnot [hashtable] -or $all['authorized'] -isnot [bool]) { throw "pipeline permissions of $ResourceType $ResourceId have an unexpected allPipelines value." }
    @{ allPipelines = @{ authorized = $all.authorized } }
}
