function Get-AdoEnvironment {
    <#
    .SYNOPSIS
        Deployment environments of one project with _project and _checks (approvals and
        checks: type.name is Approval, ExtendsCheck = Required template, Task Check, ...).
        Uses the GET list per environment, not the POST query endpoint, so the client
        stays GET-only.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/environments"
    foreach ($environment in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache) {
        # Same URI as Get-AdoScopeGateCheck (GateProfiles), so each environment's checks are read once.
        $checksUri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/pipelines/checks/configurations" `
            -Query @{ resourceType = 'environment'; resourceId = $environment.id; '$expand' = 'settings' } -ApiVersion $script:PreviewApiVersion.CheckConfigurations
        $environment._project = @{ id = $Project.id; name = $Project.name }
        # On failure _checks is $null (unknown), never an empty list: PIP001/PIP002 must not report "no checks".
        Add-AdoScopeEnrichment -Item $environment -Key '_checks' -What 'approvals and checks' -Value {
            , @(Invoke-AdoScopeListRequest -Uri $checksUri -Auth $Auth -Cache | ForEach-Object {
                    @{ id = $_.id; type = $_['type']; isDisabled = $_['isDisabled'] -eq $true }
                })
        }
        $environment
    }
}

function Get-AdoEnvironmentPermission {
    <#
    .SYNOPSIS
        Environments of one project with _project and _pipelinePermissions ('allPipelines' is absent
        unless every pipeline may deploy to it). A collection of its own, like ServiceConnectionUsage:
        a 403 on permissions must not make PIP001/PIP002 Partial.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/environments"
    foreach ($environment in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache) {
        $item = @{ id = $environment.id; name = $environment['name']; _project = @{ id = $Project.id; name = $Project.name } }
        Add-AdoScopeEnrichment -Item $item -Key '_pipelinePermissions' -What 'pipeline permissions' -Value {
            Get-AdoPipelinePermission -Organization $Organization -Auth $Auth -Project $Project -ResourceType environment -ResourceId ([string]$item.id)
        }
        $item
    }
}

function Get-AdoEnvironmentDeployment {
    <#
    .SYNOPSIS
        Environments of one project with _project and _deployments: the RunRecordLimit latest
        deployment records (newest first, observed live 2026-12-07), each reduced by
        ConvertTo-AdoScopeRunReference to the run that deployed (ownerId: the build id for YAML
        pipelines, as in a service connection's execution history) plus stage and result;
        _deploymentsTruncated is $true when the limit was reached. One call per environment, so a
        collection of its own; $null with _error when the records cannot be read.
        https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/environmentdeployment-records/list
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Project
    )

    $uri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/environments"
    foreach ($environment in Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Cache) {
        $item = @{ id = $environment.id; name = $environment['name']; _project = @{ id = $Project.id; name = $Project.name }; _deploymentsTruncated = $null }
        Add-AdoScopeEnrichment -Item $item -Key '_deployments' -What 'deployment records' -Value {
            $recordsUri = Get-AdoScopeApiUri -Organization $Organization -Path "$($Project.id)/_apis/distributedtask/environments/$($item.id)/environmentdeploymentrecords" -Query @{ top = $script:RunRecordLimit }
            $page = Get-AdoScopeRunRecord -Uri $recordsUri -Auth $Auth
            $item._deploymentsTruncated = $page.More
            , @($page.Records | ForEach-Object {
                    $run = ConvertTo-AdoScopeRunReference -Record $_
                    $run.stage = $_['stageName']; $run.result = $_['result']
                    $run
                })
        }
        $item
    }
}
