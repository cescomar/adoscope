#Requires -Version 7.2
<#
.SYNOPSIS
    Creates a disposable 'adoscope-lab' project with known-good and known-bad resources,
    so every adoscope check has something to find on a live organization.

.DESCRIPTION
    THIS SCRIPT WRITES TO THE ORGANIZATION. It is a development aid, not part of the
    adoscope module (which is read-only). Everything is created inside one new project;
    delete that project to remove it all. Idempotent: existing items are reused.

    All identifiers and secrets below are synthetic. Service connections are created in
    Manual mode and never contact Azure.

    Requires a PAT in $env:AZURE_DEVOPS_EXT_PAT with rights to create projects, pipelines,
    service connections, push to the lab repository, create branches, edit branch policies,
    run pipelines, change pipeline settings, read identities, manage repository permissions and
    manage group membership (Graph, vso.graph_manage: the build service joins Contributors), and
    create feeds and manage their permissions (Packaging, vso.packaging_manage).
    The auditor itself never needs these write scopes.

    Also seeds two release branches and one build validation policy (critical-branches.psd1)
    for the read-only Test-AdoScopeLabPolicyMatch.ps1 probe. Existing ones are verified, never
    modified: a drifted calibration policy fails the run until it is deleted.

.EXAMPLE
    ./lab/Initialize-AdoScopeLab.ps1 -Organization fabrikam -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Organization,
    [string]$ProjectName = 'adoscope-lab'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $env:AZURE_DEVOPS_EXT_PAT) { throw 'Set $env:AZURE_DEVOPS_EXT_PAT first.' }
$base = "https://dev.azure.com/$Organization"
$authHeader = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(":$env:AZURE_DEVOPS_EXT_PAT"))
$fake = @{ Tenant = '11111111-1111-1111-1111-111111111111'; Client = '22222222-2222-2222-2222-222222222222'; Subscription = '33333333-3333-3333-3333-333333333333' }

function Invoke-LabApi([string]$Method, [string]$Path, [string]$Version = '7.1', [object]$Body) {
    $separator = if ($Path.Contains('?')) { '&' } else { '?' }
    $params = @{ Method = $Method; Uri = "$base/$Path${separator}api-version=$Version"; Headers = @{ Authorization = $authHeader } }
    if ($null -ne $Body) { $params.Body = ConvertTo-Json -InputObject $Body -Depth 20; $params.ContentType = 'application/json' }
    Invoke-RestMethod @params
}

function Initialize-LabProject {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $marker = 'adoscope test lab - safe to delete'
    $existing = @((Invoke-LabApi GET '_apis/projects').value | Where-Object name -eq $ProjectName)
    if ($existing) {
        # The next steps weaken the project's pipeline settings and add credential-shaped data:
        # only reuse a project this script created, never one that merely has the same name.
        $description = $existing[0].PSObject.Properties['description']?.Value
        if ($description -ne $marker) { throw "Project '$ProjectName' exists and is not an adoscope lab project (description '$description'). Use another -ProjectName." }
        return Invoke-LabApi GET "_apis/projects/$($existing[0].id)"
    }
    if (-not $PSCmdlet.ShouldProcess($ProjectName, 'Create project')) { return $null }
    $basicProcess = ((Invoke-LabApi GET '_apis/process/processes').value | Where-Object isDefault)[0].id
    $op = Invoke-LabApi POST '_apis/projects' -Body @{
        name = $ProjectName; description = $marker; visibility = 'private'
        capabilities = @{ versioncontrol = @{ sourceControlType = 'Git' }; processTemplate = @{ templateTypeId = $basicProcess } }
    }
    do { Start-Sleep -Seconds 2; $status = (Invoke-LabApi GET "_apis/operations/$($op.id)").status } while ($status -in 'notSet', 'queued', 'inProgress')
    if ($status -ne 'succeeded') { throw "Project creation ended with status '$status'." }
    Invoke-LabApi GET "_apis/projects/$ProjectName"
}

function Initialize-LabRepository {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $repo = Invoke-LabApi GET "$($Project.id)/_apis/git/repositories/$ProjectName"
    if ($repo.PSObject.Properties['defaultBranch'] -and $repo.defaultBranch) { return $repo }
    if (-not $PSCmdlet.ShouldProcess($repo.name, 'Push azure-pipelines.yml')) { return $repo }
    $yaml = "trigger: none`npool:`n  vmImage: ubuntu-latest`nsteps:`n- script: echo adoscope lab`n"
    $null = Invoke-LabApi POST "$($Project.id)/_apis/git/repositories/$($repo.id)/pushes" -Body @{
        refUpdates = @(@{ name = 'refs/heads/main'; oldObjectId = '0' * 40 })
        commits    = @(@{ comment = 'adoscope lab'; changes = @(@{ changeType = 'add'; item = @{ path = '/azure-pipelines.yml' }; newContent = @{ content = $yaml; contentType = 'rawtext' } }) })
    }
    Invoke-LabApi GET "$($Project.id)/_apis/git/repositories/$($repo.id)"
}

function Set-LabWeakSetting {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    # Weakened on purpose: SEC005 must report these. Org-level policies may override them.
    if (-not $PSCmdlet.ShouldProcess($ProjectName, 'Weaken pipeline general settings')) { return }
    Invoke-LabApi PATCH "$($Project.id)/_apis/build/generalsettings" -Version '7.1-preview.1' -Body @{
        enforceJobAuthScope = $false; enforceSettableVar = $false; statusBadgesArePrivate = $false
        disableClassicPipelineCreation = $false; disableClassicBuildPipelineCreation = $false
        disableClassicReleasePipelineCreation = $false
    }
}

function Initialize-LabPipeline {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project, $Repo)
    $names = @((Invoke-LabApi GET "$($Project.id)/_apis/build/definitions").value | ForEach-Object { $_.name })
    if ('lab-yaml' -notin $names -and $PSCmdlet.ShouldProcess('lab-yaml', 'Create YAML pipeline')) {
        $null = Invoke-LabApi POST "$($Project.id)/_apis/pipelines" -Body @{
            name = 'lab-yaml'; folder = '\'
            configuration = @{ type = 'yaml'; path = '/azure-pipelines.yml'; repository = @{ id = $Repo.id; name = $Repo.name; type = 'azureReposGit' } }
        }
    }
    if ('lab-classic' -notin $names -and $PSCmdlet.ShouldProcess('lab-classic', 'Create classic pipeline')) {
        $queue = @((Invoke-LabApi GET "$($Project.id)/_apis/distributedtask/queues?queueName=Azure%20Pipelines").value)[0]
        $body = @{
            name = 'lab-classic'; type = 'build'; quality = 'definition'; queue = @{ id = $queue.id }; jobAuthorizationScope = 'projectCollection'
            repository = @{ id = $Repo.id; name = $Repo.name; type = 'TfsGit'; defaultBranch = 'refs/heads/main' }
            process = @{ type = 1; phases = @(@{ name = 'Job 1'; refName = 'Job_1'; condition = 'succeeded()'; steps = @(); jobAuthorizationScope = 'projectCollection'
                        target = @{ type = 1; executionOptions = @{ type = 0 }; allowScriptsAuthAccessOption = $false } }) }
        }
        # Fails when the organization disables classic pipelines (secure default); enable it in
        # Organization settings > Pipelines > Settings and rerun to get a PIP003 finding.
        try { $null = Invoke-LabApi POST "$($Project.id)/_apis/build/definitions" -Body $body }
        catch { Write-Warning "lab-classic not created: $($_.ErrorDetails.Message ?? $_.Exception.Message)" }
    }
}

function Set-LabPipelineVariable {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project, [string]$Pipeline, [hashtable]$Variables, [string]$Done)
    $id = @((Invoke-LabApi GET "$($Project.id)/_apis/build/definitions?name=$Pipeline").value)[0].id
    $definition = Invoke-LabApi GET "$($Project.id)/_apis/build/definitions/$id"
    $current = if ($definition.PSObject.Properties['variables']) { $definition.variables } else { [pscustomobject]@{} }
    $missing = @($Variables.Keys | Where-Object { -not $current.PSObject.Properties[$_] })
    if (-not $missing -or -not $PSCmdlet.ShouldProcess($Pipeline, "Add pipeline variables $($missing -join ', ')")) { return }
    foreach ($name in $missing) { $current | Add-Member -NotePropertyName $name -NotePropertyValue $Variables[$name] -Force }
    $definition | Add-Member -NotePropertyName variables -NotePropertyValue $current -Force
    $null = Invoke-LabApi PUT "$($Project.id)/_apis/build/definitions/$id" -Body $definition
    Write-Output $Done
}

function Initialize-LabServiceConnection {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $existing = @((Invoke-LabApi GET "$($Project.id)/_apis/serviceendpoint/endpoints").value | ForEach-Object { $_.name })
    $data = @{ subscriptionId = $fake.Subscription; subscriptionName = 'adoscope-lab-fake'; environment = 'AzureCloud'; scopeLevel = 'Subscription'; creationMode = 'Manual' }
    $definitions = @(
        @{ name = 'lab-azurerm-secret'; type = 'azurerm'; url = 'https://management.azure.com/'; data = $data; allPipelines = $true
            authorization = @{ scheme = 'ServicePrincipal'; parameters = @{ tenantid = $fake.Tenant; serviceprincipalid = $fake.Client; authenticationType = 'spnKey'; serviceprincipalkey = 'synthetic-not-a-secret' } } }
        @{ name = 'lab-azurerm-certificate'; type = 'azurerm'; url = 'https://management.azure.com/'; data = $data; allPipelines = $false
            authorization = @{ scheme = 'ServicePrincipal'; parameters = @{ tenantid = $fake.Tenant; serviceprincipalid = $fake.Client; authenticationType = 'spnCertificate'; servicePrincipalCertificate = "-----BEGIN CERTIFICATE-----`nc3ludGhldGlj`n-----END CERTIFICATE-----" } } }
        @{ name = 'lab-azurerm-wif'; type = 'azurerm'; url = 'https://management.azure.com/'; data = $data; allPipelines = $false
            authorization = @{ scheme = 'WorkloadIdentityFederation'; parameters = @{ tenantid = $fake.Tenant; serviceprincipalid = $fake.Client } } }
        @{ name = 'lab-generic'; type = 'generic'; url = 'https://example.invalid/'; data = @{}; allPipelines = $true
            authorization = @{ scheme = 'UsernamePassword'; parameters = @{ username = 'lab'; password = 'synthetic-not-a-secret' } } }
    )
    foreach ($d in $definitions | Where-Object { $_.name -notin $existing }) {
        if (-not $PSCmdlet.ShouldProcess($d.name, 'Create service connection')) { continue }
        $endpoint = Invoke-LabApi POST '_apis/serviceendpoint/endpoints' -Body @{
            name = $d.name; type = $d.type; url = $d.url; data = $d.data; authorization = $d.authorization; isShared = $false; owner = 'library'
            serviceEndpointProjectReferences = @(@{ name = $d.name; projectReference = @{ id = $Project.id; name = $Project.name } })
        }
        if ($d.allPipelines) {
            # Open to every pipeline on purpose: SEC001 must report these.
            $null = Invoke-LabApi PATCH "$($Project.id)/_apis/pipelines/pipelinePermissions/endpoint/$($endpoint.id)" -Version '7.1-preview.1' -Body @{ allPipelines = @{ authorized = $true } }
        }
        Write-Output "created service connection $($d.name)"
    }
}

function Initialize-LabConnectionRun {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project, $Repo, [string]$Connection, [string]$Pipeline, [string]$Jobs, [switch]$AllPipelines, [string]$Environment)
    # A generic connection called once by an agentless pipeline (no agent, no parallel job needed).
    # Grants are reconciled on every run; the pipeline runs only until this pipeline's own use (or,
    # with -Environment, its deployment record there) exists, which also keeps reruns from queueing twice.
    $endpoint = (Invoke-LabApi GET "$($Project.id)/_apis/serviceendpoint/endpoints?endpointNames=$Connection").value | Select-Object -First 1
    if (-not $endpoint) {
        if (-not $PSCmdlet.ShouldProcess($Connection, 'Create service connection')) { return }
        $endpoint = Invoke-LabApi POST '_apis/serviceendpoint/endpoints' -Body @{
            name = $Connection; type = 'generic'; url = 'https://example.com/'; isShared = $false; owner = 'library'
            authorization = @{ scheme = 'UsernamePassword'; parameters = @{ username = 'lab'; password = 'synthetic-not-a-secret' } }
            serviceEndpointProjectReferences = @(@{ name = $Connection; projectReference = @{ id = $Project.id; name = $Project.name } })
        }
        Write-Output "created service connection $Connection"
    }
    $path = "/$Pipeline.yml"
    $files = @((Invoke-LabApi GET "$($Project.id)/_apis/git/repositories/$($Repo.id)/items?scopePath=/&recursionLevel=OneLevel").value | ForEach-Object { $_.path })
    if ($path -notin $files -and $PSCmdlet.ShouldProcess($path, 'Push agentless pipeline')) {
        $head = ((Invoke-LabApi GET "$($Project.id)/_apis/git/repositories/$($Repo.id)/refs?filter=heads/main").value | Select-Object -First 1).objectId
        $null = Invoke-LabApi POST "$($Project.id)/_apis/git/repositories/$($Repo.id)/pushes" -Body @{
            refUpdates = @(@{ name = 'refs/heads/main'; oldObjectId = $head })
            commits    = @(@{ comment = 'adoscope lab: agentless pipeline using a service connection'; changes = @(@{ changeType = 'add'; item = @{ path = $path }; newContent = @{ content = "trigger: none`npr: none`n$Jobs"; contentType = 'rawtext' } }) })
        }
    }
    $definition = (Invoke-LabApi GET "$($Project.id)/_apis/pipelines").value | Where-Object name -eq $Pipeline | Select-Object -First 1
    if (-not $definition) {
        if (-not $PSCmdlet.ShouldProcess($Pipeline, 'Create YAML pipeline')) { return }
        $definition = Invoke-LabApi POST "$($Project.id)/_apis/pipelines" -Body @{
            name = $Pipeline; folder = '\'
            configuration = @{ type = 'yaml'; path = $path; repository = @{ id = $Repo.id; name = $Repo.name; type = 'azureReposGit' } }
        }
    }
    # Open to all pipelines on purpose (SEC001), or only to this pipeline; an environment only to this pipeline.
    $grants = @(@{ Type = 'endpoint'; Id = $endpoint.id; All = [bool]$AllPipelines })
    if ($Environment) {
        $target = (Invoke-LabApi GET "$($Project.id)/_apis/distributedtask/environments?name=$Environment").value | Select-Object -First 1
        $grants += @{ Type = 'environment'; Id = $target.id; All = $false }
    }
    foreach ($g in $grants) {
        $uri = "$($Project.id)/_apis/pipelines/pipelinePermissions/$($g.Type)/$($g.Id)"
        $current = Invoke-LabApi GET $uri -Version '7.1-preview.1'
        $granted = if ($g.All) { $current.allPipelines.authorized -eq $true } else { @($current.pipelines | Where-Object { $_.id -eq $definition.id -and $_.authorized }).Count -gt 0 }
        if ($granted -or -not $PSCmdlet.ShouldProcess("$($g.Type) $($g.Id)", "Authorize $(if ($g.All) { 'all pipelines' } else { $Pipeline })")) { continue }
        $body = if ($g.All) { @{ allPipelines = @{ authorized = $true } } } else { @{ pipelines = @(@{ id = $definition.id; authorized = $true }) } }
        $null = Invoke-LabApi PATCH $uri -Version '7.1-preview.1' -Body $body
    }
    $evidence = if ($Environment) { "$($Project.id)/_apis/distributedtask/environments/$($target.id)/environmentdeploymentrecords" } else { "$($Project.id)/_apis/serviceendpoint/$($endpoint.id)/executionhistory" }
    # Deployment records carry the definition at the top, execution history records under data (StrictMode: no ?? across shapes).
    $done = @((Invoke-LabApi GET $evidence).value | Where-Object { $(if ($Environment) { $_.definition } else { $_.data.definition }).id -eq $definition.id })
    if ($done -or -not $PSCmdlet.ShouldProcess($Pipeline, 'Run once')) { return }
    $run = Invoke-LabApi POST "$($Project.id)/_apis/pipelines/$($definition.id)/runs" -Body @{}
    # Bounded: on a re-run, lab-deploy waits for the approval on lab-generic-deploy (Initialize-LabConnectionGate).
    $deadline = [datetime]::UtcNow.AddMinutes(10)
    do { Start-Sleep -Seconds 5; $run = Invoke-LabApi GET "$($Project.id)/_apis/pipelines/$($definition.id)/runs/$($run.id)" } while ($run.state -ne 'completed' -and [datetime]::UtcNow -lt $deadline)
    if ($run.state -ne 'completed') { throw "$Pipeline run $($run.id) did not complete in 10 minutes (pending approval?)." }
    Write-Output "ran ${Pipeline}: $($run.result)"
}

# Steps of the agentless pipelines: one call through the connection, never waiting for an answer.
function Get-LabConnectionStep { param([string]$Connection, [string]$Indent)
    (@('- task: InvokeRESTAPI@1', '  inputs:', '    connectionType: connectedServiceName', "    serviceConnection: $Connection",
            '    method: GET', "    waitForCompletion: 'false'") | ForEach-Object { "$Indent$_" }) -join "`n"
}

function Initialize-LabGitPermission {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project, $Repo)
    $namespace = '2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87'
    $token = "repoV2/$($Project.id)/$($Repo.id)"
    # Repository scope only: deleting the lab project removes these intentional grants.
    # https://learn.microsoft.com/en-us/rest/api/azure/devops/security/access-control-lists/query?view=azure-devops-rest-7.1
    $acls = (Invoke-LabApi GET "_apis/accesscontrollists/${namespace}?token=$([Uri]::EscapeDataString($token))&recurse=false").value
    $acl = $acls | Where-Object token -eq $token | Select-Object -First 1
    # Observed live 2026-12-07: the Contributors group is found by its name; the project build
    # service is not (its providerDisplayName is the project id, the name is its customDisplayName),
    # so it is searched by the project id.
    $grants = @(
        @{ Name = "[$($Project.name)]\Contributors"; Search = "[$($Project.name)]\Contributors"; Permission = 'PullRequestBypassPolicy'; Bit = 32768; Group = $true }
        @{ Name = "$($Project.name) Build Service ($Organization)"; Search = [string]$Project.id; Permission = 'ForcePush'; Bit = 8; Group = $false }
    )
    $found = @{}
    foreach ($grant in $grants) {
        # Use the legacy descriptor, not the Graph subjectDescriptor, for Security API ACEs.
        # https://learn.microsoft.com/en-us/rest/api/azure/devops/ims/identities/read-identities?view=azure-devops-rest-7.1
        $uri = "https://vssps.dev.azure.com/$Organization/_apis/identities?searchFilter=General&filterValue=$([Uri]::EscapeDataString($grant.Search))&queryMembership=None&api-version=7.1"
        $identities = @((Invoke-RestMethod -Method GET -Uri $uri -Headers @{ Authorization = $authHeader }).value |
                Where-Object { ($_.providerDisplayName -eq $grant.Name -or $_.PSObject.Properties['customDisplayName']?.Value -eq $grant.Name) -and
                    [bool]$_.PSObject.Properties['isContainer']?.Value -eq $grant.Group })
        if ($identities.Count -eq 0 -and -not $grant.Group) {
            # https://learn.microsoft.com/en-us/azure/devops/pipelines/process/access-tokens?view=azure-devops
            Write-Warning "SEC016 not seeded: '$($grant.Name)' does not exist yet. Run lab-usage in this project, then rerun this initializer; the project build identity is created only after a pipeline runs."
            continue
        }
        if ($identities.Count -ne 1 -or -not $identities[0].descriptor) {
            throw "Expected one exact identity '$($grant.Name)' with a legacy descriptor; found $($identities.Count). Confirm the identities API name before granting lab permissions."
        }
        $descriptor = $identities[0].descriptor
        $found[$grant.Group] = $identities[0]
        $ace = if ($acl) { $acl.acesDictionary.PSObject.Properties[$descriptor]?.Value } else { $null }
        if ($ace -and ($ace.allow -band $grant.Bit) -eq $grant.Bit) { continue }
        if (-not $PSCmdlet.ShouldProcess("$($Repo.name) :: $($grant.Name)", "Grant $($grant.Permission)")) { continue }
        # Merge preserves unrelated permissions; do not replace the identity's ACE.
        # https://learn.microsoft.com/en-us/rest/api/azure/devops/security/access-control-entries/set-access-control-entries?view=azure-devops-rest-7.1
        $null = Invoke-LabApi POST "_apis/accesscontrolentries/$namespace" -Body @{
            token = $token; merge = $true
            accessControlEntries = @(@{ descriptor = $descriptor; allow = $grant.Bit; deny = 0; extendedInfo = @{} })
        }
        Write-Output "granted $($grant.Permission) to $($grant.Name) on $($Repo.name)"
    }
    # SEC016 through a group: the build service joins Contributors, which may bypass policies on the
    # repository (granted above). Graph memberships take subject descriptors, not ACL descriptors.
    # https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/memberships/add
    $build = $found[$false]; $group = $found[$true]
    if (-not $build -or -not $group) { return }
    $membership = "https://vssps.dev.azure.com/$Organization/_apis/graph/memberships/$($build.subjectDescriptor)/$($group.subjectDescriptor)?api-version=7.1-preview.1"
    try { $null = Invoke-RestMethod -Method GET -Uri $membership -Headers @{ Authorization = $authHeader }; return }   # already a member
    catch { if ($_.Exception.Response.StatusCode -ne [System.Net.HttpStatusCode]::NotFound) { throw } }
    if (-not $PSCmdlet.ShouldProcess("$($Project.name) Build Service", "Add to [$($Project.name)]\Contributors")) { return }
    $null = Invoke-RestMethod -Method PUT -Uri $membership -Headers @{ Authorization = $authHeader }
    Write-Output "added $($Project.name) Build Service to [$($Project.name)]\Contributors"
}

function Initialize-LabLibrary {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $groups = @((Invoke-LabApi GET "$($Project.id)/_apis/distributedtask/variablegroups").value | ForEach-Object { $_.name })
    $definitions = @(
        # Secret behind open access: SEC008.
        @{ name = 'lab-vg-secrets'; open = $true; variables = @{ DbPassword = @{ value = 'synthetic-not-a-secret'; isSecret = $true } } }
        # Credential-shaped synthetic value (legacy PAT format) left in plain text on purpose: SEC009.
        @{ name = 'lab-vg-plain'; open = $false; variables = @{ ApiToken = @{ value = ('labx2345' * 6 + 'labx') }; Region = @{ value = 'westeurope' } } }
    )
    foreach ($d in $definitions | Where-Object { $_.name -notin $groups }) {
        if (-not $PSCmdlet.ShouldProcess($d.name, 'Create variable group')) { continue }
        $group = Invoke-LabApi POST '_apis/distributedtask/variablegroups' -Body @{
            name = $d.name; type = 'Vsts'; variables = $d.variables
            variableGroupProjectReferences = @(@{ name = $d.name; projectReference = @{ id = $Project.id; name = $Project.name } })
        }
        if ($d.open) {
            $null = Invoke-LabApi PATCH "$($Project.id)/_apis/pipelines/pipelinePermissions/variablegroup/$($group.id)" -Version '7.1-preview.1' -Body @{ allPipelines = @{ authorized = $true } }
        }
        Write-Output "created variable group $($d.name)"
    }
    $files = @((Invoke-LabApi GET "$($Project.id)/_apis/distributedtask/securefiles").value | ForEach-Object { $_.name })
    if ('lab-signing.pfx' -notin $files -and $PSCmdlet.ShouldProcess('lab-signing.pfx', 'Upload secure file open to all pipelines')) {
        # Not a certificate: placeholder bytes. Open access on purpose: SEC010.
        $file = Invoke-RestMethod -Method POST -Uri "$base/$($Project.id)/_apis/distributedtask/securefiles?name=lab-signing.pfx&api-version=7.1-preview.1" `
            -Headers @{ Authorization = $authHeader } -ContentType 'application/octet-stream' -Body ([Text.Encoding]::ASCII.GetBytes('synthetic placeholder'))
        $null = Invoke-LabApi PATCH "$($Project.id)/_apis/pipelines/pipelinePermissions/securefile/$($file.id)" -Version '7.1-preview.1' -Body @{ allPipelines = @{ authorized = $true } }
        Write-Output 'created secure file lab-signing.pfx'
    }
}

function Initialize-LabEnvironment {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $existing = @((Invoke-LabApi GET "$($Project.id)/_apis/distributedtask/environments").value | ForEach-Object { $_.name })
    $me = (Invoke-LabApi GET '_apis/connectionData' -Version '7.1-preview.1').authenticatedUser.id
    foreach ($name in @('production', 'prod-approved') | Where-Object { $_ -notin $existing }) {
        if (-not $PSCmdlet.ShouldProcess($name, 'Create environment')) { continue }
        $environment = Invoke-LabApi POST "$($Project.id)/_apis/distributedtask/environments" -Body @{ name = $name; description = 'adoscope lab' }
        Write-Output "created environment $name"
        if ($name -ne 'prod-approved') { continue }   # 'production' stays unprotected: PIP001 and PIP002
        $resource = @{ type = 'environment'; id = [string]$environment.id; name = $name }
        $null = Invoke-LabApi POST "$($Project.id)/_apis/pipelines/checks/configurations" -Version '7.1-preview.1' -Body @{
            type = @{ id = '8c6f20a7-a545-4486-9777-f762fafe0d4d'; name = 'Approval' }; resource = $resource; timeout = 43200
            settings = @{ approvers = @(@{ id = $me }); requesterCannotBeApprover = $false; executionOrder = 'anyOrder'; minRequiredApprovers = 0; instructions = 'adoscope lab'; blockedApprovers = @() }
        }
        $null = Invoke-LabApi POST "$($Project.id)/_apis/pipelines/checks/configurations" -Version '7.1-preview.1' -Body @{
            type = @{ id = '4020e66e-b0f3-47e1-bc88-48f3cc59b5f3'; name = 'ExtendsCheck' }; resource = $resource; timeout = 43200
            settings = @{ extendsChecks = @(@{ repositoryType = 'git'; repositoryName = "$($Project.name)/$($Project.name)"; repositoryRef = 'refs/heads/main'; templatePath = 'templates/deploy.yml' }) }
        }
    }
}

function Initialize-LabConnectionGate {
    # An approval on lab-generic-deploy that lets the requester approve: PIP008 reads it as a failing
    # approval gate when lab.config.psd1 declares the connection by ID. Added after lab-deploy's only run.
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $endpoint = @((Invoke-LabApi GET "$($Project.id)/_apis/serviceendpoint/endpoints?endpointNames=lab-generic-deploy").value)[0]
    if (-not $endpoint) { return }
    $checks = Invoke-LabApi GET "$($Project.id)/_apis/pipelines/checks/configurations?resourceType=endpoint&resourceId=$($endpoint.id)" -Version '7.1-preview.1'
    if ($checks.count -or -not $PSCmdlet.ShouldProcess('lab-generic-deploy', 'Add approval that permits self-approval')) { return }
    $me = (Invoke-LabApi GET '_apis/connectionData' -Version '7.1-preview.1').authenticatedUser.id
    $null = Invoke-LabApi POST "$($Project.id)/_apis/pipelines/checks/configurations" -Version '7.1-preview.1' -Body @{
        type = @{ id = '8c6f20a7-a545-4486-9777-f762fafe0d4d'; name = 'Approval' }; timeout = 43200
        resource = @{ type = 'endpoint'; id = [string]$endpoint.id; name = 'lab-generic-deploy' }
        settings = @{ approvers = @(@{ id = $me }); requesterCannotBeApprover = $false; executionOrder = 'anyOrder'; minRequiredApprovers = 0; instructions = 'adoscope lab'; blockedApprovers = @() }
    }
    Write-Output "added an approval to service connection lab-generic-deploy ($($endpoint.id))"
}

function Initialize-LabProtectedRepository {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $names = @((Invoke-LabApi GET "$($Project.id)/_apis/git/repositories").value | ForEach-Object { $_.name })
    if ('lab-protected' -in $names -or -not $PSCmdlet.ShouldProcess('lab-protected', 'Create repository with reviewer policy')) { return }
    $repo = Invoke-LabApi POST "$($Project.id)/_apis/git/repositories" -Body @{ name = 'lab-protected'; project = @{ id = $Project.id } }
    $null = Invoke-LabApi POST "$($Project.id)/_apis/git/repositories/$($repo.id)/pushes" -Body @{
        refUpdates = @(@{ name = 'refs/heads/main'; oldObjectId = '0' * 40 })
        commits    = @(@{ comment = 'adoscope lab'; changes = @(@{ changeType = 'add'; item = @{ path = '/README.md' }; newContent = @{ content = '# protected'; contentType = 'rawtext' } }) })
    }
    # Compliant on purpose: SEC003 must NOT flag this repository (the default lab repository has no policy).
    $null = Invoke-LabApi POST "$($Project.id)/_apis/policy/configurations" -Body @{
        isEnabled = $true; isBlocking = $true; type = @{ id = 'fa4e907d-c16b-4a4c-9dfa-4906e5d171dd' }
        settings  = @{ minimumApproverCount = 2; creatorVoteCounts = $false; allowDownvotes = $false; resetOnSourcePush = $true
            scope = @(@{ repositoryId = $repo.id; refName = 'refs/heads/main'; matchKind = 'exact' }) }
    }
    Write-Output 'created repository lab-protected with a 2-reviewer policy'
}

function ConvertTo-LabTable($Value) {
    # Strict mode throws on missing PSCustomObject properties; hashtables return $null instead.
    ConvertTo-Json -InputObject $Value -Depth 20 | ConvertFrom-Json -AsHashtable
}

function Get-LabCriticalPolicyDrift([hashtable]$Policy, [hashtable]$Lab, $DefinitionId, [string]$RepositoryId) {
    # Why a stored calibration policy differs from the seeded one; $null when it matches.
    $settings = $Policy['settings']
    if ($Policy['type']?['id'] -ne '0609b952-1397-4640-95ec-e00a01b2c241') { return 'is not a build validation policy' }
    if ($Policy['isDeleted'] -eq $true -or $Policy['isEnabled'] -ne $true -or $Policy['isBlocking'] -ne $true) { return 'is not enabled and blocking' }
    if ($settings -isnot [hashtable] -or $settings['buildDefinitionId'] -ne $DefinitionId -or $settings['manualQueueOnly'] -ne $false) { return 'is not automatic validation by lab-yaml' }
    if (@($settings['filenamePatterns'] | Where-Object { $_ }).Count) { return 'has path filters' }
    $scopes = @($settings['scope'])
    if ($scopes.Count -ne 2) { return "has $($scopes.Count) scopes instead of 2" }
    foreach ($want in @{ refName = $Lab.ExactBranch; matchKind = 'Exact' }, @{ refName = $Lab.CasePrefix; matchKind = 'Prefix' }) {
        $found = @($scopes | Where-Object { $_ -is [hashtable] -and $_['repositoryId'] -eq $RepositoryId -and $_['refName'] -ceq $want.refName -and $_['matchKind'] -eq $want.matchKind })
        if (-not $found) { return "lacks the $($want.matchKind) scope '$($want.refName)' (missing or case-normalized)" }
    }
    $null
}

function Initialize-LabCriticalBranch {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project, $Repo, [hashtable]$Lab)
    # Calibration data for Test-AdoScopeLabPolicyMatch.ps1, see critical-branches.psd1.
    # lab.config.psd1 selects only main for SEC017: nothing here changes expected-findings.json.
    $refsPath = "$($Project.id)/_apis/git/repositories/$($Repo.id)/refs"
    $heads = @((ConvertTo-LabTable (Invoke-LabApi GET "${refsPath}?filter=heads/"))['value'])
    $main = @($heads | Where-Object { $_['name'] -ceq 'refs/heads/main' })
    if ($main.Count -ne 1) { Write-Warning 'Critical branches not seeded: the lab repository has no main branch yet.'; return }
    foreach ($name in $Lab.ExactBranch, $Lab.CaseBranch) {
        $same = @($heads | Where-Object { $_['name'] -eq $name })
        if ($same | Where-Object { $_['name'] -ceq $name }) { continue }
        # Never adopt a case-variant branch as the seeded one: the probe needs the exact names.
        if ($same) { throw "Branch '$($same[0]['name'])' differs from '$name' only by case. Delete it and rerun." }
        if (-not $PSCmdlet.ShouldProcess("$($Repo.name): $name", 'Create branch from main')) { continue }
        # https://learn.microsoft.com/en-us/rest/api/azure/devops/git/refs/update-refs?view=azure-devops-rest-7.1
        $update = @((ConvertTo-LabTable (Invoke-LabApi POST $refsPath -Body @(@{ name = $name; oldObjectId = '0' * 40; newObjectId = $main[0]['objectId'] })))['value'])
        if ($update.Count -ne 1 -or $update[0] -isnot [hashtable] -or $update[0]['name'] -cne $name -or $update[0]['success'] -ne $true) {
            throw "Branch '$name' was not created (status '$($update | ForEach-Object { if ($_ -is [hashtable]) { $_['updateStatus'] } })')."
        }
        Write-Output "created branch $name"
    }

    $definitions = @((Invoke-LabApi GET "$($Project.id)/_apis/build/definitions?name=lab-yaml").value)
    if (-not $definitions) { Write-Warning 'Critical branch policy not seeded: lab-yaml does not exist yet.'; return }
    if ($definitions.Count -ne 1) { throw "Expected one lab-yaml definition; found $($definitions.Count)." }
    $definition = ConvertTo-LabTable (Invoke-LabApi GET "$($Project.id)/_apis/build/definitions/$($definitions[0].id)")
    if ($definition['repository']?['id'] -ne $Repo.id) { throw 'lab-yaml does not build the lab repository; the calibration policy must validate a real lab definition.' }
    $buildType = '0609b952-1397-4640-95ec-e00a01b2c241'
    $policies = @((ConvertTo-LabTable (Invoke-LabApi GET "$($Project.id)/_apis/policy/configurations"))['value'] |
            Where-Object { $_['type']?['id'] -eq $buildType -and $_['settings']?['displayName'] -ceq $Lab.PolicyName })
    if ($policies.Count -gt 1) { throw "Found $($policies.Count) '$($Lab.PolicyName)' policies; delete the extras and rerun." }
    $created = $false
    if (-not $policies) {
        if (-not $PSCmdlet.ShouldProcess("$($Repo.name): $($Lab.ExactBranch), $($Lab.CasePrefix)*", 'Create blocking build validation policy')) { return }
        $response = ConvertTo-LabTable (Invoke-LabApi POST "$($Project.id)/_apis/policy/configurations" -Body @{
                isEnabled = $true; isBlocking = $true; type = @{ id = $buildType }
                settings  = @{ buildDefinitionId = $definition.id; displayName = $Lab.PolicyName; manualQueueOnly = $false; queueOnSourceUpdateOnly = $false; validDuration = 0
                    scope = @(
                        @{ repositoryId = $Repo.id; refName = $Lab.ExactBranch; matchKind = 'Exact' }
                        @{ repositoryId = $Repo.id; refName = $Lab.CasePrefix; matchKind = 'Prefix' }
                    ) }
            })
        if ($response['id'] -isnot [int] -and $response['id'] -isnot [long]) { throw 'Creating the calibration policy returned no policy id.' }
        # Verify what Azure stored, not what was sent: a normalized case or dropped scope voids the probe.
        $policies = @(ConvertTo-LabTable (Invoke-LabApi GET "$($Project.id)/_apis/policy/configurations/$($response.id)"))
        $created = $true
    }
    $drift = Get-LabCriticalPolicyDrift -Policy $policies[0] -Lab $Lab -DefinitionId $definition.id -RepositoryId $Repo.id
    if ($drift) { throw "Calibration policy $($policies[0]['id']) $drift. Delete it and rerun." }
    if ($created) { Write-Output "created build validation policy $($policies[0]['id']) on $($Lab.ExactBranch) and prefix $($Lab.CasePrefix)" }
}

function Initialize-LabRelease {
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $vsrm = "https://vsrm.dev.azure.com/$Organization/$($Project.id)/_apis/release/definitions"
    $existing = @((Invoke-RestMethod "${vsrm}?api-version=7.1" -Headers @{ Authorization = $authHeader }).value | ForEach-Object { $_.name })
    if ('lab-release' -in $existing -or -not $PSCmdlet.ShouldProcess('lab-release', 'Create classic release')) { return }
    $queueId = @((Invoke-LabApi GET "$($Project.id)/_apis/distributedtask/queues?queueName=Azure%20Pipelines").value)[0].id
    $me = (Invoke-LabApi GET '_apis/connectionData' -Version '7.1-preview.1').authenticatedUser.id
    $stage = {
        param($Name, $Rank, $Approvals, $Options)
        @{
            name = $Name; rank = $Rank; variables = @{}; conditions = @(); owner = @{ id = $me }
            retentionPolicy = @{ daysToKeep = 30; releasesToKeep = 3; retainBuild = $true }
            preDeployApprovals = @{ approvals = $Approvals; approvalOptions = $Options }
            postDeployApprovals = @{ approvals = @(@{ rank = 1; isAutomated = $true; isNotificationOn = $false }) }
            deployPhases = @(@{ rank = 1; phaseType = 'agentBasedDeployment'; name = 'Run on agent'; workflowTasks = @()
                    deploymentInput = @{ queueId = $queueId } })
        }
    }
    # Production: automatic approval only (PIP004). prod-eu: the release creator may approve (PIP005).
    # DeployPassword: credential-shaped synthetic value in plain text (SEC012).
    $body = @{
        name = 'lab-release'; path = '\'; releaseNameFormat = 'Release-$(rev:r)'
        variables = @{ DeployPassword = @{ value = ('labr2345' * 6 + 'labr'); isSecret = $false } }
        environments = @(
            (& $stage 'Production' 1 @(@{ rank = 1; isAutomated = $true; isNotificationOn = $false }) @{ releaseCreatorCanBeApprover = $false })
            (& $stage 'prod-eu' 2 @(@{ rank = 1; isAutomated = $false; isNotificationOn = $false; approver = @{ id = $me } }) @{ releaseCreatorCanBeApprover = $true; requiredApproverCount = 0; executionOrder = 'beforeGates' })
        )
    }
    try {
        $null = Invoke-RestMethod "${vsrm}?api-version=7.1" -Method Post -Headers @{ Authorization = $authHeader } -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 20)
        Write-Output 'created classic release lab-release'
    }
    catch { Write-Warning "lab-release not created (classic release creation disabled?): $($_.ErrorDetails.Message ?? $_.Exception.Message)" }
}

function Initialize-LabFeed {
    # lab-feed: the official npm registry (allowed) and the yarn mirror (SEC021) as public upstreams;
    # [project]\Contributors as Feed Publisher (SEC022). Observed live 2026-12-07: a new grant shows in the
    # permission list after a few seconds, and names only with includeIds=true.
    [CmdletBinding(SupportsShouldProcess)]
    param($Project)
    $feeds = "https://feeds.dev.azure.com/$Organization/$($Project.id)/_apis/packaging/feeds"
    $headers = @{ Authorization = $authHeader }
    $feed = @((Invoke-RestMethod "${feeds}?api-version=7.1" -Headers $headers).value | Where-Object name -eq 'lab-feed') | Select-Object -First 1
    if (-not $feed) {
        if (-not $PSCmdlet.ShouldProcess('lab-feed', 'Create feed with public upstreams')) { return }
        $feed = Invoke-RestMethod "${feeds}?api-version=7.1" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{
                name = 'lab-feed'; description = 'adoscope lab'; upstreamEnabled = $true; upstreamSources = @(
                    @{ name = 'npmjs'; protocol = 'npm'; location = 'https://registry.npmjs.org/'; upstreamSourceType = 'public' }
                    @{ name = 'yarnpkg'; protocol = 'npm'; location = 'https://registry.yarnpkg.com/'; upstreamSourceType = 'public' })
            } | ConvertTo-Json -Depth 5)
        Write-Output 'created lab-feed'
    }
    $group = "[$($Project.name)]\Contributors"
    $permissions = "$feeds/$($feed.id)/permissions"
    $current = @((Invoke-RestMethod "${permissions}?includeIds=true&api-version=7.1" -Headers $headers).value | Where-Object { $_.displayName -eq $group -and $_.role -eq 'contributor' })
    if ($current -or -not $PSCmdlet.ShouldProcess("lab-feed :: $group", 'Grant Feed Publisher')) { return }
    $uri = "https://vssps.dev.azure.com/$Organization/_apis/identities?searchFilter=General&filterValue=$([Uri]::EscapeDataString($group))&queryMembership=None&api-version=7.1"
    $identity = @((Invoke-RestMethod -Uri $uri -Headers $headers).value | Where-Object providerDisplayName -eq $group)
    if ($identity.Count -ne 1) { throw "Expected one identity '$group'; found $($identity.Count)." }
    $null = Invoke-RestMethod "${permissions}?api-version=7.1" -Method Patch -Headers $headers -ContentType 'application/json' `
        -Body (ConvertTo-Json -InputObject @(@{ role = 'contributor'; identityDescriptor = $identity[0].descriptor }))
    Write-Output "granted Feed Publisher on lab-feed to $group"
}

$project = Initialize-LabProject
if (-not $project) { return }
Write-Output "project: $($project.name) ($($project.id))"
$repo = Initialize-LabRepository $project
Set-LabWeakSetting $project | Out-Null
Initialize-LabPipeline $project $repo
# Credential-shaped synthetic value (legacy PAT format) as a plain pipeline variable on purpose: SEC011.
Set-LabPipelineVariable $project -Pipeline 'lab-yaml' -Done 'added plain-text variables to lab-yaml' -Variables @{
    LabDeployToken = @{ value = ('labp2345' * 6 + 'labp'); isSecret = $false }
    LabRegion      = @{ value = 'westeurope'; isSecret = $false }
}
Initialize-LabServiceConnection $project
# Used, so SEC014 must NOT report it; open only to lab-usage.
Initialize-LabConnectionRun $project $repo -Connection 'lab-generic-used' -Pipeline 'lab-usage' `
    -Jobs "jobs:`n- job: use_connection`n  pool: server`n  steps:`n$(Get-LabConnectionStep 'lab-generic-used' '  ')"
Initialize-LabGitPermission $project $repo
Initialize-LabLibrary $project
Initialize-LabEnvironment $project
# Open to all pipelines (SEC001) and used by a run that deployed to production (SEC019).
Initialize-LabConnectionRun $project $repo -Connection 'lab-generic-deploy' -Pipeline 'lab-deploy' -AllPipelines -Environment 'production' `
    -Jobs "jobs:`n- deployment: deploy`n  pool: server`n  environment: production`n  strategy:`n    runOnce:`n      deploy:`n        steps:`n$(Get-LabConnectionStep 'lab-generic-deploy' '        ')"
# Settable when a run is queued, on a pipeline that deploys to production: PIP009.
Set-LabPipelineVariable $project -Pipeline 'lab-deploy' -Done 'added a queue-time variable to lab-deploy' -Variables @{
    DeployTarget = @{ value = 'blue'; isSecret = $false; allowOverride = $true }
}
Initialize-LabConnectionGate $project
Initialize-LabProtectedRepository $project
Initialize-LabCriticalBranch -Project $project -Repo $repo -Lab (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'critical-branches.psd1'))
Initialize-LabRelease $project
Initialize-LabFeed $project
Write-Output "lab ready - delete project '$ProjectName' to remove everything"
