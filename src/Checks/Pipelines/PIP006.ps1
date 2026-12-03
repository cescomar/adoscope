@{
    Id          = 'PIP006'
    Title       = 'Production environment open to all pipelines'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-5')
    Severity    = 'Medium'
    Rationale   = 'Every pipeline in the project, including one created tomorrow from a feature branch, may deploy to this environment. Approvals and checks still apply, but nobody decided which pipelines are allowed to reach production: each new pipeline is one approval away from it, and none away where the environment has no checks (PIP001).'
    Remediation = 'In Pipelines > Environments > the environment > Security > Pipeline permissions, remove open access and authorize only the pipelines that deploy to it.'
    # Names compared case-insensitively with -like, as in PIP001. Tune to your naming convention.
    Parameters  = @{ productionPatterns = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live') }
    RequiredParameters = @('productionPatterns')
    Requires    = @('EnvironmentPermissions')
    Test        = {
        param($Context, $Parameters)
        foreach ($environment in $Context.Collections.EnvironmentPermissions.Items) {
            $name = [string]$environment['name']
            if (-not @($Parameters.productionPatterns | Where-Object { $name -like $_ })) { continue }
            if ($environment['_error']) { continue }   # permissions unreadable: unknown, not open (collection is Partial)
            if ($environment['_pipelinePermissions'] -isnot [hashtable]) { New-AdoScopeUnknown -Reason "pipeline permissions of environment '$name' are missing"; continue }
            $all = $environment['_pipelinePermissions']?['allPipelines']
            if ($null -ne $all -and ($all -isnot [hashtable] -or $all['authorized'] -isnot [bool])) { New-AdoScopeUnknown -Reason "pipeline permissions of environment '$name' are malformed"; continue }
            if (-not ($all -and $all['authorized'] -eq $true)) { continue }
            New-AdoScopeFinding -Project $environment['_project']?['name'] -Resource $name -ResourceId ([string]$environment.id) `
                -Detail "Environment '$name' looks like production and every pipeline in the project may deploy to it."
        }
    }
}
