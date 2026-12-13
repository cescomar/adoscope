@{
    Id          = 'PIP005'
    Title       = 'Release creator can approve their own production deployment'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-1')
    Severity    = 'Medium'
    Rationale   = 'When the person who creates a release may also approve it, one account is enough to push a change to production: the approval becomes a formality and separation of duties is lost. When the production approval is skipped because the same approver already approved the previous stage, that person''s earlier approval of another environment stands in for a decision on production (Key skip-if-previous-approved).'
    Remediation = 'In the pre-deployment conditions of the stage, open Approval policies and enable "The user requesting a release or deployment should not approve it", and turn off "Skip approval if the same approver approved the previous stage". Use an approver group with at least two members.'
    Parameters  = @{ productionPatterns = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live') }
    Requires    = @('ReleaseDefinitions')
    Test        = {
        param($Context, $Parameters)
        foreach ($definition in $Context.Collections.ReleaseDefinitions.Items) {
            if ($definition['_error']) { continue }
            foreach ($stage in @($definition['environments']) | Where-Object { $_ -is [hashtable] }) {
                $name = [string]$stage['name']
                if (-not @($Parameters.productionPatterns | Where-Object { $name -like $_ })) { continue }
                # Only meaningful when someone must approve; PIP004 covers stages without manual approval.
                $manual = @($stage['approvals'] | Where-Object { $_ -is [hashtable] -and $_['isAutomated'] -ne $true })
                if (-not $manual) { continue }
                $resource = "$($definition.name)/$name"; $resourceId = "$($definition.id)/$($stage['id'])"
                if ($stage['releaseCreatorCanBeApprover'] -isnot [bool]) { New-AdoScopeUnknown -Reason "approval settings of stage '$name' of release '$($definition.name)' are missing or malformed" }
                elseif ($stage.releaseCreatorCanBeApprover) {
                    New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $resource -ResourceId $resourceId `
                        -Detail "Stage '$name' of release '$($definition.name)' lets the release creator approve it."
                }
                if ($stage['skipIfPreviousApproved'] -isnot [bool]) { New-AdoScopeUnknown -Reason "approval skip option of stage '$name' of release '$($definition.name)' is missing (or collected before it was kept)" }
                elseif ($stage.skipIfPreviousApproved) {
                    New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $resource -ResourceId $resourceId -Key 'skip-if-previous-approved' `
                        -Detail "Stage '$name' of release '$($definition.name)' skips its approval when the same approver approved the previous stage."
                }
            }
        }
    }
}
