@{
    Id          = 'PIP010'
    Title       = 'Untrusted input reaches scripts of a pipeline that deploys to production'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-4')
    Severity    = 'High'
    Rationale   = 'adotaint found input that people outside the team can set (a pull request title or branch name, a commit message, a value from a pull request run) expanded into a script or shell-parsed arguments of this pipeline, and this pipeline deploys to production. Whoever sets that input can make the script run commands of their choice with the credentials, agents and service connections of a production deployment. When facts of adotaint v0.3.0 or later show the input only in arguments passed to a program without a shell (PythonScript, Azure CLI with bash), it can change those arguments but not run commands, and the finding is Medium. Needs adotaint facts (-PipelineFactsPath): without them the check is NotEvaluated, and a production YAML pipeline without matching facts makes the check Partial (the message counts them). Findings suppressed in adotaint are not counted: adoscope sees only what adotaint still reports.'
    Remediation = 'Fix the adotaint YML001 findings of the entry point: pass the value to the script through an environment variable (env:) and quote it there, instead of $(...) or ${{ }} in the script text; validate it against a fixed pattern if it must drive a command. Then run adotaint again and pass the new facts file.'
    # Production pipelines as in PIP009 (Get-AdoScopeProductionPipeline); configure both alike.
    Parameters  = @{
        days                   = 30
        productionPatterns     = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live')
        productionEnvironments = @()
        criticalPipelines      = @()
    }
    Validate    = { param($Parameters) Get-AdoScopeProductionParameterError -Parameters $Parameters }
    Requires    = @('BuildDefinitions', 'PipelineFacts')
    # Without deployment records, criticalPipelines still names production pipelines: those are checked, the run is Partial.
    Optional    = @('EnvironmentDeployments')
    Test        = {
        param($Context, $Parameters)
        $production = Get-AdoScopeProductionPipeline -Context $Context -Parameters $Parameters
        $facts = Get-AdoScopePipelineFact -Context $Context
        $notRun = 0; $incomplete = 0; $yaml = 0; $unmatched = 0
        foreach ($definition in @($Context.Collections.BuildDefinitions.Items)) {
            if ($definition -isnot [hashtable]) { continue }
            $key = "$($definition['project']?['id'])/definition/$($definition['id'])"
            if (-not $production.Pipelines.ContainsKey($key) -or -not (Test-AdoScopeMaybeYaml $definition)) { continue }
            $yaml++
            $match = $facts.Match[$key]
            if (-not $match) { $unmatched++; continue }   # not read by adotaint: unknown, not clean
            $pipeline = $match.Pipeline
            $count = $pipeline.untrustedSinkFindings
            if ($null -eq $count) { $notRun++; continue }   # YML001 disabled in that adotaint run: unknown, not zero
            # untrustedCodeSinkFindings (adotaint v0.3.0+): findings in a script or shell; the rest pass argv without a
            # shell. An older facts file has only the total, read as code as before.
            $code = if ($pipeline.ContainsKey('untrustedCodeSinkFindings')) { $pipeline.untrustedCodeSinkFindings } else { $count }
            if ($code -eq 0 -and $pipeline.coverage.status -ne 'Evaluated') { $incomplete++ }   # absence proves nothing
            if ($count -eq 0) { continue }
            $revision = if ($match.Revision) { $match.Revision } else { 'unknown' }
            $what = if ($code) { "$code finding(s) of untrusted input expanded into scripts" } else { "$count finding(s) of untrusted input passed as program arguments without a shell (it can change the arguments, not run commands)" }
            New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition['name'] -ResourceId ([string]$definition['id']) -Severity $(if (-not $code) { 'Medium' }) `
                -Detail "adotaint reports $what of '$($pipeline.entryPoint)' (revision $revision, coverage $($pipeline.coverage.status)); pipeline '$($definition['name'])' $($production.Pipelines[$key])."
        }
        foreach ($reason in $production.Unknown) { New-AdoScopeUnknown -Reason $reason }
        if ($notRun) { New-AdoScopeUnknown -Reason "$notRun production pipeline(s) whose facts come from an adotaint run with YML001 disabled" }
        if ($incomplete) { New-AdoScopeUnknown -Reason "$incomplete production pipeline(s) whose facts are not fully evaluated (coverage Partial or NotEvaluated): untrusted input may reach their scripts unseen" }
        if ($unmatched) { New-AdoScopeUnknown -Reason "$unmatched of $yaml production YAML pipeline definition(s) have no matching adotaint facts (-PipelineFactsPath)" }
    }
}
