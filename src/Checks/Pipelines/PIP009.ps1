@{
    Id          = 'PIP009'
    Title       = 'Variable settable at queue time on a pipeline that deploys to production'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-4')
    Severity    = 'High'
    Rationale   = 'Whoever can queue the pipeline can change this variable for that run. If a script or task uses it (inline script, argument, condition, target name), the person queuing chooses what runs or where it deploys without changing reviewed code, and this pipeline deploys to production. With adotaint facts (-PipelineFactsPath) for the pipeline, a variable they show expanded into a script or shell-parsed arguments is reported at the check severity: the person queuing then chooses code that runs. Otherwise adoscope has not seen the variable used (without facts it does not read the pipeline YAML; runtime parameters are never seen) and the finding is reported at unconfirmedSeverity. When the project allows setting any variable at queue time ("Limit variables that can be set at queue time" off), the facts of adotaint v0.6.0+ name the variables a script reads that no YAML definition gives: each is reported, since whoever queues can set it.'
    Remediation = 'In the pipeline, Edit > Variables > the variable, clear "Let users override this value when running this pipeline". If a choice at queue time is needed, use a runtime parameter with a fixed list of values. Keep "Limit variables that can be set at queue time" on (SEC005): without it any variable can be set at queue time.'
    # A pipeline deploys to production as computed by Get-AdoScopeProductionPipeline (shared with PIP010).
    # criticalPipelines: other pipelines to treat the same way, as '<project GUID>/definition/<id>'.
    Parameters  = @{
        days                   = 30
        productionPatterns     = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live')
        productionEnvironments = @()
        criticalPipelines      = @()
        # Severity of a variable not shown in a script by adotaint facts (none given, none matching, or not listed).
        unconfirmedSeverity    = 'Medium'
    }
    Validate    = {
        param($Parameters)
        Get-AdoScopeProductionParameterError -Parameters $Parameters
        if ($Parameters.unconfirmedSeverity -cnotin 'Info', 'Low', 'Medium', 'High', 'Critical') { 'unconfirmedSeverity must be one of Info, Low, Medium, High, Critical' }
    }
    Requires    = @('BuildDefinitions')
    # Without deployment records, criticalPipelines still names production pipelines: those are checked, the run is Partial.
    # Project settings: with enforceSettableVar off, any variable (not only those marked settable) can be set at queue time.
    Optional    = @('EnvironmentDeployments', 'BuildGeneralSettings')
    Test        = {
        param($Context, $Parameters)
        $predefined = '^(Build|System|Agent|Pipeline|Environment|Resources|Release|Common)\.'
        $production = Get-AdoScopeProductionPipeline -Context $Context -Parameters $Parameters
        # Optional: without facts every finding is unconfirmed, as before facts existed.
        $facts = if ($Context.Collections['PipelineFacts']) { Get-AdoScopePipelineFact -Context $Context }
        $unknownVariables = 0
        $settings = @{}
        foreach ($s in @($Context.Collections['BuildGeneralSettings']?['Items'])) { if ($s -is [hashtable] -and $s['_project']?['id']) { $settings[[string]$s._project.id] = $s } }
        $openWithoutFacts = 0
        foreach ($definition in @($Context.Collections.BuildDefinitions.Items)) {
            if ($definition -isnot [hashtable]) { continue }
            $key = "$($definition['project']?['id'])/definition/$($definition['id'])"
            if (-not $production.Pipelines.ContainsKey($key)) { continue }
            $variables = $definition['variables']
            $match = if ($facts) { $facts.Match[$key] }
            $revision = if ($match -and $match.Revision) { $match.Revision } else { 'unknown' }
            $reported = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($name in @(if ($variables -is [hashtable]) { $variables.Keys | Sort-Object })) {
                $v = $variables[$name]
                if ($v -isnot [hashtable] -or -not $v.ContainsKey('allowOverride')) { $unknownVariables++; continue }   # a context collected before
                if ($v.allowOverride -ne $true) { continue }
                # A pipeline-wide definition, or a binding at every sink read (including argv and job/stage scopes).
                if ($match -and ($name -in $match.Pipeline['yamlVariables'] -or $name -in $match.Pipeline['yamlBoundVariablesInCodeSinks'])) { continue }
                $secret = if ($v['isSecret'] -eq $true) { 'Secret variable' } else { 'Variable' }
                # Positive evidence holds whatever the facts' coverage. -eq: variable names are case-insensitive.
                # variablesInCodeSinks (adotaint v0.3.0+) tells a script from arguments passed as argv without a shell;
                # an older facts file has only variablesInSinks, read as code as before.
                $inSinks = $match -and @($match.Pipeline.variablesInSinks | Where-Object { $_ -eq $name }).Count
                $codeList = if ($match -and $match.Pipeline.ContainsKey('variablesInCodeSinks')) { $match.Pipeline.variablesInCodeSinks } elseif ($match) { $match.Pipeline.variablesInSinks }
                $inScript = $match -and @($codeList | Where-Object { $_ -eq $name }).Count
                $evidence = if ($inScript) { " It is expanded into a script or shell-parsed arguments (adotaint, revision $revision)." }
                elseif ($inSinks) { " It is passed as program arguments without a shell (adotaint, revision $revision): whoever queues can change those arguments, not run commands." }
                else { '' }
                $null = $reported.Add($name)
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition['name'] -ResourceId ([string]$definition['id']) -Key $name `
                    -Detail "$secret '$name' can be set when pipeline '$($definition['name'])' is queued; the pipeline $($production.Pipelines[$key]).$evidence" -Severity $(if (-not $inScript) { $Parameters.unconfirmedSeverity })
            }
            # "Limit variables that can be set at queue time" off: any variable can be set when queuing. Only a
            # name a script reads with no YAML definition in its scope (adotaint v0.6.0+, per use) is evidence;
            # predefined variables are read-only. Settings unreadable for the project: unknown, not safe.
            $s = $settings[[string]$definition['project']?['id']]
            if (-not $s) {
                if ($Context.Collections['BuildGeneralSettings']?['Status'] -eq 'Ok') { New-AdoScopeUnknown -Reason "pipeline settings of project '$($definition['project']?['name'])' are missing" }
                continue
            }
            if ($s['enforceSettableVar'] -isnot [bool]) { New-AdoScopeUnknown -Reason "'Limit variables that can be set at queue time' of project '$($definition['project']?['name'])' is missing or malformed"; continue }
            if ($s.enforceSettableVar) { continue }
            if (-not (Test-AdoScopeMaybeYaml $definition)) {
                New-AdoScopeUnknown -Reason "adotaint cannot inspect scripts in classic production pipeline '$($definition['name'])'; review its tasks manually or enable 'Limit variables that can be set at queue time'"
                continue
            }
            if (-not $match -or -not $match.Pipeline.ContainsKey('undefinedVariablesInCodeSinks')) { $openWithoutFacts++; continue }
            $pipeline = $match.Pipeline
            if ($pipeline.coverage.status -ne 'Evaluated') {
                New-AdoScopeUnknown -Reason "adotaint facts for production pipeline '$($definition['name'])' are incomplete: scripts may read other queue-time variables"
            }
            elseif ($pipeline.ContainsKey('undefinedVariablesInCodeSinksComplete')) {
                if (-not $pipeline.undefinedVariablesInCodeSinksComplete) {
                    New-AdoScopeUnknown -Reason "an open variable scope in production pipeline '$($definition['name'])' may hide queue-time variables read by scripts"
                }
            }
            elseif (-not $pipeline.ContainsKey('variablesInCodeSinks') -or ($pipeline.variablesInCodeSinks -notmatch $predefined).Count) {
                # Older facts cannot distinguish an open scope from a fixed YAML value for non-predefined reads.
                New-AdoScopeUnknown -Reason "regenerate adotaint facts for production pipeline '$($definition['name'])' with undefinedVariablesInCodeSinksComplete to verify all queue-time variables"
            }
            foreach ($name in @($match.Pipeline.undefinedVariablesInCodeSinks | Sort-Object -Unique)) {
                if ($reported.Contains($name) -or $name -match $predefined) { continue }
                $null = $reported.Add($name)
                New-AdoScopeFinding -Project $definition['project']?['name'] -Resource $definition['name'] -ResourceId ([string]$definition['id']) -Key $name `
                    -Detail "Variable '$name' can be set when pipeline '$($definition['name'])' is queued: project '$($definition['project']?['name'])' does not limit the variables that can be set at queue time (SEC005), and a script reads it with no YAML definition in scope (adotaint, revision $revision). The pipeline $($production.Pipelines[$key])."
            }
        }
        if ($openWithoutFacts) { New-AdoScopeUnknown -Reason "$openWithoutFacts production pipeline(s) in projects where any variable can be set at queue time have no adotaint v0.6.0+ facts: the variables their scripts read cannot be listed" }
        foreach ($reason in $production.Unknown) { New-AdoScopeUnknown -Reason $reason }
        if ($unknownVariables) { New-AdoScopeUnknown -Reason "$unknownVariables variable(s) of critical pipelines without the queue-time setting (context collected before it was kept)" }
        if ($facts -and $facts.Note) { [pscustomobject]@{ PSTypeName = 'AdoScope.Note'; Message = $facts.Note } }
    }
}
