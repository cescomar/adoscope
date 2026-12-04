@{
    Id          = 'PIP007'
    Title       = 'Classic pipeline creation allowed'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-7')
    Severity    = 'Low'
    Rationale   = 'Allowing new classic pipelines lets users add pipelines outside code review and YAML template controls, including pipelines that share resources with YAML pipelines. This setting does not establish whether any classic pipelines already exist.'
    Remediation = 'Enable Disable creation of classic build pipelines and Disable creation of classic release pipelines in Organization settings > Pipelines > Settings, or in Project settings > Pipelines > Settings when not enforced by the organization. Existing classic pipelines are not removed by these settings.'
    Requires    = @('BuildGeneralSettings')
    Test        = {
        param($Context, $Parameters)
        $null = $Parameters
        # The collector returns effective project settings, including organization enforcement.
        foreach ($settings in $Context.Collections.BuildGeneralSettings.Items) {
            if ($settings -isnot [hashtable]) {
                New-AdoScopeUnknown -Reason 'pipeline settings are malformed'
                continue
            }
            $project = $settings['_project']
            if ($project -isnot [hashtable] -or $project['id'] -isnot [string] -or [string]::IsNullOrWhiteSpace($project['id']) -or
                $project['name'] -isnot [string] -or [string]::IsNullOrWhiteSpace($project['name'])) {
                New-AdoScopeUnknown -Reason 'pipeline settings have missing or malformed project identity'
                continue
            }
            if ($settings['_error']) {
                New-AdoScopeUnknown -Reason "pipeline settings of project '$($project.name)' could not be read"
                continue
            }
            # Sprint 224 split the old toggle. Use the aggregate only for a legacy payload
            # without either split key; never fill a missing/malformed split flag from it.
            $split = $settings.ContainsKey('disableClassicBuildPipelineCreation') -or $settings.ContainsKey('disableClassicReleasePipelineCreation')
            foreach ($kind in 'build', 'release') {
                $field = if (-not $split) { 'disableClassicPipelineCreation' } elseif ($kind -eq 'build') { 'disableClassicBuildPipelineCreation' } else { 'disableClassicReleasePipelineCreation' }
                if ($settings[$field] -isnot [bool]) {
                    New-AdoScopeUnknown -Reason "classic $kind pipeline creation setting '$field' of project '$($project.name)' is missing or malformed"
                    continue
                }
                if ($settings[$field]) { continue }
                New-AdoScopeFinding -Project $project.name -Resource 'Pipeline settings' -ResourceId "$($project.id)/generalsettings" -Key $kind `
                    -Detail "Effective setting '$field' is disabled: creation of new classic $kind pipelines is allowed. This does not indicate whether existing classic pipelines are present."
            }
        }
    }
}
