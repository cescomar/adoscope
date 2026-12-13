@{
    Id          = 'SEC005'
    Title       = 'Pipeline security settings disabled'
    Category    = 'Security'
    Standards   = @('CICD-SEC-5')
    Severity    = 'High'
    Rationale   = 'These settings limit what a pipeline job token can reach and what a queue-time user can inject. With them off, one compromised pipeline can read or change repositories and resources across the organization.'
    Remediation = 'Enable the listed settings in Organization settings > Pipelines > Settings (enforced for every project) or, if not enforced there, in Project settings > Pipelines > Settings.'
    # Effective values per project; org-level enforcement is already reflected by the API.
    # enforceJobAuthScope covers non-release pipelines only; classic releases have their own switch.
    Parameters  = @{
        required = @('enforceJobAuthScope', 'enforceJobAuthScopeForReleases', 'enforceReferencedRepoScopedToken', 'enforceSettableVar', 'enableShellTasksArgsSanitizing')
    }
    Requires    = @('BuildGeneralSettings')
    Test        = {
        param($Context, $Parameters)
        foreach ($settings in $Context.Collections.BuildGeneralSettings.Items) {
            $project = $settings['_project']?['name']
            # A missing key is unknown, not disabled; none of them means the response is not what we expect.
            if (-not @($Parameters.required | Where-Object { $settings.ContainsKey($_) })) {
                New-AdoScopeUnknown -Reason "pipeline settings of project '$project' have none of the expected fields"
                continue
            }
            # One finding per setting: turning another one off later is a new finding. A single
            # missing or malformed key is unknown too: the API omits some settings when false.
            foreach ($name in $Parameters.required) {
                if ($settings[$name] -isnot [bool]) {
                    New-AdoScopeUnknown -Reason "pipeline setting '$name' of project '$project' is missing or malformed"
                    continue
                }
                if ($settings[$name]) { continue }
                New-AdoScopeFinding -Project $project -Resource 'Pipeline settings' -ResourceId "$($settings['_project']?['id'])/generalsettings" -Key $name `
                    -Detail "Setting '$name' is disabled."
            }
        }
    }
}
