@{
    Id          = 'PIP008'
    Title       = 'Critical environment, agent queue or service connection without its required gates'
    Category    = 'Pipelines'
    Standards   = @('CICD-SEC-1')
    Severity    = 'High'
    Rationale   = 'A deployment target is only as protected as each gate its criticality requires; one gate does not replace another. A gate counts only when it is enabled and its settings meet the bar. Approval: at least one approver, the requester cannot approve their own run, and the minimum number of approvals is at most the number of approvers (0 = all). Branch control: only refs/heads/ branches are allowed, by exact name or a scoped wildcard such as refs/heads/releases/* (never * or refs/heads/*), branch protection is verified, and a branch whose protection cannot be verified is rejected. Required template: every required template names its repository type, repository, ref and path; it is not compared with a list of approved templates. A gate whose settings cannot be read or decoded is uncertain, never passing or missing. Service connections are checked only when declared by ID in resourceProfiles: a name does not prove that a connection deploys to production.'
    Remediation = 'In Pipelines > Environments > the environment, Project settings > Agent pools > the pool, or Project settings > Service connections > the connection, open Approvals and checks and add or fix each gate the profile requires: an Approval with approvers that does not let the requester approve; a Branch control that allows only protected refs/heads/ branches, verifies branch protection and rejects branches with an unknown protection status; a Required template with repository, ref and path. To give a target another profile or exclude it, add the ResourceId of its finding to the config, e.g. Checks = @{ Parameters = @{ PIP008 = @{ profiles = @{ production = @(''approval''); critical = @(''approval'', ''branchControl'', ''template'') }; resourceProfiles = @{ critical = @(''6ce954b1-ce1f-45d1-b94d-e6bf2464ba2c/environment/12''); production = @(''6ce954b1-ce1f-45d1-b94d-e6bf2464ba2c/endpoint/e351e60e-22a3-42c7-ba9d-4063cffc64e0''); exclude = @(''6ce954b1-ce1f-45d1-b94d-e6bf2464ba2c/queue/40'') }; owners = @{ ''Payments team'' = @(''6ce954b1-ce1f-45d1-b94d-e6bf2464ba2c/environment/12'') } } } }.'
    # profiles: profile name -> required gates (approval, branchControl, template).
    # resourceProfiles: profile name, or 'exclude', -> exact '<project GUID>/<environment|queue>/<resource id>'
    #   or '<project GUID>/endpoint/<service connection GUID>' targets (the finding ResourceId); service
    #   connections are read and checked only when listed here. An explicit target wins over productionPatterns, which select
    #   the 'production' profile by environment, queue or pool name (case-insensitive -like, as in PIP001).
    # owners: any owner label -> targets; shown in the finding detail only.
    Parameters  = @{
        profiles           = @{ production = @('approval') }
        resourceProfiles   = @{}
        owners             = @{}
        productionPatterns = @('prod', 'prod-*', 'prod_*', '*-prod', '*_prod', '*-prod-*', '*production*', '*produzione*', 'prd', 'prd-*', '*-prd', 'live')
    }
    Validate    = {
        param($Parameters)
        $gates = 'approval', 'branchControl', 'template'
        $guid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
        $target = "^$guid/((environment|queue)/[1-9][0-9]*|endpoint/$guid)$"
        foreach ($name in $Parameters.profiles.Keys) {
            if ($name -cnotmatch '^[A-Za-z][A-Za-z0-9_-]*$' -or $name -eq 'exclude') { "profiles name '$name' is invalid or reserved" }
            $required = @($Parameters.profiles[$name])
            if (-not $required.Count) { "profiles.$name must require at least one gate" }
            foreach ($gate in $required) { if ($gate -cnotin $gates) { "profiles.$name has unknown gate '$gate' (expected $($gates -join ', '))" } }
            if (@($required | Sort-Object -Unique).Count -ne $required.Count) { "profiles.$name lists a gate twice" }
        }
        if ($Parameters.productionPatterns.Count -and -not $Parameters.profiles.ContainsKey('production')) {
            "productionPatterns select the 'production' profile, which is not defined (define it or set productionPatterns = @())"
        }
        foreach ($pattern in $Parameters.productionPatterns) {
            try { $null = [WildcardPattern]::new($pattern).IsMatch('') } catch { "productionPatterns contains an invalid wildcard pattern '$pattern'" }
        }
        foreach ($map in 'resourceProfiles', 'owners') {
            $seen = @{}
            foreach ($name in $Parameters[$map].Keys) {
                if ($map -eq 'resourceProfiles' -and $name -ne 'exclude' -and -not $Parameters.profiles.ContainsKey($name)) { "resourceProfiles references undefined profile '$name'" }
                if ($map -eq 'owners' -and [string]::IsNullOrWhiteSpace($name)) { 'owners has an empty owner label' }
                $own = @{}
                foreach ($id in @($Parameters[$map][$name])) {
                    if ($id -isnot [string] -or $id -cnotmatch $target) { "$map.$name target '$id' must be '<project GUID>/<environment|queue>/<resource id>' or '<project GUID>/endpoint/<service connection GUID>', e.g. '6ce954b1-ce1f-45d1-b94d-e6bf2464ba2c/environment/12'"; continue }
                    if ($own.ContainsKey($id)) { "$map.$name lists '$id' twice"; continue }
                    $own[$id] = $true
                    # A target has one profile; owners may share a target.
                    if ($map -eq 'resourceProfiles' -and $seen.ContainsKey($id)) { "resourceProfiles target '$id' is under both '$($seen[$id])' and '$name'" }
                    $seen[$id] = $name
                }
            }
        }
    }
    Requires    = @('GateProfiles')
    Test        = {
        param($Context, $Parameters)
        $assigned = @{}   # case-insensitive, like the selectors
        foreach ($name in $Parameters.resourceProfiles.Keys) { foreach ($id in @($Parameters.resourceProfiles[$name])) { $assigned[$id] = $name } }
        $found = @{}; $anySelected = $false
        foreach ($item in $Context.Collections.GateProfiles.Items) {
            if ($item -isnot [hashtable] -or $item['resourceType'] -cnotin 'environment', 'queue', 'endpoint' -or $item['name'] -isnot [string] -or -not $item['name'].Trim() -or
                -not "$($item['id'])" -or $item['_project'] -isnot [hashtable] -or -not "$($item._project['id'])" -or -not "$($item._project['name'])") {
                New-AdoScopeUnknown -Reason 'gate inventory has an item with missing or malformed identity'; continue
            }
            $type = $item.resourceType; $name = $item.name
            $resourceId = "$($item._project.id)/$type/$($item.id)"
            $selected = $assigned[$resourceId]
            if ($selected) { $found[$resourceId] = $true }
            if (-not $selected) {
                if ($type -eq 'endpoint') { continue }   # by ID only: a connection's name proves nothing
                $names = @($name, $item['poolName'] | Where-Object { $_ -is [string] -and $_ })
                if (-not @($Parameters.productionPatterns | Where-Object { $p = $_; @($names | Where-Object { $_ -like $p }).Count })) { continue }
                $selected = 'production'
            }
            if ($selected -eq 'exclude') { continue }
            $anySelected = $true
            $label = switch ($type) { 'queue' { "agent queue '$name'" } 'endpoint' { "service connection '$name'" } default { "environment '$name'" } }
            if ($item['_error']) { New-AdoScopeUnknown -Reason "gates of $label could not be read"; continue }
            $checks = $item['_checks']
            if ($checks -isnot [array]) { New-AdoScopeUnknown -Reason "gates of $label are missing or malformed"; continue }
            $owners = @($Parameters.owners.Keys | Where-Object { $resourceId -in @($Parameters.owners[$_]) } | Sort-Object)
            foreach ($gate in @($Parameters.profiles[$selected])) {
                # Only a confirmed pass of this kind satisfies the gate; another kind never counts.
                # Data that may be a qualifying gate of this kind blocks a finding.
                $pass = $false; $unclear = $false; $failed = $false
                foreach ($check in $checks) {
                    $kind = if ($check -is [hashtable]) { $check['kind'] }
                    $state = if ($check -is [hashtable]) { $check['state'] }
                    if ($kind -cnotin 'approval', 'branchControl', 'template', 'other', 'unknown' -or $state -cnotin 'pass', 'fail', 'unknown') { $unclear = $true }
                    elseif ($kind -ceq $gate -and $state -ceq 'pass') { $pass = $true; break }
                    elseif (($kind -ceq $gate -or $kind -ceq 'unknown') -and $state -cne 'fail') { $unclear = $true }
                    elseif ($kind -ceq $gate) { $failed = $true }
                }
                if ($pass) { continue }
                if ($unclear) { New-AdoScopeUnknown -Reason "cannot establish the $gate gate of $label"; continue }
                $who = if ($owners) { " Owners: $($owners -join ', ')." }
                $what = if ($failed) { "has an enabled $gate gate, but none meets the requirements" } else { "has no enabled $gate gate" }
                New-AdoScopeFinding -Project ([string]$item._project.name) -Resource $name -ResourceId $resourceId -Key $gate `
                    -Detail "Profile '$selected' requires a qualifying $gate gate; $label $what.$who"
            }
        }
        # Only an explicit project filter can put a declared target outside the audit.
        $projects = $Context.Collections['Projects']
        $filtered = ${projects}?['Filtered'] -is [bool] -and $projects.Filtered
        if ($filtered) {
            $visible = @{}
            foreach ($p in $projects.Items) { if ($p -is [hashtable] -and $p['id']) { $visible[[string]$p.id] = $true } }
        }
        foreach ($id in $assigned.Keys | Sort-Object) {
            if ($assigned[$id] -ne 'exclude' -and -not $found.ContainsKey($id) -and (-not $filtered -or $visible.ContainsKey(($id -split '/')[0]))) {
                New-AdoScopeUnknown -Reason "explicit target '$id' is not in the readable gate inventory"
            }
        }
        if (-not $anySelected) {
            [pscustomobject]@{ PSTypeName = 'AdoScope.Note'; Message = 'No environment, agent queue or declared service connection in the readable gate inventory matched a profile.' }
        }
    }
}
