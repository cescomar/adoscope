function Export-AdoScopeEntryPoint {
    <# One organization pass for all checkouts. Only paths and repository IDs leave the API loop. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][pscustomobject]$Auth,
        [Parameter(Mandatory)][hashtable]$Repository,
        [Parameter(Mandatory)][string]$CheckoutRoot,
        [Parameter(Mandatory)][string]$Destination
    )

    $org = ConvertTo-AdoScopeOrganization $Organization
    $paths = @{}
    $guid = [guid]::Empty
    foreach ($alias in $Repository.Keys) {
        $id = $Repository[$alias]
        if ($alias -cnotmatch '\A[A-Za-z0-9_-]+\z' -or $id -isnot [string] -or -not [guid]::TryParseExact($id, 'D', [ref]$guid)) {
            throw 'Invalid checkout alias or unresolved Azure Repos repository ID.'
        }
        if ($paths.ContainsKey($id)) { throw "Repository $id is listed more than once in pipelineRepositories." }
        $paths[$id] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    }

    $uri = Get-AdoScopeApiUri -Organization $org -Path '_apis/projects'
    $projects = @(Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict)
    if (-not $projects.Count) { throw 'No projects visible to the audit identity; cannot establish the YAML inventory.' }
    foreach ($project in $projects) {
        if ($project['id'] -isnot [string] -or -not [guid]::TryParseExact($project.id, 'D', [ref]$guid)) { throw 'Invalid project ID in project inventory.' }
        # Do not project variables, tasks or triggers: the audit collects those separately.
        $uri = Get-AdoScopeApiUri -Organization $org -Path "$($project.id)/_apis/build/definitions" -Query @{ includeAllProperties = 'true' }
        Invoke-AdoScopeListRequest -Uri $uri -Auth $Auth -Strict | ForEach-Object {
            # A definition of another repository cannot change the inventory: its malformed
            # fields must not stop the audit. Without a repository ID it might be ours.
            $id = $_['repository']?['id']
            if ($id -is [string] -and -not [string]::IsNullOrWhiteSpace($id) -and -not $paths.ContainsKey($id)) { return }
            $process = $_['process']
            if ($process -isnot [hashtable] -or ($process['type'] -isnot [int] -and $process['type'] -isnot [long])) {
                throw "Missing or invalid build definition process type in project $($project.id)."
            }
            if ($process.type -ne 2) { return }
            if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id)) { throw "Missing repository ID for YAML definition in project $($project.id)." }
            $file = $process['yamlFilename']
            if ($file -isnot [string] -or [string]::IsNullOrWhiteSpace($file)) { throw "Missing yamlFilename for repository $id." }
            # Same spelling as Get-AdoScopePipelineFact. Remove only one Azure Repos root separator.
            $file = $file.Replace('\', '/') -replace '^/'
            if ($file -match '(^|/)\.{0,2}(/|$)|[:\p{Cc}]') { throw "Unsafe or non-canonical yamlFilename in repository $id." }
            $null = $paths[$id].Add($file)
        }
    }

    foreach ($alias in $Repository.Keys) {
        $root = Join-Path $CheckoutRoot $alias
        if (-not [IO.Directory]::Exists($root)) { throw "Missing checkout for $alias." }
        $files = @(foreach ($file in $paths[$Repository[$alias]]) {
                $path = $root
                try {
                    foreach ($part in $file.Split('/')) {
                        $path = [IO.Path]::Combine($path, $part)
                        $attributes = [IO.File]::GetAttributes($path)
                        if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link in registered YAML path for $alias." }
                    }
                    if ($attributes -band [IO.FileAttributes]::Directory) { throw "Registered YAML path for $alias is a directory." }
                    $file
                }
                catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
                    $shown = ConvertTo-AdoScopeLogText $file
                    Write-Information "##vso[task.logissue type=warning]Registered YAML '$shown' is absent from checkout '$alias'; no facts for this path." -InformationAction Continue
                }
            })
        # [] is an explicit skip signal for the template, never an input to adotaint.
        $json = ConvertTo-Json -InputObject $files -Compress
        [IO.File]::WriteAllText((Join-Path $Destination "$alias.json"), $json)
    }
}
