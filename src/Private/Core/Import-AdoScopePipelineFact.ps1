function Import-AdoScopePipelineFact {
    <#
    .SYNOPSIS
        Loads adotaint facts files (-PipelineFactsPath, `adotaint scan --facts`) into the
        PipelineFacts collection, one item per file. Facts are given at each run and never saved
        into a context: they describe a repository revision, not the organization at CollectedAt.

    .DESCRIPTION
        A file that is not adotaint PipelineFacts schema 1, or lacks a field the checks read, is a
        terminating error: a misread file must not make checks look clean. Messages name the file
        and the field, never the content. Two files for the same repository are an error too: which
        one describes the code that runs cannot be told, so neither wins silently.
        Contract: adotaint SPEC.md section 9 and docs/schema/facts.schema.json.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string[]]$Path)

    $isInteger = { param($Value) $Value -is [long] -or $Value -is [int] }
    $isList = { param($Value) $Value -is [array] }
    $owner = @{}
    $items = foreach ($file in $Path) {
        $where = "Facts file '$file'"
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$where not found." }
        # The parser's message quotes the offending text: not shown.
        try { $facts = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json -AsHashtable -Depth 100 }
        catch { throw "$where is not valid JSON." }
        if ($facts -isnot [hashtable] -or $facts['tool'] -cne 'adotaint' -or $facts['kind'] -cne 'PipelineFacts') {
            throw "$where is not an adotaint PipelineFacts file (tool 'adotaint', kind 'PipelineFacts'); write it with 'adotaint scan --facts'."
        }
        if (-not ((& $isInteger $facts['schemaVersion']) -and $facts['schemaVersion'] -eq 1)) {
            throw "$where has an unsupported schemaVersion; this adoscope reads adotaint PipelineFacts schema 1."
        }
        # ConvertFrom-Json turns an ISO 8601 string into a DateTime.
        $generated = $facts['generatedAt']
        if ($generated -isnot [datetime] -and -not ($generated -is [string] -and $generated -as [datetime])) { throw "$where has no valid 'generatedAt' timestamp." }
        $facts.generatedAt = ([datetime]$generated).ToUniversalTime().ToString('o')
        $repository = $facts['repository']
        if ($repository -isnot [hashtable]) { throw "$where has no 'repository' object." }
        foreach ($name in 'repositoryId', 'revision') {
            if (-not $repository.ContainsKey($name) -or ($null -ne $repository[$name] -and $repository[$name] -isnot [string])) { throw "$where has no 'repository.$name' (a string or null)." }
        }
        if (-not (& $isList $facts['pipelines'])) { throw "$where has no 'pipelines' list." }
        $entryPoints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        for ($i = 0; $i -lt $facts.pipelines.Count; $i++) {
            $p = $facts.pipelines[$i]
            $at = "$where, pipelines[$i]"
            if ($p -isnot [hashtable] -or $p['entryPoint'] -isnot [string] -or -not $p['entryPoint']) { throw "$at has no 'entryPoint'." }
            if (-not $entryPoints.Add($p.entryPoint)) { throw "$at repeats an entry point listed before it." }
            if ($p['coverage'] -isnot [hashtable] -or $p.coverage['status'] -cnotin 'Evaluated', 'Partial', 'NotEvaluated') { throw "$at has no 'coverage.status' (Evaluated, Partial or NotEvaluated)." }
            if (-not $p.ContainsKey('persistCredentials') -or ($null -ne $p['persistCredentials'] -and $p['persistCredentials'] -isnot [bool])) { throw "$at has no 'persistCredentials' (true, false or null)." }
            if (-not (& $isList $p['variablesInSinks']) -or @($p.variablesInSinks | Where-Object { $_ -isnot [string] })) { throw "$at has no 'variablesInSinks' list of names." }
            $count = $p['untrustedSinkFindings']
            if (-not $p.ContainsKey('untrustedSinkFindings') -or ($null -ne $count -and -not ((& $isInteger $count) -and $count -ge 0))) { throw "$at has no 'untrustedSinkFindings' (a count or null)." }
            if (-not (& $isList $p['pools'])) { throw "$at has no 'pools' list." }
            foreach ($pool in $p.pools) {
                if ($pool -isnot [hashtable] -or $pool['kind'] -cnotin 'Hosted', 'Named', 'Default', 'Unknown' -or ($null -ne $pool['name'] -and $pool['name'] -isnot [string])) {
                    throw "$at has a pool without a valid 'kind' (Hosted, Named, Default or Unknown) and 'name' (a string or null)."
                }
            }
        }
        $id = $repository['repositoryId']
        if (-not $id) { Write-Warning "$where has no repository.repositoryId: no build definition can match its pipelines." }
        elseif ($owner.ContainsKey($id)) { throw "Facts files '$($owner[$id])' and '$file' describe the same repository: pass one facts file per repository." }
        else { $owner[$id] = $file }   # hashtable keys: case-insensitive, as GUIDs compare
        $facts
    }
    @{ Status = 'Ok'; Items = @($items); Error = $null }
}

function Get-AdoScopePipelineFact {
    <#
    .SYNOPSIS
        Matches build definitions with adotaint pipeline facts. A definition matches a pipeline when
        its repository.id equals the facts' repository.repositoryId (case-insensitive GUID) and its
        process.yamlFilename, with '\' as '/' and without the leading '/', equals entryPoint
        (case-sensitive: Git paths are). Returns Match ('<project id>/definition/<id>' ->
        @{ Pipeline; Revision }), Yaml (YAML definitions), Without (YAML definitions without facts)
        and Note (the coverage note of a check relying on facts; $null when every one has facts).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Context)

    $byEntry = [System.Collections.Generic.Dictionary[string, hashtable]]::new([StringComparer]::Ordinal)
    foreach ($facts in @($Context.Collections['PipelineFacts']?['Items'])) {
        $repositoryId = $facts['repository']?['repositoryId']
        if (-not $repositoryId) { continue }
        foreach ($pipeline in $facts.pipelines) { $byEntry["$($repositoryId.ToLowerInvariant())|$($pipeline.entryPoint)"] = @{ Pipeline = $pipeline; Revision = $facts.repository.revision } }
    }
    $match = @{}
    $yaml = 0
    foreach ($definition in @($Context.Collections['BuildDefinitions']?['Items'])) {
        if ($definition -isnot [hashtable] -or $definition['process']?['type'] -ne 2) { continue }
        $yaml++
        $file = $definition['process']?['yamlFilename']
        $repositoryId = $definition['repository']?['id']
        if ($file -isnot [string] -or $repositoryId -isnot [string]) { continue }   # also a context collected before they were kept
        $found = $null
        if ($byEntry.TryGetValue("$($repositoryId.ToLowerInvariant())|$($file.Replace('\', '/') -replace '^/')", [ref]$found)) {
            $match["$($definition['project']?['id'])/definition/$($definition['id'])"] = $found
        }
    }
    $without = $yaml - $match.Count
    [pscustomobject]@{
        Match = $match; Yaml = $yaml; Without = $without
        Note  = if ($without) { "$without of $yaml YAML pipeline definition(s) have no matching adotaint facts (-PipelineFactsPath) and were not evaluated with them." } else { $null }
    }
}
