function Import-AdoScopePipelineFact {
    <#
    .SYNOPSIS
        Loads adotaint facts files (-PipelineFactsPath, `adotaint scan --facts`) into the
        PipelineFacts collection, one item per file. Facts are given at each run and never saved
        into a context: they describe a repository revision, not the organization at CollectedAt.

    .DESCRIPTION
        A file that is not adotaint PipelineFacts schema 1, or has a field adoscope reads or reports
        with the wrong type, is a terminating error: a misread file must not make checks look clean.
        Types are exact (a string is a string, a count an integer, a nullable field must be present)
        and every list element is checked. Messages name the file and the field, never the content.
        Two files for the same repository are an error too: which one describes the code that runs
        cannot be told, so neither wins silently. Fields adoscope does not read are not validated.
        Contract: adotaint SPEC.md section 9 and docs/schema/facts.schema.json.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string[]]$Path)

    $owner = @{}
    $items = foreach ($file in $Path) {
        # The path is shown in errors and CI logs: break up logging commands in it.
        $shown = ConvertTo-AdoScopeLogText $file
        $where = "Facts file '$shown'"
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$where not found." }
        $facts = ConvertFrom-AdoScopeFactJson -Text (Get-Content -LiteralPath $file -Raw) -Where $where
        Assert-AdoScopePipelineFact -Facts $facts -Where $where
        $id = $facts.repository.repositoryId
        if (-not $id) { Write-Warning "$where has no repository.repositoryId: no build definition can match its pipelines." }
        elseif ($owner.ContainsKey($id)) { throw "Facts files '$($owner[$id])' and '$shown' describe the same repository: pass one facts file per repository." }
        else { $owner[$id] = $shown }   # hashtable keys: case-insensitive, as GUIDs compare
        $facts
    }
    @{ Status = 'Ok'; Items = @($items); Error = $null }
}

function ConvertFrom-AdoScopeFactJson {
    <#
    .SYNOPSIS
        JSON text to hashtables, object[], string, long, double, bool and $null, keeping every JSON
        kind as written: ConvertFrom-Json turns ISO-looking strings into DateTime (no -DateKind before
        PowerShell 7.5) and unwraps a one-element root array; System.Text.Json keeps them apart. A
        root that is not an object, and a property repeated in one object, are errors.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Where)

    # The parser's message quotes the offending text: not shown.
    try { $document = [System.Text.Json.JsonDocument]::Parse([string]$Text) }
    catch { throw "$Where is not valid JSON." }
    try {
        if ($document.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { throw "$Where must contain a JSON object." }
        ConvertFrom-AdoScopeJsonElement -Element $document.RootElement -Where $Where
    }
    # A .NET error while reading values (a lone surrogate escape, ...): name the file, not the text.
    catch [System.Management.Automation.MethodInvocationException] { throw "$Where is not valid JSON." }
    finally { $document.Dispose() }
}

function ConvertFrom-AdoScopeJsonElement {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '',
        Justification = 'A literal @{} ignores case; JSON property names are case-sensitive.')]
    [CmdletBinding()]
    [OutputType([hashtable], [object[]], [string], [long], [double], [bool])]
    param([Parameter(Mandatory)][System.Text.Json.JsonElement]$Element, [Parameter(Mandatory)][string]$Where)

    switch ($Element.ValueKind.ToString()) {
        'Object' {
            # JSON names are case-sensitive: "a" and "A" are two properties, and "TOOL" is not "tool".
            $table = [hashtable]::new([StringComparer]::Ordinal)
            foreach ($property in $Element.EnumerateObject()) {
                if ($table.ContainsKey($property.Name)) { throw "$Where repeats a property name in one object." }
                $table[$property.Name] = ConvertFrom-AdoScopeJsonElement -Element $property.Value -Where $Where
            }
            return $table
        }
        # Unary commas: an array (empty, of one element, or nested) stays an array.
        'Array' { return , [object[]]@(foreach ($item in $Element.EnumerateArray()) { , (ConvertFrom-AdoScopeJsonElement -Element $item -Where $Where) }) }
        'String' { return $Element.GetString() }
        'Number' { $long = 0L; if ($Element.TryGetInt64([ref]$long)) { return $long }; return $Element.GetDouble() }
        'True' { return $true }
        'False' { return $false }
        default { return $null }
    }
}

function Assert-AdoScopePipelineFact {
    <# Validates what adoscope reads or reports of one facts file; normalizes generatedAt to UTC 'o'. Field-only messages. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Facts, [Parameter(Mandatory)][string]$Where)

    # Present, and a string or (with -Nullable) null. Never truth-tested: false, 0 and '' are values.
    $isText = { param([hashtable]$Table, [string]$Key, [switch]$Nullable) $Table.ContainsKey($Key) -and ($Table[$Key] -is [string] -or ($Nullable -and $null -eq $Table[$Key])) }
    $isList = { param($Value) $Value -is [object[]] }
    if (-not (& $isText $Facts 'tool') -or $Facts.tool -cne 'adotaint' -or -not (& $isText $Facts 'kind') -or $Facts.kind -cne 'PipelineFacts') {
        throw "$Where is not an adotaint PipelineFacts file (tool 'adotaint', kind 'PipelineFacts'); write it with 'adotaint scan --facts'."
    }
    if (-not ($Facts['schemaVersion'] -is [long] -and $Facts.schemaVersion -eq 1)) { throw "$Where has an unsupported schemaVersion; this adoscope reads adotaint PipelineFacts schema 1." }
    if (-not (& $isText $Facts 'version')) { throw "$Where has no 'version' string." }
    # RFC 3339 date and time with seconds and an offset, read with the invariant culture: '10:00' is not a date.
    $generated = [datetimeoffset]::MinValue
    if (-not (& $isText $Facts 'generatedAt') -or $Facts.generatedAt -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$' -or
        -not [datetimeoffset]::TryParse($Facts.generatedAt, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$generated)) {
        throw "$Where has no valid 'generatedAt' (an ISO 8601 date and time with an offset, such as 2027-01-15T10:00:00Z)."
    }
    $Facts.generatedAt = $generated.UtcDateTime.ToString('o', [cultureinfo]::InvariantCulture)
    $repository = $Facts['repository']
    if ($repository -isnot [hashtable]) { throw "$Where has no 'repository' object." }
    foreach ($name in 'provider', 'projectId', 'repositoryId', 'revision') {
        if (-not (& $isText $repository $name -Nullable)) { throw "$Where has no 'repository.$name' (a string or null)." }
    }
    if (-not (& $isList $Facts['pipelines'])) { throw "$Where has no 'pipelines' list." }
    $entryPoints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i = 0; $i -lt $Facts.pipelines.Count; $i++) {
        $p = $Facts.pipelines[$i]
        $at = "$Where, pipelines[$i]"
        if ($p -isnot [hashtable] -or -not (& $isText $p 'entryPoint') -or $p.entryPoint.Length -eq 0) { throw "$at has no 'entryPoint'." }
        if (-not $entryPoints.Add($p.entryPoint)) { throw "$at repeats an entry point listed before it." }
        if ($p['coverage'] -isnot [hashtable] -or -not (& $isText $p.coverage 'status') -or $p.coverage.status -cnotin 'Evaluated', 'Partial', 'NotEvaluated') {
            throw "$at has no 'coverage.status' (Evaluated, Partial or NotEvaluated)."
        }
        if (-not $p.ContainsKey('persistCredentials') -or -not ($null -eq $p.persistCredentials -or $p.persistCredentials -is [bool])) { throw "$at has no 'persistCredentials' (true, false or null)." }
        if (-not (& $isList $p['variablesInSinks'])) { throw "$at has no 'variablesInSinks' list." }
        foreach ($name in $p.variablesInSinks) { if ($name -isnot [string]) { throw "$at has a 'variablesInSinks' entry that is not a string." } }
        $count = $p['untrustedSinkFindings']
        if (-not $p.ContainsKey('untrustedSinkFindings') -or -not ($null -eq $count -or ($count -is [long] -and $count -ge 0))) { throw "$at has no 'untrustedSinkFindings' (a count or null)." }
        foreach ($list in 'variablesInCodeSinks', 'yamlVariables', 'undefinedVariablesInCodeSinks', 'yamlBoundVariablesInCodeSinks') {
            if ($p.ContainsKey($list) -and (-not (& $isList $p[$list]) -or @($p[$list] | Where-Object { $_ -isnot [string] }).Count)) { throw "$at has a '$list' that is not a list of strings." }
        }
        if ($p.ContainsKey('yamlBoundVariablesInCodeSinks')) {
            if ($p.coverage.status -cne 'Evaluated' -or -not $p.ContainsKey('variablesInCodeSinks')) {
                throw "$at has invalid 'yamlBoundVariablesInCodeSinks' (requires Evaluated coverage and variablesInCodeSinks)."
            }
            $bound = [System.Collections.Generic.HashSet[string]]::new([string[]]$p.yamlBoundVariablesInCodeSinks, [StringComparer]::OrdinalIgnoreCase)
            if (-not $bound.IsSubsetOf([string[]]$p.variablesInCodeSinks)) {
                throw "$at has a name in 'yamlBoundVariablesInCodeSinks' absent from 'variablesInCodeSinks'."
            }
            if ($p.ContainsKey('undefinedVariablesInCodeSinks') -and $bound.Overlaps([string[]]$p.undefinedVariablesInCodeSinks)) {
                throw "$at has a name in both 'yamlBoundVariablesInCodeSinks' and 'undefinedVariablesInCodeSinks'."
            }
        }
        if ($p.ContainsKey('undefinedVariablesInCodeSinksComplete')) {
            if ($p.undefinedVariablesInCodeSinksComplete -isnot [bool] -or -not $p.ContainsKey('undefinedVariablesInCodeSinks') -or
                ($p.undefinedVariablesInCodeSinksComplete -and $p.coverage.status -cne 'Evaluated')) {
                throw "$at has invalid 'undefinedVariablesInCodeSinksComplete' (boolean with a list, true only on Evaluated coverage)."
            }
        }
        $code = $p['untrustedCodeSinkFindings']
        if ($p.ContainsKey('untrustedCodeSinkFindings') -and -not (($null -eq $code -and $null -eq $count) -or ($code -is [long] -and $count -is [long] -and $code -ge 0 -and $code -le $count))) {
            throw "$at has an 'untrustedCodeSinkFindings' that is not a count up to 'untrustedSinkFindings' (null exactly when that is null)."
        }
        if (-not (& $isList $p['pools'])) { throw "$at has no 'pools' list." }
        foreach ($pool in $p.pools) {
            if ($pool -isnot [hashtable] -or -not (& $isText $pool 'kind') -or $pool.kind -cnotin 'Hosted', 'Named', 'Default', 'Agentless', 'Unknown' -or -not (& $isText $pool 'name' -Nullable)) {
                throw "$at has a pool without a valid 'kind' (Hosted, Named, Default, Agentless or Unknown) and 'name' (a string or null)."
            }
            if ($pool.ContainsKey('persistCredentials') -and -not ($null -eq $pool.persistCredentials -or $pool.persistCredentials -is [bool])) { throw "$at has a pool whose 'persistCredentials' is not true, false or null." }
        }
    }
}

function Get-AdoScopePipelineFact {
    <#
    .SYNOPSIS
        Matches build definitions with adotaint pipeline facts. A definition matches a pipeline when
        its repository.id equals the facts' repository.repositoryId (case-insensitive GUID) and its
        process.yamlFilename, with '\' as '/' and without the leading '/', equals entryPoint
        (case-sensitive: Git paths are). A definition of unknown process type may be YAML: it is
        matched and counted like one, never skipped as classic. Returns Match ('<project id>/definition/<id>'
        -> @{ Pipeline; Revision }), Yaml (YAML definitions), Without (YAML definitions without facts)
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
        if ($definition -isnot [hashtable] -or -not (Test-AdoScopeMaybeYaml $definition)) { continue }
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

function Test-AdoScopeMaybeYaml {
    <# A build definition that is YAML (process type 2) or of unknown type: absent data is never read as classic. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][hashtable]$Definition)

    $type = $Definition['process']?['type']
    $null -eq $type -or $type -eq 2
}
