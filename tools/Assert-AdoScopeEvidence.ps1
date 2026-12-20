# Validate the actual serialized report, independently of CLI exit-code precedence.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Report,
    [Parameter(Mandatory)][hashtable]$Policy,
    [Parameter(Mandatory)][hashtable]$Context,
    [Parameter(Mandatory)][string]$ActorId,
    [Parameter(Mandatory)][hashtable]$Revisions
)
$ErrorActionPreference = 'Stop'
$org = $Policy['Organization']
if (-not $org -or $Report.Organization -ne $org -or $Context.Organization -ne $org -or $Report.Scope.Mode -ne 'Live') {
    throw 'The enterprise gate requires a live audit of the approved organization.'
}
& "$PSScriptRoot/Assert-AdoScopeInventory.ps1" -Context $Context -Inventory $Policy.Inventory -ActorId $ActorId
if (Compare-Object -ReferenceObject $Policy.Inventory.Projects -DifferenceObject $Report.Scope.ProjectIds) {
    throw 'Report projects differ from the approved inventory.'
}
$required = $Policy['Checks']
if ($required -isnot [hashtable] -or -not $required.Count) { throw 'The enterprise profile needs at least one required check.' }
foreach ($id in $required.Keys) {
    $state = @($Report.Checks | Where-Object CheckId -eq $id)
    $rule = @($Report.Rules | Where-Object Id -eq $id)
    if ($state.Count -ne 1 -or $state[0].Status -ne 'Evaluated') { throw "Required check $id was not fully evaluated." }
    if ($rule.Count -ne 1 -or $rule[0].Severity -ne $required[$id]) { throw "Required check $id has an unexpected severity." }
}
if ($Report.Checks | Where-Object Status -notin 'Evaluated', 'Disabled') { throw 'Incomplete coverage on an enabled check.' }

$age = $Policy['MaxAgeMinutes']
if ($age -isnot [int] -or $age -lt 1) { throw 'MaxAgeMinutes must be a positive integer.' }
$now = [datetimeoffset]::UtcNow
function Assert-FreshTime($Time) {
    $stamp = $Time -as [datetimeoffset]
    if (-not $stamp -or $stamp -gt $now -or ($now - $stamp).TotalMinutes -gt $age) {
        throw 'Missing, stale or future evidence timestamp.'
    }
}
Assert-FreshTime $Report.GeneratedAt
Assert-FreshTime $Report.Scope.CollectedAt
Assert-FreshTime $Context.CollectedAt
if ([datetimeoffset]$Report.Scope.CollectedAt -ne [datetimeoffset]$Context.CollectedAt) { throw 'Report and context collection times differ.' }
$files = @($Report.Scope.PipelineFacts.Files | Where-Object { $_ })
if ($files.Count -ne $Revisions.Count) { throw 'Unexpected or missing pipeline facts.' }
$seen = @{}
foreach ($file in $files) {
    $id = $file.RepositoryId
    if (-not $id -or $seen.ContainsKey($id) -or $Revisions[$id] -notmatch '^[a-f0-9]{40}$' -or $file.Revision -ne $Revisions[$id]) {
        throw 'Pipeline facts do not match the authorized repository revision.'
    }
    $seen[$id] = $true
    Assert-FreshTime $file.GeneratedAt
}
