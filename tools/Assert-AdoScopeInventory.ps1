#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Context,
    [Parameter(Mandatory)][hashtable]$Inventory,
    [Parameter(Mandatory)][string]$ActorId
)

Set-StrictMode -Version Latest

function Read-InventoryGuid ($Value, $Field) {
    $guid = [guid]::Empty
    if (($Value -isnot [string] -and $Value -isnot [guid]) -or
        ![guid]::TryParse($Value, [ref]$guid) -or $guid -eq [guid]::Empty) {
        throw "$Field must be a non-empty GUID."
    }
    $guid
}

function Get-InventoryCollection ($Name) {
    $collection = $Context.Collections[$Name]
    if ($collection -isnot [hashtable] -or $collection['Status'] -isnot [string] -or
        $collection.Status -cne 'Ok' -or $collection['Items'] -isnot [array]) {
        throw "Inventory requires collection '$Name' with status Ok and an Items array."
    }
    $collection
}

function Get-ResourceKey ($ProjectId, $Id) {
    if (($Id -isnot [string] -and $Id -isnot [int] -and $Id -isnot [long]) -or
        [string]::IsNullOrWhiteSpace($Id)) {
        throw 'Resource Id must be a non-empty string or integer.'
    }
    "$ProjectId/$Id"
}

if ($Context['Collections'] -isnot [hashtable] -or
    ($Context.ContainsKey('SchemaVersion') -and
        (($Context.SchemaVersion -isnot [int] -and $Context.SchemaVersion -isnot [long]) -or $Context.SchemaVersion -ne 1))) {
    throw 'Inventory requires an AdoScope v1 context.'
}
foreach ($key in $Inventory.Keys) {
    if ($key -notin 'Projects', 'ActorId', 'Resources') { throw "Unknown inventory key '$key'." }
}
$expectedActor = Read-InventoryGuid $Inventory['ActorId'] 'Inventory.ActorId'
if ($expectedActor -ne (Read-InventoryGuid $ActorId 'ActorId')) {
    throw 'Authenticated ActorId does not match inventory.'
}

if ($Inventory['Projects'] -isnot [array] -or !$Inventory.Projects.Count) {
    throw 'Inventory.Projects must be a non-empty array of GUIDs.'
}
$projects = @{}
foreach ($value in $Inventory.Projects) {
    $id = Read-InventoryGuid $value 'Inventory.Projects'
    if ($projects.ContainsKey($id)) { throw "Duplicate inventory project '$id'." }
    $projects[$id] = $false
}
foreach ($project in (Get-InventoryCollection 'Projects').Items) {
    $id = Read-InventoryGuid $project.id 'Projects.id'
    if (!$projects.ContainsKey($id)) { throw "Unexpected project '$id'." }
    if ($projects[$id]) { throw "Duplicate collected project '$id'." }
    $projects[$id] = $true
}
foreach ($id in $projects.Keys) {
    if (!$projects[$id]) { throw "Missing project '$id'." }
}

if (!$Inventory.ContainsKey('Resources')) { return }
if ($Inventory.Resources -isnot [array]) { throw 'Inventory.Resources must be an array.' }
$projectFields = @{
    ServiceConnections = '_project'
    Environments       = '_project'
    Repositories       = 'project'
    BuildDefinitions   = 'project'
}
$targets = @{}
foreach ($resource in $Inventory.Resources) {
    if ($resource -isnot [hashtable] -or $resource.Count -ne 3 -or
        $resource['Collection'] -isnot [string] -or !$projectFields.ContainsKey($resource.Collection)) {
        throw 'Each resource requires a supported Collection, ProjectId and Id.'
    }
    $name = $resource.Collection
    $id = Read-InventoryGuid $resource['ProjectId'] 'Resource.ProjectId'
    if (!$projects.ContainsKey($id)) { throw "Resource project '$id' is outside inventory." }
    $key = Get-ResourceKey $id $resource['Id']
    if (!$targets.ContainsKey($name)) { $targets[$name] = @{} }
    if ($targets[$name].ContainsKey($key)) { throw "Duplicate inventory target '$name/$key'." }
    $targets[$name][$key] = $false
}
foreach ($name in $targets.Keys) {
    $expected = $targets[$name]
    foreach ($item in (Get-InventoryCollection $name).Items) {
        $id = Read-InventoryGuid $item[$projectFields[$name]].id "$name project id"
        $key = Get-ResourceKey $id $item.id
        if (!$expected.ContainsKey($key)) { continue }
        if ($expected[$key]) { throw "Ambiguous resource '$name/$key'." }
        $expected[$key] = $true
    }
    foreach ($key in $expected.Keys) {
        if (!$expected[$key]) { throw "Missing resource '$name/$key'." }
    }
}
