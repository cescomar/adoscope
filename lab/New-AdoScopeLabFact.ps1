#Requires -Version 7.2
<#
.SYNOPSIS
    Writes adotaint pipeline facts for every Git repository of the lab project (read-only).

.DESCRIPTION
    Clones each repository of the lab project (shallow, default branch) and runs adotaint on it
    with the repository id and the cloned commit, one facts file per repository in
    -OutputDirectory. adotaint exit codes 0 (clean), 1 (findings) and 2 (incomplete coverage)
    still write facts that record their coverage; 3, or no facts file, stops this script.
    Empty repositories (no default branch) are skipped. The PAT (AZURE_DEVOPS_EXT_PAT, Code
    (Read)) reaches git through the environment, never its command line. Prints the facts paths.

.EXAMPLE
    ./lab/New-AdoScopeLabFact.ps1 -Organization fabrikam -AdotaintPath ./adotaint -OutputDirectory ./facts
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Organization,
    [Parameter(Mandatory)][string]$AdotaintPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ProjectName = 'adoscope-lab'
)

$ErrorActionPreference = 'Stop'
if (-not $env:AZURE_DEVOPS_EXT_PAT) { throw 'Set AZURE_DEVOPS_EXT_PAT to a read-only PAT with Code (Read).' }
$basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(":$env:AZURE_DEVOPS_EXT_PAT"))
$repositories = (Invoke-RestMethod -Headers @{ Authorization = "Basic $basic" } `
        -Uri "https://dev.azure.com/$Organization/$ProjectName/_apis/git/repositories?api-version=7.1").value
$work = Join-Path ([IO.Path]::GetTempPath()) "adoscope-lab-facts-$PID"
$null = New-Item -ItemType Directory -Force -Path $OutputDirectory, $work
$saved = @{}
foreach ($name in 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0') { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    # git reads the header from GIT_CONFIG_* (Git 2.31+), so it is not visible in the process list.
    $env:GIT_CONFIG_COUNT = '1'; $env:GIT_CONFIG_KEY_0 = 'http.extraHeader'; $env:GIT_CONFIG_VALUE_0 = "Authorization: Basic $basic"
    foreach ($repository in $repositories | Where-Object { $_.defaultBranch } | Sort-Object name) {
        $checkout = Join-Path $work $repository.id
        git clone --quiet --depth 1 $repository.remoteUrl $checkout
        if ($LASTEXITCODE) { throw "Clone of lab repository $($repository.name) failed." }
        $facts = Join-Path $OutputDirectory "$($repository.name).facts.json"
        & $AdotaintPath scan --root $checkout --repository-id $repository.id --revision (git -C $checkout rev-parse HEAD) --facts $facts > $null
        if ($LASTEXITCODE -gt 2 -or -not (Test-Path -LiteralPath $facts)) { throw "adotaint failed on lab repository $($repository.name) (exit $LASTEXITCODE)." }
        $facts
    }
}
finally {
    # Restore the caller's values (unset when they were unset): the header never outlives the run.
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
