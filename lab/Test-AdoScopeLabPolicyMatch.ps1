#Requires -Version 7.2
<#
.SYNOPSIS
    Read-only probe: does Azure DevOps apply a case-variant Prefix policy scope to a lab branch?

.DESCRIPTION
    Calibrates SEC017's offline ref matching against Azure's own, on the branches and build
    validation policy seeded by Initialize-AdoScopeLab.ps1 (lab/critical-branches.psd1):
      main         named by no scope                 negative control, Azure must not apply it;
      ExactBranch  named by an Exact scope           exact control, Azure must apply the policy;
      CasePrefix   the Prefix scope's own ref name   prefix control (no such branch), Azure must apply it;
      CaseBranch   only a case variant of CasePrefix the branch under calibration.
    For each ref it asks Azure which build policies apply:
    GET {project}/_apis/git/policy/configurations?repositoryId=&refName=&policyType=
    https://learn.microsoft.com/en-us/rest/api/azure/devops/git/policy-configurations/get?view=azure-devops-rest-7.1
    The case branch's answer is a verdict only when all controls hold: an answer without the
    policy may also mean an unsupported endpoint, a policy the credential cannot see, or Prefix
    scopes Azure does not evaluate as plain prefixes. Nothing is inferred from adoscope's matching.

    Not part of the nightly Test-AdoScopeLab.ps1: lab.config.psd1 selects only main for SEC017, so
    the seeded branches change neither expected-findings.json nor its Evaluated contract.

    Safe to run anywhere: GET only, through adoscope's request layer (allow-listed hosts, no
    redirects, redacted errors), with credentials resolved like Invoke-AdoScope (for example
    $env:AZURE_DEVOPS_EXT_PAT). A PAT needs only Code (Read) on the lab project. Output is lab
    branch names, the policy id and the verdict, never response bodies or credentials.

    Exit codes: 0 verdict (CaseInsensitive or CaseSensitive); 2 inconclusive (a control failed, or
    the lab is not seeded or drifted: fix it and rerun Initialize-AdoScopeLab.ps1); 3 the probe
    failed (request error or invalid response).

    Safe sequence (the initializer writes to the lab project only, the probe only reads):
    1. ./lab/Initialize-AdoScopeLab.ps1 -Organization fabrikam -WhatIf   # review the planned writes
    2. ./lab/Initialize-AdoScopeLab.ps1 -Organization fabrikam           # PAT allowed to create branches and edit policies
    3. ./lab/Test-AdoScopeLabPolicyMatch.ps1 -Organization fabrikam      # Code (Read) PAT is enough

.EXAMPLE
    $env:AZURE_DEVOPS_EXT_PAT = '<Code (Read) PAT>'; ./lab/Test-AdoScopeLabPolicyMatch.ps1 -Organization fabrikam
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Organization,
    [string]$ProjectName = 'adoscope-lab'
)

$ErrorActionPreference = 'Stop'
$module = Import-Module (Join-Path $PSScriptRoot '../adoscope.psd1') -PassThru
$lab = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'critical-branches.psd1')

$probe = {
    param($Organization, $ProjectName, $Lab)
    $auth = Resolve-AdoScopeAuth
    $org = ConvertTo-AdoScopeOrganization -Value $Organization
    $project = [uri]::EscapeDataString($ProjectName)
    $list = { param($Path, $Query) Invoke-AdoScopeListRequest -Strict -Auth $auth -Uri (Get-AdoScopeApiUri -Organization $org -Path "$project/$Path" -Query $Query) }
    $inconclusive = { param($Reason) [pscustomobject]@{ Verdict = 'Inconclusive'; Reason = $Reason; Rows = @() } }
    $buildType = '0609b952-1397-4640-95ec-e00a01b2c241'

    $repo = @(& $list '_apis/git/repositories' @{} | Where-Object { $_['name'] -ceq $ProjectName })
    if ($repo.Count -ne 1 -or $repo[0]['id'] -isnot [string]) { return & $inconclusive "repository '$ProjectName' not found" }
    $repoId = $repo[0]['id']
    $heads = @(& $list "_apis/git/repositories/$repoId/refs" @{ filter = 'heads/' } | ForEach-Object { $_['name'] })
    $missing = @('refs/heads/main', $Lab.ExactBranch, $Lab.CaseBranch | Where-Object { $heads -cnotcontains $_ })
    if ($missing) { return & $inconclusive "branch $($missing -join ', ') missing" }

    $policies = @(& $list '_apis/policy/configurations' @{} |
            Where-Object { $_['type']?['id'] -eq $buildType -and $_['settings']?['displayName'] -ceq $Lab.PolicyName })
    if ($policies.Count -ne 1) { return & $inconclusive "expected one '$($Lab.PolicyName)' policy, found $($policies.Count)" }
    $id = $policies[0]['id']
    if ($id -isnot [int] -and $id -isnot [long]) { throw 'Policy inventory returned a policy without a numeric id.' }
    # Only the two seeded scopes, stored verbatim: an extra scope or a normalized case voids the comparison.
    $scopes = @($policies[0]['settings']['scope'])
    if ($scopes.Count -ne 2) { return & $inconclusive "policy $id has $($scopes.Count) scopes instead of 2" }
    foreach ($want in @{ ref = $Lab.ExactBranch; kind = 'Exact' }, @{ ref = $Lab.CasePrefix; kind = 'Prefix' }) {
        if (-not @($scopes | Where-Object { $_ -is [hashtable] -and $_['repositoryId'] -eq $repoId -and $_['refName'] -ceq $want.ref -and $_['matchKind'] -eq $want.kind })) {
            return & $inconclusive "policy $id lacks the $($want.kind) scope '$($want.ref)' (missing or case-normalized)"
        }
    }

    # A list, not a dictionary: CasePrefix and CaseBranch differ only by case.
    $refs = @(
        @{ Role = 'negative control'; Ref = 'refs/heads/main' }
        @{ Role = 'exact control'; Ref = $Lab.ExactBranch }
        @{ Role = 'prefix control'; Ref = $Lab.CasePrefix }
        @{ Role = 'case variant'; Ref = $Lab.CaseBranch }
    )
    $rows = foreach ($ref in $refs) {
        $applied = @(& $list '_apis/git/policy/configurations' @{ repositoryId = $repoId; refName = $ref.Ref; policyType = $buildType } | ForEach-Object {
                if ($_['id'] -isnot [int] -and $_['id'] -isnot [long]) { throw 'Git policy configurations returned a policy without a numeric id.' }
                $_['id']
            })
        [pscustomobject]@{ Role = $ref.Role; Branch = $ref.Ref; Applied = $applied -contains $id }
    }
    $applies = @{}
    foreach ($row in $rows) { $applies[$row.Role] = $row.Applied }
    $verdict, $reason = if (-not $applies['exact control']) {
        'Inconclusive', "Azure did not list policy $id for its Exact branch: unsupported endpoint, policy invisible to this credential, or lab drift"
    }
    elseif ($applies['negative control']) { 'Inconclusive', "Azure listed policy $id for main, which no scope names: the branch filter was ignored" }
    elseif (-not $applies['prefix control']) { 'Inconclusive', "Azure did not apply Prefix '$($Lab.CasePrefix)' even to that exact ref name: Prefix scopes are not plain prefixes there" }
    elseif ($applies['case variant']) { 'CaseInsensitive', "Azure applies Prefix '$($Lab.CasePrefix)' to '$($Lab.CaseBranch)'" }
    else { 'CaseSensitive', "Azure does not apply Prefix '$($Lab.CasePrefix)' to '$($Lab.CaseBranch)'" }
    [pscustomobject]@{ Verdict = $verdict; Reason = $reason; Rows = @($rows) }
}

try { $result = & $module $probe $Organization $ProjectName $lab }
catch {
    [Console]::Error.WriteLine("policy probe failed: $(& $module { param($Text) Protect-AdoScopeText -Text $Text } $_.Exception.Message)")
    exit 3
}
foreach ($row in $result.Rows) { Write-Output ('{0,-20} {1,-36} applied: {2}' -f $row.Role, $row.Branch, $row.Applied) }
Write-Output "verdict: $($result.Verdict) - $($result.Reason)"
if ($result.Verdict -eq 'Inconclusive') { exit 2 }
exit 0
