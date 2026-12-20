# adoscope

[![ci](https://github.com/cescomar/adoscope/actions/workflows/ci.yml/badge.svg)](https://github.com/cescomar/adoscope/actions/workflows/ci.yml)
[![PowerShell Gallery](https://img.shields.io/powershellgallery/v/adoscope?label=PowerShell%20Gallery)](https://www.powershellgallery.com/packages/adoscope)
[![license](https://img.shields.io/github/license/cescomar/adoscope)](LICENSE)

Read-only security and governance audit for **Azure DevOps Services** organizations.

adoscope reads the configuration of an organization through the REST API and reports
what is risky, wasteful or abandoned: credentials open to every pipeline, secrets
stored in plain text, production environments without approvals, branches without
review, full-access personal access tokens, outdated agents, unused paid licenses.
Every finding explains **why it matters** and **how to fix it**, and every security
check is mapped to the [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/).

```
adoscope 0.17.0 - organization 'fabrikam' - data collected 2026-11-28 09:12 UTC (Live), 12 project(s)

Critical (1)
  [SEC011] Credential stored as a plain-text variable in a pipeline definition (1)
    - payments/deploy: Not marked secret: RegistryToken (value matches a credential format).
    Fix: Revoke and rotate the credential now. Store the new one as a secret pipeline variable (lock icon), in a variable group linked to Azure Key Vault, or replace it with a service connection using workload identity federation.

High (2)
  [IAM006] Personal access token with full access (1)
    - jane@fabrikam.com/release-script: Token 'release-script' of jane@fabrikam.com has full access; valid until 2027-02-01.
    Fix: Revoke the token and create a replacement with only the scopes the use case needs (for example Code Read or Build Read & execute) and the shortest practical expiry. Prefer Microsoft Entra tokens or workload identity federation for automation, and enable the "Restrict creation of full-scoped PATs" policy where available.
  [SEC001] Service connection authorized for all pipelines (1)
    - payments/azure-prod: Service connection 'azure-prod' (type azurerm) is open to every pipeline in the project.
    Fix: In Project settings > Service connections > Security, disable "Grant access permission to all pipelines" and authorize only the pipelines that need it. Add approvals and checks for production connections.

Coverage gaps (1)
  [AGT001] NotEvaluated: Not configured: set Checks.Parameters.AGT001.trustGroups in the config, or disable AGT001.

Summary - Critical: 1, High: 2, Medium: 0, Low: 0, Info: 0 | suppressed: 0 | checks: 49/50 fully evaluated
```

## Why it is safe to run

- **GET only, by construction.** One HTTP client rejects every other method and sends
  credentials only to Azure DevOps hosts. No redirects are followed.
- **No secrets in output.** Variable values are discarded at collection time, pipeline
  definitions are reduced to the fields checks use, and personal access tokens are read
  as metadata only. Even a saved context holds no credentials; tokens are never printed
  and are redacted from errors.
- **Nothing leaves your machine.** No telemetry, no third-party calls.
- **Honest coverage.** An explicit read failure (for example a 403) makes the affected
  checks *NotEvaluated* or *Partial*, never clean, and the report names the API that
  failed and the checks it weakens. A check that is not configured is not counted as
  passed either.
  A successful list can still omit projects or resources the caller cannot see. Use an
  independently approved inventory for release decisions (see the enterprise gate below).

## What it checks

55 checks. Full list with rationale, remediation, data source, OWASP mapping and
parameters: **[docs/checks.md](docs/checks.md)**.

| Area | Examples |
|---|---|
| Credentials | plain-text secrets in variable groups, pipeline and classic release variables; service connections, secret variable groups and secure files open to every pipeline; open service connections a run used while deploying to production; client secrets instead of workload identity federation; long-lived credentials in service connections outside Azure; service connections unused for months |
| Pipelines | production environments and classic release stages without approvals; production environments open to every pipeline; release creators approving their own deployments, or approvals skipped after an earlier stage; required template missing; fork PR builds with secrets or without a required comment; variables settable at queue time on pipelines that deploy to production; untrusted input reaching scripts of pipelines that deploy to production (with adotaint facts); weakened pipeline security settings; existing classic pipelines and projects that permit new ones |
| Code and extensions | default branches without required reviewers, vote reset or last-pusher rule; default and release branches without build validation or required review; users or groups allowed to bypass branch policies, and pull requests actually completed with a bypass; overprivileged build service identities; public projects; third-party extensions with write or execute scopes or pipeline decorators |
| Identity | too many collection or project administrators; build service identities in administrator groups; inactive or guest administrators; organization not connected to Microsoft Entra ID; personal access tokens with full access, sensitive scopes outside the allowed profile, long lifetimes or access to all organizations |
| Agents | self-hosted pools shared across trust groups, provisioned into every new project, or not updating their agents; production self-hosted pools open to every pipeline; job tokens left on self-hosted agents (with adotaint facts); outdated or long-offline agents |
| Hygiene, cost, reliability | pipelines and repositories unused for months; paid licenses of inactive users; pipelines that fail too often |

SEC017 checks existing `refs/heads/release/*` branches, and build validation on each default branch (`includeDefaultBranch`). To select a different set, put
the following entry under `Checks.Parameters` in your configuration (use full, case-sensitive refs):

```powershell
SEC017 = @{
    branchPatterns   = @('refs/heads/release/*', 'refs/heads/production')
    minimumApprovers = 2
    requireVoteReset = $true
}
```

An unprotected branch can produce two separate findings: missing required review and
missing required build validation. This audits policy configuration, not whether a build ran.
If no visible head matches, the coverage message says so; this does not fail the gate.
Add `refs/heads/Release/*` explicitly if your repository uses that spelling. If a
policy scope matches only after ignoring case, SEC017 reports incomplete coverage
rather than assuming how Azure DevOps applies that policy.
The [read-only lab probe](lab/Test-AdoScopeLabPolicyMatch.ps1) compares the policy IDs
returned by Azure DevOps for a seeded exact match and a case-variant prefix.

**PIP008** checks whether production environments, self-hosted agent queues and declared service connections require
an independent approval. Business hours and exclusive locks do not satisfy that requirement.
To require stronger gates for specific resources, add this under `Checks.Parameters`:

```powershell
PIP008 = @{
    profiles = @{
        production = @('approval')
        critical   = @('approval', 'branchControl', 'template')
    }
    resourceProfiles = @{
        critical   = @('00000000-0000-0000-0000-0000000000a1/environment/21')
        production = @('00000000-0000-0000-0000-0000000000a1/endpoint/6f1d6d3e-0000-4000-8000-0000000000e1')
        exclude    = @('00000000-0000-0000-0000-0000000000a1/queue/40')
    }
    owners = @{ 'Payments team' = @('00000000-0000-0000-0000-0000000000a1/environment/21') }
}
```

A declared target missing from the inventory makes PIP008 incomplete, even if the audit
identity cannot see its project. Only projects deliberately excluded by `-Project` or the
`Projects` configuration are out of scope. Recollect older filtered contexts to record that choice.

Replace the example IDs with your project GUID and environment or project queue ID
(not the pool ID). Explicit assignments take precedence over `productionPatterns`,
which match the environment, queue or pool name. Microsoft-hosted queues are outside
the inventory; explicitly assigning one gives incomplete coverage. Approval must name
approvers and prevent the requester from approving. Branch control must restrict the
allowed branches, require protection and reject unknown protection status. Required
template must specify a repository, ref and template path; this does not verify its contents.
Missing expanded settings mean incomplete coverage, not a missing gate. This checks
configuration, not who deployed. Collect a fresh context before replaying offline.

Service connections are checked only when listed by ID (`<project GUID>/endpoint/<service
connection GUID>`, the GUID in the connection's URL, in the project that owns it): a name does not prove that a connection
deploys to production. Only listed connections are read, so add them before collecting a
context; one missing from a saved context is incomplete coverage, never compliant.

**Pipeline code facts.** adoscope reads organization settings, not pipeline YAML. Its
companion [adotaint](https://github.com/cescomar/adotaint) reads the YAML of a repository and
writes a facts file (`adotaint scan --facts facts.json`); pass one file per repository with
`-PipelineFactsPath ./app.facts.json, ./infra.facts.json`, live or offline. A YAML pipeline
matches when its repository id equals the file's `repositoryId` and its YAML path (without
the leading `/`, `\` read as `/`) equals an `entryPoint` (case-sensitive, as Git paths). Then:

- **PIP009** reports a queue-time variable that adotaint saw expanded into a script or
  shell-parsed arguments at High (the check severity); the others, including one passed only
  as program arguments without a shell (adotaint v0.3.0+), stay at `unconfirmedSeverity`
  (Medium), as without facts. Fingerprints do not change.
  A UI variable used in code is excluded when facts show that every use, including program
  arguments, has a YAML definition in scope. Older facts without that evidence still work.
  For classic builds with unrestricted queue-time variables, UI variables are still checked,
  but script coverage is Partial. Review tasks manually or restrict queue-time variables;
  YAML facts cannot cover a classic build.
- **PIP010** (High) reports a pipeline that deploys to production (as PIP009) with untrusted
  input reaching its scripts (adotaint YML001 findings); input only in program arguments
  without a shell is reported at Medium. Findings suppressed in adotaint are not counted:
  adoscope sees only what adotaint still reports.
- **AGT005** (Medium) reports a job that persists checkout credentials
  (`persistCredentials: true`) on a self-hosted pool of its project, named in the YAML or, for
  jobs without `pool:`, the definition's default queue. Facts older than adotaint v0.3.0 are
  pipeline-wide: the finding is then a potential exposure (some job persists, some job runs on
  that pool); check that the persisting checkout runs in a job on that pool.

Without `-PipelineFactsPath`, PIP010 and AGT005 are NotEvaluated and `adoscope.ps1` exits 2:
pass the facts, or list them under `Checks.Disabled`. What facts cannot prove makes the
check Partial, never clean: a YAML pipeline (for PIP010, a production one) without matching
facts, incomplete adotaint coverage, YML001 disabled, a pool that is an expression or whose
hosting is not known for sure (only `isHosted: false` in the project's queue list counts as
self-hosted), a definition whose process type is unknown. PIP009 and
PIP010 still check `criticalPipelines` when deployment records cannot be read, and AGT005 a
default queue the definition describes when the queue list cannot be read; both are then
Partial. Facts are read at each run and never saved into a context; reports show each file's
repository, revision and generation time next to the collection date, so facts from an old
commit do not read as current. A file that is not adotaint `PipelineFacts` schema 1 (or has
a field adoscope reads with the wrong type), or two files for the same repository, stop the
run (exit 3).

In CI, `templates/azure-pipelines.yml` produces the facts in the audit run itself: list the
repositories that hold YAML pipelines under `resources.repositories` and their aliases in the
`pipelineRepositories` parameter. Each is checked out, read by a pinned and checksum-verified
adotaint with its repository id and checked-out commit (`--repository-id`, `--revision`:
adotaint takes them from the environment only for the pipeline's own checkout), and passed to
adoscope. Keep the template and its adoscope version/commit pin on the same release.
The audit service connection must be able to read build definitions in **all visible
projects**, including projects outside the configured audit filter. The template supplies
registered YAML paths via `--entry-points`, so a pipeline also used as a template is scanned
as a pipeline too. A failed inventory or scan error stops the run (exit 3), without discovery.

The scan covers the checkout ref, not every branch or fork using the same path. Missing
paths produce warnings and no matching facts. Repositories with no available registered
paths are skipped. With other facts available, AGT005 and (for production YAML) PIP010
are Partial for missing matches. PIP009 still checks UI variables at Medium by default;
it is Partial for missing facts on production pipelines with unrestricted queue-time variables.

Pipelines using templates from another repository (`template: x.yml@templates`) need it too:
list it in `templateCheckouts` and map the alias per pipeline repository in
`templateRepositories`; without it their facts stay Partial (`ExternalTemplate`), never clean.
An invalid map stops the scan, even if no template uses that alias.

## How it works

```mermaid
flowchart LR
  A[Azure DevOps REST API<br/>GET only] --> B[Context<br/>live, or saved JSON]
  B --> C[Checks<br/>never call the API]
  D[adoscope.config.psd1] --> C
  C --> E[Console, JSON, SARIF, HTML]
  F[Baseline report] --> E
  E --> G[adoscope.ps1<br/>CI exit code]
```

Collection and analysis are separate: collect once, then re-run the checks offline on the
saved context. Reports record when the data was collected, whether the run was live or
offline, and which projects it covered, so old data never reads as a fresh audit.

**Coming from AzSK.ADO?** The Microsoft ADO Security Scanner was retired on 1 August 2026.
[docs/migrating-from-azsk-ado.md](docs/migrating-from-azsk-ado.md) maps each of its 170
controls to adoscope checks and explains how attestation, control settings and SARIF carry over.

## Quick start

Requires PowerShell 7.2+ on Windows, Linux or macOS (use a [supported release](https://learn.microsoft.com/powershell/scripting/install/powershell-support-lifecycle):
7.2 is out of support). No other dependencies.

```powershell
Install-PSResource adoscope -Version 0.17.0    # or: Install-Module adoscope -RequiredVersion 0.17.0
Import-Module adoscope
# Without the Gallery: git clone --branch v0.17.0 --depth 1 https://github.com/cescomar/adoscope.git
#                      Import-Module ./adoscope/adoscope.psd1

# Credentials, first match wins: -AccessToken, -Pat, $env:AZURE_DEVOPS_EXT_PAT,
# Azure CLI (az login) or Az PowerShell session, $env:SYSTEM_ACCESSTOKEN.
az login
Invoke-AdoScope -Organization fabrikam

# Reports for people and tools
Invoke-AdoScope -Organization fabrikam -HtmlPath ./adoscope.html -SarifPath ./adoscope.sarif -JsonPath ./adoscope.json

# Collect once, analyze offline (the file holds org data and user e-mails: keep it private)
Invoke-AdoScope -Organization fabrikam -SaveContextPath ./context.json
Invoke-AdoScope -ContextPath ./context.json -ConfigPath ./adoscope.config.psd1
```

| Output | For |
|---|---|
| Console | findings by severity and check with the fix once, data not fully read, coverage gaps, summary |
| HTML (`-HtmlPath`) | one self-contained file in the Azure DevOps visual style: KPI tiles and charts, findings per check with why/how to fix, coverage, suppressions; filters; prints to A4; shareable |
| SARIF 2.1.0 (`-SarifPath`) | Stable fingerprints, OWASP and `security` tags; mixed severities keep individual levels without a shared score |
| JSON (`-JsonPath`) | automation, and the baseline for the CI gate |

[![HTML report generated from the synthetic test data](docs/sample-report.png)](docs/sample-report.html)

*HTML report of the synthetic test organization ([docs/sample-report.html](docs/sample-report.html):
download and open it in a browser to try the filters). No real organization data.*

Projects are collected 4 at a time by default (`-ThrottleLimit 1..16`). Expired Azure CLI /
Az tokens are renewed during long audits, from the same source the audit started with.
Throttling, server errors and dropped connections are retried with backoff.

**Permissions.** The identity needs read access to what is audited. Organization-wide
data (agent pools, user licenses, administrator groups, personal access tokens, audit
streams: "View audit log", and the Audit Log (Read) scope for a PAT; feeds: the Packaging
(Read) scope for a PAT) and
pipeline permissions usually require Project Collection Administrator or equivalent
read rights. [docs/permissions.md](docs/permissions.md) lists the endpoint and documented
token scope of every collection; two of them document scopes that can also change data:
the personal access token inventory (`vso.tokenadministration`, IAM006–IAM009) and
environments (`vso.environment_manage`, PIP001/002/006/008/009/010, SEC019). Disabling those
checks also stops the reads. Whatever it cannot read is listed with the API called and the checks
affected, instead of passing silently. To see what a given identity can read, and how
long each collection takes, run `./tools/Measure-AdoScope.ps1 -Organization <org>`: it
writes anonymous numbers only (status, counts, seconds, HTTP requests and error codes per
collection), safe to share.

## Use in CI

`adoscope.ps1` wraps the module with exit codes for pipelines:

| Exit | Meaning |
|---|---|
| 0 | No unsuppressed finding at or above `-FailOn` (default `High`), full coverage |
| 1 | Findings at or above `-FailOn` |
| 2 | Some checks could not be evaluated: data unreadable, or a check not configured such as AGT001 without `trustGroups` or PIP010 and AGT005 without `-PipelineFactsPath` (configure or disable it, or use `-AllowIncompleteCoverage`) |
| 3 | The audit failed (authentication, configuration, network, module not loadable) |

A finding at or above `-FailOn` exits 1 even when coverage is incomplete; 2 means no such
finding, but some checks could not be fully evaluated.

Invalid or conflicting parameters are rejected by PowerShell before the script runs, and
`pwsh -File` then exits with 1: check the job log for a parameter error before reading a 1
as a policy failure.

**Adopting the gate on an organization with existing findings.** Write a baseline of today's
findings once, review it, and the build fails only on findings that are *new*.

```powershell
./adoscope.ps1 -Organization fabrikam -HtmlPath ./report.html -BaselineOutPath ./adoscope.baseline.json -FailOn None   # once
./adoscope.ps1 -Organization fabrikam -BaselinePath ./adoscope.baseline.json                                           # every run
```

A baseline does not waive coverage: with `-FailOn None` the run still exits 2 if a check
could not be evaluated (AGT001 without `trustGroups`, data unreadable). Configure or disable
those checks first, or pass `-AllowIncompleteCoverage` knowingly.

The baseline file holds fingerprints with project and variable or setting names, but no details or user names, one per thing to fix: a
second plain-text secret in an accepted variable group is a new finding. Accepted debt
should not be forever: set `BaselineExpires = 'yyyy-MM-dd'` in the config, and after that
day the accepted findings count as new again. A finding that was suppressed when the
baseline was written is not accepted debt: it comes back when its suppression expires.

Incomplete evidence includes malformed reviewer safeguards, an uncertain fork trigger
(even alongside a protected one), or a default branch missing by exact Git spelling.
If Azure DevOps asks for a pause over five minutes, adoscope keeps successful responses
and pauses for five minutes with a warning. Failed requests stop rather than retry early.

A known finding counts as *resolved* only when the run could have seen it (check fully
evaluated, project in scope, same parameters). One that vanished because of a 403, a
narrower scope or a changed threshold is reported as *unverified*, never as fixed. A known
finding whose severity rose since the baseline (for example once facts show the variable in a
script) counts as new.

**Upgrading from 0.13:** when a project allows arbitrary queue-time variables, regenerate
facts with adotaint v0.8.0 or later (the template pins v0.9.0), which writes
`undefinedVariablesInCodeSinksComplete`. A script input may come from a variable group,
matrix or computed definition even with `Evaluated` coverage. PIP009 keeps known findings but
reports Partial if the list is incomplete; a finding that disappears is then *unverified*,
not resolved. Older facts (v0.7.0 and earlier) without this flag also give Partial unless
they are `Evaluated`, include the undefined list and explicitly show that
`variablesInCodeSinks` is empty or contains only predefined names such as `Build.BuildId`
and `System.DefinitionId`.
Projects that limit queue-time variables do not need this additional evidence.

**Upgrading from 0.11:** expect new findings from IAM010, SEC023, SEC024, AGT006, AGT007 and
from the new requirements of SEC003 (vote reset, last pusher), SEC006 (fork builds without a
required comment), SEC017 (build validation on the default branch) and PIP005 (approval
skipped after a previous stage). Generate the facts with adotaint v0.7.0 (the template does,
pinned): in projects that do not limit queue-time variables, PIP009 is Partial for production
pipelines with missing or incomplete facts. The parameters of SEC003 and SEC017 changed, so
their resolved findings show as unverified once. Write a new baseline with `-BaselineOutPath`
after reviewing.

**Upgrading from 0.10:** expect new Partial results where data was missing and used to read as
compliant (SEC001, SEC003, SEC005, SEC008, SEC010, PIP005, queues without pool metadata, users
without descriptor in the token inventory), and new SEC009/SEC011/SEC012 findings for Entra ID
client secrets, SAS signatures, fine-grained GitHub tokens, PEM private keys and names with
"credential" or "passphrase". The default parameters of SEC009, SEC011, SEC012 and SEC021
changed, so their resolved findings show as unverified once. With adotaint v0.5.0 facts PIP009
no longer reports variables the YAML defines at pipeline level. Write a new baseline with
`-BaselineOutPath` after reviewing.

**Upgrading from 0.9:** generate the facts with adotaint v0.3.0 or later (the template does,
pinned) to get per-pool AGT005 findings and Medium PIP009/PIP010 for input passed only as
program arguments; facts of older adotaint versions are read as before. Severities change,
fingerprints do not.

**Upgrading from 0.8:**

- *The CI template changed*: it checks this repository out to a fixed path (`self`) and can
  produce adotaint facts itself (`pipelineRepositories`). Copy the new
  `templates/azure-pipelines.yml` and carry over your variables, rather than editing the pin
  alone.
- *AGT005 reads the project's queue list* (`AgentQueues`) instead of queue permissions: a 403
  on a queue's pipeline permissions no longer makes it Partial.
- *A build definition whose process type is unknown counts as possibly YAML*: PIP010 and
  AGT005 are Partial for it without matching facts, never clean.

**Upgrading from 0.7:**

- *PIP010 and AGT005 are enabled and need adotaint facts*: without `-PipelineFactsPath`
  both are NotEvaluated, so a job that exited 0 now exits 2 (a new finding at or above
  `-FailOn` still exits 1 first). To cover them, run `adotaint scan --facts <repo>.facts.json`
  in each pipeline repository and pass the files to every audit, offline replays included.
  To audit organization settings only, add `'PIP010', 'AGT005'` to `Checks.Disabled`:
  prefer that to `-AllowIncompleteCoverage`, which waives exit 2 for every check. PIP009
  runs without facts (Medium; High when facts show the variable reaching a script).
- *SEC020 to SEC022 read audit streams and feeds*: without "View audit log" or, for a PAT,
  the Audit Log (Read) and Packaging (Read) scopes they are NotEvaluated and exit 2 as well.
  Grant the access, or disable the checks.
- *Saved contexts from 0.7 lack audit streams, feeds, `allowOverride` of pipeline variables
  and the repository, YAML path and default queue of build definitions*: collect a new
  context before replaying with `-ContextPath`.
- *New checks* (PIP009, PIP010, AGT005, SEC020 to SEC022): with a baseline, their findings
  are new and fail the gate once. Review them, then regenerate the baseline.

**Upgrading from 0.6:**

- *Ten new checks* (SEC015 to SEC019, PIP006 to PIP008, IAM009, AGT004): with a baseline,
  their findings are new and fail the gate once. Review them, then regenerate the baseline
  with `-BaselineOutPath`, or disable the checks you do not want under `Checks.Disabled`.
- *More data is read*: Git permissions (organization ACLs and principal names), branches,
  completed pull requests of the last 90 days, environment deployment records, pipeline
  permissions of environments and self-hosted queues. An identity that cannot read them
  leaves those checks Partial or NotEvaluated, with the API listed in the report.
- *Saved contexts from 0.6 lack these collections*: replaying one with `-ContextPath` leaves
  the new checks NotEvaluated, and `adoscope.ps1` exits 2 for incomplete coverage. Collect a
  new context, or pass `-AllowIncompleteCoverage` knowingly.
- *Secrets found by name only are High, not Critical* (SEC009, SEC011, SEC012,
  `nameOnlySeverity`): a gate on `-FailOn Critical` no longer fails on them. Set
  `nameOnlySeverity = 'Critical'` to keep the old behavior. Fingerprints are unchanged.

**Upgrading from 0.5 or earlier** (report schema 2):

- *Findings are split*: SEC005, SEC009, SEC011 and SEC012 report one finding per setting or
  variable, so counts go up. SEC005 also checks `enforceJobAuthScopeForReleases`: an
  unchanged organization can get a new SEC005 finding; review it before accepting it.
- *Every fingerprint changed* (project id instead of name, one per item). Old baselines and
  fingerprint suppressions keep working but accept a whole resource, and adoscope warns.
  In GitHub code scanning the alerts may be recreated once (fingerprint key `adoscope/v2`):
  after the first upload, review and close the old ones that remain open.
- *Migrate suppressions*: take the new fingerprints from a JSON report, keep only the
  items you accept, then regenerate the baseline:

```powershell
./adoscope.ps1 -Organization fabrikam -ConfigPath ./adoscope.config.psd1 -JsonPath ./report.json -FailOn None -AllowIncompleteCoverage
(Get-Content ./report.json -Raw | ConvertFrom-Json).Findings |
    Where-Object CheckId -eq 'SEC009' | Format-List CheckId, Project, Resource, Key, Fingerprint, Suppressed
# Replace each old Fingerprint entry in adoscope.config.psd1 with one entry per accepted item, then:
./adoscope.ps1 -Organization fabrikam -ConfigPath ./adoscope.config.psd1 -BaselineOutPath ./adoscope.baseline.json -FailOn None
```

IAM002 can now be *Partial*: a person in an administrator group without a license record or
access date cannot be assessed (typically someone who got access through a group and never
signed in). Remove them from the group, or accept the gap with `-AllowIncompleteCoverage`.

**Azure Pipelines:** [templates/azure-pipelines.yml](templates/azure-pipelines.yml) runs a
weekly audit with a workload identity federation service connection, fetches adoscope by
the commit SHA of a release, applies your config and baseline, and publishes JSON, SARIF
and HTML reports as a pipeline artifact. Copy the YAML into a private repository next to
`adoscope.config.psd1`. The runner scripts are taken from the pinned adoscope commit, so they
are reviewed and upgraded with the pin (release 0.17.0 or later; older pins stop with exit 3).
The runner audits with the service connection's Azure CLI session, renewed on expiry, and
ignores inherited `AZURE_DEVOPS_EXT_PAT` and `SYSTEM_ACCESSTOKEN`.
It creates a fresh job directory, checks both JSON schemas and basic SARIF/HTML completeness,
and signals publication only after validation. A valid report can still have exit 1 or 2.

**GitHub Actions**, with a read-only PAT stored as a secret (`-Quiet` keeps the console
report, with names anyone in the organization can choose, out of the log):

```yaml
- run: ./adoscope.ps1 -Organization fabrikam -SarifPath adoscope.sarif -Quiet
  shell: pwsh
  env:
    AZURE_DEVOPS_EXT_PAT: ${{ secrets.ADO_READ_PAT }}
```

### Operating it safely

- **Pin what runs.** Use a released version, not `main`; the template pins the commit SHA
  of a release (a tag can be moved, a SHA cannot). Change the pin through a reviewed pull
  request.
- **Review what changes the gate.** `adoscope.config.psd1`, the baseline and suppressions
  decide what fails the build: keep them in the repository, change them only through
  reviewed pull requests (for example with a CODEOWNERS entry), and never regenerate the
  baseline automatically, or new findings get accepted silently.
- **Treat outputs as confidential.** Reports, saved contexts and logs contain user names
  and e-mails, resource names and configuration details (never secret values). Keep them
  in private repositories or artifacts with restricted access and a retention limit
  (Azure Pipelines artifact retention, GitHub Actions `retention-days`).
- **Use a dedicated audit identity**, preferably with workload identity federation,
  rather than a person's account.

### Protected enterprise gate (Azure Pipelines, opt-in)

A weekly audit isn't a release gate. To gate a deployment, run the audit in a required
job before deployment, require success, and disallow bypasses and `continueOnError`.
Keep the YAML, runners, config, baseline and profile under mandatory independent review
on the protected branch. Pin the reviewed engine commit. Never run these steps on
untrusted PR code. Use an isolated agent and authorize only this pipeline for the
workload identity federation connection.

Set `enterprise` to `'true'` in the YAML and commit a reviewed `adoscope.enterprise.psd1`
in the audit repository root. Example with synthetic IDs:

```powershell
@{
    Organization = 'fabrikam'
    FailOn = 'High'                 # must match the run, never None
    MaxAgeMinutes = 60
    Checks = @{ SEC001 = 'High' }   # required IDs and exact rule severities
    ConfigSha256 = 'replace with the approved config SHA-256'
    Inventory = @{
        ActorId = '00000000-0000-0000-0000-000000000001'
        Projects = @('00000000-0000-0000-0000-000000000002')
        Resources = @(
            @{ Collection = 'ServiceConnections'; ProjectId = '00000000-0000-0000-0000-000000000002'; Id = '00000000-0000-0000-0000-000000000003' }
        )
    }
    Repositories = @{}             # or @{ app = 'Azure Repos repository GUID' }
    PublishReports = $false
}
```

- Approve the exact config bytes (including thresholds, exclusions, parameters and
  suppressions) with `(Get-FileHash ./adoscope.config.psd1).Hash`. Use consistent
  line endings on checkout. For an accepted baseline add `BaselineSha256` in the
  same way. Do not generate the profile in the audit job. The engine commit pins
  defaults. Configure or deliberately disable other checks: the required set must be
  nonempty, every required check must be `Evaluated` and **all** enabled checks must
  have full coverage, including when a finding already causes exit 1.
- `ActorId` is the Azure DevOps `authenticatedUser.id` from `_apis/connectionData`
  for the audit identity, not its Entra client ID. Obtain the expected project GUIDs
  and critical resources independently of the reader, and verify in a pilot with an
  authorized second identity. Projects must match exactly after filtering. Optional
  resource targets support `ServiceConnections`, `Environments`, `Repositories` and
  `BuildDefinitions`; enable checks collecting those sources. A match proves presence,
  not completeness of unnamed resources or effectiveness of a deployment policy.
- Only live runs are accepted. A checkout without registered YAML definitions (for example a
  template-only repository) writes no facts and is skipped. Each approved repository alias must be checked out by
  `pipelineRepositories` with the expected ID and supply fresh facts for the actual
  pipeline resource commit. Only approved facts are read. This attests the checkout,
  not which revision a future deployment will use. Protect template mappings separately.
  Missing, future or stale evidence, wrong identity, drift and incomplete coverage stop
  the job (exit 3); an otherwise valid blocking finding still exits 1.
- Enterprise publication is **off by default**. Before enabling `PublishReports`, restrict
  pipeline and artifact readers in Azure DevOps, set run retention (for example 30 days),
  check retention leases and verify download denial and expiry with a test run.
  These server-side settings cannot be enforced by the local runner. Only the job
  directory is published, including `evidence.json` with identity, input provenance and
  report hash. No context or raw facts are published. Use disposable agents even when
  publication is off: cancellation can interrupt local cleanup.

## Configuration

Optional `adoscope.config.psd1` (PowerShell data file: comments allowed, never executed):

```powershell
@{
    Organization = 'fabrikam'
    Projects     = @('payments', 'web')        # default: all projects
    ExpectedProjects = @('payments', 'web', 'ops')   # without Projects only: projects the token must see, else Partial
    Checks       = @{
        Disabled   = @('HYG002')
        Parameters = @{
            HYG001 = @{ days = 60 }
            # AGT001 is NotEvaluated until it knows which projects trust each other.
            AGT001 = @{ trustGroups = @{ production = @('payments'); sandbox = @('playground') } }
        }
        Severity   = @{ PIP003 = 'Medium' }
    }
    Suppressions = @(
        # Fingerprint from a JSON/SARIF report. Reason and Expires are mandatory.
        @{ Check = 'SEC001'; Fingerprint = '<sha256>'; Reason = 'Accepted until WIF migration (CHG-1234)'; Expires = '2026-12-31' }
    )
}
```

Mistakes are errors, raised before any API call: unknown keys, checks or parameters, and
invalid values (negative days, a project in two trust groups, a version that is not a
version). Expired suppressions stop applying and are reported; suppressions that no
longer match anything are reported too, so exceptions do not pile up.

## Development

```powershell
# Development needs PowerShell 7.4.6+ (PSScriptAnalyzer's minimum); the module itself runs on 7.2+.
Install-Module Pester -MinimumVersion 5.5 -MaximumVersion 5.99.99 -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser
./build.ps1                    # PSScriptAnalyzer + Pester with coverage floor, same as CI
./tools/Update-CheckDoc.ps1    # regenerate docs/checks.md and docs/sample-report.html (tests fail if stale)
./tools/Measure-AdoScope.ps1 -Organization <org>   # anonymous per-collection access and cost
./tools/Publish-AdoScope.ps1 -NoPublish           # qualify HEAD locally; no upload
./tools/Publish-AdoScope.ps1 -Repository <name>    # qualify and publish; CI uses a vX.Y.Z tag
```

- Architecture, data model and every design decision: [SPEC.md](SPEC.md). Release
  history: [CHANGELOG.md](CHANGELOG.md).
- A check is one file, `src/Checks/<Category>/<ID>.ps1`: metadata (severity, rationale,
  remediation, OWASP mapping, parameters) and a `Test` script block that reads the
  collected context. Checks never call the API.
- Tests run offline on synthetic fixtures (`tests/Fixtures`); CI runs them on Windows,
  Linux and macOS.
- Live testing: `lab/Initialize-AdoScopeLab.ps1 -Organization <org>` creates a
  disposable `adoscope-lab` project with resources the checks must and must not flag.
  It is the only script that writes to an organization; delete the project to clean up.
  `lab/Test-AdoScopeLab.ps1` (read-only) verifies that adoscope finds exactly the
  expected issues; the `lab` workflow can run it nightly once the `ADO_LAB_READ_PAT`
  secret and `ADO_LAB_ORGANIZATION` variable are set.

Package qualification (also in the test suite) requires Git ≥2.36 with the preceding
release tag and its history, and Microsoft.PowerShell.PSResourceGet ≥1.1. Use a full
clone with tags. Packaging reads a commit, **not uncommitted changes**. The release
workflow installs the candidate and a rebuild of the previous release in isolation,
checks the CLI offline and verifies version selection. It transfers the `.nupkg` and
`release.json` (commit and SHA-256) for revalidation before publishing the same bytes.
The hash is not a signature. To roll back, install the previous approved package from
your trusted repository and use `Import-Module adoscope -RequiredVersion <version>`
in a fresh session. For the YAML runner restore the matching reviewed commit and template.

## Limitations

- Azure DevOps Services only (not Azure DevOps Server).
- Configuration audit, not a penetration test; it does not scan repository content
  for secrets.
- 41 of 48 checks have been seen reporting on a live organization (SEC020 only with no
  audit stream: Azure DevOps refuses a stream to an unreachable destination); SEC004, SEC006 and
  IAM003 are covered by offline tests only (SEC006 needs a GitHub or Bitbucket pipeline:
  Azure Repos pipelines have no fork settings). PIP006, AGT004, PIP007 and IAM009 have only
  been tested offline.
- SEC016 also sees what a build service identity receives through a group (nested groups
  included) and names that group; a deny on the build service or on any group it is in, at
  the same scope, cancels it. A deny from a parent scope makes SEC016 Partial for that grant.
- IAM008 (token valid in all organizations) has nothing left to find in Azure DevOps
  Services after 2027-01-27, when Microsoft
  [stops supporting those tokens](https://devblogs.microsoft.com/devops/retirement-of-global-personal-access-tokens-in-azure-devops/).
- The minimum permissions per collection have not been verified with a non-administrator
  identity yet; the guidance above is conservative.

## License

[MIT](LICENSE)
