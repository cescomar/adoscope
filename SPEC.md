# adoscope — Build Specification for AI Coding Agents

You are helping build **adoscope**, a PowerShell module that audits an Azure DevOps
organization for security risks, governance issues, unused resources and drift
from standards. Read this whole file before writing code.

## 1. Goal and target

Given an Azure DevOps organization, collect its configuration through the REST API,
run a set of independent checks against it, and report findings with severity,
rationale and remediation.

**Target platform: Azure DevOps Services (cloud) only.** Azure DevOps Server is not
supported (different base URL/collections, auth, api-versions, licensing; no public
projects).

The tool must be useful to DevOps / platform engineers (hygiene, cost, standards)
and to security engineers (credentials, permissions, pipeline risks).

## 2. Non-negotiable constraints

1. **Read-only, GET-only.** Every HTTP call goes through `Invoke-AdoScopeRequest`, which
   rejects any method other than GET. No POST "query" endpoints are used either (check
   configurations are read with one GET per environment), so there is no allow-list.
   Adding a non-GET call requires asking first (§13).
2. **Host allow-list.** The client only sends credentials to: `dev.azure.com`,
   `vsaex.dev.azure.com`, `vssps.dev.azure.com`, `vsrm.dev.azure.com`, `extmgmt.dev.azure.com`,
   `auditservice.dev.azure.com` and `feeds.dev.azure.com`, over HTTPS only. Anything else is
   rejected. A legacy `https://<org>.visualstudio.com` URL is accepted as `-Organization`, but
   only its organization name is used. Entra ID tokens are obtained by Azure CLI or Az
   PowerShell, never by this client. Paging appends the continuation token to the original
   URI; server-provided links are not followed.
3. **No secrets in code, logs or output.** Tokens come from parameters, environment
   variables or an existing Azure session. Never print a token, even partially.
   Redact anything that looks like a credential in error messages. Text written to a
   console or CI log goes through `ConvertTo-AdoScopeLogText`: collected names are free
   text, and `##vso[` / `##[` / a leading `::` would run as CI agent commands; control
   characters other than line feed and tab (a lone carriage return starts a new line for
   some runners) become `?` first.
4. **No data leaves the machine.** No telemetry, no external calls except to the
   hosts above.
5. **PowerShell 7.2+**, cross-platform. No Windows-only APIs. Development (`build.ps1`)
   needs 7.4.6+, the minimum of PSScriptAnalyzer 1.25.
6. **No external dependencies** beyond `Pester` 5 and `PSScriptAnalyzer` (dev only).
   Ask before adding anything else.
7. **Checks never call the API directly.** They only read the pre-collected
   context object. This keeps checks fast, testable and offline.
8. **Never report "clean" on missing data.** A check whose required collection is
   missing, failed or forbidden is `NotEvaluated`, never "zero findings".

## 3. Architecture

```
Invoke-AdoScope
   ├── Resolve-AdoScopeAuth      → bearer token (Entra) or PAT header
   ├── Import-AdoScopeConfig     → loads adoscope.config.psd1, validates against the catalog
   ├── Get-AdoScopeContext       → collectors fetch data once, build context
   │      (or Import-AdoScopeContext → load a saved context JSON, offline)
   │      ├── Get-AdoProject
   │      ├── Get-AdoBuildDefinition  (includeLatestBuilds + includeAllProperties)
   │      ├── Get-AdoServiceConnection (+ pipeline permissions)
   │      ├── Get-AdoEnvironment (+ check configurations)
   │      ├── Get-AdoRepository (+ branch policies)
   │      ├── Get-AdoAgentPool (+ agents) / Get-AdoAgentQueue (per project)
   │      ├── Get-AdoBuildGeneralSetting (per project)
   │      └── Get-AdoUserEntitlement
   ├── Invoke-AdoScopeCheck      → runs loaded checks, records per-check status
   ├── suppressions applied inside Invoke-AdoScope (by Fingerprint)
   └── report writers            → Console | Json | Sarif | Html
```

Naming: approved verbs and **singular nouns** (PSScriptAnalyzer default rules).

`Invoke-AdoScope` never calls `exit`. CI exit codes come from the wrapper script
`adoscope.ps1` (phase 5), which calls the cmdlet and exits.

### Folder layout

```
src/
  Public/        Exported cmdlets only (file name = function name)
  Private/
    Api/         HTTP client, paging, retry, rate limiting
    Collectors/  One file per resource type
    Reports/     One writer per output format
    Core/        Context, config, check loader/runner, finding model
  Checks/<Category>/<ID>.ps1
tests/
  Unit/
  Fixtures/      Synthetic JSON contexts/API responses and test-only checks
docs/checks.md   Generated from check metadata
build.ps1        PSScriptAnalyzer + Pester; same locally and in CI
tools/Publish-AdoScope.ps1  Qualifies a committed package and rollback before publishing on vX.Y.Z tags
tools/Invoke-AdoScopePipeline.ps1  Azure CLI audit runner; optional protected profile and per-job evidence
adoscope.psd1
adoscope.psm1
```

## 4. Azure DevOps API notes

- Base URL: `https://dev.azure.com/{organization}`; user entitlements live on
  `https://vsaex.dev.azure.com/{organization}`.
- Use `api-version=7.1` unless an endpoint requires a preview version; centralize
  versions in one place. Known previews: pipeline permissions and check
  configurations (`7.1-preview.1`), user entitlements (`7.1-preview.3`),
  build general settings.
- Entra ID tokens are requested for the Azure DevOps resource
  `499b84ac-1321-427f-aa17-267ca6975798`. Sources, in order: `-AccessToken`,
  `az account get-access-token`, `Get-AzAccessToken` if Az is already loaded
  (Az ≥ 14 returns a SecureString). Neither Az nor the CLI is a dependency.
- PAT auth uses Basic auth with an empty username. `SYSTEM_ACCESSTOKEN` is
  accepted but sees a fraction of the org: warn about reduced coverage.
  Order: `-AccessToken`, `-Pat`, `AZURE_DEVOPS_EXT_PAT`, Azure CLI / Az session,
  `SYSTEM_ACCESSTOKEN`.
- Entra tokens from Azure CLI / Az expire (about 1 hour). On an authentication failure the
  client asks the **same** source (Azure CLI or Az PowerShell, never the other) for a new token
  once and retries; when that refresh fails it is not tried again for the rest of the run. A
  PAT is never renewed.
- **Observed:** an invalid PAT gets **HTTP 302 to an HTML sign-in page** (sometimes
  203), not 401. The client never follows redirects and maps 203/3xx/non-JSON 200
  to an authentication failure.
- Handle continuation tokens (`x-ms-continuationtoken` header or
  `continuationToken` in body) for every list endpoint.
- Rate limiting is TSTU-based: Azure DevOps often **delays** requests instead of
  returning 429. On 429, 500, 502, 503, 504 and on connection failures or timeouts (GET is
  idempotent): retry, waiting `Retry-After` (seconds or HTTP date) or exponential backoff with up to
  25% jitter, never less than `Retry-After` (max 5 attempts). Other 4xx and TLS/certificate
  failures are not retried. Ignore malformed hints (normal backoff on retryable errors).
  On 429 or 5xx, a delay over 300 seconds fails the request instead of retrying early.
  On **success**, keep the data and pause for the requested delay, limited to 300 seconds
  per response with a warning if the server requested longer.
- `-Strict` lists (inventories that prove absence) reject a page whose `count` differs from
  the number of items on it.
- A failing secondary call (permissions, checks) marks **only its item**:
  `Add-AdoScopeEnrichment` sets the key to `$null` and `_error`; the item is kept, its
  siblings are analyzed, and the collection becomes `Partial`. Checks must treat a
  `$null` enrichment with `_error` as unknown (PIP001/PIP002 skip it), never as "none".
- 401/403 on a collector → that collection is `Forbidden`, not empty.
- Projects are collected in parallel (`-ThrottleLimit`, default 4, 1 = sequential) with
  `ForEach-Object -Parallel`: one task per project runs all requested collectors; each
  runspace imports the module once and gets its own credential copy (SecureString is not
  thread-safe). Results are merged in project order, so output does not depend on timing.
  Measured on a 7-project org: 17.2 s sequential, 6.0 s with 4, 5.4 s with 8; findings
  and collections identical in every mode. Organization-wide collections stay sequential.
  Unit tests exercise the sequential path (Pester mocks do not reach other runspaces);
  the parallel path shares the same per-project function.
- **Cost model** (`tools/Measure-AdoScope.ps1` on the 7-project org, 145 requests in all):
  one request per project for each project collection, plus one per resource for
  secondary calls: service connection, variable group and secure file (pipeline
  permissions), environment (checks), repository (latest commit), release definition
  (full definition), licensed user (personal access tokens), administrator group
  (memberships). Per-resource calls dominate on large organizations: 300 projects with
  3,000 repositories, 1,000 service connections and 1,000 users would need roughly 10,000
  requests. *Estimate, not measured*: at the observed ~0.2 s per request that is about
  10–15 minutes with `-ThrottleLimit 4`, before any throttling. Throttling is honoured
  (`Retry-After`, 429/503 retries) and counted by the measure tool.
- **List reuse:** collections that list the same resources share one read of the list:
  ServiceConnections and ServiceConnectionUsage (endpoints), Environments,
  EnvironmentPermissions and EnvironmentDeployments, AgentQueues and QueuePermissions (per project), UserEntitlements and
  PersonalAccessTokens (organization). Those calls pass `-Cache`; `Get-AdoScopeContext`
  enables `$script:ResponseCache` per project and for the organization phase, then drops it.
  Only successful responses are kept, as status, content type, continuation token and body
  text (never the response object, which still references the request and its Authorization
  header); the body is parsed again on each hit: a collector that adds keys to its items never
  changes another collector's items. Each collector stays separate, so a 403 on one does not
  weaken the other's checks.
- **Check scaling** (synthetic context, every item copied 1×, 10×, 50×; 5,550 items at 50×):
  all checks together ran in 3.5 s at 50×, linear except SEC003, which compared every
  repository with every policy of the organization (2.8 s alone at 50×). It now indexes
  policy scopes by project and repository (0.5 s, same findings). The analysis phase is
  negligible next to collection.
- Avoid N+1 where an aggregate exists:
  - `build/definitions?includeLatestBuilds=true&includeAllProperties=true` gives
    `process.type` (1 = classic, 2 = YAML) and latest build in one paged call.
    **Observed:** without `includeAllProperties` the list omits `process` and `triggers`.
  - `build/builds?maxBuildsPerDefinition=50` per project, grouped locally, for failure rates.
  - Check configurations: one `GET .../checks/configurations?resourceType=environment`
    per environment (the POST query endpoint would break the GET-only rule).
- **Observed on a live org (phase 6):**
  - **Variable groups return non-secret values in clear text**; a real PAT stored as a
    plain variable was found this way. The collector keeps only `isSecret` and
    `_valueLooksLikeCredential`, never values.
  - **Build definitions carry the same risk**: with `includeAllProperties` they include
    pipeline variables (plain-text values) and classic task inputs such as inline scripts.
    Reproduced in the lab: a synthetic credential reached the saved context. The collector
    now keeps an allow-list of fields (id, name, path, project, process.type,
    process.yamlFilename, createdDate, queueStatus, repository.type, repository.id,
    default queue id/name and its pool id/name/isHosted, latestBuild dates/result, triggers type/forks) and
    summarizes variables with the shared `ConvertTo-AdoScopeVariableSummary`. A new check
    that needs another definition field must add it to the allow-list explicitly.
    SEC011 reports credentials in pipeline variables (variables written inside the YAML
    file are not read).
  - Check types: Approval `8c6f20a7-a545-4486-9777-f762fafe0d4d`, Required template
    `ExtendsCheck` `4020e66e-b0f3-47e1-bc88-48f3cc59b5f3` (created and read back in the lab).
  - `build/builds?maxBuildsPerDefinition=50&queryOrder=finishTimeDescending` works per
    project without a definition filter.
  - Microsoft-hosted pools (`isHosted`) list placeholder agents (offline, no
    `statusChangedOn`): agent checks skip them, and elastic (scale-set) pools.
  - Minimum reviewers policy type `fa4e907d-c16b-4a4c-9dfa-4906e5d171dd`; scope
    `repositoryId = null` means every repository **of the policy's project**.
- **Observed on a live org:**
  - `build/generalsettings` exists only per project (404 at org level) and returns
    **effective** values: org-level enforcement overrides project PATCHes.
  - Pipeline permissions: `allPipelines` is **absent** unless the resource is open to
    all pipelines; `authorizedBy` contains user name and email, so the collector keeps only
    `allPipelines.authorized`. A response that is not an object is an error (item `_error`),
    never "restricted".
  - Service connection secrets (`serviceprincipalkey`, `password`) are never returned;
    `authorization.parameters.authenticationType` is (`spnKey` | `spnCertificate`).
  - Dates arrive as UTC `DateTime` after `ConvertFrom-Json`.
  - Organizations can disable classic pipeline creation; the API then refuses it.
- Useful endpoints (verify each against the official REST API docs before use):
  - `_apis/projects`
  - `{project}/_apis/build/definitions`, `{project}/_apis/build/builds`
  - `{project}/_apis/build/generalsettings`
  - `{project}/_apis/serviceendpoint/endpoints`
  - `{project}/_apis/pipelines/pipelinePermissions/{resourceType}/{id}`
    (`endpoint`, `variablegroup`, `securefile`, `queue`, `environment`, `repository`)
  - `{project}/_apis/distributedtask/environments`
  - `{project}/_apis/pipelines/checks/configurations`
  - `{project}/_apis/git/repositories`, `{project}/_apis/policy/configurations`
  - `_apis/distributedtask/pools`, `_apis/distributedtask/pools/{id}/agents`
  - `{project}/_apis/distributedtask/queues`
  - `_apis/userentitlements` (on vsaex, `7.1-preview.3`; items in `members`,
    Basic license reported as `accountLicenseType = express` — observed)

If an endpoint behaves differently from these notes, trust the official docs,
update this file, and tell me.

## 5. Data model

### Context

Hashtables (not PSCustomObjects), identical for live and saved contexts. Under
`Set-StrictMode -Version Latest`, **dot access to a missing key throws**: read optional
fields with index syntax, `$item['key']`, `$item['a']?['b']`. Never use `?[`/`?.`
directly on a variable (`$x?['k']` parses as variable `x?`); use `${x}?['k']`.
Keys starting with `_` are added by collectors (`_project`, `_pipelinePermissions`,
`_checks`, `_error`). A collection that could not list the items of some projects at all
(the collector failed for that project, not one item's secondary call) has
`UnreadProjects` (names): a check that reports *absence* (SEC003: no policy) skips those
projects instead of reading "nothing listed" as "nothing there". Older contexts lack the key.
Configured `ExpectedProjects` (names or GUIDs; ignored when `-Project` or config `Projects` scopes the audit, whose names must already exist) that the
identity cannot see are listed with a warning: `Projects` becomes Partial with them in
`UnreadProjects`, and every project collection carries them as unread, so a project hidden
from the token is never reported clean.
`CollectedAt` is required; time-based checks measure from it, not from now.
`SchemaVersion` (integer) changes when the shape changes incompatibly; a context without it
is version 1, a newer one than this adoscope reads is rejected.

```powershell
@{
    SchemaVersion = 1
    Organization  = 'org'
    CollectedAt   = '2026-01-01T00:00:00Z'
    Collections  = @{
        Projects = @{ Status = 'Ok'; Items = @( @{ id = '...'; name = '...' } ); Error = $null }
    }
}
```

`Status`: `Ok | Partial | Failed | Forbidden`. An absent collection was not
collected. The context can be saved to / loaded from JSON (`-ContextPath`);
saved contexts contain real org data and are git-ignored.

### Finding

```powershell
[PSCustomObject]@{
    CheckId     = 'SEC001'
    Title       = '...'
    Category    = 'Security'
    Severity    = 'High'        # Critical | High | Medium | Low | Info; the check's, unless the check set a lower one for weaker evidence
    Project     = 'project-name' # $null for org-level findings
    Resource    = 'resource-name'
    ResourceId  = 'guid-or-id'
    Detail      = 'Human-readable specifics'
    Rationale   = 'Why this matters'
    Remediation = 'What to do'
    Key         = 'DbPassword'   # the item inside the resource (variable, setting); $null if the resource is the item
    ProjectId   = '<guid>'       # from the Projects collection; $null for organization findings or an unknown project
    Fingerprint = 'sha256(lower(json ["v2", CheckId, ProjectId, ResourceId, Key]))'   # report schema 2
    LegacyFingerprint = 'sha256(lower(CheckId|ProjectName|ResourceId))'               # report schema 1
    Suppressed  = $false
    InBaseline  = $false   # present in the -BaselinePath report or baseline file
    SuppressionReason = $null
}
```

Checks create findings with `New-AdoScopeFinding -Resource -ResourceId -Detail [-Project] [-Key]`;
the runner fills check metadata and both fingerprints. One finding is one thing to fix: a
resource with several (variables of a group, settings of a project) gets one finding per
item with `-Key`, so a new item is never hidden by an accepted one. The fingerprint uses the
project id (from the Projects collection), so renaming a project or resource keeps it (when the
project is in the collected Projects; otherwise its name is used); it is
the key for suppressions, baselines and SARIF `partialFingerprints` (`adoscope/v2`). A check
that cannot interpret part of its data emits `New-AdoScopeUnknown -Reason`: the check becomes
`Partial`, never clean.

### Check status

One per check in every report: `Evaluated | Partial | NotEvaluated | Error`, with
a message. `Error` = the check threw or emitted something that is not a finding;
other checks continue. `NotEvaluated` also covers a check that is not configured: a
parameter in its `RequiredParameters` is empty (AGT001 without `trustGroups`), so it could
not find anything. Disable the check instead of leaving it unconfigured. A check whose
`Optional` collection is not `Ok` (missing, Partial, Failed or Forbidden) still runs on what
it can prove without it and is `Partial`, naming the collection.
A collection that is `Ok` but empty is also a gap when it is never empty in a real
organization (`$script:NeverEmptyCollection`: projects, administrator groups, agent pools and
queues, pipeline settings, extensions, Git permissions, users), and so are administrator groups
without Project Collection Administrators: the identity cannot see the items. Personal access
tokens fail to collect when no user is returned.

### Check file

Each check is a hashtable returned by its file; file name = `Id`:

```powershell
@{
    Id          = 'HYG001'
    Title       = 'Pipeline not run recently'
    Category    = 'Hygiene'
    Severity    = 'Low'
    Rationale   = '...'
    Remediation = '...'
    Parameters  = @{ days = 90 }   # defaults, overridable via config
    RequiredParameters = @()       # optional: parameters that must be non-empty, else NotEvaluated
    Validate    = { param($Parameters) }   # optional: return error strings for bad values (meaning, coherence)
    Standards   = @('CICD-SEC-1')  # optional: OWASP Top 10 CI/CD ids, validated at load
    Requires    = @('BuildDefinitions')   # context collections needed; first the one listing what is reported
    Optional    = @('EnvironmentDeployments')   # optional: read when available, else Partial (not in Requires)
    Test = {
        param($Context, $Parameters)
        # emit zero or more findings via New-AdoScopeFinding
    }
}
```

Collectors only run if at least one enabled check `Requires` their collection or lists it
in `Optional`. Invalid or duplicate checks are terminating errors at load time.

## 6. Check catalog

**Source of truth: the check files and the generated [docs/checks.md](docs/checks.md)**
(rationale, remediation, data, parameters). Design decisions not visible there:

- SEC001 covers service connections only. Variable groups and secure files have their
  own checks (SEC008, SEC010) so a 403 on one resource type does not make the others
  NotEvaluated. Agent queues and environments are open to all pipelines by default, so
  only production ones are reported (PIP006, AGT004, same name patterns as PIP001), from
  their own collections (EnvironmentPermissions, QueuePermissions) so that a 403 on
  permissions does not make PIP001/PIP002/AGT001 Partial. Repositories are left out:
  SEC005 already requires `enforceReferencedRepoScopedToken` ("Protect access to
  repositories in YAML pipelines"), the setting that limits which repositories a job reaches.
- SEC001 names the other projects a connection is shared with (`sharedWith`, from
  `serviceEndpointProjectReferences` without the listing project). **Not yet observed live:**
  whether the list endpoint returns the references (the official schema has them).
- SEC009, SEC011 and SEC012 report a credential recognized by its name alone at
  `nameOnlySeverity` (default High), a value in a credential format at the check severity
  (Critical): `New-AdoScopeFinding -Severity` sets one finding below its check, never above
  it (a config that lowers the check lowers its weaker findings too). Value formats:
  Authorization headers, JWTs, Azure DevOps PATs, GitHub tokens (classic and fine-grained),
  AWS key ids, storage account keys, connection-string secrets, Entra ID client secrets, SAS
  signatures (with their `sv=` service version), Slack and npm tokens, Google API keys,
  `user:password@` in URLs (not macros or masks) and whole PEM private key blocks. Variable
  collection recognizes non-empty single- or double-quoted `Password`, `Pwd`, `AccountKey`,
  `SharedAccessKey` and `ClientSecret` values, including embedded semicolons and doubled
  quotes. Saved contexts keep only the indicator, so this needs a new collection.
  The fingerprint does not
  change, so suppressions and baselines keep matching. Console, CI gate and the SARIF result
  `level` use the finding severity. The HTML shows the lower severity on the row and filters
  rows by their own severity.
- SEC008 flags an open variable group only when it holds secrets (secret, Key Vault or
  credential-shaped value); an open group of plain settings is not a risk.
- SEC009 (Critical) was added after the live probe found a real plain-text PAT.
- SEC002/SEC007 split: one severity per rule.
- SEC003 does not accept self-approval (`creatorVoteCounts`) by default. A policy whose flags
  or settings are missing or malformed (also a missing `creatorVoteCounts`) is unknown, a
  deleted one is no protection, and a scope that matches the default branch only when case is
  ignored is unknown (the same tri-state scope logic as SEC017): the check is Partial, never
  covered. `requireVoteReset` and `blockLastPusher` (both on by default) add one finding each
  (Keys `vote-reset`, `last-pusher`) when no covering reviewer policy has `resetOnSourcePush`
  or `blockLastPusherVote` true; **observed live** 2026-12-13 as booleans on the reviewer
  policy. A fresh vote on the last iteration (`requireVoteOnLastIteration`) is not a reset.
  A missing or non-boolean field is unknown. No reviewer policy at all: only the base finding.
  A global scope must carry `repositoryId: null`; a missing key is unknown. A valid
  repository scope without a ref or match kind applies to all its branches.
- SEC017 evaluates only existing Git heads matching `branchPatterns` (default
  `refs/heads/release/*`) and, with `includeDefaultBranch` (default on), the repository's
  default branch for build validation only (its reviewers are SEC003's). A default branch
  missing or absent from the refs inventory by ordinal comparison (no Unicode normalization)
  is unknown, even when the inventory is empty but a default is declared. A repository
  with neither a default nor any heads is skipped. For both SEC003 and SEC017, an array
  instead of a scalar scope match kind or ref name is unknown. Reviewer and build requirements are
  independent: a passing
  reviewer policy cannot mask a missing build policy. Enable `requireVoteReset` to
  require review votes to reset on source changes. The evidence is configuration, not
  a successful run or an observation that a PR was or was not merged with a bypass.
  `BranchRefs` saves names of all visible heads, which may contain usernames or issue
  titles, but not commit contents or ref creator metadata. Protect exported contexts
  accordingly. Old contexts without this collection cannot evaluate the check. A complete
  inventory with no selected branch remains Evaluated with an explanatory message, not
  evidence that a protected branch exists. Partial inventories retain their coverage gaps.
  Both policies must be enabled and blocking. The build policy must reference a positive
  definition ID and queue automatically; SEC017 does not fetch or certify the definition.
  A policy with nonempty path filters does not by itself prove protection across the branch:
  unless another policy proves coverage, the result for that requirement is unknown.
  Missing `manualQueueOnly` or `creatorVoteCounts` is unknown, not an assumed server
  default. The review requirement tests minimum-reviewer count and the creator's vote,
  not last-pusher independence or a separate named-reviewers policy. Optional vote reset
  checks `resetOnSourcePush`, not a vote on the latest iteration. An Exact or Prefix
  scope matching only by case folding remains unknown unless another policy proves coverage.
  Policies are listed project-wide without a scope filter and matched locally. One paged
  refs query per non-disabled repository collects heads, never file contents or commit IDs.
- SEC006 honours project/org fork protection (`forkProtectionEnabled`,
  `buildsEnabledForForks`, `enforceNoAccessToSecretsFromForks`, `enforceJobAuthScopeForForks`).
  Fork builds without a required comment are a separate Medium finding (Key
  `fork-no-comment`): not reported when protection is on and the project requires a comment
  (`isCommentRequiredForPullRequest`, general settings), or when the trigger itself does
  (`isCommentRequiredForPullRequest` on the pull request trigger). Evaluate each enabled fork
  trigger separately. A known gap gives one finding per pipeline even if another trigger is
  protected or uncertain. Missing or non-boolean evidence needed for a decision is unknown.
  A missing or empty trigger list means no triggers; unreadable entries are retained as
  markers, not discarded or copied into the context. **Needs live verification:** central
  settings can only restrict a trigger, not relax its protections. A local denial of secrets
  or full tokens, or a local comment requirement, therefore suffices for that control even
  when project settings are missing.
- PIP002 detects the Required template check instead of parsing YAML `extends:`.
- SEC018 reports **use** of a bypass, where SEC015 reports the permission. `PullRequests`
  lists completed pull requests closed from the context's `CollectedAt` minus 90 days to the collector's start
  (`queryTimeRangeType=closed`, fixed `minTime` and `maxTime`, so completions during the run
  cannot shift pages), paged with `$skip` until an empty page; a pull request seen twice fails
  the project. **Observed** 2026-12-07 on the lab (three pull requests completed through the
  REST API into a branch with blocking build validation, list and by id agree): the list
  returns `completionOptions` for completed pull requests; a normal completion has no
  `bypassPolicy`; a bypass without reason keeps `bypassPolicy: true`; a bypass with a reason
  kept `bypassReason` and **no** `bypassPolicy`. So a bypass is `bypassPolicy` true or a
  non-blank `bypassReason`, and options with neither mean no bypass. A pull request listed
  without `completionOptions` is read by id; still none, or values of another type, are
  unknown (Partial), never "no bypass". Only Booleans are kept (`bypassPolicy`,
  `hasBypassReason`); a failed read keeps a fixed message with the HTTP status, never server
  text. The window ends at the context's `CollectedAt`. Kept: id, repository, target ref,
  close date and the two Booleans. Which policy was bypassed and who completed the pull
  request are not read; the flag shows the policies did not gate the merge, not that nobody
  reviewed it (the blocking build policy of the bypassed pull requests read `approved` in
  policy evaluations, so evaluations are no evidence either way). Cost: list pages of 500
  (requested `$top`) per project, plus one final empty page; the lab's three pull requests fit
  one page, so the server's actual `$top` maximum is **not yet observed**.
- PIP008 audits the **configuration** of gates on environments and self-hosted project
  queues, separately from the PIP001/PIP002 presence checks and PIP006/AGT004 access
  checks. The production profile requires independent approval. Named profiles can also
  require branch control and a configured template. Project-qualified resource IDs
  override production-name inference. Unknown settings affect coverage; only confirmed
  gaps produce findings. The `GateProfiles` inventory stores normalized gate evidence,
  not approver identities or instructions. It contains no deployment history.
  Since 0.13.0 service connections are audited too, but **only when declared by ID** in
  `resourceProfiles` (`<project GUID>/endpoint/<service connection GUID>`): a name proves
  nothing, and a run that used a connection and deployed to production does not prove the
  connection was used by the deployment. Only declared connections are read (one checks
  request each, `resourceType=endpoint`), so a context saved under another configuration
  makes a newly declared connection unknown, never clean. **Observed live** 2026-12-13 on
  the lab (`lab-generic-deploy`, an Approval seeded by `Initialize-AdoScopeLab.ps1`):
  the configurations API returns it with `resource.type = endpoint` and the connection GUID
  as `resource.id`, settings as on environments (`requesterCannotBeApprover` omitted when false).
  **Not yet observed:** whether the checks of a connection shared into another project are
  returned under that project; declare the owning project's GUID.
  A missing explicit target is unknown even for an invisible project. Only an explicit
  project filter (`-Project` or configuration `Projects`) excludes unselected projects.
  Filtered collections record `Collections.Projects.Filtered = true`; older contexts without
  that boolean are treated as unfiltered. Exclusions and owner labels are not requirements.
- AGT001 needs `trustGroups` in the config; without them it is NotEvaluated. Empty pools
  (`pool.size = 0`) are skipped: the built-in `Default` pool is shared by every project but
  usually has no agents (false positive found live). As in AGT004, `elasticPool` is an
  exception: it can start agents on demand at size zero. Sharing is reported, not proof
  that an agent was reused between jobs.
- **Live verification by lowered thresholds** (no change to the organization): with a
  temporary config (`days = 0`, `maxMembers = 0`, `maxFailureRate = 0`, trust groups), AGT001,
  HYG002, CST001, REL001, IAM001, IAM002 and IAM004 fired on real data with correct details.
  This proves they read the real API shapes; the thresholds themselves are covered by
  fixtures. (Config validation now rejects 0; repeat it with 1 and a tiny rate.)
- **Live verification with temporary organization changes** (authorized by the owner; state
  snapshotted before and compared identical after): SEC013 (installed `cschleiden.prtemplates`,
  reported with `vso.code_write`, uninstalled); AGT003 (agent 5.282.0 registered in a dedicated
  pool scoped to the lab, started, stopped, reported offline, removed). SEC004 could not be
  exercised: the organization policy forbids public projects and has no public API.
  Organization pipeline settings have no public API either ("use the UI", Microsoft Learn): the
  owner disabled classic creation and job scope enforcement in the UI, the lab gained a classic
  build (`lab-classic`) and a classic release (`lab-release`: Production with automatic approval,
  prod-eu where the creator may approve, a plain-text credential), PIP003, PIP004, PIP005,
  SEC012 and SEC005 all reported live, then the owner re-enabled the settings and the snapshot
  compared identical. Existing classic definitions survive the re-enabled ban, so PIP003,
  PIP004, PIP005 and SEC012 are now in the nightly lab check; SEC005 stays a one-off test.
- **SEC006 cannot be exercised in the lab** (observed 2026-11-29): the build definitions API
  rejects a pull request trigger on an Azure Repos definition ("The trigger type PullRequest
  is not valid for the TfsGit repository type"), so fork settings only exist on GitHub or
  Bitbucket definitions; a PATCH of the project fork settings is silently ignored when the
  organization enforces fork protection (effective values unchanged). A live test needs a
  GitHub repository and service connection. Live data still confirmed the settings shape:
  `forkProtectionEnabled = true`, `buildsEnabledForForks = false` (fork builds disabled).
- Time-based checks measure from `CollectedAt`; text in details is culture-independent.
  Checks run under the invariant culture (restored afterwards): name patterns such as
  `*live*` match `LIVE` under every system culture (under tr-TR, case-insensitive matching
  with the current culture does not).
- A collection item without the data a check needs is unknown, not compliant: SEC005 with a
  missing or non-boolean setting, SEC001/SEC008/SEC010 without the pipeline permission
  summary (an absent `allPipelines` inside it is the normal "restricted"), PIP005 without a
  boolean `releaseCreatorCanBeApprover` on a stage with manual approvals.

Identity checks (IAM001–IAM005) read the `AdminGroups` collection: Project Collection
Administrators and every project's Project Administrators, from the Graph API on
`vssps.dev.azure.com`, with nested groups expanded breadth-first (each group once, so
cycles terminate). **Observed:** Graph lists built-in service identities as users
(`origin = vsts`, domains `Build` / `AgentPool`; 137 of 138 "users" in a 7-project org);
they are dropped, otherwise every organization would show a hundred administrators.
Entitlement `user.descriptor` equals the Graph descriptor (verified), which joins "is an
administrator" with "last access" for IAM002. Service principals (`aadsp.`) in admin groups
are out of IAM002's scope (no sign-in record); a person without a license record or access
date makes IAM002 Partial, never clean. IAM005 relies on `origin = msa` (personal
Microsoft account), which only exists in organizations not backed by Entra ID.
An inventory with no administrator group at all makes the dependent checks Partial: every
organization has Project Collection Administrators, so zero groups means missing data, not
zero administrators. A user member (`aad.`/`msa.`) whose profile was not resolved (no
`metaType` for IAM003, no `origin` for IAM005), for example one added during the audit,
makes that check Partial instead of counting as compliant.
Since 0.12.0 the dropped service identities are kept apart (`serviceMembers`: descriptor,
name, `via`) and named through the identities API (`_apis/identities?subjectDescriptors=`,
20 per request, matched by `subjectDescriptor`, never by position). IAM010 (High,
CICD-SEC-2/5) reports a build service identity (`* Build Service (*)`) in an administrator
group: every pipeline running as it is an administrator. An unnamed service identity is
unknown. Entra ID groups (`aadgp.`) are counted (`entraGroups`) and noted by IAM001, IAM002
and IAM004: only their members who signed in to Azure DevOps are visible.

Classic release checks (PIP004, PIP005, SEC012) read `ReleaseDefinitions` from
`vsrm.dev.azure.com`: the list endpoint, then one GET per definition (the list omits stage
approvals and variables). Kept per stage: approvals (`isAutomated` only, no approver
identities), `releaseCreatorCanBeApprover`, `skipIfPreviousApproved` (from
`approvalOptions.autoTriggeredAndPreviousEnvironmentApprovedCanBeSkipped`), gate count,
variables without values. PIP005 reports the two independently (Key null for the creator,
`skip-if-previous-approved` for the skip); a missing boolean is unknown.
**Verified live** (see the lab notes above): the item shape of the official schema
(Definitions - Get, 7.1) matched a real classic release. PIP004/PIP005 skip
definitions that could not be read (unknown, not unprotected).

SEC013 reads `Extensions` from `extmgmt.dev.azure.com` (installed extensions, added to the
host allow-list with the owner's approval). **Observed:** built-in Microsoft extensions carry
`flags = 'builtIn, trusted'` and no scopes; the test organization has only those (30). The
check also ran live with a third-party extension installed (see above). `vso.extension.*`
scopes (e.g. `vso.extension.data_write`, seen on marketplace extensions) only reach the
extension's own data store and are ignored.

SEC024 (Medium, CICD-SEC-8) reports an enabled, non-built-in extension that is not from
`trustedPublishers` and contributes a pipeline decorator (`contributionTypes` contains
`ms.azure-pipelines.pipeline-decorator`): a decorator injects steps into every pipeline of
the organization. The collector keeps contribution types only (observed live in the
installed extensions list), never contribution properties. Missing types are unknown.

SEC023 (Low, CICD-SEC-6) reports a non-azurerm service connection whose authorization
scheme is in `credentialSchemes` (default `UsernamePassword`, `Token`,
`PersonalAccessToken`, `Certificate`, `ServicePrincipal`, `None`): a stored long-lived
secret. azurerm connections are SEC002/SEC007's. Shared connections are reported once; a
missing scheme is unknown. The last two entries are conditional, never general matches:
`ServicePrincipal` only matches `dockerregistry` with `authenticationType = spnKey` (ACR
with a service principal key; workload identity federation and managed identity stay
clean); `None` only matches `externalnugetfeed` with a `nugetkey` parameter (API key). The
collector keeps only that parameter's presence (`authorization.hasNuGetKeyParameter`),
never its value; a NuGet feed with scheme None and no key is anonymous and clean. A missing
discriminator (no `authenticationType`, no parameters, older contexts) is unknown. An
azurerm connection without a scheme makes SEC002, SEC007 and SEC023 Partial: none of them
can classify it.

AGT006 (Low) reports a self-hosted agent pool with `autoProvision` (new projects get a queue
for it automatically); deployment pools are skipped. AGT007 (Low) reports a self-hosted,
non-elastic pool with `autoUpdate` off (agents keep old, possibly vulnerable versions).
Both read `AgentPools`; a non-boolean field is unknown. Observed live: both are booleans.

SEC020 (audit events not streamed out of Azure DevOps, CICD-SEC-10) reads `AuditStreams` from
`auditservice.dev.azure.com` (Streams - Query All Streams, `7.1-preview.1`, one request; host
added to the allow-list with the owner's approval). Kept per stream: id, `consumerType`,
status and status reason; never `consumerInputs` (destination URL, token, connection string)
or `displayName` (the destination). The status is documented as a name and shown as a number
in the official sample; numbers 0-5 are read as `unknown, enabled, disabledByUser,
disabledBySystem, deleted, backfilling`. Enabled or backfilling streams deliver; deleted ones
are ignored; each stream disabled by a user or by the system is a finding; with no delivering
stream the organization gets one finding (`Audit streams`), or one per `requiredConsumerTypes`
entry without a delivering stream of that type. A stream whose status is `unknown` (new) or
not recognized makes the check Partial and never counts as missing. **Observed live**
2026-12-07 on the lab organization: auditing on, the list answers `{"count":0,"value":[]}`.
Creating a stream (POST, done by hand, not by adoscope) is refused with HTTP 400
`StreamTestFailedException` when Azure DevOps cannot reach the destination, so the lab has
no stream and the "stream present" cases are covered by offline tests only. Not verified:
the answer when auditing is off (any HTTP error leaves the check NotEvaluated, never clean),
and whether the SIEM actually receives and keeps the events. The audit log itself is not
read.

SEC021 (public feed upstream outside `allowedUpstreams`, CICD-SEC-3) reads `Feeds`, and SEC022
(broad group as Feed Publisher or Owner of a feed, or a build identity as Owner) reads
`FeedPermissions`, both from `feeds.dev.azure.com` (host added to the allow-list with the
owner's approval): the organization list `_apis/packaging/feeds` (read once, shared), then for
`FeedPermissions` one `permissions?includeIds=true` per feed, under `{project}/` for project
feeds. A collection of its own, like EnvironmentPermissions: an unreadable permission list
leaves SEC021 complete. Kept per feed: id, name, `isEnabled`, `upstreamEnabled`, upstream
sources (name, protocol, location, `upstreamSourceType`, status), the project, and per
permission the role, `displayName` and `isInheritedRole`; never packages. **Observed live**
2026-12-07 on the lab (api-version 7.1): feeds carry `isEnabled`; the organization list includes
project feeds (with `project`) a few seconds after creation, and their permissions answer 404
on the organization route; a new grant appears in the permission list after a few seconds;
`displayName` is only returned with `includeIds=true`; roles are `administrator` (Owner),
`contributor` (Feed Publisher), `collaborator`, `reader`, `none`; the yarn mirror is accepted
as a `public` upstream, with status `ok`. The organization's default feed gives Project
Collection Valid Users `reader` and the collection build service `collaborator` (not
reported). SEC021 skips internal upstreams (other feeds), upstreams with status `disabled`,
feeds with upstreams off and disabled feeds; an upstream with another type or no location
makes it Partial. SEC022 counts inherited roles; a publisher or owner without a name makes it
Partial; a feed whose permissions could not be read marks `FeedPermissions` Partial. Feeds of
projects outside the scope are ignored (their permissions are still read: with `-Project`, a
403 there makes SEC022 Partial). Not read: feed views and their permissions, the packages, and
upstream behavior settings (which versions a public upstream may shadow).

PAT checks (IAM006 full access, IAM007 lifetime above `maxDays`, IAM008 valid in all
organizations) read `PersonalAccessTokens`: the Token Admin API on `vssps`, one call per
licensed user, metadata only (name, scope, validity, target organizations). **Observed:**
the API returns `token`/`alternateToken` empty and full-access tokens as `scope = app_token`;
the collector keeps an allow-list regardless. `allOrganizations` = no target accounts:
**observed** 2026-11-29, a token created for "All accessible organizations" returns
`targetAccounts = null`, single-organization tokens return `[<organization id>]`; IAM007
and IAM008 reported live on test tokens (revoked afterwards). Microsoft retires these
global tokens in Azure DevOps Services on 2027-01-27 (postponed from 2026-12-01); IAM008
then only matters for Azure DevOps Server, which adoscope does not support. Needs Project
Collection Administrator; a user whose tokens cannot be read makes the collection Partial,
and if no user's tokens can be read it is Forbidden (or Failed), not Partial.

SEC014 (service connection not used for `days`) reads `ServiceConnectionUsage`: the endpoint
list, then the execution history of each connection with `top=50` (Executionhistory - List,
7.1). A separate collection, like `RepositoryActivity`: it costs one call per connection, a
403 on history does not weaken SEC001/SEC002/SEC007, and a context saved before it existed
leaves SEC014 NotEvaluated instead of clean. Kept: time of the latest record (`finishTime`,
else `startTime`), pipeline name and plan type; no record = `time = null`, reported as "No
recorded use" (covers connections created recently: the endpoint has no documented creation
date). An unreadable history marks only that connection (`_error`, collection Partial).
Client secret age is not checked: it lives in Entra ID (`graph.microsoft.com`), outside the
host allow-list; SEC002 recommends removing the secret instead. **Observed** 2026-11-30 on
the lab: the history is newest first (two runs of `lab-usage`, the later record first, `top=1`
returns it), a new record appears within a minute of the run, a connection never used returns
an empty list (200, not 404). `lab-generic-used` is called by `lab-usage`, an agentless job
(`pool: server`, `InvokeRESTAPI@1`, no agent or parallel job needed); the lab config sets
`days = 3650` so the nightly check covers both "used" and "no record" without drifting.
**Not yet observed:** whether history is per project for a shared connection, and how long
Azure DevOps keeps it.

SEC019 (service connection open to all pipelines used by a run with a production deployment
record) links three collections: `ServiceConnections` (open to all pipelines in project P),
`ServiceConnectionUsage` (`_runs`: plan type, owner id, pipeline and time of the 50 latest
history records; `_runsTruncated` when 50 came back or the page carries a continuation token,
even a short one) and the new `EnvironmentDeployments`
(`_deployments`: the same fields plus stage and result from
`{project}/_apis/distributedtask/environments/{id}/environmentdeploymentrecords?top=50`, one
call per environment; `_deploymentsTruncated`). Neither who ran it nor the run number is kept:
a run number may contain the requester (`$(Build.RequestedFor)`); the finding names the run by
its id. A path is reported when a use and a deployment record (not `skipped`) on a production
environment of P, both in the last `days` (default 30, from collection time), have the same
plan type and owner id: the same run. Production: the name matches `productionPatterns` (as
PIP001), or `productionEnvironments` lists `<project GUID>/environment/<id>`; the detail says
which, and the deployment result. Environments are project-scoped, so the deploying run
belongs to P, where the connection must be open. One finding per connection and environment,
Key the environment id, detail with the latest such run. Not proven: that the deploying stage
or job used the connection (history `ownerDetails` was `__default #1` on both a stageless job
and a deployment job, so its meaning is not established), and what the credential may do in
the target (not read: ARM is outside the host allow-list). Only the same run counts: the same
pipeline in different runs, or the same names, are not links. Only `planType: Build` (YAML)
has been observed; environments receive no classic release deployments. Partial, never
clean: history or production deployment records unreadable or absent (context saved before);
a list cut (50 records or a continuation token) whose oldest record is inside the window
(records in the window were not read; lower `days` for busy targets; what was read still
links and is reported); an in-window record without plan type or owner id, or any record
without a readable time (skipped deployments aside); a
declared production environment missing from the inventory. As in PIP008, an invisible
project does not excuse a missing target: only an explicit project filter
(`Collections.Projects.Filtered = true`) excludes unselected projects. This applies to
SEC019, PIP009 and PIP010, including older contexts without the flag (unfiltered).
Name matching sees only the environments listed. A list without `value`, or a latest use without a time, is an
error, not "no runs" (SEC014 then does not report "No recorded use"). **Observed live**
2026-12-07 on the lab: a deployment job may run agentless (`pool: server`); the execution
history and the deployment records give the same owner id (the build id) and `planType:
Build` for the same run; both lists are newest first; the history record appeared about a
minute after the run, the deployment record at once.

PIP009 (variable settable at queue time on a pipeline that deploys to production) reads
`BuildDefinitions` and, optionally, `EnvironmentDeployments` (unreadable: the pipelines in
`criticalPipelines` are still checked and the check is Partial). The variable summary keeps `allowOverride`
("Let users override this value when running this pipeline"): observed live 2026-12-07 as
`allowOverride: true` on the definition variable, and absent, not `false`, when off; only a
strict boolean `true` counts. A pipeline deploys to production when a deployment record (not
`skipped`) of a production environment (names as PIP001, or `productionEnvironments`) in the
last `days` (default 30, from collection time) carries its definition id (`definitionId`,
kept from the record's `definition.id`, the build definition of the YAML pipeline: observed
live); `criticalPipelines` adds others as `<project GUID>/definition/<id>`. For both PIP009
and PIP010, a production pipeline identified either way but absent from the audited
definitions makes coverage Partial, without a finding for the missing definition. One finding per
settable variable, Key the variable name, ResourceId the definition id. Not read: the
pipeline YAML itself (runtime parameters), release definitions (their "settable at release
time" variables). PIP009's severity is High; a finding is High only when
the definition's adotaint facts (below) list the variable in `variablesInSinks` (names
compared case-insensitively, as Azure DevOps variable names; positive evidence holds
whatever the facts' coverage), otherwise `unconfirmedSeverity` (default Medium), so without
facts every finding is Medium. Severity is not part of the fingerprint. When the project
does not limit queue-time variables (`enforceSettableVar` false in `BuildGeneralSettings`,
optional), any name can be set at queue time: each name of the facts'
`undefinedVariablesInCodeSinks` (adotaint v0.6.0+) is reported High with Key the name,
except names already reported and predefined prefixes (`Build.`, `System.`, `Agent.`,
`Pipeline.`, `Environment.`, `Resources.`, `Release.`, `Common.`). Partial, never clean:
the setting missing or unreadable; a production pipeline in such a project without matching
v0.6.0+ facts, with coverage other than `Evaluated`, or with an incomplete
`undefinedVariablesInCodeSinks` list. A false `undefinedVariablesInCodeSinksComplete`
means an open scope may have hidden a name even on an Evaluated scan. Without this flag,
only an Evaluated pipeline with the undefined list and an explicit `variablesInCodeSinks`
list that is empty or contains only the predefined prefixes above proves completeness.
Those prefixes are also ignored by the producer when setting the flag.
Keep positive findings in every case;
unseen baseline findings are Unverified on Partial coverage. Also Partial:
production deployment records unreadable; a list cut at 50 records (or with a continuation
token) whose oldest record is inside the window, as in SEC019, while what was read is still
reported; an in-window record without a readable time, a definition id (contexts from
0.7.0) or `planType: Build`; a variable of a critical pipeline without `allowOverride`
(context collected before); or a declared pipeline or environment missing from the
inventory, including in an invisible project unless explicitly filtered out (as in SEC019).

**Pipeline facts (adotaint).** `-PipelineFactsPath <file[]>` reads facts files written by
adotaint (`adotaint scan --facts`; contract: adotaint SPEC.md section 9 and
`docs/schema/facts.schema.json`) into the `PipelineFacts` collection, one item per file.
Files are read at each run, live or offline, and never saved into a context: they describe
a repository revision, not the organization at `CollectedAt`; a `PipelineFacts` collection in
a context file is dropped before the context is validated. Facts are parsed with
System.Text.Json, not ConvertFrom-Json (which turns ISO-looking strings into dates and
unwraps a one-element root array on PowerShell 7.2 to 7.4): every JSON kind is kept as
written. Validation stops the run (file name made safe for CI logs, no file content in the
message): a root that is not an object or a property repeated in one object; not string
`tool: adotaint` and string `kind: PipelineFacts`; not integer `schemaVersion: 1`; no string
`version`; no `generatedAt` string that is an ISO 8601 date and time with seconds and an
offset (read with the invariant culture, kept as UTC); any of `repository.provider`,
`projectId`, `repositoryId`, `revision` missing or not a string or null; per pipeline, a
missing `entryPoint` (or one repeated), `coverage.status`, `persistCredentials` (present,
boolean or null), `variablesInSinks` (a list whose every element is a string),
`untrustedSinkFindings` (present, integer >= 0 or null) or `pools` (`kind`
Hosted/Named/Default/Agentless/Unknown, `name` present, string or null). The fields added by
adotaint v0.3.0 within schema 1 are optional and checked when present: `variablesInCodeSinks`
(a list of strings), `untrustedCodeSinkFindings` (an integer from 0 to `untrustedSinkFindings`,
null exactly when that is null) and each pool's `persistCredentials` (true, false or null);
adotaint v0.5.0 adds `yamlVariables` and v0.6.0 adds `undefinedVariablesInCodeSinks` (lists
of strings). The optional `undefinedVariablesInCodeSinksComplete` must be a boolean,
requires the latter list, and can be true only when `coverage.status` is `Evaluated`.
Fields adoscope does not read are not validated. Two files with the same `repositoryId` (case-insensitive) stop
the run: which one describes the code that runs cannot be told. A file without
`repositoryId` matches nothing (warning). A YAML build definition (`process.type` 2) matches
a facts pipeline when its `repository.id` equals `repositoryId` (case-insensitive) and its
`process.yamlFilename`, with `\` as `/` and then one leading `/` removed, equals `entryPoint`
(ordinal, case-sensitive); `Get-AdoScopePipelineFact` does the matching for every check.
PIP009 notes how many YAML definitions had no facts and applies the coverage rules above.
Classic definitions still receive UI variable checks. With unrestricted queue-time variables
their script coverage is unknown: review the tasks manually rather than supplying YAML facts.

With `pipelineRepositories`, the Linux pipeline template uses the audit service connection
to page through build definitions in **every visible project**, independent of the audit's
project filter. It selects `process.type = 2` by checkout repository ID and supplies a
nonempty UTF-8 JSON array to `adotaint scan --entry-points` per checkout. A registered file
also used as a template remains an independent entry point. Identical paths are deduplicated
ordinally; the checkout ref alone is scanned, even when definitions use other branches or
forks. Inventory errors, including access denial, missing process metadata and unsafe paths,
stop the run (exit 3). Malformed fields of a definition whose repository ID names another
repository are ignored: it cannot change the inventory. Visibility is not proof of
organization-wide access.
A missing file at this ref is logged as a warning and omitted. No available paths means
no scan and no facts for that repository; never fall back to automatic discovery.
Without any facts PIP010 and AGT005 are NotEvaluated. PIP009 still evaluates UI settings
without facts; for unrestricted production pipelines missing facts make it Partial.

The Linux pipeline template validates each consumer's `templateRepositories` alias-to-checkout
object before scanning. A missing consumer means no mapping; invalid JSON, a malformed map
or names outside `[A-Za-z0-9_-]+` stop the job with exit 3.
PIP010 and AGT005 are Partial when an applicable YAML definition has none
(`N of M ... YAML pipeline definition(s) have no matching adotaint facts`): a finding that
disappears because its facts no longer match is then never counted as resolved by a baseline.
The report's `YamlDefinitions` and `YamlDefinitionsWithoutFacts` are null (unknown) unless
`BuildDefinitions` is `Ok`.

PIP010 (untrusted input reaches scripts of a pipeline that deploys to production) reads
`BuildDefinitions`, `PipelineFacts` and, optionally, `EnvironmentDeployments`; production
pipelines and parameters as PIP009 (`Get-AdoScopeProductionPipeline`, shared). One finding
per matched production pipeline with `untrustedSinkFindings` > 0 (adotaint counts
unsuppressed YML001 findings: one suppressed there is not seen, by design): High when
`untrustedCodeSinkFindings` (absent in older facts: the total) is > 0, else Medium (only
arguments passed to a program without a shell). PIP009 likewise raises a variable to High only
when it is in `variablesInCodeSinks` (absent: `variablesInSinks`); one only in arguments stays at
`unconfirmedSeverity`, with the evidence in its detail. PIP009 does not report a variable named
in the matched pipeline's `yamlVariables` (adotaint v0.5.0+: defined at pipeline level in the
YAML outside conditional branches, so a queue-time value cannot override it); older facts
without the list change nothing. PIP009 also excludes a UI variable explicitly listed in
`yamlBoundVariablesInCodeSinks`: every direct or transitive use in **any** sink, including
program arguments passed without a shell, sees an unconditional YAML definition at pipeline,
stage or job scope. A binding in a script's job does not cover an unbound argv use in another
job. This optional schema 1 string array requires `Evaluated` coverage. It must be a subset
of `variablesInCodeSinks` and disjoint from `undefinedVariablesInCodeSinks`; conflicting facts
are rejected. Names compare ordinally, ignoring case. Absence of
the field (including v0.8.0) or of a name supplies no new evidence. Partial:
`untrustedSinkFindings` null (YML001 disabled in that adotaint run), or no code-sink finding with coverage not
`Evaluated`; a production YAML definition (or one of unknown process type) without matching facts; deployment records
unreadable (critical pipelines still checked); plus PIP009's production unknowns.

AGT005 (pipeline that persists checkout credentials runs jobs on a self-hosted agent) reads
`BuildDefinitions`, `PipelineFacts` and, optionally, `AgentQueues` (the project's queue list,
hosted queues included; never queue permissions, so a 403 on a queue's permissions is no gap).
When every pool of the facts carries `persistCredentials` (adotaint v0.3.0+), a pool counts
only if a job running on it persists credentials (true; null on a pool that may be self-hosted
is Partial; false is skipped), and the finding says so. Older facts are pipeline-wide, so a
finding is a potential exposure: some checkout persists credentials and some job runs on the
self-hosted pool, not proof that they are the same job (Medium, worded so). Self-hosted needs a strict `isHosted: false`: a `Named` pool whose name equals
(case-insensitive) a queue or pool name of the definition's project in AgentQueues,
every such match `isHosted: false`; a `Default` pool (a job without `pool:`) whose definition
default queue is shown not hosted by the AgentQueues entry with its id or by
`queue.pool.isHosted` (either; both must agree). `isHosted` absent or null is unknown, not
self-hosted, and disagreeing evidence is unknown; true is fine. `Hosted` and `Agentless`
(`pool: server`) pools are fine. One finding per pool, Key the pool name (for `Default`, the
queue's pool name, else the queue name). Partial: with `persistCredentials: true`, a pool of
kind `Unknown` (an expression, or a deployment job without pool that may target VM
resources), a name not resolved, a `Default` pool whose queue is unknown, an empty pool list
(unexpected: every job yields an entry), or coverage not `Evaluated` (findings are kept: the
list may miss pools); `persistCredentials` null with any non-hosted, unresolved or missing
pool or coverage not `Evaluated`; a YAML definition (or one of unknown process type: absent
data is never read as classic) without matching facts; AgentQueues
unreadable (a default queue the definition describes is still resolved).
Without `-PipelineFactsPath` both are NotEvaluated ("PipelineFacts (no -PipelineFactsPath
given)").

PIP007 reads effective project `BuildGeneralSettings`. Its findings concern permission to
create a classic build or release definition, not the presence of a definition or its use.
IAM009 reads `PersonalAccessTokens` metadata at the collection timestamp, matches individual
scopes against the configured profile, and leaves full-access tokens to IAM006. A scope is
evidence of an authorization, not evidence that the token or permission has been used.

SEC015 and SEC016 read `GitPermissions` (organization collection, one request): the access
control lists of the Git Repositories security namespace (`2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87`)
for token `repoV2` with `recurse=true&includeExtendedInfo=true` (organization, project,
repository and branch scopes), then names from `vssps: _apis/identities?descriptors=`
(legacy descriptors, 20 per request): `name` (custom display name if set, shown) and
`providerName` (classified). An identity not returned keeps its descriptor; a failed batch
marks its entries (`_error`, collection Partial) and keeps them. One item per
entry: token, project and repository ids, branch (decoded from hex UTF-16LE), allow, deny,
`effectiveAllow`/`effectiveDeny` (own bits when extended info is missing; omitted zero fields
read as 0). Checks use the explicit `allow`/`deny` of each entry, so a grant is reported where
it is defined: **observed** 2026-12-07 on the lab, `effectiveAllow` of a user's own entry also
includes what the user inherits from a group (a bypass granted to `[adoscope-lab]\Contributors`
appeared on the repository creator's entry). Entries of projects outside the scope are
ignored. [Git Repositories bits](https://learn.microsoft.com/en-us/rest/api/azure/devops/security/security-namespaces/query?view=azure-devops-rest-7.1):
ForcePush 8, PolicyExempt 128 (bypass when pushing), EditPolicies 2048,
ManagePermissions 8192, PullRequestBypassPolicy 32768
(bypass when completing pull requests). SEC015: any principal with either bypass allowed and
not denied, at any scope; no default group has them (Microsoft Learn, default Git
permissions), so nothing is exempted by name. SEC016: identities whose display or provider
name is `* Build Service (*)`, with ForcePush, either bypass, EditPolicies or
ManagePermissions at organization, project or repository scope; a grant of these at
those scopes to a principal without a name makes it Partial (it could be a build service);
branch scopes are skipped (branch creators receive ForcePush and ManagePermissions on
their branch). Findings: Resource `<repository | (all repositories) | (all projects)>[/branch]
:: <principal>`, ResourceId the token, Key `<descriptor>|<permission>`. **Through a group
(SEC016):** a group entry whose allow of one of these permissions outside branch scopes
survives its own deny gets `serviceMembers`: the service identities among its members, read
with one `vssps: _apis/identities?descriptors=<group>&queryMembership=Expanded` per such group
(observed live 2026-12-07 to include members of nested groups; members accepted as descriptor
strings, as observed, or descriptor objects, as documented). Users are not kept. Each service
member also gets `memberOf` (one more Expanded read), so a deny given to any group it is in
can be seen. A build service among them is reported as `<scope> :: <build service> (via
<group>)`, Key `<member>|<group>|<permission>`, the group named in the detail as what to
change. Skipped when a deny reaches it at that token: on its own entry or on any group it is
in (`deny` or `effectiveDeny`; entries are matched under the ACL descriptor and the identity's
own, which differ for well-known groups), or when it already holds the grant directly.
Membership failures are kept in `serviceMembersError`, not `_error`: the collection (and
SEC015) stay complete, SEC016 becomes Partial. Also Partial, never clean: unreadable members or
memberships, a deny on it or its groups at a parent scope (precedence over an explicit allow
below is not verified), an unnamed service identity, or one with a GUID among its names and no
build service name (a project build service has the project id as provider name, observed
live, and may be renamed), or a context collected before members were. Cost observed on a
7-project organization: 19 requests for the collection, 10 groups expanded. SEC015 reports a
group grant itself, not each member. **Observed live**
2026-12-07: one ACL request for the organization; groups resolve by name
(`[project]\Contributors`); organization well-known groups come back under another descriptor
and are read one by one; the project build service has the project id as provider name and
`<project> Build Service (<org>)` as custom display name. Paging of the ACL query and the
minimum PAT scope are still not observed.

Standards: every Security, Identity, Pipelines and Agents check carries `Standards` with
OWASP Top 10 CI/CD Security Risks ids (CICD-SEC-1..10), mapped from the official risk
descriptions; a test enforces it. Hygiene, cost and reliability checks map to none. CIS was
not used: no official CIS benchmark for Azure DevOps was found to cite.

Not implemented: variable groups not linked to Key Vault; fine-grained permissions such as
who can edit pipelines (security namespace ACL bits; high risk of wrong results).

## 7. Configuration

File: `adoscope.config.psd1`, a PowerShell data file read with `Import-PowerShellDataFile`
(no code execution, comments allowed, no dependency). YAML was dropped to avoid the
`powershell-yaml` dependency.

```powershell
@{
    Organization = 'fabrikam'                 # used when -Organization is not given
    Projects     = @('web', 'api')            # used when -Project is not given
    ExpectedProjects = @('web', 'api', 'ops') # without Projects only: projects the token must see (else Partial)
    ProductionPatterns = @('prod*', 'live')   # production names for every check with productionPatterns
    Checks       = @{
        Disabled   = @('HYG001')              # reported with status Disabled
        Parameters = @{ HYG001 = @{ days = 60 } }   # names must exist in the check's Parameters
        Severity   = @{ PIP003 = 'Medium' }
    }
    Suppressions = @(
        # Fingerprint (from a report) or ResourceId (+ optional Project); Reason and Expires required.
        # A schema 1 fingerprint still matches, for every item of its resource (with a warning).
        @{ Check = 'SEC001'; Fingerprint = '<sha256>'; Reason = '...'; Expires = '2026-12-31' }
    )
    BaselineExpires = '2027-03-31'   # optional: -BaselinePath accepts debt through this day only
}
```

- Unknown keys, check IDs and parameter names are errors: a typo must not silently
  fall back to defaults. Check-specific standards (agent trust groups) are check
  `Parameters`, not top-level keys. The exception is `ProductionPatterns`: ten checks share
  that naming convention. It replaces the default `productionPatterns` of each enabled one; a
  check's own `productionPatterns` wins. PIP001 (environments), PIP004 (release stages) and
  AGT004 (queues and pools) add a coverage note, not a gap, naming what has prod, prd,
  production, produzione or live as a word in its name but matches no pattern.
- Parameter values are validated before any API call: the type follows the default
  (whole number >= 1, number > 0, boolean, non-empty string, list of strings, table of
  string lists), then the check's `Validate` checks meaning (AGT002 version format;
  REL001 `runs` <= 50, `minimumRuns` <= `runs`, `maxFailureRate` < 1; AGT001 at least two
  trust groups, no project in two). Errors name the parameter, the value and the rule.
- Severity overrides must use the exact spelling (`Critical`, not `critical`): reports and
  the CI gate compare severities case-sensitively. A suppression uses either `Fingerprint`
  or `ResourceId` (+ optional `Project`), never both: both would match either one.
- Suppressions are valid through their `Expires` day. Each one is reported as `Active`,
  `Expired` (ignored; the finding is back) or `Unmatched` (nothing to suppress: fixed or
  wrong). These are configuration issues, shown in the report's `Suppressions` section,
  not findings. Suppressed findings stay in the report with `Suppressed = $true`.
- CLI parameters override config values.

## 8. Outputs

- **Console**: grouped by severity, then by check (title once, one line per resource, the
  fix once), colored, data not fully read, coverage gaps, stale suppressions, summary with
  suppressed and disabled counts. Suppressed findings are not listed.
- **Json**: tool, `SchemaVersion`, version, timestamp, organization, `Scope`
  (`CollectedAt`, `Mode` Live/Offline, analyzed `Projects` and `ProjectIds`, and
  `PipelineFacts`: null, or `Files` with each facts file's `RepositoryId`, `Revision`,
  `GeneratedAt` and adotaint `Version`, `YamlDefinitions` and `YamlDefinitionsWithoutFacts`), collections, check statuses,
  suppressions, findings (suppressed ones flagged). Console and HTML show the collection
  date and mode too, and next to them the facts provenance (HTML: a chip per file with the
  short revision; full detail in Coverage); an offline context older than 7 days prints a
  warning. A report from old data must not read as a fresh audit, nor facts from an old
  revision as current. SARIF carries no run provenance, so no facts provenance either. The
  baseline file keeps only `CollectedAt`, `Mode`, `Projects` and `ProjectIds` of `Scope`.
- **Sarif**: valid SARIF 2.1.0; one rule per check, one result per finding,
  `partialFingerprints` (`adoscope/v2`) from Fingerprint, `logicalLocations` with project and
  resource names, plus a synthetic `ado://{organization}/{project id or _org}/{resourceId}`
  artifact URI (code scanning requires a location; ids keep it stable across renames).
  Security-category checks and those mapped to `CICD-SEC-*` carry the exact `security` tag.
  Their `security-severity` score follows the observed severity (configured severity with no
  results); a rule with mixed results omits the shared score. Each result carries its own
  `properties.severity` and `level` (Critical/High error, Medium warning, Low/Info note).
  `executionSuccessful` is false only when a check is in `Error`; coverage gaps are warning
  notifications, not tool failures.
- **Html**: single self-contained file (CSP `default-src 'none'`, no external resources:
  inline CSS, SVG and script only), every value HTML-encoded (resource names are
  attacker-controlled). Visual language of Azure DevOps: Fluent 2 type ramp, neutrals,
  4 px spacing grid and 4 px radius; Azure blue `#0078D4` (links `#005A9E`) for navigation
  only; severity colors (Critical `#750B1C`, High `#C50F1F`, Medium `#DE590B`, Low `#B27C00`,
  Info `#707070` for graphics; darker text on tinted badges, all >= 4.5:1) only for
  severity; Azure DevOps status colors (`#55A362`, `#D67F3C`, `#CD4A45`, `#666666`) only for
  check, collection and suppression status. Never color alone: severity badges carry a
  distinct shape and a label, statuses an icon and a label. Order: warnings (incomplete
  coverage, data more than 7 days older than the report), KPI tiles (open findings,
  Critical, High, coverage, suppressed, baseline delta), severity bars and coverage bar
  (each a table), category x severity matrix, then a filter bar with a visible count, an
  index of checks and one collapsible block per check sorted by severity and open count
  (Critical/High open by default; why it matters and how to fix once; project/resource/
  detail rows with New / In baseline / Suppressed + reason when relevant), then coverage
  (scope, incomplete and disabled checks, unreadable data, all data sources), suppressions,
  and a footer with generation time, version and schema. Suppressed rows hidden by
  default. Printing opens every block and states the active filters; no trend chart (a
  baseline is two points, not a series).
- Invoke-AdoScope: console unless `-Quiet`; `-JsonPath`, `-SarifPath`, `-HtmlPath`
  in any combination; `-PassThru` returns the report (adds `Rules`: effective
  metadata of enabled checks).
- `-BaselinePath <JSON report or baseline file>`: findings already in it get
  `InBaseline = $true`; the report gains `Baseline { New; Existing; Resolved; Removed; Unverified }`
  (`New` and `Existing` count open findings only: together they equal the unsuppressed findings).
  Use a separate output file when updating a baseline: the audit rejects outputs that
  would overwrite `-BaselinePath`, including `-SaveContextPath`.
  If both collection times are known and the current `Scope.CollectedAt` predates the
  baseline's, missing findings are **Unverified**, regardless of report generation time.
  A baseline finding that is gone counts as **Resolved** only if the run could have seen
  it: its check is `Evaluated` now, its project is in scope (compared by `ProjectId` against
  `Scope.ProjectIds` when both reports have them, otherwise by name: a renamed project is the
  same project, a new project with a deleted one's name is not; a finding without a
  project: no project of the baseline's scope is missing, since project data can
  produce it, e.g. AGT001 pools; a baseline written before 0.3.0 has no `Scope` and never
  proves it), and the check's
  effective parameters equal those in the baseline's `Rules` (ordinal comparison after
  sorting object keys, so case changes in Git branch patterns count). Otherwise it is
  **Unverified** (403, partial data, disabled check, narrower scope, changed threshold):
  not proof of a fix. When all of that holds but the resource is no longer listed, the finding
  is **Removed**: deleted, or hidden from the audit identity.
  Azure DevOps leaves what an identity may not see out of a list and still answers 200, so the
  two cannot be told apart. `Get-AdoScopeListedResource` gives the resource ids a check could
  report, from the first collection in its `Requires`; since a baseline file holds no resource
  id, their fingerprints are compared. An id form it does not know counts as Removed, never as
  Resolved. The branch of a SEC017 finding, the environment of a SEC019 one and the production
  deployment that puts a pipeline in PIP009 or PIP010 must still be listed too. Deleting a
  resource, revoking a token, taking an account out of every administrator group (IAM002,
  IAM003), removing the only entry of a Git ACL or a queue from a shared pool (AGT001) is
  therefore Removed too. A finding that only moved to another project of a shared connection
  is Unverified. The console and HTML mark known findings and count new/resolved/removed/unverified,
  SARIF sets `baselineState` (`new`/`unchanged`). A baseline of another organization or of a
  newer report schema is rejected. A schema 0/1 baseline is compared on `LegacyFingerprint`
  (whole resources, with a warning to regenerate it), schema 2 on `Fingerprint`. A schema 2
  finding whose severity rose since the baseline (the baseline records it since 0.11.0; a full
  JSON report always did) is New: debt accepted at Medium is not accepted at High. Findings
  that were suppressed in the baseline are not accepted debt. With `BaselineExpires` in the
  config, after that day (UTC, valid through it) nothing is accepted: findings are New again,
  `Baseline.Expired` is true, a warning and the HTML say so (14 days before, a warning).
- `-BaselineOutPath <file>`: baseline file with `Kind = 'Baseline'`: tool, schema, version,
  organization, time, `Scope` (with `ProjectIds`), `Rules` (Id, Parameters) and findings
  (CheckId, Project, ProjectId, Key, Fingerprint, Suppressed, Severity) only: project and item names stay, titles, details, resource and
  user names do not. Review it before committing. The template
  commits it instead of a full report.
- `adoscope.ps1` (CI wrapper, the only place that calls `exit`): `-FailOn
  <Severity|None>` (default High). Exit 0 ok; 1 unsuppressed, **not-in-baseline** findings
  at or above FailOn; 2 incomplete coverage (Partial/NotEvaluated/Error) unless
  `-AllowIncompleteCoverage`; 3 terminating error, module not loadable included (message
  redacted of credentials). `-FailOn` is case-insensitive. Invalid parameters are rejected
  by PowerShell before the script runs and exit 1.
- CI workflow: actions pinned to commit SHA, tools installed at exact versions,
  Dependabot proposes updates.

## 9. Coding conventions

- Approved verbs, singular nouns; `[CmdletBinding()]` on every function.
- Comment-based help on every public function, with examples.
- `Set-StrictMode -Version Latest` in the module.
- Errors: throw terminating errors for auth/config/catalog problems; for a single
  failed collector or check, write a warning, continue, and report it in the output.
- Pass `PSScriptAnalyzer` with default rules, no suppressions without a justification.
- Keep functions small: no more than ~60 lines of code, not counting comment-based help
  and attributes (the help of public functions is required and may be long).
- `./build.ps1` fails below 85% code coverage (Pester, `src` and `adoscope.psm1`).

## 10. Testing

- Pester 5 (pinned < 6). `./build.ps1` runs analyzer + tests.
- Every check has tests for: compliant resource → no finding;
  non-compliant → finding; missing optional data → no crash.
- Tests run offline using fixtures in `tests/Fixtures/`. Fixtures must be
  synthetic or fully sanitized: no real org names, IDs, emails or URLs.
- API client tests mock `Invoke-WebRequest`/`Invoke-RestMethod` and cover paging,
  429 retry, the read-only guard and the host allow-list.

## 11. Work plan

Phases 1–4 were delivered with a stop after each; phases 5–7 were completed in one
autonomous run at the owner's request.

1. **Skeleton** ✅: layout, manifest, finding model + fingerprint, context model,
   check loader/runner with coverage status, console + JSON output, Pester, CI.
2. **API layer** ✅: auth (Entra via token/CLI/Az session, PAT), HTTP client with
   read-only guard and host allow-list, paging, retry/rate limit, redaction.
   Fully unit-tested with mocks.
3. **First collectors and checks** ✅: Projects, BuildDefinitions, ServiceConnections
   (+ permissions), BuildGeneralSettings; checks SEC001 (endpoints), SEC002, SEC007,
   SEC005, HYG001, PIP003; `-Organization`, `-Project`, `-SaveContextPath`.
4. **Config and suppressions** ✅: `adoscope.config.psd1`, parameters, severity
   overrides, disabled checks, suppressions with expiry.
5. **Outputs** ✅: SARIF (validated against the official 2.1.0 schema), HTML, JSON,
   wrapper with `-FailOn` and exit codes.
6. **Remaining checks** ✅: 20 checks, 14 collections, lab extended, live audit 20/20
   fully evaluated. Later: identity checks IAM001–IAM005 (`AdminGroups`), 25 checks.
7. **Docs** ✅: `tools/Update-CheckDoc.ps1` generates `docs/checks.md`; a test fails
   when it is stale.

## 11b. Live lab

`lab/Initialize-AdoScopeLab.ps1 -Organization <org>` creates a disposable project
`adoscope-lab` with known-good and known-bad resources (synthetic IDs and secrets,
Manual-mode service connections that never contact Azure). It is the only code in the
repository that writes to an organization; it is not part of the module. Idempotent,
supports `-WhatIf`; delete the project to remove everything. Extend it whenever a new
check needs live data.

`lab/Test-AdoScopeLab.ps1 -Organization <org>` (read-only) runs adoscope on the lab project
and compares its findings with `lab/expected-findings.json`: exit 1 if any expected
finding is missing or any other appears. `.github/workflows/lab.yml` runs it nightly with
a read-only PAT (`ADO_LAB_READ_PAT` secret, `ADO_LAB_ORGANIZATION` variable) to catch
Azure DevOps API changes; it publishes no report artifact (org-wide data on a public repo).
When a check or the lab changes, update the expected list in the same commit.

## 12. Definition of done (per change)

- `./build.ps1` passes (tests + clean PSScriptAnalyzer).
- New checks are documented via their metadata and have fixtures.
- No secrets, real identifiers, non-GET calls or non-allow-listed hosts introduced.
- README / this file updated if behavior or structure changed.

## 13. When unsure

Ask instead of guessing on: new dependencies, changes to the finding model,
any endpoint that is not GET, and anything that would store or transmit data.
