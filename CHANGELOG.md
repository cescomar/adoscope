# Changelog

All notable changes to adoscope. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The pipeline template and nightly lab use adotaint v0.14.0. The facts format is the same, but
  the facts now cover the stages, jobs and steps a pipeline passes to a template in another
  repository, and the variables of a job's `strategy: matrix:`: PIP009 and PIP010 may report
  new findings there. Steps with `enabled: false` no longer count, so findings that came only
  from them go away. The coverage of a pipeline that uses a template of another repository
  stays `Partial`.

## [0.18.0] - 2026-12-23

Baseline counts change: a finding whose resource is gone was *resolved* and is now *removed*.
A run may exit 2 where it exited 0: a list that comes back empty but never is (Git permissions,
users, agent pools) now makes its checks Partial. Existing baselines stay valid. Copy the
pipeline template and its adoscope version/commit pin from this release together.

### Added

- `ProductionPatterns` in the config: one list of production names for the ten checks that use
  `productionPatterns`; a check's own parameter wins. PIP001, PIP004 and AGT004 name what looks
  like production (`Prod EU`, `prod1`, `eu_prd`) but matches no pattern: before, it was
  skipped silently.
- SEC009, SEC011 and SEC012 recognize Slack and npm tokens, Google API keys and passwords in
  URLs, and logs redact them. A variable reported by its name alone may rise to Critical, and
  then counts as new against a baseline. Saved contexts need a new collection.
- [docs/migrating-from-azsk-ado.md](docs/migrating-from-azsk-ado.md): every AzSK.ADO control
  (retired 1 August 2026) mapped to adoscope checks, with the concepts that change.
- [DESIGN.md](DESIGN.md): problem, goals, non-goals and the key design decisions with their
  trade-offs.
- Releases are also published on GitHub: the qualified package, `release.json` and a build
  provenance attestation (`gh attestation verify`).

### Fixed

- A baseline finding no longer counts as resolved when its resource left the list: Azure DevOps
  hides what the audit identity cannot see and still answers 200, so a lost permission read as
  a fix. It is now counted in `Baseline.Removed`: deleted or no longer visible.
- An empty list of projects, Git permissions, pipeline settings, agent pools or queues,
  extensions or users makes the checks that read it Partial, and so do administrator groups
  without Project Collection Administrators: no real organization has one.
- SEC019 is Partial when the pipeline permissions of a service connection are missing, as SEC001
  already was: it read them as restricted.

### Changed

- Credentials are sent only to the seven Azure DevOps hosts adoscope reads. The unused
  exception for `*.visualstudio.com` is gone; `-Organization https://<org>.visualstudio.com`
  still works, because only the organization name is used.
- README shortened to what adoscope does, why it is safe and a quick start. Check
  parameters, adotaint facts, the CI and enterprise gates, configuration, development and
  limitations moved to [docs/guide.md](docs/guide.md).
- The pipeline template and nightly lab use adotaint v0.12.0. The facts format is the same.
  Its new rules (YML003, YML010, YML011) do not reach the facts: run adotaint in the pipeline
  repositories to see their findings.

## [0.17.0] - 2026-12-20

Copy the pipeline template and its adoscope version/commit pin from this release together:
the template runs `tools/Invoke-AdoScopePipeline.ps1` from the pinned commit and stops with
exit 3 on an older pin. Recollect saved contexts to apply the new SEC009, SEC011, SEC012,
SEC016 and SEC023 detections.

### Added

- Optional protected Azure Pipelines gate (`enterprise` variable and a reviewed
  `adoscope.enterprise.psd1`): checks the audit identity, approved configuration and
  baseline, project and resource inventory, required checks and the freshness of live
  evidence and repository revisions. Enterprise reports are not published unless enabled.
- Release packages are built from the selected commit and qualified offline with rollback
  to the preceding tag. Use `tools/Publish-AdoScope.ps1 -NoPublish` to qualify locally.
- SEC016 reports the Git **Edit policies** permission granted to a build service directly
  or through a group, at the same severity as policy bypass. Recollect older contexts
  to check groups whose members were not previously read.

### Changed

- The pipeline template publishes reports from a per-job directory, only after the JSON
  reports validate against their schemas; an audit error publishes nothing. The audit uses
  the service connection's Azure CLI session, renewed on expiry, and ignores inherited
  `AZURE_DEVOPS_EXT_PAT` and `SYSTEM_ACCESSTOKEN`.

### Fixed

- adotaint facts files are read with case-sensitive property names, as JSON defines them:
  names that differ only in case are no longer rejected as repeated, and `"TOOL"` no
  longer stands in for `"tool"`.
- An audit rejects output paths that would overwrite its input baseline. Write a new
  baseline separately and review it before replacing the approved file.
- Replaying a context collected before the baseline leaves missing findings `Unverified`.
- PIP009 and PIP010 report partial coverage when a recent production deployment names a
  pipeline missing from the definition inventory.
- A case-only change to a check parameter, such as a SEC017 branch filter, now leaves
  missing baseline findings `Unverified` instead of counting them as resolved.
- SEC019, PIP009 and PIP010 now report partial coverage when a declared target's project
  is not visible, unless an explicit project filter excluded it.
- AGT001 now reports elastic pools shared across trust groups even at zero agents.
- SEC009, SEC011 and SEC012 now recognize quoted connection-string credentials, including
  values containing semicolons. Recollect saved contexts to apply the new detection.
- Repository activity no longer requests the same latest commit twice on PowerShell 7.6.
- SEC023 reports Docker Registry connections authenticated with a service principal key
  and NuGet feeds authenticated with an API key (the key is never saved). An Azure
  Resource Manager connection without an authentication scheme makes SEC002, SEC007 and
  SEC023 Partial instead of clean. Recollect saved contexts to check NuGet feeds.
- An empty administrator-group inventory makes the identity checks Partial instead of
  clean. IAM003 and IAM005 report partial coverage when an administrator's user profile
  was not resolved.

## [0.16.0] - 2026-12-19

Before upgrading the pipeline template, grant the audit service connection read access to
build definitions (View build pipeline) in every visible project: without it the facts step
stops the run. Copy the template and its adoscope version/commit pin from this release
together.

### Fixed

- The pipeline template scans registered YAML definitions even when another pipeline uses
  them as templates. The audit identity needs build definition read access in all visible
  projects. An unreadable inventory stops the job; paths missing at the checkout ref produce
  warnings and no facts. Update the template and its adoscope version/commit pin together
  from the same release.

## [0.15.0] - 2026-12-19

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.9.0. Expect more
Partial and Unknown results where data is missing or malformed (SEC003, SEC006, SEC017,
PIP008): these used to count as protection or as clean. PIP009 stops reporting variables
that facts from adotaint v0.9.0 prove are defined in YAML at every use.

### Fixed

- SEC003 and SEC017 no longer treat malformed policy scopes as protection. SEC003 requires
  boolean reviewer safeguards. SEC017 distinguishes Git refs by exact spelling and flags
  missing coverage even when a declared default branch has an empty branch inventory.
- SEC006 checks each fork trigger independently, including unreadable entries. Missing
  project settings no longer leave coverage incomplete when local controls prove safety.
- PIP008 marks missing declared targets as unknown even in invisible projects, unless a
  project filter excludes them. PIP009 recommends manual script review for classic builds
  instead of asking for YAML facts.
- PIP009 excludes a queue-time variable used in code when facts prove every use, including
  program arguments, has an unconditional YAML definition in scope. Contradictory claims
  about bound and undefined variables are rejected.
- Throttled requests honour `Retry-After` beyond one minute. For delays over five minutes,
  successful requests keep the data and pause for five minutes with a warning; failed
  requests stop rather than retry early. Invalid delays are ignored.
- SARIF marks security checks consistently and avoids overstating lower-severity findings.
  Invalid template repository maps stop the pipeline before the affected scan.

### Changed

- The pipeline template and nightly lab use adotaint v0.9.0. Its facts list the script
  variables defined in YAML at every use, which PIP009 needs to exclude them, and no longer
  claim a complete list of external inputs when a definition sits in a skippable branch.

## [0.14.0] - 2026-12-18

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.8.0. In projects that
allow arbitrary queue-time variables, expect PIP009 to turn Partial where facts are partial or
a variable group may hide a script input: findings that used to resolve there are now
unverified. See the upgrade notes in [docs/guide.md](docs/guide.md).

### Fixed

- PIP009 keeps known findings but reports incomplete coverage when a production pipeline in
  a project that allows arbitrary queue-time variables has partial adotaint facts. A variable
  no longer seen in those facts is unverified, not resolved, against the baseline.
- PIP009 no longer treats a variable hidden by a variable group, matrix or computed name
  as resolved. In projects allowing arbitrary queue-time variables, older facts without
  `undefinedVariablesInCodeSinksComplete` can now give Partial; see the upgrade notes.
- The pipeline template and nightly lab now use adotaint v0.8.0: it follows nested `extends`,
  counts code sinks per pipeline and writes `undefinedVariablesInCodeSinksComplete`.

## [0.13.0] - 2026-12-13

### Added

- PIP008 checks the gates of service connections declared by ID in `resourceProfiles`
  (`<project GUID>/endpoint/<service connection GUID>`). A name never selects a connection, and
  only declared connections are read; one missing from a saved context is incomplete coverage.
  Verified live on a seeded approval.

## [0.12.0] - 2026-12-13

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.6.0.

Expect new findings and new Partial results against an existing baseline: new checks, new
requirements in SEC003, SEC006, SEC017 and PIP005, and data older contexts do not have. The
parameters of SEC003 and SEC017 changed, so their resolved findings show as unverified once.

### Added

- IAM010 (High): a build service identity is a member of an administrator group. Service
  identities, dropped from the members so far, are kept apart and named through the
  identities API (`vso.identity`).
- SEC023 (Low): a service connection outside Azure stores a long-lived credential
  (`credentialSchemes`).
- SEC024 (Medium): a third-party extension contributes a pipeline decorator, which injects
  steps into every pipeline (`trustedPublishers`).
- AGT006 (Low): a self-hosted pool is provisioned automatically in new projects. AGT007
  (Low): a self-hosted pool does not update its agents.
- SEC003 requires votes to reset on new pushes (`requireVoteReset`) and the last pusher not
  to approve (`blockLastPusher`), both on by default, one finding each.
- SEC017 checks build validation on each repository's default branch too
  (`includeDefaultBranch`, on by default).
- SEC006 reports fork pull request builds that run without a required comment (Medium).
- PIP005 reports a production stage whose approval is skipped when a previous stage was
  approved.
- PIP009: in a project that does not limit queue-time variables, a variable that a script
  reads and nothing defines (adotaint v0.6.0 `undefinedVariablesInCodeSinks`) is reported
  High; production pipelines there without v0.6.0 facts make the check Partial.
- `ExpectedProjects` (configuration): projects the token must see. One it cannot see is a
  warning and makes every project collection Partial instead of silently out of scope.
- IAM001, IAM002 and IAM004 note administrator groups that include Entra ID groups, whose
  members are visible only after they sign in.

### Changed

- IAM002 skips service principals by descriptor (`aadsp.`).
- The pipeline template and the lab workflow use adotaint v0.6.0.

## [0.11.0] - 2026-12-13

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.5.0.

Expect new Partial results and new credential findings against an existing baseline: data
that was missing used to read as compliant, and several credential formats were not
recognized. The default parameters of SEC009, SEC011, SEC012 and SEC021 changed, so their
resolved findings show as unverified once.

### Security

- PEM private keys were neither redacted nor recognized: a key in an error message or log
  line was printed, and one stored as a plain-text variable was reported by its name at most.
  The whole block, header to footer, is now redacted and counts as a credential value
  (SEC009, SEC011, SEC012), like Entra ID client secrets, SAS signatures and fine-grained
  GitHub tokens, also new.
- The response cache kept the whole HTTP response, which still referenced the request and
  its Authorization header, for the duration of a project or of the organization phase. Only
  the status, the headers read and the body text are kept now.
- Text written to a console or CI log turns control characters (a lone carriage return,
  escape sequences) into `?`, so a name cannot start a workflow command or rewrite the
  terminal.

### Added

- `docs/permissions.md`: endpoint and documented token scope of every collection, with the
  two that document scopes able to change data (`vso.tokenadministration` for the token
  inventory, `vso.environment_manage` for environments) and the checks behind them.
- `templates/azure-pipelines.yml`: `templateCheckouts` and `templateRepositories` map the
  template repositories each pipeline repository includes, so their facts are complete
  instead of Partial (`ExternalTemplate`).
- Baseline files record each finding's severity: a finding whose severity rose since the
  baseline counts as new.

### Changed

- `templates/azure-pipelines.yml` and the nightly lab use adotaint v0.5.0; the template is
  pinned to the commit of release v0.11.0.
- PIP009 does not report a variable the YAML defines at pipeline level outside conditional
  branches (adotaint v0.5.0 facts `yamlVariables`): a queue-time value cannot override it.
- SEC009, SEC011, SEC012: names with `credential` or `passphrase` suggest a credential;
  `*lifetime` and `*ttl` names do not (a value in a credential format still does).
- Requests are retried on 500, 502, 504, dropped connections and timeouts (not only 429 and
  503), with jitter, never sooner than `Retry-After`. A token refresh uses the source the
  audit started with and, once failed, is not attempted again on every request.

### Fixed

- Name patterns (production environments, pools, scopes) followed the system culture: under
  tr-TR, `PRODUCTION` or `LIVE` did not match and production findings disappeared while the
  checks stayed Evaluated. Checks now run under the invariant culture.
- Missing data read as compliant: SEC005 with one setting missing; SEC001, SEC008, SEC010
  without the pipeline permission summary; PIP005 without the creator-approval flag; SEC003
  with a deleted policy, a policy without `creatorVoteCounts`, or a scope that matches the
  default branch only when case is ignored. All are now unknown (Partial) or a finding.
- Collections dropped what they could not identify: a licensed user without descriptor in
  the token inventory, a queue without pool metadata; both now make the collection Partial.
  One unreadable repository no longer stops the activity reads of its project.
- A strict list page whose `count` contradicts its items is rejected instead of read as
  proof.
- SEC021: the Gradle Plugins upstream that Azure Artifacts offers is allowed by default.
- `-Project` with no visible project reports the visibility problem instead of a StrictMode
  error; report and context files that cannot be written stop `Invoke-AdoScope`; the module
  loads from a path containing brackets.

## [0.10.0] - 2026-12-10

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.4.0, whose facts say
which sinks run code and which pools persist credentials. Verified on the live lab before
release: all 35 expected findings, nothing else, every check with expected findings
Evaluated; with adotaint v0.4.0 facts of the lab repositories, every lab YAML definition
matched its facts and PIP009, PIP010 and AGT005 were Evaluated.

### Added

- JSON report: `Scope.PipelineFacts.YamlDefinitions`, the number of YAML pipeline definitions
  the facts were joined against (null when build definitions were not fully read).

### Changed

- `templates/azure-pipelines.yml` pinned to the commit of release v0.10.0; the release tag is
  now the commit that pins it, so the template of a tag runs that release.
- `templates/azure-pipelines.yml` and the nightly lab use adotaint v0.4.0.
- With facts of adotaint v0.3.0 or later (older facts read as before):
  - PIP009 raises a variable to High only when it reaches a script or shell; one passed only
    as program arguments without a shell (PythonScript, Azure CLI with bash) stays at
    `unconfirmedSeverity`, and its detail says so.
  - PIP010 reports untrusted input only in such arguments at Medium instead of High.
  - AGT005 reports a self-hosted pool only when a job running on it persists checkout
    credentials, no longer every self-hosted pool of a persisting pipeline; a pool whose jobs
    adotaint could not decide makes it Partial.
  Fingerprints do not change; only severities and details do.

### Fixed

- `templates/azure-pipelines.yml`: a repository alias with a hyphen gave the facts step a
  variable name macros do not expand; hyphens now become dots in those names.
- `lab/Test-AdoScopeLab.ps1` refuses an empty `-PipelineFactsPath` (it read as a run without
  facts and could pass) and fails when no YAML definition matched the facts.
- `lab/New-AdoScopeLabFact.ps1` restores the caller's `GIT_CONFIG_*` variables instead of
  removing them.

## [0.9.0] - 2026-12-09

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.2.0. Verified on the
live lab before release: all 35 expected findings, nothing else, every check with expected
findings Evaluated; with adotaint v0.2.0 facts of the lab repositories
(`lab/New-AdoScopeLabFact.ps1`), every lab YAML definition matched its facts and PIP009,
PIP010 and AGT005 were Evaluated.

Expect PIP010 and AGT005 to be Partial where they were Evaluated if a build definition's
process type was not read (unknown is no longer classic), and AGT005 to be Evaluated where a
403 on a queue's pipeline permissions made it Partial.

### Changed

- `templates/azure-pipelines.yml` pinned to the commit of release v0.8.0.
- `templates/azure-pipelines.yml` produces adotaint facts in the audit run: repositories
  listed in the new `pipelineRepositories` parameter are checked out, read by adotaint v0.2.0
  (pinned and checksum-verified) with their repository id and checked-out commit, and passed
  with `-PipelineFactsPath`. The adoscope repository is checked out to a fixed path (`self`).
- AGT005 reads the project's queue list (`AgentQueues`, hosted queues included) instead of
  `QueuePermissions`: a 403 on a queue's pipeline permissions no longer makes it Partial.
- The nightly lab generates adotaint facts for the lab repositories and requires every lab
  YAML definition to match them, with PIP009, PIP010 and AGT005 Evaluated
  (`lab/New-AdoScopeLabFact.ps1`; the lab PAT needs Code (Read)). Its output is log-safe.

### Fixed

- A build definition whose process type was not read was skipped as classic by PIP010,
  AGT005 and the facts coverage count, so they could read clean; it now counts as a possible
  YAML definition (Partial without matching facts).

## [0.8.0] - 2026-12-09

Companion release of [adotaint](https://github.com/cescomar/adotaint) v0.1.0, which writes the
facts files read by `-PipelineFactsPath`.

Verified on the live lab before release: all 35 expected findings, nothing else, every
check with expected findings Evaluated (`lab/Test-AdoScopeLab.ps1`). With adotaint v0.1.0
facts of the lab repositories, every lab YAML definition matched its facts and PIP009,
PIP010 and AGT005 were Evaluated.

**Upgrading:** PIP010 and AGT005 need adotaint facts (`-PipelineFactsPath`), and SEC020 to
SEC022 need audit log and Packaging read access: without them those checks are
NotEvaluated and a CI job that exited 0 now exits 2. Pass the facts and grant the access,
or list the checks under `Checks.Disabled`; see "Upgrading from 0.7" in [docs/guide.md](docs/guide.md).

### Added

- **PIP009** (High, CICD-SEC-4) reports a variable that can be set when a run is queued
  ("Let users override this value"), on a pipeline with a recent deployment record on a
  production environment, or declared in `criticalPipelines`. The variable summary now keeps
  `allowOverride`, and deployment records the pipeline id: recollect the context. A finding
  is High only when adotaint facts show the variable expanded into a script or shell-parsed
  arguments; otherwise, and always without facts, it is `unconfirmedSeverity` (default Medium).
  With deployment records unreadable it still checks `criticalPipelines`, as Partial.
- **`-PipelineFactsPath`** (Invoke-AdoScope and `adoscope.ps1`) reads adotaint facts files
  (`adotaint scan --facts`, PipelineFacts schema 1), one per repository, live or offline. A
  YAML build definition matches a facts pipeline by repository id and YAML path. Facts are
  never saved into a context (one inside a context file is ignored). Reports show each file's
  repository id, revision, generation time and adotaint version next to the collection date
  (JSON `Scope.PipelineFacts`, console, HTML; not in baseline files) and how many YAML
  definitions had no matching facts (unknown when build definitions were not fully read).
  Files are parsed keeping every JSON type as written (an ISO-looking string stays a string)
  and checked strictly: a file that is not adotaint PipelineFacts schema 1, has a field
  adoscope reads with the wrong type, a `generatedAt` that is not an ISO 8601 date and time
  with an offset, or describes the same repository as another file stops the run.
  `BuildDefinitions` now keeps `process.yamlFilename`, `repository.id` and the default queue
  (`queue` id and name, its pool id, name and `isHosted`): recollect the context to match
  saved ones.
- **PIP010** (High, CICD-SEC-4) reports a pipeline that deploys to production (as PIP009)
  whose adotaint facts count untrusted input expanded into its scripts (YML001; findings
  suppressed in adotaint are not counted). **AGT005** (Medium, CICD-SEC-6) reports a
  pipeline that persists checkout credentials (`persistCredentials: true`) and runs jobs on a
  self-hosted pool of its project: named in the YAML, or the definition's default queue for
  jobs without `pool:` (adotaint pool kind `Default`); `Agentless` jobs are ignored. The facts
  are pipeline-wide, so it is a potential exposure. Only a strict `isHosted: false` makes a
  queue self-hosted. Both need `-PipelineFactsPath`: without it they are NotEvaluated and
  `adoscope.ps1` exits 2 unless they are disabled or `-AllowIncompleteCoverage` is set.
  Partial, never clean: an applicable YAML pipeline without matching facts (so a baseline
  finding is not counted as resolved), incomplete facts (coverage not Evaluated, YML001
  disabled, a pool that is an expression or of unknown hosting, persisting unknown).
- A check can list `Optional` collections: collected like `Requires`, and when one cannot be
  read the check still reports what it can prove without it and is Partial. PIP009 and
  PIP010 read `EnvironmentDeployments` this way, AGT005 `QueuePermissions`.
- **SEC020** (Medium, CICD-SEC-10) reports an organization without an enabled audit stream,
  each audit stream disabled by a user or by the system, and, with `requiredConsumerTypes`,
  each required destination type without an enabled stream. New `AuditStreams` collection
  (`auditservice.dev.azure.com`, added to the host allow-list; id, type, status and status
  reason only).
  It needs "View audit log" and, for a PAT, the Audit Log (Read) scope: without them SEC020
  is NotEvaluated and `adoscope.ps1` exits 2 unless SEC020 is disabled or
  `-AllowIncompleteCoverage` is set.
- **SEC021** (Medium, CICD-SEC-3) reports a public upstream source of a feed whose location
  is not in `allowedUpstreams` (default: the official npm, NuGet, PyPI, Maven Central,
  crates.io and PowerShell Gallery registries). **SEC022** (Medium, CICD-SEC-2/9) reports a
  broad group (Contributors, Project Valid Users, Project Collection Valid Users, Readers) as
  Feed Publisher or Owner of a feed, and a build identity as Owner. New `Feeds` and
  `FeedPermissions` collections (`feeds.dev.azure.com`, added to the host allow-list;
  organization and project feeds, upstream sources and roles, never packages). They need the
  Packaging (Read) scope for a PAT: without it both checks are NotEvaluated and `adoscope.ps1`
  exits 2, as for SEC020.

### Changed

- `templates/azure-pipelines.yml` pinned to the commit of release v0.7.0.

### Fixed

- `lab/Initialize-AdoScopeLab.ps1` stopped with a StrictMode error on a rerun, once
  `lab-generic-used` had a history: the run guard read `definition` on execution history
  records, which keep it under `data`.

## [0.7.0] - 2026-12-07

Verified on the live lab before release: all 32 expected findings, nothing else, every
check with expected findings Evaluated (`lab/Test-AdoScopeLab.ps1`).

### Added

- **SEC019** reports a service connection open to every pipeline that a run used while
  that same run has a deployment record on a production environment, in the last `days`
  (default 30). It does not prove the deploying stage used it, nor what the credential may do.
  A new `EnvironmentDeployments` collection reads the 50 latest deployment records of each
  environment (one call each); `ServiceConnectionUsage` now keeps the 50 latest uses instead
  of the last one, at the same cost, without run numbers or requesters. A history whose
  latest use has no time is now an error, not "No recorded use" (SEC014). Recollect the
  context for offline evaluation.
- **SEC018** reports pull requests completed with branch policies bypassed in the last
  `days` (default 30, at most 90), and whether a reason was recorded. A new `PullRequests`
  collection reads the last 90 days of completed pull requests (Code read); it keeps the
  bypass flag and whether a reason exists, never titles, authors or the reason text.
  Verified on a live organization: a bypass with a reason is recorded as the reason only,
  without the bypass flag, and SEC018 counts both forms.
- **PIP008** checks production environments and self-hosted queues for independent approvals.
  Profiles can also require branch control and a required template. Explicit resource IDs
  override name matching. Recollect the context for offline evaluation.
- If a project collector fails after returning some resources, those resources remain
  available for evaluation and coverage records the incomplete inventory.
- **SEC017** checks required review and build validation on release branches or other
  configured critical refs. A new read-only `BranchRefs` collection supplies branch
  names for live audits and offline replay; collect a fresh context to evaluate it.
- **PIP007** reports projects whose effective settings permit creation of classic build or release pipelines. This is separate from finding an existing classic pipeline (PIP003).
- **IAM009** reports sensitive scopes outside the configured profile on valid, non-full-access personal access tokens. Both checks reuse existing collections; neither adds REST calls.
- **SEC015** (High, CICD-SEC-1): a user or group allowed to bypass branch policies, when
  pushing or when completing pull requests, at organization, project, repository or branch
  scope. One finding per scope, principal and permission.
- **SEC016** (High, CICD-SEC-5): a build service identity allowed to force-push, bypass
  branch policies or manage permissions on repositories (organization, project or repository
  scope; branch scopes, where branch creators get these by default, are skipped), directly or
  through a group it belongs to (nested groups included; the finding names the group). Groups
  with these permissions are expanded once each; contexts saved before then make it Partial.
- Both read the new `GitPermissions` collection: the Git security namespace ACLs
  (`_apis/accesscontrollists`, one request) and principal names (`vssps: _apis/identities`).
  Verified on the live lab (2026-12-07): the Contributors grant and the build service grant
  are reported. Run `lab/Initialize-AdoScopeLab.ps1` again to seed them. Expect new findings
  against an existing baseline.
- JSON Schemas for the report (schema 2) and the baseline file: `docs/schema/`, validated
  against generated output on PowerShell 7.2 and 7.4.
- HTML report: each finding shows its Key and its fingerprint, ready to copy into a
  suppression.
- **PIP006** (Medium, CICD-SEC-5): a production environment open to every pipeline of the
  project. **AGT004** (Medium, CICD-SEC-5): a production self-hosted agent pool open to every
  pipeline of the project (empty pools skipped). Both recognize production by name, with the
  patterns of PIP001, and read new collections, `EnvironmentPermissions` and `QueuePermissions`
  (pipeline permissions, one call per environment and per self-hosted queue), so a 403 there
  does not weaken PIP001, PIP002 or AGT001. Not yet run on a live organization.
- SEC001 names the other projects a service connection is shared with.
- `nameOnlySeverity` parameter of SEC009, SEC011 and SEC012 (default High).

### Changed

- `templates/azure-pipelines.yml` pinned to the commit of release v0.6.0.
- SEC009, SEC011 and SEC012 report a credential recognized by its name alone ("name suggests
  a credential") at `nameOnlySeverity`, High by default, instead of Critical; a value in a
  credential format stays Critical. Fingerprints are unchanged; the HTML report shows the
  lower severity on the row. To keep the old behavior set `nameOnlySeverity = 'Critical'`.
- Lists read by two collections are read once per run (service connections, environments,
  agent queues, users): fewer requests on large organizations.
- Pipeline permissions (service connections, variable groups, secure files, environments,
  queues) keep only whether every pipeline is authorized: saved contexts no longer hold the
  names and e-mails of who authorized each pipeline.
- HTML report: the severity filter applies to each finding, not to its check.
- A project collection read for some projects, even as empty lists, and denied for others is
  Partial, not Forbidden or Failed.
- The `lab` workflow fails on the upstream repository when the lab is not configured,
  instead of being skipped (a skipped nightly check looks like a passing one).

### Fixed

- Report `Collections[].AffectedChecks` was `null` for none and a string for one check in
  JSON; it is always an array.
- SEC015/SEC016 left organization-wide well-known groups unnamed: ACLs hold their well-known
  SID, the identities API answers with the group's own descriptor. Found on a live
  organization, where SEC016 was Partial on 8 grants; each unmatched principal is now read
  alone (at most one extra request per such principal).
- SEC015/SEC016 read effective permissions, which include what a principal inherits from its
  groups: one bypass granted to a group was reported again on each member with an entry of
  its own (found on the live lab). They now read the explicit grant of each entry, reported
  where it is defined.
- The lab initializer could not find the project build service identity (its provider name
  is the project id), so SEC016 was never seeded; it now searches by project id.
- SEC003 reported the repositories of a project whose branch policies could not be read as
  having no required reviewers. Such projects are now skipped (the check stays Partial);
  collections record the projects they could not list (`UnreadProjects` in the context).

## [0.6.0] - 2026-12-03

Verified on the live lab before release: all 19 expected findings, nothing else, every
check with expected findings Evaluated (`lab/Test-AdoScopeLab.ps1`).

### Changed (breaking: report schema 2)

- **One finding per thing to fix.** SEC009, SEC011 and SEC012 report each plain-text
  credential variable, SEC005 each disabled setting, with a `Key` naming it. Before, one
  finding per resource meant that a second secret added to an accepted variable group, or
  another setting switched off, was hidden by the baseline or a suppression.
- **Fingerprints use the project id**, hashed as an unambiguous JSON array: renaming a
  project no longer turns its findings into new ones. Findings keep the old one as
  `LegacyFingerprint`; SARIF uses the key `adoscope/v2`. Report `SchemaVersion` is 2.
  Migration: baselines of schema 0/1 and fingerprint suppressions still match, but for every
  item of their resource, with a warning to regenerate them. Every fingerprint changes, so
  GitHub code scanning may recreate the alerts once; review and close the old ones.
- Findings carry `ProjectId` and the report `Scope.ProjectIds`; the baseline compares
  projects by id when both sides have them, so a fix in a renamed project counts as
  Resolved and a new project reusing a deleted one's name proves nothing. The SARIF location
  URI uses the project id (names stay in the logical location).
- SEC009, SEC011 and SEC012 no longer tell to revoke a credential that may not be one: a
  match on the name alone needs a look at the value first (the remediation says how to
  exclude the name). Severity is unchanged.

### Added

- `-BaselineOutPath`: a baseline file with fingerprints, scope and check parameters only,
  project and item names but no details, resource or user names, to commit instead of a full
  report after review (the template now does so).
- `BaselineExpires` in the config: accepted baseline debt counts as new again after that
  day; 14 days before, a warning. Console, HTML and the `Baseline` object show it.
- `New-AdoScopeUnknown` for check authors: a check that cannot interpret part of its data
  becomes Partial with the reason instead of Evaluated and clean. SEC005 uses it for
  pipeline settings without any of the expected fields.

### Fixed (scope and robustness)

- Scoped runs (`-Project`): AGT001 is Partial when a trust-group project was not collected
  (it used to look clean); IAM003, IAM004 and IAM005 ignore administrator groups of projects
  outside the scope. These four checks now also require the Projects collection.
- A list response without its item list (or with a non-list value) fails the collection
  instead of reading as empty; a project whose parallel collection returned nothing makes
  its collections Partial or Failed instead of stopping the whole audit.
- HTTP requests time out after 100 s; `Retry-After` pauses are capped at 60 s and pauses
  above 3 s are warnings, not only verbose messages.
- `lab/Test-AdoScopeLab.ps1` also fails when a check with expected findings is not
  Evaluated. `build.ps1` checks PowerShell 7.2 syntax compatibility (PSUseCompatibleSyntax).
- IAM002 skipped every administrator without a license record and still reported Evaluated:
  a person whose activity could not be read looked active. Service principals are now
  skipped explicitly (out of scope), and a person without a license record or access date
  makes IAM002 Partial.
- SARIF reported `executionSuccessful = true` even when a check failed with an error; it is
  false then (coverage gaps stay warning notifications).

### Fixed (baseline governance)

- A finding that was suppressed when the baseline was written was accepted as permanent
  debt: when the suppression expired it still did not fail the gate. It is now new.
- A baseline of a newer report schema is rejected instead of being half understood.

### Security

- `templates/azure-pipelines.yml` explains how to protect the audit identity: read
  permissions per area rather than Project Collection Administrators, service connection
  authorized for this pipeline only, Branch control on `refs/heads/main`, branch policies on
  main, no Azure role beyond Reader. Without them anyone who can push a branch and queue the pipeline
  runs code with the token. It also warns that the committed baseline lists full-access
  token holders and inactive or guest administrators.
- `lab/Initialize-AdoScopeLab.ps1` refuses to reuse an existing project that it did not
  create (description is not the lab marker): it would have weakened that project's
  pipeline settings and added credential-shaped test data to it.

### Changed (reports, checks, template)

- `templates/azure-pipelines.yml` pinned to the commit of release v0.5.0.
- SEC005 also requires `enforceJobAuthScopeForReleases`: `enforceJobAuthScope` limits
  non-release pipelines only, so a project with classic releases scoped to the whole
  organization passed clean. Expect new SEC005 findings (or a longer detail) against an
  existing baseline; contexts saved without the setting are unaffected (unknown, not off).
- **HTML report redesigned in the visual language of Azure DevOps** (Fluent 2 type ramp,
  neutrals and spacing; Azure blue for navigation; Azure DevOps status colors): warnings
  for incomplete coverage and for data more than 7 days older than the report, KPI tiles,
  severity and coverage bar charts, a category x severity matrix with stacked bars, an index
  of checks, then one collapsible block per check (Critical and High open) with why it
  matters and how to fix stated once (the rationale was never shown before; the remediation
  was repeated on every row) and the affected resources with their status (New, In
  baseline, Suppressed with its reason). Severities have a distinct icon shape and statuses
  an icon, so no information depends on color; all text meets WCAG AA (the former gray
  zero counts were 2.5:1). The filter bar shows how many checks and findings are visible;
  printing opens every block and states the active filters. Coverage lists disabled
  checks; suppressions show expiry, reason and match count.
- Console: findings grouped by check with the fix printed once, collection date as
  `yyyy-MM-dd HH:mm UTC`, disabled checks counted in the summary, stale suppressions listed
  under "Suppressions to review" with their reason.

### Fixed (reports, CI gate, coverage)

- A severity override in the wrong case (`critical`) was accepted, then compared
  case-sensitively: the CI gate never failed on those findings, and the HTML report sorted
  them last, uncolored, and dropped them from the severity filter. Severities are now
  validated case-sensitively (config and check files).
- A suppression with both `Fingerprint` and `ResourceId` suppressed every finding matching
  either, while the report showed only the fingerprint as its target. It is now rejected.
- Baseline: a finding without a project (AGT001 pools are built from project data) counted
  as Resolved after a run with fewer projects. It is now Unverified unless every project of
  the baseline is still in scope.
- Credential redaction turned the license name "Basic + Test Plans" into
  "[REDACTED] Test Plans" on the console (CST001): an Authorization header value now needs
  at least 8 characters.
- Baseline `Existing` counted suppressed findings while `New` did not, so the two never added
  up to the open findings shown next to them (46 + 0 against 45 open on the sample). Both
  now count open findings only.
- The HTML report failed (StrictMode) when every check was disabled.
- Baseline from a report of adoscope before 0.3.0 (no recorded project scope): a finding
  without project that disappeared counted as Resolved; it is now Unverified.
- `adoscope.ps1 -FailOn critical` (any casing other than the listed one) made every finding
  fail the build: the threshold lookup was case-sensitive and returned -1.
- `adoscope.ps1` exited 1 ("findings") when the module could not be loaded; it now exits 3
  like any other audit failure. Parameter errors still exit 1 (PowerShell rejects them
  before the script runs): the README says so.
- PersonalAccessTokens was Partial, with one placeholder per user, when no user's tokens
  could be read (identity not an organization administrator): IAM006-IAM008 looked almost
  clean. The collection is now Forbidden (or Failed) and the checks NotEvaluated.

## [0.5.0] - 2026-11-30

### Added

- SEC014 (Medium, CICD-SEC-6): service connection not used for `days` (default 90), from
  the new `ServiceConnectionUsage` collection (execution history of each connection, one call
  per connection). "No recorded use" is reported too, including connections created recently.
  An unreadable history makes the check Partial; a context saved by an earlier version leaves
  it NotEvaluated. Expect new findings against an existing baseline. Verified on the live lab
  (used and never-used connections, newest-first history); the lab gains `lab-generic-used`
  and the agentless pipeline `lab-usage`.
- `SECURITY.md`: private vulnerability reporting, supported versions, response times and
  what counts as a vulnerability. Issue templates for false positives, missing checks and
  bugs; blank issues are disabled, questions go to Discussions.

## [0.4.1] - 2026-11-30

### Added

- Published to the [PowerShell Gallery](https://www.powershellgallery.com/packages/adoscope):
  `Install-PSResource adoscope`. The `release` workflow publishes on a version tag, after
  the tests, from the `psgallery` environment; the package holds the module, the
  `adoscope.ps1` wrapper and `tools/Measure-AdoScope.ps1` only (`tools/Publish-AdoScope.ps1`).
  The module code is the same as 0.4.0.

### Changed

- `templates/azure-pipelines.yml` pinned to the commit of release v0.4.0.
- `docs/sample-report.png` regenerated from the 0.4.0 sample report (it showed 0.3.0).

## [0.4.0] - 2026-11-30

### Security

- Console output, warnings and the `adoscope.ps1` error line no longer pass Azure Pipelines
  logging commands (`##vso[`, `##[`) or GitHub Actions workflow commands (`::` at line start)
  through to a CI log. Findings carry names anyone in the organization can choose (a PAT
  display name such as `##vso[task.setvariable ...]`), and the agent runs such text as a
  command. JSON, SARIF and HTML reports keep the original values.
- `templates/azure-pipelines.yml` runs with `-Quiet`: the reports are the published artifact.
- Service connections are reduced to the fields checks use (`id`, `name`, `type`,
  `authorization.scheme`, `authorization.parameters.authenticationType`) at collection time,
  like every other credential-bearing collection. The raw endpoint, with its `data` and
  `authorization.parameters`, was kept in saved contexts and JSON reports: Azure DevOps masks
  secret parameters today, but the guarantee no longer depends on it.

### Changed

- SEC013 reports extensions holding `vso.extension_manage` (install and uninstall extensions;
  it was ignored with the extension data-store scopes, now `vso.extension.*` only) and the
  high-privilege scopes without a `_write`/`_manage` suffix: `user_impersonation`,
  `vso.tokens`, `vso.tokenadministration`, `vso.pipelineresources_use`. Expect new findings
  against an existing baseline: they are real, do not regenerate the baseline to hide them.
- HYG001 remediation: disabling a pipeline stops its runs but keeps its permissions, so it
  stays reported; delete it instead.
- `build.ps1` requires PowerShell 7.4.6 (PSScriptAnalyzer 1.25 refuses older versions); the
  module still runs on 7.2.
- `templates/azure-pipelines.yml` pinned to the commit of release v0.3.1.
- IAM008 remediation: global tokens stop working in Azure DevOps Services on 2027-01-27.
- IAM007 and IAM008 verified on a live organization (30 of 33 checks); the global-token
  shape (`targetAccounts = null`) is now observed, not inferred. SEC006 cannot be tested on
  Azure Repos pipelines (no fork settings there).

### Added

- `tools/Measure-AdoScope.ps1`: per collection, what the identity can read (status, HTTP
  error codes) and what it costs (items, seconds, requests, retries, throttling), plus a
  full run and per-check status and finding counts. Anonymous output (no names, no error
  text), to document minimum permissions and measure large organizations.
- A warning when the organization returns no visible project: the projects API answers 200
  with an empty list, not 403, to an identity without project read access.

### Fixed

- SEC003 compared every repository with every reviewer policy of the organization
  (quadratic): on a synthetic context with 5,550 items it took 2.8 s; it now indexes
  policies by project and repository (0.5 s, same findings).
- `lab/Initialize-AdoScopeLab.ps1 -WhatIf` listed every existing lab item as "would create":
  `ForEach-Object name` honours `-WhatIf` too and returned nothing. It now previews only
  what is missing.
- SEC006 reported fork exposure for a project whose pipeline settings could not be read,
  treating unknown settings as protections switched off. Such definitions are now skipped
  (the check is Partial when that collection is).
- PIP004 counted pre-deployment gates switched off (`gatesOptions.isEnabled = false`) as
  protection. Verified on synthetic definitions only: whether Azure DevOps keeps the gates of
  a disabled stage has not been observed on a live organization.
- Graph descriptors are escaped in URL paths (PAT inventory, administrator group
  memberships), as project names already were.

## [0.3.1] - 2026-11-28

### Changed

- `templates/azure-pipelines.yml` fetches adoscope by the commit SHA of release v0.3.0
  (verified after checkout) instead of by tag, which can be moved.
- README reorganized: install from a release tag, how it works, output formats,
  permissions, corrected live-verification count (28 of 33 checks).
- Sample HTML report generated from the synthetic fixtures (`docs/sample-report.html`, kept
  current by the docs test) and its screenshot in the README.
- HTML report: dates shown as `yyyy-MM-dd HH:mm UTC`; OWASP ids no longer wrap.

### Fixed

Found by an independent code review, each reproduced before the fix:

- An offline context without a `Projects` collection crashed the report ("Cannot index
  into a null array") instead of reporting every check NotEvaluated.
- Dates in IAM006/IAM007 details, suppression expiry and the stale-context warning followed
  the host culture (a th-TH host printed year 2569); now always `yyyy-MM-dd`.
- Disabling every check, or a `-CheckPath` folder without checks, failed with a parameter
  binding error.
- `adoscope.ps1 -PassThru` returned nothing; it now returns the report.
- One agent pool whose agents could not be read (403) discarded all pools and made
  AGT001–AGT003 NotEvaluated; now only that pool is marked and the collection is Partial.
- Baseline `New` counted suppressed findings that the CI gate does not block.

## [0.3.0] - 2026-11-28

### Changed

- **Baseline: "Resolved" now needs proof.** A baseline finding that is gone counts as
  resolved only if its check is fully evaluated, its project is in scope and its
  parameters are unchanged; otherwise it is counted as `Unverified` (report, console,
  HTML). Before, a 403 on service connections turned their findings into "resolved".
- **AGT001 without `trustGroups` is NotEvaluated** instead of a clean "Evaluated": it
  cannot find anything unconfigured. `adoscope.ps1` therefore exits 2 by default until
  `trustGroups` are set or AGT001 is disabled. New optional check metadata
  `RequiredParameters`.
- **Config parameter values are validated** before any API call (type from the default,
  positive numbers, plus check rules through optional `Validate` metadata: AGT001,
  AGT002, REL001). For example `HYG001.days = -30` was accepted before.
- Reports carry their provenance: `Scope` (`CollectedAt`, `Mode` Live/Offline, analyzed
  projects) and `SchemaVersion`; console and HTML show the collection date. Offline
  contexts older than 7 days print a warning. Saved contexts carry `SchemaVersion`; a
  context from a newer adoscope is rejected.
- Unreadable data is explained: each report collection has `Source` (the API called) and
  `AffectedChecks`; the console lists them under "Data not fully read", the HTML in the
  Collections table. README: how to operate the gate safely (pinning, review of config,
  baseline and suppressions, confidentiality and retention of reports).

### Added

- **Personal access token inventory** (`PersonalAccessTokens`, Token Admin API, metadata only):
  **IAM006** (High) full-access token, **IAM007** (Medium) lifetime above `maxDays` (90),
  **IAM008** (Medium) token valid in all organizations. Verified live.
- **OWASP Top 10 CI/CD Security Risks** mapping: optional `Standards` check metadata
  (validated), shown in HTML, SARIF rule tags and `docs/checks.md`; every security check is mapped.

- **SEC013** (Medium): third-party marketplace extension with write, execute or manage
  scopes (`Extensions` collection; host `extmgmt.dev.azure.com` added to the allow-list).
  `vso.extension.*` scopes (the extension's own data) are ignored. Verified live by
  installing and removing a marketplace extension.
- **AGT003** verified live with a temporary agent (registered, stopped, removed).
- Classic build and release in the lab: PIP003, PIP004, PIP005 and SEC012 verified live and
  added to the nightly lab check (15 expected findings). SEC005 verified live once.
- `lab/lab.config.psd1`: the lab check skips HYG001/HYG002, which would start reporting the
  never-run lab resources after 90/180 days and fail the nightly job on their own.

### Fixed

- **AGT001** no longer reports empty agent pools (the built-in `Default` pool, shared by
  every project, has no agents). Found by running the checks on real data with lowered
  thresholds.

## [0.2.0] - 2026-11-28

### Added

- Classic release pipeline checks (`ReleaseDefinitions` collection, `vsrm` service):
  - **PIP004** (High): production stage of a classic release without manual approval or gates.
  - **PIP005** (Medium): release creator can approve their own production deployment.
  - **SEC012** (Critical): credential stored as a plain-text release or stage variable.
- Test that fails when a parameter of `Invoke-AdoScope` is not forwarded by `adoscope.ps1`.
- CI badge in the README; project and license links in the module manifest.

### Changed

- **AGT002** default minimum agent version raised from 4.0.0 to **5.0.0**: Microsoft only
  patches 5.x agents and publishes no new 4.x versions. Lower `minimumVersion` for hosts
  that cannot run .NET 10 yet.
- **SEC009/SEC011** no longer flag names that point to a credential instead of holding one
  (`TokenEndpoint`, `PasswordPolicyUrl`, `ClientSecretId`; configurable `nameExclusions`).
  A credential-shaped value is still always reported.
- IAM001 and IAM004 share one implementation (no behavior change).

### Fixed

- `docs/checks.md` staleness test failed on Windows checkouts (CRLF line endings).

## [0.1.0] - 2026-11-27

First public version: 26 checks (security, identity, pipelines, agents, hygiene, cost,
reliability), GET-only collection with host allow-list and credential redaction, honest
coverage (NotEvaluated / Partial), console, JSON, SARIF 2.1.0 and HTML reports, CI wrapper
with exit codes, configuration with expiring suppressions, baseline gate, parallel
collection, nightly lab verification.

[Unreleased]: https://github.com/cescomar/adoscope/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/cescomar/adoscope/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/cescomar/adoscope/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/cescomar/adoscope/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/cescomar/adoscope/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/cescomar/adoscope/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/cescomar/adoscope/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/cescomar/adoscope/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/cescomar/adoscope/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/cescomar/adoscope/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/cescomar/adoscope/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/cescomar/adoscope/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/cescomar/adoscope/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/cescomar/adoscope/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/cescomar/adoscope/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/cescomar/adoscope/releases/tag/v0.1.0
