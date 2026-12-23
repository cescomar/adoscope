# adoscope design

The problem, the decisions that shape the tool and what they cost. Field-level detail is in
[SPEC.md](SPEC.md); usage in the [README](README.md) and [docs/guide.md](docs/guide.md).

## Problem

In Azure DevOps the credentials and deployment gates of CI/CD live in organization
configuration, not in code: service connections, variable groups, environments and their
checks, branch policies, agent pools, personal access tokens. That configuration is changed
in the web UI and is not versioned in Git, so a misconfiguration there (a production service
connection open to every pipeline, a secret stored as plain text, a production environment
without approval) is not seen by a pull request review. Such settings map to several of the
[OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/).
Microsoft's AzSK.ADO scanner, the usual answer, was retired on 1 August 2026.

An auditor for this has to run with an identity that can read almost everything in the
organization. That shapes the design more than anything else.

## Goals

1. **Safe to run with a privileged identity.** It cannot change anything in Azure DevOps
   and keeps secret values out of everything it writes. Reports still hold organization
   data (resource names, user e-mails) and must be kept private.
2. **Honest.** Missing, forbidden or uninterpretable data is never reported as compliant.
3. **Reproducible.** The same context, checks, parameters and facts give the same check
   results, offline. Report time and the expiry of suppressions and baselines are evaluated
   at run time.
4. **Gate-able.** Stable finding identities, baselines, expiring suppressions and exit codes
   so a pipeline can fail on new risk only.
5. **No runtime dependencies**, cross-platform.

## Non-goals

- Azure DevOps Server (different URLs, authentication, API versions).
- Scanning repository content for secrets.
- Analyzing pipeline YAML: that is [adotaint](https://github.com/cescomar/adotaint), whose
  results adoscope consumes as facts.
- Fixing anything. adoscope reports; people remediate.
- Sandboxing custom checks. `-CheckPath` loads PowerShell scripts, trusted like the module
  itself.

## Architecture

```mermaid
flowchart LR
  Auth[Resolve auth<br/>Entra token or PAT] --> Client
  Config[Config<br/>validated before any call] --> Collect
  Client[HTTP client<br/>GET only, host allow-list] --> Collect[Collectors<br/>only those enabled checks need]
  Collect --> Ctx[Context<br/>plain data, savable]
  Saved[Saved context] --> Ctx
  Facts[adotaint facts] --> Checks
  Ctx --> Checks[Checks<br/>pure, never call the API]
  Checks --> Status[Findings + per-check status]
  Baseline[Previous report or baseline] --> Status
  Status --> Out[Console, JSON, SARIF, HTML<br/>adoscope.ps1 exit code]
```

## Key decisions

| Decision | Rejected alternative | Why |
|---|---|---|
| One HTTP client that rejects every method but GET, sends credentials only over HTTPS to a fixed list of Azure DevOps hosts and follows no redirects. Pagination appends the continuation token to the original URI instead of following a server-provided link. Entra tokens come from Azure CLI or Az, never from this client | Rely on the caller granting a read-only identity | Read-only rights are rarely available for organization-wide data, so the audit identity is often an administrator. Safety has to hold by construction, not by configuration |
| Collection produces a plain-data **context**; checks only read it | Checks query the API as they need data | Checks become pure functions: offline tests on fixtures, replay of a saved context. Collected data is shared by every check, and list responses used by several collections are cached. Time-based checks measure from `CollectedAt`, so a replay gives the same check results |
| Enabled checks end in one of four states (`Evaluated`, `Partial`, `NotEvaluated`, `Error`); disabled checks are listed as `Disabled`. `UnreadProjects` per collection, `ExpectedProjects` | A list of findings only | A 403, a project hidden from the token or a check with no configuration would otherwise read as clean. For an audit, a false "clean" is worse than a false positive |
| A check is one data file: metadata (severity, rationale, remediation, OWASP mapping, parameters, required collections) and a `Test` script block | Class hierarchy or plugin API | Metadata is validated at load, drives which collectors run, and generates [docs/checks.md](docs/checks.md); a reviewer reads one file per rule |
| Fingerprint = SHA-256 of the lowercased compact JSON `["v2", CheckId, ProjectId, ResourceId, Key]` (project name when the id is unknown; canonical definition in [SPEC.md §5](SPEC.md#finding)); one finding per item to fix | Fingerprint by names, or one finding per resource | Renames keep suppressions and baselines valid. With v2 fingerprints, an accepted variable or setting cannot hide a new secret in the same group. Suppressions by resource id or legacy fingerprint still cover every item of the resource |
| A baseline finding counts as **resolved** only if the check was fully evaluated, its project is in scope (for a finding without project, every baseline project), its parameters are unchanged, the context is not older than the baseline and its resource is still listed; without the last, **removed** (deleted or no longer visible), without any other, **unverified** | Diff of fingerprints | A narrower scope, a 403, a changed threshold or stale data is not a remediation, and neither is a resource the identity can no longer see |
| Suppressions need a reason and an expiry; configuration errors stop the run before collection starts (the enterprise wrapper makes one identity check first) | Free-form ignore lists | Accepted risk expires and is reviewed again; a typo cannot silently disable a check mid-audit |
| Variable values discarded at collection; console and CI log text sanitized (`##vso[`, `##[`, leading `::`, control characters) | Redact at output time | What is never held cannot leak. Collected names are free text that an attacker may control, and a CI agent would run them as logging commands |
| Pipeline code evidence comes from an adotaint **facts file** with a versioned JSON schema, matched by repository id and YAML path | Parse YAML inside adoscope | Static analysis needs its own engine (Go), release cycle and trust boundary. Facts are read each run, never saved into a context, and their revision and date appear in reports |
| PowerShell 7.2+, no runtime dependencies | Go or Python | Target users run audits from Azure DevOps agents and admin workstations, reuse Azure CLI or Az sessions, install from the PowerShell Gallery. Cost: weaker typing and slower execution, mitigated by `Set-StrictMode -Version Latest`, PSScriptAnalyzer and parallel collection |

## Concurrency and failure handling

- Projects are collected in parallel (`ForEach-Object -Parallel`, `-ThrottleLimit` 1..16,
  default 4).
- Throttling (429), transient server errors (500, 502, 503, 504) and dropped connections are
  retried up to five attempts with exponential backoff and jitter, never sooner than
  `Retry-After`. A rejection asking for more than 300 seconds fails the request; a
  throttling hint on a successful response keeps the data and pauses at most 300 seconds.
- Azure CLI and Az tokens are renewed during long audits from the source the audit started
  with.
- A failed collection degrades only the checks that need it (`NotEvaluated` or `Partial`,
  naming the API). A check that throws is `Error`; the others still run.
- Failing to list projects, or an explicit project scope that does not exist, stops the
  audit (exit 3): without a project list no coverage statement would be true.

## Verification

- Offline Pester tests on synthetic fixtures, on Windows, Linux and macOS, with a coverage
  floor, plus PSScriptAnalyzer. Generated documentation fails the tests when stale.
- A live lab (`lab/`) seeds a disposable project with resources the checks must and must not
  flag. A read-only nightly job compares the findings with the expected list.
- Release qualification builds the package from a commit, installs it next to a rebuild of
  the previous release in isolation, and checks the CLI offline before publishing the same
  bytes.

## Limitations and open questions

- adoscope sees what its identity sees. A successful list can still omit hidden projects or
  resources: release decisions need an independently approved inventory (the enterprise
  gate in [docs/guide.md](docs/guide.md#protected-enterprise-gate-azure-pipelines-opt-in)).
- Some checks are covered by offline tests only, because the lab cannot reproduce their
  conditions (listed in [docs/guide.md](docs/guide.md#limitations)).
- Minimum permissions per collection have not been verified with a non-administrator
  identity.
- Scale: on a synthetic context with 5,550 items all checks run in 3.5 s, linearly. Collection
  dominates: an organization with 300 projects, 3,000 repositories, 1,000 service
  connections and 1,000 users needs roughly 10,000 requests, about 10 to 15 minutes at
  `-ThrottleLimit 4` before throttling. That figure is an estimate
  ([SPEC.md §4](SPEC.md#4-azure-devops-api-notes)); `tools/Measure-AdoScope.ps1` measures a
  real organization.
