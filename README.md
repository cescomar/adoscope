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

Abridged console output on the synthetic test organization (`tests/Fixtures`):

```
adoscope 0.17.0 - organization 'contoso-sample' - data collected 2026-06-01 00:00 UTC (Offline), 3 project(s)

Critical (3)
  [SEC011] Credential stored as a plain-text variable in a pipeline definition (1)
    - api/api-never-new: Variable 'Endpoint' is not marked secret (value matches a credential format).
    Fix: If the value is a credential: revoke and rotate it now, then store the new one as a secret pipeline variable (lock icon), in a variable group linked to Azure Key Vault, or replace it with a service connection using workload identity federation. If it is not (a name-only match such as a lifetime or a setting), add the name to nameExclusions in the config or suppress the finding with a reason.
  ...

High (38)
  [SEC001] Service connection authorized for all pipelines (1)
    - web/web-azure-secret: Service connection 'web-azure-secret' (type azurerm) is open to every pipeline in the project. It is also shared with project(s): api.
    Fix: In Project settings > Service connections > Security, disable "Grant access permission to all pipelines" and authorize only the pipelines that need it. Add approvals and checks for production connections.
  ...

Coverage gaps (18)
  [AGT001] NotEvaluated: Not configured: set Checks.Parameters.AGT001.trustGroups in the config, or disable AGT001.
  ...

Summary - Critical: 3, High: 38, Medium: 38, Low: 8, Info: 0 | suppressed: 1 | checks: 36/54 fully evaluated, 1 disabled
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
  independently approved inventory for release decisions (see the
  [enterprise gate](docs/guide.md#protected-enterprise-gate-azure-pipelines-opt-in)).

## What it checks

55 checks. Full list with rationale, remediation, data source, OWASP mapping and
parameters: **[docs/checks.md](docs/checks.md)**.

| Area | Examples |
|---|---|
| Credentials | plain-text secrets in variables; service connections, secret variable groups and secure files open to every pipeline; client secrets instead of workload identity federation |
| Pipelines | production environments without approvals; release creators approving their own deployments; fork PR builds with secrets; untrusted input reaching scripts of production pipelines (with adotaint facts) |
| Code and extensions | default branches without required review or build validation; branch policy bypasses; overprivileged build service identities; extensions with write scopes or pipeline decorators |
| Identity | too many or inactive administrators; organization not connected to Microsoft Entra ID; personal access tokens with full access or long lifetimes |
| Agents | self-hosted pools shared across trust groups or open to every pipeline; job tokens left on self-hosted agents; outdated agents |
| Hygiene, cost, reliability | unused pipelines and repositories; paid licenses of inactive users; pipelines that fail too often |

Parameters of individual checks and the adotaint facts integration: [docs/guide.md](docs/guide.md#check-parameters-and-pipeline-facts).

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
az login    # example: any of the sources above works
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

Throughput, permissions per collection and how to check what an identity can read:
[docs/guide.md](docs/guide.md#throughput-and-permissions).

## Documentation

| Document | What |
|---|---|
| [DESIGN.md](DESIGN.md) | Problem, goals and non-goals, architecture, key decisions and their trade-offs |
| [docs/guide.md](docs/guide.md) | Check parameters, adotaint facts, CI gate, enterprise gate, configuration, development, limitations |
| [docs/checks.md](docs/checks.md) | Every check: rationale, remediation, data source, OWASP mapping, parameters |
| [docs/permissions.md](docs/permissions.md) | Endpoint and token scope of every collection |
| [docs/migrating-from-azsk-ado.md](docs/migrating-from-azsk-ado.md) | AzSK.ADO controls mapped to adoscope checks |
| [SPEC.md](SPEC.md) | Full specification: data model, API notes, check catalog, conventions |
| [CHANGELOG.md](CHANGELOG.md) | Release history and upgrade notes |

## License

[MIT](LICENSE)
