# Security policy

adoscope runs with credentials that can often read an entire Azure DevOps organization.
A defect that leaks those credentials or the data they read is treated as a vulnerability.

## Supported versions

Only the latest release receives security fixes. Upgrade before reporting.

## Reporting a vulnerability

Do not open a public issue. Report it privately through
[GitHub private vulnerability reporting](https://github.com/cescomar/adoscope/security/advisories/new)
(Security tab > Report a vulnerability).

Include the version, the command you ran and how to reproduce the problem. Never include real
tokens, saved contexts or reports from a real organization: use synthetic data or redact them.

You can expect an acknowledgement within 7 days and a fix or an assessment within 30 days.
Once a fix is released, the advisory is published with credit to the reporter, unless you
prefer otherwise.

## In scope

- Credentials (tokens, PATs) sent to a host that is not Azure DevOps, written to disk, or
  shown in console output, errors, logs or reports.
- Secret values (variables, service connection parameters) kept in saved contexts or reports.
- Any request other than GET, or a redirect that is followed.
- Injection through organization data: CI logging commands in console output, HTML or script
  injection in the HTML report, malformed SARIF or JSON.
- A configuration, baseline or saved context file that runs code when loaded.
- Data that cannot be read being reported as a passed check.

## Out of scope

- Findings about your Azure DevOps organization: those are what adoscope reports.
- Missing checks or false positives: open an issue with the matching template.
