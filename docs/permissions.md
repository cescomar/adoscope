# Permissions and token scopes

adoscope only sends GET requests to Azure DevOps (`Invoke-AdoScopeRequest` refuses any other
method). The identity behind the token can still do whatever its permissions allow, and some
read APIs are documented with scopes that also allow changes. This page lists, per collection,
the endpoint it reads and the scope Microsoft documents for it, so you can give the audit identity
no more than it needs.

A collection is only read when an enabled check needs it: disabling checks in the config
(`Checks = @{ Disabled = @('IAM006', ...) }`) also stops the reads, and the scopes, below them.
Explicit read failures cause a coverage gap (Partial or NotEvaluated). Filtered lists can
still succeed. The optional enterprise runner also reads `_apis/connectionData` with the
same bearer token to verify the authenticated Azure DevOps identity. Reconcile expected
projects and critical resources against an independently approved inventory (see the [guide](guide.md#protected-enterprise-gate-azure-pipelines-opt-in)).

## Scopes that can also change or revoke

| Scope | Documented for | Checks that need it | How to avoid it |
|---|---|---|---|
| `vso.tokenadministration` (view **and revoke** tokens) | Token Admin: personal access tokens of each user ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/tokenadmin/personal-access-tokens/list)) | IAM006, IAM007, IAM008, IAM009 (collection `PersonalAccessTokens`) | Run these checks with a separate, short-lived identity, or disable them. The API also requires an organization administrator. |
| `vso.environment_manage` (read **and manage** environments) | Environments list ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/environments/list)) and deployment records ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/environmentdeployment-records/list)), even for GET | PIP001, PIP002 (`Environments`), PIP006 (`EnvironmentPermissions`), PIP008 (`GateProfiles`), PIP009, PIP010, SEC019 (`EnvironmentDeployments`) | Disable these checks, or accept the scope for a token used only by adoscope. PIP009/PIP010 also run without deployment records when production is declared in their parameters (Partial). |

## Matrix

PAT scope as documented on each REST page (API version 7.1). With an Entra ID token (workload
identity federation, Azure CLI) scopes do not apply: what counts is the identity's permissions
and resource roles in Azure DevOps.

| Collection | Endpoint | Documented scope |
|---|---|---|
| Projects | `_apis/projects` | `vso.project` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/core/projects/list)) |
| BuildDefinitions, Builds | `{project}/_apis/build/definitions`, `builds` | `vso.build` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/build/definitions/list)) |
| BuildGeneralSettings | `{project}/_apis/build/generalsettings` | `vso.project` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/build/general-settings/get)) |
| ServiceConnections | `{project}/_apis/serviceendpoint/endpoints` | `vso.serviceendpoint` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/serviceendpoint/endpoints/get-service-endpoints)) |
| ServiceConnectionUsage | `{project}/_apis/serviceendpoint/{id}/executionhistory` | not documented on a public page |
| VariableGroups | `{project}/_apis/distributedtask/variablegroups` | `vso.variablegroups_read` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/variablegroups/get-variable-groups)) |
| SecureFiles | `{project}/_apis/distributedtask/securefiles` (metadata, never a download ticket) | `vso.securefiles_read` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/securefiles/get-secure-files)) |
| Pipeline permissions (ServiceConnections, VariableGroups, SecureFiles, EnvironmentPermissions, QueuePermissions) | `{project}/_apis/pipelines/pipelinepermissions/...` | `vso.build` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/approvalsandchecks/pipeline-permissions/get)) |
| Environments, EnvironmentPermissions, EnvironmentDeployments | `{project}/_apis/distributedtask/environments`, `.../environmentdeploymentrecords` | `vso.environment_manage` (see above) |
| GateProfiles | environments, queues, service connections declared in PIP008 `resourceProfiles`, `{project}/_apis/pipelines/checks/configurations` | `vso.environment_manage`, `vso.agentpools`, `vso.serviceendpoint`, `vso.build` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/approvalsandchecks/check-configurations/list)) |
| Repositories, RepositoryActivity, BranchRefs, PullRequests | `{project}/_apis/git/...` | `vso.code` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/repositories/list)) |
| Policies | `{project}/_apis/policy/configurations` | `vso.code` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/policy/configurations/list)) |
| AgentQueues, QueuePermissions, AgentPools | `{project}/_apis/distributedtask/queues`, `_apis/distributedtask/pools`, agents | `vso.agentpools` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/pools/get-agent-pools)) |
| UserEntitlements | `vsaex: _apis/userentitlements` | `vso.memberentitlementmanagement` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/memberentitlementmanagement/user-entitlements/search-user-entitlements)) |
| AdminGroups | `vssps: _apis/graph/groups`, `graph/users`, `graph/memberships`, `_apis/identities` (names of service identities) | `vso.graph` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list)); identities: `vso.identity` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/ims/identities/read-identities)) |
| ReleaseDefinitions | `vsrm: {project}/_apis/release/definitions` | `vso.release` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/release/definitions/list)) |
| Extensions | `extmgmt: _apis/extensionmanagement/installedextensions` | `vso.extension` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/extensionmanagement/installed-extensions/list)) |
| PersonalAccessTokens | `vssps: _apis/tokenadmin/personalaccesstokens/{user}` | `vso.tokenadministration` (see above) |
| GitPermissions | `_apis/accesscontrollists/{namespace}`, `vssps: _apis/identities` | ACLs: no scope documented per operation; identities: `vso.identity` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/ims/identities/read-identities)) |
| AuditStreams | `auditservice: _apis/audit/streams` | `vso.auditlog` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams)) |
| Feeds, FeedPermissions | `feeds: _apis/packaging/feeds`, `.../permissions` | `vso.packaging` ([doc](https://learn.microsoft.com/en-us/rest/api/azure/devops/artifacts/feed-management/get-feeds)) |

Besides scopes, Azure DevOps applies permissions and resource roles: lists of service
connections, variable groups, secure files, environments, queues and feeds return only what the
identity may see. A report from an identity that cannot see everything is not a report of the
whole organization.
