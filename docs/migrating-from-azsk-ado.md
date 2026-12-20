# Migrating from AzSK.ADO

The Microsoft **AzSK.ADO** module (ADO Security Scanner) was scheduled for retirement on
1 August 2026 ([ADOScanner-docs](https://github.com/azsk/ADOScanner-docs)). adoscope covers
part of the same ground with a different model. This page maps each of the 170 AzSK.ADO
control definitions to adoscope, so you can see what carries over, what changes and what
you need to cover elsewhere before you retire your AzSK.ADO scans.

The mapping compares the control definitions and logic of AzSK.ADO at commit
[`270273d`](https://github.com/azsk/ADOScanner/tree/270273d95d0e9426a501888abf849c3caf064010/src/AzSK.ADO/Framework/Configurations/SVT/ADO)
with the checks of adoscope 0.17.0. It is a static review, not a side-by-side scan. When in
doubt a control is marked *Partial* or *Not covered*. Found a wrong row? Open an issue.

## Coverage at a glance

| Coverage | Controls | Meaning |
|---|---:|---|
| Equivalent | 16 | adoscope checks the same condition for the same risk. Default thresholds and severities may differ: see the note and [Severity and CI](#severity-and-ci) |
| Partial | 54 | Overlap, with the difference explained in the note. Keep a separate control for what is missing |
| Not covered | 86 | adoscope does not check it. A related check, if any, is named in the note |
| Manual in AzSK | 14 | AzSK.ADO did not automate it either; the note names any adoscope check that helps |

`ADO_Project_DP_Enable_Credentials_And_Secrets_Policy` was already disabled in AzSK.ADO.

The largest families that adoscope does **not** check:

- inherited permissions on build and release definitions, service connections, agent pools,
  variable groups and repositories;
- permissions of broad groups (Contributors, Project Valid Users) on agent pools and
  variable groups, and broad groups as approvers;
- branch control, template and approval checks on variable groups;
- inactive release pipelines, agent pools, variable groups, feeds, packages and secure files;
- classic (type `azure`) service connections, the Microsoft Entra ID connection of the
  organization, shared extensions, the external package protection setting of feeds;
- secret push protection, OAuth token access of classic agent jobs, secrets in agent capabilities.

## Migration steps

1. **Keep the evidence.** Archive the last AzSK.ADO results, attestations and organization
   policy before you stop the scans. Attestations are not imported (see below).
2. **Configure the scope.** Choose the identity, the projects (`Projects` and
   `ExpectedProjects`) and the thresholds in `adoscope.config.psd1` ([Configuration](../README.md#configuration),
   [permissions](permissions.md)). The example below keeps the AzSK.ADO defaults where they differ.
3. **Run without a gate.** With PowerShell 7.2+ and credentials set (for example `az login`):
   ```powershell
   ./adoscope.ps1 -Organization fabrikam -ConfigPath ./adoscope.config.psd1 -JsonPath ./report.json -SarifPath ./report.sarif -FailOn None
   ```
4. **Close the coverage gaps.** Exit 2 means some checks could not be fully evaluated: set
   `AGT001.trustGroups`, pass `-PipelineFactsPath` for AGT005 and PIP010 or disable them, and
   grant the missing read permissions listed in the report. Exit 3 is an audit error.
5. **Compare.** For each AzSK.ADO control you relied on, check the table below. Give an
   owner to every *Partial* and *Not covered* control you still need.
6. **Accept debt explicitly.** Review the findings, then commit a baseline or add suppressions
   with a reason and an expiry date for the new fingerprints.
7. **Turn on the gate** in your pipeline ([Use in CI](../README.md#use-in-ci)) with the
   severity threshold you choose.

### Configuration that keeps AzSK.ADO behavior where it differs

```powershell
@{
    Organization = 'fabrikam'
    Checks = @{
        Parameters = @{
            IAM001 = @{ maxMembers = 6 }    # AzSK: at most 6 Project Collection Administrators
            IAM004 = @{ maxMembers = 6 }    # AzSK: at most 6 Project Administrators
            HYG001 = @{ days = 180 }        # AzSK: build pipeline inactive after 180 days
            SEC014 = @{ days = 180 }        # AzSK: service connection inactive after 180 days
            IAM007 = @{ maxDays = 180 }     # AzSK: personal access token valid at most 180 days
            # AzSK checked branch control and templates too: require them for production targets.
            PIP008 = @{ profiles = @{ production = @('approval', 'branchControl', 'template') } }
        }
        # Same severity as AzSK.ADO for checks that would no longer fail a High threshold.
        Severity = @{ PIP007 = 'Medium'; SEC014 = 'High'; AGT006 = 'High'; AGT007 = 'High' }
    }
}
```

PIP008 checks service connections only when they are listed by ID, for example
`resourceProfiles = @{ production = @('<project GUID>/endpoint/<connection GUID>') }`.
One adoscope check can cover several AzSK.ADO controls with different severities: raise a
severity only after checking the rows it affects.

## Severity and CI

In 18 of the mapped rows the adoscope check has a lower default severity than the
AzSK.ADO control. With the default threshold (`-FailOn High`) a pipeline that failed on these
AzSK.ADO controls may pass with adoscope. Exit 1 (findings at or above the threshold) takes
precedence over exit 2 (incomplete coverage).

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity |
|---|---|---|
| `ADO_Organization_DP_Dont_Allow_Public_Projects` | High | [SEC004](checks.md#sec004) Medium |
| `ADO_Organization_SI_Review_Installed_Extensions` | High | [SEC013](checks.md#sec013) Medium |
| `ADO_Organization_SI_Review_Auto_Injected_Extensions` | High | [SEC024](checks.md#sec024) Medium |
| `ADO_Organization_AuthZ_Remove_Inactive_Guest_Users` | High | [CST001](checks.md#cst001) Medium |
| `ADO_Organization_AuthZ_Restrict_Broader_Group_Access_on_Feed` | High | [SEC022](checks.md#sec022) Medium |
| `ADO_Organization_DP_Disable_Creation_Of_Classic_Pipeline` | Medium | [PIP007](checks.md#pip007) Low |
| `ADO_Project_AuthZ_Set_Visibility_Private_Or_Enterprise` | High | [SEC004](checks.md#sec004) Medium |
| `ADO_Project_DP_Disable_Creation_Of_Classic_Pipeline` | Medium | [PIP007](checks.md#pip007) Low |
| `ADO_Build_DP_Review_Inactive_Build` | Medium | [HYG001](checks.md#hyg001) Low |
| `ADO_ServiceConnection_AuthN_Use_Secure_Auth_Method` | High | [SEC023](checks.md#sec023) Low |
| `ADO_ServiceConnection_DP_Review_Inactive_Connection` | High | [SEC014](checks.md#sec014) Medium |
| `ADO_AgentPool_AuthZ_Dont_Enable_Auto_Provisioning` | High | [AGT006](checks.md#agt006) Low |
| `ADO_AgentPool_AuthZ_Dont_Grant_All_Pipelines_Access` | High | [AGT004](checks.md#agt004) Medium |
| `ADO_AgentPool_DP_Enable_Auto_Update` | High | [AGT007](checks.md#agt007) Low |
| `ADO_Repository_DP_Inactive_Repos` | Medium | [HYG002](checks.md#hyg002) Low |
| `ADO_Feed_AuthZ_Restrict_Broader_Group_Access` | High | [SEC022](checks.md#sec022) Medium |
| `ADO_Feed_AuthZ_Dont_Grant_BuildSvcAcct_Permission` | High | [SEC022](checks.md#sec022) Medium |
| `ADO_Environment_AuthZ_Dont_Grant_All_Pipelines_Access` | High | [PIP006](checks.md#pip006) Medium |

## How the concepts map

| AzSK.ADO | adoscope |
|---|---|
| `Get-AzSKADOSecurityStatus -OrganizationName <org> -ProjectNames <list>` | `Invoke-AdoScope -Organization <org>`, with `Projects` in the config to limit project-level data. Organization-level data (users, tokens, pools, feeds) is always read for the whole organization |
| `-ResourceTypeName` | No filter by resource type: `Checks.Disabled` excludes checks by ID |
| Organization policy and `ControlSettings.json` | `Checks.Parameters` (thresholds, patterns, profiles) and `Checks.Severity` |
| Attestation (`-ControlsToAttest`: Verify, Manual, Exception) | Not imported. Re-evaluate manual controls, keep the attestation records as evidence, and accept remaining findings with a reviewed baseline or suppressions with a reason and an expiry date |
| Fix scripts (`-PrepareForControlFix`, `Set-AzSKADOSecurityStatus`, `-UndoFix`) | None: adoscope is read-only and never changes the organization. Each finding explains how to fix it |
| Pipeline extension, Azure Function scanner | The CLI in a pipeline ([templates/azure-pipelines.yml](../templates/azure-pipelines.yml)) or any scheduler |
| SARIF logs | `-SarifPath` (SARIF 2.1.0, stable fingerprints) |
| Bug logging, compliance dashboards | Not built in: consume the JSON report (`-JsonPath`, [schema](schema/report.schema.json)) in your ticketing or BI tool |
| Per-resource scan results | One audit of the organization; data that could not be read is reported as incomplete coverage instead of passing |

Behaviors that differ on purpose:

- **Personal access tokens.** AzSK.ADO reviewed the tokens of the scanning user. adoscope
  reads the token metadata of the licensed users of the organization (IAM006–IAM009). This
  needs administrator rights and the token administration scope, which can also revoke
  tokens; the environments read uses `vso.environment_manage` ([permissions](permissions.md)).
  Use a dedicated, short-lived identity, or disable IAM006–IAM009 to skip the read. Users
  whose tokens cannot be read make the checks incomplete, not clean.
- **Pipeline settings.** adoscope reads the effective settings of each project. For
  organization-level settings it reports the projects where the protection is off, not
  whether the organization enforces it.
- **Selection by name.** Several pipeline checks select production targets by name
  (`productionPatterns`). Declare targets by ID where the check supports it (PIP008
  `resourceProfiles`, SEC019 and PIP009 `productionEnvironments`, PIP009 `criticalPipelines`).

## Control by control

The adoscope column shows each check's default severity. Notes say "AzSK" for AzSK.ADO defaults.

### Organization (39)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_Organization_AuthN_Use_AAD_Auth` | High | — | Not covered | Tenant connection not read; IAM005 only flags administrators with personal accounts |
| `ADO_Organization_AuthN_Disable_Guest_Users` | High | — | Not covered | External guest access policy not read |
| `ADO_Organization_DP_Dont_Allow_Public_Projects` | High | [SEC004](checks.md#sec004) Medium | Partial | Flags public projects; org policy setting not read |
| `ADO_Organization_AuthZ_Review_Guest_Members` | High | [IAM003](checks.md#iam003) High | Partial | Only guests in admin groups flagged, not all guests |
| `ADO_Organization_SI_Review_Installed_Extensions` | High | [SEC013](checks.md#sec013) Medium | Partial | Only non-trusted extensions holding risky OAuth scopes |
| `ADO_Organization_SI_Review_Shared_Extensions` | High | — | Not covered | Shared but not installed extensions are not read; SEC013 reviews installed ones |
| `ADO_Organization_AuthZ_Review_Extension_Managers` | High | — | Not covered | Extension manager permissions not read |
| `ADO_Organization_AuthZ_Review_Inactive_Users` | Medium | [CST001](checks.md#cst001) Medium | Partial | Only users with paid licenses (Basic, Basic+Test) |
| `ADO_Organization_AuthZ_Remove_Disconnected_Accounts` | Medium | — | Not covered | Entra-deleted accounts not detected |
| `ADO_Organization_AuthZ_Review_Group_Members` | High | [IAM001](checks.md#iam001) High | Manual in AzSK | IAM001 only counts PCA members; review stays manual |
| `ADO_Organization_Audit_Configure_Critical_Alerts` | Medium | [SEC020](checks.md#sec020) Medium | Manual in AzSK | SEC020 checks audit stream; alert rules not verified |
| `ADO_Organization_AuthZ_Dont_Use_Svc_Accounts` | High | — | Manual in AzSK |  |
| `ADO_Organization_AuthN_Use_ALT_Accounts` | High | — | Manual in AzSK |  |
| `ADO_Organization_AuthN_Use_ALT_Accounts_For_Admin` | High | — | Not covered | ALT account naming not checked |
| `ADO_Organization_AuthZ_Review_Project_Collection_Service_Accounts` | High | — | Not covered | PCSA membership not read; IAM010 covers admin groups only |
| `ADO_Organization_SI_Review_Auto_Injected_Extensions` | High | [SEC024](checks.md#sec024) Medium | Partial | Only decorators from unapproved publishers flagged |
| `ADO_Organization_AuthZ_Verify_Enterprise_Access_To_Projects` | Medium | — | Not covered | Enterprise access setting not read |
| `ADO_Organization_AuthZ_Enable_AAD_Conditional_Access_Policy` | Medium | — | Not covered | CAP validation policy not read |
| `ADO_Organization_DP_Disable_Anonymous_Access_To_Badges` | Low | — | Not covered | Badge setting not read |
| `ADO_Organization_SI_Limit_Variables_Settable_At_Queue_Time` | Medium | [SEC005](checks.md#sec005) High | Partial | Effective per-project value; org enforcement not distinguished |
| `ADO_Organization_AuthZ_Limit_Non_Release_Pipeline_Scope` | Medium | [SEC005](checks.md#sec005) High | Partial | Effective per-project value; org enforcement not distinguished |
| `ADO_Organization_AuthZ_Limit_Release_Pipeline_Scope` | Medium | [SEC005](checks.md#sec005) High | Partial | Effective per-project value; org enforcement not distinguished |
| `ADO_Organization_AuthZ_Limit_Pipeline_Scope_To_Referenced_Repos` | Medium | [SEC005](checks.md#sec005) High | Partial | Effective per-project value; org enforcement not distinguished |
| `ADO_Organization_AuthZ_Review_Invite_Users_Setting` | Medium | — | Not covered | Invite policy not read |
| `ADO_Organization_Backup_Audit_Logs` | Medium | [SEC020](checks.md#sec020) Medium | Manual in AzSK | SEC020 checks an enabled stream (external copy); retention not verified |
| `ADO_Organization_Enable_Audit_Stream` | Medium | [SEC020](checks.md#sec020) Medium | Partial | A backfilling stream counts as delivering; streams disabled by the system are reported |
| `ADO_Organization_AuthZ_Limit_Admin_Count` | Medium | [IAM001](checks.md#iam001) High | Partial | Default 5 (AzSK 6); counts all visible members, not only human users |
| `ADO_Organization_BCDR_Min_Admin_Count` | Medium | — | Not covered | No minimum admin count check |
| `ADO_Organization_AuthZ_Disable_OAuth_App_Access` | Medium | — | Not covered | OAuth app policy not read |
| `ADO_Organization_SI_Review_Requested_Extensions` | High | — | Not covered | Extension requests not read |
| `ADO_Organization_AuthN_Disable_SSH_Access` | Medium | — | Not covered | SSH policy not read |
| `ADO_Organization_AuthZ_Remove_Inactive_Guest_Users` | High | [CST001](checks.md#cst001) Medium | Partial | Inactive paid-license users incl. guests; Stakeholder guests missed |
| `ADO_Organization_AuthZ_Revoke_Admin_Access_for_Guest_Users` | High | [IAM003](checks.md#iam003) High | Partial | Admin groups limited to PCA and Project Administrators |
| `ADO_Organization_AuthZ_Revoke_Admin_Access_for_Inactive_Users` | High | [IAM002](checks.md#iam002) High | Partial | Admin groups limited to PCA and Project Administrators |
| `ADO_Organization_AuthZ_Disable_Request_Access` | Medium | — | Not covered | Request access policy not read |
| `ADO_Organization_AuthZ_Restrict_Broader_Group_Access_on_Feed` | High | [SEC022](checks.md#sec022) Medium | Partial | Broad publish/owner roles per feed; org feed-level inheritance not isolated |
| `ADO_Organization_AuthZ_Restrict_Feed_Create_Permission` | High | — | Not covered | Feed create permission not read |
| `ADO_Organization_SI_Protect_Private_Feeds_Impersonation` | High | — | Not covered | Protection setting not read; SEC021 checks upstream sources against an allow-list |
| `ADO_Organization_DP_Disable_Creation_Of_Classic_Pipeline` | Medium | [PIP007](checks.md#pip007) Low | Partial | Effective per-project value; org enforcement not distinguished |

### Project (27)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_Project_AuthZ_Set_Visibility_Private_Or_Enterprise` | High | [SEC004](checks.md#sec004) Medium | Equivalent |  |
| `ADO_Project_AuthZ_Review_Group_Members` | High | [IAM004](checks.md#iam004) Medium | Manual in AzSK | IAM004 only counts Project Administrators; review stays manual |
| `ADO_Project_DP_Disable_Anonymous_Access_To_Badges` | Low | — | Not covered | Badge setting not read |
| `ADO_Project_SI_Limit_Variables_Settable_At_Queue_Time` | Medium | [SEC005](checks.md#sec005) High | Equivalent | enforceSettableVar |
| `ADO_Project_AuthZ_Limit_Non_Release_Pipeline_Scope` | Medium | [SEC005](checks.md#sec005) High | Equivalent | enforceJobAuthScope |
| `ADO_Project_AuthZ_Limit_Release_Pipeline_Scope` | Medium | [SEC005](checks.md#sec005) High | Equivalent | enforceJobAuthScopeForReleases |
| `ADO_Project_AuthZ_Limit_Pipeline_Scope_To_Referenced_Repos` | Medium | [SEC005](checks.md#sec005) High | Equivalent | enforceReferencedRepoScopedToken |
| `ADO_Project_DP_Publish_Metadata_From_Pipeline` | Medium | — | Not covered | Artifact evaluation setting not read |
| `ADO_Project_AuthZ_Limit_Admin_Count` | Medium | [IAM004](checks.md#iam004) Medium | Partial | Default 5 (AzSK 6); counts all visible members, not only human users |
| `ADO_Project_BCDR_Min_Admin_Count` | Medium | — | Not covered | No minimum admin count check |
| `ADO_Project_AuthN_Use_ALT_Accounts_For_Admin` | High | — | Not covered | ALT account naming not checked |
| `ADO_Project_SI_Review_Author_Email_Validation_Policy` | Medium | — | Not covered | Author email policy not read |
| `ADO_Project_DP_Enable_Credentials_And_Secrets_Policy` | High | — | Not covered | Secret push protection not read (control disabled in AzSK) |
| `ADO_Project_Check_Inactive_Project` | Medium | [HYG001](checks.md#hyg001) Low, [HYG002](checks.md#hyg002) Low, [SEC014](checks.md#sec014) Medium | Partial | Inactive pipelines, repositories and connections; no project-level verdict |
| `ADO_Project_AuthZ_Revoke_Admin_Access_for_Guest_Users` | High | [IAM003](checks.md#iam003) High | Partial | Only Project Administrators group checked at project scope |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_Builds` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_Releases` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_SvcConn` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_Agentpool` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_VarGrp` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Revoke_Admin_Access_for_Inactive_Users` | High | [IAM002](checks.md#iam002) High | Partial | Only Project Administrators group checked at project scope |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_Env` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_Repo` | High | [SEC015](checks.md#sec015) High | Partial | Only bypass-policy grants (any principal); other broad permissions not checked |
| `ADO_Project_AuthZ_Restrict_Broader_Group_Access_on_SecureFile` | High | — | Not covered | Broad-group permissions on this resource not read |
| `ADO_Project_AuthZ_Limit_Build_Admin_Count` | Medium | — | Not covered | Build Administrators not read |
| `ADO_Project_DP_Disable_Creation_Of_Classic_Pipeline` | Medium | [PIP007](checks.md#pip007) Low | Equivalent | Build and release creation flags |
| `ADO_Project_SI_Apply_Secure_Policy_For_PRBuildTrigger_From_ForkedRepo` | High | [SEC006](checks.md#sec006) High | Partial | Evaluated per pipeline fork exposure, not project setting alone |

### Build (20)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_Build_DP_No_PlainText_Secrets_In_Definition` | High | [SEC011](checks.md#sec011) Critical | Partial | Pipeline variables only; task parameters not scanned |
| `ADO_Build_Config_Add_Static_Code_Analyzer` | High | — | Manual in AzSK |  |
| `ADO_Build_DP_Store_SecretFiles_in_Secure_Library` | Medium | — | Manual in AzSK |  |
| `ADO_Build_DP_Review_Inactive_Build` | Medium | [HYG001](checks.md#hyg001) Low | Equivalent | No run in 90 days by default (AzSK 180); set HYG001 days |
| `ADO_Build_AuthZ_Disable_Inherited_Permissions` | High | — | Not covered | Pipeline ACL inheritance not read |
| `ADO_Build_SI_Review_Variables_Settable_At_Queue_Time` | High | [PIP009](checks.md#pip009) High | Partial | Only pipelines deploying to production or listed in criticalPipelines |
| `ADO_Build_SI_Review_URL_Variables_Settable_At_Queue_Time` | High | [PIP009](checks.md#pip009) High | Partial | Production or criticalPipelines only; no URL-value logic |
| `ADO_Build_SI_Review_External_Sources` | High | — | Not covered | External repository sources not checked |
| `ADO_Build_SI_Dont_Use_Broadly_Editable_Task_Group` | High | — | Not covered | Task group permissions not read |
| `ADO_Build_SI_Dont_Use_Broadly_Editable_Variable_Group` | High | — | Not covered | Variable group permissions not read |
| `ADO_Build_AuthZ_Limit_Pipeline_Access` | Medium | [SEC005](checks.md#sec005) High | Partial | Project setting only; per-definition job authorization scope not checked |
| `ADO_Build_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Pipeline permissions not read |
| `ADO_Build_DP_Dont_Make_Secrets_Available_To_Forked_Builds` | High | [SEC006](checks.md#sec006) High | Equivalent | Pull request triggers and effective fork settings; not limited to private or organization-visible projects |
| `ADO_Build_DP_Do_Not_Use_Forked_Repo_With_Self_Hosted_Agent` | Medium | — | Not covered | Fork builds on self-hosted agents not correlated |
| `ADO_Build_DP_Disable_CI_On_External_Sources` | Medium | — | Not covered | CI/scheduled triggers on external repos not checked |
| `ADO_Build_AuthZ_Restrict_Access_To_OAuth_Token_For_Agent_Jobs` | Medium | — | Not covered | Classic OAuth token option not read; AGT005 is different |
| `ADO_Build_DP_Configure_YAML_CI_Triggers` | Medium | — | Not covered | CI branch filters not checked |
| `ADO_Build_DP_Verify_Default_Branch` | Medium | [SEC003](checks.md#sec003) Medium, [SEC017](checks.md#sec017) High | Partial | Repository default branch and critical branches (release/* by default), not the pipeline default branch |
| `ADO_Build_DP_Dont_Allow_Forked_PublicRepo_Builds_In_PrivateProjects` | High | [SEC006](checks.md#sec006) High | Partial | Flags fork secrets/token/no-comment, not fork builds per se |
| `ADO_Build_DP_Dont_Allow_Forked_Builds_Run_As_Regular_Builds` | High | [SEC006](checks.md#sec006) High | Equivalent | Full-access token for fork builds; not limited to private or organization-visible projects |

### Release (13)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_Release_DP_No_PlainText_Secrets_In_Definition` | High | [SEC012](checks.md#sec012) Critical | Partial | Release and stage variables only; task parameters not scanned |
| `ADO_Release_DP_Review_Inactive_Release` | Medium | — | Not covered | HYG001 covers build pipelines only |
| `ADO_Release_AuthZ_Disable_Inherited_Permissions` | High | — | Not covered | Release ACL inheritance not read |
| `ADO_Release_AuthZ_Enable_PreDeployment_Approvals` | High | [PIP004](checks.md#pip004) High | Partial | Production-named stages only; a gate without a human approver also passes |
| `ADO_Release_AuthZ_Review_PreDeployment_Approvers` | Medium | [PIP005](checks.md#pip005) Medium | Partial | Checks self-approval/skip policies, not approver legitimacy |
| `ADO_Release_SI_Use_Good_Branch_Hygiene` | Medium | — | Manual in AzSK |  |
| `ADO_Release_SI_Review_External_Sources` | Medium | — | Not covered | External artifact sources not checked |
| `ADO_Release_SI_Review_Variables_Settable_At_Release_Time` | High | — | Not covered | PIP009 covers build definitions only |
| `ADO_Release_SI_Review_URL_Variables_Settable_At_Release_Time` | High | — | Not covered | PIP009 covers build definitions only |
| `ADO_Release_SI_Dont_Use_Broadly_Editable_Task_Group` | High | — | Not covered | Task group permissions not read |
| `ADO_Release_SI_Dont_Use_Broadly_Editable_Variable_Group` | High | — | Not covered | Variable group permissions not read |
| `ADO_Release_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Release permissions not read |
| `ADO_Release_AuthZ_Restrict_Access_To_OAuth_Token_For_Agent_Jobs` | Medium | — | Not covered | Classic OAuth token option not read |

### Service connection (17)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_ServiceConnection_AuthN_Use_Cert_Auth_for_SPN` | High | [SEC002](checks.md#sec002) High, [SEC023](checks.md#sec023) Low | Partial | Azure RM secrets in SEC002, Docker registry keys in SEC023; SEC007 prefers WIF over certificates |
| `ADO_ServiceConnection_AuthZ_Use_Least_Privilege_Access` | High | — | Not covered | Azure scope (subscription/MG) not checked |
| `ADO_ServiceConnection_Audit_Usage_History` | High | [SEC014](checks.md#sec014) Medium, [SEC019](checks.md#sec019) High | Manual in AzSK | Flags unused or prod-linked open connections; review stays manual |
| `ADO_ServiceConnection_AuthZ_Dont_Use_Classic_Connections` | High | — | Not covered | The classic (type azure) connection type is not checked |
| `ADO_ServiceConnection_AuthZ_Disable_Inherited_Permissions` | High | — | Not covered | Connection ACL inheritance not read |
| `ADO_ServiceConnection_AuthZ_Dont_Allow_Global_Groups` | High | — | Not covered | Connection user permissions not read |
| `ADO_ServiceConnection_AuthZ_Dont_Grant_BuildSvcAcct_Permission` | High | — | Not covered | Connection user permissions not read |
| `ADO_ServiceConnection_AuthZ_Dont_Grant_All_Pipelines_Access` | High | [SEC001](checks.md#sec001) High, [SEC019](checks.md#sec019) High | Equivalent |  |
| `ADO_ServiceConnection_AuthN_Use_Secure_Auth_Method` | High | [SEC023](checks.md#sec023) Low | Partial | Scheme lists differ: e.g. an npm registry token passes AzSK and is reported by SEC023 |
| `ADO_ServiceConnection_DP_Review_Inactive_Connection` | High | [SEC014](checks.md#sec014) Medium | Partial | No use in 90 days by default (AzSK 180); new never-used connections also reported |
| `ADO_ServiceConnection_SI_Dont_Share_Across_Projects` | High | [SEC001](checks.md#sec001) High | Partial | Sharing reported only for connections open to all pipelines |
| `ADO_ServiceConnection_SI_Review_Pipeline_Sharing` | High | [SEC001](checks.md#sec001) High, [SEC019](checks.md#sec019) High | Partial | Only open access flagged (SEC019 adds production use); authorized pipeline list not reviewed |
| `ADO_ServiceConnection_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Connection user permissions not read |
| `ADO_ServiceConnection_Cannot_Use_Disallowed_Environment` | High | — | Not covered | Azure cloud environment not checked |
| `ADO_ServiceConnection_AuthZ_Enable_Branch_Control` | Medium | [PIP008](checks.md#pip008) High | Partial | Only connections listed in PIP008 resourceProfiles, with branchControl in their profile |
| `ADO_ServiceConnection_DP_Use_Template_From_Protected_Branch` | Medium | [PIP008](checks.md#pip008) High | Partial | Only listed connections with template in their profile; template ref protection not verified |
| `ADO_ServiceConnection_Dont_Grant_Broader_Group_Access_As_Approvers` | High | — | Not covered | Approver identities not evaluated |

### Agent pool (12)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_AgentPool_SI_Apply_Security_Patches` | High | [AGT002](checks.md#agt002) Medium | Manual in AzSK | AGT002 checks agent version, not OS patches |
| `ADO_AgentPool_SI_Lockdown_Machine` | Medium | — | Manual in AzSK |  |
| `ADO_AgentPool_AuthZ_Disable_Inherited_Permissions` | High | — | Not covered | Pool ACL inheritance not read |
| `ADO_AgentPool_AuthZ_Dont_Enable_Auto_Provisioning` | High | [AGT006](checks.md#agt006) Low | Equivalent | Self-hosted pools; deployment and hosted pools excluded |
| `ADO_AgentPool_AuthZ_Dont_Grant_All_Pipelines_Access` | High | [AGT004](checks.md#agt004) Medium | Partial | Only production-named self-hosted queues |
| `ADO_AgentPool_DP_Review_Inactive_Pool` | Medium | — | Not covered | Pool usage not read; AGT003 only reports long-offline agents |
| `ADO_AgentPool_DP_Enable_Auto_Update` | High | [AGT007](checks.md#agt007) Low | Equivalent | Self-hosted pools; hosted and elastic pools excluded |
| `ADO_AgentPool_DP_No_Secrets_In_Capabilities` | High | — | Not covered | Agent capabilities not scanned |
| `ADO_AgentPool_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Pool user permissions not read |
| `ADO_AgentPool_Dont_Grant_Broader_Group_Access_As_Approvers` | High | — | Not covered | Approver identities not evaluated |
| `ADO_AgentPool_AuthZ_Enable_Branch_Control` | Medium | [PIP008](checks.md#pip008) High | Partial | Only queues selected by a PIP008 profile that requires branchControl |
| `ADO_AgentPool_DP_Use_Template_From_Protected_Branch` | Medium | [PIP008](checks.md#pip008) High | Partial | Only queues whose PIP008 profile requires template; template ref protection not verified |

### User (6)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_User_AuthZ_PAT_Min_Access` | Medium | [IAM006](checks.md#iam006) High, [IAM009](checks.md#iam009) High | Partial | Flags full-access and sensitive scopes; other scopes are not reviewed; app tokens skipped |
| `ADO_User_AuthZ_Minimal_Token_Validity` | Medium | [IAM007](checks.md#iam007) Medium | Equivalent | Max 90 days by default (AzSK 180); set IAM007 maxDays |
| `ADO_User_AuthZ_Review_Token_Expiration` | Medium | — | Not covered | Near-expiry PATs not flagged |
| `ADO_User_AuthN_Disable_Alternate_Credentials` | Medium | — | Manual in AzSK | Not automated (feature retired) |
| `ADO_User_AuthZ_Dont_Use_All_Orgs_PAT` | Medium | [IAM008](checks.md#iam008) Medium | Equivalent | All users PATs |
| `ADO_User_AuthZ_Dont_Grant_Critical_Permissions_To_PAT` | Medium | [IAM006](checks.md#iam006) High, [IAM009](checks.md#iam009) High | Partial | Full access in IAM006; default sensitive-scope list broader than AzSK; app tokens skipped |

### Variable group (10)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_VariableGroup_AuthZ_Dont_Grant_All_Pipelines_Access_On_VG_With_Secrets` | High | [SEC008](checks.md#sec008) High | Equivalent |  |
| `ADO_VariableGroup_AuthZ_Disable_Inherited_Permissions` | High | — | Not covered | Variable group ACL inheritance not read |
| `ADO_VariableGroup_DP_No_PlainText_Secrets_In_Variables` | High | [SEC009](checks.md#sec009) Critical | Partial | Different detection (name indicators, value formats): findings will not match one to one |
| `ADO_VariableGroup_DP_Store_Secrets_In_KeyVault` | Low | — | Manual in AzSK |  |
| `ADO_VariableGroup_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Variable group user permissions not read |
| `ADO_VariableGroup_AuthZ_Restrict_Broader_Group_Access_On_VG_With_Secrets` | High | — | Not covered | Variable group user permissions not read |
| `ADO_VariableGroup_AuthZ_Enable_Branch_Control` | Medium | — | Not covered | Variable group checks not read |
| `ADO_VariableGroup_DP_Review_Inactive_VariableGroup` | Medium | — | Not covered | Variable group usage not read |
| `ADO_VariableGroup_DP_Use_Template_From_Protected_Branch` | Medium | — | Not covered | Variable group checks not read |
| `ADO_VariableGroup_Dont_Grant_Broader_Group_Access_As_Approvers` | High | — | Not covered | Variable group checks not read |

### Repositories, feeds, secure files and environments (CommonSVTControls) (26)

| AzSK.ADO control | Severity (AzSK) | adoscope check and severity | Coverage | Note |
|---|---|---|---|---|
| `ADO_Repository_DP_Inactive_Repos` | Medium | [HYG002](checks.md#hyg002) Low | Partial | Last commit on the default branch of active, non-empty repositories; disabled or empty ones not reported |
| `ADO_Repository_AuthZ_Dont_Grant_All_Pipelines_Access` | Medium | — | Not covered | Repository pipeline permissions not read |
| `ADO_Repository_AuthZ_Dont_Grant_BuildSvc_Permission_On_Branch` | Medium | [SEC016](checks.md#sec016) High | Partial | Repo/project-level grants only; branch-scoped ACLs skipped |
| `ADO_Feed_AuthZ_Restrict_Broader_Group_Access` | High | [SEC022](checks.md#sec022) Medium | Partial | Administrator and Contributor roles only (Readers as Collaborator not flagged); inherited roles included |
| `ADO_Feed_AuthZ_Dont_Grant_BuildSvcAcct_Permission` | High | [SEC022](checks.md#sec022) Medium | Partial | Build identity flagged only as Owner; Contributor is not reported |
| `ADO_Feed_SI_Review_Inactive_Feeds` | High | — | Not covered | Feed activity not read |
| `ADO_Feed_SI_Delete_Inactive_Packages` | Medium | — | Not covered | Packages not read |
| `ADO_SecureFile_AuthZ_Dont_Grant_All_Pipelines_Access` | High | [SEC010](checks.md#sec010) High | Equivalent |  |
| `ADO_SecureFile_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Secure file user permissions not read |
| `ADO_SecureFile_AuthZ_Enable_Branch_Control` | Medium | — | Not covered | Secure file checks not read |
| `ADO_SecureFile_DP_Review_Inactive_SecureFile` | Medium | — | Not covered | Secure file usage not read |
| `ADO_Environment_AuthZ_Dont_Grant_All_Pipelines_Access` | High | [PIP006](checks.md#pip006) Medium | Partial | Only production-named environments |
| `ADO_Environment_AuthZ_Restrict_Broader_Group_Access` | High | — | Not covered | Environment user permissions not read |
| `ADO_Environment_AuthZ_Enable_PreDeployment_Approval` | High | [PIP001](checks.md#pip001) High, [PIP008](checks.md#pip008) High | Partial | PIP001 accepts any check; an approval is required only through a PIP008 profile |
| `ADO_Environment_AuthZ_Review_PreDeployment_Approvers` | Medium | [PIP008](checks.md#pip008) High | Partial | Checks approval settings (self-approval, counts), not approver identities |
| `ADO_Environment_SI_Use_Good_Branch_Hygiene` | Medium | [PIP008](checks.md#pip008) High | Partial | Only environments whose PIP008 profile requires branchControl (default profile: approval only) |
| `ADO_Repository_AuthZ_Disable_Inherited_Permissions` | High | — | Not covered | Repository ACL inheritance not checked |
| `ADO_Repository_AuthZ_Dont_Grant_BuildSvcAcct_Permission` | High | [SEC016](checks.md#sec016) High | Partial | Only force push, bypass/edit policies, manage permissions |
| `ADO_Repository_DP_Enable_Credentials_And_Secrets_Policy` | High | — | Not covered | Secret push protection not read |
| `ADO_Repository_AuthZ_Enable_Branch_Control` | Medium | — | Not covered | Repository checks not read |
| `ADO_SecureFile_DP_Use_Template_From_Protected_Branch` | Medium | — | Not covered | Secure file checks not read |
| `ADO_Environment_DP_Use_Template_From_Protected_Branch` | Medium | [PIP002](checks.md#pip002) Medium, [PIP008](checks.md#pip008) High | Partial | Only environments whose PIP008 profile requires template; template ref protection not verified |
| `ADO_Repository_DP_Use_Template_From_Protected_Branch` | Medium | — | Not covered | Repository checks not read |
| `ADO_Repository_Dont_Grant_Broader_Group_Access_As_Approvers` | High | — | Not covered | Approver identities not evaluated |
| `ADO_Environment_Dont_Grant_Broader_Group_Access_As_Approvers` | High | — | Not covered | Approver identities not evaluated |
| `ADO_SecureFile_Dont_Grant_Broader_Group_Access_As_Approvers` | High | — | Not covered | Approver identities not evaluated |
