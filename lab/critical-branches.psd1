# Seeded by Initialize-AdoScopeLab.ps1 in the lab repository, read by Test-AdoScopeLabPolicyMatch.ps1.
# One build validation policy (lab-yaml, blocking, automatic) with two scopes:
#   Exact  ExactBranch  -> exact control, Azure must apply the policy there;
#   Prefix CasePrefix   -> a case variant of CaseBranch, the branch under calibration.
# The probe also queries main (negative control) and CasePrefix itself (prefix control, no branch).
# lab.config.psd1 selects only main for SEC017, so these branches never change expected-findings.json.
# Names never differ only by case from each other, so Azure Repos accepts both heads.
@{
    PolicyName  = 'adoscope lab: critical branch calibration'
    ExactBranch = 'refs/heads/release/adoscope-exact'
    CaseBranch  = 'refs/heads/release/adoscope-case'
    CasePrefix  = 'refs/heads/Release/adoscope-case'
}
