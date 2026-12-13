# Used by Test-AdoScopeLab.ps1. The lab never runs its pipelines or commits again, so checks
# that depend on elapsed time (HYG001 after 90 days, HYG002 after 180) would start reporting
# lab resources on their own and make the nightly check fail without any API change.
# SEC014 stays enabled with a long threshold: never-used lab connections are reported as
# "No recorded use" from the first night on, while lab-generic-used (run once by
# Initialize-AdoScopeLab.ps1) must never be reported, whatever the elapsed time.
# AGT001 compares projects of different trust groups; a one-project lab has nothing to compare.
# SEC018 depends on elapsed time too: its findings (pull requests 1 and 2, completed with a
# bypass on 2026-12-07 to verify it live) leave its 30-day default window, and its 90-day
# collection horizon at the latest. Verified as a one-off (SPEC).
# PIP007 has no lab expectation: the lab organization disables classic pipeline creation for
# every project, which the initializer cannot override. For the same reason PIP003, PIP004,
# PIP005 and SEC012 rely on classic definitions created before that setting: a new lab in this
# organization cannot create them, and those expectations would fail there.
@{
    Checks = @{
        Disabled   = @('HYG001', 'HYG002', 'AGT001', 'SEC018')
        Parameters = @{
            SEC014 = @{ days = 3650 }
            # lab-deploy runs once (Initialize-AdoScopeLab.ps1); a long window keeps its run, and the
            # SEC019 and PIP009 expectations, from ageing out. The lab has 2 runs per list, far below the read limit.
            SEC019 = @{ days = 3650 }
            PIP009 = @{ days = 3650 }
            # production has no gates; prod-approved has a template and an approval
            # that permits self-approval. Requiring all three also exercises expanded settings.
            # lab-generic-deploy (by ID: FM2Kcs lab project and connection; a new lab must update it) has an
            # approval that permits self-approval (Initialize-AdoScopeLab.ps1): one failing gate read live.
            PIP008 = @{ productionPatterns = @('production', 'prod-approved'); profiles = @{ production = @('approval', 'branchControl', 'template') }
                resourceProfiles = @{ production = @('875a82c7-875c-4866-8d69-e23b899cc5a9/endpoint/e351e60e-22a3-42c7-ba9d-4063cffc64e0') } }
            # Both seeded repos have main; only lab-protected has a required reviewer policy.
            # The release/adoscope-* calibration branches (critical-branches.psd1) belong to
            # Test-AdoScopeLabPolicyMatch.ps1 only: never select them here.
            SEC017 = @{ branchPatterns = @('refs/heads/main') }
        }
    }
}
