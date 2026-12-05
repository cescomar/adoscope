# Used by Test-AdoScopeLab.ps1. The lab never runs its pipelines or commits again, so checks
# that depend on elapsed time (HYG001 after 90 days, HYG002 after 180) would start reporting
# lab resources on their own and make the nightly check fail without any API change.
# SEC014 stays enabled with a long threshold: never-used lab connections are reported as
# "No recorded use" from the first night on, while lab-generic-used (run once by
# Initialize-AdoScopeLab.ps1) must never be reported, whatever the elapsed time.
# AGT001 compares projects of different trust groups; a one-project lab has nothing to compare.
@{
    Checks = @{
        Disabled   = @('HYG001', 'HYG002', 'AGT001')
        Parameters = @{
            SEC014 = @{ days = 3650 }
            # production has no gates; prod-approved has a template and an approval
            # that permits self-approval. Requiring all three also exercises expanded settings.
            PIP008 = @{ productionPatterns = @('production', 'prod-approved'); profiles = @{ production = @('approval', 'branchControl', 'template') } }
            # Both seeded repos have main; only lab-protected has a required reviewer policy.
            # The release/adoscope-* calibration branches (critical-branches.psd1) belong to
            # Test-AdoScopeLabPolicyMatch.ps1 only: never select them here.
            SEC017 = @{ branchPatterns = @('refs/heads/main') }
        }
    }
}
