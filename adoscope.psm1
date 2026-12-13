Set-StrictMode -Version Latest

$script:Severities = @('Info', 'Low', 'Medium', 'High', 'Critical')
$script:CollectionStatuses = @('Ok', 'Partial', 'Failed', 'Forbidden')
$script:CheckRoot = Join-Path $PSScriptRoot 'src/Checks'
# Bump when a saved context or JSON report changes shape incompatibly.
$script:ContextSchemaVersion = 1
# Report 2: item-level fingerprints by project id (Key, LegacyFingerprint).
$script:ReportSchemaVersion = 2

$functionFiles = @(
    Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src/Private') -Filter '*.ps1' -Recurse
    Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src/Public') -Filter '*.ps1'
)
foreach ($file in $functionFiles) {
    . $file.FullName
}

# Function is positional (0); naming it triggers PSScriptAnalyzer 1.25.0's intermittent ResolveParameter crash.
Export-ModuleMember (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src/Public') -Filter '*.ps1').BaseName
