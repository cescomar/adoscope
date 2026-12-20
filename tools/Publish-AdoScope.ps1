#Requires -Version 7.2
#Requires -Modules @{ ModuleName = 'Microsoft.PowerShell.PSResourceGet'; ModuleVersion = '1.1.0' }
<#
.SYNOPSIS
    Builds the module package from a commit, qualifies that exact .nupkg offline, then publishes it.

.DESCRIPTION
    The package is built from 'git archive <Commit>' (module files only), never from the working tree.
    Qualification uses no network service: the .nupkg is installed into a temporary folder from a
    temporary local repository; the installed files must be exactly the commit's (git blob hashes);
    the manifest must load with the package version; the installed adoscope.ps1 must return 0, 1, 2
    and 3 on the commit's offline fixtures and write a report and a baseline valid against the
    commit's schemas, by that version. The previous release (latest earlier vX.Y.Z tag reachable from
    the commit) is built from its tag, installed side by side and must pass the same checks; the
    newest version must load by default and the previous one when pinned (rollback).
    Only a qualified package gets release.json (version, commit, SHA256) next to it. -NupkgPath takes
    a package only with a matching release.json and commit, qualifies it again, and publishes those
    same bytes.

.EXAMPLE
    # Local qualification, nothing published (needs the previous release tag: git fetch --tags).
    ./tools/Publish-AdoScope.ps1 -NoPublish

.EXAMPLE
    # Release workflow, publish job: the package qualified by the package job, to PowerShell Gallery
    # with the API key from $env:PSGALLERY_API_KEY.
    ./tools/Publish-AdoScope.ps1 -NupkgPath $env:RUNNER_TEMP/release/adoscope.0.17.0.nupkg

.EXAMPLE
    # Dry run against a local folder repository.
    Register-PSResourceRepository -Name Local -Uri (New-Item -ItemType Directory -Force ./out/repo).FullName -Trusted
    ./tools/Publish-AdoScope.ps1 -Repository Local
#>
[CmdletBinding()]
param(
    [string]$Repository = 'PSGallery',
    [string]$ApiKey = $env:PSGALLERY_API_KEY,
    [string]$Commit = 'HEAD',
    [string]$NupkgPath,
    [string]$OutputDirectory = (Join-Path ([IO.Path]::GetTempPath()) 'adoscope-release'),
    [switch]$NoPublish
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
# Only what the module needs at run time; tools/Measure-AdoScope.ps1 is documented for users and imports ../adoscope.psd1.
$shipped = 'adoscope.psd1', 'adoscope.psm1', 'adoscope.ps1', 'LICENSE', 'src', 'tools/Measure-AdoScope.ps1'
$pwsh = Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')
$work = Join-Path ([IO.Path]::GetTempPath()) "adoscope-qualify-$([guid]::NewGuid())"
$repositoryName = Split-Path $work -Leaf
$repositoryPath = Join-Path $work 'repository'
$modules = Join-Path $work 'modules'

# A script block, not a function: PSScriptAnalyzer reads git's arguments as positional parameters of a function.
$git = {
    $output = $input | git -C $root @args
    if ($LASTEXITCODE) { throw "git $args failed with exit code $LASTEXITCODE." }
    $output
}

function Export-Tree([string]$Ref, [string[]]$Path, [string]$Destination) {
    $zip = Join-Path $work "$([guid]::NewGuid()).zip"
    & $git archive --format=zip -o $zip $Ref -- @Path
    Expand-Archive -LiteralPath $zip -DestinationPath $Destination
}

function Build-Package([string]$Ref) {
    # The folder name must match the module name.
    $stage = Join-Path $work "stage-$Ref/adoscope"
    Export-Tree -Ref $Ref -Path $shipped -Destination $stage
    Compress-PSResource -Path $stage -DestinationPath $repositoryPath
    $version = (Import-PowerShellDataFile -LiteralPath (Join-Path $stage 'adoscope.psd1')).ModuleVersion
    [pscustomobject]@{ Version = [version]$version; Path = Join-Path $repositoryPath "adoscope.$version.nupkg" }
}

function Test-Release([string]$Sha, [version]$Version) {
    Save-PSResource -Name adoscope -Version "[$Version]" -Repository $repositoryName -Path $modules -Quiet
    $installed = Join-Path $modules "adoscope/$Version"

    $files = @(Get-ChildItem -LiteralPath $installed -Recurse -File)
    $hashes = @($files.FullName | & $git hash-object --no-filters --stdin-paths)
    $actual = for ($i = 0; $i -lt $files.Count; $i++) {
        "$($hashes[$i]) $([IO.Path]::GetRelativePath($installed, $files[$i].FullName).Replace('\', '/'))"
    }
    $expected = & $git ls-tree -r --format='%(objectname) %(path)' $Sha -- @shipped
    $difference = Compare-Object -ReferenceObject @($expected) -DifferenceObject @($actual)
    if ($difference) {
        throw "adoscope $Version installed files differ from commit $Sha (<= commit only, => package only):`n$($difference | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" } | Out-String)"
    }

    $manifest = Test-ModuleManifest -Path (Join-Path $installed 'adoscope.psd1')
    if ($manifest.Version -ne $Version -or "$($manifest.ExportedFunctions.Keys)" -ne 'Invoke-AdoScope') {
        throw "adoscope $Version manifest declares version $($manifest.Version) and exports '$($manifest.ExportedFunctions.Keys)'."
    }

    # The commit's own fixtures and schemas: an earlier release is checked against what it shipped with.
    $fixtures = Join-Path $work "fixtures-$Sha"
    Export-Tree -Ref $Sha -Path 'tests/Fixtures', 'docs/schema' -Destination $fixtures
    $report = Join-Path $work "report-$Version.json"
    $baseline = Join-Path $work "baseline-$Version.json"
    $sample = @('-ContextPath', (Join-Path $fixtures 'tests/Fixtures/Context/sample.json'), '-CheckPath', (Join-Path $fixtures 'tests/Fixtures/Checks'))
    $cases = @(
        @{ Exit = 0; Arguments = @('-ContextPath', (Join-Path $fixtures 'tests/Fixtures/Context/org.json'), '-ConfigPath', (Join-Path $fixtures 'tests/Fixtures/Config/org.config.psd1'),
                '-JsonPath', $report, '-BaselineOutPath', $baseline, '-FailOn', 'None', '-AllowIncompleteCoverage') }
        @{ Exit = 1; Arguments = $sample + '-FailOn', 'High', '-AllowIncompleteCoverage' }
        @{ Exit = 2; Arguments = $sample + '-FailOn', 'None' }
        @{ Exit = 3; Arguments = @('-ContextPath', (Join-Path $work 'missing.json')) }
    )
    foreach ($case in $cases) {
        $log = & $pwsh -NoProfile -NonInteractive -File (Join-Path $installed 'adoscope.ps1') @($case.Arguments) -Quiet 2>&1
        if ($LASTEXITCODE -ne $case.Exit) {
            throw "adoscope $Version CLI exited $LASTEXITCODE instead of $($case.Exit) with $($case.Arguments -join ' '):`n$($log | Out-String)"
        }
    }
    foreach ($output in @{ Path = $report; Schema = 'report' }, @{ Path = $baseline; Schema = 'baseline' }) {
        $json = Get-Content -LiteralPath $output.Path -Raw
        # Test-Json writes the schema error; ErrorActionPreference Stop turns it into the failure.
        $null = Test-Json -Json $json -SchemaFile (Join-Path $fixtures "docs/schema/$($output.Schema).schema.json")
    }
    $reportVersion = (Get-Content -LiteralPath $report -Raw | ConvertFrom-Json).Version
    if ($reportVersion -ne "$Version") { throw "adoscope $Version CLI wrote a report of version $reportVersion." }
}

$sha = & $git rev-parse --verify "$Commit^{commit}"
$null = New-Item -ItemType Directory -Path $repositoryPath, $modules -Force
# Set here: an unset script variable would resolve to a caller's variable of the same name.
$release = $null
$registered = $false
try {
    if ($NupkgPath) {
        $NupkgPath = (Resolve-Path -LiteralPath $NupkgPath).Path
        $release = Get-Content -LiteralPath (Join-Path (Split-Path $NupkgPath) 'release.json') -Raw | ConvertFrom-Json
        $hash = (Get-FileHash -LiteralPath $NupkgPath -Algorithm SHA256).Hash
        if ($hash -ne $release.Sha256) { throw "$NupkgPath has SHA256 $hash, release.json records $($release.Sha256): not the qualified package." }
        if ($release.Commit -ne $sha) { throw "release.json records commit $($release.Commit), not $Commit ($sha)." }
        $package = [pscustomobject]@{ Version = [version]$release.Version; Path = $NupkgPath }
        Copy-Item -LiteralPath $NupkgPath -Destination $repositoryPath
    }
    else {
        $package = Build-Package -Ref $sha
    }

    $previousVersion = @(& $git tag --list 'v*' --merged $sha) -match '^v\d+\.\d+\.\d+$' |
        ForEach-Object { [version]$_.Substring(1) } | Where-Object { $_ -lt $package.Version } | Sort-Object -Bottom 1
    if (-not $previousVersion) { throw "No release tag vX.Y.Z before $($package.Version) is reachable from ${sha}: the rollback check needs it (git fetch --tags)." }
    $previous = Build-Package -Ref "v$previousVersion"

    Register-PSResourceRepository -Name $repositoryName -Uri $repositoryPath -Trusted
    $registered = $true
    Test-Release -Sha $sha -Version $package.Version
    Test-Release -Sha (& $git rev-parse --verify "v$previousVersion^{commit}") -Version $previous.Version

    $loaded = & $pwsh -NoProfile -NonInteractive -Command {
        param($Modules, $Previous)
        $env:PSModulePath = $Modules + [IO.Path]::PathSeparator + $env:PSModulePath
        (Import-Module adoscope -PassThru).Version.ToString()
        Remove-Module adoscope
        (Import-Module adoscope -RequiredVersion $Previous -PassThru).Version.ToString()
    } -args $modules, "$($previous.Version)"
    if ("$loaded" -ne "$($package.Version) $($previous.Version)") {
        throw "Side by side, adoscope loaded '$loaded' instead of $($package.Version) by default and $($previous.Version) when pinned."
    }

    if (-not $release) {
        $null = New-Item -ItemType Directory -Path $OutputDirectory -Force
        $NupkgPath = (Copy-Item -LiteralPath $package.Path -Destination $OutputDirectory -Force -PassThru).FullName
        $release = [pscustomobject]@{ Version = "$($package.Version)"; Commit = $sha; Sha256 = (Get-FileHash -LiteralPath $NupkgPath -Algorithm SHA256).Hash }
        $release | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'release.json')
    }
}
finally {
    if ($registered) { Unregister-PSResourceRepository -Name $repositoryName }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Output "Qualified adoscope $($release.Version) from commit $($release.Commit), SHA256 $($release.Sha256), rollback to $($previous.Version) checked: $NupkgPath"

if (-not $NoPublish) {
    $publish = @{ NupkgPath = $NupkgPath; Repository = $Repository }
    if ($ApiKey) { $publish.ApiKey = $ApiKey }
    Publish-PSResource @publish
    Write-Output "Published adoscope $($release.Version) to $Repository."
}
