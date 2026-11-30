#Requires -Version 7.2
#Requires -Modules Microsoft.PowerShell.PSResourceGet
<#
.SYNOPSIS
    Publishes the module files (not tests, lab, docs or fixtures) to a PSResourceGet repository.

.EXAMPLE
    # Release workflow: PowerShell Gallery, API key from $env:PSGALLERY_API_KEY.
    ./tools/Publish-AdoScope.ps1

.EXAMPLE
    # Dry run against a local folder repository.
    Register-PSResourceRepository -Name Local -Uri (New-Item -ItemType Directory -Force ./out/repo).FullName -Trusted
    ./tools/Publish-AdoScope.ps1 -Repository Local
#>
[CmdletBinding()]
param(
    [string]$Repository = 'PSGallery',
    [string]$ApiKey = $env:PSGALLERY_API_KEY
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$version = (Test-ModuleManifest (Join-Path $root 'adoscope.psd1')).Version

# The folder name must match the module name. Only what the module needs at run time is shipped;
# tools/Measure-AdoScope.ps1 is included because it is documented for users and imports ../adoscope.psd1.
$stage = Join-Path ([IO.Path]::GetTempPath()) "adoscope-publish-$version/adoscope"
Remove-Item -LiteralPath (Split-Path $stage) -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path (Join-Path $stage 'tools') -Force | Out-Null
foreach ($item in 'adoscope.psd1', 'adoscope.psm1', 'adoscope.ps1', 'LICENSE', 'src') {
    Copy-Item -LiteralPath (Join-Path $root $item) -Destination $stage -Recurse
}
Copy-Item -LiteralPath (Join-Path $root 'tools/Measure-AdoScope.ps1') -Destination (Join-Path $stage 'tools')

$publish = @{ Path = $stage; Repository = $Repository }
if ($ApiKey) { $publish.ApiKey = $ApiKey }
Publish-PSResource @publish
Write-Output "Published adoscope $version to $Repository."
