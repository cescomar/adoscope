BeforeAll {
    $script:publish = Join-Path $PSScriptRoot '../../tools/Publish-AdoScope.ps1'
    $script:gallery = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'gallery')
    $script:galleryName = "adoscope-test-$([guid]::NewGuid())"
    Register-PSResourceRepository -Name $galleryName -Uri $gallery.FullName -Trusted
    $script:out = Join-Path $TestDrive 'release'
    # Builds HEAD, qualifies the .nupkg offline (with the rollback to the previous tag) and publishes it.
    $null = & $publish -Repository $galleryName -OutputDirectory $out
    $script:nupkg = (Get-ChildItem -LiteralPath $out -Filter '*.nupkg').FullName
    $script:release = Get-Content -LiteralPath (Join-Path $out 'release.json') -Raw | ConvertFrom-Json

    function Copy-Release([scriptblock]$Tamper) {
        $copy = New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid()))
        Copy-Item -Path "$out/*" -Destination $copy
        $path = Join-Path $copy (Split-Path $nupkg -Leaf)
        & $Tamper $path
        $path
    }
    function Edit-Entry([string]$Path, [string]$Entry) {
        $zip = [IO.Compression.ZipFile]::Open($Path, 'Update')
        try {
            $stream = $zip.GetEntry($Entry).Open()
            $null = $stream.Seek(0, 'End')
            $stream.WriteByte(10)
            $stream.Dispose()
        }
        finally { $zip.Dispose() }
    }
}

AfterAll {
    Unregister-PSResourceRepository -Name $galleryName
}

Describe 'Release package' {
    It 'publishes the bytes it qualified, bound to the commit' {
        $release.Commit | Should -Be (git -C (Join-Path $PSScriptRoot '../..') rev-parse HEAD)
        $published = Get-ChildItem -LiteralPath $gallery -Filter '*.nupkg'
        $published.Name | Should -Be "adoscope.$($release.Version).nupkg"
        (Get-FileHash -LiteralPath $published.FullName -Algorithm SHA256).Hash | Should -Be $release.Sha256
    }

    It 'refuses a package whose hash release.json does not record, before qualifying or publishing' {
        $path = Copy-Release { param($Path) Edit-Entry -Path $Path -Entry 'adoscope.ps1' }
        { & $publish -NupkgPath $path -Repository $galleryName } | Should -Throw '*not the qualified package*'
        @(Get-ChildItem -LiteralPath $gallery -Filter '*.nupkg').Count | Should -Be 1
    }

    It 'refuses a package whose files differ from the commit, even with a matching hash' {
        $path = Copy-Release {
            param($Path)
            Edit-Entry -Path $Path -Entry 'src/Public/Invoke-AdoScope.ps1'
            $releasePath = Join-Path (Split-Path $Path) 'release.json'
            $record = Get-Content -LiteralPath $releasePath -Raw | ConvertFrom-Json
            $record.Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
            $record | ConvertTo-Json | Set-Content -LiteralPath $releasePath
        }
        { & $publish -NupkgPath $path -NoPublish } | Should -Throw '*differ from commit*src/Public/Invoke-AdoScope.ps1*'
    }

    It 'refuses a package recorded for another commit' {
        { & $publish -NupkgPath $nupkg -Commit 'HEAD~1' -NoPublish } | Should -Throw '*records commit*'
    }
}
