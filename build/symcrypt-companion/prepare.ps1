# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.
param([string]$ArchiveDirectory)
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'target'
$base = 'https://github.com/microsoft/SymCrypt/releases/download/v103.13.0'
$assets = @(
    @('symcrypt-windows-amd64-release-103.13.0-286762b7.zip','90ea7631331d23a43e0abc7f7af89b44bda67cfa183a70a8b76d988d9d3036b8','dll/symcrypt.dll','55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a'),
    @('symcrypt-linux-generic-amd64-release-103.13.0-286762b.tar.gz','c3aa92e01a3c15e33b54ca3d5e49b62076a72d4e84b3b80e2f8f4d6877427269','./lib/libsymcrypt.so.103.13.0','3e5f7d6ad1d7740fbce03ba884b6a3b51fc0a815f69715bf946c162619d7b849')
)
$res = Join-Path $out 'upstream/META-INF/msal4j-symcrypt'
New-Item $res -ItemType Directory -Force | Out-Null
foreach ($asset in $assets) {
    $name,$archiveHash,$member,$libraryHash = $asset
    if ($ArchiveDirectory) { $archive = Join-Path $ArchiveDirectory $name }
    else {
        $archive = Join-Path $out $name
        Invoke-WebRequest "$base/$name" -OutFile $archive
    }
    if ((Get-FileHash $archive).Hash -ne $archiveHash) { throw "Invalid upstream digest: $name" }
    $prefix = if ($member.StartsWith('./')) { './' } else { '' }
    if ($name.EndsWith('.zip')) {
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            foreach ($entry in $member,'LICENSE.txt','NOTICE.txt') {
                $destination = Join-Path $out $entry
                New-Item (Split-Path $destination) -ItemType Directory -Force | Out-Null
                [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($entry), $destination, $true)
            }
        } finally { $zip.Dispose() }
    } else {
        & tar -xf $archive -C $out $member "${prefix}LICENSE.txt" "${prefix}NOTICE.txt"
        if ($LASTEXITCODE -ne 0) { throw "Extraction failed: $name" }
    }
    $lib = Join-Path $out $member
    if ((Get-FileHash $lib).Hash -ne $libraryHash) { throw "Invalid module digest: $name" }
    Copy-Item $lib $res
    foreach ($notice in 'LICENSE.txt','NOTICE.txt') {
        Copy-Item (Join-Path $out $notice) (Join-Path $res "$name-$notice")
    }
}
