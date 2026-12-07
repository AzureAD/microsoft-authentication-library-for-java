# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.
param([string]$Maven = 'mvn', [string]$CapableJvm = $env:MLDSA_JVM, [string]$LocalRepo, [string]$ArchiveDirectory,
    [switch]$PackagedOnly)

$ErrorActionPreference = 'Stop'
$root = (Get-Item "$PSScriptRoot\..").FullName
$work = Join-Path (Split-Path $root) ("certificate-consumer-" + [guid]::NewGuid().ToString('N'))
$summary = [Collections.Generic.List[string]]::new()
$originalLocalAppData = $env:LOCALAPPDATA
$options = @('-B', '-ntp')
if ($LocalRepo) { $options += "-Dmaven.repo.local=$LocalRepo" }

function Report([string]$line) {
    $summary.Add($line)
    Write-Host $line
}

function Verify([string]$phase, [string[]]$arguments, [string[]]$reports, [bool]$requireAll) {
    foreach ($directory in $reports) {
        if (Test-Path $directory) { Remove-Item "$directory\TEST-*.xml" -ErrorAction SilentlyContinue }
    }
    # Surefire XML/stdout can contain token-shaped data. Publish counts, not transcripts.
    & $Maven @options @arguments *> "$work\maven.log"
    $exitCode = $LASTEXITCODE
    $tests = $skips = $failures = $errors = 0
    foreach ($directory in $reports) {
        foreach ($file in (Get-ChildItem "$directory\TEST-*.xml" -ErrorAction SilentlyContinue)) {
            $suite = ([xml](Get-Content $file.FullName -Raw)).testsuite
            $tests += [int]$suite.tests
            $skips += [int]$suite.skipped
            $failures += [int]$suite.failures
            $errors += [int]$suite.errors
            foreach ($case in $suite.testcase) {
                if ($case.failure -or $case.error) { Write-Host "Failed: $($suite.name) / $($case.name)" }
            }
        }
    }
    Report "$phase`: $($tests-$skips-$errors-$failures) passed, $failures failed, $errors errors, $skips skipped."
    if ($exitCode -ne 0 -or !$tests -or $errors -or $failures -or ($requireAll -and $skips)) {
        throw "$phase failed (Maven exit $exitCode)"
    }
}

New-Item $work -ItemType Directory | Out-Null
Push-Location $root
try {
    Report "Reviewed commit: $(git rev-parse HEAD)"
    $sdk = 'msal4j-sdk'
    $modules = @($sdk, 'msal4j-brokers', 'msal4j-persistence-extension')
    $reports = @($modules | ForEach-Object { "$_\target\surefire-reports" })
    if ($PackagedOnly) {
        & $Maven @options -pl $sdk clean install '-Dskip.unit.tests=true' '-Dskip.integration.tests=true' `
            '-Drevapi.failBuildOnProblemsFound=false' *> "$work\maven.log"
        if ($LASTEXITCODE) { throw 'SDK build/install failed' }
    } else {
        Verify 'Java 8 reactor build and ordinary unit tests' @('clean', 'install', '-fae',
            '-Dmsal.unit.ephemeralCertificate=true', '-Drevapi.failBuildOnProblemsFound=false',
            '-Dskip.integration.tests=true', '-Dadfs.disabled=true') $reports $false
    }
    $version = ([xml](Get-Content "$sdk\pom.xml" -Raw)).project.version
    $digest = (Get-FileHash "$sdk\target\msal4j-$version.jar" -Algorithm SHA256).Hash.ToLowerInvariant()
    Report "msal4j-$version.jar SHA-256: $digest"
    if (!$PackagedOnly) {
        Verify 'Java 25 source functional' @('-pl', $sdk, 'test', '-Dtest=MlDsaCertificateTest,MlDsaPublicApiTest,MlDsaOpaqueKeyTest',
            "-Djvm=$CapableJvm", '-Dmsal.requireMlDsa=true', '-Djacoco.skip=true') @($reports[0]) $true
    }

    Copy-Item "$PSScriptRoot\mldsa-consumer\*" $work -Recurse
    $shared = "$sdk\src\test\java\com\microsoft\aad\msal4j\validation"
    Copy-Item "$shared\*.java" "$work\src\test\java"
    Set-Location $work
    $argsCommon = @('test', "-Dsdk.version=$version", "-Dsdk.sha256=$digest")
    $consumerReports = @('target\surefire-reports')
    Verify 'Java 8 packaged consumer' ($argsCommon + @('-Dtest=PackagedArtifactTest,MlDsaBaselineTest',
        '-Dmsal.requireIncapable=true')) $consumerReports $true
    Verify 'Java 25 packaged consumer' ($argsCommon + @('-Dtest=PackagedArtifactTest,MlDsaPublicApiTest,MlDsaOpaqueKeyTest',
        "-Djvm=$CapableJvm", '-Dmsal.requireMlDsa=true')) $consumerReports $true
    & "$PSScriptRoot\symcrypt-companion\prepare.ps1" -ArchiveDirectory $ArchiveDirectory
    & $Maven @options -f (Join-Path $PSScriptRoot 'symcrypt-companion/pom.xml') install *> "$work\maven.log"
    if ($LASTEXITCODE) { throw 'Companion build/install failed' }
    $jar = Get-Item "$PSScriptRoot\symcrypt-companion\target\msal4j-symcrypt-*.jar"
    $cdigest = (Get-FileHash $jar.FullName).Hash.ToLowerInvariant()
    Report "$($jar.Name) SHA-256: $cdigest"
    $runtime = (New-Item (Join-Path $work 'private-runtime') -ItemType Directory).FullName
    if ($IsWindows) { $env:LOCALAPPDATA = $runtime }
    $companionArgs = $argsCommon + @('-Psymcrypt-validation', "-Dcompanion.sha256=$cdigest", "-Djava.io.tmpdir=$runtime")
    Verify 'Java 8 packaged SymCrypt PFX and grants' ($companionArgs + @('-Dmsal.requireCompanion=true',
        '-Dtest=PackagedArtifactTest,MlDsaPublicApiTest,CompanionNegativeTest,MlDsaBaselineTest#classicalKeysRemainUsable')) $consumerReports $true
    $module = if ($IsWindows) { 'symcrypt.dll' } else { 'libsymcrypt.so.103.13.0' }
    foreach ($damage in 'missing','tampered') {
        $damaged = Join-Path $work "$damage.jar"
        Copy-Item $jar.FullName $damaged
        $zip = [IO.Compression.ZipFile]::Open($damaged, [IO.Compression.ZipArchiveMode]::Update)
        try {
            $entry = "META-INF/msal4j-symcrypt/$module"
            $zip.GetEntry($entry).Delete()
            if ($damage -eq 'tampered') {
                $stream = $zip.CreateEntry($entry).Open()
                try { $stream.WriteByte(0) } finally { $stream.Dispose() }
            }
        } finally { $zip.Dispose() }
        Verify "Java 8 rejects $damage module" ($companionArgs + @('-Pdamaged-companion', "-Ddamaged.jar=$damaged",
            "-Dmodule.damage=$damage", '-Dtest=CompanionIntegrityTest')) $consumerReports $true
    }
    Verify 'Java 25 prefers native with companion installed' ($companionArgs + @("-Djvm=$CapableJvm",
        '-Dmsal.requireMlDsa=true','-Dtest=PackagedArtifactTest,MlDsaPublicApiTest,MlDsaOpaqueKeyTest')) $consumerReports $true
    if ($IsWindows) {
        $cache = @(Get-ChildItem (Join-Path $runtime 'msal4j-symcrypt-validation') -File -Recurse)
        if ($cache.Count -ne 1 -or $cache[0].Name -ne 'symcrypt.dll' -or
            (Get-FileHash $cache[0].FullName).Hash -ne '55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a') {
            throw 'Unexpected Windows private module cache contents'
        }
    } elseif (Get-ChildItem $runtime -Filter 'msal4j-symcrypt-*') { throw 'Private module was not cleaned up' }
} finally {
    if ($IsWindows) { $env:LOCALAPPDATA = $originalLocalAppData }
    Pop-Location
    if ($env:GITHUB_STEP_SUMMARY) { $summary -join "`n`n" >> $env:GITHUB_STEP_SUMMARY }
    Remove-Item -LiteralPath $work -Recurse -Force
}
