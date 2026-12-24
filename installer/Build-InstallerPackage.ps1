#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$BootstrapOnly,
    [switch]$Unified,
    [string]$MsiVersion = "0.9.0",
    [switch]$SkipSetupExe,
    [switch]$VersionedSetup,
    [string]$CertificateThumbprint,
    [string]$CertificatePath,
    [string]$CertificatePassword,
    [string]$DefaultServerUrl = "http://10.14.32.179:8765",
    [string]$DefaultUsageStateDirectory = "\\dfs\fs\IT\soft\DistKontrol\time",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ReleaseDir = Join-Path $Root "build\x64\Release"
$DistDir = Join-Path $Root "dist"
$StageDir = Join-Path $DistDir "DistControl-Installer"
$ZipPath = Join-Path $DistDir "DistControl-Installer.zip"
$SetupExePath = Join-Path $DistDir "DistControl-Setup.exe"
if ($VersionedSetup) {
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $ReleaseDir 'DistControl.exe')).FileVersion
    $SetupExePath = Join-Path $DistDir "DistControl-Setup-$version.exe"
}
$SetupStubPath = Join-Path $DistDir "DistControl-Setup.stub.exe"
$SetupSourcePath = Join-Path $PSScriptRoot "SetupBootstrapper.cs"
$SetupDefaultsSourcePath = Join-Path $DistDir "SetupDefaults.generated.cs"
$SetupManifestPath = Join-Path $PSScriptRoot "SetupBootstrapper.manifest"
$UninstallExePath = Join-Path $DistDir "Uninstall-DistControl.exe"
$UninstallSourcePath = Join-Path $PSScriptRoot "UninstallBootstrapper.cs"
$UninstallManifestPath = Join-Path $PSScriptRoot "UninstallBootstrapper.manifest"
$SignScriptPath = Join-Path $PSScriptRoot "Sign-DiskControl.ps1"
$PayloadMarker = "DKSETUP1"

function Copy-IntoStage([string]$RelativePath) {
    $source = Join-Path $Root $RelativePath
    if (-not (Test-Path -LiteralPath $source)) {
        throw "Missing package input: $source"
    }

    $destination = Join-Path $StageDir $RelativePath
    $parent = Split-Path -Parent $destination
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Copy-Item -LiteralPath $source -Destination $destination -Force
}

function Copy-IntoStageAs([string]$Source, [string]$RelativeDestination) {
    if (-not (Test-Path -LiteralPath $Source)) {
        throw "Missing package input: $Source"
    }

    $destination = Join-Path $StageDir $RelativeDestination
    $parent = Split-Path -Parent $destination
    if ($parent) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Copy-Item -LiteralPath $Source -Destination $destination -Force
}

# The VirtualHere USB driver used by dkcl64.exe is exported from a computer
# where the DistKontrol client installed it (pnputil /export-driver) and is not
# kept in git, like dkcl64.exe itself.
$DriverSourceDir = Join-Path $Root "driver-export\virtualhere-vhusb3hc"

function Assert-VirtualHereDriverPackage {
    foreach ($name in @("vhusb3hc.inf", "vhusb3hc.sys", "vhusb3hc.cat")) {
        if (-not (Test-Path -LiteralPath (Join-Path $DriverSourceDir $name))) {
            throw "VirtualHere driver package is incomplete: $name is missing in $DriverSourceDir. Export it with: pnputil /export-driver <oemNN.inf for vhusb3hc.inf> `"$DriverSourceDir`""
        }
    }
    foreach ($name in @("vhusb3hc.cat", "vhusb3hc.sys")) {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $DriverSourceDir $name)
        if ($signature.Status -ne "Valid" -or -not $signature.SignerCertificate -or
            $signature.SignerCertificate.Subject -notmatch "Microsoft") {
            throw "VirtualHere driver file $name is not validly signed by Microsoft: $($signature.Status)."
        }
    }
}

function Get-CSharpCompiler {
    $candidates = @(
        (Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
        (Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe")
    )

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }

    throw "C# compiler was not found. Cannot build DistControl-Setup.exe."
}

function Add-FileToStream([System.IO.Stream]$Output, [string]$Path) {
    $input = [System.IO.File]::OpenRead($Path)
    try {
        $input.CopyTo($Output)
    }
    finally {
        $input.Dispose()
    }
}

function ConvertTo-CSharpStringLiteral([string]$Value) {
    if ($null -eq $Value) {
        return '""'
    }
    return '"' + $Value.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n') + '"'
}

function Write-SetupDefaultsSource {
    $serverLiteral = ConvertTo-CSharpStringLiteral $DefaultServerUrl
    $usageLiteral = ConvertTo-CSharpStringLiteral $DefaultUsageStateDirectory
    $source = @"
internal static class SetupDefaults
{
    public const string ServerUrl = $serverLiteral;
    public const string UsageStateDirectory = $usageLiteral;
}
"@
    [IO.File]::WriteAllText($SetupDefaultsSourcePath, $source, (New-Object Text.UTF8Encoding($false)))
}

function Build-SetupExe {
    if ($SkipSetupExe) {
        return
    }

    if (-not (Test-Path -LiteralPath $SetupSourcePath)) {
        throw "Missing setup bootstrapper source: $SetupSourcePath"
    }
    if (-not (Test-Path -LiteralPath $SetupManifestPath)) {
        throw "Missing setup bootstrapper manifest: $SetupManifestPath"
    }

    $csc = Get-CSharpCompiler
    Write-SetupDefaultsSource
    $setupOutputPath = $SetupExePath
    if (Test-Path -LiteralPath $SetupStubPath) {
        Remove-Item -LiteralPath $SetupStubPath -Force
    }
    if (-not $BootstrapOnly -and (Test-Path -LiteralPath $SetupExePath)) {
        try {
            Remove-Item -LiteralPath $SetupExePath -Force
        }
        catch {
            $setupOutputPath = Join-Path $DistDir ("DistControl-Setup-{0}.exe" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
            Write-Warning "Cannot replace $SetupExePath. It may still be running. Building $setupOutputPath instead."
        }
    }

    & $csc `
        /nologo `
        /codepage:65001 `
        /target:winexe `
        /platform:x64 `
        "/win32manifest:$SetupManifestPath" `
        "/out:$SetupStubPath" `
        /reference:System.Windows.Forms.dll `
        /reference:System.Drawing.dll `
        /reference:System.Security.dll `
        /reference:System.IO.Compression.dll `
        /reference:System.IO.Compression.FileSystem.dll `
        $SetupSourcePath `
        $SetupDefaultsSourcePath `
        (Join-Path $Root "src\Shared\VersionFooter.cs")

    if ($LASTEXITCODE -ne 0) {
        throw "Setup bootstrapper build failed."
    }

    if ($BootstrapOnly) { return }
    $zipInfo = Get-Item -LiteralPath $ZipPath
    $output = [System.IO.File]::Open($setupOutputPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    try {
        Add-FileToStream $output $SetupStubPath
        Add-FileToStream $output $ZipPath
        $lengthBytes = [BitConverter]::GetBytes([Int64]$zipInfo.Length)
        $markerBytes = [Text.Encoding]::ASCII.GetBytes($PayloadMarker)
        $output.Write($lengthBytes, 0, $lengthBytes.Length)
        $output.Write($markerBytes, 0, $markerBytes.Length)
    }
    finally {
        $output.Dispose()
    }

    Remove-Item -LiteralPath $SetupStubPath, $SetupDefaultsSourcePath -Force -ErrorAction SilentlyContinue
    Write-Host "Setup executable: $setupOutputPath"
    return $setupOutputPath
}

function Build-UninstallExe {
    if (-not (Test-Path -LiteralPath $UninstallSourcePath)) {
        throw "Missing uninstall bootstrapper source: $UninstallSourcePath"
    }
    if (-not (Test-Path -LiteralPath $UninstallManifestPath)) {
        throw "Missing uninstall bootstrapper manifest: $UninstallManifestPath"
    }

    $csc = Get-CSharpCompiler
    if (Test-Path -LiteralPath $UninstallExePath) {
        Remove-Item -LiteralPath $UninstallExePath -Force
    }

    & $csc `
        /nologo `
        /codepage:65001 `
        /target:winexe `
        /platform:x64 `
        "/win32manifest:$UninstallManifestPath" `
        "/out:$UninstallExePath" `
        /reference:System.Windows.Forms.dll `
        /reference:System.Drawing.dll `
        $UninstallSourcePath `
        (Join-Path $Root "src\Shared\VersionFooter.cs")

    if ($LASTEXITCODE -ne 0) {
        throw "Uninstall bootstrapper build failed."
    }

    Write-Host "Uninstall executable: $UninstallExePath"
}

function Invoke-CodeSigning([string[]]$Files) {
    if (-not $CertificateThumbprint -and -not $CertificatePath) {
        Write-Host "Signing skipped: no certificate was provided."
        return
    }

    if (-not (Test-Path -LiteralPath $SignScriptPath)) {
        throw "Missing signing script: $SignScriptPath"
    }

    $args = @("-File", $SignScriptPath, "-TimestampUrl", $TimestampUrl, "-Files") + $Files
    if ($CertificateThumbprint) {
        $args += @("-CertificateThumbprint", $CertificateThumbprint)
    }
    if ($CertificatePath) {
        $args += @("-CertificatePath", $CertificatePath)
    }
    if ($CertificatePassword) {
        $args += @("-CertificatePassword", $CertificatePassword)
    }

    powershell.exe -NoProfile -ExecutionPolicy Bypass @args
    if ($LASTEXITCODE -ne 0) {
        throw "Code signing failed."
    }
}

if ($Unified) {
    if ($BootstrapOnly -or $SkipSetupExe -or $VersionedSetup) { throw "Unified requires a full setup build." }
    if ($CertificatePath -or $CertificateThumbprint) { throw "Unified MSI signing must be configured separately." }
    & (Join-Path $PSScriptRoot "Build-MsiPackage.ps1") -Version $MsiVersion -SkipBuild:$SkipBuild -DefaultServerUrl $DefaultServerUrl -DefaultUsageStateDirectory $DefaultUsageStateDirectory
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $ReleaseDir 'DistControl.exe')).FileVersion
    & (Join-Path $Root "tools\Build-ClientUpdatePackage.ps1") -Version $version -SkipBuild
    $SkipBuild = $true
    $SetupExePath = Join-Path $DistDir "DistControl-Unified-$version.exe"
}

if (-not $SkipBuild) {
    & (Join-Path $Root "build-vs.cmd") Release
    if ($LASTEXITCODE -ne 0) {
        throw "Release build failed."
    }
    & (Join-Path $Root "tools\Build-CentralComponents.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "Central components build failed."
    }
}

Invoke-CodeSigning -Files @(
    (Join-Path $ReleaseDir "DistControl.exe"),
    (Join-Path $ReleaseDir "DistControl.Admin.exe"),
    (Join-Path $Root "build\central\DistControl.Agent.exe"),
    (Join-Path $Root "build\central\DistControl.Updater.exe")
)

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
Build-UninstallExe
Invoke-CodeSigning -Files @($UninstallExePath)

if ($BootstrapOnly) {
    Build-SetupExe
    return
}

if (Test-Path -LiteralPath $StageDir) {
    Remove-Item -LiteralPath $StageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

foreach ($relative in @(
    "install.cmd",
    "uninstall.cmd",
    "repair-uninstall.cmd",
    "tools\Repair-Uninstall-DistControl.ps1",
    "installer\Install-DiskControl.ps1",
    "installer\ClientLifecycle.ps1",
    "installer\Uninstall-DiskControl.ps1",
    "installer\Launch-Install-DiskControl.ps1",
    "installer\Launch-Uninstall-DiskControl.ps1",
    "installer\Sign-DiskControl.ps1",
    "DistControl-guide.html",
    "dkcl64.exe",
    "dkcl.ini",
    "allowlist.example.json"
)) {
    Copy-IntoStage $relative
}

Copy-IntoStageAs (Join-Path $Root "installer\Client-README.md") "README.md"

Copy-IntoStageAs $UninstallExePath "Uninstall-DistControl.exe"
& (Join-Path $Root "server\Build-ServerPackage.ps1") -SkipBuild
Copy-IntoStageAs (Join-Path $DistDir 'DistControl-Server-Setup.exe') 'DistControl-Server-Setup.exe'
Copy-IntoStage 'build\central\DistControl.CentralAdmin.exe'

Assert-VirtualHereDriverPackage
foreach ($name in @("vhusb3hc.inf", "vhusb3hc.sys", "vhusb3hc.cat")) {
    Copy-IntoStageAs (Join-Path $DriverSourceDir $name) "drivers\vhusb3hc\$name"
}

foreach ($relative in @(
    "build\x64\Release\DistControl.exe",
    "build\x64\Release\DistControl.Admin.exe",
    "build\central\DistControl.Agent.exe",
    "build\central\DistControl.Updater.exe"
)) {
    Copy-IntoStage $relative
}

if ($Unified) {
    Copy-IntoStageAs (Join-Path $DistDir "DistControl-Client-$MsiVersion.msi") 'DistControl-Client.msi'
    Copy-IntoStageAs (Join-Path $DistDir "DistControl-Update-$version.zip") 'DistControl-Update.zip'
}
if (Test-Path -LiteralPath $ZipPath) {
    Remove-Item -LiteralPath $ZipPath -Force
}
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -Force

# Self-contained recovery for machines whose cached MSI/uninstaller is broken.
# Keep the same relative layout as the full package; no installed EXE is needed.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$repairVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($UninstallExePath)
$repairZip = Join-Path $DistDir ('DistControl-UninstallRepair-{0}.{1}.{2}.zip' -f $repairVersion.FileMajorPart, $repairVersion.FileMinorPart, $repairVersion.FileBuildPart)
if (Test-Path -LiteralPath $repairZip) { Remove-Item -LiteralPath $repairZip -Force }
$repairArchive = [IO.Compression.ZipFile]::Open($repairZip, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($relative in @('repair-uninstall.cmd', 'tools\Repair-Uninstall-DistControl.ps1',
        'installer\ClientLifecycle.ps1', 'installer\Uninstall-DiskControl.ps1', 'installer\Launch-Uninstall-DiskControl.ps1')) {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($repairArchive, (Join-Path $StageDir $relative), $relative.Replace('\', '/')) | Out-Null
    }
}
finally { $repairArchive.Dispose() }
Write-Host "Uninstall repair package: $repairZip"

Write-Host "Installer package: $ZipPath"
$builtSetupPath = Build-SetupExe
if ($builtSetupPath -and (Test-Path -LiteralPath $builtSetupPath)) {
    Invoke-CodeSigning -Files @($builtSetupPath)
}

& (Join-Path $Root "tools\Build-AdminConsolePackage.ps1") -SkipBuild
if ($LASTEXITCODE -ne 0) { throw "Admin console package build failed." }
