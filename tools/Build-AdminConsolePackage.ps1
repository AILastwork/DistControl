#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutputPath,
    [string]$CentralDirectory
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($CentralDirectory)) { $CentralDirectory = Join-Path $root 'build\central' }
if (-not $SkipBuild) {
    & (Join-Path $root 'build-vs.cmd') Release
    if ($LASTEXITCODE -ne 0) { throw 'Native Release build failed.' }
    & (Join-Path $PSScriptRoot 'Build-CentralComponents.ps1') -OutputDirectory $CentralDirectory
    if ($LASTEXITCODE -ne 0) { throw 'Central components build failed.' }
}
$inputs = @(
    @{ Source = (Join-Path $CentralDirectory 'DistControl.CentralAdmin.exe'); Name = 'DistControl.CentralAdmin.exe' },
    @{ Source = (Join-Path $root 'build\x64\Release\DistControl.Admin.exe'); Name = 'DistControl.Admin.exe' },
    @{ Source = (Join-Path $root 'installer\AdminConsole-README.ru.txt'); Name = 'README.ru.txt' }
)
foreach ($inputFile in $inputs) {
    if (-not (Test-Path -LiteralPath $inputFile.Source -PathType Leaf)) { throw "Missing package input: $($inputFile.Source)" }
}
$consoleVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($inputs[0].Source)
$editorVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($inputs[1].Source)
if ($consoleVersion.FileVersion -ne $editorVersion.FileVersion) {
    throw "Console/editor version mismatch: $($consoleVersion.FileVersion) vs $($editorVersion.FileVersion). Rebuild both."
}
$version = '{0}.{1}.{2}' -f $consoleVersion.FileMajorPart, $consoleVersion.FileMinorPart, $consoleVersion.FileBuildPart
if ($consoleVersion.FilePrivatePart) { $version += '.' + $consoleVersion.FilePrivatePart }
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $root "dist\DistControl-AdminConsole-$version.zip"
}
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
[IO.Directory]::CreateDirectory((Split-Path -Parent $OutputPath)) | Out-Null
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$manifest = [ordered]@{
    version = $consoleVersion.FileVersion
    files = @($inputs | ForEach-Object {
        [ordered]@{ path = $_.Name; sha256 = (Get-FileHash -LiteralPath $_.Source -Algorithm SHA256).Hash }
    })
}
$stream = [IO.File]::Open($OutputPath, [IO.FileMode]::Create, [IO.FileAccess]::Write)
$archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($inputFile in $inputs) {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $inputFile.Source, $inputFile.Name) | Out-Null
    }
    $writer = New-Object IO.StreamWriter($archive.CreateEntry('manifest.json').Open(), (New-Object Text.UTF8Encoding($false)))
    try { $writer.Write(($manifest | ConvertTo-Json -Depth 5)) } finally { $writer.Dispose() }
}
finally { $archive.Dispose(); $stream.Dispose() }
$hash = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash
[IO.File]::WriteAllText("$OutputPath.sha256", "$hash  $(Split-Path -Leaf $OutputPath)`r`n", (New-Object Text.UTF8Encoding($false)))
Write-Host "Admin console package: $OutputPath"
Write-Host "Version: $($consoleVersion.FileVersion); SHA256: $hash"
