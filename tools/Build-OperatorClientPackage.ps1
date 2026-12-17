#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
function Get-BinaryHash([string]$Path) {
    $inputStream = [IO.File]::OpenRead($Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($inputStream))).Replace('-', '') }
    finally { $sha.Dispose(); $inputStream.Dispose() }
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ordinaryClient = Join-Path $root 'build\x64\Release\DistControl.exe'
$ordinaryHash = if (Test-Path -LiteralPath $ordinaryClient) { Get-BinaryHash $ordinaryClient } else { '' }
if (-not $SkipBuild) {
    & (Join-Path $root 'build-vs.cmd') Release Operator
    if ($LASTEXITCODE -ne 0) { throw 'Operator client build failed.' }
}
if ($ordinaryHash -and (Get-BinaryHash $ordinaryClient) -ne $ordinaryHash) {
    throw 'Operator build unexpectedly changed the ordinary client binary.'
}
$executable = Join-Path $root 'build\x64\Release\DistControl.Operator.exe'
$readme = Join-Path $root 'installer\OperatorClient-README.ru.txt'
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($executable)
if ($info.OriginalFilename -ne 'DistControl.Operator.exe') { throw 'The package input is not an Operator client.' }
$version = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
if ([string]::IsNullOrWhiteSpace($OutputPath)) { $OutputPath = Join-Path $root "dist\DistControl-Operator-$version.zip" }
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
[IO.Directory]::CreateDirectory((Split-Path -Parent $OutputPath)) | Out-Null
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$stream = [IO.File]::Open($OutputPath, [IO.FileMode]::Create, [IO.FileAccess]::Write)
$archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
try {
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $executable, 'DistControl.Operator.exe') | Out-Null
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $readme, 'README.ru.txt') | Out-Null
}
finally { $archive.Dispose(); $stream.Dispose() }
$hash = Get-BinaryHash $OutputPath
[IO.File]::WriteAllText("$OutputPath.sha256", "$hash  $(Split-Path -Leaf $OutputPath)`r`n", (New-Object Text.UTF8Encoding($false)))
Write-Host "Operator client package: $OutputPath"
Write-Host "Version: $version; SHA256: $hash"
