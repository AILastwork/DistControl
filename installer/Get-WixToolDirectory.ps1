#Requires -Version 5.1
[CmdletBinding()]
param([string]$WixVersion = "3.14.1")

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BuildToolsDir = Join-Path $Root "build\tools"
$WixDir = Join-Path $BuildToolsDir "wix-$WixVersion"
$WixPackage = Join-Path $BuildToolsDir "wix-$WixVersion.nupkg"
$WixZip = Join-Path $BuildToolsDir "wix-$WixVersion.zip"
$Candle = Join-Path $WixDir "tools\candle.exe"
$Light = Join-Path $WixDir "tools\light.exe"

if (-not (Test-Path -LiteralPath $Candle) -or -not (Test-Path -LiteralPath $Light)) {
    Write-Host "Download WiX Toolset $WixVersion to $WixDir"
    New-Item -ItemType Directory -Path $BuildToolsDir -Force | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing `
        -Uri "https://www.nuget.org/api/v2/package/wix/$WixVersion" `
        -OutFile $WixPackage
    Copy-Item -LiteralPath $WixPackage -Destination $WixZip -Force
    if (Test-Path -LiteralPath $WixDir) {
        Remove-Item -LiteralPath $WixDir -Recurse -Force
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($WixZip, $WixDir)
    Remove-Item -LiteralPath $WixPackage, $WixZip -Force -ErrorAction SilentlyContinue
}

Join-Path $WixDir "tools"
