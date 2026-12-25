#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$Version = "0.9.8",
    [string]$DefaultServerUrl = "http://10.14.32.179:8765",
    [string]$DefaultUsageStateDirectory = "\\dfs\fs\IT\soft\DistKontrol\time",
    [string]$WixVersion = "3.14.1"
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DistDir = Join-Path $Root "dist"
$Wxs = Join-Path $PSScriptRoot "msi\DistControl.Client.wxs"
$SetupExe = Join-Path $DistDir "DistControl-Setup.exe"
$ObjDir = Join-Path $Root "build\msi"
$WixObj = Join-Path $ObjDir "DistControl.Client.wixobj"
$Output = Join-Path $DistDir "DistControl-Client-$Version.msi"
$HashOutput = "$Output.sha256"

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "MSI version must contain three numeric parts, for example 0.8.21."
}
if ([string]::IsNullOrWhiteSpace($DefaultServerUrl)) {
    throw "DefaultServerUrl is required."
}
if ([string]::IsNullOrWhiteSpace($DefaultUsageStateDirectory)) {
    throw "DefaultUsageStateDirectory is required."
}

& (Join-Path $PSScriptRoot "Build-InstallerPackage.ps1") `
    -SkipBuild:$SkipBuild `
    -DefaultServerUrl $DefaultServerUrl `
    -DefaultUsageStateDirectory $DefaultUsageStateDirectory
if ($LASTEXITCODE -ne 0) {
    throw "DistControl setup build failed."
}

$WixTools = & (Join-Path $PSScriptRoot "Get-WixToolDirectory.ps1") -WixVersion $WixVersion
$Candle = Join-Path $WixTools "candle.exe"
$Light = Join-Path $WixTools "light.exe"

foreach ($path in @($Candle, $Light, $Wxs, $SetupExe)) {
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Required MSI build input is missing: $path"
    }
}

New-Item -ItemType Directory -Path $ObjDir -Force | Out-Null
Remove-Item -LiteralPath $WixObj, $Output, $HashOutput -Force -ErrorAction SilentlyContinue

& $Candle -nologo -arch x64 `
    "-dProductVersion=$Version" `
    "-dSetupExePath=$SetupExe" `
    -out $WixObj $Wxs
if ($LASTEXITCODE -ne 0) {
    throw "WiX candle.exe failed."
}

& $Light -nologo -ext (Join-Path $WixTools "WixUIExtension.dll") -cultures:ru-ru -out $Output $WixObj
if ($LASTEXITCODE -ne 0) {
    throw "WiX light.exe failed."
}

$hash = (Get-FileHash -LiteralPath $Output -Algorithm SHA256).Hash
[IO.File]::WriteAllText($HashOutput, "$hash  $(Split-Path -Leaf $Output)`r`n", (New-Object Text.UTF8Encoding($false)))
Write-Host "MSI package: $Output"
Write-Host "Defaults: server=$DefaultServerUrl; time=$DefaultUsageStateDirectory"
Write-Host "SHA256: $hash"
