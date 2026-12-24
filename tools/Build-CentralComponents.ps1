#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDirectory
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $root "build\central"
}
$compiler = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path -LiteralPath $compiler)) { throw "C# compiler not found: $compiler" }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function Build-CSharp([string]$Name, [string[]]$Sources, [string[]]$References, [string]$Target = "exe", [string]$Manifest = "", [string]$Resource = "") {
    $output = Join-Path $OutputDirectory $Name
    $arguments = @("/nologo", "/codepage:65001", "/target:$Target", "/platform:x64", "/out:$output")
    $arguments += $References | ForEach-Object { "/reference:$_" }
    if ($Resource) { $arguments += "/resource:$Resource,DistControl.RemoteClient.ps1" }
    if (-not [string]::IsNullOrWhiteSpace($Manifest)) { $arguments += "/win32manifest:$Manifest" }
    if ($Name -eq "DistControl.CentralAdmin.exe") {
        $revision = $env:GITHUB_SHA
        if (!$revision -and (Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $root ".git"))) {
            $revision = & git -C $root rev-parse HEAD
        }
        if ($revision -match '^[0-9a-fA-F]{8,40}$') {
            $buildInfo = Join-Path $OutputDirectory "CentralAdmin.BuildInfo.cs"
            Set-Content -LiteralPath $buildInfo -Encoding ASCII -Value (
                '[assembly: System.Reflection.AssemblyInformationalVersion("' + $revision.Substring(0, 8) + '")]')
            $arguments += $buildInfo
        }
    }
    $arguments += $Sources
    & $compiler @arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name build failed." }
    Write-Host "$Name`: $output"
}

Build-CSharp "DistControl.Agent.exe" `
    @((Join-Path $root "src\Shared\ServerAddresses.cs"),
      (Join-Path $root "src\Shared\RemoteVpn.cs"),
      (Join-Path $root "src\DistControl.Agent\Program.cs"),
      (Join-Path $root "src\DistControl.Agent\VpnCredentialsListener.cs"),
      (Join-Path $root "src\DistControl.Agent\OwnerPolicy.cs")) `
    @("System.ServiceProcess.dll", "System.Web.Extensions.dll", "System.Security.dll", "System.IO.Compression.dll", "System.IO.Compression.FileSystem.dll")

Build-CSharp "DistControl.Updater.exe" `
    @((Join-Path $root "src\DistControl.Updater\Program.cs")) `
    @("System.ServiceProcess.dll", "System.Web.Extensions.dll")

Build-CSharp "DistControl.CentralAdmin.exe" `
    @((Join-Path $root "src\Shared\ServerAddresses.cs"),
      (Join-Path $root "src\Shared\RemoteVpn.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\Program.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\SessionHistory.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\Assignments.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\EditorLocator.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\ProfilePicker.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\Selections.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\Workspace.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\ConsoleAppearance.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\Computers.cs"),
      (Join-Path $root "src\DistControl.CentralAdmin\ServerPage.cs"),
      (Join-Path $root "src\Shared\VersionFooter.cs")) `
    @("System.Windows.Forms.dll", "System.Drawing.dll", "System.Web.Extensions.dll", "System.Security.dll", "System.DirectoryServices.dll", "System.DirectoryServices.Protocols.dll", "System.DirectoryServices.AccountManagement.dll", "System.IO.Compression.dll", "System.IO.Compression.FileSystem.dll") `
    "winexe" `
    (Join-Path $root "src\DistControl.CentralAdmin\DistControl.CentralAdmin.manifest") `
    (Join-Path $root "src\DistControl.CentralAdmin\RemoteClient.ps1")

& (Join-Path $root "server\Build-DistControlServer.ps1") -OutputDirectory $OutputDirectory
if ($LASTEXITCODE -ne 0) { throw "DistControl.Server build failed." }
