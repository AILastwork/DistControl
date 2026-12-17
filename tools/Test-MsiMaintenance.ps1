#Requires -Version 5.1
# Validate /i maintenance scheduling with a harmless, hidden per-user test MSI.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$testRoot = [IO.Path]::GetFullPath((Join-Path $env:TEMP ('DistControl-msi-maintenance-' + [Guid]::NewGuid().ToString('N'))))
$id = [Guid]::NewGuid().ToString('N')
$productCode = '{' + [Guid]::NewGuid().ToString().ToUpperInvariant() + '}'
$installerRoot = Join-Path $env:LOCALAPPDATA "DistControl-MsiTest-$id"
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$installed = $false
try {
    $source = Join-Path $testRoot 'Callback.cs'
    $exe = Join-Path $testRoot 'Callback.exe'
    $msi = Join-Path $testRoot 'Maintenance.msi'
    $counter = Join-Path $testRoot 'callbacks.txt'
    [IO.File]::WriteAllText($source, 'using System.IO; internal static class Callback { private static int Main(string[] args) { File.AppendAllText(args[0], "called\n"); return 0; } }')
    & (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe') /nologo /target:exe "/out:$exe" $source
    if ($LASTEXITCODE -ne 0) { throw 'MSI test callback build failed.' }
    $escape = [Security.SecurityElement]
    $condition = 'NOT REMOVE AND NOT ACTION="ADMIN" AND NOT UPGRADINGPRODUCTCODE'
    $wxs = @"
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
 <Product Id="$productCode" Name="DistControl maintenance test $id" Language="1033" Version="1.0.0" Manufacturer="DistControl" UpgradeCode="$([Guid]::NewGuid())">
  <Package InstallerVersion="500" Compressed="yes" InstallScope="perUser" Platform="x64" />
  <MediaTemplate EmbedCab="yes" /><Property Id="ARPSYSTEMCOMPONENT" Value="1" />
  <Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="LocalAppDataFolder"><Directory Id="INSTALLDIR" Name="DistControl-MsiTest-$id" /></Directory></Directory>
  <DirectoryRef Id="INSTALLDIR"><Component Id="CallbackComponent" Guid="$([Guid]::NewGuid())">
   <File Id="CallbackExe" Source="$($escape::Escape($exe))" />
   <RegistryValue Root="HKCU" Key="Software\DistControl\MaintenanceTests\$id" Name="Installed" Type="integer" Value="1" KeyPath="yes" />
   <RemoveFolder Id="RemoveTestFolder" On="uninstall" />
  </Component></DirectoryRef>
  <Feature Id="Main" Level="1"><ComponentRef Id="CallbackComponent" /></Feature>
  <CustomAction Id="RunDistControlSetup" FileKey="CallbackExe" ExeCommand="&quot;$($escape::Escape($counter))&quot;" Execute="deferred" Impersonate="yes" Return="check" />
  <InstallExecuteSequence><Custom Action="RunDistControlSetup" After="InstallFiles">$($escape::Escape($condition))</Custom></InstallExecuteSequence>
 </Product>
</Wix>
"@
    $wxsPath = Join-Path $testRoot 'Maintenance.wxs'
    $object = Join-Path $testRoot 'Maintenance.wixobj'
    [IO.File]::WriteAllText($wxsPath, $wxs)
    $wix = Join-Path $root 'build\tools\wix-3.14.1\tools'
    & (Join-Path $wix 'candle.exe') -nologo -arch x64 -out $object $wxsPath
    if ($LASTEXITCODE -ne 0) { throw 'MSI maintenance test compilation failed.' }
    & (Join-Path $wix 'light.exe') -nologo -out $msi $object
    if ($LASTEXITCODE -ne 0) { throw 'MSI maintenance test link failed.' }
    for ($pass = 1; $pass -le 2; $pass++) {
        $process = Start-Process msiexec.exe -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart', '/l*v', ('"' + (Join-Path $testRoot "install-$pass.log") + '"')) -PassThru -Wait -WindowStyle Hidden
        $installed = $true
        if ($process.ExitCode -ne 0) { throw "MSI maintenance test pass $pass failed with $($process.ExitCode). Log: $testRoot" }
    }
    if ([IO.File]::ReadAllLines($counter).Count -ne 2) { throw 'MSI /i did not run the callback again for an installed product.' }
    Write-Output 'Native Windows Installer maintenance test passed: /i executes the per-user setup callback again for an installed product.'
}
finally {
    if ($installed) {
        $remove = Start-Process msiexec.exe -ArgumentList @('/x', $productCode, '/qn', '/norestart') -PassThru -Wait -WindowStyle Hidden
        if ($remove.ExitCode -notin @(0, 1605)) { throw "Cannot remove the harmless test MSI $productCode. Exit code: $($remove.ExitCode)" }
    }
    $resolved = [IO.Path]::GetFullPath($testRoot)
    if (-not $resolved.StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\DistControl-msi-maintenance-', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe MSI test cleanup target.' }
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
    if (Test-Path -LiteralPath $installerRoot) { throw "Test MSI left files behind: $installerRoot" }
}
