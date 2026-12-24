#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$id = [Guid]::NewGuid().ToString('N')
$temp = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP "DistControl-Msi-$id")).FullName
$productCode = [Guid]::NewGuid().ToString('B').ToUpperInvariant()
$msi = Join-Path $temp 'ClientTest.msi'
$marker = Join-Path $temp 'arguments.txt'
$log = Join-Path $temp 'msi.log'
$installed = $false

function Invoke-TestMsi([string[]]$Arguments) {
    $process = Start-Process msiexec.exe -ArgumentList ($Arguments + @('/qn', '/norestart', '/l*v', ('"' + $log + '"'))) -PassThru -Wait
    $process.ExitCode
}

try {
    $source = Join-Path $temp 'SetupProbe.cs'
    $exe = Join-Path $temp 'SetupProbe.exe'
    $escapedMarker = $marker.Replace('"', '""')
    [IO.File]::WriteAllText($source, @"
using System.IO;
internal static class SetupProbe
{
    private static void Main(string[] args)
    {
        File.WriteAllLines(@"$escapedMarker", args);
    }
}
"@)
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe "/out:$exe" $source
    if ($LASTEXITCODE -ne 0) { throw 'Cannot compile the MSI test payload.' }

    # Build the real package definition with a separate identity and a harmless payload.
    $wxs = Join-Path $temp 'ClientTest.wxs'
    $xml = New-Object Xml.XmlDocument
    $xml.Load((Join-Path $root 'installer\msi\DistControl.Client.wxs'))
    $namespace = New-Object Xml.XmlNamespaceManager($xml.NameTable)
    $namespace.AddNamespace('w', $xml.DocumentElement.NamespaceURI)
    $product = $xml.SelectSingleNode('//w:Product', $namespace)
    $product.SetAttribute('Id', $productCode)
    $product.SetAttribute('UpgradeCode', [Guid]::NewGuid().ToString())
    $xml.SelectSingleNode('//w:Component', $namespace).SetAttribute('Guid', [Guid]::NewGuid().ToString())
    $xml.SelectSingleNode('//w:Directory[@Id="INSTALLFOLDER"]', $namespace).SetAttribute('Name', "DistControl MSI Test $id")
    $xml.Save($wxs)
    $wix = & (Join-Path $root 'installer\Get-WixToolDirectory.ps1')
    $object = Join-Path $temp 'ClientTest.wixobj'
    $messages = & (Join-Path $wix 'candle.exe') -nologo -arch x64 '-dProductVersion=1.0.0' "-dSetupExePath=$exe" -out $object $wxs
    $messages | Write-Host
    if ($LASTEXITCODE -ne 0) { throw "WiX compilation failed. $($messages -join ' ')" }
    $messages = & (Join-Path $wix 'light.exe') -nologo -ext (Join-Path $wix 'WixUIExtension.dll') -cultures:ru-ru -out $msi $object
    $messages | Write-Host
    if ($LASTEXITCODE -ne 0) { throw "WiX linking failed. $($messages -join ' ')" }

    $install = @('/i', ('"' + $msi + '"'))
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($invalid in @(
        @{ Arguments = $install; Action = 'RequireDistControlProfile' },
        @{ Arguments = $install + "DISTCONTROLTARGETUSERSID=$sid\"; Action = 'RejectDistControlArgument' }
    )) {
        $code = Invoke-TestMsi $invalid.Arguments
        if ($code -eq 0) { $installed = $true }
        if ($code -ne 1603 -or (Test-Path -LiteralPath $marker) -or
            !(Select-String -LiteralPath $log -Pattern "Doing action: $($invalid.Action)" -SimpleMatch -Quiet)) {
            throw "Invalid MSI arguments did not fail in $($invalid.Action) before setup. Exit code: $code"
        }
    }
    $server = 'http://distcontrol.example.test:8765'
    $code = Invoke-TestMsi ($install + "DISTCONTROLTARGETUSERSID=$sid" + "DISTCONTROLENSUREUSER=1" + "DISTCONTROLSERVERURL=$server")
    if ($code -eq 0) { $installed = $true }
    $expected = @('--msi-silent', '--target-user-sid', $sid, '--ensure-user', '1', '--server-url', $server)
    if (!$installed -or !(Test-Path -LiteralPath $marker) -or
        (([IO.File]::ReadAllLines($marker) -join '|') -ne ($expected -join '|'))) {
        throw "MSI did not send the confirmed profile and settings to setup. Exit code: $code"
    }
    $code = Invoke-TestMsi @('/x', $productCode)
    if ($code -ne 0 -or [IO.File]::ReadAllText($marker).Trim() -ne '--msi-uninstall') {
        throw "MSI uninstall did not complete. Exit code: $code"
    }
    $installed = $false
    Write-Host 'Client MSI passed validation, confirmed SID transfer and uninstall on Windows.'
}
catch {
    Write-Host "::error::$($_.Exception.GetBaseException().Message -replace '[\r\n]+',' ')"
    if (Test-Path -LiteralPath $log) {
        $details = Select-String -LiteralPath $log -Pattern 'RequireDistControlProfile|RejectDistControlArgument|Return value 3|Error [0-9]{4}.' |
            Select-Object -Last 15 | ForEach-Object { $_.Line.Trim() }
        Write-Host "::error::$($details -join ' | ')"
        Get-Content -LiteralPath $log -Tail 65 | Write-Host
    }
    throw
}
finally {
    if ($installed) {
        $code = Invoke-TestMsi @('/x', $productCode)
        if ($code -notin @(0, 1605)) { throw "Cannot remove MSI test product $productCode (code $code)." }
    }
    [IO.Directory]::Delete($temp, $true)
}
