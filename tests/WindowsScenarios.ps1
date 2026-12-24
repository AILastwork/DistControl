#Requires -Version 5.1
param([string]$HourBuild, [switch]$SessionLoad)
$ErrorActionPreference = 'Stop'
$bin = (Resolve-Path "$PSScriptRoot\..\build\central").Path
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
foreach ($source in @("$PSScriptRoot\ServerAddressTests.cs", "$PSScriptRoot\OwnerPolicyTests.cs", "$PSScriptRoot\ConsoleGrid.cs", "$PSScriptRoot\AgentTransport.cs", "$PSScriptRoot\StoreLoad.cs", "$PSScriptRoot\ServerScenarios.cs", "$PSScriptRoot\..\tools\Test-ServerStore.cs")) {
    $exe = Join-Path $bin ([IO.Path]::GetFileNameWithoutExtension($source) + '.exe')
    $inputs = @($source)
    if ($source.EndsWith("OwnerPolicyTests.cs")) { $inputs += "$PSScriptRoot\..\src\DistControl.Agent\OwnerPolicy.cs" }
    if ($source.EndsWith("ServerAddressTests.cs")) { $inputs += "$PSScriptRoot\..\src\Shared\ServerAddresses.cs" }
    $options = @()
    if ($source.EndsWith('StoreLoad.cs')) {
        $inputs += "$PSScriptRoot\LoadLoopback.cs"
        if ($HourBuild) {
            $env:DC_TEST_BUILD = $HourBuild
            $options += '--hour'
        }
    }
    $references = @('/reference:System.IO.Compression.dll', '/reference:System.IO.Compression.FileSystem.dll', '/reference:System.Web.Extensions.dll', '/reference:System.Windows.Forms.dll', '/reference:System.Drawing.dll', '/reference:System.DirectoryServices.Protocols.dll',
        "/reference:$bin\DistControl.Agent.exe", "/reference:$bin\DistControl.Server.exe",
        "/reference:$bin\DistControl.CentralAdmin.exe")
    $compilerOutput = & $compiler /nologo @references /platform:x64 /codepage:65001 "/out:$exe" @inputs
    if ($LASTEXITCODE) { throw "Compilation failed for $source $compilerOutput" }
    $ErrorActionPreference = 'Continue'
    try { $log = & $exe @options 2>&1 }
    finally { $ErrorActionPreference = 'Stop' }
    if ($LASTEXITCODE) { throw "Regression in $source $($log -join ' ')" }
    $log | Write-Host
    if ($SessionLoad -and $source.EndsWith('StoreLoad.cs')) {
        & $exe --sessions
        if ($LASTEXITCODE) { throw 'Session load or hot snapshot failed' }
    }
    Remove-Item -LiteralPath $exe
}

# Only exercise file copying on dummy data in a new temporary directory.
$assembly = [Reflection.Assembly]::LoadFrom("$bin\DistControl.Updater.exe")
$apply = $assembly.GetType('DistControl.Updater.Program',$true).GetMethod('Apply',[Reflection.BindingFlags]'Static,NonPublic')
$root = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
try {
    $installed = [IO.Directory]::CreateDirectory("$root\installed").FullName
    $stage = [IO.Directory]::CreateDirectory("$root\stage").FullName
    [IO.File]::WriteAllText("$installed\client.txt",'original')
    [IO.File]::WriteAllText("$installed\profile.txt",'preserve')
    [IO.File]::WriteAllText("$stage\client.txt",'changed')
    [IO.File]::WriteAllText("$stage\extra.txt",'new')
    [IO.File]::WriteAllText("$stage\manifest.json",'{"Files":[{"Path":"client.txt"},{"Path":"extra.txt"},{"Path":"missing.txt"}]}')
    $failed = $false
    try { $apply.Invoke($null, [object[]]@($stage,$installed)) }
    catch {
        if ($_.Exception.GetBaseException() -isnot [IO.FileNotFoundException]) { throw }
        $failed = $true
    }
    if (!$failed -or (Test-Path "$installed\extra.txt") -or
        [IO.File]::ReadAllText("$installed\client.txt") -cne 'original' -or
        [IO.File]::ReadAllText("$installed\profile.txt") -cne 'preserve' -or
        !(Get-ChildItem "$root\backup-*\client.txt")) { throw 'T046: partial update rollback failed' }
    Write-Host 'T046: original restored, extra removed, unrelated profile untouched'
} finally {
    if (Test-Path $root) { [IO.Directory]::Delete($root,$true) }
}
