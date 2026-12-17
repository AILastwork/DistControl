#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$testRoot = [IO.Path]::GetFullPath((Join-Path $env:TEMP ('DistControl-uninstall-lock-test-' + [Guid]::NewGuid().ToString('N'))))
$install = Join-Path $testRoot 'Programs\DistControl'
$workerTemp = Join-Path $testRoot 'WorkerTemp'
New-Item -ItemType Directory -Path $install, $workerTemp -Force | Out-Null
try {
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $exe = Join-Path $install 'Uninstall-DistControl.exe'
    # Compile the actual worker without an elevation manifest. This regression
    # test only deletes its own temporary installation; no admin rights are used.
    & $compiler /nologo /codepage:65001 /target:winexe /platform:x64 "/out:$exe" `
        /reference:System.Windows.Forms.dll /reference:System.Drawing.dll `
        (Join-Path $root 'installer\UninstallBootstrapper.cs') (Join-Path $root 'src\Shared\VersionFooter.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Uninstaller regression build failed.' }
    $launcher = Join-Path $testRoot 'test-launcher.ps1'
    $script = @'
param([string]$InstallDir, [string]$ProgramDataDir, [string]$TargetUserSid, [string]$UserStartMenuDir, [string]$UserDesktopDir, [switch]$RemoveData, [switch]$SkipMsiUnregister)
$ErrorActionPreference = 'Stop'
$testRoot = '{{ROOT}}'
try {
    $target = [IO.Path]::GetFullPath($InstallDir)
    if ($target -ne (Join-Path $testRoot 'Programs\DistControl')) { throw "Unexpected test target: $target" }
    Remove-Item -LiteralPath $target -Recurse -Force
    [IO.File]::WriteAllText((Join-Path $testRoot 'success.txt'), 'Installed EXE was unlocked and removed.')
    exit 0
}
catch {
    [IO.File]::WriteAllText((Join-Path $testRoot 'failure.txt'), $_.ToString())
    exit 1
}
'@
    [IO.File]::WriteAllText($launcher, $script.Replace('{{ROOT}}', $testRoot.Replace("'", "''")), (New-Object Text.UTF8Encoding($true)))
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $exe
    $start.Arguments = '--silent --install-dir "' + $install + '" --launcher "' + $launcher + '"'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.EnvironmentVariables['TEMP'] = $workerTemp
    $start.EnvironmentVariables['TMP'] = $workerTemp
    $process = [Diagnostics.Process]::Start($start)
    if (-not $process.WaitForExit(10000)) { throw 'Installed parent failed to exit before directory removal.' }
    if ($process.ExitCode -ne 0) { throw "Installed parent returned $($process.ExitCode)." }
    $success = Join-Path $testRoot 'success.txt'
    $failure = Join-Path $testRoot 'failure.txt'
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (-not (Test-Path -LiteralPath $success) -and -not (Test-Path -LiteralPath $failure) -and [DateTime]::UtcNow -lt $deadline) {
        [Threading.Thread]::Sleep(200)
    }
    if (Test-Path -LiteralPath $failure) { throw ([IO.File]::ReadAllText($failure)) }
    if (-not (Test-Path -LiteralPath $success) -or (Test-Path -LiteralPath $install)) { throw 'The external worker did not remove the installed parent EXE.' }
    # Allow the worker to finish logging after the test launcher exits.
    [Threading.Thread]::Sleep(1000)
    Write-Output 'Uninstaller relaunch regression passed: original EXE exits, external worker removes the entire installation.'
}
finally {
    $resolved = [IO.Path]::GetFullPath($testRoot)
    $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\DistControl-uninstall-lock-test-'
    if (-not $resolved.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe test cleanup target.' }
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
}
