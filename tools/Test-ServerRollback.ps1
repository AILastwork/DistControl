#Requires -Version 5.1
param([Parameter(Mandatory)][string]$Baseline)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ('DistControl-rollback-' + [guid]::NewGuid())
$old = Join-Path $root 'old'
$new = Join-Path $root 'new'
$current = (Resolve-Path "$PSScriptRoot\..\build\central\DistControl.Server.exe").Path
function Start-TestServer([string]$Binary, [string]$Directory) {
    $socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $socket.Start()
    $url = "http://127.0.0.1:$($socket.LocalEndpoint.Port)/"
    $socket.Stop()
    $process = Start-Process -FilePath $Binary -ArgumentList "--console --url $url --data `"$Directory`"" -PassThru -NoNewWindow
    try {
        foreach ($attempt in 1..40) {
            if ($process.HasExited) { throw "Server exited with code $($process.ExitCode)" }
            try {
                $response = Invoke-RestMethod ($url + 'health') -TimeoutSec 2
                if ($response.status -eq 'ok') { return }
            } catch [Net.WebException] { }
            Start-Sleep -Milliseconds 250
        }
        throw 'Health check failed'
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}
try {
    [void][IO.Directory]::CreateDirectory($old)
    [void][IO.Directory]::CreateDirectory($new)
    Start-TestServer $Baseline $old
    $backup = Join-Path $old 'server-data.json'
    $source = Join-Path $new 'server-data.json'
    Copy-Item $backup $source
    $hash = (Get-FileHash $backup).Hash
    [IO.File]::WriteAllText($source, '{"Clients":[')
    $badHash = (Get-FileHash $source).Hash
    $bad = [Diagnostics.Process]::Start($current, "--console --url http://127.0.0.1:18765/ --data `"$new`"")
    if (!$bad.WaitForExit(15000)) { $bad.Kill(); throw 'Invalid migration did not stop' }
    if ($bad.ExitCode -ne 1) { throw "Expected exit 1, got $($bad.ExitCode)" }
    $bad.Dispose()
    if (Test-Path "$new\DistControl.db") { throw 'Damaged input published a database' }
    if (!(Test-Path "$new\server-error.log")) { throw 'Missing error log' }
    if ((Get-FileHash $source).Hash -ne $badHash) { throw 'Source modified on error' }
    Copy-Item $backup $source -Force
    Start-TestServer $Baseline $new
    Copy-Item $backup $source -Force
    Start-TestServer $current $new
    Start-TestServer $current $new
    if (!(Test-Path "$new\DistControl.db") -or (Get-FileHash $source).Hash -ne $hash) { throw 'Source changed after restart' }
    Write-Host 'T002: 0.8.23 restored and healthy. SQLite startup and restart healthy.'
} finally {
    if (Test-Path $root) { [IO.Directory]::Delete($root, $true) }
}
