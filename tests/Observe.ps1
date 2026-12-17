#Requires -Version 5.1
param([Parameter(Mandatory)][string]$Build)
$ErrorActionPreference = 'Stop'
[void][Reflection.Assembly]::LoadFrom((Resolve-Path "$PSScriptRoot\..\build\central\DistControl.Server.exe").Path)
$root = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$file = Join-Path $PSScriptRoot '..\build\observations.jsonl'
function Save-Observation($Name, $Actual) {
    $line = @{case=$Name;build=$Build;actual=$Actual} | ConvertTo-Json -Depth 8 -Compress
    [IO.File]::AppendAllText($file, $line + [Environment]::NewLine)
}
function Register-TestClient($Name) {
    $request = [DistControl.Server.EnrollRequest]::new()
    $request.RequestToken = [guid]::NewGuid().ToString()
    $request.MachineName = "PC-$Name"
    $request.UserName = "LAB\$Name"
    $pending = $store.Enroll($request, '192.0.2.1')
    $store.DecideEnrollment($pending.RequestId, $true, 'LAB\admin')
    return $store.Enroll($request, '192.0.2.1')
}
function Read-TestPolicy($Caller, $Target) {
    try { [void]$store.GetPolicy($Target.ClientId, $Caller.ClientToken); return $true }
    catch {
        if ($_.Exception.GetBaseException() -isnot [UnauthorizedAccessException]) { throw }
        return $false
    }
}
try {
    $store = [DistControl.Server.ServerStore]::new($root)
    [IO.File]::WriteAllText($file,'')
    $a = Register-TestClient 'A'
    $b = Register-TestClient 'B'
    $access = @{ownBefore=(Read-TestPolicy $a $a);peer=(Read-TestPolicy $a $b)}
    $store.DeleteClient($a.ClientId,'LAB\admin')
    $store = [DistControl.Server.ServerStore]::new($root)
    $access.ownAfterRestart = Read-TestPolicy $a $a
    $access.peerOwnAfter = Read-TestPolicy $b $b
    Save-Observation 'T004/isolation' $access

    $update = [DistControl.Server.HubConfigurationUpdateRequest]::new()
    $update.ManualHubs = '10.14.0.70,10.14.0.71,10.14.0.72,10.14.0.73'
    [void]$store.UpdateHubConfiguration($update,'LAB\admin')
    $errorsFound = @()
    $i = 0
    foreach ($address in '10.14.0.74','10.14.0.74:6565','256.1.2.3','192.0.2.1:65536') {
        $update.ManualHubs = $store.GetHubConfiguration().ManualHubs + ',' + $address
        try { [void]$store.UpdateHubConfiguration($update,'LAB\admin') }
        catch {
            if ($_.Exception.GetBaseException() -isnot [IO.InvalidDataException]) { throw }
            $errorsFound += $i
        }
        $i++
    }
    $store = [DistControl.Server.ServerStore]::new($root)
    Save-Observation 'T033/addresses' @{addresses=$store.GetHubConfiguration().ManualHubs.Split(',');rejected=$errorsFound}
} finally {
    if (Test-Path $root) { [IO.Directory]::Delete($root,$true) }
}
