#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
[void][Reflection.Assembly]::LoadFrom((Resolve-Path "$PSScriptRoot\..\build\central\DistControl.Server.exe").Path)
$root = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
[void][IO.Directory]::CreateDirectory($root)
$source = Join-Path $root 'server-data.json'
$db = Join-Path $root 'DistControl.db'
try {
    foreach ($invalid in @('{"Clients":[', '{}', '{"SchemaVersion":99,"Clients":[]}')) {
        [IO.File]::WriteAllText($source, $invalid)
        $rejected = $false
        try { [void][DistControl.Server.ServerStore]::new($root) } catch { $rejected = $true }
        if (!$rejected -or (Test-Path $db) -or [IO.File]::ReadAllText($source) -cne $invalid) {
            throw 'T002: invalid migration changed source or published a database'
        }
    }
    Write-Host 'T002: invalid sources rejected without publication'
    $policy = '{"userAssignments":[],"vpnProfiles":[]}'
    $fixture = @{
        SchemaVersion = 4
        Clients = @(@{Id='pc'; TokenHash=[DistControl.Server.ServerStore]::Hash('test'); PolicyJson=$policy; PolicyRevision='rev'; DesiredVersion='1'})
        Logs = @(@{Id='event';ClientId='pc';FileName='history.csv';Text='history'})
        PendingEnrollments = @(@{Id='pending';RequestTokenHash='hash'})
        Updates = @(@{Version='1';FileName='package.zip';Sha256='abc'})
        Audit = @(@{Action='fixture'})
        Commands = @()
        Hubs = @{Revision='hub-rev'}
    } | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($source, $fixture)
    foreach ($pass in 1,2) {
        $store = [DistControl.Server.ServerStore]::new($root)
        $result = $store.GetPolicy('pc','test')
        if ($store.GetUpdate('pc','test').Sha256 -cne 'abc') { throw 'T001: update reference lost' }
        if ($store.ListClients().Count -ne 1 -or $result.Revision -cne 'rev' -or $result.PolicyJson -cne $policy -or
            $store.ListPendingEnrollments().Count -ne 1 -or $store.ListPendingEnrollments()[0].Id -cne 'pending' -or
            $store.ListLogs('pc',10).Count -ne 1 -or $store.ListLogs('pc',10)[0].Id -cne 'event' -or
            $store.ListAudit(10).Count -ne 1 -or $store.GetHubConfiguration().Revision -cne 'hub-rev' -or
            [IO.File]::ReadAllText($source) -cne $fixture -or !(Test-Path $db)) { throw "T001: import mismatch on pass $pass" }
    }
    Write-Host 'T001: repeated startup preserved registrations, policy and history'
    $other = [DistControl.Server.ServerStore]::new($root)
    [void]$store.ClearPendingEnrollments('test')
    $blocked = $false
    try { $other.DeleteClient('pc','test') } catch { $blocked = $true }
    $again = [DistControl.Server.ServerStore]::new($root)
    if (!$blocked -or $again.ListClients().Count -ne 1 -or $again.ListPendingEnrollments().Count -ne 0) {
        throw 'Stale writer or reimport overwrote committed state'
    }
    [IO.File]::WriteAllText($db, 'corrupt')
    $blocked = $false
    try { [void][DistControl.Server.ServerStore]::new($root) } catch { $blocked = $true }
    if (!$blocked) { throw 'Corrupt database silently rolled back to old JSON' }
    Write-Host 'Stale writer and corrupt database rejected'
} finally {
    [IO.Directory]::Delete($root, $true)
}
