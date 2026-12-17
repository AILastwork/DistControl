#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ComputerList,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\output\hub-repair'),
    [ValidateRange(1, 12)][int]$Concurrency = 8,
    [ValidateRange(10, 180)][int]$HostTimeoutSeconds = 60
)
$ErrorActionPreference = 'Stop'
$library = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'Repair-HubEndpoints.ps1')).Path
$computers = @(Get-Content -LiteralPath $ComputerList | ForEach-Object { $_.Trim().TrimStart([char]0xFEFF) } |
    Where-Object { $_ -and -not $_.StartsWith('#') } | Sort-Object -Unique)
foreach ($name in $computers) { if ($name -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw "Неверное имя ПК: $name" } }
$run = Join-Path $OutputDirectory (Get-Date -Format 'yyyyMMdd-HHmmss')
[void](New-Item -ItemType Directory -Path $run -Force)
$report = Join-Path $run 'computers.csv'
$details = Join-Path $run 'changes.csv'

$worker = {
    param($Computer, $Library)
    $ErrorActionPreference = 'Stop'
    . $Library -LibraryOnly
    function Result([string]$Status, [string]$Path, [string]$Users, [int]$Rules, [int]$Changes, [string]$Detail) {
        [pscustomobject]@{ Kind = 'Status'; Computer = $Computer; Status = $Status; Policy = $Path;
            Users = $Users; Rules = $Rules; Changes = $Changes; Detail = $Detail }
    }
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        try { $task = $tcp.ConnectAsync($Computer, 445); if (-not $task.Wait(900) -or -not $tcp.Connected) { throw 'SMB недоступен' } }
        finally { $tcp.Dispose() }
        $profiles = @(Get-ChildItem -LiteralPath ('\\' + $Computer + '\C$\Users') -Directory)
        $found = 0
        $catalogs = @{}
        foreach ($profile in $profiles) {
            $path = Join-Path $profile.FullName 'AppData\Local\DistControl\allow.json'
            try { $exists = Test-Path -LiteralPath $path -ErrorAction Stop }
            catch { Result 'ProfileAccessError' $path '' 0 0 $_.Exception.Message; continue }
            if (-not $exists) { continue }
            $found++
            $users = ''
            try {
                $policy = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
                $rules = @($policy.userAssignments | ForEach-Object { $_.allowedDevices })
                $users = @($policy.userAssignments | ForEach-Object { $_.users }) -join '; '
                if (-not $rules.Count) { Result 'EmptyPolicy' $path $users 0 0 'Нет назначений'; continue }
                $pipe = [string](Get-RepairProperty $policy 'pipeName'); if (-not $pipe) { $pipe = 'dkclient' }
                if (-not $catalogs.ContainsKey($pipe)) { $catalogs[$pipe] = @(Get-RepairCatalog $Computer $pipe) }
                $plan = @(New-RepairPlan $rules $catalogs[$pipe])
                $status = if ($plan.Count) { 'NeedsRepair' } else { 'Current' }
                Result $status $path $users $rules.Count $plan.Count 'Только проверка. Запись не выполнялась.'
                foreach ($change in $plan) {
                    [pscustomobject]@{ Kind = 'Change'; Computer = $Computer; Policy = $path; Users = $users;
                        Old = $change.Old; New = $change.New; Token = $change.Name }
                }
            }
            catch { Result 'NeedsReview' $path $users 0 0 $_.Exception.Message }
        }
        if (-not $found) { Result 'NoPolicyFound' '' '' 0 0 'В C:\Users не найден allow.json; нестандартные профили требуют отдельной проверки.' }
    }
    catch { Result 'Unavailable' '' '' 0 0 $_.Exception.Message }
}

$pending = New-Object 'Collections.Generic.Queue[string]'
foreach ($computer in $computers) { $pending.Enqueue($computer) }
$running = @()
$done = 0
Write-Output "Проверка: $($computers.Count) ПК. Отчёт: $run"
try {
    while ($pending.Count -or $running.Count) {
        while ($pending.Count -and $running.Count -lt $Concurrency) {
            $computer = $pending.Dequeue()
            $job = Start-Job -ScriptBlock $worker -ArgumentList $computer, $library
            $running += [pscustomobject]@{ Job = $job; Computer = $computer; Started = [DateTime]::UtcNow }
        }
        foreach ($entry in @($running)) {
            $expired = ([DateTime]::UtcNow - $entry.Started).TotalSeconds -gt $HostTimeoutSeconds
            if ($entry.Job.State -in @('Completed', 'Failed', 'Stopped') -or $expired) {
                if ($expired) { Stop-Job -Job $entry.Job }
                $rows = @(Receive-Job -Job $entry.Job -ErrorAction SilentlyContinue)
                $statuses = @($rows | Where-Object { $_.Kind -eq 'Status' })
                if ($expired -or -not $statuses.Count) {
                    $statuses += [pscustomobject]@{ Computer = $entry.Computer; Status = 'TimeoutOrJobError'; Policy = '';
                        Users = ''; Rules = 0; Changes = 0; Detail = 'Проверка не завершилась. Ничего не изменено.' }
                }
                $statuses | Select-Object Computer, Status, Policy, Users, Rules, Changes, Detail |
                    Export-Csv -LiteralPath $report -NoTypeInformation -Encoding UTF8 -Append -WarningAction SilentlyContinue
                $changes = @($rows | Where-Object { $_.Kind -eq 'Change' })
                if ($changes.Count) {
                    $changes | Select-Object Computer, Policy, Users, Old, New, Token |
                        Export-Csv -LiteralPath $details -NoTypeInformation -Encoding UTF8 -Append -WarningAction SilentlyContinue
                }
                Remove-Job -Job $entry.Job
                $running = @($running | Where-Object { $_ -ne $entry })
                $done++
                if ($done % 25 -eq 0 -or $done -eq $computers.Count) { Write-Output "Проверено $done из $($computers.Count)" }
            }
        }
        if ($running.Count) { Start-Sleep -Milliseconds 250 }
    }
}
finally {
    foreach ($entry in $running) { Stop-Job -Job $entry.Job; Remove-Job -Job $entry.Job -Force }
}
Import-Csv -LiteralPath $report | Group-Object Status | Select-Object Name, Count | Format-Table -AutoSize
Write-Output "Результаты: $report"
if (Test-Path -LiteralPath $details) { Write-Output "Предлагаемые замены: $details" }
