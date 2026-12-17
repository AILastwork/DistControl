#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$ComputerName,
    [string]$UserName,
    [string]$PolicyPath,
    [switch]$Apply,
    [switch]$Interactive,
    [switch]$LibraryOnly
)
$ErrorActionPreference = 'Stop'

function Get-RepairProperty($Object, [string]$Name) {
    if ($Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $null
}
function Split-RepairEndpoint([string]$Endpoint) {
    if ($Endpoint -notmatch '^(.+)\.(\d+)$') { throw "Непонятный адрес: $Endpoint" }
    [pscustomobject]@{ Hub = $Matches[1]; Port = $Matches[2] }
}
function Invoke-RepairRead([string]$Computer, [string]$PipeName, [string]$Command) {
    if ($Command -ne 'LIST' -and $Command -notmatch '^DEVICE INFO,[^,\r\n]+$') { throw 'Разрешены только запросы чтения.' }
    $pipe = New-Object IO.Pipes.NamedPipeClientStream($Computer, $PipeName,
        [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::Asynchronous)
    $memory = New-Object IO.MemoryStream
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $pipe.Connect(3000)
        $pipe.ReadMode = [IO.Pipes.PipeTransmissionMode]::Message
        $bytes = [Text.Encoding]::UTF8.GetBytes($Command)
        if (-not $pipe.WriteAsync($bytes, 0, $bytes.Length).Wait(3000)) { throw 'Служба не приняла запрос.' }
        $buffer = New-Object byte[] 65536
        do {
            $remaining = 10000 - [int]$watch.ElapsedMilliseconds
            if ($remaining -le 0) { throw 'Служба не ответила за 10 секунд.' }
            $task = $pipe.ReadAsync($buffer, 0, $buffer.Length)
            if (-not $task.Wait($remaining)) { throw 'Служба не ответила за 10 секунд.' }
            if ($task.Result -le 0) { throw 'Неполный ответ службы.' }
            $memory.Write($buffer, 0, $task.Result)
            if ($memory.Length -gt 4MB) { throw 'Слишком большой ответ службы.' }
        } while (-not $pipe.IsMessageComplete)
        [Text.Encoding]::UTF8.GetString($memory.ToArray()).Trim([char]0)
    }
    finally { $pipe.Dispose(); $memory.Dispose() }
}
function ConvertFrom-RepairInfo([string]$Text, [string]$Endpoint) {
    $fields = @{}
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s*([^:]+?)\s*:\s*(.*?)\s*$') { $fields[$Matches[1].ToUpperInvariant()] = $Matches[2] }
    }
    if ($fields['ADDRESS'] -ne $Endpoint -or -not $fields['NICKNAME'] -or -not $fields['PRODUCT']) {
        throw "Неполный DEVICE INFO: $Endpoint"
    }
    $serial = ''
    foreach ($key in @('SERIAL', 'SERIAL NUMBER', 'SERIALNUMBER', 'SERIAL_NUMBER')) {
        if ($fields[$key]) { $serial = $fields[$key]; break }
    }
    [pscustomobject]@{ Endpoint = $Endpoint; Nickname = $fields['NICKNAME']; Product = $fields['PRODUCT']; Serial = $serial }
}
function Get-RepairCatalog([string]$Computer, [string]$PipeName) {
    $list = Invoke-RepairRead $Computer $PipeName 'LIST'
    $endpoints = @([regex]::Matches($list, '\(([^()\s]+-Gr-\d+\.\d+)\)') |
        ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    if (-not $endpoints.Count) { throw 'Служба не вернула токены.' }
    foreach ($endpoint in $endpoints) {
        ConvertFrom-RepairInfo (Invoke-RepairRead $Computer $PipeName ('DEVICE INFO,' + $endpoint)) $endpoint
    }
}
function Test-RepairIdentity($Rule, $Device) {
    $name = [string](Get-RepairProperty $Rule 'nickname')
    $model = [string](Get-RepairProperty $Rule 'product')
    $serial = [string](Get-RepairProperty $Rule 'serial')
    return ($name.Length -gt 0 -and $name -eq $Device.Nickname -and
        (-not $model -or $model -eq $Device.Product) -and (-not $serial -or $serial -eq $Device.Serial))
}
function New-RepairPlan([object[]]$Rules, [object[]]$Catalog) {
    $claimed = @{}
    foreach ($group in @($Rules | Group-Object { (Split-RepairEndpoint $_.endpoint).Hub })) {
        $possible = $null
        foreach ($rule in $group.Group) {
            $port = (Split-RepairEndpoint $rule.endpoint).Port
            $exact = @($Catalog | Where-Object { $_.Endpoint -eq $rule.endpoint })
            if ($exact.Count) {
                if ($exact.Count -ne 1 -or -not (Test-RepairIdentity $rule $exact[0])) { throw "На прежнем адресе другой токен: $($rule.endpoint)" }
                $candidates = @($group.Name)
            }
            else {
                $candidates = @($Catalog | Where-Object {
                    (Split-RepairEndpoint $_.Endpoint).Port -eq $port -and (Test-RepairIdentity $rule $_)
                } | ForEach-Object { (Split-RepairEndpoint $_.Endpoint).Hub } | Select-Object -Unique)
            }
            if ($null -eq $possible) { $possible = @($candidates) }
            else { $possible = @($possible | Where-Object { $candidates -contains $_ }) }
        }
        if (@($possible).Count -ne 1) { throw "Неоднозначное сопоставление или недоступные токены: $($group.Name). Запись запрещена." }
        $hub = $possible[0]
        if ($claimed.ContainsKey($hub)) { throw "Два старых концентратора сопоставлены одному: $hub" }
        $claimed[$hub] = $true
        foreach ($rule in $group.Group) {
            $new = $hub + '.' + (Split-RepairEndpoint $rule.endpoint).Port
            if ($rule.endpoint -ne $new) { [pscustomobject]@{ Old = $rule.endpoint; New = $new; Name = $rule.nickname } }
        }
    }
}
function Write-RepairPolicy([string]$Path, [byte[]]$Original, [byte[]]$Replacement) {
    $backup = $Path + '.before-host-rename-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N') + '.bak'
    $file = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $memory = New-Object IO.MemoryStream
        try { $file.CopyTo($memory); $current = $memory.ToArray() } finally { $memory.Dispose() }
        if ([Convert]::ToBase64String($current) -cne [Convert]::ToBase64String($Original)) { throw 'Файл изменился после проверки. Запись отменена.' }
        [IO.File]::WriteAllBytes($backup, $Original)
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($backup)) -cne [Convert]::ToBase64String($Original)) { throw 'Ошибка проверки резервной копии.' }
        try {
            $file.Position = 0; $file.Write($Replacement, 0, $Replacement.Length)
            $file.SetLength($Replacement.Length); $file.Flush($true)
            $file.Position = 0
            $memory = New-Object IO.MemoryStream
            try { $file.CopyTo($memory); $written = $memory.ToArray() } finally { $memory.Dispose() }
            if ([Convert]::ToBase64String($written) -cne [Convert]::ToBase64String($Replacement)) { throw 'Ошибка проверки записанного файла.' }
        }
        catch {
            $file.Position = 0; $file.Write($Original, 0, $Original.Length)
            $file.SetLength($Original.Length); $file.Flush($true); throw
        }
    }
    finally { $file.Dispose() }
    $backup
}

function Get-RepairAssignments($Policy, [string]$Account) {
    $parts = $Account.Split('\')
    if ($parts.Count -gt 2 -or @($parts | Where-Object { $_ -notmatch '^[\p{L}\p{N}_-][\p{L}\p{N}._-]*$' }).Count) {
        throw 'Неверный логин. Укажите DOMAIN\логин или короткий логин.'
    }
    $login = $parts[-1]
    $selected = @($Policy.userAssignments | Where-Object {
        @($_.users | Where-Object {
            if ($parts.Count -eq 2) { $_ -eq $Account -or $_ -eq $login }
            else { ($_ -split '\\')[-1] -eq $login }
        }).Count -gt 0
    })
    $qualified = @($Policy.userAssignments | ForEach-Object { $_.users } | Where-Object {
        $_ -like '*\*' -and ($_ -split '\\')[-1] -eq $login
    } | Sort-Object -Unique)
    $hasShortAlias = @($selected | Where-Object { $_.users -contains $login }).Count -gt 0
    if (($parts.Count -eq 1 -and $qualified.Count -gt 1) -or
        ($parts.Count -eq 2 -and $hasShortAlias -and @($qualified | Where-Object { $_ -ne $Account }).Count)) {
        throw 'Короткий логин неоднозначен в этом конфиге. Проверьте доменные назначения; файл не изменён.'
    }
    $selected
}

function Update-RepairAssignments([object[]]$Assignments, [object[]]$Plan, [string]$Account) {
    $map = @{}
    foreach ($item in $Plan) { $map[$item.Old] = $item.New }
    $login = ($Account -split '\\')[-1]
    $qualified = @($Assignments | ForEach-Object { $_.users } | Where-Object {
        $_ -like '*\*' -and ($_ -split '\\')[-1] -eq $login
    } | Sort-Object -Unique)
    $target = if ($Account.Contains('\')) { $Account } elseif ($qualified.Count -eq 1) { $qualified[0] } else { $login }

    # A shared assignment also grants access to other principals. Do not rewrite it.
    foreach ($assignment in $Assignments) {
        $affected = @($assignment.allowedDevices | Where-Object { $_.endpoint -and $map.ContainsKey($_.endpoint) })
        if (-not $affected.Count) { continue }
        $otherUsers = @($assignment.users | Where-Object { $_ -ne $target -and $_ -ne $login })
        $groups = @(Get-RepairProperty $assignment 'groups' | Where-Object { $_ })
        if ($otherUsers.Count -or $groups.Count) {
            throw 'Изменяемое правило общее с другим пользователем или группой. Исправьте его отдельно в админке. Файл не изменён.'
        }
    }
    foreach ($assignment in $Assignments) {
        foreach ($rule in $assignment.allowedDevices) {
            if ($rule.endpoint -and $map.ContainsKey($rule.endpoint)) { $rule.endpoint = $map[$rule.endpoint] }
        }
    }
}

if ($LibraryOnly) { return }
if (-not $ComputerName) { $ComputerName = Read-Host 'Имя ПК (например WRK-125)' }
if (-not $UserName) { $UserName = Read-Host 'Логин (например OSNOVA\m.m.smirnova)' }
$ComputerName = ([string]$ComputerName).Trim()
$UserName = ([string]$UserName).Trim()
if ($ComputerName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*$') { throw 'Неверное имя ПК.' }
$login = ($UserName -split '\\')[-1]
if ($UserName -notmatch '^(?:[\p{L}\p{N}_-][\p{L}\p{N}._-]*\\)?[\p{L}\p{N}_-][\p{L}\p{N}._-]*$') { throw 'Неверный логин.' }
if (-not $PolicyPath) {
    $folders = @(Get-ChildItem -LiteralPath ('\\' + $ComputerName + '\C$\Users') -Directory | Where-Object {
        $_.Name -eq $login -or $_.Name.StartsWith($login + '.', [StringComparison]::OrdinalIgnoreCase)
    })
    $paths = @($folders | ForEach-Object { Join-Path $_.FullName 'AppData\Local\DistControl\allow.json' } | Where-Object { Test-Path -LiteralPath $_ })
    if ($paths.Count -ne 1) { throw 'Профиль не найден однозначно. Укажите точный -PolicyPath.' }
    $PolicyPath = $paths[0]
}
$utf8 = New-Object Text.UTF8Encoding($false, $true)
$original = [IO.File]::ReadAllBytes($PolicyPath)
$text = $utf8.GetString($original).TrimStart([char]0xFEFF)
$policy = $text | ConvertFrom-Json
$assignments = @(Get-RepairAssignments $policy $UserName)
$rules = @($assignments | ForEach-Object { $_.allowedDevices } | Where-Object { $null -ne $_ })
if (-not $rules.Count) { throw 'Нет явных назначений этого пользователя. Групповые назначения не меняются.' }
Write-Host "Компьютер: $ComputerName; логин: $UserName; файл: $PolicyPath"
$pipe = [string](Get-RepairProperty $policy 'pipeName'); if (-not $pipe) { $pipe = 'dkclient' }
$catalog = @(Get-RepairCatalog $ComputerName $pipe)
$plan = @(New-RepairPlan $rules $catalog)
$plan | Format-Table Old, New, Name -AutoSize | Out-Host
if (-not $plan.Count) { Write-Host 'Адреса актуальны.'; return }
Write-Warning 'Без аппаратного serial совпадение порта, имени и модели не гарантирует идентичность физического ключа. Проверьте сопоставления.'
if (-not ($Apply -or $Interactive)) { Write-Host 'Только проверка. Для записи повторите с -Apply. Файл не изменён.'; return }
Write-Warning 'Центральная политика автоматически не меняется: согласуйте её отдельно, если этот файл управляется агентом.'
if (-not $PSCmdlet.ShouldProcess($PolicyPath, "Исправить $($plan.Count) назначений с резервной копией")) { return }
$fresh = @(Get-RepairCatalog $ComputerName $pipe)
$freshPlan = @(New-RepairPlan $rules $fresh)
if (($plan | ConvertTo-Json -Compress) -cne ($freshPlan | ConvertTo-Json -Compress)) { throw 'Каталог изменился. Запись отменена.' }
Update-RepairAssignments $assignments $plan $UserName
$replacement = ($policy | ConvertTo-Json -Depth 100) + [Environment]::NewLine
$backup = Write-RepairPolicy $PolicyPath $original ($utf8.GetBytes($replacement))
Write-Host "Исправлено: $($plan.Count). Копия: $backup. Нажмите «Обновить» в клиенте."
