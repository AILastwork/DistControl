#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$ComputerName,
    [Parameter(Mandatory)][string]$UserName,
    [Parameter(Mandatory)][string]$LocalStatePath,
    [Parameter(Mandatory)][string]$SharedStatePath,
    [Parameter(Mandatory)][string]$OldEndpoint,
    [Parameter(Mandatory)][string]$CurrentEndpoint,
    [string]$ExpectedOtherOwner
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Repair-HubEndpoints.ps1') -LibraryOnly -ComputerName $ComputerName -UserName $UserName
if ((Split-RepairEndpoint $OldEndpoint).Port -ne (Split-RepairEndpoint $CurrentEndpoint).Port) {
    throw 'USB port changed; manual investigation is required.'
}
if ($OldEndpoint -eq $CurrentEndpoint) { throw 'Endpoints must differ.' }
$utf8 = New-Object Text.UTF8Encoding($false, $true)
$locks = New-Object 'Collections.Generic.List[IDisposable]'
try {
    foreach ($path in @("$LocalStatePath.sync.lock", "$LocalStatePath.lock", "$SharedStatePath.lock")) {
        $locks.Add([IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None'))
    }
    $info = Invoke-RepairRead $ComputerName dkclient ('DEVICE INFO,' + $CurrentEndpoint)
    if ($info -notmatch '(?m)^IN USE BY: NO ONE\s*$') {
        if (-not $ExpectedOtherOwner -or $info -notmatch '(?m)^IN USE BY: (.+)') {
            throw 'Current token is not confirmed free or owned by another employee.'
        }
        $owner = $Matches[1].Trim()
        $login = ($UserName -split '\\')[-1]
        if ($owner -cne $ExpectedOtherOwner -or $owner -match '(?i)SYSTEM|СИСТЕМА' -or
            $owner -match [regex]::Escape($login) -or $owner -match [regex]::Escape($ComputerName)) {
            throw 'Current owner must be verified as a different employee on another computer.'
        }
    }
    if ($info -notmatch '(?m)^NICKNAME: (.+)') { throw 'Missing token name.' }
    $nickname = $Matches[1].Trim()
    if ($info -notmatch '(?m)^PRODUCT: (.+)') { throw 'Missing token product.' }
    $product = $Matches[1].Trim()
    $oldInfo = Invoke-RepairRead $ComputerName dkclient ('DEVICE INFO,' + $OldEndpoint)
    if ($oldInfo -notmatch '(?i)ERROR: invalid address') { throw 'Old endpoint is not confirmed invalid.' }
    foreach ($path in @($LocalStatePath, $SharedStatePath)) {
        $bytes = [IO.File]::ReadAllBytes($path)
        $json = $utf8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
        if (@($json.pending | Where-Object { $null -ne $_ }).Count) { throw 'Pending synchronization exists; no cleanup allowed.' }
        $count = 0
        foreach ($field in @('active', 'cache')) {
            if (-not $json.PSObject.Properties[$field]) { continue }
            $keep = @()
            foreach ($record in @($json.$field)) {
                if ($record.endpoint -eq $OldEndpoint -and $record.user -eq $UserName -and
                    $record.computer -eq $ComputerName) {
                    if ($record.nickname -ne $nickname -or $record.product -ne $product) {
                        throw 'Timer identity does not match the free token.'
                    }
                    $count++
                } else { $keep += $record }
            }
            $json.$field = @($keep)
        }
        if ($count -and $PSCmdlet.ShouldProcess($path, "Remove $count stale timer records")) {
            $backup = Write-RepairPolicy $path $bytes ($utf8.GetBytes(($json | ConvertTo-Json -Depth 100)))
            Write-Output "Removed: $count; backup: $backup"
        }
    }
} finally {
    for ($i = $locks.Count - 1; $i -ge 0; $i--) { $locks[$i].Dispose() }
}
