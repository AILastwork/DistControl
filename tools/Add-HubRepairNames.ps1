#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$ReportDirectory)
$ErrorActionPreference = 'Stop'
$cache = @{}
function Escape-LdapValue([string]$Value) {
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}
$root = [ADSI]'LDAP://RootDSE'
$base = New-Object DirectoryServices.DirectoryEntry('LDAP://' + [string]$root.defaultNamingContext)
function Get-EmployeeName([string]$Account) {
    if ($cache.ContainsKey($Account)) { return $cache[$Account] }
    $parts = $Account.Trim() -split '\\', 2
    $login = $parts[-1]
    $name = 'ФИО не найдено'
    if ($parts.Count -eq 1 -or $parts[0] -eq $env:USERDOMAIN) {
        $search = New-Object DirectoryServices.DirectorySearcher($base)
        try {
            $search.Filter = '(&(objectCategory=person)(objectClass=user)(sAMAccountName=' + (Escape-LdapValue $login) + '))'
            $search.SizeLimit = 2
            foreach ($field in @('displayname', 'givenname', 'sn', 'cn')) { [void]$search.PropertiesToLoad.Add($field) }
            $found = $search.FindAll()
            try {
                if ($found.Count -eq 1) {
                    $p = $found[0].Properties
                    if ($p['displayname'].Count) { $name = [string]$p['displayname'][0] }
                    elseif ($p['sn'].Count -and $p['givenname'].Count) { $name = [string]$p['sn'][0] + ' ' + [string]$p['givenname'][0] }
                    elseif ($p['cn'].Count) { $name = [string]$p['cn'][0] }
                }
            }
            finally { $found.Dispose() }
        }
        finally { $search.Dispose() }
    }
    $cache[$Account] = $name
    $name
}
try {
    foreach ($file in @('computers.csv', 'changes.csv')) {
        $path = Join-Path $ReportDirectory $file
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $rows = @(Import-Csv -LiteralPath $path)
        foreach ($row in $rows) {
            if (-not $row.Users -and $row.Policy -match '^\\\\[^\\]+\\[A-Za-z]\$\\Users\\[^\\]+\\AppData\\Local\\DistControl\\allow\.json$') {
                try {
                    $policy = Get-Content -LiteralPath $row.Policy -Raw | ConvertFrom-Json
                    $row.Users = @($policy.userAssignments | ForEach-Object { $_.users } | Select-Object -Unique) -join '; '
                }
                catch { Write-Verbose ('Логин недоступен: ' + $row.Policy) }
            }
            $accounts = @($row.Users -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $names = @($accounts | ForEach-Object { Get-EmployeeName $_ })
            $row | Add-Member -NotePropertyName 'Логин' -NotePropertyValue ($accounts -join '; ') -Force
            $row | Add-Member -NotePropertyName 'ФИО' -NotePropertyValue ($names -join '; ') -Force
            $pairs = @($accounts | ForEach-Object { $_ + ' — ' + (Get-EmployeeName $_) })
            $row | Add-Member -NotePropertyName 'Логин и ФИО' -NotePropertyValue ($pairs -join '; ') -Force
        }
        $target = Join-Path $ReportDirectory ($file -replace '\.csv$', '-with-names.csv')
        $rows | Export-Csv -LiteralPath $target -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
        Write-Output $target
    }
}
finally { $base.Dispose() }
