$ErrorActionPreference = 'Stop'
$source = Get-Content "$PSScriptRoot/../installer/Install-DiskControl.ps1" -Raw -Encoding UTF8
$start = $source.IndexOf('function Update-LegacyHubBindings')
. ([scriptblock]::Create($source.Substring($start,$source.IndexOf('function Initialize-CentralAgentConfig')-$start)))
function Write-Step($text) { Write-Verbose $text }
function Read-HubInventoryMessage($cmd) {
    if ($cmd -eq 'LIST') { return $inventory }
    if ($cmd -like 'SERVER INFO,*') { return 'ADDRESS: 192.0.2.1' }
    return 'PRODUCT: model'
}
$ServiceAccount = 'test'
$Utf8NoBomEncoding = [Text.UTF8Encoding]::new($false)
$dir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$PolicyPath = Join-Path $dir.FullName 'allow.json'
$initial = '{"userAssignments":[{"users":["test"],"allowedDevices":[{"endpoint":"hub-Gr-01.11","nickname":"token","product":"model","vpnProfileId":"keep"}]}]}'
[IO.File]::WriteAllText($PolicyPath,$initial)
$line = '--> token (hub-Gr-01-Gr-01.11)'
foreach ($inventory in @("$line`n$line",'--> other (hub-Gr-01-Gr-01.11)','--> token (other.11)')) {
    Update-LegacyHubBindings
    if ([IO.File]::ReadAllText($PolicyPath) -cne $initial) { throw 'Unsafe migration' }
}
$inventory = $line
Update-LegacyHubBindings
$result = [IO.File]::ReadAllText($PolicyPath)
$rules = ($result | ConvertFrom-Json).userAssignments[0].allowedDevices
if ($rules.Count -ne 1 -or $rules[0].hubIp -ne '192.0.2.1' -or $rules[0].vpnProfileId -ne 'keep') { throw 'Migration failed' }
Update-LegacyHubBindings
if ([IO.File]::ReadAllText($PolicyPath) -cne $result) { throw 'Not idempotent' }
'PASS: legacy migration, ambiguous and mismatched rules, VPN, repeat run'
