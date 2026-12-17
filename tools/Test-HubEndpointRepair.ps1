$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Repair-HubEndpoints.ps1') -LibraryOnly
function Assert($Value, $Message) { if (-not $Value) { throw $Message } }
function MustFail([scriptblock]$Action) { $failed = $false; try { & $Action | Out-Null } catch { $failed = $true }; Assert $failed 'Expected safe refusal' }
$rules = @(); $catalog = @()
foreach ($i in 1..5) {
    $rules += [pscustomobject]@{ endpoint = "old-hub-$i-Gr-01.1111"; nickname = "Company $i"; product = 'Rutoken'; vpnProfile = "vpn-$i" }
    $catalog += [pscustomobject]@{ Endpoint = "new-hub-$i-Gr-01.1111"; Nickname = "Company $i"; Product = 'Rutoken'; Serial = '' }
}
$plan = @(New-RepairPlan $rules $catalog)
Assert ($plan.Count -eq 5) 'All five hubs must be handled'
Assert ($rules[0].endpoint -eq 'old-hub-1-Gr-01.1111') 'Preview must not mutate rules'
Assert ($rules[0].vpnProfile -eq 'vpn-1') 'VPN must not change'
MustFail { New-RepairPlan $rules $catalog[0..3] }
$ambiguous = @($catalog) + [pscustomobject]@{ Endpoint = 'duplicate-Gr-01.1111'; Nickname = 'Company 1'; Product = 'Rutoken'; Serial = '' }
MustFail { New-RepairPlan $rules $ambiguous }
$serialRule = [pscustomobject]@{ endpoint = 'old.1111'; nickname = 'Company 1'; product = 'Rutoken'; serial = '123' }
MustFail { New-RepairPlan @($serialRule) $catalog }
$wrongModel = [pscustomobject]@{ endpoint = 'old.1111'; nickname = 'Company 1'; product = 'Other model' }
MustFail { New-RepairPlan @($wrongModel) $catalog }
$wrongName = [pscustomobject]@{ endpoint = 'old.1111'; nickname = 'Another company'; product = 'Rutoken' }
MustFail { New-RepairPlan @($wrongName) $catalog }
$sameHub = @(
    [pscustomobject]@{ endpoint = 'old.1111'; nickname = 'Company 1'; product = 'Rutoken' },
    [pscustomobject]@{ endpoint = 'old.9999'; nickname = 'Missing'; product = 'Rutoken' }
)
MustFail { New-RepairPlan $sameHub $catalog }
$verifiedSerial = [pscustomobject]@{ Endpoint = 'new-Gr-01.1111'; Nickname = 'Company 1'; Product = 'Rutoken'; Serial = '123' }
Assert (@(New-RepairPlan @($serialRule) @($verifiedSerial)).Count -eq 1) 'Known serial must be checked successfully'
MustFail { Invoke-RepairRead '.' 'dkclient' 'USE,hub.1' }
$known = [pscustomobject]@{ endpoint = $catalog[0].Endpoint; nickname = 'Company 1'; product = 'Rutoken' }
Assert (@(New-RepairPlan @($known) $catalog).Count -eq 0) 'Current endpoint must stay unchanged'
$policy = @'
{"userAssignments":[
  {"users":["DOM\\alice","alice"],"groups":[],"allowedDevices":[{"endpoint":"old.1111","vpnProfile":"alice-vpn","custom":true}]},
  {"users":["DOM\\bob"],"allowedDevices":[{"endpoint":"old.1111","vpnProfile":"bob-vpn"}]},
  {"groups":["DOM\\Group"],"allowedDevices":[{"endpoint":"old.1111"}]}
]}
'@ | ConvertFrom-Json
$change = [pscustomobject]@{ Old = 'old.1111'; New = 'new.1111' }
$selected = @(Get-RepairAssignments $policy 'DOM\alice')
Assert ($selected.Count -eq 1) 'Select the requested login only'
Update-RepairAssignments $selected @($change) 'DOM\alice'
Assert ($selected[0].allowedDevices[0].endpoint -eq 'new.1111') 'Update selected endpoint'
Assert ($selected[0].allowedDevices[0].vpnProfile -eq 'alice-vpn' -and $selected[0].allowedDevices[0].custom) 'Preserve metadata'
Assert ($policy.userAssignments[1].allowedDevices[0].endpoint -eq 'old.1111') 'Leave other users unchanged'
Assert ($policy.userAssignments[2].allowedDevices[0].endpoint -eq 'old.1111') 'Leave group unchanged'
$shared = '{"users":["DOM\\alice","DOM\\bob"],"allowedDevices":[{"endpoint":"old.1111"}]}' | ConvertFrom-Json
MustFail { Update-RepairAssignments @($shared) @($change) 'DOM\alice' }
Assert ($shared.allowedDevices[0].endpoint -eq 'old.1111') 'Refusal leaves shared rule unchanged'
$shared = '{"users":["DOM\\alice"],"groups":["DOM\\Team"],"allowedDevices":[{"endpoint":"old.1111"}]}' | ConvertFrom-Json
MustFail { Update-RepairAssignments @($shared) @($change) 'DOM\alice' }
$domains = '{"userAssignments":[{"users":["DOM\\alice"]},{"users":["OTHER\\alice"]}]}' | ConvertFrom-Json
MustFail { Get-RepairAssignments $domains 'alice' }
Assert (@(Get-RepairAssignments $domains 'DOM\alice').Count -eq 1) 'Qualified login disambiguates domains'
$folder = Join-Path ([IO.Path]::GetTempPath()) ('DistControl-repair-tests-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $folder)
try {
    $path = Join-Path $folder 'allow.json'
    $old = [Text.Encoding]::UTF8.GetBytes('{"test":1}')
    $new = [Text.Encoding]::UTF8.GetBytes('{"test":2}')
    [IO.File]::WriteAllBytes($path, $old)
    $backup = Write-RepairPolicy $path $old $new
    Assert ([IO.File]::ReadAllText($path) -eq '{"test":2}') 'Write verification'
    Assert ([IO.File]::ReadAllText($backup) -eq '{"test":1}') 'Original backup'
    MustFail { Write-RepairPolicy $path $old $new }
}
finally { Get-ChildItem -LiteralPath $folder -File | Remove-Item -Force; Remove-Item -LiteralPath $folder }
Write-Output 'PASS: five hubs, unavailable/ambiguous devices, serial, no-op, backup and concurrent changes.'
