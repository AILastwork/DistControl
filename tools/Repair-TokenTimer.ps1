#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$ComputerName,
    [string]$UserName,
    [string]$LocalStatePath,
    [string]$SharedStatePath,
    [string]$OldEndpoint,
    [string]$CurrentEndpoint,
    [string]$ExpectedOtherOwner
)
$ErrorActionPreference = 'Stop'
if (-not $ComputerName) { $ComputerName = Read-Host 'Computer (WRK-125)' }
if (-not $UserName) { $UserName = Read-Host 'User (OSNOVA\user)' }
if (-not $LocalStatePath) { $LocalStatePath = Read-Host 'Full UNC path to local usage-sync JSON' }
if (-not $SharedStatePath) { $SharedStatePath = Read-Host 'Full UNC path to shared usage.json' }
if (-not $OldEndpoint) { $OldEndpoint = Read-Host 'Old invalid endpoint' }
if (-not $CurrentEndpoint) { $CurrentEndpoint = Read-Host 'Current endpoint of the SAME physical token' }
# The guarded helper verifies ownership, identity and pending synchronization.
$arguments = @{
    ComputerName = $ComputerName
    UserName = $UserName
    LocalStatePath = $LocalStatePath
    SharedStatePath = $SharedStatePath
    OldEndpoint = $OldEndpoint
    CurrentEndpoint = $CurrentEndpoint
}
if ($ExpectedOtherOwner) { $arguments.ExpectedOtherOwner = $ExpectedOtherOwner }
if ($PSBoundParameters.ContainsKey('WhatIf')) { $arguments.WhatIf = $PSBoundParameters['WhatIf'] }
if ($PSBoundParameters.ContainsKey('Confirm')) { $arguments.Confirm = $PSBoundParameters['Confirm'] }
& (Join-Path $PSScriptRoot 'Clear-StaleTokenTimer.ps1') @arguments
