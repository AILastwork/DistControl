#Requires -Version 5.1
[CmdletBinding()]
param([string]$TargetUserSid, [switch]$AllUsers)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $root 'installer\ClientLifecycle.ps1')
$contexts = @(Get-RegisteredClientContexts)
if ($contexts.Count -eq 0) {
    # An interrupted old uninstall may have lost its ownership registry entry.
    # Recover the owner only from a service executable inside a known profile.
    foreach ($service in @(Get-CimInstance Win32_Service -Filter "Name = 'DistControlAgent' OR Name = 'dkclient'")) {
        $binary = [string]$service.PathName
        if ($binary -match '^"([^"]+\.exe)"' -or $binary -match '^(.+?\.exe)(?:\s|$)') {
            $installDirectory = Split-Path -Parent $Matches[1]
            if ((Split-Path -Leaf $installDirectory) -ne 'DistControl') { continue }
            foreach ($profileKey in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')) {
                $sid = $profileKey.PSChildName
                $profile = [Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty -LiteralPath $profileKey.PSPath).ProfileImagePath)
                if (-not $profile -or -not [IO.Path]::GetFullPath($installDirectory).StartsWith([IO.Path]::GetFullPath($profile).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
                $contexts += [pscustomobject]@{
                    TargetUserSid = $sid
                    InstallDir = $installDirectory
                    ProgramDataDir = Join-Path $profile 'AppData\Local\DistControl'
                    UserStartMenuDir = Join-Path $profile 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\DistControl'
                    UserDesktopDir = Join-Path $profile 'Desktop'
                }
                break
            }
        }
        if ($contexts.Count -gt 0) { break }
    }
}
if (-not $AllUsers -and -not $TargetUserSid) {
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (@($contexts | Where-Object TargetUserSid -eq $currentSid).Count -gt 0) { $TargetUserSid = $currentSid }
    elseif ($contexts.Count -eq 1) { $TargetUserSid = $contexts[0].TargetUserSid }
    else { throw "Specify -TargetUserSid for one of these clients: $($contexts.TargetUserSid -join ', '). Use -AllUsers only to remove every client." }
}
$selected = @($contexts | Where-Object { $AllUsers -or $_.TargetUserSid -eq $TargetUserSid })
if ($selected.Count -eq 0) { throw 'The selected DistControl client was not found.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    if ($AllUsers) { $arguments += ' -AllUsers' }
    else { $arguments += ' -TargetUserSid "' + $TargetUserSid + '"' }
    $process = Start-Process powershell.exe -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -PassThru -Wait
    exit $process.ExitCode
}
# Run the current scripts directly. The broken installed EXE/MSI action is bypassed.
foreach ($context in $selected) {
    $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
        ('"' + (Join-Path $root 'installer\Uninstall-DiskControl.ps1') + '"'),
        '-TargetUserSid', $context.TargetUserSid, '-InstallDir', ('"' + $context.InstallDir + '"'),
        '-ProgramDataDir', ('"' + $context.ProgramDataDir + '"'),
        '-UserStartMenuDir', ('"' + $context.UserStartMenuDir + '"'),
        '-UserDesktopDir', ('"' + $context.UserDesktopDir + '"'))
    $process = Start-Process powershell.exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "Removal failed for $($context.TargetUserSid). See %ProgramData%\DistControl\logs and the user's DistControl\logs." }
}
