#Requires -Version 5.1
# Shared by elevated install/uninstall scripts. Client ownership is always a SID,
# never the identity of the administrator who approved UAC.
$ClientContextsRegistryPath = 'HKLM:\Software\DistControl\Clients'
$LegacyClientContextRegistryPath = 'HKLM:\Software\DistControl\ClientInstall'
$SharedRuntimeDirectory = Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'DistControl Runtime'
$SharedRuntimeStateDirectory = Join-Path $env:ProgramData 'DistControl\Runtime'

function Get-ClientAgentServiceName([string]$Sid) {
    if ($Sid -notmatch '^S-1-(\d+-)+\d+$') { throw "Invalid client SID: $Sid" }
    return "DistControlAgent-$Sid"
}

function Get-RegisteredClientContexts {
    $contexts = @()
    if (Test-Path -LiteralPath $ClientContextsRegistryPath) {
        foreach ($key in @(Get-ChildItem -LiteralPath $ClientContextsRegistryPath)) {
            $context = Get-ItemProperty -LiteralPath $key.PSPath
            if ($context.TargetUserSid -match '^S-1-(\d+-)+\d+$' -and $context.InstallDir) {
                $contexts += $context
            }
        }
    }
    if (Test-Path -LiteralPath $LegacyClientContextRegistryPath) {
        $legacy = Get-ItemProperty -LiteralPath $LegacyClientContextRegistryPath
        if ($legacy.TargetUserSid -and $legacy.InstallDir -and
            @($contexts | Where-Object TargetUserSid -eq $legacy.TargetUserSid).Count -eq 0) {
            $contexts += $legacy
        }
    }
    # Include older installations whose only ownership record is in HKU.
    foreach ($hive in @(Get-ChildItem Registry::HKEY_USERS)) {
        $sid = $hive.PSChildName
        if ($sid -notmatch '^S-1-(\d+-)+\d+$' -or
            @($contexts | Where-Object TargetUserSid -eq $sid).Count -gt 0) { continue }
        $entry = Get-ItemProperty -LiteralPath "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall\DistControl" -ErrorAction SilentlyContinue
        if (-not $entry.InstallLocation) { continue }
        $profileEntry = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue
        if (-not $profileEntry.ProfileImagePath) { continue }
        $profile = [Environment]::ExpandEnvironmentVariables([string]$profileEntry.ProfileImagePath)
        $contexts += [pscustomobject]@{
            TargetUserSid = $sid
            InstallDir = $entry.InstallLocation
            ProgramDataDir = Join-Path $profile 'AppData\Local\DistControl'
            UserStartMenuDir = Join-Path $profile 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\DistControl'
            UserDesktopDir = Join-Path $profile 'Desktop'
        }
    }
    return $contexts
}

function Enter-ClientLifecycleLock {
    $security = New-Object System.Security.AccessControl.MutexSecurity
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.MutexAccessRule($identity, 'FullControl', 'Allow')
        $security.AddAccessRule($rule)
    }
    $created = $false
    $script:ClientLifecycleMutex = New-Object System.Threading.Mutex(
        $false, 'Global\DistControl.ClientLifecycle', [ref]$created, $security)
    try { $acquired = $script:ClientLifecycleMutex.WaitOne(120000) }
    catch [System.Threading.AbandonedMutexException] { $acquired = $true }
    if (-not $acquired) {
        throw 'DC-BUSY: Another DistControl installation or removal is still running. The client installer waited 120 seconds for the shared lifecycle lock.'
    }
    $script:ClientLifecycleLockAcquired = $true
}

function Exit-ClientLifecycleLock {
    if ($script:ClientLifecycleMutex) {
        if ($script:ClientLifecycleLockAcquired) { $script:ClientLifecycleMutex.ReleaseMutex() }
        $script:ClientLifecycleMutex.Dispose()
        $script:ClientLifecycleMutex = $null
        $script:ClientLifecycleLockAcquired = $false
    }
}

function Assert-ClientRemovalPaths([string]$Sid, [string]$InstallPath, [string]$DataPath,
    [string]$StartMenuPath, [string]$DesktopPath) {
    if ($Sid -notmatch '^S-1-(\d+-)+\d+$') { throw "Invalid client SID: $Sid" }
    $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid"
    $profile = [Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty -LiteralPath $profileKey -ErrorAction Stop).ProfileImagePath)
    $profileRoot = [IO.Path]::GetFullPath($profile).TrimEnd('\') + '\'
    foreach ($path in @($InstallPath, $DataPath, $StartMenuPath, $DesktopPath)) {
        if (-not [IO.Path]::IsPathRooted($path)) { throw "Uninstall path must be absolute: $path" }
    }
    foreach ($path in @($InstallPath, $DataPath)) {
        $resolved = [IO.Path]::GetFullPath($path).TrimEnd('\')
        if (-not $resolved.StartsWith($profileRoot, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Uninstall path is outside the target user's profile: $resolved"
        }
    }
    foreach ($path in @($StartMenuPath, $DesktopPath)) {
        $resolved = [IO.Path]::GetFullPath($path).TrimEnd('\')
        if (-not $resolved.StartsWith($profileRoot, [StringComparison]::OrdinalIgnoreCase)) {
            $registered = @(Get-RegisteredClientContexts | Where-Object TargetUserSid -eq $Sid)
            if (@($registered | Where-Object { $_.UserStartMenuDir -eq $path -or $_.UserDesktopDir -eq $path }).Count -eq 0) {
                throw "Unregistered redirected user folder: $resolved"
            }
        }
    }
    # Never recursively delete a profile, Desktop, AppData or Programs root.
    if ([IO.Path]::GetFileName($InstallPath.TrimEnd('\')) -notin @('DistControl', 'DiskControl') -or
        [IO.Path]::GetFileName($DataPath.TrimEnd('\')) -notin @('DistControl', 'DiskControl') -or
        [IO.Path]::GetFileName($StartMenuPath.TrimEnd('\')) -notin @('DistControl', 'DiskControl')) {
        throw 'Unsafe DistControl removal directory.'
    }
}
