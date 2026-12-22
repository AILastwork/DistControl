#Requires -Version 5.1
# Executes the real uninstall sequence against temporary files and mocked OS services.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$testRoot = [IO.Path]::GetFullPath((Join-Path $env:TEMP ('DistControl-multiuser-' + [Guid]::NewGuid().ToString('N'))))

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Read-ScriptFunctions([string]$Path) {
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    Assert ($errors.Count -eq 0) "Syntax errors in $Path"
    return ($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Extent.Text }) -join "`n"
}

try {
    . (Join-Path $root 'installer\ClientLifecycle.ps1')
    $sidA = 'S-1-5-21-101-102-103-1001'
    $sidB = 'S-1-5-21-101-102-103-1002'
    Assert ((Get-ClientAgentServiceName $sidA) -ne (Get-ClientAgentServiceName $sidB)) 'Agents must have different names for different owners.'
    $rejected = $false
    try { Get-ClientAgentServiceName '..\other-user' | Out-Null } catch { $rejected = $true }
    Assert $rejected 'Invalid SID was accepted.'

    # Test the real profile boundary validation without touching the real registry.
    $profileA = Join-Path $testRoot 'Alice'
    $profileB = Join-Path $testRoot 'Bob'
    function Get-ItemProperty { param($LiteralPath, $ErrorAction) [pscustomobject]@{ ProfileImagePath = $profileA } }
    function Get-RegisteredClientContexts { return $script:Contexts }
    $script:Contexts = @()
    Assert-ClientRemovalPaths $sidA (Join-Path $profileA 'Programs\DistControl') (Join-Path $profileA 'Data\DistControl') (Join-Path $profileA 'StartMenu\DistControl') (Join-Path $profileA 'Desktop')
    $rejected = $false
    try { Assert-ClientRemovalPaths $sidA (Join-Path $profileB 'Programs\DistControl') (Join-Path $profileA 'Data\DistControl') (Join-Path $profileA 'StartMenu\DistControl') (Join-Path $profileA 'Desktop') } catch { $rejected = $true }
    Assert $rejected "An administrator must not accidentally delete another user's installation."

    # Installing user B must reuse the backend without stopping it or copying over it.
    . ([scriptblock]::Create((Read-ScriptFunctions (Join-Path $root 'installer\Install-DiskControl.ps1'))))
    $SharedRuntimeDirectory = Join-Path $testRoot 'SharedRuntime'
    $SharedRuntimeStateDirectory = Join-Path $testRoot 'SharedState'
    New-Item -ItemType Directory -Path $SharedRuntimeDirectory, $SharedRuntimeStateDirectory -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $SharedRuntimeDirectory 'dkcl64.exe'), 'backend')
    [IO.File]::WriteAllText((Join-Path $SharedRuntimeDirectory 'dkcl.ini'), 'original shared configuration')
    $ServiceName = 'dkclient'
    $SystemDkClientMode = $true
    $NoStartService = $false
    $script:Actions = New-Object 'System.Collections.Generic.List[string]'
    function Get-CimInstance {
        param($ClassName, $Filter, $ErrorAction)
        [pscustomobject]@{
            StartName = 'LocalSystem'
            PathName = ('"' + (Join-Path $SharedRuntimeDirectory 'dkcl64.exe') + '" -n')
        }
    }
    function Write-Step { param($Message) }
    function Try-StartService { param($Name) $script:Actions.Add("start:$Name") }
    function Stop-ExistingService { param($Name) throw "Unexpected stop of $Name" }
    function Copy-RequiredFile { param($Source, $Destination) throw "Unexpected shared backend overwrite: $Destination" }
    & {
        function Get-CimInstance { param($ClassName,$Filter,$ErrorAction)
            [pscustomobject]@{StartName='LAB\old-user'; PathName='"C:\Legacy\dkcl64.exe" -n'}
        }
        $SourceRoot = $testRoot
        $ManagedHubRoutesPath = Join-Path $SharedRuntimeStateDirectory 'routes.json'
        function Get-RegisteredClientContexts {}
        function Stop-ExistingService($Name) { $script:Actions.Add("stop:$Name") }
        function Stop-InstalledDkClientProcess {}
        function Set-ProtectedAcl {}
        function Copy-RequiredFile($Source,$Destination) { $script:Actions.Add("copy:$Destination") }
        function Set-DistKontrolHubRoutes {}
        function Register-DkClientSystemService([switch]$PreserveExisting) {
            Assert $PreserveExisting 'D07: legacy service logon must be preserved.'
            $script:Actions.Add('config:preserve')
        }
        Install-SharedDkClientRuntime
        Assert (($script:Actions -join '|') -eq "stop:dkclient|copy:$(Join-Path $SharedRuntimeDirectory 'dkcl64.exe')|config:preserve") 'D07: unexpected legacy migration actions.'
        $script:Actions.Clear()
    }
    Install-SharedDkClientRuntime
    Assert ($script:Actions.Count -eq 1 -and $script:Actions[0] -eq 'start:dkclient') 'Second user did not reuse the shared service.'
    Assert ([IO.File]::ReadAllText((Join-Path $SharedRuntimeDirectory 'dkcl.ini')) -eq 'original shared configuration') 'Shared configuration was overwritten.'

    # Migrate an old owner's uninstall scripts as well as its ownership record.
    # This uses a private HKCU test key, never the machine installation registry.
    Remove-Item Function:\Get-ItemProperty
    $registryTestRoot = 'HKCU:\Software\DistControl-MigrationTest-' + [Guid]::NewGuid().ToString('N')
    try {
        $LegacyClientContextRegistryPath = "$registryTestRoot\ClientInstall"
        $ClientContextsRegistryPath = "$registryTestRoot\Clients"
        New-Item -Path $LegacyClientContextRegistryPath -Force | Out-Null
        $oldInstall = Join-Path $profileA 'Programs\DistControl'
        foreach ($entry in @{
            TargetUserSid = $sidA; InstallDir = $oldInstall
            ProgramDataDir = (Join-Path $profileA 'Data\DistControl')
            UserStartMenuDir = (Join-Path $profileA 'StartMenu\DistControl')
            UserDesktopDir = (Join-Path $profileA 'Desktop')
        }.GetEnumerator()) { New-ItemProperty -Path $LegacyClientContextRegistryPath -Name $entry.Key -Value $entry.Value | Out-Null }
        $SourceRoot = Join-Path $testRoot 'Package'
        New-Item -ItemType Directory -Path (Join-Path $SourceRoot 'installer') -Force | Out-Null
        foreach ($name in @('ClientLifecycle.ps1', 'Uninstall-DiskControl.ps1', 'Launch-Uninstall-DiskControl.ps1')) {
            Copy-Item -LiteralPath (Join-Path $root "installer\$name") -Destination (Join-Path $SourceRoot "installer\$name")
        }
        [IO.File]::WriteAllText((Join-Path $SourceRoot 'Uninstall-DistControl.exe'), 'new safe uninstaller')
        function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) }
        function Copy-RequiredFile { param($Source, $Destination) Copy-Item -LiteralPath $Source -Destination $Destination -Force }
        $DryRun = $false
        $EffectiveTargetUserSid = $sidB
        Migrate-LegacyClientAgent
        Assert (Test-Path -LiteralPath $LegacyClientContextRegistryPath) 'Other SID was migrated.'
        Assert (!(Test-Path -LiteralPath (Join-Path $oldInstall 'Uninstall-DistControl.exe'))) 'Other profile was modified.'
        $EffectiveTargetUserSid = $sidA
        Migrate-LegacyClientAgent
        Assert ([IO.File]::ReadAllText((Join-Path $oldInstall 'Uninstall-DistControl.exe')) -eq 'new safe uninstaller') 'Old owner kept its unsafe uninstaller.'
        Assert (Test-Path -LiteralPath (Join-Path $oldInstall 'installer\ClientLifecycle.ps1')) 'Old owner did not receive the shared lifetime checks.'
        Assert ((Get-ItemProperty -LiteralPath "$ClientContextsRegistryPath\$sidA").SharedRuntime -eq 1) 'Old owner was not registered independently.'
        Assert (-not (Test-Path -LiteralPath $LegacyClientContextRegistryPath)) 'The singleton legacy ownership record was left behind.'
    }
    finally {
        if ($registryTestRoot -notlike 'HKCU:\Software\DistControl-MigrationTest-*') { throw 'Unsafe migration test registry cleanup target.' }
        if (Test-Path -LiteralPath $registryTestRoot) { Remove-Item -LiteralPath $registryTestRoot -Recurse -Force }
    }

    # Real uninstall logic; only registry/service/ACL operations are replaced.
    . ([scriptblock]::Create((Read-ScriptFunctions (Join-Path $root 'installer\Uninstall-DiskControl.ps1'))))
    function Write-Step { param($Message) }
    function Start-UninstallLog { }
    function Write-UninstallEnvironmentSummary { }
    function Assert-Admin { }
    function Enter-ClientLifecycleLock { }
    function Exit-ClientLifecycleLock { }
    function Assert-ClientRemovalPaths { param($Sid, $InstallPath, $DataPath, $StartMenuPath, $DesktopPath)
        foreach ($path in @($InstallPath, $DataPath, $StartMenuPath, $DesktopPath)) {
            Assert ([IO.Path]::GetFullPath($path).StartsWith($testRoot + '\', [StringComparison]::OrdinalIgnoreCase)) "Test attempted to leave its temporary directory: $path"
        }
    }
    function Repair-RemovalAcl { param($Path) }
    function Get-CimInstance { param($ClassName, $Filter, $ErrorAction)
        if ($ClassName -eq 'Win32_Process') { return @(
            [pscustomobject]@{ Name = 'DistControl.exe'; ExecutablePath = (Join-Path $profileA 'Programs\DistControl\DistControl.exe'); ProcessId = 100001 },
            [pscustomobject]@{ Name = 'DistControl.exe'; ExecutablePath = (Join-Path $profileB 'Programs\DistControl\DistControl.exe'); ProcessId = 100002 }) }
    }
    function Stop-Process { param($Id, [switch]$Force, $ErrorAction) $script:Actions.Add("kill:$Id") }
    function Get-Service { param($Name, $ErrorAction)
        if ($script:Services.Contains($Name)) {
            $service = [pscustomobject]@{ Status = 'Stopped' }
            $service | Add-Member ScriptMethod Dispose { }
            return $service
        }
    }
    function Invoke-External { param($FilePath, $Arguments)
        Assert ($FilePath -eq 'sc.exe' -and $Arguments[0] -eq 'delete') 'Unexpected external command in uninstall test.'
        $script:Actions.Add("delete-service:$($Arguments[1])")
        [void]$script:Services.Remove($Arguments[1])
    }
    function Get-ScheduledTask { param($TaskName, $ErrorAction) }
    function Stop-InstalledDkClientProcess { $script:Actions.Add('stop-backend-process') }
    function Remove-ManagedHubRoutes { $script:Actions.Add('remove-routes') }
    function Remove-UninstallEntry { $script:Actions.Add("remove-entry:$EffectiveTargetUserSid") }
    function Remove-MachineInstallContext { $script:Contexts = @($script:Contexts | Where-Object TargetUserSid -ne $EffectiveTargetUserSid) }
    function Remove-MsiRegistration { $script:Actions.Add('remove-msi') }
    function Start-Sleep { param($Milliseconds) }
    $script:Services = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($name in @('dkclient', (Get-ClientAgentServiceName $sidA), (Get-ClientAgentServiceName $sidB))) { [void]$script:Services.Add($name) }
    foreach ($owner in @(@{ Sid = $sidA; Profile = $profileA }, @{ Sid = $sidB; Profile = $profileB })) {
        $context = [pscustomobject]@{
            TargetUserSid = $owner.Sid
            InstallDir = Join-Path $owner.Profile 'Programs\DistControl'
            ProgramDataDir = Join-Path $owner.Profile 'Data\DistControl'
            UserStartMenuDir = Join-Path $owner.Profile 'StartMenu\DistControl'
            UserDesktopDir = Join-Path $owner.Profile 'Desktop'
        }
        $script:Contexts += $context
        New-Item -ItemType Directory -Path $context.InstallDir, $context.ProgramDataDir, $context.UserStartMenuDir, $context.UserDesktopDir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $context.InstallDir 'DistControl.exe'), $owner.Sid)
        [IO.File]::WriteAllText((Join-Path $context.ProgramDataDir 'allow.json'), $owner.Sid)
    }
    $source = [IO.File]::ReadAllText((Join-Path $root 'installer\Uninstall-DiskControl.ps1')).Replace("`r`n", "`n")
    $offset = $source.IndexOf("if (-not `$DryRun) {`n    Start-UninstallLog")
    Assert ($offset -gt 0) 'Uninstall entry point was not found.'
    $sequence = [scriptblock]::Create($source.Substring($offset))
    $DryRun = $false; $RemoveData = $false; $SkipMsiUnregister = $false
    $LegacyClientContextRegistryPath = 'HKCU:\Software\DistControl-Nonexistent-Test-Key'
    $InteractiveDkClientTaskName = 'test-task'
    foreach ($sid in @($sidA, $sidB)) {
        $context = $script:Contexts | Where-Object TargetUserSid -eq $sid
        $EffectiveTargetUserSid = $sid
        $InstallDir = $context.InstallDir; $ProgramDataDir = $context.ProgramDataDir
        $UserStartMenuDir = $context.UserStartMenuDir; $UserDesktopDir = $context.UserDesktopDir
        $AgentServiceName = Get-ClientAgentServiceName $sid
        $ClientStartupShortcut = Join-Path (Split-Path -Parent $UserStartMenuDir) 'Startup\DistControl dkclient.lnk'
        . $sequence
        Assert (-not (Test-Path -LiteralPath $InstallDir)) 'Selected client files were not removed.'
        Assert (Test-Path -LiteralPath (Join-Path $ProgramDataDir 'allow.json')) 'User data must be preserved by default.'
        if ($sid -eq $sidA) {
            Assert ($script:Services.Contains('dkclient') -and $script:Services.Contains((Get-ClientAgentServiceName $sidB))) 'Removing Alice deleted shared or Bob services.'
            Assert (Test-Path -LiteralPath (Join-Path $profileB 'Programs\DistControl\DistControl.exe')) 'Removing Alice deleted Bob files.'
            Assert (Test-Path -LiteralPath $SharedRuntimeDirectory) 'Shared backend was removed before the last user.'
            Assert (-not $script:Actions.Contains('remove-msi')) 'Shared MSI was unregistered while Bob was still installed.'
            Assert (-not $script:Actions.Contains('kill:100002')) 'Removing Alice killed Bob UI.'
            Assert (-not $script:Actions.Contains('remove-routes')) 'Removing Alice removed shared routes.'
        }
    }
    Assert (-not $script:Services.Contains('dkclient')) 'Last user removal did not delete the backend service.'
    Assert (-not (Test-Path -LiteralPath $SharedRuntimeDirectory)) 'Last user removal did not delete shared files.'
    Assert ($script:Actions.Contains('remove-msi')) 'Last user removal left the shared MSI registration.'
    Assert ($script:Contexts.Count -eq 0) 'Client ownership references were not removed.'
    Write-Output 'Multi-user installer checks passed: backend reuse, SID isolation, two-user removal, last-user cleanup, and profile boundaries.'
}
finally {
    $resolved = [IO.Path]::GetFullPath($testRoot)
    Assert ($resolved.StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\DistControl-multiuser-', [StringComparison]::OrdinalIgnoreCase)) 'Unsafe test cleanup target.'
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
}
