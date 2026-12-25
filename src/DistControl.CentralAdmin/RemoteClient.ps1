$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
$targetName = $env:DISTCONTROL_REMOTE_MACHINE
$profileSid = $env:DISTCONTROL_REMOTE_SID
$serverUrl = $env:DISTCONTROL_REMOTE_SERVER
$package = $env:DISTCONTROL_REMOTE_MSI
$addressFile = $env:DISTCONTROL_REMOTE_ADDRESS_FILE
$apply = $env:DISTCONTROL_REMOTE_ACTION -eq 'repair'
$session = $null
$staging = $null

$inspect = {
    param($sid, $expectedServer, $repair, $sourceFile)
    $ErrorActionPreference = 'Stop'
    $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
    if (!(Test-Path -LiteralPath $profileKey)) { throw "No Windows profile for SID $sid. The user must sign in first." }
    $profilePath = [Environment]::ExpandEnvironmentVariables((Get-ItemProperty -LiteralPath $profileKey).ProfileImagePath)
    if (!(Test-Path -LiteralPath $profilePath -PathType Container)) { throw 'Windows profile directory is unavailable.' }

    $health = Invoke-RestMethod -UseBasicParsing -Uri ($expectedServer + '/health') -TimeoutSec 8 -MaximumRedirection 0
    if ($health.status -ne 'ok') { throw 'DistControl server did not confirm healthy status from this computer.' }
    $installKey = "HKLM:\SOFTWARE\DistControl\Clients\$sid"
    $entry = Get-ItemProperty -LiteralPath $installKey -ErrorAction SilentlyContinue
    $service = Get-Service -Name "DistControlAgent-$sid" -ErrorAction SilentlyContinue
    $dkclient = Get-Service -Name 'dkclient' -ErrorAction SilentlyContinue
    if ($null -eq $entry) {
        if ($null -ne $service -or (Test-Path -LiteralPath (Join-Path $profilePath 'AppData\Local\DistControl\allow.json'))) {
            throw 'A DistControl profile or service already exists without matching installation records. Review migration before reinstalling.'
        }
        return [pscustomobject]@{ Installed = $false; Message = 'Server reachable. DistControl missing for this SID.' }
    }
    if ($entry.OwnerPolicySid -ne $sid -or [string]::IsNullOrWhiteSpace($entry.InstallDir)) {
        throw 'Installed profile owner could not be verified.'
    }
    $agentFile = Join-Path $entry.InstallDir 'agent.json'
    if (!(Test-Path -LiteralPath $agentFile -PathType Leaf)) { throw 'The agent configuration is missing. Review the installed client package.' }
    $agent = Get-Content -LiteralPath $agentFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($agent.ProfileSid -ne $sid) { throw 'Agent configuration is assigned to a different Windows profile.' }
    if ($null -eq $service -or $null -eq $dkclient) { throw 'The registered DistControl agent or dkclient service is missing.' }
    $configuredServer = ([string]$agent.ServerUrl).TrimEnd('/')
    if ($repair) {
        if (![string]::IsNullOrWhiteSpace($sourceFile)) {
            Set-ItemProperty -LiteralPath $installKey -Name ServerAddressFile -Value $sourceFile
        }
        # A restart lets the agent re-read its DFS source and confirm the server using its existing registration.
        if ((Get-CimInstance Win32_Service -Filter "Name='dkclient'").StartName -ne 'LocalSystem') {
            throw 'dkclient is not running as LocalSystem. Review the installation before starting it.'
        }
        if ($dkclient.Status -ne 'Running') { Start-Service -InputObject $dkclient }
        if ($service.Status -eq 'Running') { Restart-Service -InputObject $service }
        else { Start-Service -InputObject $service }
        $service.Refresh()
        $dkclient.Refresh()
    }
    $message = "Server reachable. Agent: $($service.Status); dkclient: $($dkclient.Status)."
    if ([string]::IsNullOrWhiteSpace($agent.ClientId)) { $message += ' Registration pending. Check enrollment requests.' }
    if ($configuredServer -ne $expectedServer) {
        $message += ' This profile currently points to a different server. Verify its configured DFS address file and the server registration.'
    }
    return [pscustomobject]@{ Installed = $true; Message = $message }
}

try {
    $options = New-PSSessionOption -OpenTimeout 12000 -OperationTimeout 30000
    try {
        $session = New-PSSession -ComputerName $targetName -Authentication Kerberos -SessionOption $options
    }
    catch {
        throw ("WinRM/Kerberos $targetName. " + $_.Exception.Message)
    }
    $result = Invoke-Command -Session $session -ScriptBlock $inspect -ArgumentList $profileSid,$serverUrl,$apply,$addressFile
    if ($result.Installed -or !$apply) {
        [Console]::WriteLine($result.Message)
        exit 0
    }
    if ([string]::IsNullOrWhiteSpace($package)) { throw 'Select the DistControl MSI package to install the client and agent.' }

    $msi = New-Object -ComObject WindowsInstaller.Installer
    $database = $msi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $msi, @($package, 0))
    $sql = 'SELECT `Value` FROM `Property` WHERE `Property` = ''SecureCustomProperties'''
    $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @($sql))
    [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, @())
    $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, @())
    if ($null -eq $record -or 'DISTCONTROLSERVERURL' -notin ($record.GetType().InvokeMember("StringData", "GetProperty", $null, $record, @(1)) -split ';')) {
        throw 'The MSI must support DISTCONTROLSERVERURL. Rebuild the package from updated sources.'
    }
    $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
    $staging = Invoke-Command -Session $session -ScriptBlock {
        $path = Join-Path $env:ProgramFiles ("DistControl-Stage-" + [Guid]::NewGuid().ToString('N'))
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($id in @('S-1-5-18','S-1-5-32-544')) {
            $identity = New-Object Security.Principal.SecurityIdentifier($id)
            $rule = New-Object Security.AccessControl.FileSystemAccessRule(
                $identity, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule)
        }
        [void][IO.Directory]::CreateDirectory($path, $acl)
        $path
    }
    $remoteMsi = Join-Path $staging 'DistControl.msi'
    Copy-Item -LiteralPath $package -Destination $remoteMsi -ToSession $session
    $code = Invoke-Command -Session $session -ScriptBlock {
        param($path, $sha256, $sid, $url)
        $ErrorActionPreference = 'Stop'
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $sha256) { throw 'MSI checksum mismatch.' }
        $arguments = '/i "{0}" /qn /norestart DISTCONTROLTARGETUSERSID="{1}" DISTCONTROLSERVERURL="{2}" DISTCONTROLENSUREUSER=1' -f $path,$sid,$url
        (Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru).ExitCode
    } -ArgumentList $remoteMsi,$hash,$profileSid,$serverUrl
    if ($code -eq 3010) { [Console]::WriteLine('MSI installed. A Windows restart is required.'); exit 0 }
    if ($code -ne 0) { throw "MSI failed with exit code $code. Check the DistControl bootstrap log on the target machine." }
    $result = Invoke-Command -Session $session -ScriptBlock $inspect -ArgumentList $profileSid,$serverUrl,([bool]$addressFile),$addressFile
    if (!$result.Installed) { throw 'MSI exited successfully, but the target profile registration was not found on the computer.' }
    [Console]::WriteLine("MSI installed. " + $result.Message)
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
finally {
    if ($session) {
        if ($staging) {
            Invoke-Command -Session $session -ErrorAction SilentlyContinue -ScriptBlock {
                param($path)
                Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
            } -ArgumentList $staging
        }
        Remove-PSSession $session
    }
}
