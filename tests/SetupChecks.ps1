#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$temp = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP ([guid]::NewGuid().ToString()))).FullName
try {
    $tokens = $null
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile(
        "$root\src\DistControl.CentralAdmin\RemoteClient.ps1", [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) { throw ($parseErrors -join " ") }
    $setup = "$root\installer\SetupBootstrapper.cs"
    $defaults = "$temp\SetupDefaults.cs"
    [IO.File]::WriteAllText($defaults, 'internal static class SetupDefaults {public const string ServerUrl = ""; public const string UsageStateDirectory = "";}')
    $output = & $compiler /nologo /codepage:65001 /target:winexe /platform:x64 "/out:$temp\stub.exe" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Security.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll $setup $defaults "$root\src\Shared\VersionFooter.cs"
    if ($LASTEXITCODE) { throw "Setup compilation failed $output" }
    $stub = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$temp\stub.exe"))
    $resolve = $stub.GetType('SetupBootstrapper').GetMethod('CreateManagedSystemServiceDefaults', [Reflection.BindingFlags]'Static,NonPublic')
    $rejected = $false
    try { $resolve.Invoke($null,@()) }
    catch { $rejected = $_.Exception.GetBaseException().Message.Contains('DISTCONTROLTARGETUSERSID') }
    if (!$rejected) { throw 'MSI without an explicit SID did not fail safely.' }
    $diagnose = $stub.GetType('SetupBootstrapper').GetMethod('GuessInstallFailureCause', [Reflection.BindingFlags]'Static,NonPublic')
    foreach ($busyMessage in @('DC-BUSY: lifecycle timeout', 'Another DistControl installation or removal is still running')) {
        $cause = [string]$diagnose.Invoke($null, @($busyMessage))
        if (!$cause.Contains('блокировку') -or !$cause.Contains('GPO')) { throw 'Setup did not explain a concurrent client operation.' }
    }
    $text = [IO.File]::ReadAllText($setup)
    if ($text -match 'PromptServiceCredentials|credentials\.Password|CredentialCheck\.' -or
        !$text.Contains('agent.Checked ? PromptManagedSystemServiceSettings() : PromptInteractiveTestSettings()') -or
        !$text.Contains('? "SystemServiceLocal" : "SystemService"')) {
        throw 'D07: unexpected service selection or missing agent choice'
    }
} finally {
    [IO.Directory]::Delete($temp,$true)
}
