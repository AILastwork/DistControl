#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$temp = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP ([guid]::NewGuid().ToString()))).FullName
try {
    $setup = "$root\installer\SetupBootstrapper.cs"
    $defaults = "$temp\SetupDefaults.cs"
    [IO.File]::WriteAllText($defaults, 'internal static class SetupDefaults {public const string ServerUrl = ""; public const string UsageStateDirectory = "";}')
    $output = & $compiler /nologo /codepage:65001 /target:winexe /platform:x64 "/out:$temp\stub.exe" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Security.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll $setup $defaults "$root\src\Shared\VersionFooter.cs"
    if ($LASTEXITCODE) { throw "Setup compilation failed $output" }
    $text = [IO.File]::ReadAllText($setup)
    if ($text -match 'PromptServiceCredentials|credentials\.Password|CredentialCheck\.' -or
        !$text.Contains('agent.Checked ? PromptManagedSystemServiceSettings() : PromptInteractiveTestSettings()') -or
        !$text.Contains('? "SystemServiceLocal" : "SystemService"')) {
        throw 'D07: unexpected service selection or missing agent choice'
    }
} finally {
    [IO.Directory]::Delete($temp,$true)
}
