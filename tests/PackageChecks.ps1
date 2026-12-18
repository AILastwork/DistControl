#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = (Resolve-Path "$PSScriptRoot\..").Path
$version = [Diagnostics.FileVersionInfo]::GetVersionInfo("$root\build\x64\Release\DistControl.exe").FileVersion
if (!$version) { throw 'Missing client version' }
$files = @{}
foreach ($binary in Get-ChildItem "$root\build\central\DistControl.*.exe","$root\build\x64\Release\DistControl.Admin.exe") {
    if ($binary.VersionInfo.FileVersion -ne $version) { throw "T052: wrong version in $($binary.Name)" }
    $files[$binary.Name] = $binary.FullName
}
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $files['DistControl.exe'] = "$root\build\x64\Release\DistControl.exe"
    foreach ($name in 'DistControl-Update-*.zip','DistControl-Server.zip','DistControl-AdminConsole-*.zip') {
        $paths = @(Get-ChildItem "$root\dist\$name")
        if ($paths.Count -ne 1) { throw "T052: ambiguous or missing $name" }
        $zip = [IO.Compression.ZipFile]::OpenRead($paths[0].FullName)
        try {
            $required = @('DistControl.CentralAdmin.exe','DistControl.Admin.exe')
            if ($name -eq 'DistControl-Server.zip') { $required += 'DistControl.Server.exe' }
            if ($name -like 'DistControl-Update-*') {
                $required = @('DistControl.exe','DistControl.Admin.exe','DistControl.Agent.exe','DistControl.Updater.exe')
                $reader = [IO.StreamReader]::new($zip.GetEntry('manifest.json').Open())
                try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
                if ($manifest.version -ne $version -or $manifest.files.Count -ne 4) { throw "Wrong update manifest" }
                foreach ($binaryName in $required) {
                    $item = @($manifest.files | Where-Object path -eq $binaryName)
                    if ($item.Count -ne 1 -or $item[0].sha256 -ne (Get-FileHash -LiteralPath $files[$binaryName]).Hash) {
                        throw "Invalid manifest for $binaryName"
                    }
                }
            }
            foreach ($exe in $required) {
                $entries = @($zip.Entries | Where-Object Name -eq $exe)
                if ($entries.Count -ne 1) { throw "T052: expected one $exe in $name" }
                $stream = $entries[0].Open()
                try { $actual = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
                finally { $stream.Dispose() }
                if ($actual -ne (Get-FileHash -LiteralPath $files[$exe]).Hash) { throw "T052: $exe content differs" }
            }
        } finally { $zip.Dispose() }
    }
} finally { $sha.Dispose() }
Write-Host "T052: server and console ZIP executables match build $version"
