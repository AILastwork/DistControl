param([Parameter(Mandatory)][string]$AssemblyPath)
$ErrorActionPreference='Stop'
$a=[Reflection.Assembly]::LoadFrom((Resolve-Path $AssemblyPath).Path)
$t=$a.GetType('DistControl.Agent.AgentWorker',$true)
$method=$t.GetMethod('RunRouteCommand',[Reflection.BindingFlags]'NonPublic,Static')
function Run-Probe([string]$script,[int]$timeout) {
 $p=New-Object Diagnostics.ProcessStartInfo('powershell.exe')
 $p.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
 $p.UseShellExecute=$false
 $p.CreateNoWindow=$true
 $p.RedirectStandardOutput=$true
 $p.RedirectStandardError=$true
 $arguments=New-Object object[] 2
 $arguments[0]=$p.PSObject.BaseObject
 $arguments[1]=$timeout
 $method.Invoke($null,$arguments)
}
$clock=[Diagnostics.Stopwatch]::StartNew()
$timedOut=$false
try { Run-Probe 'Start-Sleep -Seconds 15' 1000 }
catch { if($_.Exception.GetBaseException() -isnot [TimeoutException]){throw};$timedOut=$true }
if(!$timedOut -or $clock.ElapsedMilliseconds -gt 7000){throw 'Timeout did not bound a blocked child'}
Run-Probe 'for($i=0;$i -lt 3000;$i++){[Console]::Out.WriteLine("stdout payload");[Console]::Error.WriteLine("stderr payload")}; exit 0' 15000
$failed=$false
try { Run-Probe '[Console]::Error.WriteLine("fixture failure");exit 9' 10000 }
catch { if($_.Exception.GetBaseException().Message -notmatch 'fixture failure'){throw};$failed=$true }
if(!$failed){throw 'Child failure lost'}
'PASS: bounded hung child; concurrent stdout/stderr; nonzero exit preserved.'
