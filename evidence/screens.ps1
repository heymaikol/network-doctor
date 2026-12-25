# Opens netdoc in real Windows windows on this throwaway machine and takes pictures of the screen.
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type 'using System; using System.Runtime.InteropServices; public class W { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }'
[W]::SetProcessDPIAware() | Out-Null
New-Item -ItemType Directory -Force pic | Out-Null; $exe = "$PWD\netdoc.exe"
function Shot($n) { $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $p = New-Object Drawing.Bitmap $b.Width, $b.Height
  [Drawing.Graphics]::FromImage($p).CopyFromScreen(0, 0, 0, 0, $p.Size); $p.Save("$PWD\pic\windows-$n.png"); "$n $($b.Width)x$($b.Height)" }
function Key($k) { [Windows.Forms.SendKeys]::SendWait($k); Start-Sleep 2 }
$env:XDG_CONFIG_HOME = "$PWD\cfg"
"wt: $((Get-Command wt.exe -ErrorAction SilentlyContinue).Source)"; "build $([Environment]::OSVersion.Version)"
function Walk($n, $file, $arg) {
  Start-Process $file -ArgumentList $arg; Start-Sleep -Milliseconds 1200; Shot "$n-0-running"; Start-Sleep 16; Shot "$n-1-result"
  Key '{?}'; Shot "$n-2-help"; Key '{ESC}'; Key 'a'; Shot "$n-3-all"; Key 'a'; Key ' '; Shot "$n-4-actions"; Key '{ESC}'; Key 'q'; Start-Sleep 2; Shot "$n-5-after"
  Get-Process netdoc, conhost, WindowsTerminal -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Format-Table Name, Id, MainWindowTitle | Out-String
  Get-Process netdoc -ErrorAction SilentlyContinue | Stop-Process -Force }
$run = "`"$exe`" -no-history -no-update-check"
$env:CI = $null # termenv draws no colour while this is set, and no home computer sets it
Start-Process conhost.exe -ArgumentList "cmd.exe /k `"$PWD\glyphs.exe`""; Start-Sleep 5; Shot "glyphs"; Get-Process cmd, glyphs -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Stop-Process -Force; Get-Process glyphs -ErrorAction SilentlyContinue | Stop-Process -Force
(Get-ItemProperty HKCU:\Console -ErrorAction SilentlyContinue | Out-String)
Walk 'cmd' 'conhost.exe' "cmd.exe /k $run example.com"; Get-Process cmd -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Stop-Process -Force
$i = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 192.0.2.53; Clear-DnsClientCache
Walk 'cmdfault' 'conhost.exe' "cmd.exe /k $run example.com"
Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses; Clear-DnsClientCache; Start-Sleep 3
if (Get-Command wt.exe -ErrorAction SilentlyContinue) { Walk 'wt' 'wt.exe' "cmd.exe /k $run example.com" }
exit 0
