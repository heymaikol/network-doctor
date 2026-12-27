# Follows the Windows guide on a throwaway machine and photographs the real window: published ZIP, PowerShell, real fault.
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type 'using System; using System.Runtime.InteropServices; public struct R { public int L,T,Rt,B; } public class W { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int a, out R r, int s); [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); }'
[W]::SetProcessDPIAware() | Out-Null; New-Item -ItemType Directory -Force pic | Out-Null
$pic = "$PWD\pic"; $env:CI = $null   # no colour is drawn while this is set, and no home computer sets it
$i = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
function Shot($n) { $r = New-Object R; [W]::DwmGetWindowAttribute([W]::GetForegroundWindow(), 9, [ref]$r, 16) | Out-Null
  $w = $r.Rt - $r.L; $h = $r.B - $r.T; if ($w -lt 100) { "RESULT BAD no window for $n"; return }
  $p = New-Object Drawing.Bitmap $w, $h; [Drawing.Graphics]::FromImage($p).CopyFromScreen($r.L, $r.T, 0, 0, $p.Size); $p.Save("$pic\$n.png"); "RESULT $n ${w}x$h" }
function Key($k, $s = 2) { [Windows.Forms.SendKeys]::SendWait($k); Start-Sleep $s }
function Walk($n, $dir) {
  $q = Start-Process conhost.exe -PassThru -WorkingDirectory $dir -ArgumentList 'powershell.exe -NoLogo -NoProfile'; Start-Sleep 4
  Key '.\netdoc.exe{ENTER}' 20; Shot "$n"; Key 'D'; Shot "$n-details"; Key '{ESC}'; Key 'q' 3; Shot "$n-after"; Key 'exit{ENTER}'
  if (-not $q.HasExited) { $q.Kill() } }
$dl = "$HOME\Downloads"; New-Item -ItemType Directory -Force $dl | Out-Null
$zip = "netdoc_2.6.0_windows_amd64.zip"; Invoke-WebRequest "https://github.com/heymaikol/network-doctor/releases/download/v2.6.0/$zip" -OutFile "$dl\$zip"
$old = "$dl\netdoc_2.6.0_windows_amd64"; Expand-Archive "$dl\$zip" $old; $new = "$dl\netdoc_next"; New-Item -ItemType Directory $new | Out-Null; Copy-Item netdoc.exe $new
"RESULT zip holds: $((Get-ChildItem -Recurse -Name $old) -join ', ')"
foreach ($x in @(@('v260', $old), @('next', $new))) {
  Walk "$($x[0])-ok" $x[1]
  Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 192.0.2.53; Clear-DnsClientCache
  "RESULT fault holds: $(if (Resolve-DnsName example.com -QuickTimeout -ErrorAction SilentlyContinue) { 'NO' } else { 'yes, no name is found' })"
  Walk "$($x[0])-dns" $x[1]
  Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses; Clear-DnsClientCache; Start-Sleep 3 }
exit 0
