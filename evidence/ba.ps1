# The same check on main and with the change, in the Windows console, with a name server that does not answer.
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
New-Item -ItemType Directory -Force pic | Out-Null; $env:CI = $null; $env:XDG_CONFIG_HOME = "$PWD\cfg"
$i = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 192.0.2.53; Clear-DnsClientCache
foreach ($n in 'before', 'after') {
  Start-Process conhost.exe -ArgumentList "cmd.exe /k `"$PWD\$n.exe`" -no-history -no-update-check example.com"; Start-Sleep 18
  foreach ($k in 'result', 'all') { $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $p = New-Object Drawing.Bitmap $b.Width, $b.Height
    [Drawing.Graphics]::FromImage($p).CopyFromScreen(0, 0, 0, 0, $p.Size); $p.Save("$PWD\pic\windows-$n-$k.png"); [Windows.Forms.SendKeys]::SendWait('a'); Start-Sleep 2 }
  Get-Process before, after -ErrorAction SilentlyContinue | Stop-Process -Force; Get-Process cmd -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Stop-Process -Force }
Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses; Clear-DnsClientCache; Start-Sleep 3; exit 0
