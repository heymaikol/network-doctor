# Breaks the network of this throwaway machine in one way at a time, asks netdoc, repairs it.
$ErrorActionPreference = 'Continue'
$out = "$PWD\out.txt"; $exe = "$PWD\netdoc.exe"
$if = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1)
$dns = (Get-DnsClientServerAddress -InterfaceIndex $if.ifIndex -AddressFamily IPv4).ServerAddresses
function Ask($name, $break, $repair, $targets = @('example.com', '')) {
  "##### $name" | Out-File -Append $out
  try {
    & $break 2>&1 | Out-File -Append $out
    Clear-DnsClientCache; Start-Sleep 2
    foreach ($t in $targets) {
      "### netdoc $t" | Out-File -Append $out
      $script:k++
      foreach ($v in 1, 2) {
        $a = @('-no-history', '-no-update-check', '-save', "run$k-$v.ndoc"); if ($t) { $a += $t }
        $p = Start-Process $exe $a -NoNewWindow -PassThru -RedirectStandardOutput o.txt -RedirectStandardError e.txt
        if (-not $p.WaitForExit(45000)) { $p.Kill(); 'TOOK MORE THAN 45 SECONDS' | Out-File -Append $out }
        if ($v -eq 1) { Get-Content o.txt, e.txt | Out-File -Append $out }
      }
      $c = & $exe -compare "run$k-1.ndoc" "run$k-2.ndoc" 2>&1 | ForEach-Object { "$_" }
      "TWICE exit $LASTEXITCODE $name / $(if ($t) { $t } else { 'no target' })" | Out-File -Append $out
      $i = [array]::IndexOf($c, 'Changes:'); if ($i -ge 0) { $c[$i..($c.Count - 1)] | Out-File -Append $out }
    }
  } finally { & $repair 2>&1 | Out-File -Append $out; Clear-DnsClientCache; Start-Sleep 4 }
}
$rule = @{ DisplayName = 'netdoc test'; Direction = 'Outbound'; Action = 'Block' }
$unrule = { Remove-NetFirewallRule -DisplayName 'netdoc test' }
Set-NetFirewallProfile -All -Enabled True
Ask 'healthy' {} {}
Ask 'the name server does not answer' { Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses 192.0.2.53 } { Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses $dns }
Ask 'the firewall blocks this program' { New-NetFirewallRule @rule -Program $exe | Out-Null } $unrule
Ask 'the firewall blocks port 443' { New-NetFirewallRule @rule -Protocol TCP -RemotePort 443 | Out-Null } $unrule
Ask 'the firewall blocks port 22' { New-NetFirewallRule @rule -Protocol TCP -RemotePort 22 | Out-Null } $unrule @('github.com:22')
Ask 'the hosts file points elsewhere' { Add-Content C:\Windows\System32\drivers\etc\hosts "`r`n203.0.113.9 example.com" } { (Get-Content C:\Windows\System32\drivers\etc\hosts) -notmatch 'example.com' | Set-Content C:\Windows\System32\drivers\etc\hosts } @('example.com')
Ask 'the clock is three years ahead' { Set-Date (Get-Date).AddYears(3) | Out-Null } { Set-Date (Get-Date).AddYears(-3) | Out-Null } @('example.com')
Ask 'the first name server does not answer, the second does' { Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses (@('192.0.2.53') + $dns) } { Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses $dns }
Ask 'the firewall blocks name lookups' { New-NetFirewallRule @rule -Protocol UDP -RemotePort 53 | Out-Null } $unrule
Ask 'a proxy that is gone' { $env:HTTPS_PROXY = 'http://192.0.2.80:3128'; $env:HTTP_PROXY = $env:HTTPS_PROXY } { Remove-Item Env:HTTPS_PROXY, Env:HTTP_PROXY }
Ask 'a closed VPN left its routes behind' { '0.0.0.0/1', '128.0.0.0/1' | ForEach-Object { New-NetRoute -DestinationPrefix $_ -InterfaceIndex $if.ifIndex -NextHop 192.0.2.1 -PolicyStore ActiveStore | Out-Null } } { '0.0.0.0/1', '128.0.0.0/1' | ForEach-Object { Remove-NetRoute -DestinationPrefix $_ -Confirm:$false } }
Ask 'no route to the internet' { Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -Confirm:$false } { New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $if.ifIndex -NextHop $if.NextHop | Out-Null }
Ask 'the network card is off' { Get-NetAdapter -InterfaceIndex $if.ifIndex | Disable-NetAdapter -Confirm:$false } { Get-NetAdapter | Enable-NetAdapter -Confirm:$false; Start-Sleep 10 }
