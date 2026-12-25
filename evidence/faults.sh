#!/bin/bash
# Breaks the network of this throwaway Mac in one way at a time, asks netdoc, repairs it.
out=$PWD/out.txt; exe=$PWD/netdoc.exe; gw=$(route -n get default | awk '/gateway/{print $2}'); dev=$(route -n get default | awk '/interface/{print $2}')
svc=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $dev)" | head -1 | sed 's/^([0-9]*) //')
ask() { # NAME BREAK REPAIR [TARGET...]
  local n=$1 b=$2 r=$3; shift 3; [ $# -gt 0 ] || set -- example.com ""
  { echo "##### $n"; eval "$b"; sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder; sleep 2
    for t in "$@"; do k=$((k+1)); for v in 1 2; do [ $v = 1 ] && echo "### netdoc $t"; "$exe" -no-history -no-update-check -save run$k-$v.ndoc $t < /dev/null > run.txt 2>&1 & p=$!
      for i in $(seq 45); do kill -0 $p 2>/dev/null || break; sleep 1; done; kill -0 $p 2>/dev/null && { echo "TOOK MORE THAN 45 SECONDS"; kill -9 $p; }; wait $p; [ $v = 1 ] && cat run.txt; done
      "$exe" -compare run$k-1.ndoc run$k-2.ndoc > cmp.txt 2>&1; echo "TWICE exit $? $n / ${t:-no target}"; sed -n '/^Changes:/,$p' cmp.txt; done
    eval "$r"; sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder; sleep 4; } >> "$out" 2>&1
}
pf() { echo "$1" | sudo pfctl -q -e -f - 2>/dev/null; }; unpf='sudo pfctl -q -d'
echo "service $svc device $dev" > "$out"
ask 'healthy' : :
ask 'the name server does not answer' 'sudo networksetup -setdnsservers "$svc" 192.0.2.53' 'sudo networksetup -setdnsservers "$svc" Empty'
ask 'the firewall drops port 443' 'pf "block drop out quick proto tcp to any port 443"' "$unpf"
ask 'the firewall refuses port 443' 'pf "block return out quick proto tcp to any port 443"' "$unpf"
ask 'the firewall drops everything' 'pf "block drop out quick on '"$dev"' all"' "$unpf"
ask 'the hosts file points elsewhere' 'echo "203.0.113.9 example.com" | sudo tee -a /etc/hosts >/dev/null' 'sudo sed -i "" /example.com/d /etc/hosts' example.com
ask 'the clock is three years ahead' 'sudo date -u $(date -u -v+3y +%m%d%H%M%Y); date' 'sudo date -u $(date -u -v-3y +%m%d%H%M%Y)' example.com
ask 'the first name server does not answer, the second does' 'sudo networksetup -setdnsservers "$svc" 192.0.2.53 8.8.8.8' 'sudo networksetup -setdnsservers "$svc" Empty'
ask 'the firewall refuses name lookups' 'pf "block return out quick proto { tcp udp } to any port 53"' "$unpf"
ask 'a proxy that is gone' 'export HTTPS_PROXY=http://192.0.2.80:3128 HTTP_PROXY=http://192.0.2.80:3128' 'unset HTTPS_PROXY HTTP_PROXY'
ask 'a closed VPN left its routes behind' 'sudo route -n add -net 0.0.0.0/1 127.0.0.1 -blackhole; sudo route -n add -net 128.0.0.0/1 127.0.0.1 -blackhole' 'sudo route -n delete -net 0.0.0.0/1; sudo route -n delete -net 128.0.0.0/1'
ask 'no route to the internet' 'sudo route -n delete default' 'sudo route -n add default '"$gw"
ask 'the network card is off' "sudo ifconfig $dev down" "sudo ifconfig $dev up; sleep 10; sudo route -n add default $gw"
