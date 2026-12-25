#!/bin/bash
# Asks a throwaway Mac for its routes before and after it contacted an address.
gw=$(route -n get default | awk '/gateway/{print $2}'); mkdir -p o; n=0
kernel() { route -n get "$1" | grep -E 'route to|destination|mask|interface|flags'; }
ask() { "$PWD/$1.exe" -no-history -no-update-check -save "o/$2.ndoc" $3 < /dev/null > /dev/null 2>&1
  printf '%-7s ' "$2"; python3 -I - "o/$2.ndoc" <<'P'
import json,sys
def walk(x):
    if isinstance(x,dict):
        if 'reason' in x and 'destination' in x and 'family' in x: yield x['destination'],x.get('prefix','(none)'),x['reason']
        for v in x.values(): yield from walk(v)
    elif isinstance(x,list):
        for v in x: yield from walk(v)
print('; '.join(' '.join(r) for r in sorted(set(walk(json.load(open(sys.argv[1])))))))
P
}
same() { "$PWD/new.exe" -compare "o/$1.ndoc" "o/$2.ndoc" > cmp.txt 2>&1; echo "COMPARE $1 $2: exit $?"; sed -n '/^Changes:/,$p' cmp.txt; }
echo "== the kernel before the first contact"; kernel 1.1.1.1
echo "== twice, old"; ask old old1; ask old old2; same old1 old2
echo "== the kernel after it"; kernel 1.1.1.1; netstat -rn -f inet | head -30
echo "== twice, new"; ask new new1; ask new new2; same new1 new2; same old1 new1
echo "== a neighbour: the router $gw"; kernel "$gw"; ask old oldgw "$gw:53"; ask new newgw "$gw:53"
echo "== routes of a VPN"; for h in 0.0.0.0/1 128.0.0.0/1; do sudo route -n add -net $h "$gw"; done
ask old oldvpn1; ask old oldvpn2; same oldvpn1 oldvpn2; ask new newvpn1; ask new newvpn2; same newvpn1 newvpn2
for h in 0.0.0.0/1 128.0.0.0/1; do sudo route -n delete -net $h; done
echo "== a route installed for one address"; sudo route -n add -host 198.51.100.7 "$gw"; kernel 198.51.100.7; ask old oldhost 198.51.100.7:443; ask new newhost 198.51.100.7:443
