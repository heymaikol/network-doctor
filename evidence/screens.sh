#!/bin/bash
# Opens netdoc in the real Terminal of this throwaway Mac and takes pictures of the screen.
mkdir -p pic; sw_vers; dev=$(route -n get default | awk '/interface/{print $2}')
svc=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $dev)" | head -1 | sed 's/^([0-9]*) //')
printf '#!/bin/bash\ncd "%s"; export XDG_CONFIG_HOME=$PWD/cfg; clear; ./netdoc.exe -no-history -no-update-check example.com\n' "$PWD" > run.command; chmod +x run.command
shot() { screencapture -x "pic/mac-$1.png" && echo "$1 $(sips -g pixelWidth -g pixelHeight "pic/mac-$1.png" | tail -2 | tr -d '\n')"; }
key() { osascript -e "tell application \"System Events\" to $1" || echo "no key: $1"; sleep 2; }
walk() { open -a Terminal run.command; sleep 5; shot "$1-0-running"; sleep 15; shot "$1-1-result"; key 'keystroke "?"'; shot "$1-2-help"; key 'key code 53'; key 'keystroke "a"'; shot "$1-3-all"
  key 'keystroke "a"'; key 'keystroke " "'; shot "$1-4-actions"; key 'key code 53'; key 'keystroke "q"'; shot "$1-5-after"; pkill netdoc.exe; killall Terminal; sleep 3; }
walk terminal
sudo networksetup -setdnsservers "$svc" 192.0.2.53; sudo dscacheutil -flushcache; walk fault; sudo networksetup -setdnsservers "$svc" Empty
exit 0
