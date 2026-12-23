#!/bin/bash
# run.sh PAGE.html : hears, zooms and walks through a page that is one file. Needs mutter, orca, firefox, bubblewrap.
# Four closed sessions at a time, about 1 GB each. Exit 1 if any part failed.
cd "$(dirname "$(realpath "$0")")" || exit 1; export HERE=$PWD P=$(realpath "$1") OUT=${OUT:-$PWD/out} IDS=$(paste -sd, ids.txt); mkdir -p "$OUT"
one() { # KIND ARG
  d=$OUT/$1-$2; mkdir -p "$d"
  if [ "$1" = say ]; then echo "timeout 60 python3 $HERE/drive.py $HERE/$2.txt $d/orca.log $d/said.txt > $d/result.txt 2>&1; echo \"exit \$?\" >> $d/result.txt" > "$d/go.sh"
  else export FFARGS=--marionette NOORCA=1; echo "timeout 85 python3 $HERE/$1.py $d $2 \"\$IDS\" > $d/result.txt 2>&1; echo \"exit \$?\" >> $d/result.txt" > "$d/go.sh"; fi
  bash room.sh "$P" "$d" "$d/go.sh" 1280x900 > "$d/start.log" 2>&1
}
export -f one
printf '%s\n' 'say headings' 'say windows' 'say macos' 'say linux' 'say copy' 'zoom 100' 'zoom 200' 'zoom 400' 'order 100' 'order 200' 'order 400' | xargs -P 4 -L 1 bash -c 'one $0 $1'
bad=0; for d in "$OUT"/*-*/; do r=$(tail -n 1 "$d/result.txt" 2>/dev/null); echo "$(basename "$d"): ${r:-no result}"; [ "$r" = "exit 0" ] || bad=1; done; exit $bad
