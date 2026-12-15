#!/usr/bin/env bash
set -euo pipefail
umask 077
base=c1f7332b72fdd59b035154825a36793639d10b7d
old=81be034135a7593e02b91af7eb814c657989141f
draft=ad62e4bed41c58636cf43849662f0e6893fea8ed
candidate=6931c909bef6d26ca677590cfdb549107a2fda5d
patch="$GITHUB_WORKSPACE/.github/validation/timed-profile/timed.patch"
evidence="$RUNNER_TEMP/timed-profile-evidence"
mkdir "$evidence"
trap '(cd "$evidence"; find . -maxdepth 1 -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 -r sha256sum > SHA256SUMS)' EXIT
scratch="$(mktemp -d "$RUNNER_TEMP/profile-680.XXXXXXXX")"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOSUMDB=sum.golang.org
git init -q --bare "$scratch/git"
g() { git --git-dir="$scratch/git" "$@"; }
g -c credential.helper= fetch --no-tags --no-recurse-submodules https://github.com/heymaikol/network-doctor.git "$base:refs/heads/main-pin" refs/pull/687/head:refs/heads/draft-pin
test "$(g rev-parse refs/heads/main-pin)" = "$base"
test "$(g rev-parse refs/heads/draft-pin)" = "$draft"
test "$(g merge-base "$base" "$draft")" = "$old"
g diff --full-index --binary "$old" "$draft" > "$scratch/replay.patch"
g diff --raw --no-abbrev "$old" "$draft" > "$evidence/original-delta.txt"
g read-tree "$base"
g apply --cached --check "$scratch/replay.patch"
g apply --cached "$scratch/replay.patch"
test "$(g write-tree)" = "$candidate"
g diff --cached --raw --no-abbrev "$base" > "$evidence/replayed-delta.txt"
cmp "$evidence/original-delta.txt" "$evidence/replayed-delta.txt"
printf 'main=%s\nold=%s\ndraft=%s\ncandidate_tree=%s\n' "$base" "$old" "$draft" "$candidate" > "$evidence/pins.txt"
sha256sum "$patch" | cut -d ' ' -f 1 > "$evidence/timed-patch.sha256"
go version | tee "$evidence/go-version.txt"
grep -Eq '^go version go1\.27\.5 linux/amd64$' "$evidence/go-version.txt"
driver="$GITHUB_WORKSPACE/.github/validation/timed-profile/paired.py"
sha256sum "$driver" | cut -d ' ' -f 1 > "$evidence/driver.sha256"
printf 'Hosted Ubuntu 26.04; one probe pass per process; 12 alternating-order pairs; 30s per process.\n' > "$evidence/method.txt"
uname -srm >> "$evidence/method.txt"
getconf _NPROCESSORS_ONLN >> "$evidence/method.txt"
for arm in main candidate; do
  tree="$base"
  if [[ "$arm" == candidate ]]; then tree="$candidate"; fi
  mkdir "$scratch/$arm"
  g archive "$tree" | tar -x -C "$scratch/$arm"
  (
    cd "$scratch/$arm"
    git apply --check "$patch"
    git apply "$patch"
    go mod download
    go mod verify
    GOPROXY=off go test -mod=readonly -tags=integration -trimpath -buildvcs=false -c -o "$scratch/$arm.test" ./internal/app
    "$scratch/$arm.test" -test.run='^TestValidateNumericLoopbackResult$' -test.count=1 -test.v
  ) > "$evidence/$arm-build.log" 2>&1
done
(cd "$scratch"; sha256sum main.test candidate.test) > "$evidence/binaries.sha256"
for arm in main candidate; do
  NETDOC_HEALTHY_WITNESS="$evidence/smoke-$arm" timeout 30s "$scratch/$arm.test" -test.run='^TestHealthyProfileEligibility$' -test.count=1 -test.v > "$evidence/smoke-$arm.test.log" 2>&1
done
python3 - "$driver" "$evidence" <<'PY'
import runpy
import sys
from pathlib import Path
validate = runpy.run_path(sys.argv[1])["valid"]
for arm in ("main", "candidate"):
    validate(Path(sys.argv[2]) / f"smoke-{arm}")
print("Both exact arms passed the unscored health gate; starting timed batch")
PY
cat /proc/loadavg > "$evidence/load-before.txt"
python3 "$driver" --approved-runner "$scratch/main.test" "$scratch/candidate.test" "$evidence/batch" 12
cat /proc/loadavg > "$evidence/load-after.txt"
