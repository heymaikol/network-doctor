#!/usr/bin/env bash
set -euo pipefail
umask 077
base=c1f7332b72fdd59b035154825a36793639d10b7d
old=81be034135a7593e02b91af7eb814c657989141f
draft=ad62e4bed41c58636cf43849662f0e6893fea8ed
candidate=6931c909bef6d26ca677590cfdb549107a2fda5d
patch="$GITHUB_WORKSPACE/.github/validation/healthy-profile/eligibility.patch"
evidence="$RUNNER_TEMP/healthy-profile-evidence"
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
sha256sum "$patch" | cut -d ' ' -f 1 > "$evidence/eligibility-patch.sha256"
go version | tee "$evidence/go-version.txt"
grep -Eq '^go version go1\.27\.5 linux/amd64$' "$evidence/go-version.txt"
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
    GOPROXY=off go test -mod=readonly -tags=integration -run '^TestValidateNumericLoopbackResult$' -count=1 -v ./internal/app
  ) > "$evidence/$arm-prepare.log" 2>&1
done
status=0
for arm in main candidate; do
  (
    cd "$scratch/$arm"
    GOPROXY=off NETDOC_HEALTHY_WITNESS="$evidence/$arm" go test -mod=readonly -tags=integration -run '^TestHealthyProfileEligibility$' -count=1 -v ./internal/app
  ) > "$evidence/$arm-run.log" 2>&1 || status=1
  cat "$evidence/$arm-run.log"
done
test "$status" -eq 0
grep -Fq 'healthy eligibility only: components=8 tcp_accepts=8 iface_pass=8 tcp_pass=8 numeric_dns_structural_na=8' "$evidence/main-run.log"
grep -Fq 'healthy eligibility only: components=8 tcp_accepts=8 iface_pass=8 tcp_pass=8 numeric_dns_structural_na=8' "$evidence/candidate-run.log"
printf 'Both arms passed one untimed eligibility check. No performance conclusion.\n' | tee "$evidence/conclusion.txt"
