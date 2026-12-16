#!/usr/bin/env bash
set -euo pipefail
umask 077
test "${GITHUB_REPOSITORY:-}" = heymaikol/network-doctor
test "${GITHUB_REF:-}" = refs/heads/validation/healthy-allocation-profile-687-20261216
test "${GITHUB_RUN_ATTEMPT:-}" = 1
base=74900cb1b80ff7d0e82f4021fa941efe205ff229
previous=81be034135a7593e02b91af7eb814c657989141f
draft=ad62e4bed41c58636cf43849662f0e6893fea8ed
candidate=7310f457ed20c6a75ed0ef278a0bcd28029fb8eb
source="$GITHUB_WORKSPACE/.github/validation/healthy-allocation"
scratch="$(mktemp -d "$RUNNER_TEMP/healthy-687.XXXXXXXX")"
evidence="$scratch/evidence"
mkdir "$evidence"
report() {
  result=$?
  trap - EXIT
  set +e
  printf '%s\n' "$result" > "$evidence/workflow-exit.txt"
  (cd "$evidence"; LC_ALL=C find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 -r sha256sum > SHA256SUMS)
  tar -C "$evidence" -czf "$scratch/witness.tar.gz" .
  size=$(wc -c < "$scratch/witness.tar.gz")
  if (( size > 200000 )); then echo 'Evidence exceeded log-envelope cap'; exit 1; fi
  echo 'WITNESS_GZIP_SHA256'
  sha256sum "$scratch/witness.tar.gz" | cut -d' ' -f1
  echo 'BEGIN_WITNESS_GZIP_BASE64'
  base64 -w 120 "$scratch/witness.tar.gz"
  echo 'END_WITNESS_GZIP_BASE64'
  exit "$result"
}
trap report EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOSUMDB=sum.golang.org GOPRIVATE= GONOSUMDB=
export GOMAXPROCS=1
unset SSH_AUTH_SOCK GH_TOKEN GITHUB_TOKEN GOGC GODEBUG GOMEMLIMIT
remote=https://github.com/heymaikol/network-doctor.git
git init -q --bare "$scratch/git"
g() { git --git-dir="$scratch/git" "$@"; }
g -c credential.helper= fetch --no-tags --no-recurse-submodules "$remote" refs/heads/main:refs/heads/main-pin refs/pull/687/head:refs/heads/draft-pin
test "$(g rev-parse refs/heads/main-pin)" = "$base"
test "$(g rev-parse refs/heads/draft-pin)" = "$draft"
test "$(g merge-base "$base" "$draft")" = "$previous"
test "$(g rev-parse "$base^{tree}")" = d3026b9a45617c88e331f0eb14b266b899cdc08a
g diff --full-index --binary "$previous" "$draft" > "$scratch/replay.patch"
g read-tree "$base"
g apply --cached --check "$scratch/replay.patch"
g apply --cached "$scratch/replay.patch"
test "$(g write-tree)" = "$candidate"
g diff --cached --name-only "$base" > "$evidence/candidate-paths.txt"
test "$(wc -l < "$evidence/candidate-paths.txt")" -eq 22
printf 'main=%s\ndraft=%s\ncandidate_tree=%s\n' "$base" "$draft" "$candidate" > "$evidence/pins.txt"
go version | tee "$evidence/go-version.txt"
grep -Fxq 'go version go1.27.5 linux/amd64' "$evidence/go-version.txt"
sha256sum "$source/"{loopback_bench_integration_test.go,allocation_validity.py,paired_allocations.py} | sed "s|$source/||" > "$evidence/harness.sha256"
for arm in main candidate; do
  tree="$base"
  if [[ "$arm" == candidate ]]; then tree="$candidate"; fi
  mkdir "$scratch/$arm"
  g archive "$tree" | tar -x -C "$scratch/$arm"
  (
    cd "$scratch/$arm"
    sha256sum go.mod go.sum > "$evidence/$arm-module-files.sha256"
    cp go.sum "$scratch/$arm.go.sum"
    go mod download
    go mod verify
    cp "$scratch/$arm.go.sum" go.sum
    sha256sum -c "$evidence/$arm-module-files.sha256"
    cp "$source/loopback_bench_integration_test.go" internal/app/loopback_bench_integration_test.go
    GOPROXY=off go test -mod=readonly -tags=integration -trimpath -buildvcs=false -c -o "$scratch/$arm.test" ./internal/app
    "$scratch/$arm.test" -test.run='^TestValidateNumericLoopbackResult$' -test.count=1 -test.v
    sha256sum -c "$evidence/$arm-module-files.sha256"
  ) > "$evidence/$arm-build.log" 2>&1
done
cmp "$evidence/main-module-files.sha256" "$evidence/candidate-module-files.sha256"
python3 "$source/paired_allocations.py" --approved-runner "$scratch/main.test" "$scratch/candidate.test" "$evidence/batch"
cat "$evidence/batch/summary.json"
