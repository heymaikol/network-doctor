#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ "${1:-}" == isolated ]]; then
  root=$2
  test "$(id -u)" -ne 0
  test "$(id -u)" = "$EXPECTED_UID"
  test "$(readlink /proc/self/ns/net)" != "$HOST_NS"
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
  python3 -I -B - <<'PY'
import json, subprocess
def ip(*args):
    return json.loads(subprocess.check_output(['ip','-j',*args], timeout=3))
links=ip('link','show')
assert len(links)==1 and links[0]['ifname']=='lo' and 'UP' not in links[0]['flags'], links
for family in ('-4','-6'):
    assert ip(family,'route','show','table','all')==[], family
PY
  test "$(go env GOVERSION)" = go1.27.5
  for arm in A B; do
    ( cd "$root/$arm"; timeout --kill-after=5s 145s go test -p=1 -c -trimpath -o "$root/$arm.test" ./internal/ui )
  done
  python3 -I -B - "$root" <<'PY'
import hashlib, json, pathlib, sys
r=pathlib.Path(sys.argv[1])
h=lambda s:hashlib.file_digest((r/s).open('rb'),'sha256').hexdigest()
p={'baseline_commit':'fda91f29267f5e3cf0ad7091efd5d5d2a35be444',
   'candidate_watch_blob':'a7e0b1dc8b5c45709ef5721860111075389f3db1',
   'stock_sha256':h('A.test'),'candidate_sha256':h('B.test')}
assert p['stock_sha256']!=p['candidate_sha256']
with (r/'pin.json').open('x') as f: json.dump(p,f,sort_keys=True)
(r/'pin.json').chmod(0o400)
PY
  timeout --kill-after=5s 65s python3 -I -B "$root/bin/b10-capture.py" "$root/A.test" "$root/B.test" "$root/capture" "$root/pin.json"
  timeout --kill-after=5s 30s node "$root/bin/b10-replay.js" "$root/xterm-headless.js" "$root/capture" "$root/proof.json" "$root/pin.json"
  test -f "$root/proof.json"
  exit 0
fi

[[ "$QA_SHA" =~ ^[0-9a-f]{40}$ ]]
test "$(git rev-parse HEAD)" = "$QA_SHA"
test "$GITHUB_EVENT_NAME" = workflow_dispatch
test "$GITHUB_REPOSITORY" = heymaikol/network-doctor
test "$GITHUB_REF" = refs/heads/qa/b10-pty-fda91f29
A=fda91f29267f5e3cf0ad7091efd5d5d2a35be444
B=5ceb60080af8b1ec5a18f1c551430728cf005c24
url=https://github.com/heymaikol/network-doctor.git
git -c credential.helper= fetch --no-tags --depth=1 "$url" "$A" "$B"
test "$(git rev-parse "$A^{commit}")" = "$A"
test "$(git rev-parse "$B^{commit}")" = "$B"
root=$(mktemp -d "$RUNNER_TEMP/b10-s00.XXXXXXXX")
mkdir -- "$root/"{A,B,bin,home,modcache,gocache,tmp}
for arm in A B; do git archive "$A" | tar -xf - -C "$root/$arm"; done
while read -r file left right; do
  test "$(git rev-parse "$A:$file")" = "$left"
  test "$(git rev-parse "$B:$file")" = "$right"
  test "$(git hash-object "$root/A/$file")" = "$left"
  git cat-file blob "$B:$file" >"$root/B/$file"
  test "$(git hash-object "$root/B/$file")" = "$right"
done <<'PINS'
internal/ui/view.go 479367b561834ba4f2a56478be6728b4ba1b3997 7609efe31f15dd8846ab77723e6fea6aa3f9f26b
internal/ui/watch_switchboard.go ac37cad31f1ad1953237116ec19c0ebc07f238c2 a7e0b1dc8b5c45709ef5721860111075389f3db1
internal/ui/watch_switchboard_test.go 9b12931e7c7ed6686633680dca9487147c75b265 f6af405fdd8ff81fba741f670edcd735c90c3425
PINS
test "$(git hash-object "$root/A/go.mod")" = 299433d8d575b2d296062b795691fc423965b8cc
test "$(git hash-object "$root/A/go.sum")" = d824ba2a9426da73732089de4198a38f92a572f8
sed -n '1,4p' /etc/os-release >"$root/os.txt"
node --version >"$root/node.txt"
test "$(GOTOOLCHAIN=local go env GOVERSION)" = go1.27.5
curl --disable --fail --silent --show-error --proto '=https' --max-time 30 --max-filesize 477641 \
    -o "$root/xterm.tgz" 'https://registry.npmjs.org/@xterm/headless/-/headless-6.0.0.tgz'
printf '%s  %s\n' 07e4970b1674e7ef6cbd57c8c17746eaadcd41aa7df5b33695fd649e6ec4d78a "$root/xterm.tgz" | sha256sum -c
tar -xOzf "$root/xterm.tgz" package/lib-headless/xterm-headless.js >"$root/xterm-headless.js"
printf '%s  %s\n' 17a90b650cf6b77cce2b98c4063884d43545e4ce177a54b76ccfc906f1aacaed "$root/xterm-headless.js" | sha256sum -c
(cd "$here"; sha256sum -c inputs.sha256)
python3 -I -B "$here/adapt.py" "$here" "$root/bin"
(cd "$root/bin"; sha256sum -c "$here/derivatives.sha256")
for arm in A B; do
  test ! -e "$root/$arm/internal/ui/nd_private_b10_pilot_test.go"
  cp -- "$root/bin/b10-wrapper.go" "$root/$arm/internal/ui/nd_private_b10_pilot_test.go"
done
(
  cd "$root/A"
  env -i PATH="$PATH" HOME="$root/home" TMPDIR="$root/tmp" GOTOOLCHAIN=local GOWORK=off \
    GOMODCACHE="$root/modcache" GOCACHE="$root/gocache" GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    timeout --kill-after=5s 95s go mod download
)
test "$(git hash-object "$root/A/go.mod")" = 299433d8d575b2d296062b795691fc423965b8cc
test "$(git hash-object "$root/A/go.sum")" = d824ba2a9426da73732089de4198a38f92a572f8
hostns=$(readlink /proc/self/ns/net)
sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --clear-groups --no-new-privs -- \
  env -i PATH="$PATH" HOME="$root/home" TMPDIR="$root/tmp" LANG=C.UTF-8 \
    HOST_NS="$hostns" EXPECTED_UID="$(id -u)" GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off \
    GOFLAGS=-mod=readonly GOMODCACHE="$root/modcache" GOCACHE="$root/gocache" CGO_ENABLED=0 GOMAXPROCS=2 \
    timeout --signal=TERM --kill-after=5s 420s bash --noprofile --norc "$here/run.sh" isolated "$root"
python3 -I -B "$here/log_receipt.py" "$root" "$QA_SHA"
