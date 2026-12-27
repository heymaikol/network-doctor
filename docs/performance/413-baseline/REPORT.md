# Issue #413 performance baseline report

Status: publication report. The evidence is the published bundle identified in section 0. This PR adds a prose-only Corrections section to `docs/performance/watch-one-hour.md` and corrects three of its sentences (commit `e4919f65`). No historical measurement was changed.
Scope: Watch hour (slots 1A, 1B, 1C-clean, 1D; original 1C reported as an operator deviation), PMTU (2A), route and netlink
(2B, section 20), headless and profile orchestration (2C, section 21), TUI redraw (2D, synthetic Ascii render only, section 22).
Slot 3A: analysis-only recovery v2.2 accepted for publication; the collector pairing remains FAILED (sections 13 and 24). No speedup is claimed anywhere in this report.

## 0. Publication identity and status

- Published bundle: the amended bundle, root SHA256SUMS sha256 `9a721479429098da0908906714275563291a24041aa3f39924791855c025e747`. It holds 3,746 files: 3,745 checksum entries in `SHA256SUMS`, plus the root `SHA256SUMS` file. It has 488 directories, including the top-level directory. `sha256sum -c` gives 3,745 OK and 0 failures on a fresh extraction. It keeps every entry of the integrated final bundle (root `4bfc0e5d...`), adds `analysis-artifacts/` (11 files) and `CONDUCTOR-DECISIONS.md`, and changes seven existing documents: `BLOCKERS.md`, `README.md`, `NORMALIZATION-REPORT.md`, `NORMALIZED-COPIES.tsv`, `ORIGINAL-INVENTORY.tsv`, `RESIDUAL-EXCEPTIONS.tsv` and `derived/baseline/README.md`.
- Distribution archive: [`evidence.tar.gz`](evidence.tar.gz), 14,959,899 bytes, sha256 `1279976090bdc39c881b3e03b35f13ac041da9c0286ed1820db7b3f541bb3ddd`. It has 4,234 members (3,746 files and 488 directories) under the top-level directory `bundle-amended-20261202T225527Z/`. The archive builder (`tools/build_archive.py`, sha256 `1dc9a1a6e340d5a190ca3a21041f9883303b3ece5accd565b94054d00897be0e`) reports that two builds are byte-identical. This archive replaces the integrated final archive (14,946,615 bytes, sha256 `2b668a90fba8a8089ef5877297e5e606f8d1a47d5e0988f10cff8c16f2736cd9`), which is superseded for this publication.
- Binary profiles: 499 normalized profiles, 13,032,605 bytes, in `binary-profiles/normalized/` (section 25).
- Acceptance, from the conductor's decision record (`CONDUCTOR-DECISIONS.md`, in the bundle): recovery v2.2 was accepted for publication as analysis only. Agent I returned ACCEPT (item 1), a separate H acceptance was not required (item 2), and A executed the recovery successfully (item 3). The original operator exit 1 and the FAILED collector pairing remain permanent evidence (item 4). The conductor accepted the normalized profiles after H's review (items 5 to 7; section 25.6). E accepted the integrated final publication bundle, root `4bfc0e5d...` (item 8). The conductor directed this publication to use the amended bundle and its archive. Neither the decision record nor the bundle records an E or conductor acceptance of the amended bundle itself.
- Superseded, and not published: the integrated final bundle and its archive, the bundle successors, and the earlier `bundle-final-20261202T090455Z` (root `154602d0...`). Section 14.4 compares `provenance.tsv` with successor 2 for one check, labelled as such.
- Checks run on the published archive, in a fresh extraction with a clean environment and an empty HOME: the archive sha256 and size matched; the root hash matched; `sha256sum -c` gave 3,745 OK; `tools/verify_bundle.py` gave RESULT PASS (26 PASS lines); `tools/residual_scan.py` reported 29 residual files, all categorized, with 0 problems; `tools/verify_profiles.py binary-profiles` gave RESULT PASS for 499 profiles. In a whole-bundle scratch copy, the derivation gave 60 1A and 60 1B runs, six outputs matched `SHA256SUMS.original`, and `provenance.tsv` failed as documented. The unit tests gave 61 OK with a disposable HOME (section 14.4).
- No speedup is claimed anywhere in this report. The original Slot 3A operator exit 1 and the FAILED collector pairing are preserved (section 24.1). The correction register is section 12.
- Verification commands and the derivation reproduction procedure are in [README.md](README.md). Run them in a copy, never in place in the extracted bundle.
- Lane letters (A to I) name the workstreams that produced the evidence. They identify no people and carry no authority.

## 1. Source and binary provenance

| Item | Value | Evidence |
|---|---|---|
| Candidate source (frozen) | `82ec792edc46cad45fae2112749a7ac785a6d4fa` (82ec792e), clean tree | 1A/1B/1C/1C-clean env records; 2A manifest `git_sha`, `git_dirty = False`; a clean-tree record kept in the private evidence (clean, 0 changes) |
| Original base | `a50f49378d1351c52948ec5d62237d96aa0ce951`, which was `origin/main` at measurement time. Ancestor of the measured candidate; 30 measurement-tooling commits between them | `git merge-base --is-ancestor`, `git rev-list --count` |
| Integration merge | `2c364669` merges upstream `f9a3a94a31d4880d7d15e284a53106fa5827d57d` (`origin/main` at integration) into the measured candidate. Parents `82ec792e` and `f9a3a94a`. The measured source is unchanged by the merge | `git rev-list --parents -n1 2c364669` |
| Upstream changes since the original base | Four commits: `f5919875` (logo added to the website and README), `7a9e6109` (social preview image), `1c0dfb21` (Codecov coverage upload and badges), `f9a3a94a` (unique search descriptions for documentation pages). They change 10 files: `README.md`, `.github/workflows/ci.yml`, `cmd/docsite/main_test.go`, `assets/social-preview.png`, and the `site/` assets, configuration and layout. None overlaps the 17 files the measured candidate changes | `git log --oneline a50f4937..f9a3a94a`; `git diff --name-only a50f4937 f9a3a94a` |
| Publication and test-tooling commits | `e4919f65` (prose-only historical correction), `c407b0e9` (evidence archive), and the commit that adds `README.md`, `REPORT.md` and `SHA256SUMS`. Test-only lint corrections after publication: `c0b13994`, `8540bd58`, `1010215c`, `f596849a`. These change test code only. The measurements were taken from `82ec792e` before them and are unchanged | `git log --oneline 2c364669..HEAD` |
| Intermediate candidates in the validation logs | `da255418ae19634bd0c40aa682ddc02fbec27207` and `45dee3ef`. Both are ancestors of 82ec792e and descendants of the base | `git merge-base --is-ancestor` |
| Binary | `build/diag.test`, sha256 `5cf1ce9b956c765676806ac6e4f23939faf94d16eebf08e40acf797abade3ef4` | `build/build-record.txt`; re-hashed before every 1D process; matches all manifests |
| Build command | `CGO_ENABLED=0 go test -c -tags integration -o build/diag.test ./internal/diagnostic` | `build/build-record.txt` |
| Toolchain | go1.27.4 linux/amd64 (`-tags=integration`, `CGO_ENABLED=0`, `GOAMD64=v1`) | `build/go-version-m.txt`; manifests |
| Change surface, base to candidate | 17 files: 15 `_test.go` files and 2 docs files. No production (non-test) code changed | `git diff --name-only a50f4937 82ec792e` |
| Note | The 1A report header shows `CGO_ENABLED: 1`. That is the collecting shell's default. The binary was built with `CGO_ENABLED=0`. | 1A report |
| Slot 2B source and binaries | Same frozen source. Operator `plans/operator-route-2B-v2_1.sh`, sha256 `b10fa843cbe99b8a525cbcad344982c919085515dc464dc70d0ed911f1372670`. Binaries: `build/diag.test` (sha256 `5cf1ce9b956c765676806ac6e4f23939faf94d16eebf08e40acf797abade3ef4`; parse-only and host-loopback arms) and `build-netns/diag-netns.test` (sha256 `8cd15f95ad71fe34df53a0304216113638cf081f386a5f6d9840b5fe2bc6d5f2`; `-tags=netns_integration`; namespace arms) | 2B `provenance.txt`; REPORT headers; file hashes recomputed in section 11.3 |
| Slot 2C source and binaries | Same frozen source. Operator `2C/controls-v4/operator-v4.1.sh`, sha256 `77fafbfb9353a9f28009fc2b07c7947ce53d5f36369798120ccdc50bf4c3bb44`; collector `controls-v4/bench_evidence.py` (sha256 `b4752a2b...`, the pinned collector). Binaries: `build-2C/app.test` (sha256 `42c29b84232d918a9e546a78e0370f80dc9017b174c6c70413e578f4f98d8f88`; fake one-shot and orchestration arms), `build-2C/diag.test` (sha256 `9272070d4dad23204901bae3ebb754df32ff48bd85499526e6bc324736dd1545`; pass components), `build-2C/app-integ.test` (sha256 `4e61d31a819b4d8306f47586e86a2db0b4f375d3fa3e38cac2676cef1df7b117`; loopback arms, `-tags=integration`) | 2C `provenance.txt`; REPORT headers; file hashes recomputed in section 11.3 |
| Slot 2D source and binary | Same frozen source. Operator `2D/operator/v2_1/operator-2d-v2_1.sh`, sha256 `f5d01e4f8adc09c8b3f56df599e341901777e1ad62fc41261791e84d52033822`; tools `slot2d-tools-v2_1.py`, sha256 `6f6efc8657b35f9f277ecbc9606e5017c217542c4ce7f419ed4f5b1433d946a0`. Binary `build-2D/ui.test`, sha256 `f48f85844e2e323e7ca6772af1e6f17e1c1e0623ef1ff285d7dc67984e4a0369` (the TUI binary, not the Watch binary). The complete hash is checked against `build-2D/build-record.txt`, `2D/pins/v2-PINS.txt` and the official `env.txt` | 2D `pins/v2-PINS.txt`; official `env.txt`; `build-2D/build-record.txt` |
| Slot 2D execution record | Official directory `2D/official/20261202T051920Z` produced by operator v2.1 (`operator_sha256` f5d01e4f...), with pins written before the pilot. Root SHA-256 `5a0ec24fbcfaba12097bac7af1d7d772548dc839d9aae795eb0cbc8f8e358052`, matching the retained root line. The executor is named by the conductor as A; the official environment record does not name the executor | official `env.txt`, `pins/v2-PINS.txt`, `ROOT_SHA256SUMS.retained.txt` |
| Evidence inventories (verified in section 11.3) | 2B `runs/slot2B/SHA256SUMS`, sha256 `5d2d6bf026a54d270b7aaed108a6ef256fb96c1af3bed21a5adc303f8a1a1150` (634 entries). 2C `2C/runs-v4/20261202T044354Z/SHA256SUMS`, sha256 `e6ecf9ad1784f18da878dc4b4c69dcc26e36298045d69865be7414575ad42edc` (806 entries). 2D official `SHA256SUMS`, sha256 `5a0ec24fbcfaba12097bac7af1d7d772548dc839d9aae795eb0cbc8f8e358052` (sidecar and retained root line agree; root SHA-256 confirmed by the conductor and recomputed here) | recomputed for this document |

## 1A. Collector versions, corrections and trust model

The table names each collector version with its hash and its use. The versions are not interchangeable.

| version | where it is | complete SHA-256 | use |
|---|---|---|---|
| Historical measured collector | `git show 82ec792e:docs/performance/bench_evidence.py` | `b4752a2ba0247f8f54623f04465658899b7f15b236dec1088d3a5a83861b90bc` | Identity of every measurement in this report. The manifests and provenance records name this hash. |
| Archived reproduction collector | `tools/bench_evidence.py`, `derived/baseline/bench_evidence.py` and `tooling/2C-controls-v4/bench_evidence.py` inside `evidence.tar.gz` | `b4752a2ba0247f8f54623f04465658899b7f15b236dec1088d3a5a83861b90bc` | Reproduction tooling inside the archive. Byte-identical to the historical collector and unchanged. It predates every correction below. |
| Previously hardened collector | `docs/performance/bench_evidence.py` at `0eecaedd` | `2c1c4a3b14c39770a2c077474b57dfbb79d5992b7509b736b94cb565ea2eccf7` | Contains the evidence-containment and strace corrections. |
| Maintained collector before the mandatory plan digest | `docs/performance/bench_evidence.py` at `50971fd6` and at `ee696160` (unchanged between them) | `22f13b3298ec72da33186c1362b52f9a2eb43a9628d558f2b95e1db6e0b6a73e` | Output directory, plan reader and descriptor corrections. The plan digest is optional in this version, and evidence roots, links and executables are not validated. |
| Maintained collector with the mandatory plan digest | `docs/performance/bench_evidence.py` at `8a159c1c` | `dc8184fa3ad61ce29bcb633a1e8fd372e5a0b66670f32a43d69372847dccccf3` | The plan digest is mandatory, and the evidence root is checked by ancestor ownership. Links are still followed from unchecked directories, and executables are not validated. |
| Latest maintained collector | `docs/performance/bench_evidence.py` at `d47f02aa`, on the PR #522 branch | `24fd2da668ad5e01959dd2dcace210e46d15e953040f4aa7a033f2468cc191d1` | Current source, with all corrections below: every path is resolved through validated descriptors, and every executable the collector runs is validated. Prefer it for inspecting unfamiliar evidence. |

The corrections changed no measured value and no production Go code. The measurements in this report were taken with the historical collector, before any correction.

Historical compatibility. The archived reproduction collectors are unchanged. The latest maintained collector regenerates the nine archived reports byte for byte from a fresh extraction of the archive (9 of 9, exit 0, at `c5440908`).

Correction 1: descriptor-relative evidence containment. A collected directory's recorded raw, stderr and trace paths, and its `manifest.json` and `runs.jsonl`, are untrusted input. The historical reader opened them by joining the directory with the recorded name, so an absolute or `../` name could read a file outside the directory, and a FIFO or device could block the reader. The reader now opens each path component relative to its parent directory with `O_NOFOLLOW`, opens the final file non-blocking, and requires a regular file by `fstat`. The hash and the parse use the same bytes. Symlinks below the evidence root are refused.

Correction 2: strace command injection. An strace output name that begins with `|` or `!` is a command to run. The historical collector passed the operator's output directory as that name, so a relative output such as `|command` ran through a shell. The collector now resolves strace once to an absolute path, uses a descriptor-based trace output, and places `--` before the plan's argument list.

Correction 3: hardening from independent review. These corrections are in the latest maintained collector. They address defects found in review, beyond the scanner findings.
- Output directory validation. The location is checked through held descriptors from `/` down. Every existing ancestor must be a directory owned by root or by the operator, and writable neither by its group nor by others. Missing components are created only after that check, with mode 0700, and each is checked after creation. A refused location leaves nothing behind. The historical rule refused only three literal temporary directories. The current rule is this ownership and mode property, so a location under any group-writable or foreign-owned directory is also refused. Locations under private directories such as `~/.cache` are unaffected.
- Persistent descriptors. The output directory and the raw directory are held by descriptor for the whole collection, and the evidence root for the whole load. Each run checks that the held directory is still the one at the output path.
- Exclusive private evidence files. Raw, stderr and trace files are created exclusively, without following links, with mode 0600, relative to the held raw directory and by single-component name. The manifest rewrite opens the existing file without truncation, and it refuses anything that is not a regular file owned by the operator.
- Plan reading. A plan is read through one descriptor and must be a regular file, so a FIFO, device or directory is refused. A link at the plan path is followed, because the operator selected it. The bytes that are hashed are the bytes that are parsed.
- Plan authorization. `collect` requires `--plan-sha256`, the SHA-256 of the plan the operator reviewed. A missing digest, or bytes that do not hash to it, is refused before anything is parsed, created or run. The digest shows that the bytes are the ones reviewed. It does not show that the commands in them are safe, and the binary a plan names is not covered by it.
- Evidence root trust. An evidence directory is opened only where its location passes the ownership and write checks an output location passes. These are metadata checks, and they do not authenticate the evidence.
- Trusted path resolution. The output location, output creation and the evidence root are all resolved through descriptors from `/`. Each directory is validated before a link in it is followed, so a link in a group-writable or world-writable directory cannot choose the location. `..` follows the filesystem, not the spelling. A walk follows at most 40 links and 4096 components. Relative and absolute symlinks are resolved by the walk itself, and each directory is validated before its entries are followed.
- Executable validation. The measured binary, a direct arm's program, a wrapper, strace and the git and go probes are validated through descriptors: a regular file that root or the operator owns, writable by neither its group nor others, and executable by the operator. A bare name is searched in PATH; if the first match fails validation the run is refused, not given to a later entry. A wrapped arm records its wrapper by the validated path, so the recorded argv[0] of a wrapper changes from a bare name to that path. Validation and execution are separate operations. Validation returns the validated spelling, and the run executes that spelling afterwards, so a replacement between the two is not prevented.
- Descriptor-based strace output. The trace file is created exclusively in the raw directory. Its descriptor is passed to strace, which writes to `/proc/self/fd/N`, a name that does not resolve through any path. `--` ends strace's options.
- Descriptor inheritance under `--strace`. The measured program is a child of strace and so inherits the trace file's descriptor as an extra open file. Its argument vector and environment are unchanged, but the process's descriptor state differs from the historical instrumented measurements. Syscall counts from `--strace` runs are therefore not a zero-overhead measurement, and this report makes no claim of zero overhead or exact comparability across arbitrary workloads. Latency runs pass no descriptor.
- Fail-closed platform requirements. Each entry point that touches the filesystem first checks for the descriptor operations `O_DIRECTORY`, `O_NOFOLLOW`, `O_NONBLOCK` and `dir_fd` support, and refuses by name when one is missing. There is no path-based fallback.
- Tested support. Linux is the only tested platform.

Trust model and limits.
- The operator selects the output directory, the evidence root and the execution plan. Output and evidence locations are checked by metadata only, and a plan runs only if its bytes hash to the digest the operator supplied. Recorded evidence paths are untrusted.
- Root and processes running under the operator's own user id are outside the protection boundary. The ownership and permission checks are metadata checks of the operator's account.
- Plan execution is not sandboxed. A plan is an executable specification, and running it runs its contents with the operator's privileges.
- A reviewed plan is still a program: the digest does not limit what its commands do.
- The plan digest authenticates the selected plan bytes, not executable bytes.
- Executable metadata checks strengthen protection against other unprivileged local users. They do not stop root or a process under the operator's user id from replacing an executable, a directory or the plan.
- Interpreters, shared libraries, environment dependencies and whatever a wrapper runs after it starts are not verified. No complete execution integrity is claimed.
- Directory permissions do not establish filesystem durability. Keep evidence where it is backed up.
- Symlinks below the evidence root are refused. A symlinked root that the operator chose is accepted.
- Regular files are read whole into memory. The collector sets no file-size limit.
- Hard links and mount boundaries that exist before collection are not prohibited.
- Concurrent mutation of several files during collection or loading is outside the integrity guarantee. The recorded hashes detect accidental change and mismatched collections. They do not protect against a party that can rewrite both the data and its records.
- Executable replacement between hashing and execution is not prevented.
- Unsupported descriptor operations fail closed. Linux is the tested platform.
- The collector is not a general-purpose sandbox for hostile filesystems.

Warnings.
- The archived collectors predate every correction above. Use the historical reproduction tooling only with trusted, verified evidence.
- For inspecting unfamiliar evidence, use the latest maintained collector.
- The test suite creates scratch evidence under TMPDIR. Run it with TMPDIR set to a private directory owned by the operator, outside the system temporary directories.
- Before these corrections, SonarCloud reported 11 vulnerabilities on pull request #522. Its conductor record classifies seven as genuine, corrected at source, and four as false positives. SonarCloud findings are tracked in the pull request, not in this report. This report does not claim that SonarCloud has accepted any correction.

## 2. Environment and toolchain

| Item | Value | Source |
|---|---|---|
| OS, kernel | Fedora Linux 45 (Workstation), 7.3.4-300.fc45.x86_64 | env records |
| CPU | 13th Gen Intel Core i5-13400, 16 logical CPUs (P 0-11, E 12-15) | env records |
| Memory | 31.0 GiB | 1A env |
| Governor, turbo | `intel_pstate`, `powersave`, `no_turbo = 0` (not pinned; no sudo) | env records |
| GOMAXPROCS | unset (default) | env records |
| Affinity, strace, pprof, race in timed runs | none | env records |
| Load at slot start (1-minute) | 1A 1.55, 1B 1.24, 1C 1.35, 1C-clean 1.04, 1D 1.43 | env records |
| Uncontrolled activity | 1A env records desktop user applications observed during the run (names withheld in the packaged bundle). `procs_running` at run start ranged 1 to 9 in 1A | 1A env, 1A report |
| Slot 2A env | Same host facts in the 2A manifest. No separate `env-before.txt` exists for 2A | 2A manifest `env` |
| Slots 2B, 2C, 2D host | Same host as the 1-series and 2A: Fedora Linux 45, kernel 7.3.4-300.fc45.x86_64, i5-13400, 16 logical CPUs, `intel_pstate` with powersave governor, `no_turbo = 0`. 1-minute load at start: 2B 1.31, 2C 1.19, 2D 1.84 | 2B and 2C `provenance.txt`; 2D `host-before.txt` |
| 2D pinned environment | `env -i` with `PATH=/usr/local/go/bin:/usr/bin:/bin`, `HOME`, `LANG=C.UTF-8`, `NO_COLOR=1`, `TERM=dumb`. Every pilot and official process, and the pin-stage listing, ran under it | 2D `pins/v2-PINS.txt`; `env.txt` |
| Slots 2B, 2C, 2D build flags | Reports show `CGO_ENABLED: 1` for the collecting shell. The binaries record `CGO_ENABLED=0`, `GOAMD64=v1` and go1.27.4 (the same convention as 1A) | REPORT headers |
| Tracing during timed runs | No tracing wrapper recorded. The provenance files of 2B, 2C and 2D list no tracing wrapper. The 2C syscall audit is a separate run of the same binaries (section 15.2) | provenance files; 2C `audit.json` |

Historical comparison host: the historical report used the same CPU model, but Fedora 44, kernel 7.2.9, go1.27.0, commit a0af7ee,
and load 1.7 to 2.4. OS, kernel, toolchain and load are not controlled across that comparison (section 9).

## 3. Workloads and iteration counts

| Slot | Benchmark and arms | Iteration setting | Reps | Processes | Mode |
|---|---|---|---|---|---|
| 1A | `BenchmarkRealWatchPasses`, six arms: stable and events x incremental, forced, fresh | `-test.benchtime=720x`, b.N=720 (721 passes) | 10 | 60 | clean latency, benchmem |
| 1B | Same benchmark and arms | `720x` | 10 | 60 | instrumented per-pass timing (`NETDOC_WATCH_PASS_TIMES=1`) |
| 1C-clean | `BenchmarkRealWatchInvalidate`, arms control, invalidate | `20x` (one op = 20-pass window: pass 0 plus 19 scheduled) | 10 | 20 | clean repeat (primary) |
| 1C (original) | Same | `20x` | 10 | 20 | operator-reported deviation; superseded (section 8) |
| 1D | Same Watch benchmark, six arms | `720x` | cpu 10; alloc 3 | 78 (cpu 60, alloc 18) | profiling only; not timing |
| 2A | `BenchmarkPMTUPayload/plain` and `/tls` | `100000x` (byte construction, no sockets) | 10 | 20 | clean latency |
| 2A | `BenchmarkPMTUProbeLoopback` | `721x` (one pass per op) | 10 | 10 | clean latency |
| 2A audits | strace of the same binary, three arms (loopback, payload-plain, payload-tls) | one run each | 1 | 3 | syscall tracing, separate from timing; whole-process, not per pass |
| 2B parse-only | `BenchmarkRouteMockedDumpParse` (tiers small 10, representative 100, stress 1000 IPv6 routes per dump) and `BenchmarkRouteMockedLookupParse` | `20000x` per arm | 10 | 40 | clean latency, benchmem; no socket, no kernel call |
| 2B host-loopback | `BenchmarkRouteLookupsOneEgress`: `uncached` and `per-pass`, 16 loopback lookups per op | `500x` | 10 | 20 | clean latency, benchmem; host kernel netlink, read only |
| 2B namespace | `BenchmarkRouteNetnsLookup` (four arms per tier), `BenchmarkRouteNetnsPass` (one per tier), `BenchmarkRouteNetnsDefaults` (ipv4 and ipv6 per tier); three tiers, 21 arms | `500x` (Pass), `1000x` (Defaults ipv4), `2000x` (Lookup and Defaults ipv6) | 10 | 210 | clean latency, benchmem; kernel netlink inside `unshare -Urn`; nothing dialed |
| 2C app-fake | `BenchmarkHeadlessOneShot` (two sizes, json and save), `BenchmarkHeadlessStages` (six stages), `BenchmarkProfileOrchestration` (built-in ssh, web, github; synthetic 1, 4, 8 components; json and text); 22 arms | `2000x` (one-shot and orchestration), `10000x` (stages) | 10 | 220 | fake probe bodies, no network; clean latency |
| 2C loopback | `BenchmarkHeadlessOneShotLoopback` (two sizes), `BenchmarkProfileOrchestrationLoopback` (1, 4, 8 components); 5 arms | `300x` | 10 | 50 | real sockets on 127.0.0.1 only; `--no-reference-egress` |
| 2C diag | `BenchmarkProfilePassComponents` (1, 4, 8 components, shared false and true); 6 arms | `2000x` | 10 | 60 | fake probe bodies; graph build and scheduler only |
| 2C audit | `strace -f -e trace=network,execve` on the same binaries; 38 traces: 28 one-run arms (n = 1) and 10 loopback traces (n = 2 and n = 5) | one run per trace | 1 | 38 | syscall tracing, separate from timing; whole-process |
| 2D official | `BenchmarkRender*`, nine arms (View-only, Update plus View, stale-analysis recomputation); Ascii profile | planned N 248 to 7778 per arm, derived from one pilot per arm to a 2 s target (section 22) | 10 | 90 | synthetic redraw cost, Ascii only |
| 2D pilot | The same nine arms, one 1 s process per arm | `-test.benchtime=1s` | 1 | 9 | calibration only; not reported as a result |

Data provenance for 1B: the 1B report file (`runs/slot1B/report.md`) is empty (0 bytes). All 1B figures come from the derived
tables (`baseline-evidence/outputs/`, checksums verified) and from the raw passtiming records (`runs/slot1B/passtiming/raw/`,
120 of 120 files verified against `expected-checksums.txt` from the `passtiming` base).

Denominators used in this report:
- Watch ns/op: the loop covers 721 passes and is divided by 720, so the numerator includes the initial pass.
  This is "ms per scheduled pass (721-pass loop / 720)". Per-hour metrics cover 721 passes.
- 1B per-pass values: 721 passes per run, each timed with a monotonic clock around advance plus pass.
- PMTU loopback: b.N=721 with one pass per op, so ns/op is per pass.
- 1C: per 20-pass op. Per-pass values are that figure divided by 20.
- 2B parse-only: one op is one parse of one IPv6 dump of the tier. Per-route values (ns/op divided by 10, 100 or 1000 routes) are descriptive and include the fixed per-dump cost.
- 2B host-loopback: one op is 16 lookups (`maxAttempts`, `checks.go:320`). `uncached` makes 16 independent kernel lookups; `per-pass` builds one per-pass lookup set and makes 16 lookups through it. Per-lookup values are ns/op divided by 16.
- 2B namespace: `Lookup` one op is one uncached route lookup. `Pass` one op is one pass: eight bound IPv4 and eight bound IPv6 lookups on a fresh per-pass set, then the IPv4 and IPv6 default inventories. `Defaults` one op is one default inventory.
- 2C app-fake and loopback: one op is one headless one-shot run or one profile orchestration run. Neither is a DNS query or a per-probe time.
- 2C diag: one op is one profile pass. `executions/pass` and `nodes/pass` are counter values per pass. Per-execution values (ns/op divided by executions/pass) are derived, not measured.
- 2D: one op is one `View()` call (View-only and stale-analysis arms), or one `Update` (down or up) plus `View()` (ChecksCursor). NetworkMap per-host values (ns/op divided by 4, 24 or 254 hosts) are descriptive; the fixed render cost is included.
- Process figures (wall, CPU user plus sys, peak RSS) for 2B, 2C and 2D are per process, setup included. They are not per op.

## 4. Population labels (p50/p95)

- **1A, across processes.** Each value is one process's mean over its 720 ops. p50 and p95 are across the 10 process means
  (p95 inclusive). They are not per-pass percentiles.
- **1B, within run.** Per run, p50 and p95 over that run's 721 pass durations (ms per pass). Between runs, the median, min,
  max and CV across the 10 run values. Two layers, labelled that way.
- **2A PMTU loopback, within run.** Per process, p50-ns and p95-ns over its 721 pass durations. Across processes, the median,
  p95, min, max and CV of those 10 process values. The benchmark does not retain pass durations, so no pooled pass
  percentile exists.
- **2A PMTU payload, across processes.** Median, p95, min, max and CV of 10 process means.
- **1C, across processes.** Per-process mean per 20-pass op. Across 10 processes.
- **2B, across processes.** Per arm: p50, p95, min, max and CV across the 10 process values, in the benchmark's own units (p95 inclusive).
- **2C, across processes.** As for 2B.
- **2D, across processes.** As for 2B. `procs_running` at process start is a count distribution (value 1 means only the collector's own process was runnable). It gates nothing.

## 5. Results: Watch hour (1A clean latency, n=10 processes per arm)

Denominators for every Watch table. ns/op is the timed loop of 720 operations, which covers 721 passes (the initial pass plus 720 scheduled passes). ms per scheduled pass is ns/op divided by 1e6, with the initial pass in the numerator and 720 scheduled passes in the denominator (section 3). Per-hour values are totals over the same 721-pass window. Every 1A value in this section is generated from the verified 1A report (`runs/slot1A/report.md`, regenerated byte-identically with the pinned collector) and, for allocations, from the 60 raw result files (hashes verified). Min and max are across the 10 processes of each arm.

### 5.1 Time per scheduled pass (across processes, clean 1A)

p50, p95 and min, max are percentiles of the 10 independent process means of each arm. They are not within-run pass percentiles. Those are in section 5.5, which comes from the instrumented 1B runs, is summarized separately, and is not pooled with this table.

| arm | ms per scheduled pass, p50 (median of 10 process means) | p95 inclusive (across 10 process means) | min, max (across 10 process means) | CV % |
|---|---:|---:|---:|---:|
| stable/incremental | 2.403 | 2.782 | 2.096, 2.794 | 10.4 (investigate) |
| stable/forced | 3.535 | 4.691 | 2.234, 4.868 | 26.0 (investigate) |
| stable/fresh | 2.989 | 4.457 | 1.987, 4.759 | 28.1 (investigate) |
| events/incremental | 2.743 | 2.977 | 2.188, 2.999 | 9.9 |
| events/forced | 4.113 | 4.675 | 2.080, 4.740 | 24.8 (investigate) |
| events/fresh | 3.593 | 4.446 | 1.698, 4.570 | 23.4 (investigate) |

### 5.2 Per-hour metrics (p50 across processes, 721-pass window)

The benchmark's metric names end in "/hour", but each value is a total over the 721-pass window (section 3). It is not scaled to a 3600 s hour. This report keeps the label "721-pass hour" for that reason.

| arm | alloc count/hour (721-pass window) p50 [min, max] | alloc bytes/hour, MB (10^6 B) p50 [min, max] | dials/hour p50 [min, max] | full/hour p50 [min, max] | published/hour p50 [min, max] |
|---|---:|---:|---:|---:|---:|
| stable/incremental | 494110 [493575, 494752] | 108.4 [106.5, 109.8] | 1442 [1442, 1442] | 61 [61, 61] | 721 [721, 721] |
| stable/forced | 1434310 [1432460, 1438020] | 297.5 [294.1, 302.9] | 1442 [1442, 1442] | 721 [721, 721] | 721 [721, 721] |
| stable/fresh | 1282390 [1279540, 1285020] | 276.5 [270.1, 281.5] | 1442 [1442, 1442] | 721 [721, 721] | 721 [721, 721] |
| events/incremental | 496362 [496131, 496765] | 109.0 [108.2, 110.0] | 1440 [1440, 1440] | 65 [65, 65] | 721 [721, 721] |
| events/forced | 1432310 [1427180, 1433490] | 299.5 [291.3, 302.1] | 1439 [1439, 1439] | 721 [721, 721] | 721 [721, 721] |
| events/fresh | 1279520 [1277670, 1281430] | 276.9 [273.2, 280.9] | 1439 [1439, 1439] | 721 [721, 721] | 721 [721, 721] |

Other per-hour counts (p50, same processes): target TLS ClientHellos and HTTP requests are 61 (stable/incremental), 721 (forced and fresh), 62 (events/incremental) and 718 (events/forced and fresh). DNS stub calls are 721 to 722. Route stub calls are 2163 to 2166. These are stub counts, not DNS queries or kernel route lookups.

### 5.3 CPU and memory per process

Window CPU values are totals over the 721-pass window in seconds (the benchmark's cpu-user-ns/hour and cpu-sys-ns/hour divided by 1e9). Whole-process CPU and peak RSS are per process, setup included.

| arm | whole-process CPU user+sys, s p50 [min, max] | CV % | window CPU user, s per hour p50 [min, max] | window CPU sys, s per hour p50 [min, max] | peak RSS MiB p50 [min, max] |
|---|---:|---:|---:|---:|---:|
| stable/incremental | 1.615 [1.111, 2.320] | 25.8 (investigate) | 1.033 [0.736, 1.530] | 0.568 [0.358, 0.776] | 24.09 [23.95, 24.09] |
| stable/forced | 4.816 [2.982, 6.949] | 29.5 (investigate) | 3.595 [2.234, 5.198] | 1.201 [0.722, 1.732] | 24.09 [24.09, 24.09] |
| stable/fresh | 4.029 [2.387, 6.140] | 28.4 (investigate) | 2.966 [1.770, 4.564] | 1.045 [0.598, 1.554] | 24.09 [24.09, 24.09] |
| events/incremental | 2.019 [1.281, 2.390] | 18.2 (investigate) | 1.317 [0.807, 1.546] | 0.719 [0.455, 0.827] | 24.09 [24.09, 24.09] |
| events/forced | 5.627 [2.686, 6.497] | 26.2 (investigate) | 4.184 [1.973, 4.835] | 1.422 [0.696, 1.654] | 24.09 [24.09, 24.09] |
| events/fresh | 4.786 [1.973, 5.885] | 25.5 (investigate) | 3.502 [1.426, 4.341] | 1.264 [0.530, 1.523] | 24.09 [24.09, 24.09] |

Peak RSS is the maximum resident set of the process (wait4 `ru_maxrss`). It is not allocated memory. RSS CV is 0.2% or less. The window values are per-process medians reported separately; their sums are not medians.

### 5.4 Allocations per pass, all six arms

Denominators, stated explicitly:
- **allocs/op (benchmem), normalized by N = 720.** The allocation count of the timed window divided by the benchmark's b.N, which is 720.
- **allocs/hour, the 721-pass window total.** The allocation count of the same timed window, not divided by N. The loop runs `i = 0..b.N`, so it covers 721 passes.
- **allocs per pass = allocs/hour divided by 721**, the number of passes actually in the window. It is computed per process and then summarized across the 10 processes.
- Note on rounding: the benchmark output rounds allocs/op to whole allocations, so allocs/op times 720 does not exactly reconstruct the 721-pass window total. The per-pass figure is therefore computed from the measured allocs/hour divided by 721, not from allocs/op. The check that allocs/op times 720 agrees with allocs/hour (median ratio 1.000 in every arm) shows only that the two describe the same window, within rounding.

The values come from the 1A raw result lines (60 files, hashes verified) and agree with the 1A report. They are clean, uninstrumented allocations. The 1B and 1D allocation counts are instrumented and are not used here.

| arm | allocs/op, benchmem (N = 720) p50 [min, max] | allocs/hour (721-pass window total) p50 [min, max] | allocs per pass = allocs/hour / 721, p50 [min, max] |
|---|---:|---:|---:|
| stable/incremental | 686.0 [685, 687] | 494110 [493575, 494752] | 685.3 [684.6, 686.2] |
| stable/forced | 1991.5 [1989, 1997] | 1434310 [1432460, 1438020] | 1989.3 [1986.8, 1994.5] |
| stable/fresh | 1780.5 [1777, 1784] | 1282390 [1279540, 1285020] | 1778.6 [1774.7, 1782.3] |
| events/incremental | 689.0 [689, 689] | 496362 [496131, 496765] | 688.4 [688.1, 689.0] |
| events/forced | 1988.5 [1982, 1990] | 1432310 [1427180, 1433490] | 1986.6 [1979.5, 1988.2] |
| events/fresh | 1776.5 [1774, 1779] | 1279520 [1277670, 1281430] | 1774.6 [1772.1, 1777.3] |

### 5.5 Within-run per-pass latency (1B, instrumented; not pooled with section 5.1)

Per run, p50 is the median of that run's 721 pass durations, and p95 is the inclusive 95th percentile of the same 721 values, both in ms per pass. The table summarizes the 10 run values for each arm: median, min, max, and CV (sample standard deviation divided by mean, in %). These are within-run pass percentiles summarized across repetitions. They are not percentiles of the independent process means in section 5.1, and the two sets are not comparable: 1B runs with passtiming enabled (`NETDOC_WATCH_PASS_TIMES=1`). Nothing from 1B is pooled with 1A.

| arm | within-run p50, ms per pass: median of 10 runs [min, max] | CV % (10 run p50 values) | within-run p95, ms per pass: median of 10 runs [min, max] | CV % (10 run p95 values) |
|---|---:|---:|---:|---:|
| stable/incremental | 2.364 [1.452, 2.505] | 17.3 | 5.120 [2.381, 5.893] | 26.1 |
| stable/forced | 2.914 [1.383, 3.903] | 34.1 | 5.997 [4.570, 6.545] | 12.4 |
| stable/fresh | 2.049 [1.383, 4.521] | 40.1 | 5.921 [4.642, 6.507] | 9.5 |
| events/incremental | 2.338 [1.801, 2.499] | 11.4 | 4.642 [3.283, 5.843] | 19.8 |
| events/forced | 2.436 [1.573, 5.321] | 41.5 | 6.161 [5.435, 6.981] | 7.8 |
| events/fresh | 2.447 [1.433, 4.887] | 45.8 | 5.463 [4.079, 6.560] | 18.6 |

Verification: the per-run values were recomputed from the 60 passtiming `.stderr` files (hashes verified, 721 pass durations each). The summaries match `baseline-evidence/outputs/1b_between_run_summary.tsv` to the printed precision. Passes slower than 10 times their run's p50 are counted in `1b_pass_runs.tsv` and are not dropped (section 7 has the count).

A second file, `runs/slot1B/slot1B-summary.tsv`, has the same p50 and p95 medians, min and max for all six arms. Its column `between_run_cv_pct` is misleading: it is the CV of each run's mean pass time (for example 23.9% for events/forced, against 41.5% for the CV of the within-run p50 values, the statistic in the table above). The column is not used in this report.

Label. The publication copy `slots/1B/slot1B-summary.tsv` has the header `cv_of_run_mean_pass_pct`, with values unchanged. The original `runs/slot1B/slot1B-summary.tsv` keeps the header `between_run_cv_pct` (sha256 `ed91d046b3eb8c17aca03cb1d8af3160a76f26ba90b86eee4a2838e1e089bcbd`). The derived file `derived/baseline/outputs/1b_between_run_summary.tsv` (sha256 `9715689e9953c8302c688ce70080e6b35c1e4f10ca842a2dd0ec757a09a9099b`) keeps its column name `cv_pct`; the bundle owner did not relabel it. The label correction was made in the publication copy only.



## 6. Results: profiling (1D, instrumented, not timing)

Profiles were taken in separate processes. Their timing is not used for any claim in sections 5 or 9.

### 6.1 Flat-profile classes: definitions, denominators and what they establish

Every program CPU sample has exactly one leaf frame, so the leaf classes below partition the program samples. Classes are
assigned in this order, and each sample gets exactly one class:

1. **HELP (removed):** samples with any profiler or helper frame (`runtime/pprof`, `startProfileWindow`, `profileWindow`) are
   removed from every total. They are not program work.
2. **SERVER (stack-based):** any remaining sample with a frame from the loopback server fixture or the Go HTTP and TLS server
   code (`liveServer`, `countedListener`, `countingConn`, `handshakingListener`, `startPlainEndpoint`, `net/http.(*conn)`,
   `(*Server).Serve`, `serverHandshake`, HTTP/2 `(*serverConn)`). This is a stack test, not a leaf test.
3. **Leaf classes** for the rest, by the leaf frame only:
   - **FIXTURE:** leaf is a test-fixture function (`realNet`, `hourRun`, `runCounts`, `benchmarkHour`, `watchClock`).
   - **SYSCALL:** leaf is in a syscall package. Kernel time is not separated from user time.
   - **RUNTIME:** leaf is in a runtime package (not syscall).
   - **DIAG:** leaf is a function in `internal/diagnostic` that is not fixture code.
   - **OTHER:** everything else (standard library and dependencies). It is the catch-all, so nothing is unclassified.

Denominators: "% of program" means the share of program samples (HELP removed). "% of client" means the share of program samples
minus SERVER. Shares in this section are leaf-attribution shares.

What these classes establish, and what they do not:
- **DIAG = 73 of 2,514 program samples (2.9%) in stable/incremental.** This is a leaf statistic for functions in
  `internal/diagnostic` only. It is not the CPU cost caused by production code. Production code also causes work inside other
  leaf classes (syscalls it issues, runtime work it triggers, standard-library calls it makes), and it appears in cumulative
  stacks. No total production-caused CPU share is claimed.
- **RUNTIME = 1,457 of 2,514 program samples (58.0%).** These samples have a runtime leaf. A leaf does not show what work
  caused it. The report does not claim that runtime dominates production work. Cumulative stacks show garbage-collection
  marking and scheduler search below other work (section 6.2), so the cause cannot be read from the leaf class.

| arm | program samples | client samples | RUNTIME | SYSCALL | OTHER | DIAG | FIXTURE |
|---|---:|---:|---:|---:|---:|---:|---:|
| stable/incremental | 2,514 | 2,094 | 1,457 (58.0%) | 590 (23.5%) | 387 (15.4%) | 73 (2.9%) | 7 (0.3%) |
| stable/forced | 8,220 | 6,312 | 4,333 | 1,385 | 2,396 | 102 | 4 |
| stable/fresh | 7,440 | 5,581 | 3,859 | 1,293 | 2,214 | 67 | 7 |
| events/incremental | 2,507 | 2,068 | 1,438 | 603 | 386 | 72 | 8 |
| events/forced | 8,286 | 6,347 | 4,411 | 1,358 | 2,396 | 105 | 16 |
| events/fresh | 7,735 | 5,786 | 3,962 | 1,359 | 2,317 | 86 | 11 |

The client row for stable/incremental (2,094) is the program total minus 420 SERVER samples. Class sums equal their TOTAL lines,
and every file reports `UNPARSED 0`.

### 6.2 CPU leaf hotspots, stable/incremental (top five, flat)

| rank | program leaf (% of program samples, 2,514) | client leaf (% of client samples, 2,094) |
|---:|---|---|
| 1 | `internal/runtime/syscall/linux.Syscall6` (SYSCALL), 582 (23.15%) | same function (SYSCALL), 396 (18.91%) |
| 2 | `runtime.futex` (RUNTIME), 116 (4.61%) | same (RUNTIME), 114 (5.44%) |
| 3 | `runtime.scanblock` (RUNTIME), 47 (1.87%) | same (RUNTIME), 46 (2.20%) |
| 4 | `runtime.procyieldAsm` (RUNTIME), 46 (1.83%) | same (RUNTIME), 45 (2.15%) |
| 5 | `runtime.memmove` (RUNTIME), 42 (1.67%) | `runtime.tryDeferToSpanScan` (RUNTIME), 41 (1.96%) |

Caller attribution for these leaves is resolved by stack partition in sections 23.3 and 23.4. Syscall6 is a generic leaf, so the profile cannot say
which socket or file operation produced it.

**Cumulative views (non-additive, diagnostic only).** Cumulative values count every sample whose stack contains the function.
They overlap, so they are never summed, never added to a share, and never read as a cost split. They are shown only to locate
work:
- `runtime.gcBgMarkWorker`: 420 samples cumulative (16.7% of program). Garbage-collection marking.
- `runtime.findRunnable`: 364 samples cumulative (14.5% of program). Scheduler search, including idle spinning.
- `internal/diagnostic` functions: 1,545 samples cumulative (61.5% of program). This count includes the fixture driver and
  server frames, so it is not a production-only figure.

### 6.3 Allocation hotspots, stable/incremental (3 reps merged)

Denominators: program bytes 339,331,712 B (about 113.1 MB per process). Client bytes 222,620,032 B. Program objects 1,423,682.
Client objects 1,239,205. Percentages are shares of these merged totals, with the program-relative values shown. Stack evidence
is `analysis-artifacts/callers.txt` in the published archive (section 17). The verified caller partitions are in section 23.

| rank | program bytes, % of program | client bytes, % of client |
|---:|---|---|
| 1 | `bytes.growSlice`, 79,122,240 B (23.32%). See the attribution below: 99.2% is on server stacks | `internal/diagnostic.pmtuPayload`, 53,157,888 B (23.88%) |
| 2 | `internal/diagnostic.pmtuPayload`, 53,157,888 B (15.67%) | `regexp.(*bitState).reset`, 46,931,712 B (21.08%) |
| 3 | `regexp.(*bitState).reset`, 46,931,712 B (13.83%) | `internal/diagnostic.RunAll.func1`, 11,662,896 B (5.24%) |
| 4 | `internal/diagnostic.RunAll.func1`, 11,662,896 B (3.44%) | `strings.(*Builder).Write`, 10,032,288 B (4.51%), caller resolved in section 23 |
| 5 | `strings.(*Builder).Write`, 10,032,288 B (2.96%) | `internal/diagnostic.(*netops).buildProbeGraph`, 7,682,976 B (3.45%) |

**Stack attribution, by site:**

- **`bytes.growSlice` is mostly the loopback TLS server fixture, not production code.** 78,454,656 B of its 79,122,240 B (99.2%)
  sit on stacks with a server frame. The server-side callers are `crypto/tls.(*Conn).readFromUntil` (42.7 MB, through
  `bytes.(*Buffer).Grow`) and `crypto/tls.(*Conn).readRecordOrCCS` (35.7 MB, through `bytes.(*Buffer).Write`). Those TLS reads
  run under `internal/diagnostic.(*handshakingListener).handshake`, the fixture's TLS server. The non-server remainder is
  667,584 B (0.20% of program bytes). This site is a measurement-harness allocation. It stays in the program total, but it is not
  production allocation.
- **`regexp.(*bitState).reset` is the production sanitizer.** The chain is `regexp.(*Regexp).backtrack` (100% of the
  bitState allocations), `regexp.(*Regexp).find`, `replaceAll`, `ReplaceAllString`, then `internal/textsafe.Clean`, then
  `internal/diagnostic.cleanResult` (`checks.go:729`), then the probe result path. The allocating code is production
  (`internal/textsafe`). It is reached through the fixture's probe closure, which does not change the attribution. 46,931,712 B
  (13.83% of program, 21.08% of client).
- **`reflect.unsafe_New` objects are formatting work in `fingerprint`.** All 95,181 program objects (6.69% of program objects,
  7.68% of client) have `internal/diagnostic.fingerprint` on their stack (`watch.go:631`, production code). The chain is
  `fingerprint`, then `fmt.Fprintf`, then `printArg` or `printValue`, then `reflect.packEface`, then `unsafe_New`. The focused
  count equals the unfocused count (95,181), so every such object passes through `fingerprint`.
- `internal/diagnostic.pmtuPayload` (`probe_pmtu.go:243`, production) allocates the PMTU payload buffer. This is consistent with
  the 24,576 B/op payload benchmark in section 10.
- `strings.(*Builder).Write`, `net.IP.String` and `regexp.(*Regexp).replaceAll` (objects): callers resolved in sections 23.6 to 23.8.

| rank | program objects, % of program | client objects, % of client |
|---:|---|---|
| 1 | `reflect.unsafe_New`, 95,181 (6.69%). Via `fingerprint` (production) | same, 95,181 (7.68%) |
| 2 | `internal/diagnostic.RunAll.func1`, 71,379 (5.01%) | same, 71,379 (5.76%) |
| 3 | `internal/diagnostic.(*netops).buildProbeGraph`, 54,075 (3.80%) | same, 54,075 (4.36%) |
| 4 | `net.IP.String`, 50,992 (3.58%), caller resolved in section 23 | same, 50,550 (4.08%) |
| 5 | `regexp.(*Regexp).replaceAll`, 50,298 (3.53%), caller resolved in section 23 | same, 50,298 (4.06%) |

Full ranked tables for all six arms are `analysis-artifacts/hotspots.tsv` in the published archive (section 17). The verified caller partitions are in section 23.

### 6.4 Allocation reconciliation (per rep, same process)

| arm | program bytes vs same-process alloc-bytes/hour | program objects vs same-process allocs/hour |
|---|---|---|
| stable/incremental (3 reps) | -0.01%, -0.01%, -0.01% | -4.52%, -4.53%, -4.53% |
| stable/forced | -0.00%, -0.00%, -0.00% | -5.26%, -5.26%, -5.26% |
| stable/fresh | -0.00%, -0.00%, -0.00% | -5.27%, -5.27%, -5.27% |
| events/incremental | -0.01%, -0.01%, -0.01% | -4.53%, -4.53%, -4.53% |
| events/forced | -0.00%, -0.00%, -0.00% | -5.26%, -5.26%, -5.26% |
| events/fresh | -0.00%, -0.00%, -0.00% | -5.27%, -5.27%, -5.27% |

No rep is flagged. Objects sit 4.5% to 5.3% below MemStats in every rep. That matches the tiny-allocator path: allocations that
fit an existing 16-byte block never reach the memory profiler, yet MemStats counts them. This explains the direction. The
magnitude is not measured (section 14).

### 6.5 Instrumented versus clean (not an overhead measurement)

- Window CPU (cpu mode, profiled window): 2.54 s per hour for stable/incremental (median), against 1.60 s per hour for the clean
  1A median (user p50 plus sys p50). The clean 1A window CPU spans about 1.1 to 2.3 s. The profiled window is above that range.
- Allocated bytes per hour: cpu mode 113.6 to 117.3 MB (stable/incremental) and 286 to 316 MB (other arms). Alloc mode 112.8 to
  304.6 MB. Clean 1A medians are 108.4 MB (stable/incremental) and 276.5 to 299.5 MB (other arms). Instrumented runs allocate
  about 3% to 8% more bytes than the clean medians in every arm.
- These are different slots and different runs. The data are consistent with profiling overhead, but no paired clean run exists.
  Overhead is not claimed.

## 7. Variability and high-CV flags

| dataset | metric | CV % | status |
|---|---|---:|---|
| 1A | ns/op per arm | 10.4, 26.0, 28.1, 9.9, 24.8, 23.4 | five of six arms flagged for investigation |
| 1A | window CPU user and sys, per arm | 17 to 31 | flagged |
| 1A | whole-process CPU | 18 to 30 | flagged |
| 1B | between-run p50 per arm | 11.4 to 45.8 | all six flagged |
| 1B | between-run p95 per arm | 7.8 to 26.1 | four flagged |
| 1C-clean | ns/op control, invalidate | 13.8, 13.5 | flagged (above 10%) |
| 1D | cpu-mode window CPU per arm | 2.8 to 9.6 | not flagged |
| 1D | alloc counts and bytes (3 reps) | under 1% | not flagged |
| 2A PMTU loopback | ns/op, p50-ns, p95-ns | 45.0, 44.1, 30.2 | flagged |
| 2A PMTU payload | ns/op plain, tls | 14.3, 23.1 | flagged |

Causes are not identified. The 1A environment record lists desktop applications and `procs_running` up to 9 at run start. The
derivation's contention test (`procs_running` against ns/op) found no clear signal. The governor is `powersave` and turbo is not
pinned. The 1D cpu-mode runs have much lower CPU variance than 1A, but no cause is recorded.

Run-level flags kept (robust z above 3.5): 1B stable/incremental reps 6 and 8, and events/forced rep 5. Passes over 10x a run's
p50 are kept: 218 passes across 56 of 60 runs.

## 8. Off-grid invalidation (slots 1C-clean and 1C original)

Primary: 1C-clean. The original 1C is an operator-reported deviation and is not used for conclusions.

Operator-reported deviation (not independently verified here): the original Slot 1C was repeated because a stray read-only loop
ran during collection, so no valid host sampler data was collected. The clean repeat is primary. The 1C-clean environment record
states that no stray loops or samplers were found and that no background sampler was launched for that slot. The original 1C
data are kept with their evidence for traceability only.

Per-process, 20-pass ops, 10 processes per arm (clean repeat, primary):

| run | arm | ms per 20-pass op, median (range) | CV % | whole passes per window |
|---|---|---:|---:|---:|
| 1C-clean | control | 47.57 (41.36 to 59.82) | 13.8 | 2 |
| 1C-clean | invalidate | 53.13 (40.12 to 61.91) | 13.5 | 3 |

For traceability only, the superseded original: control 46.65 (39.08 to 57.21), invalidate 56.08 (45.96 to 72.36).

- Whole-window count: invalidation adds one whole measurement (2 to 3) in every process. This is the off-grid effect.
- Median difference: 5.55 ms per 20-pass op (1C-clean). The ranges overlap heavily, so no timing difference is established at
  n=10. The whole-window count is the reliable effect. Timing is not claimed.
- Allocations: about 14,170 per op for control and 15,590 for invalidate. Bytes per op about 3.1 MB in both arms.
- Commit status. The off-grid benchmark and its test (`BenchmarkRealWatchInvalidate`, `TestRealWatchInvalidateAddsOneWholePass`) were committed in the measured candidate as `c4fe9f9d` and `ee88544b`. Both 1C manifests record binary sha256 `5cf1ce9b...`, the same build as the measured candidate, so the experiment ran from `82ec792e`. The publication commits do not add the benchmark. The scratch probe in section 9.2 ran at `a50f4937` and is not part of this PR.

## 9. Historical results and corrections

### 9.1 Historical numbers remain historical

Historical values (docs/performance/watch-one-hour.md, base a0af7ee, go1.27.0, Fedora 44, kernel 7.2.9) are medians of 10 processes, in ms per scheduled pass, from the same benchmark total as the current values in section 5.1 (this host, 1A).

| arm | historical | current (1A, p50) | difference |
|---|---:|---:|---|
| stable/incremental | 2.83 | 2.40 | 15% lower |
| stable/fresh | 5.06 | 2.99 | 41% lower; current CV 28.1%, flagged for investigation |
| events/incremental | 2.79 | 2.74 | 2% lower |
| events/fresh | 4.94 | 3.59 | 27% lower |

Historical allocations were 492,672 allocs/hour (stable incremental) and 1,279,200 (stable fresh). Current medians are 494,110 and 1,282,390. The timing differences mix toolchain, kernel, harness and host load, so they are not attributable to any change in this issue. They are not optimization results of this issue and must not be read as speedups achieved by it.

### 9.2 Correction: pass 370 and Invalidate

The historical document (watch-one-hour.md, lines 118 to 119 and 353 to 355) states that the `Invalidate` call at pass 370 forces a
whole measurement. The evidence does not support that attribution.

- Frozen code. `Invalidate` bumps a generation and refuses reuse of earlier observations. The docs say "the pass is not forced".
  The full-measurement cadence is `watchMaxAge` = 60 s, which is 12 passes (`watch.go` line 21; `Invalidate` at lines 142 to 143).
- Arithmetic. 250 mod 12 = 10 and 370 mod 12 = 10, and 370 - 250 = 120 = 10 x 12. The route change at pass 250 sets the 60 s grid, so
  pass 370 is a whole pass by age, with or without `Invalidate`. The lane A open-findings record gives the same arithmetic.
- Probe (lane B, scratch test at commit a50f4937, not committed). Full passes in the events hour: 65 in the `all` and `noInvalidate` modes,
  with identical full-pass positions around 250 to 370. Removing the route change instead moves the grid.
- Timing (1B, per-pass medians across the 10 runs). In events/incremental, spikes sit on a grid anchored at the outage restart
  (pass 153) until the route change at 250. After 250 they sit on a grid anchored there: every spike from 262 onward is at 10 mod
  12, and 370 is one of them. The spike rule (1.5 x median) is validated on stable/incremental: it finds 56 of the 61 expected
  whole passes and no false positives, missing passes 0, 12, 96 and 276. The events data are consistent with the grid. They are
  not evidence for an Invalidate cost.

Consequence: the historical events hour cannot attribute any cost to `Invalidate`. The off-grid pair (section 8) isolates its effect
(one extra whole pass). This PR adds a prose-only Corrections section to the historical document and corrects the three sentences listed there (commit `e4919f65`). No historical measurement was changed.

## 10. PMTU (slot 2A, clean latency)

### 10.1 Results

| measure | median | range (10 processes) | CV % |
|---|---:|---|---:|
| within-run per-pass p50 (loopback probe) | 84.5 us | 39.7 to 156.6 us | 44.1 (flag) |
| within-run per-pass p95 (loopback probe) | 217.2 us | 92.8 to 319.0 us | 30.2 (flag) |
| loopback probe ns/op (one pass per op) | 172.6 us | 54.7 to 280.1 us | 45.0 (flag) |
| queue-samples/op (send-queue reads per pass) | 2.001 | 2.000 to 2.003 | 0.0 |
| payload plain ns/op (byte construction, no sockets) | 12.97 us | 8.78 to 15.40 us | 14.3 (flag) |
| payload tls ns/op (byte construction, no sockets) | 13.29 us | 6.33 to 15.01 us | 23.1 (flag) |

Loopback allocations: 63 allocs/op and 27,356 B/op, stable. Payload: 1 alloc and 24,576 B/op.
Process CPU (loopback): 0.146 s p50, including setup. Wall 0.133 s. Peak RSS 24.09 MiB.

### 10.2 The queue-sampling interval (roughly 50 ms) and causation

- The probe's drain watch sleeps `pmtuQueueSample`, which is 50 ms (`probe_pmtu.go:192`). A pass that never waits reads the send
  queue twice (the benchmark's own comment in the integration test).
- The loopback probe measured 2.001 reads per op in the median process. Reading the rounded values as integer extra reads gives
  one extra read in 6 of 10 processes, two in one process, and none in three (queue-samples/op 2.000, 2.001, 2.003).
- Each extra read is consistent with one 50 ms sleep. Averaged over 721 passes, one sleep adds about 69 us to a process mean.
- Correlation only: the processes with extra reads show higher loopback ns/op (161 to 280 us) than the three without (55 to 111 us).
  Their per-pass p50 is higher on average (about 104 us against 59 us), with overlap (48 to 157 us against 40 to 91 us).
- Causation is unproven. The sleeps are inferred from read counts. Pass durations are not retained, so no 50 ms pass is observed
  directly, and a shared cause for the p50 pattern is possible. The finding is stated as an observation with this inference,
  not as a measured stall.

### 10.3 Network audits (syscall traces)

- Original capture: 2026-12-01T10:00:53Z with `operator-2A-v4.1.sh`. Collection completed (`latency`, 30 of 30 runs). The operator
  exited with status 1 at the loopback audit classification (v4). The v4 verdict was FAIL, retained unchanged.
- The v4 failure had two causes. `bind AF_INET6 "::ffff:127.0.0.1"` was classed as not loopback. Two `connect` calls split across
  unfinished and resumed lines were unresolved (four unresolved lines).
- Post-capture reclassification with `audit_classify-v6.1.py` (sha256 4dc2d40f970c84e7fe1210c6a7c2d74163b75c1acbac2016adde1784ca735fb5),
  run 2026-12-01T11:32:09Z on the same traces. Verdicts: loopback PASS, payload-plain PASS, payload-tls PASS.
- Checksum gate before classification: the partial checksum file verified 73 of 73 files, with exact coverage.
- Disclosure: the v6.1 classifier was written after the v4 failure, on the same records. A reviewer should weigh it as a repair made
  after seeing the failing records. Its test suite covers the authentic traces and adversarial cases.
- Loopback trace counts (v6.1): 722 connect results EINPROGRESS, 722 IPv4 loopback connects, 726 IPv4 socket creations, 2 IPv6
  socket creations, one IPv6 bind to `::1`, one to `::ffff:127.0.0.1`, 41 SIGURG signals.
- These are whole-process traces of one run per arm. They are not per-pass syscall counts (section 18, row SYS).

## 11. Validation (check.sh) and unvalidated tests

### 11.1 check.sh validation logs (read in place, not rerun; bundle `validation/check-sh/`)

Validation-log manifest (private evidence): `validation-log-recovery-nQXNM0/manifest.txt` (written 2026-12-01T22:47:10Z). This verification checked every file's
sha256 against the manifest (all six match) and read each file's exit line. Exit statuses are reported as the files record
them. A status that is not in a file is marked "transcript only" and is not treated as file evidence.

| run | source (commit) | log, sha256 (first 16 hex) | exit status in the file | failing tests |
|---|---|---|---|---|
| check.sh, frozen candidate | `82ec792e` (tree clean, `tree.txt`) | check-sh-82ec792e.log, `3e23879d21cd9b9f` | `exit=1` | `contrib/frr-correlation/capture`: `TestKnownGapNewInboxKeepsADirectoryAnEntryReachedFirst`, `TestInboxesAreDistinctPrivateAndEmpty` |
| check.sh, intermediate | `da255418` (ancestor of 82ec792e; clean, `tree.txt`) | check-sh-da255418.log, `790b2f90d1d3b84d` | `exit=1` | same two tests |
| check.sh, intermediate | `45dee3ef` (ancestor of 82ec792e) | check-sh-45dee3ef-KNOWN-PREEXISTING-FAILURE.log, `d4309fc8593fe485` | none in the file; exit 1 is transcript only | same two tests, plus `TestEveryDescriptorIsCloseOnExecAndNoneOutlivesTheInbox` (`descriptors 9 before, 8 after Close`) |
| contrib package alone, untouched base | `a50f4937` | contrib-capture-base-a50f4937.log, `ce0c8580a0b430e7` | none in the file; exit 1 is transcript only | same two tests |
| contrib package alone, intermediate | `45dee3ef` | contrib-capture-candidate-45dee3ef.log, `145e2fc211177f5e` | none in the file; exit 1 is transcript only | same two tests |

What the logs establish:
- **Frozen candidate 82ec792e: check.sh exited 1 (`exit=1` in the file).** The gates before the last one passed: gofmt, go vet,
  the CGO_ENABLED=0 build, and the darwin, windows and freebsd cross-compiles. The last gate, `go test ./...`, failed in
  `contrib/frr-correlation/capture` only. The other packages reported `ok` in that run. check.sh does not pass on the candidate.
- **Untouched base a50f4937: no full check.sh log exists.** The contrib package run alone shows the same two failing tests. This
  establishes the contrib failure at the base, not the status of check.sh as a whole on the base. No base-wide status is claimed.
- **Pre-existing relative to the candidate.** `git diff` shows no change under `contrib/` between the base and the candidate, so
  the two inbox failures predate the candidate's changes. The candidate's change surface is 15 test files and 2 docs files, with no
  production code (section 1).
- **Intermittent test.** `TestEveryDescriptorIsCloseOnExecAndNoneOutlivesTheInbox` failed once (the 45dee3ef check.sh run,
  message `descriptors 9 before, 8 after Close`). It passed in both contrib package runs, and it does not appear in the
  82ec792e or da255418 logs. It is recorded as observed once and not diagnosed. It is not classified as deterministic.
- **Do not read check.sh as passing** at any of these commits. The handoff explicitly rules out the October `check*.log` files
  from status claims, and this report does not use them.

Pre-existing failure disclosure: in the contrib capture package, the two inbox tests fail on the untouched base (a50f4937). Only that package was run at the base. The full check.sh was not run on the untouched base, and base-wide check.sh status is not established.
The conductor reports that J independently reproduced the two `contrib/frr-correlation/capture` failures on current upstream main (`f9a3a94a`). No full check.sh run on upstream is claimed.

### 11.2 Unvalidated ipip-dependent simulation tests (limitation preserved)

- Three tests fail on this host: `TestIPIPAcceptanceAgainstLiveNamespaces`, `TestWireGuardImportAgainstLiveNamespaces`,
  `TestTunnelImportAgainstLiveNamespaces` (package `internal/simulation`). The package line is `FAIL` in 178.795 s.
- Reason (from the log): `NETDOC_SIM_REQUIRE_NETNS` is set, so the tests must run, but the `ipip` kernel module is not loaded. The
  message asks for `sudo modprobe ipip`, which is not authorized here.
- Evidence: the original log `simulation-netns-NOT-VALIDATED-ipip-absent.log`, sha256 `d86397d73cb9bada1cfe88fe30f0bfbf195757606791104bba152196384de50a` (listed in `validation/check-sh/MANIFEST-original-hashes.txt`). The original is byte-identical to `gates/sim-netns.log`; both are in the private evidence, not in the bundle.
  The publication copy, `validation/check-sh/simulation-netns-NOT-VALIDATED-ipip-absent.log` (sha256 `640bdb117a935335deb1d5d58fc2102652ee7983e7f0abd22ff607893d6438ef`), is a normalized derivative, not a byte copy. It has the same 4,818 lines as the original. Of its 159 changed lines, 156 differ only in IPv4 addresses, which were replaced with addresses in 192.0.2.0/24; the other 3 differ only in hardware addresses, which were replaced with the `02:00:00:00:XX:YY` placeholder form. This was checked here by masking addresses on both sides; no other line differs.
- Numeric exit status: not captured. The run was backgrounded and a wrapper reported 0. That value is not trusted. The log's package
  line is FAIL.
- Status: unvalidated, not passing.

### 11.3 Verification of slots 2B, 2C and 2D

Each slot was checked against its own files. No workload was rerun and no evidence file was changed.

| Check | 2B | 2C | 2D official |
|---|---|---|---|
| Directory | `runs/slot2B/` | `2C/runs-v4/20261202T044354Z/` | `2D/official/20261202T051920Z/` |
| Inventory: files on disk and entries listed | 634 and 634 (no unlisted or missing file) | 806 and 806 | 191 files in the directory, plus 6 external extras (pin, plan, derivation, scope, pilot inventory) = 197 listed |
| `sha256sum -c SHA256SUMS` | exit 0, 634 OK | exit 0, 806 OK | exit 0, all 197 OK |
| Sidecar and root hash | none in 2B | none in 2C | sidecar `5a0ec24f...` equals the root line in `ROOT_SHA256SUMS.retained.txt`; root SHA-256 `5a0ec24fbcfaba12097bac7af1d7d772548dc839d9aae795eb0cbc8f8e358052` confirmed by the conductor and recomputed for this document |
| Collector report regenerated from the raw evidence with the pinned collector (`b4752a2b...`) | parse-only, host-loopback and namespace: byte-identical | app-fake, diag and loopback: byte-identical | `collector-report.md`: byte-identical |
| Manifest hash in the report header | matches the manifest file (follows from byte-identical regeneration) | same | `verify.txt` manifest hash matches |
| Completeness and verdict | collector completeness 40 of 40, 20 of 20 and 210 of 210 runs, exit 0, raw sha256 verified | three `verify-*.json` records `ok: true`, no problems; planned iterations equal reported b.N | recomputed verdict from the approved tools equals the stored `verify.txt` byte for byte: VERIFY PASS, 90 of 90 runs |
| Planned N against reported b.N | all arms equal (0 mismatches across 27 arms) | planned 300 and 2000 equal reported b.N | all nine arms equal |
| Derivation of N from the pilot | not applicable | not applicable | pilot inventory check: no problems; 9 of 9 pilot exits 0; N re-derived from the pilot ns/op equals `derivation-v2.tsv` for all nine arms |
| Supervisor records | 16 of 16 clean (exit 0, no live descendants, no interruption) | 11 of 11 clean | 10 of 10 clean |
| Operator, tools and binary hashes | operator `b10fa843...`; binaries `5cf1ce9b...` and `8cd15f95...`; plan hashes `9a93ef5f...`, `d48ef8b2...`, `4701d384...` | operator `77fafbfb...`; binaries `42c29b84...`, `9272070d...`, `4e61d31a...`; audit tool `87555537...`; plan `ddf9baaf...` | operator `f5d01e4f...`; tools `6f6efc86...`; binary `f48f8584...`; collector `b4752a2b...`; plan `4205bf2f...`; derivation `75019991...` |

The 2B guard records `guard missing-marker: rc=0 ok` and `guard non-pristine: rc=1 ok`. These are non-timed guard checks, not measurements.

The 2C audit records `ok: true`, `failures: []` and `route_unexpected: []` across 33 classified arms (38 traces). Section 15.2 states what those traces show and do not show.

## 12. Historical correction register

| # | Item | Historical text | Correction |
|---|---|---|---|
| H1 | Pass 370 and Invalidate | "The Invalidate call at pass 370 forces a whole measurement" | Not supported. 370 is on the 60 s grid anchored at the route change at 250 (section 9.2) |

## 13. Partial coverage, documented limitations and Slot 3A status

- **Route and netlink (lane D).** Partly measured (section 20). Documented limitations, accepted for this baseline: no public-network routes, no measurement of dual-stack routing on the host, and no route change during a run.
- **Headless one-shot and profile orchestration (lane C).** Partly measured (section 21). Documented limitations, accepted for this baseline: no real-network one-shot or profile run; public DNS is policy-skipped in the one-shot and loopback arms and is not timed; built-in profiles are not timed against real endpoints.
- **TUI redraw (lane F).** Partly measured (section 22). Documented limitations, accepted for this baseline: synthetic Ascii render only; TrueColor is deferred; no terminal flush, styling or perceived-latency measurement.
- **External network.** No controlled real-network timing (S8). This limitation is accepted for this baseline.
- **Slot 3A.** The analysis-only recovery v2.2 is accepted for publication (section 24). The collector pairing is FAILED, and that failure is not reported as successful. Rehearsal outputs are not used as official results.
- **Syscalls per pass (row SYS).** SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured. The estimates cover the Watch stable arms (section 24).

## 14. Remaining evidence gaps and limitations

1. Base-wide check.sh status: no full log at `a50f4937` (section 11.1). The contrib failure at the base is established.
2. ipip-dependent simulation tests: unvalidated, and the numeric exit status was not captured (section 11.2).
3. Original 1C: operator-reported deviation, superseded by the clean repeat (section 8). Not independently verified here.
4. 1B `report.md` is empty (0 bytes). 1B figures come from the verified derived tables and raw passtiming records (section 3).
5. 2A has no `env-before.txt`. Its host facts come from the manifest only.
6. Caller attribution: resolved for the Watch stable/incremental CPU and allocation sites in section 23 (I analysis). The runtime scheduler and GC stacks are attributed to runtime frames, with no production frame on the stack, so they are not attributed to production causes. The net.IP.String and strings.Builder paths are multi-caller (sections 23.6 and 23.8).
7. Profiling overhead is not measured. The instrumented-versus-clean differences (section 6.5) are not overhead claims.
8. The tiny-allocator explanation for the object gap has no measured magnitude, because MemStats does not split it out.
9. The byte residual at 5 iterations is not explained. At 720 iterations (1D) it is -0.01% and not flagged.
10. Event-window costs are not separated from the 12-pass grid.
11. The PMTU 50 ms sleeps are inferred from queue-read counts, not observed.
12. The v6.1 PMTU audit classifier was written after the v4 failure (disclosed in section 10.3).
13. Network syscall tracing scope (section 15). SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured (section 18, row SYS).
14. Uncontrolled desktop activity during 1A (section 2), and turbo and governor not pinned.
15. Historical comparisons mix toolchain, kernel, harness and load (section 9.1).
16. Route, headless and TUI are partly measured (sections 20 to 22). The real-network, public-DNS, TrueColor, terminal-flush and perceived-latency measurements listed in section 13 are not measured.
17. The intermittent descriptor test (section 11.1) is observed once and not diagnosed.
18. 2B IPv6 stress inventory is empty in all 10 repetitions, and the dump (117760 bytes) is above the 65536-byte budget in the benchmark source. `BenchmarkRouteNetnsDefaults/stress/ipv6` therefore times an empty result, not a successful inventory. `BenchmarkRouteNetnsPass/stress` makes the same IPv6 call on the same fixture but does not record its inventory result, so its IPv6 leg being empty is an inference, not a measurement.
19. 2B CV flags (investigate): 7 parse-only rows, 1 host-loopback row (`per-pass` ns/op, CV 22.5 %), 16 namespace rows. Causes are not identified.
20. 2C shared observations reduce execution counts (40 to 31, and 80 to 59), but p50 ns/op is higher with sharing in this run: 133.3 against 126.2 us at four components, and 212.8 against 197.7 us at eight. No cause is identified. Fake-probe timings are not evidence of a real-network speedup or slowdown.
21. 2C synthetic scaling is non-monotone in the fake app arms: for JSON output the eight-component arm (371.9 us p50) is faster than the four-component arm (401.6 us p50). No cause is identified.
22. 2C CV flags (investigate): 21 fake app rows, 2 diag rows, 3 loopback rows. Causes are not identified.
23. 2C public DNS is configured but policy-skipped in the one-shot and loopback arms, which pass `--no-reference-egress`. The reference-egress policy treats the public resolver row as reference egress when netdoc chose the resolver. No 2C arm times a real public DNS query. The fake profile arms set the same resolver fields without that flag; whether their graphs contain a public DNS row was not traced. Its execution cost is not measured.
24. 2C syscall audit scope: `strace -f -e trace=network,execve`, not complete proof of the absence of network activity (section 15.2).
25. 2D is Ascii only. TrueColor is deferred. Terminal flush, styling and perceived latency are not measured. The per-op values are synthetic View costs, not user latency.
26. 2D contention: 15 of 90 official process starts had at least one other runnable task, and 4 had two or more (`procs_running` at start at least 2 and at least 3). The values are recorded and not gated; the column `procs_running max` in section 22 shows the arm.
27. 2D pilot values fix N only. They are in `pilot/` and `plans/derivation-v2.tsv` and are not reported as results.
28. The 2B namespace topology is synthetic: dummy devices and documentation address ranges in a fresh user and network namespace. It is not a production routing table.
29. Slot 3A: the v2.2 recovery analysis is accepted by I. The collector pairing remains FAILED (clean allocs/op 689 against instrumented 690), so no accepted official pairing exists. Section 24 documents the outputs and their limits.

### 14.1 Available measurements, restored or cited

- The 1B within-run per-pass p50 and p95 for each arm: available from the 1B derivation, and restored as section 5.5.
- Min and max for the Watch summary tables (sections 5.1 to 5.3): available in the verified 1A report and the across-repetitions table. Restored.
- Watch allocations per pass for all six arms: available from the 1A raw result lines and the verified report. Added as section 5.4.
- Min and max for Slot 2B, 2C and 2D (sections 20 to 22), including allocs/op: available in their verified collector reports. Restored.
- 1A run-level robust flags: none. Recorded in `baseline-evidence/outputs/counts.tsv` (run_level_robust_flags 0). Section 7 lists the 1B flags.
- 1B per-run `procs_running_at_start` values: available in `1b_pass_runs.tsv`. Not tabulated; the source file holds the full range.

### 14.2 Genuinely missing measurements (not available, or not measured)

- Exact per-pass syscall attribution (row SYS): not measured. SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured (section 24).
- Within-run per-pass percentiles for 1A: not retained by the benchmark, so the 1A table is a percentile of process means (section 4).
- The 1B `report.md` and `report-with-1A-latency.md` files are empty (0 bytes). The 1B figures come from the derived tables and the raw records, which are verified.
- Profiles for Slots 2A, 2B, 2C and 2D: none. No pprof was taken in those slots.
- Slot 2A environment before-file: absent (manifest only, section 14, item 5).
- Real-network route, one-shot, profile and public-DNS measurements (lanes C and D), and TrueColor styling, terminal flush and perceived latency (lane F; TrueColor deferred). These are documented limitations accepted for this baseline (section 13).
- Caller attribution for the CPU and allocation sites is resolved in section 23 (I analysis); runtime-only stacks remain attributed to runtime frames, not production causes.
- Slot 3A: no successful collector pairing exists. The v2.2 analysis-only recovery is accepted for publication, as analysis only (section 24).
- The Slot 2D operator `report.md` was checked by its components (`verify.txt` and the collector report). It was not regenerated as one file.

### 14.3 Remaining items at publication

1. Slot 3A: the analysis-only recovery v2.2 is accepted for publication, as analysis only (conductor decision). The collector pairing remains FAILED. The original operator exit 1 is preserved (section 24.1).
2. The original-hash recovery gates cannot replay against the normalized copies. Replay needs the original evidence (section 24.13).
3. Caller attribution is incorporated (section 23). The table covers the Watch stable and incremental arms only. The other Watch arms have cross-arm notes only, and Slots 2A to 2D have no profiles.
4. Slot 1B summary label: the publication copy uses the header `cv_of_run_mean_pass_pct`. The original keeps `between_run_cv_pct` (section 5.5).
5. Constraint C2 is satisfied for this candidate's changes (conductor decision). The existing budget-test disclosure (section 18.3) is retained without modifying that test.
6. SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured (section 24).
7. The check.sh disclosures in sections 11.1 and 11.2, and the other validation disclosures, appear unchanged.
8. Lanes C, D and F: their documented limitations are accepted for this baseline (section 13). No new measurement is required to close the issue.
9. Original copies with the original home path and account name are not in this bundle. The conductor's decision record states that no waiver was granted for publishing private account names or home paths (`CONDUCTOR-DECISIONS.md`, item 9), and `RESIDUAL-EXCEPTIONS.tsv` has no original-copy category. The portable derivation checks the recorded input hashes instead (section 14.4).
10. CI validation of the repository change is in section 19.
11. The release decision stays with the conductor.
12. Record gap: the bundle's `ORIGINAL-INVENTORY.tsv` and `NORMALIZED-COPIES.tsv` rows for `simulation-netns-NOT-VALIDATED-ipip-absent.log` describe only the private-range IPv4 replacement, and their check column says private-range values only. The three hardware-address replacements (the `02:00:00:00:XX:YY` placeholder form, section 10) are not recorded there. The record gap is still present in the published archive. The bundle owner has raised it with the conductor.
13. Pinned plan files: the three pinned plan files are withheld from the published archive; `slots/3A/analyzer/dependencies/exec-v2_1/plans/` is absent. Their normalized copies are not the pinned bytes, so `PINS.sha256` fails for them by design. Re-running those pinned plans from the archive is not possible. This is a reproduction limitation, not a verification failure.

### 14.4 Disclosures and provenance differences

Disclosures the publication record retains (from the bundle's `DISCLOSURES-FOR-REPORT.md`):

- Validation: check.sh logs were read in place, not rerun (section 11.1). The ipip-dependent simulation tests stay unvalidated, and their numeric exit status was not captured (section 11.2). Slots 2B, 2C and 2D are verified as stated in section 11.3.
- Limitations: no full check.sh log at the base commit, and the contrib failure at the base is established (section 14, item 1). The original 1C is an operator-reported deviation, superseded by the clean repeat (section 14, item 3). The 1B report.md is empty (section 14, item 4).
- Historical corrections (sections 9 and 12) remain historical. No speedup is claimed.
- Slot 3A: analysis-only recovery accepted for publication; the collector pairing FAILED (section 24).
- 2D: the TUI redraw is a synthetic Ascii render, not a terminal capture of the real application.
- 2C: the syscall audits prove the filter's scope only (section 15.2).
- Binary profiles: integrated; the executable is not included (section 25).
- Residual files: `RESIDUAL-EXCEPTIONS.tsv` lists 29 files that keep historical paths or quote analysis copies, all categorized. Historical scripts and pinned files are byte-identical copies and are not runnable without the original layout.

Provenance differences in `derived/baseline/outputs/provenance.tsv`. Row labels are given as they appear in the file:

- Publication copy against the original provenance (the original bytes are withheld from this archive; the comparison was made against the original-bytes copy kept in successor 2, root `7c0ea3e5...`, which is superseded and not in this archive): two `binary_path` cells, in the `slot_1A` and `slot_1B` columns. The original path to `diag.test` is normalized to a `<cache>` token.
- Regenerated copy against the publication copy (checked here by running the portable derivation in a full scratch copy): two `manifest_sha256` cells, in the `slot_1A` and `slot_1B` columns. The publication copy keeps the original manifest hashes, labelled as original, because the manifests were normalized for the regenerated copy.
- Regenerated copy against the original provenance: four cells in total, the two `binary_path` cells and the two `manifest_sha256` cells. The bundle owner reports this; the original is withheld, so the union cannot be recomputed from this archive.
- The publication `provenance.tsv` is unchanged relative to successor 2 (identical sha256 `bd77f7b6dfee6e123d9a5532f10a2b52cbd20d3182edd3286f2cd2827fa8e1b2`), which is superseded. It was not compared with the original private evidence in this check.
- The six other derived outputs match `outputs/SHA256SUMS.original` byte for byte (checked here). `provenance.tsv` is the only file that does not match that inventory, as expected.

Derivation procedure:

- `derived/baseline/derive_baseline.original.py` is the original-host script. It is historical: it reads the original cache and is not runnable from the bundle.
- `derived/baseline/derive_baseline_portable.py` is the portable procedure. It resolves its inputs from the bundle root (`slots/1A/latency` and `slots/1B/passtiming`), so it must run from a copy of the whole bundle, not from a copy of `derived/baseline` alone.
- Running either derivation inside the checksum-verified evidence tree overwrites generated files under `derived/baseline/outputs/` and invalidates the bundle's checksum inventory. Run it only in a scratch copy. The exact commands are in README.md.
- The unit tests (`test_bench_evidence.py`, 61 tests) pass in a scratch copy with TMPDIR set to a private directory owned by the operator, outside the system temporary directories. With an empty HOME they create Go toolchain telemetry state under `$HOME/.config/go/telemetry`, including an `upload.token` file. Use a disposable HOME and delete it afterwards.

## 15. Syscall tracing: what each audit does and does not prove

### 15.1 Slot 2A filter (narrow)

- Filter: `trace=execve,socket,connect,bind,sendto,sendmsg` (the 2A audit classifiers). Any `sendto` or `sendmsg` causes rejection, and the frozen 2A traces contain none, as the earlier analysis recorded.
- It does not observe other send or read APIs, writes to inherited sockets, or `io_uring`. `strace -f` follows forked and cloned children.
- A PASS means the recorded calls matched the expected network behaviour. It does not prove that no other network activity happened. It is a whole-process, one-run-per-arm result, not a per-pass count.

### 15.2 Slot 2C filter (corrected scope)

- Filter: `strace -f -e trace=network,execve` (`2C/controls-v4/audit_v4.py`, the command built for each run). This is not the 2A filter. It also records `recvfrom`, `setsockopt`, `getsockname`, `getsockopt`, `getpeername`, `accept4` and `listen`, which the 2A filter does not include.
  Publication copies: D replaced host interface names and addresses in the 2C audit traces; syscall names and counts are unchanged (provenance in `slots/2C/AUDIT-PROVENANCE.md`).
- Coverage: 38 trace files, one per run: 28 one-run arms (n = 1) and 10 loopback traces (n = 2 and n = 5).
- Volume: 20449 lines in total. Of these, 10716 are syscall call records (a line that starts with a process ID and a call name), 7057 are resumed lines that complete calls started as unfinished, 2156 are signal lines and 520 are exit lines. The count of 10716 is calls, not lines.
- Observed syscall names in the 10716 call records: `recvfrom` 2565, `setsockopt` 1831, `socket` 1545, `bind` 1381, `sendto` 1305, `getsockname` 1226, `accept4` 326, `getsockopt` 135, `getpeername` 135, `connect` 135, `execve` 76, `listen` 56.
- Destinations, from the arguments of the records:
  - All 1305 `sendto` calls target `AF_NETLINK` sockets (RTM_GETADDR, RTM_GETLINK and RTM_GETROUTE requests). No `sendto` targets an IP socket.
  - The strings `1.1.1.1` and `2606:4700:4700::1111` appear 45 times each, inside RTM_GETROUTE attributes. They are kernel route queries, not packets to those addresses.
  - All 135 `connect` calls target `127.0.0.1`.
  - Of the 1381 `bind` calls, 1305 are netlink sockets, 56 are `127.0.0.1` and 20 are IPv6 `::1` or `::ffff:127.0.0.1`. No wildcard (`0.0.0.0` or `::`) bind or connect appears.
  - Sockets created: AF_NETLINK SOCK_RAW 1305, AF_INET SOCK_STREAM 211, AF_INET6 SOCK_STREAM 20, AF_INET SOCK_DGRAM 9. No `sendto` is recorded on an IP socket, so the nine datagram sockets carried no data in the recorded calls.
  - All 540 occurrences of `fe80::` are inside `RTM_NEWADDR` address replies read by `recvfrom`.
- The audit tool classifies 33 arms from the 38 traces: `ok: true`, `failures: []`, `route_unexpected: []`.
- What it does not show: calls in the traced classes that did not occur in these runs (for example `sendmsg`, `recvmsg`, `shutdown`, `socketpair`) do not appear. Calls outside the classes (file I/O, `io_uring`, `sendfile`, `splice`) are not recorded at all. It is a whole-process, one-run-per-arm observation, not a per-pass count, and it is not complete proof of the absence of network activity.

### 15.3 Slot 3A recovery (whole-process `strace -f -c`)

- Mode: `strace -f -c`, all syscalls, counted per process and grouped by category (network, runtime, other). This is a different mode from the network-filtered audit in 15.2 and is not comparable with it.
- Scope: whole process, including startup, calibration and fixture setup. Not per pass.
- The totals and estimates are in section 24.6 and 24.7. The collector pairing for the strace collections is FAILED.

## 16. Denominator and label checklist

- Watch ns/op: ms per scheduled pass, 721-pass loop divided by 720. Hour totals cover 721 passes.
- 1B: per pass, 721 passes per run.
- PMTU loopback: per pass, b.N=721.
- 1C: per 20-pass op.
- 1D CPU shares: % of program samples or % of client samples (program minus SERVER). Leaf attribution only. Cumulative values are
  non-additive.
- 1D allocation shares: % of program bytes or objects, 3 reps merged, with program-relative denominators (the unfiltered default
  percentage includes profiler frames and is not used). Per-rep reconciliation is separate.
- DIAG, RUNTIME and similar class shares are leaf statistics. They are not total CPU caused by a named code area.
- 2B and 2C per-op denominators are in section 3; host-loopback is 16 lookups per op; namespace `Pass` is one pass; 2C diag counts executions and nodes per pass. Per-route, per-lookup, per-execution and per-host values are derived divisions and are labelled as such.
- Watch allocations: allocs/op uses N = 720; allocs/hour is the 721-pass window total; allocs per pass = allocs/hour divided by 721 (section 5.4).

## 17. Source files in the publication bundle

Paths are relative to the bundle root, the top-level directory of `evidence.tar.gz`. Original private-tree paths (written `<cache>/...`) are not in the bundle and are cited only as provenance.

- Derived 1A and 1B tables: `derived/baseline/outputs/`. Six of the seven derived outputs match the original inventory; `provenance.tsv` differs as in section 14.4.
- 1A clean latency: `slots/1A/` (`latency/`, `report.md`, `expected-checksums.txt`).
- 1B passtiming raw records: `slots/1B/passtiming/`. Summary: `slots/1B/slot1B-summary.tsv` (header `cv_of_run_mean_pass_pct`).
- check.sh validation logs: `validation/check-sh/` (read in place, not rerun), with `MANIFEST-original-hashes.txt`.
- Slot 1D profiles: `binary-profiles/normalized/` (section 25). Slot 1D text records: `slots/1D/`.
- Slot 1D caller attribution (I): `derived/caller-attribution/` (`caller-breakdown.json`, `caller-breakdown.txt`, `pprof-peek.txt`, `ranked-hot-paths.md`, `analyze_callers.py`, `commands.txt`). The profile-based commands point at the normalized profiles; re-running them was not checked for this document.
- Analysis artifacts (`analysis-artifacts/` in the published archive): the six artifacts cited in sections 6 and 7 are present. `hotspots.tsv`, `callers.txt` and `pass_spikes.py` are byte-identical to their located copies. `hotspots.sh` and `callers.sh` differ from their located copies in path lines, and also drop an executable argument (`callers.sh`, 8 occurrences); both add a comment. `spread.py` differs only in path lines and a comment. `analysis-artifacts/ANALYSIS-ARTIFACTS.tsv` gives, for each artifact, the located-copy hash, the publication hash and the relation between them. The located copies match the hashes recorded by the bundle owner. Their accepted-original status is not independently established beyond those hashes and the citations in this report.
- Reproduction (reported by the bundle owner; not re-run for this document): `hotspots.sh` and `callers.sh` reproduce `hotspots.tsv` and `callers.txt` byte for byte from the publication copies, with the default toolchain (go1.27.0) and with go1.27.4. `pass_spikes.py` matches the 56 stable and incremental spikes, and passes 0, 12, 96 and 276 are not spikes. `spread.py` matches the 1C figures in section 8 at two decimals. Its 1D cpu-mode values are not cited in this report, so they have no agreement check.
- Limits of the analysis artifacts (from the bundle's `BLOCKERS.md`, amendment limitations 2 to 4): `pass_spikes.py` has no accepted output file. Its regenerated output (`analysis-artifacts/regenerated-outputs/`) is checked only for the 56 spikes and the passes this report cites. `hotspots.tsv` and `callers.txt` are reproduced byte for byte, but only the rows this report cites are checked against them. The 1D cpu-mode values in `spread.py`'s output are not cited in this report and have no agreement check.
- Slot 2A reclassification: `slots/2A-reclass-v6.1/` (`RECLASSIFICATION.md`, `REPORT.md`, `PMTU_PERCENTILES.md`). Slot 2A audit: `slots/2A/`.
- Slot 2B: `slots/2B/` (`REPORT-host-loopback.md`, `REPORT-namespace.md`, `EVIDENCE_INDEX.md`).
- Slot 2C: `slots/2C/` (`REPORT-app-fake.md`, `REPORT-diag.md`, `REPORT-loopback.md`, `AUDIT-PROVENANCE.md`, `audit/`). The audit manifest is not loadable by the frozen loader, and it is verified through its checksum inventory.
- Slot 2D official: `slots/2D/official/20261202T051920Z/` (`verify.txt`, `report.md`, `collector-report.md`). Root checksum line: `slots/2D/ROOT_SHA256SUMS.retained.txt`.
- Slot 3A: `slots/3A/` (`recovery-v2_2/` with `recovery.json`, `RECOVERY-REPORT.md` and `SHA256SUMS`; `analyzer/`; `evidence/`; `PROVENANCE-3A.md`; `REPRODUCE-3A.md`).
- Profiles: `binary-profiles/` (`README.md`, `MANIFEST.tsv`, `normalized/`, `peek_check.tsv`, `SCAN-REPORT.txt`, `ENVIRONMENT.md`, `OMISSIONS.md`).
- Bundle governance: `CONDUCTOR-DECISIONS.md`, `PROVENANCE.md`, `BLOCKERS.md`, `DISCLOSURES-FOR-REPORT.md`, `NORMALIZATION-REPORT.md`, `RESIDUAL-EXCEPTIONS.tsv`, `ORIGINAL-VERIFICATION*.txt`.
- Superseded drafts of this report are not published.

## 18. Acceptance-criteria coverage matrix for #413

Status vocabulary: **Measured and verified** (data exist, checksum-verified or checked against source, and used in this report); **Partially covered** (some of the requirement is measured; the rest is named in the gap column); **Not measured** (no data exist for this requirement); **Pending slot** (scheduled for a remaining lane). Requirement text is condensed from issue #413.

### 18.1 Scope items

| ID | Requirement | Status | Evidence or gap |
|---|---|---|---|
| S1 | Pin source, Go toolchain, OS/kernel, CPU and build flags per run | Measured and verified | Env records, per-run binary sha in manifests, `build-record.txt`, go1.27.4, `CGO_ENABLED=0`. Slots 2B, 2C and 2D: the same facts in their provenance and REPORT headers (section 1) |
| S2a | benchmem, wall time, peak RSS for Watch stable, fresh and forced arms | Measured and verified | 1A (10 reps per arm): allocs/hour, alloc bytes/hour, wall per process, peak RSS (section 5) |
| S2b | Same metrics for outage/recovery and route invalidation | Partially covered | Events arms (1A) include outage and route change, but totals are not separated by window. Off-grid invalidation is in 1C-clean (whole-window count only). Per-window costs need per-pass data (1B) |
| S2c | pprof CPU and allocation profiles for the Watch scenarios | Partially covered | 1D profiles for stable and events arms (cpu 10 reps, alloc 3 reps). Profiling is not timing. Not profiled: headless, route, PMTU, TUI (no pprof in 2B, 2C or 2D) |
| S2d | syscall and socket counts for the Watch scenarios | Partially covered | Whole-process `strace -f -c` totals for the six Watch arms at N=720 and the stable arms at N=360, with differential estimates per added pass and 95% intervals for the stable arms (section 24). Accepted for publication as analysis only. SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured. The original collector pairing is FAILED and is not reported as successful |
| S3 | Headless one-shot | Partially covered | 2C: fake one-shot arms (two sizes, json and save) and loopback one-shot with real sockets on 127.0.0.1 (two sizes), section 21. No real-network one-shot |
| S4 | Linux route and netlink | Partially covered | 2B: mocked parse, host-loopback netlink lookups, namespace netlink lookups, passes and default inventories at three route tiers (10, 100, 1000 IPv6 routes), section 20. No public-network routes |
| S5 | PMTU | Partially covered | 2A: latency (10 reps; per-pass within-run p50/p95 and per-op), payload benchmarks, RSS, allocs/op. Pprof and per-pass syscall counts not measured. Syscall audits are whole-process, one run per arm (section 10.3) |
| S6 | Representative profile | Partially covered | 2C: built-in ssh, web and github profiles with fake probe bodies only (section 21). No real-network profile run |
| S7 | TUI redraw | Partially covered | 2D: official synthetic Ascii redraw, nine arms, 10 reps each (section 22). TrueColor deferred; terminal flush and perceived latency not measured |
| S8 | Synthetic orchestration timings kept distinct from real-socket and real-network timings | Partially covered | Labels are distinct in sections 3 to 5 and 20 to 22. The Watch fake-probe benchmarks (`BenchmarkWatchStablePass`, `BenchmarkWatchFullPass`) were not run in any slot. The 2C fake arms are synthetic; the 2C loopback arms use real sockets on 127.0.0.1 only. Controlled real-network timings: not measured |
| S9 | At least one source-bound dual-stack or routing-sensitive workload, with the network environment recorded | Partially covered | 2B namespace: source-bound IPv4 and IPv6 lookups with bound and unbound sources across two routing tables, with the topology recorded in the benchmark source. Controlled namespace only; no host or public-network environment measured |
| S10 | Targeted benchmarks where lacking; repeated runs; medians; ranges; raw output | Measured and verified | Ten reps per arm in every slot (1A to 2D); medians, ranges and CV reported; raw outputs retained with checksums (section 11.3 for 2B, 2C and 2D) |
| S11 | Top allocation and CPU sites; end-to-end latency contributions | Partially covered | Watch stable/incremental: ranked CPU and allocation sites with caller attribution, flat and cumulative shares kept separate, program and client denominators stated (section 23.12). Runtime-only and standard-library sites are attributed to their stack partitions but not to production causes (23.4). End-to-end latency is not decomposed. Slot 2C stage timings are a separate workload and are not summed (23.11) |

### 18.2 Acceptance criteria

| ID | Criterion | Status | Evidence or gap |
|---|---|---|---|
| A1 | Reproducible baseline report linked to the exact commit and commands; raw measurements retained | Partially covered | Commit and raw outputs are retained and verified, including the 2B, 2C and 2D inventories (section 11.3). Commands are in the plan JSON and manifests (argv). Packaging and verification are in section 19 and in the bundle README |
| A2 | Clear separation of measured, modeled and speculative figures | Partially covered | Labels are applied throughout, including the derived per-route, per-lookup, per-execution and per-host figures (section 3). No modeled savings or speculative figures appear. |
| A3 | Short ranked hot-path list with per-path call counts and share of workload | Partially covered | Ranked list with shares and denominators (section 23.12). Fixture executions are directly counted (`runs-*/hour`, section 23.10); function invocation counts are inferred from source and labelled as such. CPU leaf samples are not call counts. Per-path CPU call counts cannot be obtained from CPU profiles |
| A4 | No user-visible behaviour or probe-semantic change | Measured and verified (by diff) | Change surface from base to candidate: 15 test files and 2 docs files; no production code changed. Slots 2B, 2C and 2D used the same frozen candidate. Behaviour tests: check.sh fails on the candidate in the contrib package (section 11.1) |

### 18.3 Constraints

| ID | Constraint | Status | Evidence or gap |
|---|---|---|---|
| C1 | Synthetic ns/op is not real-user latency | Measured and verified | Labels in sections 3 to 5 and 20 to 22. 2C and 2D figures are synthetic by construction |
| C2 | No hard CI wall-time threshold | Satisfied for this candidate's changes (conductor decision) | Retained disclosure, not modified: the base tree's `budget_test.go` asserts measured elapsed time (`TestHealthyRunStaysInsideItsBudget` against `DefaultProbeTimeout/4`, line 516; stall and attempt assertions at lines 669 to 677 and 727 to 729). `check.sh` runs `go test ./...`. Project notes record CI failures of the healthy-run test, which were not re-verified here. The candidate's added test lines contain no assertion on a measured duration |
| C3 | Preserve diagnostic, freshness, exit-code and reporting contracts | Measured and verified (by diff) | No production change (A4) |

### 18.4 Quantified deliverables

| ID | Requirement | Status | Evidence or gap |
|---|---|---|---|
| D1 | 10 independent repetitions per arm for the 721-pass loopback scenario (stable, fresh, forced, invalidation) | Measured and verified | 1A and 1B: six arms x 10 reps. 1C-clean: two arms x 10 reps. Slots 2B, 2C and 2D: 10 reps per arm, but they are not the 721-pass loopback scenario |
| D2 | p50 and p95 latency, ms per pass | Measured and verified | Watch: 1A process-mean percentiles (section 5.1) and 1B within-run per-pass percentiles, summarized across runs (section 5.5, instrumented). PMTU as before. 2B to 2D report ns/op per op (section 3); no per-pass percentiles |
| D3 | CPU seconds per hour | Measured and verified (Watch) | Watch window CPU (section 5.3). 2B to 2D report whole-process CPU per process, not per hour |
| D4 | Allocated bytes per hour | Measured and verified (Watch) | Section 5.2. 2B to 2D report B/op per op |
| D5 | Allocations per pass | Measured and verified | Section 5.4: allocs/hour divided by 721 (the 721-pass window), with allocs/op at N = 720 shown alongside. 2B to 2D report allocs/op per op |
| D6 | Peak RSS, MiB | Measured and verified | 1A, 1C, 2A, and now 2B, 2C and 2D per process (sections 20 to 22). Not allocated memory |
| D7 | Syscalls per pass, where available | Partially covered | SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured per added pass (section 24) |
| D8 | At least five ranked CPU and five allocation hotspots, with percentages | Measured and verified | For stable/incremental: five CPU leaves, five allocation-byte sites and five allocation-object sites, with denominators (section 23.12). Other arms in `hotspots.tsv`. 2B to 2D not profiled |
| D9 | Three workload sizes (small, representative, stress) for route fan-out, TUI rows and multi-profile | Partially covered | Route fan-out: 10, 100 and 1000 IPv6 routes per dump, measured (2B, section 20). TUI rows: 4, 24 and 254 LAN hosts and 14, 200 and 5000 buffered lines, synthetic (2D, section 22). Multi-profile: 1, 4 and 8 synthetic components with fake probes (2C, section 21); no real profile. Watch has one size only |
| D10 | Repeatability (range or CV); spread above 10 % triggers investigation | Partially covered | CV and ranges reported for every dataset and flags raised (sections 7 and 20 to 22). No 2D arm exceeds 10 % CV. 2B and 2C flagged rows are listed in their sections. Causes not identified |
| D11 | Before and after deltas for follow-ups | Not applicable | This issue has no follow-up optimization. No delta is claimed |
| D12 | Historical results as reference only | Measured and verified (as context) | Section 9.1. Cross-version and cross-host differences are not optimization results |

### 18.5 Syscalls-per-pass requirement (row SYS)

- **Requirement.** Syscall and socket counts per pass for each Watch scenario (stable, fresh, forced, outage/recovery and route invalidation). The same requirement applies to route/netlink, PMTU, headless and TUI when their slots run. It comes from scope item S2d and deliverable D7 ("syscalls/pass where available").
- **Status: partially covered.** SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured for the Watch stable arms (section 24). The original collector pairing is FAILED and is not reported as successful.
- **What exists, and why it does not satisfy the requirement.**
  - 2A audits: one whole-process strace per PMTU arm, limited to the 2A filter (section 15.1). They are counts for the whole process, one run per arm, not per pass.
  - 2C audit: one whole-process strace per trace of the headless and profile binaries, with the broader network class (section 15.2). These are call records for whole processes, not per pass.
  - Slot 3A recovery (section 24): whole-process `strace -f -c` counts for all syscalls by category, for the six Watch arms at N=720 and both stable arms at N=360, plus per-pass estimates for stable arms. These are whole-process estimates, not per-pass measurements, and the collector pairing is FAILED.
  - 1A, 1B, 1C and 1C-clean: the environment records state `strace=none`. Timed runs were untraced by design. The 2B, 2C and 2D timed-run provenance lists no tracing wrapper.
  - The collector's `--strace` mode counts syscalls for the whole process (`strace -f -c`). It produces no per-pass values.
  - Whole-process counts and network audit traces are therefore not treated as per-pass syscall counts.
- **Design status.** No per-pass syscall measurement design is proposed or authorized in this report. SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured (section 24).
- **Authorization.** No additional syscall-per-pass measurement is authorized in this report.

### 18.6 Documented limitations by lane (accepted for this baseline)

| Lane | Scope | Affected rows |
|---|---|---|
| D | Public-network route and netlink behaviour; dual-stack routing on the host; route change during a run (documented limitations) | S4, S9 (part), D9 (part) |
| C | Real-network one-shot and profile; public DNS timing; representative profile against real endpoints (documented limitations) | S3, S6, D9 (part) |
| F | TrueColor styling (deferred); terminal flush; perceived latency (documented limitations) | S7 (part) |
| 3A | Analysis-only recovery v2.2 accepted for publication; collector pairing FAILED and not reported as successful | not assigned to a row |
| All | SYS: exact per-pass syscall attribution (row SYS) | qualified coverage through whole-process syscall totals and differential estimates (section 24); exact per-pass attribution was not measured |

### 18.7 Summary

Measured and verified: S1, S10, A4 (by diff), C1, C3 (by diff), D1, D2, D4, D5, D6, D8, D12. Satisfied for this candidate's changes (conductor decision): C2; the existing budget-test disclosure is retained (18.3).
Partially covered: S2b, S2d, D7 (SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured), S2c, S3, S4, S5, S6, S7, S8, S9, S11, A1, A2, A3, D9, D10.
SYS: qualified coverage through whole-process syscall totals and differential estimates; exact per-pass attribution was not measured. The qualified evidence above is accepted.
Slot 3A: analysis-only recovery accepted for publication; collector pairing FAILED (section 24); not assigned to a matrix row.
Not applicable: D11.

## 19. Packaging, verification and CI validation

Packaging (done, as recorded in the bundle):

- The archive is `evidence.tar.gz` in this directory. The archive does not contain REPORT.md or README.md, so these documents are not covered by its checksums, and there is no circular checksum dependency.
- Normalization was applied to every published file: the username and home directory were removed, host interface names and addresses were replaced with placeholders, background-application names were replaced with "desktop user applications observed", and session identifiers were removed.
- Pre-normalization counts, from the analysis: the username appeared in 100 evidence files (1A, 1B, 1C-clean and 2A), the home-directory path in 100, and one file named the desktop applications observed. Slots 2B, 2C and 2D and the I caller-attribution directory had the same categories.
- Privacy result for the final bundle: `residual_scan.py` reports 29 residual files, all categorized, with 0 problems. The account name appears in no file. `/home/` appears only in scanner patterns and in one rule sentence, not as a residual path.
- Evidence outside the repository is referenced by name only in this report. No absolute cache path is used as a link.

Validation of the integrated candidate (numeric exit statuses; each item names the commit it ran on):

1. `TestNoEmDashInTrackedTextFiles` (em-dash guard): exit 0 on `f596849a`. REPORT.md and README.md contain no em dashes. The archive is binary to git, so the guard skips it.
2. Documentation link tests and docs-site Go tests (`go test . ./cmd/docsite/...`): exit 0 on `f596849a`. The stager reads only top-level `docs/*.md`, so it does not publish this directory. A full docsite build needs the wiki sibling, which is not present here, so it was not run.
3. `./scripts/check.sh`: exit 1 on `f596849a`. The failing tests are the two in `contrib/frr-correlation/capture` (section 11.1), with the same messages as the archived `82ec792e` run. The script does not run the bundle verifier, which is why README.md carries the verification commands.
4. The exhaustive gate in `docs/validation.md` was run in part. Integration tests for app, diagnostic, peer and simulation: exit 0 (`080b7006`); diagnostic integration and `go vet -tags integration` on the same package: exit 0 (`f596849a`). Race-integration on the same packages: exit 0 (`080b7006`). Netns route subset: exit 0 (`080b7006`; 7 pass, 1 skip). Collector unit tests: exit 0, 61 tests (`080b7006`). golangci-lint, default tags: exit 0, 0 issues (`f596849a`). golangci-lint, integration tags: exit 1, 10 issues, 8 pre-existing and 2 G703 (item 7; `f596849a`). govulncheck: exit 0 (`080b7006`). GoHawk: exit 0 (`080b7006`). The acceptance suite has no tests on Linux. Fuzz targets were not run, and no fuzzed code changed.
5. The archive is 14,959,899 bytes, below GitHub's 50 MB warning. No size limit applies.
6. Commit messages carry no attribution trailers and no em dashes. The PR body is outside this report.
7. Integration-tag lint, two G703 findings, both gosec taint checks: `watch_hour_profile_integration_test.go:44:23` (the CPU profile output path) and `:39:23` (the profile directory creation). Both derive their path from the profile directory environment variable. `filepath.Clean` does not satisfy the rule. The sanitizers that would satisfy it reject some directory paths, which would change which profile directories the harness accepts, so the findings are left unchanged. Of the five findings named in review, four are fixed in test commits (`c0b13994` G301, `8540bd58` G304, `1010215c` G104, `f596849a` G101). The G703 at line 44 is not fixed. Commit `8540bd58`'s message names it, which is an error in that message, and history is not rewritten. The eight pre-existing findings are not changed.

## 20. Route and netlink (slot 2B)

Source: `runs/slot2B/`, three collections: parse-only (40 runs), host-loopback (20 runs) and namespace (210 runs). Each REPORT regenerates byte for byte from the raw evidence, and the inventory has 634 of 634 entries verified (section 11.3). Benchmark time (ns/op, B/op, allocs/op) comes from Go's timer and excludes the namespace prepare step and the calibration run. Whole-process figures (wall, CPU, RSS) include setup and the `ip` children. Per-arm tables below include the resource columns from the same reports. Arm names are shown without the `Benchmark` prefix.

### 20.1 Mocked parse (no socket, no kernel call)

Denominators: one op is one parse of one IPv6 dump of the tier (10, 100 or 1000 routes). `BenchmarkRouteMockedLookupParse` is one lookup reply.

- Dump parse, p50 per op: small 539.4 ns (53.9 ns per route), representative 3103.5 ns (31.0 ns per route), stress 33875 ns (33.9 ns per route). Per-route values are descriptive.
- Lookup parse, p50: 249.1 ns, 4 allocs and 208 B per op.
- Allocations per op: 9, 12 and 15 for the dump tiers (small, representative, stress), and B/op p50 1248, 9568 and 70496.
- Throughput (MB/s, p50): 1186.5 (small), 2100.8 (representative), 1889.6 (stress).
- CV flags: all three dump tiers (ns/op 14.4, 31.2 and 22.5 %), MB/s (14.6, 34.1 and 29.7 %) and the lookup parse (13.4 %).

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| RouteMockedDumpParse/small | 20000 | 0.5 | 0.6 | 0.4, 0.7 | 14.4 (investigate) | 1248 [1248, 1248] | 9 [9, 9] | MB/s 1186.5 [981.1, 1537.2] | 0.016 [0.014, 0.019] | 0.02 [0.02, 0.03] | 24.3 [24.1, 24.3] |  |
| RouteMockedDumpParse/representative | 20000 | 3.1 | 4.6 | 1.7, 4.8 | 31.2 (investigate) | 9568 [9568, 9568] | 12 [12, 12] | MB/s 2100.8 [1329.8, 3701.1] | 0.069 [0.040, 0.106] | 0.13 [0.07, 0.19] | 24.3 [24.3, 24.3] |  |
| RouteMockedDumpParse/stress | 20000 | 33.9 | 41.6 | 18.3, 41.6 | 22.5 (investigate) | 70496 [70496, 70497] | 15 [15, 15] | MB/s 1889.6 [1537.3, 3505.7] | 0.685 [0.373, 0.841] | 1.41 [0.78, 1.73] | 24.3 [24.3, 24.3] |  |
| RouteMockedLookupParse | 20000 | 0.2 | 0.3 | 0.2, 0.3 | 13.4 (investigate) | 208 [208, 208] | 4 [4, 4] | - | 0.010 [0.009, 0.011] | 0.01 [0.01, 0.01] | 24.3 [24.3, 24.3] |  |

### 20.2 Host-loopback lookups (host kernel netlink, read only)

Denominator: one op is 16 lookups. `uncached` is 16 independent lookups; `per-pass` is one pass with a fresh per-pass lookup set, 16 lookups through it. The gap between the two rows is the interface reads a pass no longer repeats (benchmark source comment). The numbers are for loopback only.

- `uncached`: 4521.3 us per op, which is 282.6 us per lookup. CV 7.4 %. 1266 allocs per op.
- `per-pass`: 1022.2 us per op, which is 63.9 us per lookup. CV 22.5 % (flagged). 282 allocs per op.
- Process wall, p50: uncached 2.267 s, per-pass 0.519 s.

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| RouteLookupsOneEgress/uncached | 500 | 4521.3 | 5093.5 | 4025.6, 5164.3 | 7.4 | 2653640 [2653520, 2653740] | 1266 [1266, 1266] | - | 2.267 [2.020, 2.587] | 2.57 [2.35, 2.97] | 24.0 [23.9, 24.0] |  |
| RouteLookupsOneEgress/per-pass | 500 | 1022.2 | 1128.3 | 474.1, 1157.0 | 22.5 (investigate) | 1162540 [1162360, 1162640] | 282 [282, 282] | - | 0.519 [0.242, 0.586] | 0.86 [0.34, 0.98] | 23.9 [23.9, 24.0] |  |

### 20.3 Namespace lookups, passes and default inventories (kernel netlink in a namespace)

Fixture (benchmark source): dummy devices in a fresh user and network namespace; main-table default via `.1` and `::1` on `d0`; table 100 default on `d1`; rules send bound sources to table 100; the tier's extra specific routes (`d2`) are IPv4 /24 and IPv6 /64 in the main table; documentation address ranges; nothing is dialed.

- `Lookup` (one uncached lookup per op): p50 ranges from 177.5 to 193.8 us across the 12 lookup arms (four per tier). Allocs 81 to 85 per op.
- `Pass` (16 lookups and two default inventories per op): p50 1235.1 us (small), 1644.0 us (representative), 3383.4 us (stress). CV 17.4, 10.7 and 14.8 % (flagged). Allocs 490, 686 and 1722 per op.
- `Defaults` ipv4 (one IPv4 inventory per op): p50 23.0 us (small), 156.4 us (representative), 1266.0 us (stress). Allocs 26, 122 and 1029 per op. CV 27.3 and 22.4 % flagged at small and representative.
- `Defaults` ipv6 (one IPv6 inventory per op): p50 172.4 us (small, inventory-ok 1, dump 2920 bytes), 250.0 us (representative, inventory-ok 1, dump 13360 bytes), 326.3 us (stress, inventory-ok 0, dump 117760 bytes). Allocs 109, 209 and 337 per op.
- Peak RSS p50 is 24.4 MiB in every namespace arm. Process wall p50 ranges from 0.04 s (small IPv4 defaults) to 1.72 s (stress passes).

Stress IPv6 finding. In all 10 repetitions the stress IPv6 inventory returned no default route (`inventory-ok` 0). In the frozen source, `readRouteDump` returns the error `route dump exceeds reply budget` when a dump reaches `netlinkReplyMax` (64 KiB, 65536 bytes; `route_linux.go:36` and `route_linux.go:644` to 645), and `defaultRoutesFor` discards that error and returns nil (`route_linux.go:450` to 452). The benchmark records `dump-bytes` (117760) and an empty inventory, but does not capture the error value. The budget cause is therefore inferred from the source and the dump size; it was not directly measured. The 326.3 us p50 of `Defaults/stress/ipv6` therefore times an empty result. It is not comparable with the successful IPv6 inventories at small (172.4 us) and representative (250.0 us). `Pass/stress` makes the same IPv6 call on the same fixture; by inference its IPv6 leg is also empty, but the arm does not record the result, so this is not measured.

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| RouteNetnsLookup/small/v4-bound | 2000 | 184.0 | 202.1 | 137.6, 202.4 | 15.3 (investigate) | 166223 [166208, 166255] | 84 [84, 84] | - | 0.387 [0.290, 0.425] | 0.61 [0.46, 0.67] | 24.4 [24.2, 24.4] |  |
| RouteNetnsLookup/small/v4-unbound | 2000 | 187.3 | 203.8 | 128.8, 204.1 | 11.9 (investigate) | 166156 [166133, 166194] | 81 [81, 81] | - | 0.393 [0.277, 0.428] | 0.62 [0.44, 0.67] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/small/v6-bound | 2000 | 185.8 | 200.3 | 57.2, 202.4 | 24.1 (investigate) | 166807 [166788, 166819] | 85 [85, 85] | - | 0.391 [0.132, 0.429] | 0.61 [0.20, 0.68] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/small/v6-unbound | 2000 | 182.4 | 199.4 | 48.2, 199.7 | 26.5 (investigate) | 166700 [166679, 166730] | 82 [82, 82] | - | 0.384 [0.111, 0.419] | 0.60 [0.17, 0.65] | 24.4 [24.4, 24.4] |  |
| RouteNetnsPass/small | 500 | 1235.1 | 1375.5 | 847.4, 1401.4 | 17.4 (investigate) | 1289010 [1288880, 1289120] | 490 [490, 490] | - | 0.636 [0.442, 0.721] | 1.06 [0.72, 1.18] | 24.4 [24.4, 24.4] |  |
| RouteNetnsDefaults/small/ipv4 | 1000 | 23.0 | 36.1 | 17.7, 36.8 | 27.3 (investigate) | 10988 [10988, 10993] | 26 [26, 26] | - | 0.041 [0.031, 0.053] | 0.05 [0.04, 0.06] | 24.4 [24.4, 24.4] |  |
| RouteNetnsDefaults/small/ipv6 | 2000 | 172.4 | 195.2 | 140.0, 195.8 | 11.5 (investigate) | 109390 [109359, 109394] | 109 [109, 109] | dump-bytes 2920 [2920, 2920]; inventory-ok 1 [1, 1] | 0.364 [0.299, 0.408] | 0.48 [0.39, 0.54] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/representative/v4-bound | 2000 | 189.0 | 200.8 | 157.3, 201.5 | 8.6 | 166230 [166209, 166242] | 84 [84, 84] | - | 0.400 [0.335, 0.426] | 0.63 [0.52, 0.66] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/representative/v4-unbound | 2000 | 189.0 | 203.1 | 166.0, 204.1 | 6.1 | 166158 [166139, 166206] | 81 [81, 81] | - | 0.398 [0.352, 0.431] | 0.63 [0.55, 0.68] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/representative/v6-bound | 2000 | 193.8 | 204.3 | 149.5, 204.3 | 10.9 (investigate) | 166808 [166791, 166834] | 85 [85, 85] | - | 0.407 [0.319, 0.429] | 0.65 [0.50, 0.67] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/representative/v6-unbound | 2000 | 187.1 | 195.7 | 131.8, 197.7 | 12.1 (investigate) | 166688 [166673, 166712] | 82 [82, 82] | - | 0.394 [0.283, 0.414] | 0.62 [0.44, 0.65] | 24.4 [24.4, 24.4] |  |
| RouteNetnsPass/representative | 500 | 1644.0 | 1749.5 | 1282.5, 1755.6 | 10.7 (investigate) | 1437820 [1437660, 1437960] | 686 [686, 686] | - | 0.840 [0.660, 0.898] | 1.33 [1.03, 1.43] | 24.4 [24.4, 24.4] |  |
| RouteNetnsDefaults/representative/ipv4 | 1000 | 156.4 | 185.3 | 74.6, 193.6 | 22.4 (investigate) | 94695 [94684, 94700] | 122 [122, 122] | - | 0.177 [0.092, 0.212] | 0.22 [0.11, 0.26] | 24.4 [24.4, 24.4] |  |
| RouteNetnsDefaults/representative/ipv6 | 2000 | 250.0 | 283.2 | 81.8, 288.3 | 25.6 (investigate) | 174234 [174200, 174259] | 209 [209, 209] | dump-bytes 13360 [13360, 13360]; inventory-ok 1 [1, 1] | 0.519 [0.182, 0.599] | 0.72 [0.25, 0.83] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/stress/v4-bound | 2000 | 188.0 | 193.4 | 165.3, 194.5 | 5.0 | 166226 [166188, 166241] | 84 [84, 84] | - | 0.406 [0.362, 0.421] | 0.63 [0.56, 0.66] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/stress/v4-unbound | 2000 | 188.1 | 206.0 | 158.9, 208.3 | 8.2 | 166162 [166139, 166177] | 81 [81, 81] | - | 0.404 [0.347, 0.449] | 0.62 [0.54, 0.69] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/stress/v6-bound | 2000 | 177.5 | 199.2 | 53.4, 199.2 | 26.8 (investigate) | 166807 [166774, 166835] | 85 [85, 85] | - | 0.379 [0.131, 0.436] | 0.59 [0.19, 0.68] | 24.4 [24.4, 24.4] |  |
| RouteNetnsLookup/stress/v6-unbound | 2000 | 192.6 | 205.5 | 105.1, 207.9 | 22.4 (investigate) | 166697 [166670, 166713] | 82 [82, 82] | - | 0.420 [0.234, 0.449] | 0.65 [0.36, 0.70] | 24.4 [24.4, 24.4] |  |
| RouteNetnsPass/stress | 500 | 3383.4 | 3708.2 | 2181.9, 3747.7 | 14.8 (investigate) | 2237900 [2237760, 2238080] | 1722 [1722, 1722] | - | 1.722 [1.128, 1.908] | 2.38 [1.55, 2.60] | 24.4 [24.4, 24.4] |  |
| RouteNetnsDefaults/stress/ipv4 | 1000 | 1266.0 | 1407.3 | 1157.2, 1427.1 | 6.3 | 837037 [837031, 837042] | 1029 [1029, 1029] | - | 1.301 [1.193, 1.453] | 1.58 [1.45, 1.77] | 24.4 [24.4, 24.4] |  |
| RouteNetnsDefaults/stress/ipv6 | 2000 | 326.3 | 357.4 | 232.3, 367.2 | 13.4 (investigate) | 230208 [230205, 230211] | 337 [337, 337] | dump-bytes 117760 [117760, 117760]; inventory-ok 0 [0, 0] | 0.693 [0.493, 0.758] | 0.85 [0.61, 0.93] | 24.4 [24.4, 24.4] |  |

### 20.4 Scope of the 2B result

- Route fan-out: three tiers (10, 100 and 1000 IPv6 routes per dump, and the matching extra specific routes in the namespace).
- Not measured: public routes, dual-stack routing on the host, a route change during a run, and netlink contention from other processes beyond the `procs_running` column.
- CV flags: 7 parse-only rows, 1 host-loopback row and 16 namespace rows. Causes are not identified.

## 21. Headless and profile orchestration (slot 2C)

Source: `2C/runs-v4/20261202T044354Z/`: fake app arms (220 runs), loopback arms (50 runs), diag arms (60 runs) and the syscall audit (38 traces). The inventory has 806 of 806 entries verified and all three REPORT files regenerate byte for byte (section 11.3). Collector and audit tool hashes are in section 1.

### 21.1 Fake-probe orchestration (app-fake and diag)

Every probe body is replaced by a fixed result, so no network is used. The timed region is graph build, scheduling, interpretation, reporting and encoding. These are not real-network timings.

- One-shot (2000 ops, p50 per op): target-tcp json 141.8 us and save 293.5 us; all-local-rows json 382.4 us and save 760.3 us.
- Stages (10000 ops, p50 per stage, one all-local-rows run): graph 7.1 us, schedule 104.7 us, interpret 1.4 us, report 1.6 us, snapshot 11.9 us, encode 9.1 us.
- Built-in profiles (p50 per op, json and text): ssh (1 component) 199.2 and 129.4 us; web (2 components) 278.5 and 224.0 us; github (4 components) 560.9 and 229.9 us.
- Synthetic plans (p50 per op, json and text): 1 component 109.7 and 108.3 us; 4 components 401.6 and 230.0 us; 8 components 371.9 and 253.0 us.
- Non-monotone scaling: in the synthetic JSON arms the eight-component arm is faster than the four-component arm (371.9 against 401.6 us p50). The text arms are monotone. No cause is claimed.

### 21.2 Pass components and shared observations (diag)

Denominators: one op is one profile pass. `executions/pass` and `nodes/pass` are counter values per pass. Per-execution values are derived by dividing ns/op by executions per pass; they are not measured.

| components | shared | executions/pass | nodes/pass | ns/op p50 (us) per pass | derived us per execution | B/op p50 | allocs/op p50 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | false | 10 | 10 | 81.8 | 8.18 | 28793 | 239 |
| 1 | true | 10 | 10 | 96.0 | 9.60 | 31209 | 247 |
| 4 | false | 40 | 40 | 126.2 | 3.16 | 115200 | 953 |
| 4 | true | 31 | 40 | 133.3 | 4.30 | 119632 | 979 |
| 8 | false | 80 | 80 | 197.7 | 2.47 | 230276 | 1905 |
| 8 | true | 59 | 80 | 212.8 | 3.61 | 237395 | 1955 |

Shared observations reduce the number of probe executions per pass (40 to 31 at four components, 80 to 59 at eight), while nodes per pass are unchanged. In this run the p50 pass time is higher with sharing at four and eight components. Both facts are recorded; neither is explained. Because the probe bodies are fake, these timings describe graph and scheduler cost only. They are not evidence of a real-network speedup or slowdown.

### 21.3 Loopback arms (real sockets on 127.0.0.1)

These arms open listeners that the process owns on 127.0.0.1, which accept and close at once, so the target check passes against a local socket. They run with `--no-reference-egress`, and profiles use only the synthetic loopback plans; the built-in profiles name public hosts and are not benchmarked here.

- One-shot, p50 per op: target-tcp 1.817 ms; all-local-rows 2.507 ms.
- Profile orchestration, p50 per op: 1 component 2.438 ms; 4 components 2.719 ms; 8 components 5.570 ms.
- Process wall, p50: 0.587 s, 0.788 s, 0.769 s, 0.855 s and 1.713 s, in the same order.

### 21.4 Public DNS

The benchmark harness sets the public resolver (`DefaultPublicDNS`) and marks it as netdoc's choice (`publicDNSAuto`). Under the reference-egress policy, the public resolver row is reference egress when netdoc chose the resolver. The one-shot and loopback arms pass `--no-reference-egress`, so the row is policy-skipped there. The fake profile arms set the same fields without that flag, and whether their graphs contain the row was not traced. No 2C arm times a real public DNS query, so the cost of that row is not measured.

### 21.5 Syscall audit and CV

- The 2C syscall audit is described in section 15.2. It shows no wildcard bind and no connect outside 127.0.0.1, and every `sendto` targets a netlink socket.
- CV flags (investigate): 21 fake app ns/op rows, 2 diag rows and 3 loopback rows. Causes are not identified.

### 21.6 Per-arm tables (all measured arms)

Fake app arms (22):

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| HeadlessOneShot/size=target-tcp/output=json | 2000 | 141.8 | 190.3 | 120.7, 205.4 | 16.6 (investigate) | 83982 [83968, 84015] | 752 [752, 752] | - | 0.316 [0.272, 0.441] | 0.56 [0.46, 0.79] | 24.7 [24.6, 25.1] |  |
| HeadlessOneShot/size=target-tcp/output=save | 2000 | 293.5 | 377.9 | 223.1, 402.2 | 19.5 (investigate) | 92344 [92321, 92365] | 791 [791, 791] | - | 0.621 [0.480, 0.844] | 0.86 [0.66, 1.17] | 24.8 [24.5, 25.1] |  |
| HeadlessOneShot/size=all-local-rows/output=json | 2000 | 382.4 | 440.0 | 219.6, 445.1 | 21.7 (investigate) | 96793 [96730, 96853] | 807 [807, 807] | - | 0.805 [0.469, 0.921] | 1.49 [0.85, 1.69] | 24.6 [24.4, 24.7] |  |
| HeadlessOneShot/size=all-local-rows/output=save | 2000 | 760.3 | 930.4 | 454.8, 961.6 | 23.4 (investigate) | 112526 [112427, 112631] | 872 [872, 872] | - | 1.557 [0.946, 1.965] | 2.30 [1.38, 2.93] | 24.7 [24.5, 24.9] |  |
| HeadlessStages/graph | 10000 | 7.1 | 9.1 | 4.5, 9.1 | 26.2 (investigate) | 8377 [8377, 8378] | 69 [69, 69] | - | 0.105 [0.075, 0.125] | 0.20 [0.13, 0.24] | 24.4 [24.4, 24.4] |  |
| HeadlessStages/schedule | 10000 | 104.7 | 110.6 | 82.5, 111.5 | 10.9 (investigate) | 13661 [13659, 13663] | 98 [98, 98] | - | 2.385 [1.977, 2.510] | 3.70 [2.89, 3.97] | 24.4 [24.4, 24.4] |  |
| HeadlessStages/interpret | 10000 | 1.4 | 1.7 | 1.3, 1.8 | 11.2 (investigate) | 51 [51, 51] | 2 [2, 2] | - | 0.044 [0.041, 0.054] | 0.05 [0.05, 0.06] | 24.4 [24.4, 24.4] |  |
| HeadlessStages/report | 10000 | 1.6 | 1.8 | 1.5, 1.9 | 6.7 | 4993 [4993, 4994] | 5 [5, 5] | - | 0.047 [0.046, 0.056] | 0.08 [0.08, 0.10] | 24.4 [24.4, 24.5] |  |
| HeadlessStages/snapshot | 10000 | 11.9 | 14.3 | 7.9, 15.1 | 18.7 (investigate) | 6713 [6712, 6714] | 30 [30, 30] | - | 0.155 [0.112, 0.188] | 0.25 [0.18, 0.30] | 24.4 [24.4, 24.7] |  |
| HeadlessStages/encode | 10000 | 9.1 | 9.9 | 6.5, 10.0 | 12.2 (investigate) | 2340 [2339, 2341] | 3 [3, 3] | - | 0.120 [0.093, 0.141] | 0.14 [0.11, 0.16] | 24.4 [24.4, 24.4] |  |
| ProfileOrchestration/builtin=ssh/components=1/output=json | 2000 | 199.2 | 235.7 | 153.7, 237.1 | 13.5 (investigate) | 23312 [23208, 23360] | 110 [109, 110] | - | 0.433 [0.337, 0.509] | 0.74 [0.57, 0.87] | 24.4 [24.4, 24.4] |  |
| ProfileOrchestration/builtin=ssh/components=1/output=text | 2000 | 129.4 | 179.4 | 75.9, 183.5 | 25.0 (investigate) | 23058 [22902, 23316] | 136 [136, 136] | - | 0.288 [0.182, 0.399] | 0.50 [0.29, 0.70] | 24.4 [24.4, 24.4] |  |
| ProfileOrchestration/builtin=web/components=2/output=json | 2000 | 278.5 | 340.1 | 195.7, 352.0 | 17.3 (investigate) | 46454 [46245, 46631] | 208 [208, 209] | - | 0.588 [0.429, 0.740] | 1.15 [0.81, 1.49] | 24.4 [24.4, 24.6] |  |
| ProfileOrchestration/builtin=web/components=2/output=text | 2000 | 224.0 | 280.3 | 86.1, 307.0 | 28.3 (investigate) | 45992 [45521, 46571] | 249 [249, 250] | - | 0.482 [0.205, 0.651] | 1.01 [0.36, 1.37] | 24.4 [24.4, 24.5] |  |
| ProfileOrchestration/builtin=github/components=4/output=json | 2000 | 560.9 | 573.7 | 251.2, 575.5 | 29.5 (investigate) | 102098 [99815, 103772] | 398 [397, 398] | - | 1.156 [0.536, 1.183] | 3.37 [1.34, 3.51] | 24.5 [24.4, 25.1] |  |
| ProfileOrchestration/builtin=github/components=4/output=text | 2000 | 229.9 | 336.3 | 150.9, 350.7 | 29.9 (investigate) | 93492 [91584, 95461] | 464 [463, 464] | - | 0.490 [0.341, 0.732] | 1.30 [0.75, 2.14] | 25.0 [24.6, 25.6] |  |
| ProfileOrchestration/synthetic=1/components=1/output=json | 2000 | 109.7 | 171.8 | 55.5, 181.8 | 37.7 (investigate) | 16561 [16506, 16583] | 100 [100, 100] | - | 0.248 [0.143, 0.400] | 0.40 [0.21, 0.68] | 24.4 [24.4, 24.5] |  |
| ProfileOrchestration/synthetic=1/components=1/output=text | 2000 | 108.3 | 145.2 | 52.2, 151.8 | 34.5 (investigate) | 16557 [16310, 16751] | 128 [128, 128] | - | 0.247 [0.134, 0.341] | 0.41 [0.20, 0.58] | 24.4 [24.4, 24.4] |  |
| ProfileOrchestration/synthetic=4/components=4/output=json | 2000 | 401.6 | 440.8 | 173.8, 444.6 | 35.6 (investigate) | 61047 [59829, 61731] | 330 [329, 331] | - | 0.836 [0.381, 0.922] | 2.17 [0.82, 2.41] | 24.4 [24.4, 25.1] |  |
| ProfileOrchestration/synthetic=4/components=4/output=text | 2000 | 230.0 | 300.9 | 127.9, 307.2 | 26.9 (investigate) | 62253 [60670, 63107] | 398 [398, 398] | - | 0.497 [0.286, 0.646] | 1.23 [0.60, 1.73] | 24.6 [24.4, 25.0] |  |
| ProfileOrchestration/synthetic=8/components=8/output=json | 2000 | 371.9 | 425.3 | 294.8, 425.4 | 14.1 (investigate) | 133412 [132357, 134643] | 635 [634, 635] | - | 0.775 [0.621, 0.886] | 2.70 [1.96, 3.21] | 25.1 [24.9, 25.4] |  |
| ProfileOrchestration/synthetic=8/components=8/output=text | 2000 | 253.0 | 287.8 | 206.2, 288.0 | 11.0 (investigate) | 126375 [124712, 127444] | 757 [756, 757] | - | 0.548 [0.444, 0.612] | 1.77 [1.32, 2.07] | 25.4 [25.0, 25.9] |  |

Diag arms (6):

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| ProfilePassComponents/components=1/shared=false | 2000 | 81.8 | 118.7 | 38.0, 123.6 | 28.5 (investigate) | 28793 [28778, 28805] | 239 [239, 239] | executions/pass 10 [10, 10]; nodes/pass 10 [10, 10] | 0.171 [0.082, 0.257] | 0.27 [0.11, 0.42] | 24.3 [24.2, 24.3] |  |
| ProfilePassComponents/components=1/shared=true | 2000 | 96.0 | 144.3 | 86.7, 152.9 | 20.7 (investigate) | 31209 [31203, 31222] | 247 [247, 247] | executions/pass 10 [10, 10]; nodes/pass 10 [10, 10] | 0.199 [0.181, 0.313] | 0.32 [0.29, 0.53] | 24.3 [24.3, 24.3] |  |
| ProfilePassComponents/components=4/shared=false | 2000 | 126.2 | 142.6 | 108.3, 151.0 | 9.4 | 115200 [115179, 115214] | 953 [953, 953] | executions/pass 40 [40, 40]; nodes/pass 40 [40, 40] | 0.260 [0.223, 0.309] | 0.77 [0.57, 0.96] | 24.3 [24.3, 24.3] |  |
| ProfilePassComponents/components=4/shared=true | 2000 | 133.3 | 143.8 | 122.5, 146.7 | 5.4 | 119632 [119620, 119647] | 979 [979, 979] | executions/pass 31 [31, 31]; nodes/pass 40 [40, 40] | 0.274 [0.251, 0.300] | 0.84 [0.75, 0.94] | 24.3 [24.3, 24.3] |  |
| ProfilePassComponents/components=8/shared=false | 2000 | 197.7 | 206.9 | 182.8, 208.1 | 4.4 | 230276 [230259, 230282] | 1905 [1905, 1905] | executions/pass 80 [80, 80]; nodes/pass 80 [80, 80] | 0.403 [0.373, 0.422] | 1.54 [1.36, 1.65] | 24.3 [24.3, 24.3] |  |
| ProfilePassComponents/components=8/shared=true | 2000 | 212.8 | 227.1 | 197.1, 230.5 | 5.2 | 237395 [237385, 237411] | 1955 [1955, 1956] | executions/pass 59 [59, 59]; nodes/pass 80 [80, 80] | 0.432 [0.401, 0.469] | 1.72 [1.59, 1.90] | 24.3 [24.3, 24.3] |  |

Loopback arms (5):

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| HeadlessOneShotLoopback/size=target-tcp | 300 | 1817.2 | 2118.2 | 1379.8, 2145.1 | 11.9 (investigate) | 576766 [575016, 579481] | 1253 [1252, 1254] | - | 0.587 [0.448, 0.683] | 0.78 [0.60, 0.94] | 24.1 [24.1, 24.5] |  |
| HeadlessOneShotLoopback/size=all-local-rows | 300 | 2506.6 | 3446.9 | 1893.0, 3457.5 | 20.7 (investigate) | 605644 [601780, 607280] | 1277 [1276, 1278] | - | 0.788 [0.604, 1.081] | 1.16 [0.87, 1.73] | 24.3 [24.1, 24.6] |  |
| ProfileOrchestrationLoopback/components=1 | 300 | 2437.5 | 2835.6 | 1789.1, 2905.6 | 15.0 (investigate) | 536572 [532856, 542160] | 676 [674, 678] | - | 0.769 [0.572, 0.907] | 1.13 [0.83, 1.41] | 24.3 [24.1, 24.6] |  |
| ProfileOrchestrationLoopback/components=4 | 300 | 2718.6 | 2940.6 | 2498.9, 2989.4 | 4.8 | 1461110 [1453590, 1467320] | 2136 [2133, 2137] | - | 0.855 [0.789, 0.932] | 2.87 [2.64, 3.18] | 26.1 [25.6, 26.4] |  |
| ProfileOrchestrationLoopback/components=8 | 300 | 5570.1 | 5803.4 | 4556.9, 5838.4 | 7.7 | 2744850 [2727680, 2749490] | 4084 [4080, 4085] | - | 1.713 [1.404, 1.793] | 10.25 [8.46, 10.91] | 29.3 [28.9, 30.3] |  |

## 22. TUI redraw (slot 2D, official Ascii synthetic render)

Source: confirmed official directory `2D/official/20261202T051920Z/` (root SHA-256 `5a0ec24f...`). The official `verify.txt` is VERIFY PASS: 90 runs, nine arms, 10 reps, Ascii profile on every run, binary `f48f8584...`. The inventory has 197 of 197 entries verified; the collector report regenerates byte for byte; the verdict recomputed from the approved tools equals the stored `verify.txt`. Calibration: one 1 s pilot process per arm in `2D/pilot/20261202T050615Z/` (9 processes). The pilot only fixed N; its values are not results. Official processes: 90. The calibration and official processes are separate evidence.

Scope, as stated in the official report: synthetic redraw cost of the TUI model with the Ascii profile. View-only arms are `Checks`, `NetworkMap` (three sizes) and `JobPane` (three sizes). `ChecksCursor` times one `Update` (down or up) plus `View()`. `StaleAnalysis` times a `View()` that recomputes the diagnosis. Excluded: terminal styling escapes (none under Ascii), the Bubble Tea renderer flush, terminal writes, and perceived latency. TrueColor is deferred.

Denominators: one op is one `View()` call, or one `Update` plus `View()` for `ChecksCursor`. Process figures are per process.

- View-only redraw, p50: `Checks` 263.2 us; `NetworkMap` 332.2 us (4 hosts), 1424.0 us (24 hosts), 8083.9 us (254 hosts); `JobPane` 366.7 us (14 lines), 369.6 us (200 lines), 386.0 us (5000 lines).
- Per host, NetworkMap (descriptive, fixed cost included): 83.1, 59.3 and 31.8 us. The stress to representative ratio of ns/op is 5.68 for 10.6 times the hosts.
- JobPane: buffer length from 14 to 5000 lines changes p50 by 5.3 %, with allocations of 625 to 634 per op. Both are measured at a fixed 120x40 terminal size; the buffer is the only input varied across the tiers.
- Update plus View (`ChecksCursor`): 333.8 us p50, which is 70.6 us (26.8 %) above `Checks`. The difference includes the `Update` and the boxing into `tea.Model`.
- Stale-analysis recomputation (`StaleAnalysis`): 269.8 us p50, 6.6 us (about 2.5 %) above `Checks`. The arms' CVs are 1.7 and 2.3 %, so this slot does not establish a separate diagnosis cost.
- CV: no arm exceeds 10 % at the ns/op level (maximum 6.5 %, `ChecksCursor`).
- Process wall, p50: 1.93 to 2.15 s per process; CPU user plus sys, p50: 2.05 to 2.28 s; peak RSS p50: 24.0 to 25.0 MiB (not allocated memory).
- Contention at process start (`procs_running_before`, value 1 meaning only the collector was runnable): 15 of 90 starts had at least one other runnable task and 4 had two or more. `NetworkMapSmall` had one start with 8 runnable tasks; `JobPaneRepresentative` had two starts with 3. The values are recorded, not gated.

| arm | b.N | ns/op p50 (us) | ns/op p95 (us) | ns/op min, max (us) | ns/op CV % | B/op p50 [min, max] | allocs/op p50 [min, max] | other p50 [min, max] | wall s p50 [min, max] | CPU user+sys s p50 [min, max] | peak RSS MiB p50 [min, max] | procs_running max |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| RenderChecks | 7778 | 263.2 | 273.2 | 257.7, 273.7 | 2.3 | 47998 [47915, 48107] | 533 [533, 533] | - | 2.075 [2.029, 2.159] | 2.17 [2.14, 2.27] | 25.0 [24.0, 25.6] |  |
| RenderChecksCursor | 5953 | 333.8 | 358.3 | 289.5, 365.0 | 6.5 | 90603 [90429, 90740] | 539 [539, 539] | - | 2.013 [1.749, 2.200] | 2.17 [1.92, 2.37] | 24.2 [24.0, 25.0] |  |
| RenderStaleAnalysis | 7489 | 269.8 | 275.5 | 260.5, 277.7 | 1.7 | 50150 [50140, 50227] | 544 [544, 544] | - | 2.049 [1.975, 2.106] | 2.15 [2.07, 2.22] | 24.6 [24.0, 25.5] |  |
| RenderNetworkMapSmall | 6373 | 332.2 | 345.2 | 318.8, 347.4 | 2.5 | 68778 [68651, 68906] | 805 [805, 805] | - | 2.145 [2.056, 2.240] | 2.28 [2.20, 2.37] | 24.4 [24.2, 24.9] |  |
| RenderNetworkMapRepresentative | 1340 | 1424.0 | 1476.1 | 1367.2, 1487.5 | 2.3 | 303426 [302788, 304109] | 3132 [3132, 3132] | - | 1.934 [1.858, 2.019] | 2.05 [1.99, 2.14] | 24.6 [23.9, 25.1] |  |
| RenderNetworkMapStress | 248 | 8083.9 | 8202.7 | 7028.5, 8226.1 | 4.3 | 1773550 [1772200, 1777510] | 15031 [15031, 15031] | - | 2.033 [1.768, 2.071] | 2.18 [1.94, 2.22] | 24.0 [23.7, 24.7] |  |
| RenderJobPaneSmall | 5343 | 366.7 | 374.2 | 354.9, 374.5 | 1.5 | 77002 [76875, 77074] | 625 [625, 625] | - | 1.986 [1.923, 2.031] | 2.11 [2.04, 2.15] | 24.6 [24.0, 25.2] |  |
| RenderJobPaneRepresentative | 5400 | 369.6 | 375.9 | 358.4, 376.7 | 1.7 | 77736 [77678, 77848] | 633 [633, 633] | - | 2.021 [1.961, 2.066] | 2.14 [2.09, 2.19] | 24.6 [24.2, 25.3] |  |
| RenderJobPaneStress | 5122 | 386.0 | 410.8 | 370.3, 412.6 | 3.7 | 78040 [77831, 78096] | 634 [634, 634] | - | 2.004 [1.925, 2.140] | 2.14 [2.08, 2.28] | 24.8 [24.3, 25.4] |  |

Not measured in this slot: TrueColor styling, terminal flush and writes, perceived latency, and any real user interaction.

## 23. Ranked hot-path table with caller attribution (Slot 1D, stable/incremental; I analysis)

### 23.1 Inputs, verification and reproduction

- Evidence directory: `derived/caller-attribution/`. Its `SHA256SUMS` has sha256 `d064f158cad5f21b4e56a30c6aecd8c373f82bf195098a3d71332aa3642eeb90`. All six listed entries verify: `analyze_callers.py`, `caller-breakdown.json`, `caller-breakdown.txt`, `commands.txt`, `pprof-peek.txt` and `ranked-hot-paths.md`. The ranked table has sha256 `14319ef3c0282acb7d013dabc695782a6e3721bfad58531a6d7dc26869f8da3f`.
- Inputs, hashes verified against `runs/slot1D/analysis/` and `build/diag.test`: CPU profile `cpu-stable-incremental.pb.gz` (sha256 `0dd8eb10bb4c9196a702195f0a852650f0f994c48e494b4f9c953e50b53659dd`, 10 repetitions merged); allocation profile `merged-stable-incremental.pb.gz` (sha256 `3b794dde53ae4b373fb4fa45619f3cc6d5235c36868fef9493cbda571d9c38ac`, 3 repetitions merged); binary `build/diag.test` (sha256 `5cf1ce9b956c765676806ac6e4f23939faf94d16eebf08e40acf797abade3ef4`).
  Publication copy: the normalized profiles are in `binary-profiles/normalized/` (section 25). The seven profiles that the commands in `derived/caller-attribution/commands.txt` name are present there at the same relative paths; re-running the commands was not checked for this document.
- Reproduction: `analyze_callers.py` was rerun in scratch; the directory is in the bundle. `caller-breakdown.json`, `caller-breakdown.txt` and `pprof-peek.txt` are byte-identical to the evidence copies. `commands.txt` differs only in the output path it records. The evidence directory was not written.
- Bucket totals: all 18 function entries in `caller-breakdown.txt` have bucket samples or bytes that sum exactly to their flat totals.

### 23.2 Denominators and measurement semantics

Denominators for stable/incremental: CPU program 2,514 samples and client 2,094 samples (client removes fixture-server frames, SERVER); allocation bytes program 339,331,712 B and client 222,620,032 B; allocation objects program 1,423,682 and client 1,239,205.

- CPU values are profile samples. Each sample is attributed to the leaf frame of its stack. They are not syscall counts and not kernel CPU time. For example, `syscall.connect:70` means 70 samples whose stack has `syscall.connect` directly above the `Syscall6` leaf. The `calls` column in `pprof-peek.txt` is also a sample count.
- Allocation values are sampled totals from the memory profile (`alloc_space` bytes, `alloc_objects`). They are not exact call counts or exact byte totals.
- Flat means the function is the leaf frame. Cumulative (cum) means any sample whose stack contains the function. Cumulative values overlap between functions, so they are never summed, never added to a share, and are shown in a separate column.
- `% of site` is the share of the function's own flat total. `% of program` and `% of client` use the denominators above. A SERVER bucket has no client share.
- "Top five wrapper frames" lists the five largest wrapper frames per bucket. Samples outside that list are reported as unlisted.

### 23.3 Syscall6 stack partitions (CPU, flat leaf, 582 samples)

Syscall6 is the leaf in every sample of the partition. Each row groups samples by the production or fixture frame above the syscall wrapper. These are CPU samples, not per-syscall counts.

| class | caller partition (function and stack) | flat samples | % of site | % of program | % of client | top five wrapper frames in stack (samples) | unlisted in top five |
|---|---|---:|---:|---:|---:|---|---:|
| PROD | internal/diagnostic.(*netops).pmtuProbe.func1 (via realNet.dial and conn I/O) | 168 | 28.87% | 6.68% | 8.02% | syscall.connect:70, syscall.write:34, syscall.socket:20, syscall.Close:18, internal/runtime/syscall/linux.EpollCtl:13 | 13 |
| SERVER | fixture handshakingListener (TLS/TCP server) | 165 | 28.35% | 6.56% | - | syscall.Close:56, syscall.write:45, syscall.accept4:27, syscall.read:22, internal/runtime/syscall/linux.EpollCtl:9 | 6 |
| PROD | internal/diagnostic.(*netops).dialIPs.func1.1 (detached dial goroutine via realNet.dial) | 118 | 20.27% | 4.69% | 5.64% | syscall.connect:94, syscall.socket:14, syscall.setsockopt:5, internal/runtime/syscall/linux.EpollCtl:3, syscall.getsockname:1 | 1 |
| RUNTIME | runtime.netpoll (EpollWait in findRunnable/schedule; no production frame) | 62 | 10.65% | 2.47% | 2.96% | internal/runtime/syscall/linux.EpollWait:62 | 0 |
| PROD/STDLIB | HTTP/HTTPS client transport goroutines (httpProbe/httpsProbe) | 25 | 4.30% | 0.99% | 1.19% | syscall.write:14, syscall.Close:8, syscall.read:3 | 0 |
| SERVER | fixture net/http and http2 server goroutines | 20 | 3.44% | 0.80% | - | syscall.write:13, syscall.Close:5, internal/runtime/syscall/linux.EpollCtl:1, syscall.read:1 | 0 |
| PROD | internal/diagnostic.(*targetLink).release (ReleaseProbes <- RunAll) | 18 | 3.09% | 0.72% | 0.86% | syscall.Close:14, internal/runtime/syscall/linux.EpollCtl:4 | 0 |
| PROD | internal/diagnostic.handshakeOn (tlsProbe) | 5 | 0.86% | 0.20% | 0.24% | syscall.write:5 | 0 |
| SERVER | fixture plainEndpoint/liveServer | 1 | 0.17% | 0.04% | - | syscall.accept4:1 | 0 |

Across the partition, 20 samples fall outside the five-frame lists. Production-side samples (PROD rows) total 309 (53.1% of the site). The SERVER rows (186 samples, 32.0% of the site) are fixture harness work. The RUNTIME `netpoll` row (62 samples) has no production frame on its stack. The partition sums to 582 samples: PROD rows 309 (53.1%), SERVER rows 186 (32.0%), the RUNTIME row 62 (10.7%) and the PROD/STDLIB row 25 (4.3%). The last two rows are the 87 samples outside the production and server totals. The PROD/STDLIB row is standard-library HTTP and HTTPS client transport work in the probe goroutines.

### 23.4 Runtime scheduler and GC attribution (CPU, flat leaf; cumulative shown separately)

| symbol | flat samples (% of program) | cum samples (% of program) | caller partition (samples) | attribution note |
|---|---:|---:|---|---|
| `runtime.futex` | 116 (4.61%) | 116 (4.61%) | runtime scheduler park and wake 83 (under `mcall`: `futexsleep` 61, `futexwakeup` 22); production `RunAll` wakeups 19; GC background sync 5; `morestack` 3; other 6 | runtime leaves; the production wakeups are the only production frames |
| `runtime.scanblock` | 47 (1.87%) | 89 (3.54%) | GC root marking 45 (`markrootBlock` 44, `scanframeworker` 1); one client and one server stack scan | GC runtime work; the profile cannot name the production allocation that caused each marking sample |
| `runtime.procyieldAsm` | 46 (1.83%) | 46 (1.83%) | runtime lock and scheduler spin 35 (`mcall` 21, `morestack` 12, `gcBgMarkWorker` 2); HTTP/2 mutex spin 5; production 5; server 1 | runtime spin; no lock-spin counter exists |
| `runtime.tryDeferToSpanScan` | 42 (1.67%) | 75 (2.98%) | GC background marking 40 (`gcDrain` callees); GC assist in the fixture server 1; GC assist in `textsafe.Clean` 1 | GC marking; not attributed to a production function |

Notes: no GC cycle or scan counter exists in the Slot 1A or 1D data, so GC work is labelled by its runtime frames only. Flat and cumulative values are not combined. The `tryDeferToSpanScan` flat count ties `runtime.memmove` at 42 samples.

### 23.5 Dispersed memmove attribution (CPU, flat leaf 42 samples)

| class | caller partition (function and stack) | flat samples | % of site | % of program | % of client | top five wrapper frames in stack (samples) | unlisted in top five |
|---|---|---:|---:|---:|---:|---|---:|
| PROD | internal/diagnostic.fingerprint (fmt/Builder formatting) | 10 | 23.81% | 0.40% | 0.48% | fmt.(*buffer).writeString:6, strings.(*Builder).Write:2, runtime.growslice:1, runtime.typedmemmove:1 | 0 |
| PROD | internal/diagnostic.pmtuPayload (direct payload copy) | 8 | 19.05% | 0.32% | 0.38% | internal/diagnostic.pmtuPayload:8 | 0 |
| SERVER | fixture server buffer copy (handshakingListener.handshake / http2 serverConn) | 4 | 9.52% | 0.16% | - | bytes.(*Buffer).Write:3, bytes.(*Reader).Read:1 | 0 |
| PROD | internal/diagnostic.handshakeOn (TLS crypto/bytes copy) | 3 | 7.14% | 0.12% | 0.14% | crypto/internal/fips140/sha3.(*Digest).readGeneric:1, bytes.Clone:1, crypto/internal/fips140/sha256.(*Digest).Write:1 | 0 |
| RUNTIME/STACK | runtime.copystack growing goroutine stack (internal/diagnostic.(*realNet).probes.func9) | 3 | 7.14% | 0.12% | 0.14% | runtime.copystack:3 | 0 |
| RUNTIME | runtime.copystack shrinkstack in runtime.gcBgMarkWorker | 2 | 4.76% | 0.08% | 0.10% | runtime.copystack:2 | 0 |
| PROD | internal/diagnostic.(*netops).buildProbeGraph (slice growth) | 2 | 4.76% | 0.08% | 0.10% | runtime.growslice:2 | 0 |
| PROD | internal/diagnostic.interpret (string concat) | 2 | 4.76% | 0.08% | 0.10% | runtime.concatstrings:2 | 0 |
| PROD | other single-sample production callers (internal/diagnostic.kib) | 1 | 2.38% | 0.04% | 0.05% | runtime.concatstrings:1 | 0 |
| RUNTIME/STACK | runtime.copystack growing goroutine stack (internal/diagnostic.(*netops).routeDecisions) | 1 | 2.38% | 0.04% | 0.05% | runtime.copystack:1 | 0 |
| PROD | other single-sample production callers (internal/diagnostic.(*WatchSession).Begin (maps.Clone)) | 1 | 2.38% | 0.04% | 0.05% | runtime.typedmemmove:1 | 0 |
| PROD | other single-sample production callers (internal/diagnostic.RunAll.func1.1) | 1 | 2.38% | 0.04% | 0.05% | runtime.sendDirect:1 | 0 |
| RUNTIME/STACK | runtime.copystack growing goroutine stack (internal/diagnostic.(*realNet).dial) | 1 | 2.38% | 0.04% | 0.05% | runtime.copystack:1 | 0 |
| STDLIB | client transport copy (root=net/http/internal/http2.(*addConnCall).run) | 1 | 2.38% | 0.04% | 0.05% | bufio.(*Writer).Write:1 | 0 |
| PROD | other single-sample production callers (internal/diagnostic.(*realNet).dial) | 1 | 2.38% | 0.04% | 0.05% | net.ipToSockaddrInet4:1 | 0 |
| PROD | other single-sample production callers (internal/diagnostic.cloneProbeResult (slices.Clone)) | 1 | 2.38% | 0.04% | 0.05% | runtime.typedslicecopy:1 | 0 |

The 42 samples spread over 16 caller buckets. Only `fingerprint` (10) and `pmtuPayload` (8) exceed five samples. No single production caller dominates.

### 23.6 Fingerprint-related allocations (`strings.(*Builder).Write` and `reflect.unsafe_New`)

- `strings.(*Builder).Write`: bytes flat 10,032,288 B (2.96% of program; 4.51% of client); cumulative equals flat. Objects flat 31,929 (2.24% of program; 2.58% of client). 100% of both sit under `internal/diagnostic.fingerprint` through `fmt.Fprintf` (`watch.go:631`).
- `reflect.unsafe_New` (objects): flat 95,181 (6.69% of program; 7.68% of client). 100% under `fingerprint`, through `reflect.packEfaceData`, `reflect.packEface`, `fmt` `printArg` or `printValue`, and `fmt.Fprintf`.
- Cross-arm, from the same analysis (profile buckets): events/incremental `Builder.Write` 10,050,096 B (100% `fingerprint`); stable/forced 13,358,800 B (100% `fingerprint`); stable/fresh 0 B. The stable/fresh zero is recorded by I; the reason it is zero (lane I's note: the fresh arm bypasses `WatchPass`) was not re-verified for this document.
- Invocation counts (see 23.10): `fingerprint` is called after each executed, non-reused probe run (`watch.go:311`). With 3,067 executed runs per hour in stable/incremental (counted), that gives 3,067 `fingerprint` invocations per hour, inferred from source. The `fingerprint` body contains seven `fmt.Fprintf` call sites. How many run per call depends on branches and is not counted.

### 23.7 Sanitizer-related regexp allocations

- `regexp.(*bitState).reset` (bytes): flat 46,931,712 B (13.83% of program; 21.08% of client); cumulative equals flat. 100% via `regexp.(*Regexp).backtrack`, `find`, `replaceAll`, `ReplaceAllString`, `internal/textsafe.Clean`, `internal/diagnostic.cleanResult` (`checks.go:729`) and `wrapRun`.
- `regexp.(*Regexp).replaceAll` (objects): flat 50,298 (3.53% of program; 4.06% of client); cumulative 57,305 (4.03% of program; 4.62% of client). Its bytes are flat 1,208,616 B (0.36% of program; 0.54% of client), with cumulative 49,236,704 B (22.12% of client). That cumulative figure includes the `bitState.reset` bytes, so it must not be added to the `bitState.reset` row.
- Cross-arm object counts, all 100% `textsafe.Clean`: events/incremental 50,428; stable/fresh 78,952; stable/forced 79,974.
- Invocation counts: `cleanResult` wraps every probe run (`checks.go:721`), so 3,067 invocations per hour in stable/incremental (inferred from the counted runs). Lines 730 and 731 of `checks.go` show four direct `textsafe.Clean` calls per invocation; the exact number of `Clean` calls per run was not counted.

### 23.8 Multi-caller `net.IP.String` allocations

Objects flat 50,992 (3.58% of program); client 50,550 (4.08% of client); SERVER 442 (0.87% of site).

| class | caller partition (function and stack) | flat objects | % of site | % of program | % of client | top five wrapper frames in stack (objects) | unlisted in top five |
|---|---|---:|---:|---:|---:|---|---:|
| PROD | internal/diagnostic.fingerprint | 22,365 | 43.86% | 1.57% | 1.80% | fmt.(*pp).handleMethods:22365 | 0 |
| PROD | internal/diagnostic.(*WatchPass).pathOf | 6,483 | 12.71% | 0.46% | 0.52% | fmt.(*pp).handleMethods:6483 | 0 |
| PROD | internal/diagnostic.(*netops).routeDecisions | 6,371 | 12.49% | 0.45% | 0.51% | internal/diagnostic.(*netops).routeDecisions:6371 | 0 |
| PROD | internal/diagnostic.(*netops).hostPort | 4,485 | 8.80% | 0.32% | 0.36% | internal/diagnostic.(*netops).hostPort:4485 | 0 |
| PROD | internal/diagnostic.(*routeCache).get | 4,360 | 8.55% | 0.31% | 0.35% | internal/diagnostic.(*routeCache).get:4360 | 0 |
| PROD | internal/diagnostic.(*netops).targetTCPProbe.func1 | 4,326 | 8.48% | 0.30% | 0.35% | fmt.(*pp).handleMethods:4326 | 0 |
| PROD | internal/diagnostic.joinIPs | 2,160 | 4.24% | 0.15% | 0.17% | internal/diagnostic.joinIPs:2160 | 0 |
| SERVER | server (net/http.(*conn).serve) | 442 | 0.87% | 0.03% | - | net.ipEmptyString:442 | 0 |

- 33,174 samples (65.06% of site) pass through `fmt.(*pp).handleMethods`, the fmt path that calls `String` on an address. Three production callers reach it through fmt: `fingerprint` 22,365, `WatchPass.pathOf` 6,483 and `targetTCPProbe.func1` 4,326. The other production callers call it directly.
- These are sampled object counts, not `String` call counts. No counter records `IP.String` calls. Related counted values for stable/incremental: `routecalls/hour` 2,163 (stub calls), `dials/hour` 1,442, `plaindials/hour` 61, `runs-target_tcp/hour` 721, `runs-path_mtu/hour` 721, `runs-dns/hour` 721.
- Cross-arm: events/incremental 51,063 objects (0.89% SERVER).

### 23.9 Fixture-server TLS and PMTU allocations (previously verified, retained)

- `bytes.growSlice`: flat 79,122,240 B (23.32% of program). SERVER 78,454,656 B (99.16% of site) through `internal/diagnostic.(*handshakingListener).handshake`; PROD 667,584 B (0.84% of site) through `handshakeOn`. The SERVER part is measurement harness allocation, not production allocation.
- Split of the SERVER part, from an earlier analysis (`analysis-artifacts/callers.txt` in the published archive, section 17): `crypto/tls.(*Conn).readFromUntil` 42,734,976 B and `crypto/tls.(*Conn).readRecordOrCCS` 35,719,680 B. Together they equal 78,454,656 B exactly.
- `internal/diagnostic.pmtuPayload`: flat 53,157,888 B (15.67% of program; 23.88% of client), 100% production via `pmtuProbe.func1` (`probe_pmtu.go:127`; the function is at `probe_pmtu.go:243`). Consistency check: 3 repetitions x 721 PMTU runs x 24,576 B = 53,157,888 B exactly. The per-run call is inferred from `probe_pmtu.go:127`, and the byte equality is consistent with it but is not a call count. 24,576 B per op matches Slot 2A `BenchmarkPMTUPayload` (section 10.1).

### 23.10 Counted fixture executions and inferred invocation counts

Directly counted values are the fixture's own counters, reported by the benchmark (`runs-*/hour`, `published/hour`, `discarded/hour`, `dials/hour`, `routecalls/hour`). Inferred values are counts of functions derived by reading the frozen source. They are labelled separately and are not counted by any instrument.

| quantity | stable/incremental | status | evidence |
|---|---:|---|---|
| `runs-iface/hour` | 721 | counted | fixture counter `runCounts.inc` (`watch_hour_realnet_integration_test.go`, lines 157 to 160); 1A report |
| `runs-dns/hour` | 721 | counted | same |
| `runs-target_tcp/hour` | 721 | counted | same |
| `runs-path_mtu/hour` | 721 | counted | same |
| `runs-tls/hour`, `runs-https/hour`, `runs-http/hour` | 61 each | counted | same |
| executed probe runs per hour | 3,067 | derived: sum of the seven counted values | arithmetic |
| `published/hour` | 721 | counted | fixture |
| `discarded/hour` | 0 | counted | fixture; attempts equal passes |
| `fingerprint` invocations | 3,067 | inferred: once per executed, non-reused run | `watch.go:311` |
| `cleanResult` invocations | 3,067 | inferred: applied to every executed run | `checks.go:721` |
| `pmtuPayload` invocations | 721 per repetition (2,163 over 3) | inferred: once per PMTU run | `probe_pmtu.go:127` |
| `RunAll` invocations | 721 per hour | inferred: once per attempt in `watchStep` | `watch_realnet_integration_test.go` (`watchStep`, line 391) |
| `buildProbeGraph` invocations | 721 per hour | inferred: once per attempt through the fixture's probe build | `checks.go:752` |
| executed row identities | 7 IDs per pass: 5 `realRows` plus 2 dependency rows (interface, DNS) | source: `realRows` has 5 entries (`watch_realnet_integration_test.go`, lines 48 to 50); `ProbeSelection.Apply` documents that `Check` pulls in the dependency closure (`selection.go:112`) | counted runs confirm seven IDs |
| scheduled node dispatches | 5,047 = 7 x 721 | inferred: arithmetic on counted rows | arithmetic |
| reused node dispatches | 1,980 = 5,047 - 3,067 | derived; not a counter | arithmetic |

Other arms, counted from the same 1A report: stable/forced, stable/fresh, events/forced and events/fresh execute 5,047, 5,047, 5,038 and 5,038 probe runs per hour; events/incremental executes 3,073 (one discarded pass, so 722 attempts for the interface, DNS and target rows). Reuse and fingerprint counts differ in those arms and are not used above.

### 23.11 Slot 2C stage timings and execution counters (separate workload; not Watch; not summed)

Source: `REPORT-app-fake.md`, `REPORT-diag.md` and `REPORT-loopback.md` (section 21, verified in section 11.3). Probe bodies are fake in the app-fake and diag arms. The loopback arms use real sockets on 127.0.0.1 only. No pprof profile was taken in Slot 2C.

| arm | quantity | p50 | CV % | note |
|---|---|---:|---:|---|
| one-shot (fake), 2,000 ops | target-tcp, json / save | 141.8 us / 293.5 us | 16.6 / 19.5 | whole one-shot path, fake probe bodies |
| one-shot (fake), 2,000 ops | all-local-rows, json / save | 382.4 us / 760.3 us | 21.7 / 23.4 | |
| stages (fake), 10,000 ops | graph | 7.1 us | 26.2 | separately measured stage; own b.N and setup |
| stages (fake), 10,000 ops | schedule | 104.7 us | 10.9 | |
| stages (fake), 10,000 ops | interpret | 1.4 us | 11.2 | |
| stages (fake), 10,000 ops | report | 1.6 us | 6.7 | |
| stages (fake), 10,000 ops | snapshot | 11.9 us | 18.7 | |
| stages (fake), 10,000 ops | encode | 9.1 us | 12.2 | |
| pass components (fake), 2,000 ops per pass | 1 / 4 / 8 components, shared false | 81.8 / 126.2 / 197.7 us per pass | 28.5 / 9.4 / 4.4 | executions per pass 10 / 40 / 80; nodes per pass 10 / 40 / 80 |
| pass components (fake), 2,000 ops per pass | 1 / 4 / 8 components, shared true | 96.0 / 133.3 / 212.8 us per pass | 20.7 / 5.4 / 5.2 | executions per pass 10 / 31 / 59 (CV 0.0 for every count) |
| loopback (real sockets on 127.0.0.1), 300 ops | one-shot, target-tcp / all-local-rows | 1.817 ms / 2.507 ms | 11.9 / 20.7 | |
| loopback (real sockets on 127.0.0.1), 300 ops | profile orchestration, 1 / 4 / 8 components | 2.438 / 2.719 / 5.570 ms | 15.0 / 4.8 / 7.7 | |

Rules for this slot. The stage rows are separately measured benchmark stages, each with its own b.N and setup. They are not additive components of the one-shot total. This report does not sum them and does not decompose the one-shot or the end-to-end latency into them. The fake-probe values describe orchestration cost only. Shared observations reduce the number of probe executions per pass (40 to 31, and 80 to 59). In this run the p50 pass time is higher with sharing at four and eight components. Neither fact is explained here, and neither is a real-network speedup or slowdown.

### 23.12 Ranked consolidated table (verified)

The ranks are within each class. Classes are not summed. Share columns follow section 23.2.

| rank | class | hot path | flat (program share) | client share | dominant caller partition | attribution status |
|---:|---|---|---|---|---|---|
| 1 | CPU leaf (samples) | `internal/runtime/syscall/linux.Syscall6` | 582 (23.15%) | 396 (18.91%) | PROD PMTU probe 168; SERVER harness 186; PROD dial goroutine 118; runtime netpoll 62 | partitioned by stack frame; per-syscall count not measured |
| 2 | CPU leaf | `runtime.futex` | 116 (4.61%) | 114 (5.44%) | runtime scheduler park and wake 83 | runtime-only stacks dominate (71.6% of site) |
| 3 | CPU leaf | `runtime.scanblock` | 47 (1.87%) | 46 (2.20%) | GC root marking 45 | GC runtime work; no production cause |
| 4 | CPU leaf | `runtime.procyieldAsm` | 46 (1.83%) | 45 (2.15%) | runtime spin 35 | runtime; no production cause |
| 5 (tie) | CPU leaf | `runtime.memmove` | 42 (1.67%) | 38 (1.81%) | dispersed over 16 buckets; `fingerprint` 10, `pmtuPayload` 8 | dispersed |
| 5 (tie) | CPU leaf | `runtime.tryDeferToSpanScan` | 42 (1.67%) | 41 (1.96%) | GC background marking 40 | GC runtime work |
| 1 | allocation bytes | `bytes.growSlice` | 79,122,240 B (23.32%) | 667,584 B (0.30%) | SERVER TLS harness 78,454,656 B (99.16% of site) | harness allocation, not production; split in 23.9 |
| 2 | allocation bytes | `internal/diagnostic.pmtuPayload` | 53,157,888 B (15.67%) | 53,157,888 B (23.88%) | PROD `pmtuProbe.func1` | production; invocation inferred |
| 3 | allocation bytes | `regexp.(*bitState).reset` | 46,931,712 B (13.83%) | 46,931,712 B (21.08%) | PROD `textsafe.Clean` | production sanitizer |
| 4 | allocation bytes | `internal/diagnostic.RunAll.func1` | 11,662,896 B (3.44%) | 11,662,896 B (5.24%) | PROD `RunAll` | production |
| 5 | allocation bytes | `strings.(*Builder).Write` | 10,032,288 B (2.96%) | 10,032,288 B (4.51%) | PROD `fingerprint` | production (fingerprint) |
| 1 | allocation objects | `reflect.unsafe_New` | 95,181 (6.69%) | 95,181 (7.68%) | PROD `fingerprint` | production (fingerprint) |
| 2 | allocation objects | `internal/diagnostic.RunAll.func1` | 71,379 (5.01%) | 71,379 (5.76%) | PROD `RunAll` | production |
| 3 | allocation objects | `internal/diagnostic.(*netops).buildProbeGraph` | 54,075 (3.80%) | 54,075 (4.36%) | PROD `buildProbes` | production; invocation inferred |
| 4 | allocation objects | `net.IP.String` | 50,992 (3.58%) | 50,550 (4.08%) | seven production callers through fmt and direct, plus SERVER 442 | multi-caller (23.8) |
| 5 | allocation objects | `regexp.(*Regexp).replaceAll` | 50,298 (3.53%) | 50,298 (4.06%) | PROD `textsafe.Clean` | production sanitizer |

Cumulative values are in 23.4 and 23.7 only. Program denominators: 2,514 CPU samples, 339,331,712 B and 1,423,682 objects. Client denominators: 2,094 samples, 222,620,032 B and 1,239,205 objects.

### 23.13 Corrections found during verification

The I ranked table and its outputs are not edited. The following statements are corrected here.

1. The ranked table says "7 active realRows probe nodes per pass". `realRows` has five entries. The seven executed IDs are those five plus the interface and DNS rows, which the dependency closure brings in. The counters confirm seven IDs per pass.
2. "1,980 reused" is derived arithmetic (5,047 minus 3,067), not a counter.
3. "Each fingerprint executes 4 to 7 `fmt.Fprintf` calls" is not supported as stated. The body has seven call sites; the number executed per call depends on branches and was not counted.
4. The pprof `calls` column and the `ops` entries are sample counts, not call counts.
5. The Syscall6 PMTU row lists 155 of its 168 samples in the top five frames. Across the Syscall6 partition, 20 samples are outside the five-frame lists (23.3).
6. The growSlice server split (`readFromUntil`, `readRecordOrCCS`) is not in the I outputs. It is taken from an earlier analysis.
7. "RunAll once per pass" and "buildProbeGraph once per pass" are counts per attempt. They coincide with passes only when `discarded/hour` is zero, which holds for stable/incremental and not for events/incremental.
8. The stable/fresh zero for `Builder.Write` is recorded by I. The statement that the fresh arm bypasses `WatchPass` was not re-verified here.

### 23.14 What this section does not show

- No per-syscall counts, no kernel CPU time, and no per-pass syscall counts (row SYS).
- No production cause for runtime scheduler or GC samples beyond the caller frame.
- No caller attribution for the SERVER fixture buckets beyond their harness names.
- No exact `fingerprint`, `cleanResult`, `RunAll` or `buildProbeGraph` call counts. Those are inferred, and their status is shown in 23.10.

## 24. Slot 3A recovery v2.2 (lane A's final recovery outputs; collector pairing FAILED)

### 24.1 Status and disclosure

- Original operator exit: 1 (`exit=1 signal=none utc=2026-12-02T07:13:53Z`, as recorded in the recovery report).
- The original operator console, `runs/slot3A-console.log`, ends with `operator_exit=1` and `BLOCK exit=1`. The failure marker `runs/slot3A/FAILED-20261202T071353Z-3080396.txt` records `exit=1 signal=none`. The recovery console ends with `BLOCK exit=0`.
- Original collector rejection, verbatim: `strace changed BenchmarkRealWatchPasses/events/incremental allocs/op: clean 689, instrumented 690; its syscall counts are not from this workload`.
- Collector pairing: FAILED. The frozen `check_pair` rejected the partner and the strace collection with the documented allocation rejection. The rejection was reproduced through the collector's own `report()`. No successful collector pairing is claimed anywhere in this section.
- Recovery analysis v2.2 is accepted for publication as analysis only (conductor decision). A executed that exact implementation with exit 0. The accepted analysis does not convert the failed pairing into a successful one.
- Rehearsal outputs are not used as official results anywhere in this section.

### 24.2 Implementation and output hashes (verified for this document)

| item | value | status |
|---|---|---|
| recovery implementation | `recovery_analysis_v2_2.py`, sha256 `bf74fa590e9de9efdc94d73a6ca261717613968e9d979de48a18d4a78f705013`; found at `<cache>/netdoc-413-evidence/b/slot3A-recovery/` | hash matches the lane A report; not found at the `evidence/a` location A's message named |
| output directory | `<cache>/netdoc-413-evidence/a/slot3A-final-recovery-v2_2-20261202T085819Z/` | contains `recovery.json`, `RECOVERY-REPORT.md`, `SHA256SUMS` only |
| root `SHA256SUMS`, sha256 | `33896be2075d94dcd1ab91dd52acb39d1822ebfbbc8046895c55fee9f163a4e2` | matches; its entries verify (2 of 2 OK) |
| `recovery.json`, sha256 | `13b450afebd02a2a63805b7a3b6743cc109d7084b9e8aa58e71b5d25ed32be0f` | matches the lane A report |
| `RECOVERY-REPORT.md`, sha256 | `63785c3c6094d0e6a732b195f971ca2c97518469c6d925c21559d017167a6fed` | matches the lane A report |
| recovery console `recovery-v2_2-console-20261202T085819Z.log`, sha256 `12c901845fa5a50e80c73ab248f181726a2911e897631e55a180383e5d574f5c` | `evidence/a/` | found; ends with `BLOCK exit=0`; verified here |
| original operator console `runs/slot3A-console.log`, sha256 `d15c32545262de63bfed34791dd9923fc5a7cb4156562eacd1e2a7f3274a27d3` | ends with `operator_exit=1` and `BLOCK exit=1` | found; verified here |
| namespace evidence `runs/slot3A/evidence/netns-identity.json`, sha256 `e051b586ac6e917e3ca17f7ce6af6a99116cf11919263c6809e2668c7a002f59` | read in full; limits in 24.10 | found; not listed in any inventory |
| original evidence inventory | 397 regular files under `runs/slot3A/`. 382 hashed entries: 260 in the four subdirectory `SHA256SUMS` files and 122 in `partner-preserved.index.json`. All 382 verify OK here. The other 15 files have no recorded hash: the four `SHA256SUMS` files, the index, the failure marker, `evidence/netns-identity.json` and eight `status/` files | Lane A's 397/397 figure cannot be reproduced from the on-disk inventories alone; the 382 hashed entries were verified here |

Naming: the report heading and the analyzer's generated heading say v2.1. The accepted implementation is v2.2. A disclosed the heading as cosmetic. The original recovery outputs were not modified; this verification only read them and recomputed their hashes.

### 24.3 Validated and consumed populations

Validated records: 144 = clean partner 60 (reference, N=720, no strace counts) + official N=720 instrumented 60 (collection A) + official N=360 instrumented 20 (collection B) + preflight instrumented 4 (validation evidence only, not official results). The official observations are 80 (A 60 and B 20). Official observations excluded: 0. Official observations omitted from result tables: 0.

| result table | records in population | records read | records outside this table, and why |
|---|---:|---:|---|
| six-arm allocation and timing tables | 120 | 120 | B 20 (official N=360 instrumented, not in this table); preflight 4 (validation only) |
| constant-clean enumeration | 120 | 120 | B 20; preflight 4 |
| whole-process syscall totals | 80 | 80 | partner 60 (clean reference, no strace counts); preflight 4 |
| differential estimates | 40 | 40 | stable/incremental and stable/fresh from A (N=720) and both B arms (N=360); other arms and partner excluded; preflight 4 |

The recovery JSON records 1,390 constant-clean comparisons over 120 identities and one documented mismatch: `events/incremental allocs/op`, repetitions 2, 5, 7 and 10 (the collector's rejection above).

### 24.4 Allocation and byte discrepancies, six arms (strace against clean)

Clean means and standard deviations are from the uninstrumented partner; strace means are from the instrumented official collections. The Welch statistics compare the two sets of ten repetitions.

| arm | allocs/op, clean mean (sd) | allocs/op, strace mean (sd) | strace reps outside clean range | allocs/hour shift % | allocs/hour Welch t | B/op, clean mean (sd) | B/op, strace mean (sd) | B/op shift % | B/op Welch t |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| stable/incremental | 686.1 (0.74) | 686.2 (0.42) | none | 0.063 | 1.90 | 150,602 (1,629) | 151,968 (1,341) | 0.907 | 2.05 |
| stable/forced | 1,992.3 (2.45) | 1,996.1 (1.45) | [8] | 0.194 | 4.45 | 413,719 (3,747) | 420,914 (1,711) | 1.739 | 5.52 |
| stable/fresh | 1,780.6 (2.07) | 1,785.0 (1.56) | [1, 2, 3, 4, 5, 7] | 0.250 | 5.39 | 383,421 (4,223) | 390,923 (2,855) | 1.956 | 4.65 |
| events/incremental | 689.0 (0.00) | 689.4 (0.52) | [2, 5, 7, 10] | 0.087 | 3.90 | 151,495 (780) | 152,559 (790) | 0.702 | 3.03 |
| events/forced | 1,987.1 (3.07) | 1,991.4 (1.51) | [2, 4, 5, 7, 8, 9] | 0.204 | 3.67 | 413,866 (5,377) | 420,501 (2,009) | 1.603 | 3.66 |
| events/fresh | 1,776.6 (1.96) | 1,779.3 (0.95) | [2, 3, 6, 7, 9, 10] | 0.154 | 3.85 | 384,572 (3,861) | 389,755 (1,413) | 1.348 | 3.99 |

The strace-mode runs allocate more than the clean runs in every arm: allocs/hour shifts of 0.06 to 0.25 percent and B/op shifts of 0.70 to 1.96 percent, with Welch t values from about 1.9 to 5.5. The collector's check_pair rejected the events/incremental pairing on allocs/op (section 24.1).

Integer rounding. `allocs/op` is floor(allocs/hour / 720) on every run in this recovery. For events/incremental, clean allocs/hour ranged from 496,131 to 496,765, below 496,800 (= 690 x 720). The repetitions that read 690 had allocs/hour of at least 496,833. This explains where the integer moved. It does not explain why the total moved.

Per the recovery report, the cause is unknown and not established by this analysis. The untested candidates are timing changes under strace that alter code paths, the environment difference in 24.5, and ptrace effects on the Go runtime. No experiment was run to establish the cause.

### 24.5 Unknown cause and unrecorded partner environment

- The partner manifest records host facts, not the benchmark child's environment. Collections A, B and the preflights were started under `env -i PATH=... HOME LANG`. The partner was collected earlier, and its launch environment is not recorded. Whether it matched is unknown.
- The allocation shift therefore has an unknown cause, and the environment match cannot be checked from the record.

### 24.6 Whole-process syscall totals

Scope, as recorded in the recovery JSON: whole-process counts (`strace -f -c`, all syscalls by category) include process startup, the b.N=1 calibration invocation and its fixture setup, the final invocation's setup and teardown, and the in-process loopback servers. Fixture counters describe the final invocation only. These whole-process counts are not per-pass counts and are not the network-only audit of section 15.2.

| population | arm | repetitions | calls total mean (sd) | calls total min, max | errors total mean | network calls mean | runtime calls mean | other calls mean |
|---|---|---:|---:|---|---:|---:|---:|---:|
| official N=720, instrumented | stable/incremental | 10 | 102,886 (1,253) | [99,947, 104,382] | 7,329 | 46,021 | 48,324 | 8,542 |
| official N=720, instrumented | stable/forced | 10 | 218,215 (2,042) | [215,432, 221,048] | 18,431 | 83,140 | 113,906 | 21,169 |
| official N=720, instrumented | stable/fresh | 10 | 208,923 (1,934) | [206,645, 212,645] | 17,705 | 82,935 | 106,211 | 19,777 |
| official N=720, instrumented | events/incremental | 10 | 102,622 (1,794) | [98,458, 104,676] | 7,383 | 45,696 | 48,323 | 8,603 |
| official N=720, instrumented | events/forced | 10 | 219,274 (2,034) | [215,808, 222,184] | 18,436 | 82,947 | 115,061 | 21,266 |
| official N=720, instrumented | events/fresh | 10 | 206,417 (2,040) | [201,960, 208,940] | 17,585 | 82,689 | 104,295 | 19,433 |
| official N=360, instrumented | stable/incremental | 10 | 51,921 (589) | [51,201, 52,960] | 3,712 | 23,009 | 24,503 | 4,409 |
| official N=360, instrumented | stable/fresh | 10 | 104,817 (1,390) | [102,360, 107,274] | 8,878 | 41,687 | 53,237 | 9,893 |

Stable Watch arms appear in both collections. The N=360 collection (B) measured two arms only.

### 24.7 Estimated increase in whole-process syscall count per added benchmark pass

Estimate: the N=720 minus N=360 difference divided by 360 passes. Population: official N=720 (A) and official N=360 (B), stable arms only. Per-syscall estimates are listed by the recovery JSON for each arm; category estimates carry 95% intervals.

| arm | category | estimated increase per added pass | standard error | 95% interval (t, df) |
|---|---|---:|---:|---|
| stable/incremental | network | 63.921 | 0.2921 | [63.260, 64.582] (df 9) |
| stable/incremental | runtime | 66.170 | 0.9537 | [64.012, 68.328] (df 9) |
| stable/incremental | other | 11.479 | 0.1344 | [11.175, 11.783] (df 9) |
| stable/fresh | network | 114.576 | 0.1996 | [114.124, 115.027] (df 9) |
| stable/fresh | runtime | 147.149 | 1.8390 | [142.989, 151.309] (df 9) |
| stable/fresh | other | 27.458 | 0.4206 | [26.506, 28.409] (df 9) |
| stable/incremental | sum of 41 per-syscall point estimates | 141.570 | not available | not available (per-syscall intervals do not sum) |
| stable/fresh | sum of 41 per-syscall point estimates | 289.183 | not available | not available (per-syscall intervals do not sum) |

Totals: the total for each arm is the sum of its per-syscall point estimates (141.570 for stable/incremental and 289.183 for stable/fresh, from the rows above). The per-syscall intervals do not sum to a total interval, so no interval is given for the total.

Limitations recorded by A, each applying to every estimate above:

- This is an estimate, not exact per-pass attribution.
- Startup, calibration and fixture setup are not assumed to cancel between N=360 and N=720. The estimate contains any N-independent difference between the two processes.
- Block drift is not removed. Collections A and B run in different blocks of the slot, so drift is confounded with N.
- The in-process loopback fixture servers are set up and torn down in every invocation, so their syscalls sit inside the whole-process counts and inside the estimate.
- Non-pass costs that grow with N (GC cycles, heap growth, runtime threads) are inside the estimate.

### 24.8 Confidence intervals and limitations

- The 95% intervals use Student's t with 9 degrees of freedom and assume the ten repetitions of each cell are independent draws. They describe within-design spread only. They are not a correction for bias.
- Clean and strace timings are not required to be equal, and clean latency is not estimated from strace durations.
- The N=360 fixture counters are predictions from the pinned stable workload pattern, checked exactly on every run. They are not an independent measurement.
- Preflights are validation evidence only and appear in no result table.
- The clean partner is the clean reference and has no strace counts, so it is absent from the syscall tables by design.

### 24.9 Secondary equivalence results

Secondary equivalence results were not produced by the final recovery. The recovery JSON contains no equivalence fields, and the report describes none. No equivalence analysis is claimed, and none is required for this baseline.

### 24.10 Namespace evidence and its limits

Namespace evidence exists in the original Slot 3A directory: `runs/slot3A/evidence/netns-identity.json`, sha256 `e051b586ac6e917e3ca17f7ce6af6a99116cf11919263c6809e2668c7a002f59`. It is not part of `recovery.json`, and no inventory records its hash. Its content:

- `init_userns`: true. `self_uid`: 1000.
- `self_net`: `net:[4026531833]`.
- Reference process: `uresourced`, pid 2289, `net:[4026531833]`, starttime 3045.
- `matched`: true.
- PID 1 network namespace: read failed, `Permission denied`.

Limitations, recorded in the file itself: this match does not establish the initial network namespace, and Slot 1A's namespace identity was not captured, so exact retrospective namespace equivalence between Slot 1A and Slot 3A cannot be established. The file shows only that the Slot 3A process and the reference process `uresourced` shared a network namespace when it was captured. The initial network namespace was not identified, because PID 1 could not be read. The Slot 2B namespace work (section 20) is a separate workload and is not this evidence.

### 24.11 What this section does not establish

- The cause of the allocation and byte shifts, which is unknown.
- Secondary equivalence results (not produced by the final recovery).
- Exact retrospective namespace equivalence with Slot 1A, and the initial network namespace (section 24.10).
- A successful collector pairing, which did not occur.
- Per-pass syscall counts: the estimates are whole-process estimates per added pass, not per-pass measurements (row SYS).
- Any result from the rehearsal runs, which are not used.
- A partner-environment match.

### 24.12 Publication note

The recovery report's heading (v2.1) is cosmetic and is disclosed. The original outputs are not modified. No one of the three recovery output files contains a username or home path. Section 19 gives the normalization and verification rules for any copy.

### 24.13 Replay of the Slot 3A recovery

The original-hash recovery gates cannot replay against the normalized copies. The accepted analyzer refuses the publication copies at its partner-preservation gate, by design, and the gates are not weakened. Replay is possible only on the original evidence, from a clean checkout at 82ec792e, with the original module directory and the original home layout (`slots/3A/REPRODUCE-3A.md`, section 3b). The bundle owner reports that this replay reproduces `recovery.json` and `RECOVERY-REPORT.md` byte for byte. That result is the bundle owner's report and was not re-run for this document.

## 25. Normalized binary profiles

### 25.1 Distribution

499 normalized profiles (`.prof` and `.pb.gz`), 13,032,605 bytes, in `binary-profiles/normalized/`, with the same relative paths as the accepted artifact. `MANIFEST.tsv` gives, for each profile, the original sha256, the normalized sha256, the sizes and the check results. The text records are in `slots/1D/`. `OMISSIONS.md` lists each omitted artifact file and where it is.

### 25.2 Verification

From the bundle root, `python3 -I -B tools/verify_profiles.py binary-profiles` gives RESULT PASS: 499 profiles, 499 sha256 matches, 499 decompressed-size matches and 499 decoded protobufs. The approved public module identity, counted separately, occurs 23,136 times in decoded strings. It is the public GitHub module path, allowlisted by the privacy rule, and it is not a personal identifier. Residual classes in decoded strings: none.

### 25.3 Normalization

Only string-table entries are replaced, using the documented substitutions: `REPO/` for the repository root, `GOROOT/` for the Go toolchain root, `GOMODCACHE/` for the module cache, and `[vdso]` is kept as the kernel mapping name. Sample values, stacks, function and location identifiers, line numbers and `time_nanos` are unchanged. `time_nanos` is intentionally preserved.

### 25.4 Reproducibility

The normalized protobuf content is reproducible: the bundle reports that two independent runs gave identical normalized hashes for all 499 profiles. Gzip byte identity is not established. Re-compressing the same protobuf with a different compressor gives different gzip bytes, so the published profiles are the accepted bytes.

### 25.5 Analysis without the executable

`go tool pprof -top` and `-peek` work on the normalized profiles without the executable (checked here on one profile, `analysis/cpu-events-forced.pb.gz`, with exit 0 for both). `-list` needs the sources. `-disasm` needs the executable, which is not part of this artifact, so disassembly is the one analysis the normalized profiles cannot reproduce.

### 25.6 Acceptance record

H's review and the conductor's acceptance are separate records (`CONDUCTOR-DECISIONS.md`):

- H verified all eight substantive normalized-profile requirements (item 5).
- H's last review returned REVISE, and its concern was three documentation corrections (item 6).
- The conductor accepted the normalized profiles and authorized D to resolve those three corrections (item 7).

No H verdict file is in the bundle; H's findings are recorded only in the decision record. The amended bundle changes seven documents relative to the integrated final bundle (section 0). This report does not assert which of those changes resolve the three corrections.

### 25.7 Withheld

The original executable, the original profiles and the original text records are not in the bundle. Their original sha256 values are in `MANIFEST.tsv` (`orig_sha256`) and `TEXT-MANIFEST.tsv` (`original_sha256`).

### 25.8 Privacy scan

Rule result PASS (`binary-profiles/SCAN-REPORT.txt`). Profiles scope, 499 files: allowlisted GitHub module identity, 23,136 occurrences. Text and manifests scope, 497 files: absolute documented system paths, 318; allowlisted identity, 7,870; placeholders, 331.
