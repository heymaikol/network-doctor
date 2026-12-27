# Issue #413 performance baseline: evidence and reproduction

This directory holds the #413 performance baseline report and its evidence bundle. Start with [REPORT.md](REPORT.md).

| File | What it is |
|---|---|
| [REPORT.md](REPORT.md) | The baseline report: results, validation, limitations and the provenance of each number. |
| [evidence.tar.gz](evidence.tar.gz) | The accepted evidence bundle, as a deterministic archive. |

## Identity

| Item | Value |
|---|---|
| Archive `evidence.tar.gz` | 14,959,899 bytes; sha256 `1279976090bdc39c881b3e03b35f13ac041da9c0286ed1820db7b3f541bb3ddd` |
| Top-level directory in the archive | `bundle-amended-20261202T225527Z/` |
| Bundle root `SHA256SUMS` | sha256 `9a721479429098da0908906714275563291a24041aa3f39924791855c025e747` |
| Checksum entries | 3,745, listed in `SHA256SUMS` |
| Files | 3,746 (the 3,745 entries plus `SHA256SUMS`), in 488 directories; 4,234 archive members |
| Normalized binary profiles | 499, 13,032,605 bytes, in `binary-profiles/normalized/` |

`REPORT.md` and this README are not inside the archive, so no checksum depends on them.

The conductor accepted this amended bundle, root `SHA256SUMS` `9a721479429098da0908906714275563291a24041aa3f39924791855c025e747`, following A's amendment verification. E accepted the predecessor bundle. This README does not claim an independent E review of the amended hash.

The archive includes `analysis-artifacts/` (the six analysis artifacts cited in REPORT.md, section 17) and `CONDUCTOR-DECISIONS.md`. REPORT.md, section 0, gives the acceptance record.

## Verify the evidence

Run these in a fresh directory under your home, with a POSIX shell, `sha256sum`, `tar` and Python 3.

```sh
ARCHIVE="$HOME/evidence.tar.gz"        # the downloaded archive
DEST="$HOME/netdoc-413-verify"
mkdir -p "$DEST" && tar -xzf "$ARCHIVE" -C "$DEST"
echo "1279976090bdc39c881b3e03b35f13ac041da9c0286ed1820db7b3f541bb3ddd  $ARCHIVE" | sha256sum -c
cd "$DEST/bundle-amended-20261202T225527Z"
echo "9a721479429098da0908906714275563291a24041aa3f39924791855c025e747  SHA256SUMS" | sha256sum -c
sha256sum -c SHA256SUMS
env -i HOME="$(mktemp -d)" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -I -B tools/verify_bundle.py
env -i HOME="$(mktemp -d)" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -I -B tools/residual_scan.py .
env -i HOME="$(mktemp -d)" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -I -B tools/verify_profiles.py binary-profiles
```

Expected results: both hashes match; `sha256sum -c SHA256SUMS` reports 3,745 OK; `verify_bundle.py` ends with `RESULT PASS`; `residual_scan.py` reports `problems: 0`; `verify_profiles.py` ends with `RESULT PASS` and reports 499 profiles.

`./scripts/check.sh` in the repository does not run the bundle verifier, so these commands are the verification for the evidence.

## Reproduce the derivation (scratch copy only)

Running the derivation inside the extracted bundle overwrites generated files under `derived/baseline/outputs/` and invalidates the bundle's checksum inventory. Copy the whole bundle first. The portable derivation reads its inputs from the bundle root, so a copy of `derived/baseline` alone does not work.

```sh
SCRATCH="$HOME/netdoc-413-repro"
mkdir -p "$SCRATCH" && cp -a "$DEST/bundle-amended-20261202T225527Z" "$SCRATCH/bundle"
cd "$SCRATCH/bundle/derived/baseline"
env -i HOME="$(mktemp -d)" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -I -B derive_baseline_portable.py
(cd outputs && sha256sum -c SHA256SUMS.original)
```

Expected: the derivation reports `derived 60 1A runs and 60 1B runs; anomalies flagged: 3 ; dropped: 0`. Six outputs report OK. `provenance.tsv` reports FAILED against `SHA256SUMS.original`, as expected. The publication copy differs from the original in two `binary_path` cells. The regenerated copy differs from the publication copy in two `manifest_sha256` cells. REPORT.md, section 14.4, gives the details.

`derive_baseline.original.py` is the historical original-host script. It reads the original cache and cannot run from the bundle.

## Run the unit tests (scratch copy only)

```sh
mkdir -p "$SCRATCH/tmp"
cd "$SCRATCH/bundle/derived/baseline"
env -i HOME="$(mktemp -d)" TMPDIR="$SCRATCH/tmp" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -m unittest -q test_bench_evidence
```

Expected: `Ran 61 tests` and `OK`. The tests create Go toolchain telemetry state under `$HOME/.config/go/telemetry`, including an `upload.token` file. Use a disposable HOME, as above, and delete it afterwards. Do not run the tests with your own HOME.

## Collector versions and trust

The principal collector versions are listed below. REPORT.md, section 1A, has the full table, the corrections and the trust model.

- Historical measured collector (`82ec792e`): `b4752a2ba0247f8f54623f04465658899b7f15b236dec1088d3a5a83861b90bc`.
- Archived reproduction collector (inside `evidence.tar.gz`): the same hash, unchanged. It predates every correction.
- Previously hardened collector (`0eecaedd`): `2c1c4a3b14c39770a2c077474b57dfbb79d5992b7509b736b94cb565ea2eccf7`.
- Latest maintained collector (`docs/performance/bench_evidence.py` at `d47f02aa`, on the PR #522 branch): `24fd2da668ad5e01959dd2dcace210e46d15e953040f4aa7a033f2468cc191d1`.

The archived collectors predate the corrections, which cover the evidence reader, the strace output path, the output directory, the plan reader and descriptor handling. Use the historical reproduction commands above only with trusted, verified evidence. To inspect unfamiliar evidence, use the latest maintained collector.

## Collector contracts

- Plan authorization: `collect` requires `--plan-sha256`, the SHA-256 of the plan the operator reviewed. Plan bytes are verified before they are parsed or executed. The digest does not authenticate executable bytes or make the plan's commands safe.
- Paths: input and output directories must be owned by root or by the operator and must not be writable by their group or by others. Relative and absolute symlinks are resolved through validated descriptors, and each directory is validated before its entries are followed.
- Executables: the measured binary, arm programs, wrappers, strace, git and go are validated as regular files owned by root or by the operator, writable neither by their group nor by others, and executable by the operator. Validation and execution are separate operations.
- Platform: Linux only. Unsupported descriptor operations fail closed.
- Tests: run the test suite with TMPDIR set to a private directory owned by the operator, outside the system temporary directories.
- Compatibility: the archived reproduction collectors are unchanged, and the latest maintained collector regenerates the archived reports (see REPORT.md, section 1A).
- Measurement comparability: under `--strace` the measured program inherits the trace file's descriptor. Syscall counts from those runs are not zero-overhead measurements, and comparability across arbitrary workloads is not claimed.
- Limitations: root and processes under the operator's user id are outside the protection boundary. Plan execution is not sandboxed. Executable bytes are not authenticated by the digest. Wrapper-internal commands, interpreters, shared libraries and environment dependencies are not comprehensively verified. There is no filesystem durability guarantee. Regular-file reads are unbounded. Hard links, mount boundaries and non-atomic cross-file snapshots are outside the guarantee. Executable replacement between validation and execution is not prevented. No comprehensive execution integrity is claimed.

## Notes

- Lane letters (A to I) in REPORT.md name the workstreams that produced the evidence. They identify workstreams, not people, and carry no authority.
- Not included: the original benchmark executable, the original profiles, the original private evidence, the original manifests and the original provenance copy. Their original sha256 values are recorded in `binary-profiles/MANIFEST.tsv` and `derived/baseline/INPUT-HASHES.tsv`.
- Disassembly (`go tool pprof -disasm`) needs the executable and cannot be reproduced from the normalized profiles. Top and peek analyses do not need it.
- The original-hash recovery gates for Slot 3A cannot replay against the normalized copies. REPORT.md, section 24.13, gives the replay conditions.
- The three pinned plan files are withheld, so the pinned plans cannot be re-run from the archive (REPORT.md, section 14.3, item 13).
- `ORIGINAL-INVENTORY.tsv` and `NORMALIZED-COPIES.tsv` record only the IPv4 replacement for `validation/check-sh/simulation-netns-NOT-VALIDATED-ipip-absent.log`, not its hardware-address placeholders (REPORT.md, section 14.3, item 12).
