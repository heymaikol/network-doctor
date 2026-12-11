# Correlation bundle version 2: selection timeline (#390)

Base commit: `6e5c31d55fbd2fe8f0e32300186d2450876ef4bf`.

## Why version 2

A version 1 bundle proves historical edges: a BGP path was submitted as a zebra
route generation, a leg of it resolved through another route, and an operation
installed it. It does not say which route zebra had selected, or what the
kernel held, at a given moment. A route installed at startup and deleted later
still carries its installation claim. Joining the kernel's later rows to those
claims by prefix and nexthop group is ambiguous, because zebra reuses group IDs:
in every run here, the `10.10.2.0/24` row that survives r2's session loss moves
to nexthop group 14, which r2's `10.10.9.0/24` used before.

Version 2 is version 1 plus two collections the producer already records:
`selections`, each change of the route zebra selected for a destination, and
`operations`, each dataplane operation with its kernel ACK and main-thread
result, or `null` where none was recorded. The producer streams are unchanged
and keep schema version 1. `test_bundle.py` proves that a version 2 bundle with
both collections removed is byte for byte the version 1 bundle of the same run.

## Contents

| File | What it is |
| --- | --- |
| `noreplace-proof-bundle.json` | `../correlation-v1-noreplace/proof`, packaged by the installed packager |
| `nonroot-proof-bundle.json` | `../correlation-v1-nonroot/proof`, the same |
| `nonroot-initial-proof-bundle.json` | `../correlation-v1-nonroot/initial-proof`, the same |
| `fresh-proof/` | A new lab run, preserved byte for byte with its own `SHA256SUMS` |
| `fresh-proof-bundle.json` | `fresh-proof/identity/r1`, packaged by the scratch installation below |
| `fresh-installation/verified-build.json` | That installation's build manifest |
| `fresh-build.json` | The fresh build's identity and artifact hashes |
| `fresh-builder-aux-rpms.sha256` | The 25 locked RPMs that current Fedora mirrors no longer serve |
| `fresh-builder-unsigned-rpms.json` | Koji payload hashes of the 6 of them with no signed RPM published |
| `fresh-builder-rpm-signatures.sha256` | Fedora signature headers for those 6, and the RPMs with them spliced in |

The three preserved runs are of the certified build
`89f0152ef221c716119b8b739a6464a96eaf3ff526d54e5e6e0822bea0dc179d` on kernel
`7.2.11-200.fc44.x86_64`. Their identity streams are unchanged. Only their
packaging is new.

## Fresh run

The fresh run is of the corrected candidate build
`9a522b455f6347b1ce25a3cda9b6cc3bd6afb0e4f35aab1420928829935be454`
([candidate](../../../../../contrib/frr-correlation/v1/candidates/9a522b455f6347b1ce25a3cda9b6cc3bd6afb0e4f35aab1420928829935be454/README.md)),
on this lab host's kernel `7.3.8-300.fc45.x86_64`. The installed packager
refuses it, as it refuses every build but the certified one, and the repository
installation is unchanged: it still pins the certified build and kernel
`7.2.11-200.fc44.x86_64`. The candidate is not activated. `fresh-proof-bundle.json`
was written by a scratch installation that holds this change's version 2
`bundle.py` and `schema.json` beside `fresh-installation/verified-build.json`,
which is the candidate's manifest with `verified_kernel` changed to this host's
kernel. The candidate's `certification.json` and the earlier `provenance.json`
files record the version 1 packager they used, and are left as written.
`test_bundle.py` checks that nothing else differs and that the scratch
installation reproduces the bundle byte for byte.

The builder came from the unchanged `Containerfile` and RPM lock. Current Fedora
44 mirrors no longer serve 25 of the locked versions. 19 were fetched from Koji
as Fedora-signed packages (key `6d9f90a6`), and signature checking stayed on. 6
have no signed RPM published on Koji: `7zip-26.04-1`, `kernel-headers-7.2.4-200`, and
`python3`, `python3-libs`, `python3-devel`, and `python-unversioned-command`
`3.14.8-1`. For each of them, the RPM's `SIGMD5` header equals the payload hash
Koji records for that build output (`fresh-builder-unsigned-rpms.json`). Both
sets were served as read-only local repositories during `podman build`, so at
build time the 6 packages were checked against Koji's build record, not against
a Fedora signature.

Acceptance review closed that gap afterwards. Koji's signature cache holds a
Fedora 44 signature header (key `6d9f90a6`) for each of the 6, at
`data/sigcache/6d9f90a6/ARCH/NVRA.rpm.sig` under each build's Koji path. Each
header, spliced onto the exact unsigned RPM the build used in place of its
empty signature header, passes `rpmkeys --checksig` with the Fedora 44 primary
key (`36f612dcf27f7d1a48a835e4dbfcf71c6d9f90a6`): header signature, header
digest, and payload digest. So the installed bytes are the bytes Fedora signed.
`fresh-builder-rpm-signatures.sha256` lists the headers as downloaded and the
spliced RPMs.

The fresh build produced build ID `9a522b45` and all eight artifact hashes
identical to the candidate's certified manifest (`fresh-build.json`). That
shows the candidate build reproduces. It does not authenticate the candidate
beyond its own certificate, and it activates nothing.

The builder image is `localhost/netdoc390-builder:v1`, image ID
`e0c3fc1ffc2e3d22f3bcd9746336c8c7f0555be3a5f6b5a93d4958e2c8927522`, on base
`registry.fedoraproject.org/fedora@sha256:2d894246f63e15be3557d103c50e5fdef67bf50b34e35d54753966b9c1854608`.
It ran rootless under a dedicated podman root, and the lab ran in
`unshare -Urnm` namespaces with no external routing infrastructure.

The lab is `contrib/frr-correlation/v1/lab.sh` in `MODE=proof`: r1 (AS 65001)
peers with r2 (10.0.1.2) and r3 (10.0.3.3, both AS 65002). r3 sends
`10.10.2.0/24` with next hop 10.0.1.2, so r1 holds two paths for it with one
next hop. Static `198.51.100.0/24` via 10.10.9.2 resolves through r2's BGP
`10.10.9.0/24`. The phases are `before`, `withdrawn` (r2: `no network
10.10.9.0/24`), and `session_lost` (r2's bgpd killed). `events.log` records both
changes. The lab exited 0 with `DONE`.

## What the bundles show

At each phase's route table collection time, the last selection of every
destination, checked against the last completed operation, names exactly the
table 254 rows of that phase's kernel dump (`all-routes.json`), for all four runs
and all three phases (`test_timeline_replay_matches_independent_kernel_rows`).
No selection or operation is recorded within six seconds of any collection
time.

`internal/app` reads these bundles to rate the lab's own changes before they
happen. From `before`, r2 withdrawing `10.10.9.0/24` rates that row and
`198.51.100.0/24` `reachability_lost`. From `withdrawn`, r2's session loss rates
`10.10.2.0/24` `redundancy_lost` with next hop 10.0.1.2 kept. The next phase's
kernel dump agrees with each rating and with every row left unlisted
(`TestCorrelatedForwardingMatchesKernelTransitions`).

## Limits

- The bundles are declared evidence. Nothing here authenticates a router,
  build, or capture to netdoc, and netdoc reports none as authenticated.
- One topology, IPv4 unicast, default VRF, table 254, eBGP, and a single
  recursive static route. MED, iBGP, add-path, ECMP with different next hops,
  and graceful restart are not exercised.
- The fresh run validates the corrected candidate, not the certified build,
  and its packaging names a kernel the installed packager would refuse.

## Follow-up technical debt

The historical verification scripts are records of earlier certifications. They
are left unchanged, they do not pass on `main`, and CI does not run them. Version
2 adds failures only behind checks that already fail, so each script still stops
at the same first failure:

| Script | First failure on `main` | Added behind it by version 2 |
| --- | --- | --- |
| `correlation-v1-authorized/verify.py` | eight input pins and the implementation hash | the `schema.json` pin and the version 1 replay |
| `correlation-v1-nonroot/verify.py` | six input pins, the implementation hash, and the `bundle.py` pin | the `schema.json` pin and both version 1 replays |
| `correlation-v1-authorized/verify-inputs.py` | does not run: it reads a removed worktree path | the `schema.json` input |
| `correlation-investigation/verify.py` | passes | nothing |

The candidate certification in `contrib/frr-correlation/v1/candidates/` and the
version 1 provenance records also pin the version 1 schema hash. Activating that
candidate needs a new validation against version 2.

Paying this down needs a decision. Re-pinning the scripts to current inputs would
certify files their original runs never saw. The alternative is one current
verifier that replays the preserved runs through the version 2 packager, as
`test_version_2_is_version_1_plus_the_timeline` already does for every preserved
bundle. Until then, the packager tests and the checksum manifests are the checks
that hold.

## Reproduction

In this directory:

```sh
sha256sum --check --strict SHA256SUMS
(cd fresh-proof && sha256sum --check --strict SHA256SUMS)
```

From the repository root:

```sh
python3 -B -I -m unittest discover -s contrib/frr-correlation/v1 -p test_bundle.py
go test -run 'Correlat' ./internal/app ./internal/frrbgp
```

A new lab run needs the candidate's builder and build, as in its README, then:

```sh
SCRATCH=$PWD/lab BGPD_VTY_PORT=2605 ZEBRA_VTY_PORT=2611 MODE=proof \
  timeout 600 unshare -Urnm bash contrib/frr-correlation/v1/lab.sh
```
