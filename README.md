# Network Doctor

<img src="site/assets/network-doctor-logo-128.png" alt="" width="32" height="32"> **Find out where a connection is failing and what to try next.**

Network Doctor is a free, open-source terminal app for Linux, macOS, and Windows. It checks
your network or a specific site or server, explains what it found, and says when
there is not enough evidence to pin down a cause.

**[Install Network Doctor](#install), then run `netdoc`.**
[See a diagnosis](#see-a-diagnosis) · [Follow the first-run guide](https://networkdoctor.dev/wiki/Getting-Started/)

## Install

Network Doctor runs on **Linux, macOS, and Windows**. The command is `netdoc`.

### macOS and Linux (Homebrew)

```sh
brew install network-doctor
```

### Windows (Scoop)

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

<a name="linux"></a>

### Linux packages

Download a `.deb`, `.rpm`, or `.apk` from the
[latest release](https://github.com/heymaikol/network-doctor/releases/latest)
and install it with your package manager.

Linux packages include both `netdoc` and `netdoc-sim`. For commands by
platform, see the [Linux installation guide](docs/installation.md#linux).

On Arch Linux, use the community AUR package [`network-doctor`](https://aur.archlinux.org/packages/network-doctor). See the [Arch installation guide](docs/installation.md#arch-linux-community-aur) for the binary-package option and build steps.

### Everywhere else

Download a [prebuilt binary](https://github.com/heymaikol/network-doctor/releases/latest)
or install with a current patched Go release (minimum: 1.27.4):

```sh
go install github.com/heymaikol/network-doctor/v2/cmd/netdoc@latest
```

Homebrew installs `netdoc` only. See the
[installation guide](docs/installation.md) for updates and download verification.

<a name="usage"></a>

## Try it

Choose the command that matches your problem:

- **Several things will not connect:** `netdoc`
- **One website will not load:** `netdoc github.com`, using the website hostname.
- **An SSH service will not connect:** `netdoc ssh://server.example.com`. For a different port, use `netdoc ssh://server.example.com:2222`.
- **The problem comes and goes:** Add `--watch` to the command, for example `netdoc --watch github.com`.

Read the summary, then select a failed check to see the evidence and what to
try next. Press `?` for controls. Watch Mode samples the connection; it can miss
interruptions between checks.

**Sharing a report?** Files saved with `w` can include private network details.
Start with a sanitized support report that skips external reference checks:

```sh
netdoc --no-reference-egress --public-dns= --support support.ndoc github.com
```

These flags omit Network Doctor's built-in reference checks and the public DNS
second opinion. The run can still use your configured DNS resolver and contact
the target you choose. Some diagnoses need the omitted checks. Network Doctor
does not upload the report. Review it before sharing.
See [support reports](docs/reference.md#support-snapshots) for details.

## See a diagnosis

[![Network Doctor showing a failed DNS check and explaining what to try next](assets/hero-poster.png)](https://networkdoctor.dev/assets/hero.mp4)

[Play the demonstration](https://networkdoctor.dev/assets/hero.mp4). In this
example a printer name does not resolve, so checks that need its address do not
run. The first step is to verify the name and name resolution.

## What can Network Doctor help with?

- **Find where a connection fails.** Check your local network, DNS, internet
  access, and the connection to a website or server.
- **Understand the result.** Get a plain-language explanation and practical
  next steps, not just raw command output.
- **Catch intermittent issues.** Use Watch Mode to see failures and recoveries
  over time.
- **Investigate further.** Open familiar tools such as ping, traceroute, and
  DNS lookup from the terminal interface, or explore devices on your LAN.
- **Check Bluetooth on Linux.** Run [`netdoc --bluetooth`](docs/reference.md#bluetooth-on-linux)
  to check radio blocks, or add `device` to inspect a known connection and tethering.
- **Save and compare diagnoses.** Keep a report for later, compare a working
  connection with a broken one, or prepare a support report to share.
- **Troubleshoot from another computer.** Run checks remotely or compare what
  two machines experience.
- **Use it in scripts.** Get JSON output and exit codes with
  `netdoc --json github.com`.

For service profiles, two-sided diagnosis, route analysis, imports, and every
available option, see the [technical reference](docs/reference.md).

<a name="think-you-can-beat-network-doctor"></a>

## Challenge Mode

[Watch the Challenge Mode demonstration](https://youtu.be/dD_5fma-eNI).

Want to practice troubleshooting? Challenge Mode gives you a deliberately
broken network to diagnose, then compares your answer with what actually went
wrong. Everyone gets the same daily challenge.

On Linux, install a Linux package that includes `netdoc-sim`, then run:

```sh
netdoc-sim challenge -daily
netdoc-sim challenge -id V4-8F42C1  # Replay a friend's challenge
```

On macOS or Windows, use the simulator's container image:

```sh
docker run --rm -it --cap-add SYS_ADMIN ghcr.io/heymaikol/netdoc-sim:latest challenge -daily
```

Challenges run locally, without an account or leaderboard.
See the [Challenge Mode guide](https://github.com/heymaikol/network-doctor/wiki/Challenge-Mode)
for more ways to play.

## Documentation

- [Getting started](https://networkdoctor.dev/wiki/Getting-Started/): your first diagnosis
- [Understanding your diagnosis](https://networkdoctor.dev/wiki/Understanding-Your-Diagnosis/): what the results mean
- [Troubleshooting and FAQ](https://networkdoctor.dev/wiki/Troubleshooting-and-FAQ/): common questions
- [Installation details](docs/installation.md) and [technical reference](docs/reference.md): platforms, flags, and advanced features
- [Simulator guide](docs/simulation.md): Challenge Mode and network simulation

If you came here from an older guide:

- <a name="verify-your-download"></a>[Verify your download](docs/installation.md#verify-your-download)
- <a name="drill-down-tools"></a>[Drill-down tools](docs/reference.md#drill-down-tools)
- <a name="json-output"></a>[JSON output](docs/reference.md#json-output) and <a name="exit-codes"></a>[exit codes](docs/reference.md#exit-codes)
- <a name="how-it-diagnoses"></a>[How Network Doctor diagnoses a connection](docs/reference.md#how-it-diagnoses)

You can also browse the [documentation site](https://networkdoctor.dev/).

## Contributing

Contributions are welcome, from Go and terminal UI development to
documentation, packaging, and testing on real networks. Start with
[good first issues](https://github.com/heymaikol/network-doctor/issues?q=is:issue+is:open+label:%22good+first+issue%22),
[help wanted](https://github.com/heymaikol/network-doctor/issues?q=is:issue+is:open+label:%22help+wanted%22),
or [CONTRIBUTING.md](CONTRIBUTING.md).

<a name="tests"></a>

Run `./scripts/check.sh` to validate changes. Report security issues privately using [SECURITY.md](SECURITY.md).

## Support

Need help with a specific network problem? I offer a
[paid personal diagnosis](https://tally.so/r/KYK7Y7): a written assessment,
suggested next steps, and one follow-up reply. The introductory price is
**$25 USD, one time, for the first five cases**. Diagnosis does not guarantee
a repair. Reports remain local unless you choose to share one.

Network Doctor is free and independently maintained. You can
[sponsor development](https://github.com/sponsors/heymaikol) if it has helped you.

## Project status

[![CI](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/heymaikol/network-doctor)](https://github.com/heymaikol/network-doctor/releases/latest)
[![License: Apache-2.0](https://img.shields.io/github/license/heymaikol/network-doctor)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-networkdoctor.dev-1f6feb)](https://networkdoctor.dev/)
[![Go Reference](https://pkg.go.dev/badge/github.com/heymaikol/network-doctor/v2.svg)](https://pkg.go.dev/github.com/heymaikol/network-doctor/v2)
[![Coverage](https://codecov.io/gh/heymaikol/network-doctor/branch/main/graph/badge.svg)](https://app.codecov.io/gh/heymaikol/network-doctor)

## License

[Apache License 2.0](LICENSE).
