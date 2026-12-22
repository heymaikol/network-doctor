<a name="network-doctor"></a>
<h1><img src="assets/readme/field-wordmark-compact.svg" width="560" alt="Network Doctor"></h1>

**Find out what stopped working when a site won’t load or your connection drops.**

A free, open-source terminal app for Linux, macOS, and Windows. See what the checks found, what they couldn’t tell you, and what to try next.

**Install:** [Linux](#linux-packages) · [macOS](https://networkdoctor.dev/docs/installation/#choose-a-macos-install) · [Windows](#windows-zip-no-package-manager-needed)  
[First run](#try-it) · [Documentation](#documentation) · [Project website](https://networkdoctor.dev/)

## See a diagnosis

**The device stopped responding, then came back.** Watch recorded both events in this simulation.

<a href="https://www.youtube.com/watch?v=t8G7p20Nuxc"><picture><source media="(min-width: 560px)" srcset="assets/readme/watch-recovery-field-cover.svg"><img src="assets/readme/watch-recovery-incident.png" width="760" alt="Play the Watch Mode demo: the actual incident view shows two failing passes before the simulated connection recovered."></picture></a>

[Play the 37-second recording](https://www.youtube.com/watch?v=t8G7p20Nuxc) · [Read the text walkthrough](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/#3-use-watch-mode-to-record-failures-and-recoveries)

Watch shows what it observed, not what happened between checks.

<details>
<summary>Another example: a name that does not resolve</summary>

**The example name didn’t resolve.** This recording uses the deliberately nonexistent `printer.invalid`. Checks that needed its address didn’t run. This result doesn’t establish a DNS outage or show whether other sites work.

[Play the terminal recording](https://networkdoctor.dev/assets/hero.mp4) · [Read the diagnosis and next steps](https://networkdoctor.dev/wiki/DNS-Server-Not-Responding/#read-the-homepage-demo)

<a href="https://networkdoctor.dev/assets/hero.mp4"><img src="assets/hero-poster.png" alt="Play the Network Doctor recording: printer.invalid did not resolve, so checks that needed an address did not run." width="760"></a>

</details>

## Install

[Download a package or binary](https://github.com/heymaikol/network-doctor/releases/latest) if your instructions below say to use a release file.

<a name="linux"></a>

### Linux packages

1. **Choose a package.** For Debian or Ubuntu, use the `.deb`. For Fedora, use the `.rpm`.
2. **Choose a processor.** Run `uname -m` in Terminal. If it prints `x86_64` (Intel or AMD), choose `amd64`. If it prints `aarch64` (64-bit ARM), choose `arm64`.
3. **Install the file.** [Verify the download](docs/installation.md#verify-your-download), then open Terminal in the download folder (`cd ~/Downloads` if that’s where it is). Replace `FILENAME` with the full filename, including its extension, and run just your system’s line:

   - **Debian or Ubuntu:** `sudo apt install ./FILENAME`
   - **Fedora:** `sudo dnf install ./FILENAME`

The prebuilt `.deb`, `.rpm` and `.apk` packages install both `netdoc` and `netdoc-sim`. Run `netdoc --version` to check the install.

<details>
<summary>Alpine, Arch and standalone Linux</summary>

The [other Linux installation methods](docs/installation.md#linux) cover Alpine’s `.apk`, community packages for Arch Linux, and running a standalone binary without installing a package.

</details>

### macOS and Linux (Homebrew)

On a Mac, open Terminal. If you already use Homebrew, this installs `netdoc` on macOS or Linux:

```sh
brew install network-doctor
netdoc --version
```

<details>
<summary>Mac without Homebrew</summary>

From the release above, download the standalone `netdoc_` file ending in `_darwin_arm64` for Apple silicon or `_darwin_amd64` for Intel. **Apple menu → About This Mac** says **Chip** for Apple silicon and **Processor** for Intel. Choose the binary itself, not the file ending in `.sbom.json`.

[Verify the download](docs/installation.md#verify-the-standalone-mac-file). In Terminal, open the download folder (`cd ~/Downloads` if it’s there). Replace `FILENAME` below with the full filename:

```sh
chmod +x ./FILENAME
./FILENAME --version
```

Use `./FILENAME` instead of `netdoc` in every example below. If macOS blocks the file, leave its protections on and [check your installation](docs/installation.md#check-your-installation).

</details>

### Windows ZIP (no package manager needed)

In **Settings → System → About**, look for **System type**. From the release above, download the ZIP ending in `_windows_amd64.zip` for an x64-based PC or `_windows_arm64.zip` for an ARM-based PC. Neither ZIP works on 32-bit Windows.

Extract the ZIP. In File Explorer, open the extracted folder containing `netdoc.exe`, type `powershell` in the address bar, and press Enter. Then run:

```powershell
.\netdoc.exe --version
```

### Windows (Scoop)

Already use Scoop? In PowerShell, run:

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

<a name="everywhere-else"></a>
<a name="verify-your-download"></a>

[Detailed installation and download verification](docs/installation.md#verify-your-download).

<a name="usage"></a>

## Try it

Using the Windows ZIP? Open PowerShell in the extracted folder and run `.\netdoc.exe` instead of `netdoc` in the examples below.

By default, Network Doctor can contact your chosen target and public services to compare results. If your network permits local checks only, run `netdoc --no-reference-egress --public-dns=` instead. This cannot tell whether the internet is reachable. If you’re not allowed to run diagnostic tools on this network, don’t run them.

Open Terminal (Linux or macOS) or PowerShell (Windows). To check your connection, type this and press Enter:

```sh
netdoc
```

If only one website won't load, run `netdoc github.com`, replacing `github.com` with that site's name. Read the summary first. If a check failed, select it to see what happened and what to try. Press `?` for controls.

**SKIP** means the check didn't run, so you can't tell whether it would have passed. If the **Target path** shows that check, follow its prerequisite chain, or look up `deps` in a [saved snapshot](https://networkdoctor.dev/docs/reference/#snapshot-format-and-versioning) from the same run. The row above may be unrelated. If you can't establish which prerequisite blocked the check, leave it unknown.

If the connection keeps dropping, run `netdoc --watch` to see when checks fail and recover. Press **q** on the results screen to stop. Very brief drops can happen between checks and go unnoticed.

**Before sharing:** Reports saved with `w` may contain private details. A [support report](https://networkdoctor.dev/docs/reference/#support-snapshots) reduces what is included but isn't anonymous. Network Doctor doesn't upload reports. Review yours before sharing.

<a name="what-you-can-do"></a>

## Four ways to investigate

### Catch the change with Watch

For a connection that drops and comes back, capture what changed. **What to notice:** In this separate sample, Watch recorded an HTTPS error reply. The page and sign-in were not tested; a gap in the record does not establish uptime.

<a href="assets/readme/watch-mode-evidence.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/watch-mode-evidence.svg"><img src="assets/readme/watch-mode-mobile.svg" alt="Open the full Watch capture: an HTTPS error reply was recorded, but the page and sign-in were not tested." width="660"></picture></a>

[Use Watch for intermittent drops](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/#3-use-watch-mode-to-record-failures-and-recoveries)

### Compare what the retest measured

See which checks changed. **What to notice:** DNS changed from fail to pass between two runs. That does not prove what caused the change or whether your fix worked.

[![Retest comparison showing that DNS changed from fail to pass in two sample runs.](assets/readme/retest-evidence.svg)](assets/readme/retest-evidence.svg)

[Understand retest comparisons](https://networkdoctor.dev/docs/reference/#manual-retest-comparison)

### See devices in a network snapshot

View a snapshot of a network you’re authorized to check. **What to notice:** This saved scan marked one host reachable. The other entries were cached neighbors. This does not show which devices are online now.

<a href="assets/readme/discovery-map-evidence.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/discovery-map-evidence.svg"><img src="assets/readme/discovery-map-mobile.svg" alt="Open the full saved Network Map capture: one host was marked reachable and other entries are cached neighbors." width="660"></picture></a>

[Read the Network Map controls](https://networkdoctor.dev/docs/reference/#usage-details)

### Practice on a simulated network

Challenge Mode gives you a simulated network to investigate. **What to notice:** The briefing asks you to find what’s wrong and gives you a target to check, not the solution. It runs on Linux or in a [Linux container](docs/simulation.md#running-it-in-a-container) on macOS or Windows.

<a href="assets/readme/challenge-briefing.png"><picture><source media="(min-width: 560px)" srcset="assets/readme/challenge-briefing.png"><img src="assets/readme/challenge-briefing-mobile.png" alt="Open the full Challenge briefing: an easy challenge asks what is wrong on the simulated network, without showing the solution." width="660"></picture></a>

[See how Challenge Mode works](https://networkdoctor.dev/wiki/Challenge-Mode/)

The terminal examples are controlled captures, not live measurements from your network.

<a name="what-can-network-doctor-help-with"></a>

## Documentation

Start with the [Getting Started guide](https://networkdoctor.dev/wiki/Getting-Started/) if a command won’t start or you need help reading your first result.

<a name="drill-down-tools"></a>
<a name="json-output"></a>
<a name="exit-codes"></a>
<a name="how-it-diagnoses"></a>

For diagnostic behavior, extra tools, JSON and exit codes, see the [technical reference](https://networkdoctor.dev/docs/reference/).

<details>
<summary>Troubleshooting and advanced reference</summary>

- [Troubleshooting and FAQ](https://networkdoctor.dev/wiki/Troubleshooting-and-FAQ/) and [how to read your results](https://networkdoctor.dev/wiki/Understanding-Your-Diagnosis/).
- [How it diagnoses](https://networkdoctor.dev/docs/reference/#how-it-diagnoses), [extra tools](https://networkdoctor.dev/docs/reference/#drill-down-tools), [JSON output](https://networkdoctor.dev/docs/reference/#json-output), and [exit codes](https://networkdoctor.dev/docs/reference/#exit-codes).
- [Bluetooth diagnostics on Linux](https://networkdoctor.dev/docs/reference/#bluetooth-on-linux).
- [Reference Markdown source](docs/reference.md).

</details>

<a name="think-you-can-beat-network-doctor"></a>

## Challenge Mode

Practice on a deliberately broken network without changing your own. The [Challenge Mode guide](https://networkdoctor.dev/wiki/Challenge-Mode/) explains how to play.

<details>
<summary>Simulator commands</summary>

The [simulator reference](docs/simulation.md#challenge-mode) has the maintained command examples.

</details>

<a name="tests"></a>

## Contributing

If Network Doctor helped you, use **Star** at the top of this repository to help others discover it.

See the [contribution guide](CONTRIBUTING.md#validation) and run `./scripts/check.sh` before submitting changes. Report security issues privately via [SECURITY.md](SECURITY.md).

## Support

Still stuck after the free guides? [Personal Network Diagnosis](https://networkdoctor.dev/personal-network-diagnosis/) explains the optional paid service and its limits.

[Sponsor once](https://github.com/sponsors/heymaikol?frequency=one-time) or [sponsor monthly](https://github.com/sponsors/heymaikol).

## Project status

<details>
<summary>Release and build status</summary>

[Latest release](https://github.com/heymaikol/network-doctor/releases/latest) · [Build status](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml)

</details>

## License

[Apache License 2.0](LICENSE).
