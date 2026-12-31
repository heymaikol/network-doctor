<a name="network-doctor"></a>
<h1><img src="assets/readme/field-wordmark-compact.svg" width="560" alt="Network Doctor"></h1>

**Troubleshoot your connection.** A free terminal app.

**Install:** [Linux](#linux-packages) · [macOS](https://networkdoctor.dev/docs/installation/#choose-a-macos-install) · [Windows](#windows-zip-no-package-manager-needed)  
[First run](#try-it) · [Documentation](#documentation)

## See a diagnosis

**A check failed twice, then passed.** Watch recorded this simulated drop and recovery.

<a href="https://www.youtube.com/watch?v=t8G7p20Nuxc"><picture><source media="(min-width: 560px)" srcset="assets/readme/watch-recovery-desktop.svg"><img src="assets/readme/watch-recovery-mobile.svg" width="760" alt="Watch demo link. In this simulated example, the selected check shows pass, fail, fail, pass and the last incident recovered."></picture></a>

[Play the 37-second recording](https://www.youtube.com/watch?v=t8G7p20Nuxc) · [Read the text walkthrough](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/#3-use-watch-mode-to-record-failures-and-recoveries)

The still is from a separate simulated run. Watch shows what it observed, not what happened between checks.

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

**Only run diagnostics if this network allows them.** A normal run can contact your chosen target and public services.

### 1. Run a diagnosis

Already have a diagnosis from setup? Skip to **2. Read the result** below.

Open Terminal (Linux/macOS) or PowerShell (Windows).

<details>
<summary>ZIP or standalone setup</summary>

Follow the setup for [Windows ZIP](docs/installation.md#windows-zip-no-package-manager-needed), [standalone Linux](docs/installation.md#run-the-standalone-linux-binary), or [standalone Mac](docs/installation.md#run-the-standalone-mac-download) first. Run the examples from the folder containing the program. In every example under **Try it**, replace only `netdoc`: use `.\netdoc.exe` for Windows ZIP or `./FILENAME` for standalone Linux or Mac, using the exact filename.

</details>

<details>
<summary>Local checks only</summary>

If local checks are allowed, run `netdoc --no-reference-egress --public-dns=` with **no site name**. Using a download? Use the executable from ZIP or standalone setup above. This skips built-in online checks and cannot tell whether the internet is reachable. Adding a site name can contact it and use your configured DNS server, which may be outside your network.

</details>

**Package install, with online checks allowed:**

```sh
netdoc
```

### 2. Read the result

Start at the **summary**. If there’s a **Try first** line, use it for the next step. Select a failed check for its explanation, or press `?` for the controls.

**Read without installing:** Recorded example from the deliberately nonexistent `printer.invalid`, not a test of your network.

![Cropped recorded example. The summary reads “Website names are not being found.” The first suggestion reads “Try first: Check that the name is spelled correctly.” The target is the deliberately nonexistent printer.invalid.](assets/readme/first-run-read-excerpt.png)

<details>
<summary>One site, intermittent drops, or a skipped check</summary>

Using a download? Use the executable from ZIP or standalone setup above.

- **One website won’t load and online checks are allowed:** Run `netdoc github.com`, replacing `github.com` with that site’s name.
- **The connection keeps dropping and online checks are allowed:** Run `netdoc --watch` to see when checks fail and recover. Press **q** on the results screen to stop. Very brief drops can happen between checks and go unnoticed.
- **SKIP:** The check didn’t run, so you can’t tell whether it would have passed. If the line that starts with **This computer** shows it, follow that chain, or look up `deps` in a [saved snapshot](https://networkdoctor.dev/docs/reference/#snapshot-format-and-versioning) from the same run. The row above may be unrelated. Leave the reason unknown if you can’t establish the prerequisite.

</details>

**Before sharing:** Reports saved with `w` may contain private details. A [support report](https://networkdoctor.dev/docs/reference/#support-snapshots) reduces what is included but isn’t anonymous. Network Doctor doesn’t upload reports. Review yours before sharing.

<a name="what-you-can-do"></a>

## Four ways to investigate

### Catch the change with Watch

For a connection that drops and comes back, open the incident to see when the change was recorded. **What to notice:** The same example records two failing passes and a recovery. It does not show what happened between checks.

<a href="assets/readme/watch-details-desktop.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/watch-details-desktop.svg"><img src="assets/readme/watch-details-mobile.svg" alt="Open the full Watch incident capture: the record lists two failing passes and a recovery." width="660"></picture></a>

[Use Watch for intermittent drops](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/#3-use-watch-mode-to-record-failures-and-recoveries)

### Compare what the retest measured

See which checks changed. **What to notice:** DNS changed from fail to pass between two runs. That does not prove what caused the change or whether your fix worked.

<a href="assets/readme/retest-result-desktop.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/retest-result-desktop.svg"><img src="assets/readme/retest-result-mobile.svg" alt="Open the full Retest capture: the selected DNS check passed after failing in the earlier run." width="660"></picture></a>

[Understand retest comparisons](https://networkdoctor.dev/docs/reference/#manual-retest-comparison)

### See devices in a network snapshot

View a snapshot of a network you’re authorized to check. **What to notice:** This saved scan marked one host reachable. The other entries were cached neighbors. This does not show which devices are online now.

<a href="assets/readme/map-snapshot-desktop.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/map-snapshot-desktop.svg"><img src="assets/readme/map-snapshot-mobile.svg" alt="Open the full saved Network Map capture: one host was marked reachable and other entries are cached neighbors." width="660"></picture></a>

[Read the Network Map controls](https://networkdoctor.dev/docs/reference/#usage-details)

### Practice on a simulated network

Challenge Mode gives you a simulated network to investigate. **What to notice:** Read the question and target, investigate, then commit to a diagnosis. The briefing does not give you the solution. It runs on Linux or in a [Linux container](docs/simulation.md#running-it-in-a-container) on macOS or Windows.

<img src="assets/readme/challenge-practice-route.svg" width="380" alt="Challenge Mode practice route: read the briefing, investigate the simulated network, then commit to a diagnosis. No solution is shown.">

[See how Challenge Mode works](https://networkdoctor.dev/wiki/Challenge-Mode/)

The terminal examples show Network Doctor’s Harbor theme in controlled runs, not measurements from your network. The practice diagram illustrates the steps; it is not a terminal capture.

<a name="what-can-network-doctor-help-with"></a>

## Documentation

Start with the [Getting Started guide](https://networkdoctor.dev/wiki/Getting-Started/) if a command won’t start or you need help reading your first result. [Project website](https://networkdoctor.dev/).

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

If this open-source project helped you, use **Star** at the top of this repository to help others discover it.

See the [contribution guide](CONTRIBUTING.md#validation) and run `./scripts/check.sh` before submitting changes. Report security issues privately via [SECURITY.md](SECURITY.md).

## Support

Still stuck after the free guides? [Personal Network Diagnosis](https://networkdoctor.dev/personal-network-diagnosis/) explains the optional paid service and its limits.

[Sponsor once](https://github.com/sponsors/heymaikol?frequency=one-time) or [sponsor monthly](https://github.com/sponsors/heymaikol).

[Tip the project on Ko-fi](https://ko-fi.com/networkdoctor).

## Project status

<details>
<summary>Release and build status</summary>

[Latest release](https://github.com/heymaikol/network-doctor/releases/latest) · [Build status](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml)

</details>

[![Network Doctor on The Terminal Index](https://cli.masoko.net/badge/network-doctor.svg)](https://cli.masoko.net/tools/network-doctor/)

## License

[Apache License 2.0](LICENSE).
