<a name="network-doctor"></a>
<h1 align="center">
  <img src="assets/readme/field-wordmark.svg" width="800" alt="Network Doctor">
</h1>

<p align="center"><strong>Find out where your connection breaks and what to try next.</strong><br>Free, open-source network diagnostics for Linux, macOS, and Windows.</p>

<p align="center"><strong>Install:</strong> <a href="#linux">Linux</a> · <a href="#macos-and-linux-homebrew">macOS</a> · <a href="#windows-zip-no-package-manager-needed">Windows</a><br><a href="#try-it">Run your first check</a> · <a href="#documentation">Docs</a></p>

## See a diagnosis

**A local device stopped responding. The internet still worked.** In an isolated network simulation, Watch recorded failed checks and detected recovery after the device connection was restored.

[Watch the fault, diagnosis, and recovery](https://www.youtube.com/watch?v=t8G7p20Nuxc)

<details>
<summary>See another diagnosis: a name that does not resolve</summary>

**The connection worked. This name didn’t resolve.** The example uses the deliberately nonexistent `printer.invalid`; checks that needed its address didn’t run. This result alone does not establish a DNS outage.

[Play the terminal recording](https://networkdoctor.dev/assets/hero.mp4) · [Read what happened](https://networkdoctor.dev/wiki/DNS-Server-Not-Responding/#read-the-homepage-demo)

<img src="assets/hero-poster.png" width="760" alt="Network Doctor showing the failed name lookup, the checks that did not run, and the next step.">

</details>

## Four ways to investigate

### Watch a drop and recovery

See what changed between checks and which observations returned to normal.

<img src="https://github.com/user-attachments/assets/77a1ef30-721a-451e-a285-ca6f45fcfe2b" width="416" alt="Watch Mode incident viewer in a small Linux terminal, showing the captured recovery from a synthetic interruption.">

[Troubleshoot intermittent drops](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/)

### Compare two runs

See what changed on your retest without mistaking change for a verified fix.

<img src="https://raw.githubusercontent.com/heymaikol/network-doctor/9f1cbd486689a2f3144e73c47045aa7add3b08aa/review-evidence/retest-40x20.png" width="660" alt="Network Doctor Retest comparison of two controlled diagnostic runs.">

[How retest compares results](docs/reference.md#manual-retest-comparison)

### See devices on your network

Inspect a local discovery snapshot on a network you’re authorized to check.

[Local network map controls](docs/reference.md#usage-details)

### Test your instincts

Diagnose a deliberately broken network in the simulator, away from your own connection.

[How to play](https://networkdoctor.dev/wiki/Challenge-Mode/)

## Install

[Download a package or binary](https://github.com/heymaikol/network-doctor/releases/latest) if your instructions below say to use a release file.

<a name="linux"></a>

### Linux packages

<details>
<summary>Debian, Ubuntu, or Fedora: show package steps</summary>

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

</details>

### macOS and Linux (Homebrew)

<details>
<summary>macOS or Linux: show Homebrew and standalone options</summary>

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

</details>

### Windows ZIP (no package manager needed)

<details>
<summary>Windows: show ZIP install steps</summary>

In **Settings → System → About**, look for **System type**. From the release above, download the ZIP ending in `_windows_amd64.zip` for an x64-based PC or `_windows_arm64.zip` for an ARM-based PC. Neither ZIP works on 32-bit Windows.

Extract the ZIP. In File Explorer, open the extracted folder containing `netdoc.exe`, type `powershell` in the address bar, and press Enter. Then run:

```powershell
.\netdoc.exe --version
```

</details>

### Windows (Scoop)

<details>
<summary>Already use Scoop? Show its install steps</summary>

Already use Scoop? In PowerShell, run:

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

</details>

<a name="everywhere-else"></a>
<a name="verify-your-download"></a>

[Detailed installation and download verification](docs/installation.md#verify-your-download).

<a name="usage"></a>

## Try it

Windows ZIP: use `.\netdoc.exe` in PowerShell from the extracted folder.

By default, Network Doctor can contact your chosen target and public services to compare results. If your network permits local checks only, run `netdoc --no-reference-egress --public-dns=` instead. This cannot tell whether the internet is reachable. If you’re not allowed to run diagnostic tools on this network, don’t run them.

Open Terminal (Linux or macOS) or PowerShell (Windows). To check your connection, type this and press Enter:

```sh
netdoc
```

Read the summary first. Select a failed check for details; `?` shows controls.

<details>
<summary>Check one site, read skipped checks, or watch for drops</summary>

If only one website won't load, run `netdoc github.com`, replacing `github.com` with that site's name.

**SKIP** means the check didn't run, so you can't tell whether it would have passed. If the **Target path** shows that check, follow its prerequisite chain, or look up `deps` in a [saved snapshot](docs/reference.md#snapshot-format-and-versioning) from the same run. The row above may be unrelated. If you can't establish which prerequisite blocked the check, leave it unknown.

If the connection keeps dropping, run `netdoc --watch` to see when checks fail and recover. Press **q** on the results screen to stop. Very brief drops can happen between checks and go unnoticed.

</details>

**Before sharing:** Reports saved with `w` may contain private details. A [support report](docs/reference.md#support-snapshots) reduces what is included but isn't anonymous. Network Doctor doesn't upload reports. Review yours before sharing.

<a name="what-can-network-doctor-help-with"></a>

## Documentation

[Getting Started](https://networkdoctor.dev/wiki/Getting-Started/) explains setup and first results.

<a name="drill-down-tools"></a>
<a name="json-output"></a>
<a name="exit-codes"></a>
<a name="how-it-diagnoses"></a>

[Technical reference](docs/reference.md)

<details>
<summary>Troubleshooting and advanced reference</summary>

- [Troubleshooting and FAQ](https://networkdoctor.dev/wiki/Troubleshooting-and-FAQ/) and [how to read your results](https://networkdoctor.dev/wiki/Understanding-Your-Diagnosis/).
- [How it diagnoses](docs/reference.md#how-it-diagnoses), [extra tools](docs/reference.md#drill-down-tools), [JSON output](docs/reference.md#json-output), and [exit codes](docs/reference.md#exit-codes).
- [Bluetooth diagnostics on Linux](docs/reference.md#bluetooth-on-linux).

</details>

<a name="think-you-can-beat-network-doctor"></a>

## Challenge Mode

[Challenge Mode guide](https://networkdoctor.dev/wiki/Challenge-Mode/)

<details>
<summary>Simulator commands</summary>

The [simulator reference](docs/simulation.md#challenge-mode) has the maintained command examples.

</details>

<a name="tests"></a>

## Contributing

See the [contribution guide](CONTRIBUTING.md#validation) and run `./scripts/check.sh` before submitting changes. Report security issues privately via [SECURITY.md](SECURITY.md).

## Support

Still stuck? Start with the [free troubleshooting guides](https://networkdoctor.dev/wiki/Troubleshooting-and-FAQ/). Personal Network Diagnosis is not accepting new requests.



## Project status

<details>
<summary>Release and build status</summary>

[Latest release](https://github.com/heymaikol/network-doctor/releases/latest) · [Build status](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml)

</details>

## License

[Apache License 2.0](LICENSE).

---

<p align="center"><strong>Help make better network troubleshooting available to everyone.</strong></p>
<p align="center">Found it useful? <strong>Star</strong> this repository. Have an improvement? <a href="CONTRIBUTING.md#validation">Contribute</a>. Want to fund the work? <a href="https://github.com/sponsors/heymaikol">Sponsor development</a>.</p>
