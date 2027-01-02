<a name="network-doctor"></a>
<h1><img src="assets/readme/field-wordmark-compact.svg" width="560" alt="Network Doctor"></h1>

**Your internet doesn’t work? See where it stops.** Free, for Linux, macOS and Windows.

<a name="see-a-diagnosis"></a>For example, with a name that does not exist. It says nothing about other websites:

<picture><img src="site/assets/result-dns.svg" width="368" height="150" alt="Example with four separate checks: this computer and the internet check passed, the name lookup failed, the website was not checked."></picture> <picture><img src="assets/readme/first-run-read-excerpt.png" width="324" height="150" alt="Recorded example, shortened: “Name lookup failed. Next step: Check the spelling, then try another site.” The name was printer.invalid, which does not exist on purpose."></picture>

**[Install it, step by step](https://networkdoctor.dev/docs/installation/)**

## What do you see?

| [<picture><img src="site/assets/symptom-nothing-loads.svg" width="240" height="120" alt=""></picture><br>**Wi-Fi connected, no internet**](https://networkdoctor.dev/wiki/WiFi-Connected-but-No-Internet/) | [<picture><img src="site/assets/symptom-drops.svg" width="240" height="120" alt=""></picture><br>**It keeps dropping**](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/) | [<picture><img src="site/assets/symptom-no-address.svg" width="240" height="120" alt=""></picture><br>**“DNS server not responding”**](https://networkdoctor.dev/wiki/DNS-Server-Not-Responding/) |
| --- | --- | --- |
| [<picture><img src="site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><br>**Some sites don’t load**](https://networkdoctor.dev/wiki/Ping-Works-but-Websites-Wont-Load/#1-start-with-the-exact-failing-website) | [<picture><img src="site/assets/symptom-vpn.svg" width="240" height="120" alt=""></picture><br>**It fails with the VPN**](https://networkdoctor.dev/wiki/VPN-Connected-but-Websites-Wont-Load/) | [<picture><img src="site/assets/result-marks.svg" width="240" height="128" alt=""></picture><br>**I have a result**](https://networkdoctor.dev/wiki/Understanding-Your-Diagnosis/) |

## Install

[Download a package or binary](https://github.com/heymaikol/network-doctor/releases/latest), then open your system:

<details>
<summary><b>Windows</b></summary>

### Windows ZIP (no package manager needed)

1. Read **Settings → System → About → System type**, the operating system first:
   - **32-bit** operating system → stop, it can’t run here, whatever the processor.
   - 64-bit, **x64** → `_windows_amd64.zip` · 64-bit, **ARM** → `_windows_arm64.zip`
2. Right-click the ZIP, choose **Extract All**, and open the new folder with `netdoc.exe`.
3. Type `powershell` in the address bar, press Enter, and run:

```powershell
.\netdoc.exe --version
```

A version number means the program starts. If [online checks](#try-it) are allowed, run `.\netdoc.exe` in the same window. Press `q` on the results screen to quit.

[Update or remove the ZIP version](docs/installation.md#windows-zip-maintenance)

### Windows (Scoop)

Already use Scoop?

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

</details>

<details>
<summary><b>macOS</b></summary>

### macOS and Linux (Homebrew)

```sh
brew install network-doctor
netdoc --version
```

No Homebrew on this Mac? [Use the single file](docs/installation.md#run-the-standalone-mac-download).

</details>

<details>
<summary><a name="linux"></a><b>Linux</b></summary>

### Linux packages

1. **System:** Debian or Ubuntu → `.deb` · Fedora → `.rpm`
2. **Processor:** `uname -m` says `x86_64` → `amd64` · `aarch64` → `arm64`
3. **Open a terminal in the download folder.** Write the full name of your file in place of `FILENAME`:
   - Debian or Ubuntu: `sudo apt install ./FILENAME`
   - Fedora: `sudo dnf install ./FILENAME`

You get `netdoc` and the simulator `netdoc-sim`. [Alpine (`.apk`), Arch and single files](docs/installation.md#linux)

### Any other computer

[Every way to install](docs/installation.md)

</details>

<a name="everywhere-else"></a><a name="verify-your-download"></a>[Check that a download is genuine](docs/installation.md#verify-your-download)

<a name="usage"></a>
## Try it

**<a name="1-run-a-diagnosis"></a>At work or school, ask first.** This goes online: to public test services, a public DNS server, and GitHub to look for a newer version.

**Using the Windows ZIP?** In PowerShell, open the extracted folder and use `.\netdoc.exe` in place of `netdoc`. For a standalone Mac or Linux file, use `./` and its filename.

```sh
netdoc
```

| You want | Run |
| --- | --- |
| Check one website (replace `example.com`) | `netdoc example.com` |
| Catch a connection that drops | `netdoc --watch` (Windows ZIP `.\netdoc.exe --watch`) |
| Stay offline: check only this computer, name **no site** | `netdoc --no-reference-egress --public-dns=` |

The last one can’t tell whether the internet is reachable. If you add a site, it can contact that site and your DNS server, which may be outside your network.

**<a name="2-read-the-result"></a>Then read the diagnosis and take the step it names first.** `?` shows the keys. [What the results mean](https://networkdoctor.dev/wiki/Understanding-Your-Diagnosis/)

Press `q` on the results screen to quit. If you opened a Watch incident, press `Esc` first.

**Before you share a report,** read it. [It can contain private details.](https://networkdoctor.dev/docs/reference/#support-snapshots) Network Doctor doesn’t upload it.

**Was the diagnosis right?** [Tell us](https://github.com/heymaikol/network-doctor/issues/new?template=field_report.yml), also when it was wrong. Your answer is public.

<a name="what-you-can-do"></a>
## <a name="four-ways-to-investigate"></a>More it can do

| [<picture><img src="site/assets/symptom-drops.svg" width="240" height="120" alt=""></picture><br>**Watch for drops**](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/#3-use-watch-mode-to-record-failures-and-recoveries) | [<picture><img src="site/assets/feature-retest.svg" width="240" height="120" alt=""></picture><br>**Compare before and after**](https://networkdoctor.dev/docs/reference/#manual-retest-comparison) |
| --- | --- |
| [<picture><img src="site/assets/feature-map.svg" width="240" height="120" alt=""></picture><br>**See devices on your network**](https://networkdoctor.dev/docs/reference/#usage-details) | [<picture><img src="site/assets/challenge-round.svg" width="240" height="154" alt=""></picture><br>**Find a hidden fault yourself**](https://networkdoctor.dev/wiki/Challenge-Mode/) |

<details>
<summary>See the real screens</summary>

These are controlled examples, not measurements of your network.

**<a name="catch-the-change-with-watch"></a>Watch** recorded two failed checks and the recovery. It cannot see what happens between two checks.

<a href="assets/readme/watch-details-desktop.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/watch-details-desktop.svg"><img src="assets/readme/watch-details-mobile.svg" alt="Open the full Watch incident capture: the timeline shows the last full check passed, then name lookup failed for about 14 seconds in two runs, then passed again." width="660"></picture></a>

**<a name="compare-what-the-retest-measured"></a>Compare:** DNS failed, then passed. That does not prove what repaired it.

<a href="assets/readme/retest-result-desktop.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/retest-result-desktop.svg"><img src="assets/readme/retest-result-mobile.svg" alt="Open the full Retest capture: the DNS check for example.com went from fail to pass." width="660"></picture></a>

**<a name="see-devices-in-a-network-snapshot"></a>Map:** two devices answered. The others are only remembered by this computer, and may be off. Scan only networks you are allowed to.

<a href="assets/readme/map-snapshot-desktop.svg"><picture><source media="(min-width: 560px)" srcset="assets/readme/map-snapshot-desktop.svg"><img src="assets/readme/map-snapshot-mobile.svg" alt="Open the full saved Network Map capture: two devices are marked reachable and two are cached neighbors." width="660"></picture></a>

**<a name="practice-on-a-simulated-network"></a><a name="think-you-can-beat-network-doctor"></a><a name="challenge-mode"></a>Challenge Mode** runs on Linux, or in a [Linux container](docs/simulation.md#running-it-in-a-container) on macOS and Windows. Your own network stays as it is. [Examples](docs/simulation.md#challenge-mode)

</details>

<details>
<summary>Watch a recording</summary>

**A connection that drops and comes back,** simulated, 37 seconds. The video shows an earlier version, the still shows the current screen. [The same as text](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/#3-use-watch-mode-to-record-failures-and-recoveries)

<a href="https://www.youtube.com/watch?v=t8G7p20Nuxc"><picture><source media="(min-width: 560px)" srcset="assets/readme/watch-recovery-desktop.svg"><img src="assets/readme/watch-recovery-mobile.svg" width="760" alt="Watch demo link. In this simulated example, the DNS check shows pass, fail, fail, pass and the last incident recovered after 14 seconds."></picture></a>

**A name that is not found.** `printer.invalid` does not exist on purpose. [What the result says](https://networkdoctor.dev/wiki/DNS-Server-Not-Responding/#read-the-homepage-demo)

<a href="https://networkdoctor.dev/assets/hero.mp4"><img src="assets/hero-poster.png" alt="Play the Network Doctor recording: the name lookup for printer.invalid failed, the internet check passed, and the next step is to check the spelling." width="760"></a>

</details>

<a name="what-can-network-doctor-help-with"></a>
## Documentation

<a name="drill-down-tools"></a><a name="json-output"></a><a name="exit-codes"></a><a name="how-it-diagnoses"></a>[Website](https://networkdoctor.dev/) · [First steps](https://networkdoctor.dev/wiki/Getting-Started/) · [Questions](https://networkdoctor.dev/wiki/Troubleshooting-and-FAQ/) · [All commands, JSON and exit codes](https://networkdoctor.dev/docs/reference/) · [Simulator](https://networkdoctor.dev/docs/simulation/)

<a name="tests"></a>
## Contributing

Run `./scripts/check.sh` before you send a change. [How to contribute](CONTRIBUTING.md#validation) · [Report a security problem privately](SECURITY.md)

Did it help you? A **Star** helps others find it.

## Support

Requests for the optional paid [Personal Network Diagnosis](https://networkdoctor.dev/personal-network-diagnosis/) service are paused.

[Sponsor once](https://github.com/sponsors/heymaikol?frequency=one-time) or [sponsor monthly](https://github.com/sponsors/heymaikol).

[Tip the project on Ko-fi](https://ko-fi.com/networkdoctor).

## Project status

<details>
<summary>Release and build status</summary>

[Latest release](https://github.com/heymaikol/network-doctor/releases/latest) · [Build status](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml)

</details>

## License

[Apache License 2.0](LICENSE).
