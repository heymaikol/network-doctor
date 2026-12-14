# Network Doctor

<img src="site/assets/network-doctor-logo-128.png" alt="" width="32" height="32"> **Website won't load? Connection keeps dropping? See what to try next.**

Network Doctor is a free, open-source tool you run in a terminal on Linux, macOS, or Windows. It checks your connection, explains what it found, and suggests what to try next. If the checks can't tell what's wrong, it says so.

[Official website](https://networkdoctor.dev/) · [Install](#install) · [Run your first diagnosis](#try-it)

## Install

### macOS and Linux (Homebrew)

Already use Homebrew? Open Terminal and run:

```sh
brew install network-doctor
```

### Windows (Scoop)

Already use Scoop? In PowerShell, run:

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

Otherwise, follow the [Windows ZIP steps](docs/installation.md#windows-zip-no-package-manager-needed).

<a name="linux"></a>

### Linux packages

Download the `.deb`, `.rpm`, or `.apk` for your system from the [latest release](https://github.com/heymaikol/network-doctor/releases/latest). See [Linux installation](docs/installation.md#linux) for exact steps, including [Arch Linux](docs/installation.md#arch-linux-community-aur).

<a name="everywhere-else"></a>
<a name="verify-your-download"></a>

No package manager? See [standalone downloads](docs/installation.md#prebuilt-binaries-go-install-and-building-from-a-clone) and [how to verify a download](docs/installation.md#verify-your-download).

<a name="usage"></a>

## Try it

On a restricted network? [See which online checks run and how to limit them](https://networkdoctor.dev/wiki/Getting-Started/#2-run-it).

Using the Windows ZIP? Open PowerShell in the extracted folder and run `.\netdoc.exe` instead of `netdoc` in the examples below.

Open Terminal (Linux or macOS) or PowerShell (Windows). To check your connection, type this and press Enter:

```sh
netdoc
```

If only one website won't load, run `netdoc github.com`, replacing `github.com` with that site's name. Read the summary first. If a check failed, select it to see what happened and what to try. Press `?` for controls.

[Command not found? Follow the first-run guide.](https://networkdoctor.dev/wiki/Getting-Started/#1-install)

**Before sharing:** Reports saved with `w` may contain private details. A [support report](docs/reference.md#support-snapshots) reduces what is included but isn't anonymous. Network Doctor doesn't upload reports. Review yours before sharing.

## See a diagnosis

[![Network Doctor showing a failed DNS check and explaining what to try next](assets/hero-poster.png)](https://networkdoctor.dev/assets/hero.mp4)

[Play the demonstration](https://networkdoctor.dev/assets/hero.mp4) or [read what happened and what to try](https://networkdoctor.dev/wiki/DNS-Server-Not-Responding/#read-the-homepage-demo).

<a name="what-can-network-doctor-help-with"></a>

## Documentation

- [Getting started](https://networkdoctor.dev/wiki/Getting-Started/): install and run your first diagnosis.
- [Understand your results](https://networkdoctor.dev/wiki/Understanding-Your-Diagnosis/) or [troubleshoot a connection that keeps dropping](https://networkdoctor.dev/wiki/Internet-Keeps-Disconnecting/).
- [Troubleshooting and FAQ](https://networkdoctor.dev/wiki/Troubleshooting-and-FAQ/).

<a name="drill-down-tools"></a>
<a name="json-output"></a>
<a name="exit-codes"></a>
<a name="how-it-diagnoses"></a>

Technical reference: [how it diagnoses](docs/reference.md#how-it-diagnoses), [extra tools](docs/reference.md#drill-down-tools), [JSON output](docs/reference.md#json-output), and [exit codes](docs/reference.md#exit-codes).

<a name="think-you-can-beat-network-doctor"></a>

## Challenge Mode

Practice on a deliberately broken network without changing your own. The [Challenge Mode guide](https://networkdoctor.dev/wiki/Challenge-Mode/) explains how to play; the [simulator reference](docs/simulation.md#challenge-mode) has the commands.

<a name="tests"></a>

## Contributing

See the [contribution guide](CONTRIBUTING.md#validation). Report security issues privately via [SECURITY.md](SECURITY.md).

## Support

Still stuck after the free guides? [Personal Network Diagnosis](https://networkdoctor.dev/personal-network-diagnosis/) explains the optional paid service, its limits, and how to prepare a report.

[Support development on GitHub Sponsors](https://github.com/sponsors/heymaikol).

## Project status

[Latest release](https://github.com/heymaikol/network-doctor/releases/latest) · [Build status](https://github.com/heymaikol/network-doctor/actions/workflows/ci.yml)

## License

[Apache License 2.0](LICENSE).
