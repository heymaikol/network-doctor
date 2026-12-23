# Install Network Doctor

<strong id="installation-details"><span id="choose-your-os">Which computer is it for?</span></strong>

At work or school, [ask first](#restricted-networks).

<details class="install-os" markdown="1">
<summary><h2 id="windows"><picture><img src="../site/assets/os-windows.svg" width="28" height="28" alt=""></picture> Windows</h2></summary>

1. <strong id="windows-zip-no-package-manager-needed">Download the ZIP</strong>

   <img src="../site/assets/install-files-windows.svg" width="400" height="210" alt="Intel or AMD PC: the file ending in _windows_amd64.zip. ARM PC: _windows_arm64.zip. Skip .sbom.json and source code. 32-bit Windows is not supported.">

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest)

2. **Extract it**

   <img src="../site/assets/install-extract.svg" width="400" height="210" alt="Right-click the ZIP and choose Extract All. The new folder holds netdoc.exe.">

3. **Open PowerShell in that folder**

   <img src="../site/assets/install-address-bar.svg" width="400" height="210" alt="Click the address bar at the top of the folder, not the search box. Type powershell and press Enter.">

4. **Run it**

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Four checks, each with a result of its own: this computer, internet, name lookup, website. Here the name lookup fails.">

   ```powershell
   .\netdoc.exe
   ```

   It contacts public test services. Not allowed? [Check only this computer](#restricted-networks).

<details markdown="1">
<summary>Which PC do I have?</summary>

**Settings → System → About → System type**

| It says | Pick |
| --- | --- |
| x64-based processor | `_windows_amd64.zip` |
| ARM-based processor | `_windows_arm64.zip` |
| 32-bit operating system | Not supported |

</details>

<details markdown="1">
<summary>PowerShell can’t find netdoc.exe</summary>

PowerShell is in another folder. Close it and repeat step 3 in the folder that shows `netdoc.exe`. No reinstall needed.

</details>

<details markdown="1">
<summary><span id="already-use-scoop">I use Scoop</span></summary>

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

Update: `scoop update network-doctor`

</details>

</details>

<details class="install-os" markdown="1">
<summary><h2 id="macos"><picture><img src="../site/assets/os-macos.svg" width="28" height="28" alt=""></picture> macOS</h2></summary>

1. <strong id="choose-a-macos-install">Open Terminal</strong>

   <img src="../site/assets/install-mac-terminal.svg" width="400" height="210" alt="Press Command and Space, type Terminal and press Return.">

2. <strong id="macos-and-linux-homebrew">Install with <a href="https://brew.sh/">Homebrew</a></strong>

   ```sh
   brew install network-doctor
   ```

3. **Run it**

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Four checks, each with a result of its own: this computer, internet, name lookup, website. Here the name lookup fails.">

   ```sh
   netdoc
   ```

   It contacts public test services. Not allowed? [Check only this computer](#restricted-networks).

<details markdown="1">
<summary><span id="run-the-standalone-mac-download">No Homebrew</span> (<code>brew: command not found</code>)</summary>

1. **Download the file for your Mac**

   <img src="../site/assets/install-files-mac.svg" width="400" height="210" alt="Apple menu, About This Mac. Chip: the file ending in _darwin_arm64. Processor: _darwin_amd64. Skip .sbom.json and source code.">

   Apple menu → **About This Mac** says Chip or Processor.
   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest)

2. **[Verify it](#verify-the-standalone-mac-file)**

3. **Run it from Terminal.** Replace `FILENAME` with the full filename.

   ```sh
   cd ~/Downloads
   chmod +x ./FILENAME
   ./FILENAME
   ```

   It contacts public test services. Not allowed? [Check only this computer](#restricted-networks).

**macOS blocks it?** Keep the protection on. Use Homebrew, or follow [Apple’s guidance](https://support.apple.com/en-us/102445). The file is not notarized by Apple.

</details>

<details markdown="1">
<summary>Update</summary>

```sh
brew upgrade network-doctor
```

The [Homebrew formula](https://formulae.brew.sh/formula/network-doctor) lists the prebuilt packages (bottles). It works on Linux too, and installs `netdoc` alone.

</details>

</details>

<details class="install-os" markdown="1">
<summary><h2 id="linux"><picture><img src="../site/assets/os-linux.svg" width="28" height="28" alt=""></picture> Linux</h2></summary>

1. <strong id="other-linux-distributions">Download the package</strong>

   <img src="../site/assets/install-files-linux.svg" width="400" height="210" alt="Debian, Ubuntu, Mint: the .deb file. Fedora, RHEL, Rocky, Alma: the .rpm file. If uname -m prints x86_64 take amd64, for aarch64 take arm64. Anything else is not supported.">

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest)

2. **Install it**

   Debian, Ubuntu, Mint:

   ```sh
   sudo apt install ~/Downloads/network-doctor_*.deb
   ```

   Fedora, RHEL, Rocky, Alma:

   ```sh
   sudo dnf install ~/Downloads/network-doctor_*.rpm
   ```

3. **Run it**

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Four checks, each with a result of its own: this computer, internet, name lookup, website. Here the name lookup fails.">

   ```sh
   netdoc
   ```

   It contacts public test services. Not allowed? [Check only this computer](#restricted-networks).

<details markdown="1">
<summary>Which file do I need?</summary>

| `uname -m` prints | Pick |
| --- | --- |
| `x86_64` | `network-doctor_…_linux_amd64` |
| `aarch64` | `network-doctor_…_linux_arm64` |
| Something else | Not supported |

Take `.deb` for Debian, Ubuntu and Mint, `.rpm` for Fedora, RHEL, Rocky and Alma. Not `.sbom.json`.

</details>

<details markdown="1">
<summary><span id="arch-linux-community-aur">Arch Linux</span></summary>

Two community packages, neither official nor published by this project:

- [`network-doctor`](https://aur.archlinux.org/packages/network-doctor) builds from the release source
- [`network-doctor-bin`](https://aur.archlinux.org/packages/network-doctor-bin) repackages the release binaries

You need `git` and `base-devel`. Run this as a regular user:

```sh
git clone https://aur.archlinux.org/network-doctor.git
cd network-doctor
# Review PKGBUILD and the other files first.
makepkg -si
```

For the binary package, use `network-doctor-bin` in both lines. More in the [ArchWiki](https://wiki.archlinux.org/title/Arch_User_Repository). Release attestations do not cover packages built by the AUR recipe.

</details>

<details markdown="1">
<summary>Alpine</summary>

[Verify the `.apk`](#verify-your-download) first. If you can’t, don’t install it.

```sh
sudo apk add --allow-untrusted ./FILENAME
```

</details>

<details markdown="1">
<summary><span id="run-the-standalone-linux-binary">I can’t install packages</span></summary>

If you may run downloaded software:

1. On the [download page](https://github.com/heymaikol/network-doctor/releases/latest), pick the `netdoc_` file ending in `_linux_amd64` (`uname -m` prints `x86_64`) or `_linux_arm64` (`aarch64`). Not `netdoc-sim_`, not `.sbom.json`.
2. [Verify it](#verify-your-download).
3. Run it from the download folder:

   ```sh
   chmod +x ./FILENAME
   ./FILENAME
   ```

   It contacts public test services. Not allowed? [Check only this computer](#restricted-networks).

If you may not, the [troubleshooting guides](https://github.com/heymaikol/network-doctor/wiki/Troubleshooting-and-FAQ) need no installation.

</details>

<details markdown="1">
<summary><span id="fedora-stable-and-rawhide-prebuilt-release-rpm">Update</span></summary>

`apt` and `dnf` do not find new versions by themselves. Download the newer package and install it by its full name:

```sh
sudo apt install ./network-doctor_X.Y.Z_linux_ARCH.deb
sudo dnf install ./network-doctor_X.Y.Z_linux_ARCH.rpm
```

On Debian, `dpkg-query -W network-doctor` shows the installed version. The former Fedora COPR repository is no longer updated.

</details>

</details>

[**Next: read your first result →**](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#3-read-the-screen)

<details markdown="1">
<summary><span id="restricted-networks">At work or school? What it contacts, and the local check</span></summary>

Not sure that you may install software or run network diagnostics? Ask first.

- **Online checks allowed:** `netdoc` contacts built-in test services and a public DNS resolver. It asks `api.github.com` whether there is a newer version.
- **Only local checks allowed:** this contacts none of them. It checks the interface and link of this computer, and cannot tell whether the internet is reachable.

  ```sh
  netdoc --no-reference-egress --public-dns=
  ```

  Windows ZIP:

  ```powershell
  .\netdoc.exe --no-reference-egress --public-dns=
  ```

  A single downloaded file: write `./FILENAME` instead of `netdoc`.

Do not add a site name. That can contact the site and use your configured DNS server.

</details>

## More

<details markdown="1">
<summary><h3 id="check-your-installation">It doesn’t start</h3></summary>

```sh
netdoc --version
```

| You see | Do this |
| --- | --- |
| A version | It is installed. This says nothing about your connection. |
| Command not found | Open a new terminal. After `go install`, [find the program](#install-from-source). |

A downloaded file needs its path: `.\netdoc.exe --version` on Windows, `./FILENAME --version` on macOS and Linux.

</details>

<details markdown="1">
<summary><h3 id="verify-your-download">Verify a download</h3></summary>

A signed attestation ties each release file to the workflow run that built it. You need [GitHub CLI](https://cli.github.com/) 2.102.0 or newer and `gh auth login`. Open the folder with the download, for example with `cd ~/Downloads`, and replace `FILENAME`:

```sh
gh attestation verify "./FILENAME" \
  --repo heymaikol/network-doctor \
  --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

<strong id="verify-a-windows-zip-in-powershell">Windows:</strong> verify the ZIP before you extract it.

```powershell
gh attestation verify ".\FILENAME" --repo heymaikol/network-doctor --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

<strong id="verify-the-standalone-mac-file">macOS:</strong> the same command as on Linux. It does not mean that Apple notarized the file.

It works for every release file: programs, packages, the Windows ZIP, the source and `*-vendor.tar.gz` (dependencies for offline source builds with the RPM spec). Versions up to v1.8.4 have no attestation.

</details>

<details markdown="1">
<summary><h3 id="install-from-source">Build from source</h3></summary>

<span id="prebuilt-binaries-go-install-and-building-from-a-clone">You need a current patched Go release</span>, 1.27.4 or newer.

```sh
go install github.com/heymaikol/network-doctor/v2/cmd/netdoc@latest
```

From a clone:

```sh
git clone https://github.com/heymaikol/network-doctor
cd network-doctor
go build -o netdoc .
```

- **`netdoc` not found?** It is in the folder that `go env GOBIN` prints. If that is empty, it is in `bin` inside the first path from `go env GOPATH`. Run it from there or add the folder to your `PATH`.
- **Keep `/v2` and `/cmd/netdoc`.** Without `/v2` you get v1. Without `/cmd/netdoc` the program is called `network-doctor`.
- A local build calls itself `dev`. Releases set the version with `-ldflags "-X main.version=..."`.

</details>

<details markdown="1">
<summary><h3 id="netdoc-sim">Challenge Mode (<code>netdoc-sim</code>)</h3></summary>

The simulator needs Linux namespaces. The `.deb`, `.rpm`, `.apk` and AUR packages install it beside `netdoc`, at the same version:

```sh
netdoc-sim help
```

With Homebrew, macOS or Windows, use [a container](simulation.md#running-it-in-a-container).

</details>

<details markdown="1">
<summary><h3 id="software-bills-of-materials">What is inside a release (SBOM)</h3></summary>

Current releases include attested SPDX bills of materials for packages and programs.

| You want | Read |
| --- | --- |
| Files in a Linux package | The package SBOM |
| Go dependencies in a Linux package | Both `netdoc_VERSION_linux_ARCH.sbom.json` and `netdoc-sim_VERSION_linux_ARCH.sbom.json` |
| Go dependencies on Windows or macOS | The matching `netdoc` SBOM |

[Verify](#verify-your-download) an SBOM file the same way as a download.

</details>
