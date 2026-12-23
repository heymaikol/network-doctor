# Install Network Doctor

<strong id="installation-details"><span id="choose-your-os">Which computer is it for?</span></strong>

At work or school, [ask first](#restricted-networks).

<details class="install-os" markdown="1">
<summary><h2 id="windows"><picture><img src="../site/assets/os-windows.svg" width="28" height="28" alt=""></picture> Windows</h2></summary>

1. <strong id="windows-zip-no-package-manager-needed">Download the ZIP</strong>

   | Your PC | Pick |
   | --- | --- |
   | x64 (Intel, AMD) | <code>…_windows_<wbr>amd64.zip</code> |
   | ARM | <code>…_windows_<wbr>arm64.zip</code> |
   | 32-bit | **Stop.** Not supported. |

   Not sure? **Settings → System → About → System type**

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest)

2. **Extract it** ([verify it first](#verify-a-windows-zip-in-powershell), if you like)

   Right-click the ZIP → **Extract All**.

   <img src="../site/assets/install-extract.svg" width="400" height="210" alt="Right-click the ZIP and choose Extract All. The new folder holds netdoc.exe.">

3. **Open PowerShell in that folder**

   Click the address bar, type `powershell`, press Enter.

   <img src="../site/assets/install-address-bar.svg" width="400" height="210" alt="Click the address bar at the top of the folder, not the search box. Type powershell and press Enter.">

4. **Run it**

   This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```powershell
   .\netdoc.exe
   ```

   An example. Yours can look different:

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Example result with four separate checks. This computer and the internet are fine, the name lookup fails, and the website could not be checked.">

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

   Press Command and Space, type `Terminal`, press Return.

   <img src="../site/assets/install-mac-terminal.svg" width="400" height="210" alt="Press Command and Space, type Terminal and press Return.">

2. <strong id="macos-and-linux-homebrew">Install with <a href="https://brew.sh/">Homebrew</a></strong>

   No Homebrew on this Mac? [Use the single file](#run-the-standalone-mac-download).

   ```sh
   brew install network-doctor
   ```

3. **Run it**

   This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```sh
   netdoc
   ```

   An example. Yours can look different:

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Example result with four separate checks. This computer and the internet are fine, the name lookup fails, and the website could not be checked.">

<details markdown="1">
<summary><span id="run-the-standalone-mac-download">No Homebrew: use the single file</span></summary>

1. **Download the file for your Mac**

   | Apple menu → **About This Mac** says | Pick |
   | --- | --- |
   | Chip | <code>netdoc_…_<wbr>darwin_arm64</code> |
   | Processor | <code>netdoc_…_<wbr>darwin_amd64</code> |

   Not `.sbom.json`, not the source code.

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest)

2. **[Verify it](#verify-the-standalone-mac-file)**

3. **Run it from Terminal.** This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   Replace `FILENAME` with the full filename:

   ```sh
   cd ~/Downloads
   chmod +x ./FILENAME
   ./FILENAME
   ```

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

   | Debian, Ubuntu, Mint | Pick |
   | --- | --- |
   | `x86_64` (Intel, AMD) | `…_amd64.deb` |
   | `aarch64` (ARM) | `…_arm64.deb` |

   | Fedora, RHEL, Rocky, Alma | Pick |
   | --- | --- |
   | `x86_64` (Intel, AMD) | `…_amd64.rpm` |
   | `aarch64` (ARM) | `…_arm64.rpm` |

   Not sure? `uname -m` in a terminal prints it. Anything else: **stop**, not supported. The name starts with `network-doctor_`.

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest)

2. **Open a terminal in that folder**

   Right-click an empty place → **Open in Terminal**. Not there? Open a terminal and use `cd` to get to the folder.

   <img src="../site/assets/install-linux-terminal.svg" width="400" height="210" alt="Right-click an empty place in the folder with the package and choose Open in Terminal.">

3. **Install it** ([verify it first](#verify-your-download), if you like)

   Write the full name of your file.

   **Debian, Ubuntu, Mint:**

   ```sh
   sudo apt install ./network-doctor_X.Y.Z_linux_ARCH.deb
   ```

   <strong id="fedora-stable-and-rawhide-prebuilt-release-rpm">Fedora, RHEL, Rocky, Alma:</strong>

   ```sh
   sudo dnf install ./network-doctor_X.Y.Z_linux_ARCH.rpm
   ```

4. **Run it**

   This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```sh
   netdoc
   ```

   An example. Yours can look different:

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Example result with four separate checks. This computer and the internet are fine, the name lookup fails, and the website could not be checked.">

<details markdown="1">
<summary><span id="arch-linux-community-aur">Arch Linux</span></summary>

Two community packages, neither official nor published by this project:

- [`network-doctor`](https://aur.archlinux.org/packages/network-doctor) builds from the release source
- [`network-doctor-bin`](https://aur.archlinux.org/packages/network-doctor-bin) repackages the release binaries

You need `git` and `base-devel`. Run this as a regular user:

```sh
git clone https://aur.archlinux.org/network-doctor.git
cd network-doctor
```

**Read `PKGBUILD` and the other files.** Building runs them. Then:

```sh
makepkg -si
```

For the binary package, use `network-doctor-bin` in the first two lines. More in the [ArchWiki](https://wiki.archlinux.org/title/Arch_User_Repository). Release attestations do not cover packages built by the AUR recipe.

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
3. Run it from the download folder. This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```sh
   chmod +x ./FILENAME
   ./FILENAME
   ```

If you may not, the [troubleshooting guides](https://github.com/heymaikol/network-doctor/wiki/Troubleshooting-and-FAQ) need no installation.

</details>

<details markdown="1">
<summary>Update</summary>

`apt` and `dnf` do not find new versions by themselves. Download the newer package and repeat steps 1 to 3 with its name.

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
