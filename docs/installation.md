# Install Network Doctor

<strong id="installation-details"><span id="choose-your-os">Which computer is it for?</span></strong>

At work or school, [ask first](#restricted-networks).

<details class="install-os" markdown="1">
<summary><h2 id="windows"><picture><img src="../site/assets/os-windows.svg" width="28" height="28" alt=""></picture> <span id="windows-zip-no-package-manager-needed">Windows</span></h2></summary>

No administrator rights needed. If this PC is offline, download the ZIP on another device and copy it over.

1. **Download the ZIP**

   Check **Settings → System → About → System type**. If it says **32-bit operating system**, stop. Network Doctor requires 64-bit Windows.

   **x64-based processor** (Intel or AMD)<br>
   <a href="https://github.com/heymaikol/network-doctor/releases/latest" data-asset="netdoc_{v}_windows_amd64.zip">Get x64 ZIP</a>

   **ARM-based processor**<br>
   <a href="https://github.com/heymaikol/network-doctor/releases/latest" data-asset="netdoc_{v}_windows_arm64.zip">Get ARM64 ZIP</a>

   These links ask GitHub for the latest release. Or [open the download page](https://github.com/heymaikol/network-doctor/releases/latest), then **Assets**, and choose the file ending in <code>_windows_<wbr>amd64.zip</code> (x64) or <code>_windows_<wbr>arm64.zip</code> (ARM64). Skip **Source code** and `.sbom.json`.

   <p id="download-status" role="status"></p>

2. **Extract it** ([verify it first](#verify-a-windows-zip-in-powershell), if you like)

   Right-click the ZIP → **Extract All**.

   <img src="../site/assets/install-extract.svg" width="400" height="210" alt="Right-click the ZIP and choose Extract All. The new folder holds netdoc.exe.">

3. **Open PowerShell in that folder**

   Open the new folder in File Explorer. Click the address bar, type `powershell` and press Enter.

   <img src="../site/assets/install-address-bar.svg" width="400" height="210" alt="Click the address bar at the top of the folder, not the search box. Type powershell and press Enter.">

4. **Run it**

   This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```powershell
   .\netdoc.exe
   ```

   Press Enter. Read the top lines for what happened and what to try next. In this example the computer is online but the site name didn’t resolve.

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Example result with four separate checks. This computer and the internet are fine, the name lookup fails, and the website could not be checked.">

   [Read your first result](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#3-read-the-screen). Press `q` on the results screen to return to PowerShell.

   **Connection keeps dropping?** If online checks are allowed, run `.\netdoc.exe --watch` in the same window. Press `q` on the results screen to stop. If you opened an incident, press `Esc` first.

<details markdown="1">
<summary>PowerShell can’t find netdoc.exe</summary>

Check that you used **Extract All**. Repeat step 3 in the folder containing `netdoc.exe` and type `.\netdoc.exe` including the dot and backslash.

</details>

<details markdown="1">
<summary>Windows warns about netdoc, or blocks it</summary>

The program is not code-signed, so Windows cannot check who published it. Keep Windows protections on. A matching checksum does not show who built a file. [Verifying the ZIP](#verify-a-windows-zip-in-powershell) shows that it came from this project's release workflow on GitHub.

| You see | What to do |
| --- | --- |
| "Windows protected your PC" | Choose **Don't run** unless the ZIP verifies. Even then the program is unsigned, and running it is your decision. |
| "An Application Control policy has blocked this file", or "blocked by your organization's Device Guard policy" | Stop. Smart App Control can show this on your own PC too, and verifying does not lift the block. At work or school, ask your IT team. |

**Rather not run it?** Windows has basic checks of its own. `TcpTestSucceeded : True` means this PC can connect to that site.

```powershell
ipconfig /all
Test-NetConnection example.com -Port 443
```

</details>

<details markdown="1">
<summary id="windows-zip-maintenance">Update or remove the ZIP version</summary>

**To update**, quit Network Doctor. Repeat steps 1 to 3 using a new folder. Run `.\netdoc.exe --version` to check the new copy. Use that folder from now on.

**To remove**, quit Network Doctor. Move any reports, `.ndoc` files and other files you want to keep out of the extracted folder. If it contains only the ZIP contents, delete that folder and the ZIP.

Your target history, theme and update cache may remain in `%AppData%\netdoc`. Other copies use these too. Remove those files only if you want to clear them for all copies.

</details>

Already use Scoop? [Install with Scoop](#already-use-scoop).

</details>

<details class="install-os" markdown="1">
<summary><h2 id="macos"><picture><img src="../site/assets/os-macos.svg" width="28" height="28" alt=""></picture> <span id="choose-a-macos-install"><span id="macos-and-linux-homebrew">macOS</span></span></h2></summary>

1. **Open Terminal**

   Press Command and Space, type `Terminal`, press Return.

   <img src="../site/assets/install-mac-terminal.svg" width="400" height="210" alt="Press Command and Space, type Terminal and press Return.">

2. **Install with [Homebrew](https://brew.sh/)**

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
<summary>Update or remove</summary>

**To update:**

```sh
brew upgrade network-doctor
```

**To remove:**

```sh
brew uninstall network-doctor
```

Your target history, theme and update cache may remain in `~/Library/Application Support/netdoc` (on Linux, `~/.config/netdoc`). Remove that folder only if you want to clear them.

The [Homebrew formula](https://formulae.brew.sh/formula/network-doctor) lists the prebuilt packages (bottles). It works on Linux too, and installs `netdoc` alone.

</details>

</details>

<details class="install-os" markdown="1">
<summary><h2 id="linux"><picture><img src="../site/assets/os-linux.svg" width="28" height="28" alt=""></picture> <span id="other-linux-distributions"><span id="fedora-stable-and-rawhide-prebuilt-release-rpm">Linux</span></span></h2></summary>

Homebrew, Arch or Alpine? [Go here](#arch-linux-community-aur). Can’t install packages? [Use the single file](#run-the-standalone-linux-binary).

1. **Download the package**

   | Debian, Ubuntu, Mint | Pick |
   | --- | --- |
   | `amd64` (Intel, AMD) | `…_amd64.deb` |
   | `arm64` (ARM) | `…_arm64.deb` |

   | Fedora, RHEL, Rocky, Alma | Pick |
   | --- | --- |
   | `x86_64` (Intel, AMD) | `…_amd64.rpm` |
   | `aarch64` (ARM) | `…_arm64.rpm` |

   Not sure? A terminal tells you: `dpkg --print-architecture` on Debian, Ubuntu and Mint, `uname -m` on the others. Anything else: **stop**, not supported. The name starts with `network-doctor_` and does not end in `.sbom.json`.

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest), then **Assets**

2. **Open a terminal in that folder**

   Right-click an empty place → **Open in Terminal**. Not there? Open a terminal and use `cd` to get to the folder.

   <img src="../site/assets/install-linux-terminal.svg" width="400" height="210" alt="Right-click an empty place in the folder with the package and choose Open in Terminal.">

3. **Install it** ([verify it first](#verify-your-download), if you like)

   Put the full name of your file in place of `FILENAME` and keep the `./`. `sudo` asks for your password: you need to be an administrator.

   **Debian, Ubuntu, Mint:**

   ```sh
   sudo apt install ./FILENAME
   ```

   **Fedora, RHEL, Rocky, Alma:**

   ```sh
   sudo dnf install ./FILENAME
   ```

   - **`dnf` will not update it:** the package adds no update repository.
   - **Installed from COPR before?** That repository is no longer updated. Your version may be old.

4. **Run it**

   This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```sh
   netdoc
   ```

   An example. Yours can look different:

   <img src="../site/assets/result-dns.svg" width="368" height="150" alt="Example result with four separate checks. This computer and the internet are fine, the name lookup fails, and the website could not be checked.">

<details markdown="1">
<summary>Update or remove</summary>

**To update**, download the newer package and repeat steps 1 to 3 with its name. `apt` and `dnf` do not find new versions by themselves.

**To remove**, on Debian, Ubuntu and Mint:

```sh
sudo apt remove network-doctor
```

On Fedora, RHEL, Rocky and Alma:

```sh
sudo dnf remove network-doctor
```

Your target history, theme and update cache may remain in `~/.config/netdoc`. Remove that folder only if you want to clear them.

On Debian, `dpkg-query -W network-doctor` shows the installed version.

The `.rpm` is prebuilt and does not need Go from the Fedora repositories.

</details>

</details>

[**Next: read your first result →**](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#3-read-the-screen)

<details markdown="1">
<summary><span id="restricted-networks">At work or school? What it contacts, and the local check</span></summary>

Not sure that you may install software or run network diagnostics? Ask first.

- **Online checks allowed:** `netdoc` contacts built-in test services and a public DNS resolver. It asks `api.github.com` whether there is a newer version.
- **Only local checks allowed:** do not add a site name. That can contact the site and use your configured DNS server. Without one, this contacts none of them. It checks the interface and link of this computer, and cannot tell whether the internet is reachable.

  ```sh
  netdoc --no-reference-egress --public-dns=
  ```

  Windows ZIP:

  ```powershell
  .\netdoc.exe --no-reference-egress --public-dns=
  ```

  A single file: [make it a program](#run-the-standalone-linux-binary) first, then write `./FILENAME` instead of `netdoc`.

</details>

## More

<details markdown="1">
<summary><h3 id="run-the-standalone-linux-binary"><span id="run-the-standalone-mac-download">Single file for macOS or Linux</span></h3></summary>

Only if you may run downloaded software. If not, the [troubleshooting guides](https://github.com/heymaikol/network-doctor/wiki/Troubleshooting-and-FAQ) need none.

1. **Download the file**

   | Mac: Apple menu → **About This Mac** says | Pick |
   | --- | --- |
   | Chip | <code>netdoc_…_<wbr>darwin_arm64</code> |
   | Processor | <code>netdoc_…_<wbr>darwin_amd64</code> |

   | Linux: `uname -m` prints | Pick |
   | --- | --- |
   | `x86_64` | <code>netdoc_…_<wbr>linux_amd64</code> |
   | `aarch64` | <code>netdoc_…_<wbr>linux_arm64</code> |
   | anything else | **Stop.** Not supported |

   Not `netdoc-sim_`, not `.sbom.json`, not the source code.

   [Open the download page](https://github.com/heymaikol/network-doctor/releases/latest), then **Assets**

2. **[Verify it](#verify-the-standalone-mac-file)**

3. **Make it a program**

   Open a terminal in the folder where you saved the file. If that is Downloads: `cd ~/Downloads`. Write the full name of your file:

   ```sh
   chmod +x ./FILENAME
   ```

4. **Run it**

   This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

   ```sh
   ./FILENAME
   ```

**macOS blocks it?** Keep the protection on. Use Homebrew, or follow [Apple’s guidance](https://support.apple.com/en-us/102445). The file is not notarized by Apple.

</details>

<details markdown="1">
<summary><h3 id="already-use-scoop"><span id="arch-linux-community-aur">Scoop, Homebrew, Arch Linux, Alpine</span></h3></summary>

**Scoop on Windows**

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

Update: `scoop update network-doctor`

**<span id="linux-package-managers">Homebrew on Linux</span>**

```sh
brew install network-doctor
```

**Arch Linux**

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

**Alpine**

| `apk --print-arch` prints | Pick on the [download page](https://github.com/heymaikol/network-doctor/releases/latest) |
| --- | --- |
| `x86_64` | <code>network-doctor_…_<wbr>linux_amd64.apk</code> |
| `aarch64` | <code>network-doctor_…_<wbr>linux_arm64.apk</code> |

[Verify it](#verify-your-download) first. If you can’t, don’t install it. Then, as root, in the folder with the file and with its full name:

```sh
apk add --allow-untrusted ./network-doctor_X.Y.Z_linux_ARCH.apk
```

**Then leave the root shell and run it as yourself.** This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? [Check only this computer](#restricted-networks).

```sh
netdoc
```

</details>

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
<summary><h3 id="verify-your-download"><span id="verify-a-windows-zip-in-powershell"><span id="verify-the-standalone-mac-file">Verify a download</span></span></h3></summary>

A signed attestation ties the files listed in the release’s `checksums.txt` to the workflow run that built them. You need [GitHub CLI](https://cli.github.com/) 2.102.0 or newer and `gh auth login`. Open the folder with the download, for example with `cd ~/Downloads`, and replace `FILENAME`:

```sh
gh attestation verify "./FILENAME" \
  --repo heymaikol/network-doctor \
  --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

**Windows:** verify the ZIP before you extract it.

```powershell
gh attestation verify ".\FILENAME" --repo heymaikol/network-doctor --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

**macOS:** the same command as on Linux. It does not mean that Apple notarized the file.

It works for the listed programs, packages, Windows ZIPs, SBOMs, the uploaded source archive and `*-vendor.tar.gz` (dependencies for offline source builds with the RPM spec). `checksums.txt` itself and GitHub’s automatically generated “Source code” ZIP and tar.gz archives are not attested this way. Versions up to v1.8.4 have no attestation.

</details>

<details markdown="1">
<summary><h3 id="install-from-source"><span id="prebuilt-binaries-go-install-and-building-from-a-clone">Build from source</span></h3></summary>

You need a current patched Go release, 1.27.4 or newer.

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
| Go dependencies in a Linux package | Both <code>netdoc_<wbr>VERSION_<wbr>linux_<wbr>ARCH<wbr>.sbom.json</code> and <code>netdoc-sim_<wbr>VERSION_<wbr>linux_<wbr>ARCH<wbr>.sbom.json</code> |
| Go dependencies on Windows or macOS | The matching `netdoc` SBOM |

[Verify](#verify-your-download) an SBOM file the same way as a download.

</details>
