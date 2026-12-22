# Installation details

Choose your operating system:

<nav id="choose-your-os" class="reference-tasks" aria-label="Choose your operating system">
  <ul>
    <li><a href="#windows">Windows</a></li>
    <li><a href="#choose-a-macos-install">macOS</a></li>
    <li><a href="#linux">Linux</a></li>
  </ul>
</nav>

<nav class="reference-tasks" aria-label="Already installed?">
  <ul>
    <li><a href="https://networkdoctor.dev/wiki/Getting-Started/#2-run-it">Run your first diagnosis</a></li>
    <li><a href="#check-your-installation">Check installation</a></li>
  </ul>
</nav>

## Windows

### Windows ZIP (no package manager needed)

1. Find **System type**: **Settings → System → About → Device specifications**.
2. If **System type** starts with **32-bit operating system**, stop. Otherwise match your processor:
   - **x64-based processor (Intel or AMD):** `_windows_amd64.zip`
   - **ARM-based processor (ARM64):** `_windows_arm64.zip`

   In **Assets** on the [latest release](https://github.com/heymaikol/network-doctor/releases/latest), choose the `netdoc_` file with that exact ending. Skip `.sbom.json` and **Source code (zip)**. Using GitHub CLI? [Verify before extracting](#verify-a-windows-zip-in-powershell) (optional).
3. Extract the ZIP. In File Explorer, open the folder containing `netdoc.exe`.
   In the address bar, type `powershell`, press Enter, and run:

   ```powershell
   .\netdoc.exe --version
   ```

**In the same window, run one check:**

- **Online checks allowed:** This can contact built-in test services and a public DNS resolver. Run `.\netdoc.exe`.
- **Restricted network:** Ask first if unsure. If local checks are allowed, run `.\netdoc.exe --no-reference-egress --public-dns=` without adding a site name. This skips built-in test services and public DNS comparison; it checks local interface and link state, not internet reachability. Adding a site name can contact that site and use your configured DNS server.

[Read your first result](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#3-read-the-screen).

<details>
  <summary>PowerShell can’t find netdoc.exe?</summary>
  <p>In File Explorer, open the folder containing <code>netdoc.exe</code>. In the address bar, not Search,
  type <code>powershell</code> and press Enter. Retry <code>.\netdoc.exe --version</code>. No reinstall needed.</p>
  <img src="../site/assets/windows-zip-powershell-location.svg" width="300" height="136" alt="" loading="lazy">
</details>

### Already use Scoop?

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

To update, run `scoop update network-doctor`.

## Choose a macOS install

- [Install with Homebrew](#macos-and-linux-homebrew) if you already use it.
- [Run the standalone Mac download](#run-the-standalone-mac-download) if you want
  to install without a package manager.

## macOS and Linux (Homebrew)

On a Mac, open Spotlight, search for **Terminal**, and open it.
If you don’t have Homebrew (`brew: command not found`),
[install Homebrew](https://brew.sh/) or
[use the standalone Mac download](#run-the-standalone-mac-download).

```sh
brew install network-doctor
```

The [Homebrew Core formula](https://formulae.brew.sh/formula/network-doctor)
installs `netdoc` alone. Check the formula page for prebuilt packages (bottles).
To update a Homebrew installation, run
`brew upgrade network-doctor`.

For `netdoc-sim` as well, take a Linux package below or use
[a container](simulation.md#running-it-in-a-container).

## Linux

Select [Fedora](#fedora-stable-and-rawhide-prebuilt-release-rpm),
[Arch Linux (community AUR)](#arch-linux-community-aur), or
[another distribution](#other-linux-distributions).

If you can't install a package but are allowed to run downloaded software, [run the standalone Linux binary](#run-the-standalone-linux-binary).
If you can't run downloaded software, [start with the free troubleshooting guides](https://github.com/heymaikol/network-doctor/wiki/Troubleshooting-and-FAQ).

Every prebuilt Linux package (`.deb`, `.rpm`, `.apk`) installs two commands at the
same version: `netdoc`, and `netdoc-sim`, the simulator behind Challenge Mode.
Confirm both:

```sh
netdoc --version
netdoc-sim help
```

`netdoc-sim` is Linux-only: it builds its networks out of Linux namespaces, so
the macOS and Windows downloads ship `netdoc` alone. Those hosts run the same
simulator from [a container](simulation.md#running-it-in-a-container) instead.

### Fedora (stable and Rawhide): prebuilt release RPM

Run `uname -m`. Match its output to a filename ending:

- `x86_64` → `_linux_amd64.rpm`
- `aarch64` → `_linux_arm64.rpm`

Other output? Stop: neither RPM matches.

In the [latest release](https://github.com/heymaikol/network-doctor/releases/latest)
**Assets**, download the matching `.rpm`, not `.sbom.json`.
Open Terminal where you saved the file. [Verify the RPM](#verify-your-download) (optional).

With administrator permission, replace `FILENAME` with the full `.rpm` filename.
Keep `./`:

```sh
sudo dnf install ./FILENAME
```

The release RPM is prebuilt and does not depend on the Go toolchain available
in Fedora repositories. It does not add an update repository, so `dnf` will
not automatically download new Network Doctor releases.

The former COPR repository is not updated by the release workflow. Existing
COPR installations should not be assumed to have the latest version.

Run `netdoc --version`. If it prints a version, [run your first diagnosis](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#2-run-it).

### Arch Linux (community AUR)

The Arch User Repository provides two community-maintained packages. Choose
[`network-doctor`](https://aur.archlinux.org/packages/network-doctor) to build from
upstream release source, or
[`network-doctor-bin`](https://aur.archlinux.org/packages/network-doctor-bin) to
repackage upstream release binaries. Both install `netdoc` and `netdoc-sim`.
Neither is an official Arch package or published by the Network Doctor project.

With `git` and `base-devel` installed, run these commands as a regular user.
Review the `PKGBUILD` and accompanying files before running `makepkg`:

```sh
git clone https://aur.archlinux.org/network-doctor.git
cd network-doctor
# Review PKGBUILD and the other files first.
makepkg -si
```

For the binary package, replace the clone URL with
`https://aur.archlinux.org/network-doctor-bin.git` and run `cd network-doctor-bin` instead. See the [ArchWiki AUR guide](https://wiki.archlinux.org/title/Arch_User_Repository)
for details. Upstream release attestations apply to upstream artifacts, not to
packages built by the AUR recipe.

### Other Linux distributions

**Processor:** Run `uname -m`: `x86_64` → `amd64`; `aarch64` → `arm64`.
Other output? Stop.

**[Release Assets](https://github.com/heymaikol/network-doctor/releases/latest):**
Pick the `network-doctor_` file matching processor and format below, not `.sbom.json`.
[Verify .deb/.rpm (optional)](#verify-your-download).

**Install from download folder:** Replace `FILENAME` with the full filename
(extension included). Keep `./`.

- **Debian, Ubuntu, Mint (.deb):** `sudo apt install ./FILENAME`
- **RHEL, Rocky, Alma (.rpm):** `sudo dnf install ./FILENAME`

<details>
<summary>Alpine (.apk): verify before installing</summary>
<p><a href="#verify-your-download">Verify the exact .apk you downloaded</a>. Use its full filename in place of the verification example's filename. If you can't verify it, don't run this command.</p>
<pre><code>sudo apk add --allow-untrusted ./FILENAME</code></pre>
</details>

These packages do not add an update repository, so `dnf`/`apt` will not pull
the next version for you. To upgrade on Debian, download the newer `.deb`,
substitute its full filename below, then confirm the upgrade:

```sh
sudo apt install ./FILENAME
netdoc --version
netdoc-sim version
dpkg-query -W network-doctor
```

## Prebuilt binaries, `go install`, and building from a clone

### Run the standalone Linux binary

1. On the [latest release](https://github.com/heymaikol/network-doctor/releases/latest), open **Assets**. Run `uname -m` to see which file to choose:
   - `x86_64`: choose the file ending in `_linux_amd64`.
   - `aarch64`: choose the file ending in `_linux_arm64`.

   The filename starts with `netdoc_`, not `netdoc-sim_`. Skip the `.sbom.json` files; they are not the program. There’s nothing to extract.
2. Open a terminal in your download folder and [verify your download](#verify-your-download).
3. Check your network’s rules. If you’re unsure, ask before running a check.
   If diagnostic tools aren’t allowed, stop here.

   Replace `netdoc_VERSION_linux_ARCH` in the commands below with the exact filename you downloaded. Make it executable and check its version:

   ```sh
   chmod +x ./netdoc_VERSION_linux_ARCH
   ./netdoc_VERSION_linux_ARCH --version
   ```

4. Run **one** check:
   - **Online checks allowed:** This can contact built-in test services and a public DNS resolver.

     ```sh
     ./netdoc_VERSION_linux_ARCH
     ```

   - **Local checks allowed, online checks restricted:** This skips built-in test services and public DNS comparison. Without a target, it checks local interface and link state; it cannot tell whether the internet is reachable. Don’t add a site name: doing so can contact that site and use your configured DNS server.

     ```sh
     ./netdoc_VERSION_linux_ARCH --no-reference-egress --public-dns=
     ```

[Read your first result](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#3-read-the-screen).

### Run the standalone Mac download

**Find your file.** Open **About This Mac** from the Apple menu. In the
[latest release’s Assets](https://github.com/heymaikol/network-doctor/releases/latest), match the label:

- **Chip** (Apple silicon) → `_darwin_arm64`
- **Processor** (Intel) → `_darwin_amd64`

Download the matching `netdoc_` file, not the `.sbom.json` file. There’s nothing to extract.

**Verify.** Open Terminal. If the file is in Downloads, run `cd ~/Downloads`.
[Verify the standalone Mac file](#verify-the-standalone-mac-file).

**Check the version.** Only run downloaded software if allowed. Replace
`netdoc_VERSION_darwin_ARCH` with the exact filename:

```sh
chmod +x ./netdoc_VERSION_darwin_ARCH
./netdoc_VERSION_darwin_ARCH --version
```

**Run a check.** In the same Terminal, follow your network’s rules. Ask if
unsure. Stop here unless both the software and network diagnostics are allowed.

- **Online checks allowed:** Can contact built-in test services and a public
  DNS resolver. Run `./netdoc_VERSION_darwin_ARCH`.
- **Only local checks allowed:** Skips those services and public DNS comparison;
  can’t tell if the internet is reachable. Don’t add a site name: it can send
  requests to that site and your configured DNS server. Run
  `./netdoc_VERSION_darwin_ARCH --no-reference-egress --public-dns=`.

[Read your first result](https://github.com/heymaikol/network-doctor/wiki/Getting-Started#3-read-the-screen).

If macOS blocks the downloaded binary, keep its protections enabled.
A verified release download is not the same as Apple notarization.
Use [Homebrew](#macos-and-linux-homebrew) where supported or read
[Apple’s guidance for the warning you saw](https://support.apple.com/en-us/102445).

### Install from source

For source installs, use a current patched Go release. The minimum supported
version is 1.27.4.

```sh
go install github.com/heymaikol/network-doctor/v2/cmd/netdoc@latest
```

That entrypoint exists so the installed command is named `netdoc`. A plain
`go install github.com/heymaikol/network-doctor/v2@latest` would name it
`network-doctor` instead. If you installed the bare module, run
`network-doctor` (or `network-doctor.exe` on Windows), or install the
`cmd/netdoc` entrypoint above to follow the examples as written.

If the `go install` command above succeeded but your terminal can’t find `netdoc`, run
`go env GOBIN`. If it prints nothing, run `go env GOPATH` and use the `bin`
folder inside the first path it prints. Run `netdoc` (or `netdoc.exe` on
Windows) by its full path, or add that directory to your `PATH`.

The path without `/v2` only serves v1 releases, so the old
`github.com/heymaikol/network-doctor/cmd/netdoc@latest` command keeps installing
v1.

To build from a clone:

```sh
git clone https://github.com/heymaikol/network-doctor
cd network-doctor
go build -o netdoc .
```

A local build reports its version as `dev` unless the version is injected with
`-ldflags "-X main.version=..."`, which is what release builds do.

The [README](../README.md) summarizes the supported install methods.

## Check your installation

Run `netdoc --version`. A version line means the command starts. It does not
tell you if the connection works.

- **Windows ZIP:** Open PowerShell in the extracted folder and run
  `.\netdoc.exe --version`.
- **Standalone macOS or Linux download:** Use `./` and the filename from the
  standalone instructions above in place of `netdoc`.
- **Command not found:** Reopen your terminal. If that does not help,
  [find the binary after a Go install](#install-from-source) or
  [return to your operating system’s install steps](#installation-details).

## Verify your download

Releases carry a signed attestation binding each artifact to the workflow run
that built it (not available for v1.8.4 and earlier). With the GitHub CLI
installed and `gh auth login` done:

```sh
VERSION=X.Y.Z
gh attestation verify "./netdoc_${VERSION}_linux_amd64" \
  --repo heymaikol/network-doctor \
  --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

This checks that the downloaded bytes match an attestation signed by the
project’s release workflow. Use GitHub CLI 2.102.0 or newer for exact workflow
matching.
The source tarball, the `.deb`/`.rpm`/`.apk` packages, and the Windows `.zip`
are attested too, so pass whichever filename you downloaded. The
vendored-dependency tarball (`*-vendor.tar.gz`) is attested as well. It
supports optional offline source builds using the RPM spec, but is not
needed when installing a prebuilt release RPM.

### Verify a Windows ZIP in PowerShell

This is optional and requires GitHub CLI 2.102.0 or newer and a GitHub sign-in.
In the download folder, replace `DOWNLOADED_FILE.zip` with the filename you downloaded.
Verify the ZIP itself, before extracting it:

```powershell
gh attestation verify ".\DOWNLOADED_FILE.zip" --repo heymaikol/network-doctor --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

### Verify the standalone Mac file

With the GitHub CLI installed and signed in, run this from the folder containing
the download. Replace `netdoc_VERSION_darwin_ARCH` with its exact filename.

```sh
gh attestation verify "./netdoc_VERSION_darwin_ARCH" \
  --repo heymaikol/network-doctor \
  --signer-workflow heymaikol/network-doctor/.github/workflows/release.yml
```

Use the downloaded executable, not its `.sbom.json` file. This checks the release
attestation. It does not mean the file is notarized by Apple.

## Software bills of materials

Current releases include attested SPDX software bills of materials (SBOMs) for
packages and individual binaries. The package SBOM describes the archive;
it does not list the Go dependencies inside the two Linux executables.

For Go dependencies in a Linux package, verify and inspect both binary SBOMs
from the same release and architecture: `netdoc_VERSION_linux_ARCH.sbom.json`
and `netdoc-sim_VERSION_linux_ARCH.sbom.json`. Use the attestation command above
with the SBOM filename to verify the sidecar itself. For Windows and macOS,
use the matching `netdoc` binary SBOM; those downloads do not include
`netdoc-sim`.

