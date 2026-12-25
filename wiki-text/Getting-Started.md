# Getting Started

**Install it, run it, read the result.** Nothing to install? [Pick your symptom](Troubleshooting-and-FAQ).

**At work or school?** Ask before you run it. It contacts public test services. [Not allowed?](https://networkdoctor.dev/docs/installation/#restricted-networks)

<div class="results" markdown="1">

<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/start-install.svg" width="368" height="150" alt=""></picture><h2><a id="1-install" name="1-install">1. Install</a></h2></summary>

<p class="guide-actions"><a href="https://networkdoctor.dev/docs/installation/">Choose Windows, macOS, or Linux</a></p>

<details markdown="1">
<summary><a id="command-not-found" name="command-not-found">It doesn’t start: “command not found” or “not recognized”</a></summary>

| You have | Do this |
|---|---|
| Windows ZIP | Open the extracted folder with `netdoc.exe`. Type `powershell` in its address bar, press Enter, and run `.\netdoc.exe --version`. |
| An installed package | Open a new terminal and run `netdoc --version`. [Still nothing?](https://networkdoctor.dev/docs/installation/#check-your-installation) |
| A single file, macOS or Linux | In the download folder, run `./FILENAME --version` with the full filename. [Still nothing?](https://networkdoctor.dev/docs/installation/#run-the-standalone-linux-binary) |

A line like `netdoc 2.5.0` means that it starts. It says nothing about your connection. The package is called `network-doctor`, the command `netdoc`.

</details>

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/start-run.svg" width="368" height="150" alt="In a terminal, type netdoc and press Enter."></picture><h2><a id="2-run-it" name="2-run-it">2. Run it</a></h2> <small>Windows ZIP: <code>.\netdoc.exe</code></small></summary>

**This goes online:** to <a id="online-checks-if-allowed" name="online-checks-if-allowed">public test services</a>, a public DNS server, and GitHub to look for a newer version. At work or school, ask first.

**Windows ZIP:** write `.\netdoc.exe` instead of `netdoc`. **A single downloaded file:** `./FILENAME`.

<div class="choices" markdown="1">
<div markdown="1">

<img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-nothing-loads.svg" width="240" height="120" alt="">

**Several sites fail, or you’re not sure**

```sh
netdoc
```

</div>
<div markdown="1">

<img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt="">

**Only one site fails**

```sh
netdoc github.com
```

Put your site in place of `github.com`.

</div>
</div>

<details markdown="1">
<summary>Which commands stay away from the test services?</summary>

| You have | Command |
|---|---|
| An installed package | `netdoc --no-reference-egress --public-dns=` |
| Windows ZIP | `.\netdoc.exe --no-reference-egress --public-dns=` |
| A single file, macOS or Linux | `./FILENAME --no-reference-egress --public-dns=` |

They leave out the built-in online checks and the comparison with a public DNS resolver. They can still contact your own DNS server and any site you name. Without a site they do not test whether the internet is reachable. [What the flags change](https://networkdoctor.dev/docs/reference/#usage-details)

</details>

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-dns.svg" width="368" height="150" alt="Example result: the checks of this computer and the internet passed, the name lookup failed, the website was not checked."></picture><h2><a id="3-read-the-screen" name="3-read-the-screen">3. Read the result</a></h2></summary>

**Start with the diagnosis,** the sentence that says what was found. The next step belongs to it.

<p class="guide-actions"><a href="https://github.com/heymaikol/network-doctor/wiki/Understanding-Your-Diagnosis">Find the picture that matches your result</a></p>

The rows below are the single checks. You can leave them for later.

<img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-marks.svg" width="368" height="196" alt="✓ PASS: works. ! WARN: not a failure, worth a look. ✗ FAIL: does not work. ⊘ SKIP: not checked, so there is no result. – N/A: does not apply.">

<details markdown="1">
<summary>What a failed row means</summary>

A run can finish with a failed check. For example, “The interface list could not be read; the link state is unknown” is a finished result, not proof that the connection is down.

Select a **FAIL** row to see what was observed and what to try next. `D` opens all of its evidence.

</details>

<details markdown="1">
<summary>Hard to read? Keys?</summary>

Press `T` and choose **contrast**. Press `?` for all keys. `netdoc --keys vim` adds `gg`/`G`, `ctrl+b`/`ctrl+f` and `ctrl+u`/`ctrl+d`.

</details>

</details>

</div>

## More

<details markdown="1">
<summary><h3><a id="the-intermittent-failure" name="the-intermittent-failure">It comes and goes: Watch Mode</a></h3></summary>

[Watch the Watch Mode demonstration (37 seconds)](https://youtu.be/t8G7p20Nuxc)

A simulated device loses its connection and gets it back, while the internet keeps working.

```sh
netdoc --watch host
```

Five seconds after a run ends, the next one starts. A short break in between stays unseen. The screen keeps the last 20 results of every check and counts the failures, so one failure in twenty stays visible.

</details>

<details markdown="1">
<summary><h3><a id="4-get-proof-not-just-a-verdict" name="4-get-proof-not-just-a-verdict">See the evidence yourself</a></h3></summary>

Network Doctor can run your system’s own tools: `ping`, `dig`/`nslookup`, `curl`, `traceroute`/`tracert`, `mtr`/`pathping`, `ss`/`netstat`, `ip route`/`route print` and `nmap`. Several can run at once. `tab` switches between them. [Every key and its command](https://networkdoctor.dev/docs/reference/#drill-down-tools)

- The `nmap` port scan and the map of the local network ask before they send anything.
- Nothing asks for more rights, and no command passes through a shell.
- Tool output is limited in size, and terminal control sequences are made harmless. Private network details stay in it.

`netdoc --toolbox [host]` opens the tools without a diagnosis first.

</details>

<details markdown="1">
<summary><h3><a id="5-the-three-workflows-worth-knowing" name="5-the-three-workflows-worth-knowing">For scripts</a> <a id="the-bug-report-or-the-script" name="the-bug-report-or-the-script">and bug reports: JSON</a></h3></summary>

```sh
netdoc --json host
```

One JSON document, no screen. Field names, status words (`PASS`/`WARN`/`FAIL`/`SKIP`/`N/A`/`INCOMPLETE`) and verdicts are **stable**. `failed_stage` names the first check that failed. [All fields](https://networkdoctor.dev/docs/reference/#json-output)

With `--watch` it writes one JSON object per line (NDJSON) with a timestamp, until you stop it:

```sh
netdoc --json --watch host | jq -c 'select(.ok | not) | {ts, failed_stage, summary}'
```

**In a public issue**, don’t attach raw output or a full report. [What to share instead](Development-and-Contributing#before-opening-an-issue)

</details>

<details markdown="1">
<summary><h3><a id="the-narrowed-run" name="the-narrowed-run">Only some checks</a></h3></summary>

```sh
netdoc --check dns,target_tcp,tls example.com
netdoc --skip internet_tcp,quic_udp_443 example.com
```

`--check` runs these checks and what they depend on. `--skip` leaves checks out, with everything that needs them. Neither limits which addresses the remaining checks contact. On a restricted network, use [the commands above](#2-run-it).

The names are stable. A wrong one stops the run before it starts, and the message lists every valid name.

</details>

<details markdown="1">
<summary><h3><a id="exit-codes" name="exit-codes">Exit codes</a></h3></summary>

| Code | Meaning |
|---|---|
| `0` | It finished, and no check failed. |
| `1` | A check failed, or you quit before it finished. |
| `2` | The command itself was wrong. Read the message. |

A warning does not change the code. A failed check does not tell you what caused it. [Comparisons and other modes](https://networkdoctor.dev/docs/reference/#exit-codes)

</details>

<details markdown="1">
<summary><h3><a id="first-run-details" name="first-run-details">What a run checks, and what else to install</a></h3></summary>

- **Without a site:** interfaces, direct internet access, proxy, DNS, encrypted DNS and Wi-Fi.
- **With a site:** also what fits it, such as DNS, TCP, TLS, HTTP and path MTU. A site can be a name, a name with a port, an IP address or a URL. The port and the scheme change the checks: `netdoc host:22` reads the SSH banner instead of testing TLS.
- **Some checks do not apply,** such as DNS for an IP address.
- **Verify a download:** releases carry signed build attestations. [How to verify](https://networkdoctor.dev/docs/installation/#verify-your-download)
- **The simulator** `netdoc-sim` is in the project’s Linux packages (`.deb`, `.rpm`, `.apk`) and in both community AUR packages. Homebrew installs only `netdoc`, on Linux too. On macOS and Windows, use a Linux container. [Simulator Overview](Simulator-Overview)
- **Look up a command:** [all commands and flags](https://networkdoctor.dev/docs/reference/#usage-details), or `netdoc --help`.

</details>

<a id="where-next" name="where-next"><strong>Next:</strong></a> [understand your result](Understanding-Your-Diagnosis) · [how it works](How-Network-Doctor-Works) · [rows that surprise people](Troubleshooting-and-FAQ)
