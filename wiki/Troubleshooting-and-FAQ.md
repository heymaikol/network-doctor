# Troubleshooting and FAQ

**<a id="wi-fi-is-connected-but-the-device-says-there-is-no-internet" name="wi-fi-is-connected-but-the-device-says-there-is-no-internet">What</a> <a id="the-computer-says-dns-server-not-responding" name="the-computer-says-dns-server-not-responding">do you</a> <a id="the-internet-keeps-disconnecting-and-recovering" name="the-internet-keeps-disconnecting-and-recovering">see?</a>**

| [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-nothing-loads.svg" width="240" height="120" alt=""></picture><br>**Wi-Fi works, internet doesn’t**](WiFi-Connected-but-No-Internet) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-drops.svg" width="240" height="120" alt=""></picture><br>**It keeps dropping**](Internet-Keeps-Disconnecting) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-no-address.svg" width="240" height="120" alt=""></picture><br>**“DNS server not responding”**](DNS-Server-Not-Responding) |
| --- | --- | --- |
| [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><br>**Some sites don’t load**](Ping-Works-but-Websites-Wont-Load) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-vpn.svg" width="240" height="120" alt=""></picture><br>**It fails with the VPN**](VPN-Connected-but-Websites-Wont-Load) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-dns.svg" width="240" height="98" alt=""></picture><br>**I have a result from Network Doctor**](Understanding-Your-Diagnosis) |

## Questions

<details markdown="1">
<summary><h3><a id="netdoc" name="netdoc">About a result</a></h3></summary>

<details markdown="1">
<summary><a id="a-row-says-warn-is-that-a-failure" name="a-row-says-warn-is-that-a-failure">A check says WARN. Is something broken?</a></summary>

**No.** It worked, but something is worth knowing: a slow answer, one address family missing, DNS servers that disagree, more than one possible network interface, or a large transfer that nobody confirmed.

WARN never counts as a failure and never changes the exit code. In scripts, use the `verdict` field or the exit code.

</details>
<details markdown="1">
<summary><a id="why-is-a-row-na-instead-of-failing" name="why-is-a-row-na-instead-of-failing">What do SKIP and N/A mean?</a></summary>

- **SKIP:** It could not be checked, because an earlier check failed.
- **N/A:** There is nothing to check. For example: DNS for a numeric address, a proxy when none is set, or a second DNS opinion when DNS to the outside does not work.

Path MTU also says N/A when the other side ended the connection first. The result is open, and the check does not guess.

</details>
<details markdown="1">
<summary><a id="everything-below-the-first-row-is-nonsense" name="everything-below-the-first-row-is-nonsense">It looks like a sign-in page. What now?</a></summary>

**Don’t enter anything yet** if you are not sure. Ask the people who run the network.

1. Is it a network you know and trust? Then use your device’s own sign-in window.
2. Signed in, and checks are allowed? Run Network Doctor again.

A check saw something that looks like a sign-in page. That does not prove who sent it, and the other results may be misleading. Network Doctor may show an address, but it does not open it and does not know whether it is safe.

</details>
<details markdown="1">
<summary><a id="why-does-ping-work-but-netdoc-says-the-network-is-broken-or-vice-versa" name="why-does-ping-work-but-netdoc-says-the-network-is-broken-or-vice-versa">Ping works, but Network Doctor says something is broken. Or the other way round.</a></summary>

**Both can be right.** Many healthy servers ignore ping, and ping can take another way than a website.

So no result depends on ping. The time you see comes from the TCP connection. `ping` is there as a tool, for you to interpret.

Ping answers, but a site won’t open? [Ping works, but websites won’t load](Ping-Works-but-Websites-Wont-Load)

</details>
<details markdown="1">
<summary><a id="the-quic-row-fails-but-everything-else-works" name="the-quic-row-fails-but-everything-else-works">Only QUIC fails</a></summary>

The TCP check connected, but the QUIC handshake with the reference endpoint did not complete. That can reflect the UDP path, the endpoint, or a transient failure. It does not prove that a firewall blocked QUIC.

An application may fall back to TCP. A QUIC failure by itself does not establish a website outage.

</details>
<details markdown="1">
<summary><a id="encrypted-dns-fails-but-dig-works-fine" name="encrypted-dns-fails-but-dig-works-fine">Encrypted DNS fails, but <code>dig</code> works</a></summary>

`dig` and Network Doctor's encrypted DNS row test different things. The row tries DoH and DoT against a specific reference resolver; it does not test your configured resolver. A successful ordinary lookup does not say whether either encrypted exchange works.

The row never falls back to port 53, since falling back would answer a different
question. And note what it actually proves: a **correlated DNS exchange** over DoH
or DoT. `NOERROR` and `NXDOMAIN` both pass even with no answer records. A
standard-query error such as `SERVFAIL` or `REFUSED` **warns**, because the
resolver was reached but did not complete the query, which is never diagnosed as a
network block.

</details>
<details markdown="1">
<summary><a id="the-dns-rows-disagree-with-each-other" name="the-dns-rows-disagree-with-each-other">The DNS servers disagree</a></summary>

**On a VPN or at work this is usually right:** the network gives its own answers on purpose, or it filters. That is why it is a WARN and never a FAIL.

It matters only if you did not expect it.

</details>
<details markdown="1">
<summary><a id="the-path-mtu-row-warned-what-do-i-actually-do" name="the-path-mtu-row-warned-what-do-i-actually-do">Path MTU warns. What do I do?</a></summary>

That is the classic tunnel / VPN / PPPoE fault: a path MTU smaller than your
interface's, on a path that also filters the ICMP that would say so. TCP connects,
then dies as soon as anyone sends a real packet.

The fix is almost always to lower the MSS or MTU on the tunnel interface. The row
names the evidence and suggests the experiment. Background:
[Path MTU without root](How-Network-Doctor-Works#path-mtu-without-root).

**On Windows this probe can miss a black hole.** Windows exposes no way to query
the socket's outstanding send queue, so it falls back to inferring delivery from
the send buffer, and the row says so. The TLS/HTTP timeouts beside it still show
up.

</details>

</details>

<details markdown="1">
<summary><h3>Privacy, tools and scripts</h3></summary>

<details markdown="1">
<summary><a id="--public-dns-and-privacy" name="--public-dns-and-privacy">I may not ask a public DNS server</a></summary>

The second-opinion row queries a fixed public resolver directly. If a strict
egress policy or a privacy requirement means that must not happen:

```sh
netdoc --public-dns "" host
```

The row is then **absent** from the TUI and from the JSON, and no query is sent:
it is not a skipped row, it does not exist. `--public-dns <ip>` points it at a
different resolver instead.

It takes an IP literal only. A hostname is rejected with exit 2, because resolving
it would go through the very resolver the row exists to cross-check.

Note the scope: this flag governs *only* the DNS second opinion. The egress rows
still reach fixed anycast endpoints and the captive-portal endpoint, and the
encrypted-DNS row still reaches its own. See
[what it contacts](How-Network-Doctor-Works#what-it-contacts-and-what-it-does-not).

</details>
<details markdown="1">
<summary><a id="can-i-clear-the-saved-target-history" name="can-i-clear-the-saved-target-history">How do I delete the saved addresses?</a></summary>

`--no-history` turns it off for one run, so the file is neither read nor written,
so what you type stays in that session. It deliberately **leaves an existing file
untouched**: exit `netdoc` and delete it to clear what is already saved.

The location is under your platform's config directory (`~/.config/netdoc/history`
on Linux by default); the README's
[Usage section](https://github.com/heymaikol/network-doctor/blob/main/README.md#usage)
has all three paths.

</details>
<details markdown="1">
<summary><a id="a-tool-hotkey-does-nothing" name="a-tool-hotkey-does-nothing">A tool’s key does nothing</a></summary>

The toolbox greys out tools whose binary is missing and shows an install hint.
Common cases: `mtr` on macOS comes from Homebrew; `nmap` is never preinstalled;
`traceroute` is a separate package on some minimal Linux images.

Two tools, the `nmap` port scan (`n`) and the LAN map (`v`), are gated behind an
explicit confirmation, because unlike everything else they actively probe other
hosts. The LAN scan runs host discovery without raw sockets or root and caps its
scope at the source address's `/24`.

</details>
<details markdown="1">
<summary><a id="--iface-did-not-change-what-a-drill-down-tool-did" name="--iface-did-not-change-what-a-drill-down-tool-did"><code>--iface</code> did not change what a tool does</a></summary>

Not every tool can be bound, and Network Doctor refuses to fake it. Some are left
unbound **on purpose**:

- `dig` and `nslookup` query the system resolver (often a loopback stub), not the
  target.
- The `nmap` connect scan's `-S` is a spoofing option, not documented connect-scan
  binding.
- Local-state tools (`ip route`, `ss`, `netstat`, `route print`) open no sockets
  at all.

Where binding *is* supported, Linux and macOS tools use the interface name and
Windows tools bind by source address, with the caveat that `ping` and `tracert`
on Windows can do so only for IPv6 destinations, and `curl.exe` cannot bind by
interface name at all. The README's
[Usage section](https://github.com/heymaikol/network-doctor/blob/main/README.md#usage)
has the full matrix.

A dual-stack selection with no other signal is left **unbound rather than
guessed**.

</details>
<details markdown="1">
<summary><a id="go-install-gave-me-a-command-called-network-doctor" name="go-install-gave-me-a-command-called-network-doctor"><code>go install</code> gave me a command called <code>network-doctor</code></a></summary>

A bare module install names the command `network-doctor` (`network-doctor.exe`
on Windows). Run that command as is, or use the [installation guide’s `cmd/netdoc`
command](https://networkdoctor.dev/docs/installation/#install-from-source) to
install it as `netdoc`.

</details>
<details markdown="1">
<summary><a id="ssh-login-s-will-not-accept-my-password-on-windows" name="ssh-login-s-will-not-accept-my-password-on-windows">SSH login (<code>S</code>) does not take my password on Windows</a></summary>

The password handoff needs OpenSSH_for_Windows **8.6p1 or newer**. Network Doctor
checks `ssh -V` before connecting; an older or unrecognised client leaves the form
open with an explanation rather than launching `ssh` with a password it would
ignore.

Leave the password field blank on that client to have `ssh` ask on the terminal.

</details>
<details markdown="1">
<summary><a id="ssh-login-refuses-to-answer-a-prompt" name="ssh-login-refuses-to-answer-a-prompt">SSH login refuses to answer a prompt</a></summary>

By design. Forcing askpass routes *every* prompt to the helper, so the helper
answers only password and passphrase prompts and refuses the rest.

Three cases you will hit:

- **First connection to an unknown host.** `ssh` wants you to verify the host key.
  Run once with the password field blank, which puts that question back on your
  terminal where it belongs.
- **A `ProxyJump` in your `ssh_config`.** The whole `ssh` subtree inherits the
  askpass setting, so the jump host's `ssh` asks the helper too. Prompts naming a
  host are answered only for the target; prompts naming *nobody* are refused
  outright on a proxied connection, because the wording is no evidence:
  keyboard-interactive text is written by the far end, so a jump host can call its
  question a passphrase.
- **`ssh -G` fails.** With no resolved config there is no way to tell whose prompt
  is whose, so password-assisted login is refused outright and the form says so.

Also worth knowing what the password handoff does and does not buy: the secret
stays out of argv and out of your shell history, but **not out of memory**. It is
copied into `ssh`'s environment, where it stays until `ssh` exits and is inherited
by the whole subtree `ssh` starts. On Linux that environment is readable through
`/proc` by your own processes and by root.

</details>
<details markdown="1">
<summary><a id="should-i-run-netdoc-in-a-container" name="should-i-run-netdoc-in-a-container">Should I run <code>netdoc</code> in a container?</a></summary>

No. Diagnosing your own machine's network from inside a container would diagnose
the container. `netdoc` needs no container on any platform.

The container image exists for `netdoc-sim`, which is a different situation
entirely; see below.

</details>
<details markdown="1">
<summary><a id="is-the-json-output-stable" name="is-the-json-output-stable">Is the JSON output stable?</a></summary>

Yes. Field names, the status vocabulary (`PASS`/`WARN`/`FAIL`/`SKIP`/`N/A`), the
verdict vocabulary, and the probe IDs are stable and safe to script against.
Optional per-check fields are **omitted when empty** rather than emitted as null,
so write your parser accordingly.

`--json --watch` emits NDJSON: the same document compacted onto one line, plus a
`ts` field. One-shot output stays pretty-printed and has no `ts`.

</details>
<details markdown="1">
<summary><a id="how-do-i-verify-a-downloaded-release" name="how-do-i-verify-a-downloaded-release">How do I verify a download?</a></summary>

Releases carry a signed attestation binding each artifact to the workflow run that
built it: binaries, the source tarball, the `.deb`/`.rpm`/`.apk` packages, and the
Windows `.zip`. The `gh attestation verify` invocation is in the README's
[Verify your download](https://github.com/heymaikol/network-doctor/blob/main/README.md#verify-your-download)
section.

Two caveats it documents: v1.8.4 and earlier predate attestation, and COPR
packages are rebuilt on Fedora's builders, so COPR's own signature covers those
rather than this attestation.

</details>

</details>

<details markdown="1">
<summary><h3><a id="netdoc-sim" name="netdoc-sim">Simulator and Challenge Mode</a></h3></summary>

<details markdown="1">
<summary><a id="there-is-no-netdoc-sim-on-my-macos--windows-install" name="there-is-no-netdoc-sim-on-my-macos--windows-install">There is no <code>netdoc-sim</code> on my macOS / Windows install</a></summary>

Correct, and intended. The simulator's backend is Linux namespaces and there is
**no other one**, so those downloads ship `netdoc` alone.

Run the published image on any Linux container runtime instead. That is the same
binary on the same backend, on the Linux kernel your runtime already provides:
packaging, not a port. See
[Simulator Overview](Simulator-Overview#getting-it).

</details>
<details markdown="1">
<summary><a id="cannot-create-the-user-network-and-mount-namespaces-a-simulation-runs-in" name="cannot-create-the-user-network-and-mount-namespaces-a-simulation-runs-in"><code>cannot create the user, network and mount namespaces a simulation runs in</code></a></summary>

The host or the container refused the namespace. A run that is refused says so and
stops rather than falling back to anything.

Three causes, in rough order of likelihood:

| Cause | Fix |
|---|---|
| **Docker's default seccomp profile** refuses `clone(CLONE_NEWUSER)` unless the container was configured with `CAP_SYS_ADMIN` | Add the capability, or relax the syscall filter directly, and both forms are tested. Podman's default profile permits it and needs neither. |
| **AppArmor on Ubuntu/Debian Docker Engine**, where the `docker-default` profile denies `mount` | `--security-opt apparmor=unconfined` |
| **Ubuntu 24.04+** restricts unprivileged user namespaces outright | Host policy. The same restriction affects native runs; CI clears it with a `sysctl`. |

The exact flags are in
[`docs/simulation.md`](https://github.com/heymaikol/network-doctor/blob/main/docs/simulation.md#what-the-container-is-allowed-to-do),
where they are tested against the real image.

Note that `netdoc-sim capabilities` **cannot** predict the seccomp case: it reports
host knobs it can read cheaply, and a container's seccomp profile is not one of
them.

</details>
<details markdown="1">
<summary><a id="does-the-container-need---privileged" name="does-the-container-need---privileged">Does the container need <code>--privileged</code>?</a></summary>

**No**, and neither does anything else on the usual list. No `NET_ADMIN`, no host
network, no host PID namespace, no bind mounts, no Docker socket, no access to any
host path.

The simulator needs **no capability at all**: it creates a user namespace and
becomes root inside it, and on the host side the kernel gives it nothing. A test
proves this by taking every capability away and running a full simulation. The one
capability the docs hand out is there for Docker's *seccomp profile*, not for the
simulation, and the image runs as an unprivileged user so that the capability is
not what the work is done with.

`--cap-add NET_ADMIN` on its own does not even work, which is the clearest
statement of what the requirement actually is.

</details>
<details markdown="1">
<summary><a id="my-run-graded-the-wrong-netdoc" name="my-run-graded-the-wrong-netdoc">My run graded the wrong <code>netdoc</code></a></summary>

Check the resolution order, since the binary is picked once, in the launcher. Two
traps:

- `go run ./cmd/netdoc-sim` puts the binary in a build cache, so the
  "sibling `netdoc`" step finds nothing. **Build `netdoc-sim`, or pass `-netdoc`.**
- Build with `CGO_ENABLED=0`. A cgo build may resolve through the host's system
  resolver instead of the node's private `/etc/resolv.conf`, testing the host
  rather than the simulation.

Every result records the absolute path and the version string that binary printed,
so you can always check after the fact. Details:
[Which netdoc gets run](Simulator-Overview#which-netdoc-gets-run).

</details>
<details markdown="1">
<summary><a id="the-healthy-scenario-started-failing-and-i-did-not-touch-the-simulator" name="the-healthy-scenario-started-failing-and-i-did-not-touch-the-simulator">The <code>healthy</code> scenario started failing and I did not touch the simulator</a></summary>

You probably changed a fixed probe endpoint in `internal/diagnostic`. That failure
is **intentional**: `healthy` is the canary, and it fails with a `false_positive`
suggestion naming the stale probe.

The simulation has no internet, so scenarios claim `netdoc`'s compiled-in public
addresses as node aliases and serve its fixed probe names from simulator DNS. Update
the affected aliases, DNS records, and expectations, then rerun. Do not make the
control tolerant. See
[the healthy canary](Simulator-Overview#the-healthy-canary).

</details>
<details markdown="1">
<summary><a id="my-challenge-scored-no_result" name="my-challenge-scored-no_result">My challenge scored <code>no_result</code></a></summary>

The round was **void**, not lost. A challenge is scoreable only when the run
completed and cleaned up, `netdoc` produced a diagnosis, and the answer is
established *independently*.

The usual cause: the mutation did not actually take effect, so there is no
independent evidence and therefore no truth to grade against. A mutation that
failed cannot beat Network Doctor.

The other cause: you repaired the fault from inside the challenge shell. Truth is
collected *after* `netdoc` runs, so a repaired fault stops being observed.

</details>
<details markdown="1">
<summary><a id="netdoc-sim-challenge-exits-immediately-in-a-script" name="netdoc-sim-challenge-exits-immediately-in-a-script"><code>netdoc-sim challenge</code> exits immediately in a script</a></summary>

A challenge needs a terminal, because a person is being asked a question. A piped
stdin is consumed by the shell, so a run without a terminal and without a
submission scores a give-up.

For automation, pass `-answer <name>` or `-give-up`, which is what `-json`
requires anyway.

</details>
<details markdown="1">
<summary><a id="are-challenge-results-comparable-between-machines" name="are-challenge-results-comparable-between-machines">Are challenge results comparable between machines?</a></summary>

Yes, for the puzzle. A challenge id resolves with no state on disk and no network,
so **the same id is the same broken network on anyone's machine**, natively on
Linux or through the image on any host.

Two things are *not* reproducible from the id, and are marked as session data
rather than challenge data: your elapsed time, and which `netdoc` build answered
it.

</details>
<details markdown="1">
<summary><a id="why-is-my-daily-challenge-different-from-my-colleagues" name="why-is-my-daily-challenge-different-from-my-colleagues">Why is my daily challenge different from my colleague's?</a></summary>

It should not be, if you played on the same **UTC** date. The daily is keyed to
the UTC calendar date, not your local one, precisely so that two people whose
clocks disagree about what day it is still get the same challenge.

Check whether one of you crossed UTC midnight.

</details>

</details>

<details markdown="1">
<summary><h3><a id="project" name="project">The project</a></h3></summary>

<details markdown="1">
<summary><a id="is-there-a-windows-or-macos-simulator-planned" name="is-there-a-windows-or-macos-simulator-planned">Is there a Windows or macOS simulator planned?</a></summary>

No. The backend is Linux namespaces, and the container image is the supported
answer for other hosts. That is packaging around the one backend, not a second
one.

</details>
<details markdown="1">
<summary><a id="is-netdoc-sim-part-of-the-product" name="is-netdoc-sim-part-of-the-product">Is <code>netdoc-sim</code> part of the product?</a></summary>

It is a second **binary**, not a second product. `internal/simulation` is imported
by `cmd/netdoc-sim` alone; none of it links into `netdoc`. It ships in the Linux
packages so that Challenge Mode is playable without a Go toolchain.

</details>
<details markdown="1">
<summary><a id="will-you-add-more-fault-models--scenarios" name="will-you-add-more-fault-models--scenarios">Will you add more fault models / scenarios?</a></summary>

Only for a real bug, a diagnostic blind spot, a reproducible field condition, a
regression, or an identified missing network behaviour relevant to Network Doctor.
General simulator expansion is explicitly not a project goal; see
[maintenance scope](Simulator-Overview#maintenance-scope).

</details>
<details markdown="1">
<summary><a id="where-do-i-report-a-security-issue" name="where-do-i-report-a-security-issue">Where do I report a security issue?</a></summary>

Privately, through a GitHub Security Advisory or the contact in
[SECURITY.md](https://github.com/heymaikol/network-doctor/blob/main/SECURITY.md),
not a public issue.

</details>

</details>

## <a id="still-stuck" name="still-stuck">Still stuck?</a>

| What is stuck? | Go here |
|---|---|
| Your connection | [Pick your symptom](#wi-fi-is-connected-but-the-device-says-there-is-no-internet) again, or ask your internet provider with the result in hand |
| A connection at work or school | Your IT team |
| Network Doctor itself: it crashes, or shows something wrong | [Open an issue](Development-and-Contributing#before-opening-an-issue) with your version, your system, and the shortest steps that show it |

**Never attach a full report:** issues are public.

[Optional paid help](https://networkdoctor.dev/personal-network-diagnosis/) for home networks is paused: no new requests for now.

<details markdown="1">
<summary>Which part of a report may I share?</summary>

Make a partly redacted report with `--support`, read it yourself, and share only the smallest part you are allowed to make public. Raw output stays with you.

</details>

<details markdown="1">
<summary>I already shared something private on GitHub</summary>

Revoke or rotate exposed
credentials. Remove sensitive text and file links from the post and, if possible,
[delete revisions that expose them](https://docs.github.com/en/communities/moderating-comments-and-conversations/tracking-changes-in-a-comment#deleting-sensitive-information-from-a-comments-history).
Removing a link can leave the file accessible; see
[how to request attachment removal](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-anonymized-urls#removing-github-hosted-attachments).
You can’t recall copies others already saved.

</details>
