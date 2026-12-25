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

**No.** Something is worth a look: a slow answer, one address family missing, DNS servers that disagree, more than one possible network interface, or a large transfer that nobody confirmed.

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

**Usually nothing to repair.** The test server did not finish a QUIC handshake. The UDP path, that server, or a short disturbance can be the reason. It does not prove that a firewall blocks QUIC.

Applications may fall back to TCP, so this alone does not mean that a website is down.

</details>
<details markdown="1">
<summary><a id="encrypted-dns-fails-but-dig-works-fine" name="encrypted-dns-fails-but-dig-works-fine">Encrypted DNS fails, but <code>dig</code> works</a></summary>

**Both can be right: they test different things.** `dig` asks your own DNS server. This check asks a fixed public one over DoH and DoT, and never falls back to port 53.

- `NOERROR` and `NXDOMAIN` pass: the exchange worked.
- `SERVFAIL` and `REFUSED` are a WARN: the server was reached, but did not complete the query. That is not a network block.

</details>
<details markdown="1">
<summary><a id="the-dns-rows-disagree-with-each-other" name="the-dns-rows-disagree-with-each-other">The DNS servers disagree</a></summary>

**On a VPN or at work this is usually right:** the network gives its own answers on purpose, or it filters. That is why it is a WARN and never a FAIL.

It matters only if you did not expect it.

</details>
<details markdown="1">
<summary><a id="the-path-mtu-row-warned-what-do-i-actually-do" name="the-path-mtu-row-warned-what-do-i-actually-do">Path MTU warns. What do I do?</a></summary>

Large packets got stuck on the way. **A tunnel (VPN, PPPoE) is a common reason,** but the row alone does not prove one. Ask whoever runs the VPN before you change an MTU. [How the check works](How-Network-Doctor-Works#path-mtu-without-root)

Windows cannot confirm that the packets arrived, so a good result reads `N/A` there.

</details>

</details>

<details markdown="1">
<summary><h3>Privacy, tools and scripts</h3></summary>

<details markdown="1">
<summary><a id="--public-dns-and-privacy" name="--public-dns-and-privacy">I may not ask a public DNS server</a></summary>

```sh
netdoc --no-reference-egress --public-dns= example.com
```

No fixed public server is asked. Your own DNS and the site you name still are.

`--public-dns=` alone leaves out only the comparison with public DNS. `--public-dns 192.0.2.53` compares with a server of your choice, given as an IP address. [What it contacts](How-Network-Doctor-Works#what-it-contacts-and-what-it-does-not)

</details>
<details markdown="1">
<summary><a id="can-i-clear-the-saved-target-history" name="can-i-clear-the-saved-target-history">How do I delete the saved addresses?</a></summary>

**Exit `netdoc`, then delete the file.** On Linux it is `~/.config/netdoc/history` by default; [here are all three paths](https://networkdoctor.dev/docs/reference/#usage-details).

`--no-history` neither reads nor writes the file for one run. It does not delete it.

</details>
<details markdown="1">
<summary><a id="a-tool-hotkey-does-nothing" name="a-tool-hotkey-does-nothing">A tool’s key does nothing</a></summary>

**The tool is not installed.** It is missing from the menu, and its key says so. Often it is `mtr` on macOS, `nmap` anywhere, or `traceroute` on a small Linux system.

The port scan (`n`) and a new LAN map (`v`) ask first, because they actively probe other computers. The LAN map needs no `nmap` and no root and looks at no more than the `/24` around your address.

</details>
<details markdown="1">
<summary><a id="--iface-did-not-change-what-a-drill-down-tool-did" name="--iface-did-not-change-what-a-drill-down-tool-did"><code>--iface</code> did not change what a tool does</a></summary>

**Not every tool can be tied to one interface**, and Network Doctor does not pretend.

| Tool | Why not |
|---|---|
| `dig`, `nslookup` | They ask the DNS server of your system, not the site |
| `nmap` | Its `-S` fakes a source address. It is not made for this |
| `ip route`, `ss`, `netstat`, `route print` | They open no connection |
| `ping`, `tracert` on Windows | Only possible for IPv6 |

[Every tool on every system](https://networkdoctor.dev/docs/reference/#drill-down-tools)

</details>
<details markdown="1">
<summary><a id="go-install-gave-me-a-command-called-network-doctor" name="go-install-gave-me-a-command-called-network-doctor"><code>go install</code> gave me a command called <code>network-doctor</code></a></summary>

A bare module install names the command `network-doctor` (`network-doctor.exe`
on Windows). Run that command as is, or use the [installation guide’s `cmd/netdoc`
command](https://networkdoctor.dev/docs/installation/#install-from-source) to
install it as `netdoc`.

</details>
<details markdown="1">
<summary><a id="ssh-login-s-will-not-accept-my-password-on-windows" name="ssh-login-s-will-not-accept-my-password-on-windows">SSH login</a> <a id="ssh-login-refuses-to-answer-a-prompt" name="ssh-login-refuses-to-answer-a-prompt">(<code>S</code>) does not work</a></summary>

`S` tests whether one login is accepted. It opens no shell. It asks for a password only after the server's host key is trusted, and it does not run on Windows or FreeBSD. [What it sends](https://networkdoctor.dev/docs/reference/#ssh-credential-verification)

</details>
<details markdown="1">
<summary><a id="should-i-run-netdoc-in-a-container" name="should-i-run-netdoc-in-a-container">Should I run <code>netdoc</code> in a container?</a></summary>

**No.** It would check the network of the container, not yours. The published container image is for `netdoc-sim`.

</details>
<details markdown="1">
<summary><a id="is-the-json-output-stable" name="is-the-json-output-stable">Is the JSON output stable?</a></summary>

**Yes.** Field names, the verdicts, the check ids and the status words (`PASS`, `WARN`, `FAIL`, `SKIP`, `N/A`, `INCOMPLETE`) stay. An empty optional field of a check is left out, not `null`.

`--json --watch` writes one document per line, with a `ts` field.

</details>
<details markdown="1">
<summary><a id="how-do-i-verify-a-downloaded-release" name="how-do-i-verify-a-downloaded-release">How do I verify a download?</a></summary>

[Follow these steps](https://networkdoctor.dev/docs/installation/#verify-your-download). Releases carry a signed attestation of the build, except v1.8.4 and older.

</details>

</details>

<details markdown="1">
<summary><h3><a id="netdoc-sim" name="netdoc-sim">Simulator and Challenge Mode</a></h3></summary>

<details markdown="1">
<summary><a id="there-is-no-netdoc-sim-on-my-macos--windows-install" name="there-is-no-netdoc-sim-on-my-macos--windows-install">There is no <code>netdoc-sim</code> on my macOS / Windows install</a></summary>

**That is right:** the simulator needs Linux namespaces. [Run the container image](Simulator-Overview#getting-it) instead. It holds the same program.

</details>
<details markdown="1">
<summary><a id="cannot-create-the-user-network-and-mount-namespaces-a-simulation-runs-in" name="cannot-create-the-user-network-and-mount-namespaces-a-simulation-runs-in"><code>cannot create the user, network and mount namespaces a simulation runs in</code></a></summary>

**Your system or the container refused a namespace.** The usual reasons:

| Reason | What helps |
|---|---|
| **Docker's default seccomp profile** | Add `CAP_SYS_ADMIN`, or relax the filter. Podman needs neither |
| **AppArmor with Docker on Ubuntu or Debian** | `--security-opt apparmor=unconfined` |
| **Ubuntu 24.04 or newer** restricts user namespaces, also without a container | A setting of the host |

[The exact, tested commands](https://github.com/heymaikol/network-doctor/blob/main/docs/simulation.md#what-the-container-is-allowed-to-do). `netdoc-sim capabilities` cannot see the seccomp profile of a container.

</details>
<details markdown="1">
<summary><a id="does-the-container-need---privileged" name="does-the-container-need---privileged">Does the container need <code>--privileged</code>?</a></summary>

**No.** Also no `NET_ADMIN`, host network, host process list, mounted folder or Docker socket.

The simulator needs no capability at all, and a test proves it: a full simulation runs with every one taken away. The one in the documented Docker command is only there for Docker's seccomp profile.

</details>
<details markdown="1">
<summary><a id="my-run-graded-the-wrong-netdoc" name="my-run-graded-the-wrong-netdoc">My run graded the wrong <code>netdoc</code></a></summary>

**Build `netdoc-sim`, or pass `-netdoc`.** The program is chosen once, at the start, and `go run ./cmd/netdoc-sim` finds no `netdoc` beside itself.

Every result records the path and version that ran. [Which `netdoc` gets run](Simulator-Overview#which-netdoc-gets-run)

</details>
<details markdown="1">
<summary><a id="the-healthy-scenario-started-failing-and-i-did-not-touch-the-simulator" name="the-healthy-scenario-started-failing-and-i-did-not-touch-the-simulator">The <code>healthy</code> scenario started failing and I did not touch the simulator</a></summary>

**You probably changed a fixed address or name of a check** in `internal/diagnostic`. `healthy` is there to notice that, and its suggestion names the check.

Update the address, the DNS records and the expectations in the scenarios, then run it again. Do not make `healthy` tolerant. [Why it exists](Simulator-Overview#the-healthy-canary)

</details>
<details markdown="1">
<summary><a id="my-challenge-scored-no_result" name="my-challenge-scored-no_result">My challenge scored <code>no_result</code></a></summary>

**The round does not count.** You did not lose. Without independent evidence of the fault, there is nothing to grade against.

- The fault did not take effect.
- Or you repaired it in the challenge shell. The evidence is collected after `netdoc` ran.

</details>
<details markdown="1">
<summary><a id="netdoc-sim-challenge-exits-immediately-in-a-script" name="netdoc-sim-challenge-exits-immediately-in-a-script"><code>netdoc-sim challenge</code> exits immediately in a script</a></summary>

**It needs a terminal, because it asks a person.** Without one, the run counts as giving up.

In a script, pass `-answer <name>` or `-give-up`. `-json` requires one of them anyway.

</details>
<details markdown="1">
<summary><a id="are-challenge-results-comparable-between-machines" name="are-challenge-results-comparable-between-machines">Are challenge results comparable between machines?</a></summary>

**Yes, for the puzzle:** the same id is the same broken network on every computer, also in the container.

Not in the id: your time, the date of a daily challenge, and which `netdoc` answered.

</details>
<details markdown="1">
<summary><a id="why-is-my-daily-challenge-different-from-my-colleagues" name="why-is-my-daily-challenge-different-from-my-colleagues">Why is my daily challenge different from my colleague's?</a></summary>

**One of you played after midnight UTC.** The daily challenge follows the UTC date, not your local one.

</details>

</details>

<details markdown="1">
<summary><h3><a id="project" name="project">The project</a></h3></summary>

<details markdown="1">
<summary><a id="is-there-a-windows-or-macos-simulator-planned" name="is-there-a-windows-or-macos-simulator-planned">Is there a Windows or macOS simulator planned?</a></summary>

**No.** It needs Linux namespaces. On other systems, use the container image.

</details>
<details markdown="1">
<summary><a id="is-netdoc-sim-part-of-the-product" name="is-netdoc-sim-part-of-the-product">Is <code>netdoc-sim</code> part of the product?</a></summary>

**It is a second program, not a second product.** Nothing of it is inside `netdoc`. The Linux packages contain it, so you can play Challenge Mode without Go.

</details>
<details markdown="1">
<summary><a id="will-you-add-more-fault-models--scenarios" name="will-you-add-more-fault-models--scenarios">Will you add more fault models / scenarios?</a></summary>

**Only with a reason:** a real bug, a blind spot, a condition seen in the field, a regression, or a missing network behavior that matters for Network Doctor. [The scope](Simulator-Overview#maintenance-scope)

</details>
<details markdown="1">
<summary><a id="where-do-i-report-a-security-issue" name="where-do-i-report-a-security-issue">Where do I report a security issue?</a></summary>

**In private**, never in a public issue: [SECURITY.md](https://github.com/heymaikol/network-doctor/blob/main/SECURITY.md) names the ways.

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
