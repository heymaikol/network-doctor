# Understanding Your Diagnosis

<a id="the-six-verdicts" name="the-six-verdicts"><strong>Which one looks like yours?</strong></a> Open it for the next step.

The pictures are examples. A ✓ means that this one check worked when it ran, not that everything behind it does.

<div class="results" markdown="1">

<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-ok.svg" width="368" height="150" alt="Example: the checks of this computer, the internet, the name lookup and the website all passed."></picture><h2><a id="ok-the-checks-that-ran-found-no-problem" name="ok-the-checks-that-ran-found-no-problem">No problem</a> <a id="ok--everything-passed" name="ok--everything-passed">found</a> <a id="ok-everything-passed" name="ok-everything-passed"><code>ok</code></a></h2></summary>

**Does it still fail?** Test the exact site or server the app uses, with its port. `example.com` is not `example.com:8443`.

- **It comes and goes?** Use [Watch Mode](Internet-Keeps-Disconnecting). A short break can still fall between two checks.
- **Everything passes, but the app fails?** Check its exact address, your sign-in and its settings. Network Doctor does not sign in for you.

This result covers only what this run checked, at that time.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-degraded.svg" width="368" height="150" alt="Example: three checks passed, the name lookup has a warning."></picture><h2><a id="degraded-it-works-but-something-is-impaired" name="degraded-it-works-but-something-is-impaired">It works, but something is off</a> <a id="degraded--it-works-but-something-is-impaired" name="degraded--it-works-but-something-is-impaired"><code>degraded</code></a></h2></summary>

**Read the summary and the rows it names.** Not only the rows with a warning matter.

**What does yours say?**

<details markdown="1">
<summary>Online via the proxy, direct connection blocked</summary>

<!-- netdoc-output -->
*"Online via the environment proxy: direct egress is blocked (proxy-only network)."*

Check whether the app uses the required proxy. This does not show that the proxy can reach the app’s destination.

</details>

<details markdown="1">
<summary>The proxy check failed</summary>

<!-- netdoc-output -->
*"…the configured environment proxy check failed, so apps that use the proxy will fail…"*

Check the app’s proxy settings, the proxy address and any bypass rules. Keep proxy settings that your network requires. The problem can be temporary or concern one destination only.

</details>

<details markdown="1">
<summary>QUIC over UDP/443 failed</summary>

<!-- netdoc-output -->
*"…the QUIC handshake over UDP/443 failed. Applications can fall back to TCP, which may feel slower."*

TCP/443 worked. Filtering, routing or the tested server are all possible reasons. Apps that can use TCP instead may still work.

</details>

<details markdown="1">
<summary>Encrypted DNS is unavailable</summary>

<!-- netdoc-output -->
*"The resolver may be unavailable, or the network may be blocking or interfering with DoH/DoT."*

Ordinary DNS worked. If only some apps have trouble, check whether they use an encrypted resolver of their own.

</details>

<details markdown="1">
<summary>System DNS and public DNS disagree</summary>

<!-- netdoc-output -->
*"…system DNS and public DNS disagree; split DNS or filtering may be intentional…"*

On a VPN or a work network this can be on purpose. Check which answer the app needs.

</details>

<details markdown="1">
<summary>Slow, or only IPv4 or IPv6 works</summary>

`internet_tcp` reports IPv4 and IPv6 separately. One working does not show that the other does. Compare with the one your app needs.

</details>

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-dns.svg" width="368" height="150" alt="Example: this computer and the internet passed, the name lookup failed, the website was not checked."></picture><h2><a id="dns-the-name-did-not-resolve" name="dns-the-name-did-not-resolve">The name was not found</a> <a id="dns--the-name-did-not-resolve" name="dns--the-name-did-not-resolve"><code>dns</code></a></h2></summary>

**First check the spelling.** Then compare the DNS rows:

| System DNS | Public DNS | Do this |
|---|---|---|
| ✗ fails | ✓ finds it | Check the system resolver, the VPN, and whether split DNS or filtering is intended. |
| ✗ no address | ✗ no address | Check the spelling, the DNS zone, and where the record should be visible. |
| ✗ fails | ✗ unreachable | Check the internet row before you change DNS. |

Press `d` to see what the resolver said (`dig` on Linux and macOS, `nslookup` on Windows).
[More about DNS](DNS-Server-Not-Responding)

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-network.svg" width="368" height="150" alt="Example: this computer passed, the internet check failed, the other two were not checked."></picture><h2><a id="network-the-run-could-not-establish-a-usable-path" name="network-the-run-could-not-establish-a-usable-path">No working</a> <a id="network--the-path-is-unavailable" name="network--the-path-is-unavailable">connection</a> <a id="network-the-path-is-unavailable" name="network-the-path-is-unavailable"><code>network</code></a></h2></summary>

**Look for the first row that fails.**

<details markdown="1">
<summary>Interface</summary>

The link may be down, or the tool could not read its state. Read the row before you treat it as a lost link.

</details>

<details markdown="1">
<summary>A sign-in page (captive portal)</summary>

<!-- netdoc-output -->
*"Behind a captive portal: traffic is intercepted until you sign in to the network."*

On a network you trust, sign in the usual way and run again. The tool may show an address from the answer. It never opens it by itself.

</details>

<details markdown="1">
<summary>Internet, on this side</summary>

<!-- netdoc-output -->
*"…neither it nor the general internet is reachable: local egress problem."*

Check the default route (`i` in the toolbox), the gateway and the Wi-Fi connection. Without a recorded local cause, the failed rows alone do not show where it breaks.

On Linux, `--json` can name the reason under `cause`: `no_default_route`, `gateway_unreachable`, `selected_path_failed` or `preferred_route_failed`.

</details>

<details markdown="1">
<summary>Only the proxy works</summary>

Compare the direct way that fails with the proxy that works. This does not show that the proxy reaches your app’s destination.

</details>

<details markdown="1">
<summary>TCP connects, then nothing more arrives</summary>

Much unconfirmed data and a stalled protocol suggest a path MTU problem. They do not prove it. Read [the Path MTU guidance](How-Network-Doctor-Works#path-mtu-without-root), and review the tunnel or VPN with whoever manages the network before you change settings.

</details>

Perhaps only the target did not answer. This result does not say whose fault it is.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-service.svg" width="368" height="150" alt="Example: this computer, the internet and the name lookup passed, the website check failed."></picture><h2><a id="service-a-target-or-protocol-failed" name="service-a-target-or-protocol-failed">One site</a> <a id="service--the-path-works-the-far-end-does-not" name="service--the-path-works-the-far-end-does-not">or service fails</a> <a id="service-the-path-works-the-far-end-does-not" name="service-the-path-works-the-far-end-does-not"><code>service</code></a></h2></summary>

**Find the row that failed.** Check the address, the port, and whether a VPN should cover it.

| Row | What happened | Possible causes |
|---|---|---|
| **TCP** | No connection to this address and port. | Closed port, firewall, or a VPN that does not cover it. |
| **TLS** | Connected, but no secure connection. | Certificate, wrong hostname, untrusted issuer, wrong clock, or a proxy in between. |
| **HTTPS** | Secure, but no usable answer. | The application, a reset, or something in between. |
| **HTTP** (on a TLS target) | The plain HTTP check got no usable answer. | If HTTPS passed, only plain HTTP may be unavailable. |
| **SSH / SMTP banner** | Connected, but the banner check failed. | Another service on this port, or it refuses before it speaks. |

A **warning** on a banner row is not a failure. Some services wait for the client to speak first:

<!-- netdoc-output -->
*"…accepts TCP but sent no service banner."*

This result does not say who owns the fault.

<details markdown="1">
<summary>TLS causes for scripts</summary>

`--json` gives a stable `cause`: `certificate_expired`, `certificate_not_yet_valid`, `hostname_mismatch`, `untrusted_issuer`, `tls_handshake_failure`, `tcp_unreachable`, `timeout`, `connection_closed`. The full list is under [JSON output](https://github.com/heymaikol/network-doctor/blob/main/README.md#json-output).

</details>

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-incomplete.svg" width="368" height="150" alt="Example: this computer and the internet passed, the other two have no result yet."></picture><h2><a id="incomplete-the-chain-did-not-finish" name="incomplete-the-chain-did-not-finish">Not finished</a> <a id="incomplete--the-chain-did-not-finish" name="incomplete--the-chain-did-not-finish"><code>incomplete</code></a></h2></summary>

**Let it finish.** If it was interrupted, run it again.

If it happens every time, report your Network Doctor version, your operating system and the steps. Share only the smallest reviewed excerpt you may disclose, not raw JSON or a full report.

</details>

</div>

## More

<details markdown="1">
<summary><h3><a id="worked-example-telling-the-two-important-cases-apart" name="worked-example-telling-the-two-important-cases-apart">The same symptom, two different results</a></h3></summary>

**Only this site fails**

<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-service.svg" width="368" height="150" alt="Example: this computer, the internet and the name lookup passed. The site failed."></picture>

```
✓ Interface            using wlan0 …
✓ Internet (TCP egress)
✓ DNS api.example.com  → 203.0.113.10
✗ TCP api.example.com:443
```

<!-- netdoc-output -->
*"…is unreachable though DNS and the general internet work: remote port closed, firewall, or VPN routing."*

Check the address, the port and the VPN. If it stays, review the failed TCP row for private details and send it to whoever runs the service.

**Nothing outside answers**

<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-no-way-out.svg" width="368" height="150" alt="Example: this computer and the name lookup passed. The internet and the site failed."></picture>

```
✓ Interface            using wlan0 …
✗ Internet (TCP egress)
✓ DNS api.example.com  → 203.0.113.10
✗ TCP api.example.com:443
```

<!-- netdoc-output -->
*"…resolves but neither it nor the general internet is reachable: local egress problem."*

Start with the interface, the route and the gateway. These rows do not show whether the service, the local network or the provider caused it. The internet check does not depend on the name lookup.

</details>

<details markdown="1">
<summary><h3><a id="inspect-the-evidence" name="inspect-the-evidence">See the</a> <a id="getting-proof" name="getting-proof">evidence</a></h3></summary>

| Key | Opens |
|---|---|
| `t` | `traceroute` |
| `c` | `curl`, or a matching handshake for SSH and SMTP |
| `m` | `mtr` or `pathping` |
| `i` | the route table |
| `s` | sockets |
| `tab` | the next running tool |

These are separate observations. They can narrow a problem, but they do not prove its cause.

`y` copies and `w` saves the report with the tool output. Both may contain internal names, addresses or usernames. A `--support` file is partly redacted, not anonymous. Review it before you post it, and share only the smallest excerpt you may disclose.

</details>

<details markdown="1">
<summary><h3>What a result can and cannot say</h3></summary>

- The **verdict** is one word: `ok`, `degraded`, `dns`, `network`, `service` or `incomplete`. It says what to check next, not who is at fault.
- In `--json` it is the field `verdict`, apart from the `summary` for people. The app shows a sentence, not the word.
- A passed internet check means that the tested reference server was reachable. It does not mean that your target is. If the target does not answer, compare IPv4, IPv6 and the other rows first.

</details>

<a id="where-next" name="where-next"><strong>Next:</strong></a> [practise on faults with known answers](Challenge-Mode) · [rows that behave in surprising ways](Troubleshooting-and-FAQ) · [how the rows are arranged](How-Network-Doctor-Works)
