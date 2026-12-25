# How Network Doctor Works

**One failed check does not stop the others.**

<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/how-checks.svg" width="368" height="322" alt="Example: this computer passes. Internet, Wi-Fi and proxy are checked on their own and pass. Name lookup fails, so website, security and page are not checked."></picture>

*An example.* The name is not found, so the three checks after it have nothing to work with. All others still run.

<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-marks.svg" width="368" height="196" alt="✓ PASS: works. ! WARN: not a failure, worth a look. ✗ FAIL: does not work. ⊘ SKIP: not checked, so there is no result. – N/A: does not apply."></picture>

**What next?** [Understand your result](Understanding-Your-Diagnosis) · [Questions](Troubleshooting-and-FAQ)

## More

<details markdown="1">
<summary><h3><a id="what-it-contacts-and-what-it-does-not" name="what-it-contacts-and-what-it-does-not">What does it contact?</a></h3></summary>

**A normal run goes online,** also without a website name. [Every address, and what is sent](https://networkdoctor.dev/docs/reference/#how-it-diagnoses)

| You want | Add |
| --- | --- |
| No comparison with public DNS | `--public-dns=` |
| No built-in test service and no public DNS at all | `--no-reference-egress --public-dns=` |

If you name a website, it is still looked up with your system’s DNS and contacted.

These flags change what the **checks** send. Saving a support report changes only what is written to the file.

Every check has a time limit. To change it, see `--timeout` in `netdoc --help`.

</details>

<details markdown="1">
<summary><h3><a id="the-probe-graph" name="the-probe-graph">Which check waits for which?</a></h3></summary>

| Check | Waits for |
| --- | --- |
| Internet (TCP and QUIC), proxy, Wi-Fi, encrypted DNS, public DNS | The network interface only. Some do their own name lookup. |
| Connection to your website or server | Its address. A numeric address needs no lookup. |
| Large transfers (Path MTU), secure connection (TLS), greeting of the server | The connection |
| Page (HTTPS) | The secure connection |
| Page (HTTP) | The connection. For an HTTPS address, the extra check of port 80 waits for the address only, so a broken HTTPS port does not stop it. |

**The address decides which checks you see.** None given: only the general ones. Port `443` or `8443`: TLS, HTTPS, and plain HTTP. `80`: HTTP. `22`: the SSH greeting. `25` or `587`: the SMTP greeting.

[All checks and their limits](https://networkdoctor.dev/docs/reference/#how-it-diagnoses)

</details>

<details markdown="1">
<summary><h3><a id="why-each-branch-is-separate" name="why-each-branch-is-separate">Why are similar things checked separately?</a></h3></summary>

Because they break separately, and the repair is different.

| Two checks | What the difference tells you |
| --- | --- |
| Direct internet, and through the proxy | At work only the proxy may get out. Then you read “online via proxy”, not “offline”. |
| Your DNS, and a public DNS server | Different answers are a WARN, not proof that one is wrong. Work networks, VPNs and filters do this on purpose. To compare exactly, end the name with a dot: `example.com.` No usable public answer gives N/A. |
| DNS, and encrypted DNS | One can work without the other. The encrypted check never falls back to plain DNS, and it cannot tell you whether the network blocked it. |
| TCP, and QUIC | QUIC needs a complete HTTP/3 handshake with a checked certificate. If only QUIC fails, apps that fall back to TCP may still work. The check does not say what stopped it. |
| Connection, and large transfers | A path that loses large packets breaks SSH and mail as much as websites, so this check belongs to the connection, not to TLS. |

</details>

<details markdown="1">
<summary><h3><a id="five-states-and-why-warn-is-not-a-failure" name="five-states-and-why-warn-is-not-a-failure">Why is WARN not a failure?</a></h3></summary>

A slow answer, IPv6 missing while IPv4 works, or DNS servers that disagree are worth knowing. They are no outage, and a script should not wake anyone at 3 in the morning for them.

SKIP and N/A are not the same: **SKIP** could not be asked, because something before it failed. **N/A** has no question to ask, like the lookup of a numeric address.

</details>

<details markdown="1">
<summary><h3><a id="two-ideas-that-make-the-diagnosis-trustworthy" name="two-ideas-that-make-the-diagnosis-trustworthy">How far can I trust a result?</a></h3></summary>

**<a id="no-verdict-depends-on-icmp" name="no-verdict-depends-on-icmp">No result depends on ping.</a>** Many healthy servers ignore it, and an answer proves less than a TCP connection. The time you see is measured on the TCP connection. That needs no administrator rights. Ping is there as a tool, for you to interpret.

**<a id="network-vs-service-is-decided-by-evidence" name="network-vs-service-is-decided-by-evidence">Network or service? The checks decide.</a>**

| Result | Meaning |
| --- | --- |
| `network` | Something the connection needs failed, or could not be shown to work. |
| `service` | The failure belongs to the website, server or protocol you asked about. |

A test connection to another place shows that **one** way works. It does not show that every way works, or that the owner of the service is responsible. Look at the failed checks to decide what to test next.

</details>

<details markdown="1">
<summary><h3><a id="path-mtu-without-root" name="path-mtu-without-root">How are large transfers checked (Path MTU)?</a></h3></summary>

A connection can open and still get stuck when more data is sent. So the check sends up to 24 KiB and looks, where the system allows it, whether the other side confirmed any of it.

| What happened | Result |
| --- | --- |
| The other side confirmed some of the data. | **PASS** |
| Nothing was confirmed before the time limit. | **WARN**: the transfer got stuck in this check. |
| The other side ended the connection first. | **N/A**: not enough evidence. |
| Windows took the data, but cannot show confirmations. | **N/A**: taken is not delivered. |

- This check alone never makes a run fail. On Windows a stuck transfer can still warn.
- A server that stops reading can look the same.
- Together with a protocol that times out it supports a **probable** problem on the way. It does not give the exact MTU. The MTU of your interface is shown for context only.

[When this data is sent, also with Watch](https://networkdoctor.dev/docs/reference/#path-mtu-without-root)

</details>

<a id="where-next" name="where-next">Next:</a> [How it is built](Architecture)
