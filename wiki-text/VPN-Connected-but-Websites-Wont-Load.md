# VPN Connected but Websites Won't Load? Here's How to Find the Cause

**Keep the VPN on if you need it for work or privacy.** “Connected” does not mean that everything behind it works. <a id="3-check-for-three-common-vpn-specific-patterns" name="3-check-for-three-common-vpn-specific-patterns">What do you see?</a>

<div class="results" markdown="1">
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-work-names.svg" width="240" height="120" alt=""></picture><h2><a id="pattern-a-internal-names-fail-but-public-websites-work" name="pattern-a-internal-names-fail-but-public-websites-work">Work names fail, public sites work</a></h2></summary>

**Look at the DNS servers and search domains the VPN gives you.** Your IT team knows which ones are right.

Many organizations use *split DNS*: work names go to the company’s DNS servers, everything else to another one. A public DNS server can’t know a work name, so a different answer there is not a mistake.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-partial.svg" width="240" height="120" alt=""></picture><h2><a id="pattern-b-the-page-opens-partway-then-stalls" name="pattern-b-the-page-opens-partway-then-stalls">The page starts, then stops</a></h2></summary>

**Tell the administrator what stops, and when.** On a VPN you manage yourself, look at its MTU setting. Don’t guess a value.

A VPN makes every packet a little bigger. Small ones pass, large ones can get stuck when the network does not report the right size back (path MTU).

Network Doctor’s path MTU row can support this, next to TCP, TLS and HTTP. A warning there is no proof: the other side may close the connection, or your system may not show what arrived.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-one-device.svg" width="240" height="120" alt=""></picture><h2><a id="pattern-c-one-device-works-and-another-fails" name="pattern-c-one-device-works-and-another-fails">One device works, another fails</a></h2></summary>

**Test the same site on both** and compare DNS, proxy, firewall rules and routes.

You may use the other one over SSH, and Network Doctor is installed on both? Then check from there:

```sh
netdoc --no-reference-egress --public-dns= --via other-machine portal.example.com
```

A difference shows where to look next. It does not prove which device or network is at fault.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><h2>One site or app fails</h2></summary>

**Test exactly that one,** with the VPN on. A public site that works says nothing about a work service.

[How to test it](#1-test-the-exact-destination-thats-failing)

</details>

</div>

**Someone asks you to try it without the VPN?** Only do that if you may, and if you don’t need it for privacy.

## Find out more

**At work, test only what you are allowed to test.** A check changes nothing in your VPN, but it sends requests.

<details markdown="1">
<summary><h3><a id="1-test-the-exact-destination-thats-failing" name="1-test-the-exact-destination-thats-failing">Let Network Doctor check it</a></h3></summary>

[Install it](https://networkdoctor.dev/docs/installation/) (free, runs without administrator rights). With the VPN on, use the name that fails:

```sh
netdoc --no-reference-egress --public-dns= portal.example.com
```

It uses your DNS server and contacts that name, but no public test services. So it knows less about the internet in general.

**Test services are allowed?** Run both. A good general result does not prove that a work service is reachable:

```sh
netdoc portal.example.com
netdoc
```

**Not a website?** Add its port, for example `server.example.com:22`. The port decides which checks apply.

[How to read the result](Getting-Started)

</details>

<details markdown="1">
<summary><h3><a id="2-interpret-the-failing-layer" name="2-interpret-the-failing-layer">Which step failed first?</a></h3></summary>

| First to fail | What you know | Look at |
| --- | --- | --- |
| DNS | The name gave no usable address | The VPN’s DNS, split DNS, spelling, resolver rules |
| TCP | The name is found, the service does not connect | Routes, split tunneling, firewall, port, the service |
| TLS | It connects, the secure part fails | Certificate, name, interception, server settings |
| HTTP | The secure part works, the application reports an error | Sign-in, address, HTTP status |
| Path MTU warns, or large transfers stop | Packet size may play a part, not proven | Tunnel MTU and MSS, filtered ICMP messages |
| Nothing | No clear failure at that moment | Browser DNS, app settings, short breaks |

This is evidence, not proof of who is responsible. Ping can work while the site fails, and the other way around.

Select a row for its evidence. `D` shows more, `?` shows the keys.

</details>

<details markdown="1">
<summary><h3><a id="4-catch-an-intermittent-failure" name="4-catch-an-intermittent-failure">It comes and goes</a></h3></summary>

```sh
netdoc --no-reference-egress --public-dns= --watch portal.example.com
```

Watch for a limited time, and write down when the app failed. `q` stops it. A good run before or after does not prove that nothing failed.

</details>

<details markdown="1">
<summary><h3><a id="5-share-evidence-safely" name="5-share-evidence-safely">Give IT the evidence</a></h3></summary>

```sh
netdoc --no-reference-egress --public-dns= --support support.ndoc portal.example.com
```

The file stays on your computer. **Review it before you share it:** it can still show work names, addresses and network details.

Add:

- the name and port that fail
- whether it only fails with the VPN
- whether another device or network behaves differently
- about when it failed
- the checks that failed, with their evidence

</details>

<a id="bottom-line" name="bottom-line">**Still stuck?**</a> For a VPN from work or school, ask its IT team. [Understand your result](Understanding-Your-Diagnosis) · [How Network Doctor works](How-Network-Doctor-Works) · [Troubleshooting and FAQ](Troubleshooting-and-FAQ)

<details markdown="1">
<summary>Help with your own VPN at home</summary>

A [written assessment](https://networkdoctor.dev/personal-network-diagnosis/) covers a personal VPN on your own home network. Eligibility requests are paused. When they are open, that check is free, and the assessment is $25 USD once if you go ahead (first five cases). No remote access. Don’t send reports, logs, screenshots, passwords or identifying network details.

</details>
