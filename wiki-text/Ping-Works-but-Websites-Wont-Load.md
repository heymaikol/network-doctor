# Ping Works but Websites Won't Load?

<a id="1-start-with-the-exact-failing-website" name="1-start-with-the-exact-failing-website">**Ping only shows that something answered a ping.**</a> Open the site that fails. What does the browser say?

<div class="results" markdown="1">
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-no-address.svg" width="240" height="120" alt=""></picture><h2>It can’t find the site</h2></summary>

**Check the spelling.** Then see whether other sites open.

The name was not turned into an address. That can be a typing mistake, the DNS settings, a work name that only works with the VPN, or a short DNS failure.

[DNS server not responding?](DNS-Server-Not-Responding)

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-timeout.svg" width="240" height="120" alt=""></picture><h2>It took too long, or refused to connect</h2></summary>

**Try it on a second device, then another site.**

- **Only this site fails everywhere?** The service may be down. Wait, or ask whoever runs it.
- **It works on the other device?** Compare the VPN, proxy and firewall settings. Don’t switch required protection off.

No connection to the website was made. The port, the route, a filter or the service itself can be the reason. A timeout alone does not prove that a firewall blocked it.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-not-private.svg" width="240" height="120" alt=""></picture><h2>It warns that the connection is not private</h2></summary>

**Stop there. Don’t enter a password.** Check the address and this device’s date and time.

The server accepted a connection, but the secure part (TLS) failed. The certificate can be wrong or expired, belong to another name, or something in between can replace it.

At work, show the warning to your IT team.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-number.svg" width="240" height="120" alt=""></picture><h2>It shows a number like 403, 404 or 503</h2></summary>

**Something that speaks HTTP answered.** That can be the site, or something in front of it.

- **403:** the request was refused. Check that you are signed in.
- **404:** nothing was found at this address. Check it for typing mistakes.
- **503:** the service is not ready. Try again later.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-partial.svg" width="240" height="120" alt=""></picture><h2>Only part of the page loads</h2></summary>

**Try another browser, or switch extensions off for a moment.**

The page may need a second server that fails. For technical readers: the Network panel in the browser’s developer tools shows which one.

It only happens with a VPN? [The page starts, then stops](VPN-Connected-but-Websites-Wont-Load#pattern-b-the-page-opens-partway-then-stalls)

</details>

</div>

It works again already? [Catch the next drop](Internet-Keeps-Disconnecting#1-work-out-what-actually-disconnects). A good check afterwards does not explain the failure.

## Find out more

**At work or school?** Ask before you run a check, and test only what you may test. It can contact the site, your DNS server, public test services and a public DNS resolver. [What it contacts](How-Network-Doctor-Works#what-it-contacts-and-what-it-does-not)

<details markdown="1">
<summary><h3>Let Network Doctor check it</h3></summary>

[Install it](https://networkdoctor.dev/docs/installation/) (free, runs without administrator rights), then use the site that fails:

```sh
netdoc example.com
```

A port of its own? `netdoc https://example.com:8443`

<details markdown="1">
<summary>At work, or on a restricted network</summary>

Follow the rules and test only what you may test:

```sh
netdoc --no-reference-egress --public-dns= example.com
```

This leaves out the test services and public DNS. It still uses your DNS server and contacts the site. Fewer checks give less evidence. Keep both flags on every later command.

</details>

[All targets and flags](https://networkdoctor.dev/docs/reference/#usage-details)

</details>

<details markdown="1">
<summary><h3><a id="2-find-the-first-layer-without-a-successful-result" name="2-find-the-first-layer-without-a-successful-result">Which step failed first?</a></h3></summary>

Select the first row that is not a **PASS** to see its evidence.

| First to fail | What you know | What it can be |
| --- | --- | --- |
| DNS | The name gave no usable address | Wrong name, resolver settings, split DNS, a short failure |
| TCP | There is an address, but no connection | Route or rules, filtered port, nothing listening, outage |
| TLS | The port answered, the secure part failed | Certificate, wrong name, interception, TLS settings |
| HTTP | The secure part works, the web exchange failed | The service, an early close, something in between |
| Nothing, but there is a 403, 404 or 503 | Something that speaks HTTP answered | Permission, address, the service behind it |
| Nothing, and the browser still fails | The checks worked at that moment | Browser settings, extensions, redirects, other servers, proxy |

A warning is not a failure. **N/A** means that a check does not apply or could not tell.

</details>

<details markdown="1">
<summary><h3><a id="3-understand-why-ping-can-disagree" name="3-understand-why-ping-can-disagree">Why can ping and the website disagree?</a></h3></summary>

Ping uses ICMP. A website uses DNS, TCP, TLS and HTTP, and sometimes HTTP/3 over QUIC. A network can treat them differently, and one name can have several addresses.

| Ping | Website | What that can mean |
| --- | --- | --- |
| answers | no connection (TCP) | The computer answers, the website’s port does not. Or ping reached another address. |
| answers | TLS fails | The way works, the secure part does not. Look at the certificate first. |
| no answer | works | The site simply does not answer pings. |

These are examples, not results from your computer. Network Doctor’s [results do not depend on ping](How-Network-Doctor-Works).

</details>

<details markdown="1">
<summary><h3><a id="4-compare-independent-tools-without-assuming-they-test-the-same-thing" name="4-compare-independent-tools-without-assuming-they-test-the-same-thing">Check it with other tools</a></h3></summary>

**The name:** `nslookup example.com`, or `dig example.com` where you have it. It shows what that DNS server answered, not that the address accepts connections.

**The website:**

```sh
curl --verbose --max-time 15 https://example.com/
```

It tells a failed connection, a certificate error and a web answer apart. Review the output before you share it: headers and addresses can be private.

**`curl` works, the browser doesn’t?** Compare the exact address, redirects, proxy, certificates and extensions. Don’t reset the whole network.

Network Doctor is not a browser. Its direct checks go around a configured proxy, and it checks the proxy separately. A good result can’t prove that a whole visit or a sign-in works.

</details>

<details markdown="1">
<summary><h3><a id="5-catch-failures-that-come-and-go" name="5-catch-failures-that-come-and-go">It comes and goes</a></h3></summary>

Watch the same site for a while. `q` stops it:

```sh
netdoc --watch example.com
```

Write down when the browser failed and compare the times. A good check before or after does not disprove the failure.

A report for someone who helps you:

```sh
netdoc --support support.ndoc example.com
```

It stays on your computer. Review it before you share it: names and addresses can be private. On a restricted network, put `--no-reference-egress --public-dns=` before the site in both commands.

</details>

<a id="bottom-line" name="bottom-line">**Still stuck?**</a> [Understand your result](Understanding-Your-Diagnosis) · [Getting Started](Getting-Started) · [VPN connected, but websites won’t load?](VPN-Connected-but-Websites-Wont-Load)
