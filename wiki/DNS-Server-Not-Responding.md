# DNS Server Not Responding? Find Out What Actually Failed

<a id="1-check-the-scope-before-changing-dns-settings" name="1-check-the-scope-before-changing-dns-settings">**Open a site that normally works, then try a second device on the same Wi-Fi.**</a> What do you see?

<div class="results" markdown="1">
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><h2>Only this site fails</h2></summary>

**Check the spelling.** Then try the same address in another browser, if you may.

- **It fails in every browser?** [Check the connection to that site](Ping-Works-but-Websites-Wont-Load). DNS may be fine.
- **It fails in one browser only?** Look at that browser’s secure DNS, proxy and extensions.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-one-device.svg" width="240" height="120" alt=""></picture><h2><a id="only-one-device-fails" name="only-one-device-fails">Only one device fails</a></h2></summary>

**Turn mobile data off** on the phone for this test. [How to do that](WiFi-Connected-but-No-Internet#1-check-whether-the-problem-is-one-device-or-the-whole-network)

On the device that fails, check one after the other:

1. Is it on the right network?
2. Does a VPN or a filter program change DNS? Keep the ones you are required to use.
3. Did it get the intended DNS servers? Compare it with the device that works. [See them](#4-inspect-your-dns-configuration-without-changing-it)

Change one setting at a time. Otherwise you can’t tell which change helped.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-all-devices.svg" width="240" height="120" alt=""></picture><h2><a id="every-device-on-your-home-network-fails" name="every-device-on-your-home-network-fails">Every device fails</a></h2></summary>

**Does the network want a sign-in?** Use the sign-in page you know belongs to it.

- **At home:** check whether the router is connected to the internet and can reach its DNS service. A restart can help later, but it disconnects everyone.
- **At work or school:** ask the administrator. Don’t reset shared equipment.

[Wi-Fi connected, but no internet?](WiFi-Connected-but-No-Internet)

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-work-names.svg" width="240" height="120" alt=""></picture><h2><a id="private-or-work-hostnames-fail-but-public-sites-work" name="private-or-work-hostnames-fail-but-public-sites-work">Only work or private names fail</a></h2></summary>

**Is the VPN connected?** Then check the DNS servers and search domains your organization provides.

Don’t replace them with a public DNS server. Public servers can’t answer private names, so this can make it worse.

[VPN connected, but websites won’t load?](VPN-Connected-but-Websites-Wont-Load)

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-name-found.svg" width="240" height="120" alt=""></picture><h2><a id="dns-resolves-but-the-browser-still-cannot-load-the-page" name="dns-resolves-but-the-browser-still-cannot-load-the-page">The name is found, but the page doesn’t load</a></h2></summary>

**DNS did its job.** Leave the DNS settings alone.

- **One site:** [check the connection to that site](Ping-Works-but-Websites-Wont-Load). You don’t need to run ping first.
- **Several sites:** [Wi-Fi connected, but no internet?](WiFi-Connected-but-No-Internet)

What can fail after DNS: the port, the secure connection (TLS), the web server, a proxy, a redirect, or another server the page needs.

</details>

</div>

“DNS server not responding” is a symptom. It does not say what failed.

## Find out more

<details markdown="1">
<summary><h3><a id="3-use-network-doctor-to-separate-dns-from-internet-access" name="3-use-network-doctor-to-separate-dns-from-internet-access">Let Network Doctor check it</a></h3></summary>

**At work or school?** Ask first, and test only names you may test. It can contact the site, your DNS server, a public DNS resolver and built-in test services. [What it contacts](How-Network-Doctor-Works#what-it-contacts-and-what-it-does-not)

[Install it](https://networkdoctor.dev/docs/installation/) (free, no administrator rights), then use your site in place of `example.com`:

```sh
netdoc example.com
```

| You see | It means | Ask next |
| --- | --- | --- |
| Interface or internet fails | DNS may only fail because the connection does | Is the device connected, and may it reach the internet? |
| System DNS ✗, public DNS ✓ | The resolver you use may fail or filter | Is it the intended router, VPN or local DNS? |
| Both DNS checks fail or can’t run | Not clear yet | Does the internet check pass? Is public DNS allowed here? |
| No usable address | The name gave no address in this test | Is it correct, published, or private? |
| DNS ✓, TCP or TLS ✗ | The name was found, a later step failed | Is the service running, reachable, and its certificate valid? |
| Ordinary DNS ✓, encrypted DNS ✗ | The two ways behave differently | Does the browser use a secure DNS service of its own? |

<details markdown="1">
<summary>Public DNS not allowed?</summary>

```sh
netdoc --public-dns "" example.com
```

This leaves out only the comparison with public DNS. Other checks can still contact test services.

If public DNS fails, that does not prove that your own resolver is broken. Some organizations block it, and work names may have other answers on purpose. A disagreement is a warning, not a failure.

</details>

[What each result means](Understanding-Your-Diagnosis#dns-the-name-did-not-resolve)

</details>

<details markdown="1">
<summary><h3><a id="2-ask-the-configured-resolver-what-happened" name="2-ask-the-configured-resolver-what-happened">Ask your DNS server yourself</a></h3></summary>

Use the name that fails, without `https://` or a path:

```sh
nslookup example.com
```

| Answer | It means | It does not prove |
| --- | --- | --- |
| One or more addresses | This resolver answered | That the site works |
| Nonexistent domain, `NXDOMAIN` | It says there is no such name | That every resolver agrees, above all for private names |
| `SERVFAIL` or another server error | It answered, but could not finish the lookup | That the internet or the site is down |
| Timeout, no response | No answer in time | Which device, link, rule or resolver caused it |

Windows and macOS have the command, many Linux systems too. If it is missing, don’t install tools during an outage. Browsers, VPNs, filters and encrypted DNS can take another way and get another answer.

</details>

<details markdown="1">
<summary><h3><a id="4-inspect-your-dns-configuration-without-changing-it" name="4-inspect-your-dns-configuration-without-changing-it">See your DNS settings, change nothing</a></h3></summary>

**Windows**, PowerShell or Command Prompt. Look for the active adapter:

```powershell
ipconfig /all
```

**macOS**, Terminal. Several resolvers are normal with a VPN:

```sh
scutil --dns
```

**Linux** with systemd-resolved:

```sh
resolvectl status
```

Without `resolvectl`, look in your distribution’s network settings. `/etc/resolv.conf` may not show everything.

A VPN or a work network may use other servers than your home router. Don’t post private DNS addresses or internal names in public.

</details>

<details markdown="1">
<summary><h3><a id="6-if-the-error-comes-and-goes" name="6-if-the-error-comes-and-goes">It comes and goes</a></h3></summary>

Let it watch, and note when the browser shows the error:

```sh
netdoc --watch example.com
```

Stop it when you have seen enough. It repeats its checks, so follow the rules of the network. [Internet keeps disconnecting?](Internet-Keeps-Disconnecting)

A technician you trust wants a report? This writes one on your computer and uploads nothing:

```sh
netdoc --support support.ndoc example.com
```

Review it first. Names and addresses can describe private parts of your network. Personal Network Diagnosis does not accept reports.

</details>

<details markdown="1">
<summary><h3>Should I clear the DNS cache?</h3></summary>

Only after a wrong record or setting was corrected and an old answer is still stored. It does not repair a resolver that can’t be reached or an outage.

</details>

<details markdown="1">
<summary><h3><a id="read-the-homepage-demo" name="read-the-homepage-demo">The video on the front page</a></h3></summary>

It runs `netdoc printer.invalid` on Linux. The name is wrong on purpose. The internet check passes, the name is not found, and the checks after it are skipped. This alone can’t tell whether the name is missing or the resolver has a problem.

For a real name: check the spelling and try a site that normally works. On the screen, `d` looks up the name with `dig`, `R` tests again and `w` saves a report on your computer. It also shows `cat /etc/resolv.conf`, which prints the Linux resolver. Review a report before you share it.

[Download the video (MP4)](https://networkdoctor.dev/assets/hero.mp4)

</details>

<a id="5-choose-a-safe-next-step-from-the-evidence" name="5-choose-a-safe-next-step-from-the-evidence">**Still stuck?**</a> <a id="bottom-line" name="bottom-line">Change only</a> the setting that your results point to. For a home network there is [optional written help](https://networkdoctor.dev/personal-network-diagnosis/), without report upload or remote access.
