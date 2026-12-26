# Internet Keeps Disconnecting? Diagnose Intermittent Network Problems

<a id="1-work-out-what-actually-disconnects" name="1-work-out-what-actually-disconnects">**Next time it drops, look at three things:**</a> the Wi-Fi sign, a second site, and a second device on the same Wi-Fi. 

**Phone?** [Turn mobile data off](WiFi-Connected-but-No-Internet#test-a-phone) for the test. It can hide the outage.

**<a id="5-pick-a-safe-next-step-for-the-pattern-you-observed" name="5-pick-a-safe-next-step-for-the-pattern-you-observed">What do you see?</a>**

<div class="results" markdown="1">
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-one-device.svg" width="240" height="120" alt=""></picture><h2><a id="only-one-device-drops" name="only-one-device-drops">Only one device drops</a></h2></summary>

**Look at its Wi-Fi sign when it drops.**

- **The sign goes away:** the device loses its Wi-Fi or cable connection. Compare the signal and the settings with a device that stays on. Does it happen when you walk around? It may be changing to another access point.
- **The sign stays, but nothing loads:** it is still on Wi-Fi. [Wi-Fi connected, but no internet?](WiFi-Connected-but-No-Internet)

Power saving or a driver can play a part. First find out what drops, then change one setting at a time.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-all-devices.svg" width="240" height="120" alt=""></picture><h2><a id="several-devices-drop-together" name="several-devices-drop-together">Several devices drop together</a></h2></summary>

**Look at the router’s status lights** and, over another connection, at your provider’s outage page.

The router, the modem, DNS or the line can all be the reason. It is not automatically the provider.

A restart disconnects everyone and can erase useful evidence. At work or school, ask the administrator first.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><h2><a id="only-one-service-or-website-drops" name="only-one-service-or-website-drops">Only one app or site drops</a></h2></summary>

**Watch exactly that one,** not a site that always works. [How to watch it](#3-use-watch-mode-to-record-failures-and-recoveries)

The service may be down for a moment, or only the way to it, while the rest of the internet works.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-vpn.svg" width="240" height="120" alt=""></picture><h2><a id="the-problem-appears-only-with-a-vpn" name="the-problem-appears-only-with-a-vpn">Only with the VPN</a></h2></summary>

**May you switch it off?** Then compare the same site with and without it.

A VPN can change the route, DNS, the proxy and the packet size (path MTU). Keep private DNS settings and required protection. Don’t remove them to make a test pass.

[VPN connected, but websites won’t load?](VPN-Connected-but-Websites-Wont-Load)

</details>

</div>

Write down the time, how long it lasted, and what stopped. It drops at similar times? That is useful, but does not say which device is responsible.

## Catch it

**At work or school?** Ask before you run a check, and test only what you may test. It can contact the site, your DNS server, public test services and a public DNS resolver. [What it contacts](How-Network-Doctor-Works#what-it-contacts-and-what-it-does-not)

<details markdown="1">
<summary><h3><a id="3-use-watch-mode-to-record-failures-and-recoveries" name="3-use-watch-mode-to-record-failures-and-recoveries">Let Network Doctor watch</a></h3></summary>

| 10:00 | 10:01 | 10:02 |
| --- | --- | --- |
| ✓ DNS works | ✗ DNS fails | ✓ DNS works again |

An example, not a recording. Between the checks, nobody looked.

[Watch the Watch Mode demonstration (37 seconds)](https://youtu.be/t8G7p20Nuxc)

A simulated device loses its connection and gets it back, while the internet keeps working.

[Install it](https://networkdoctor.dev/docs/installation/) (free, runs without administrator rights), then use the site that drops in place of `example.com`:

```sh
netdoc --watch example.com
```

| Key | Does |
| --- | --- |
| `i` | shows what it caught. Left and right choose one, `w` saves it on your computer |
| `p` | pauses and goes on |
| `q` | stops |

Save what you need while it is there: the list of incidents is limited.

<details markdown="1">
<summary>What it can miss</summary>

It starts again five seconds after each run, and a run takes time. A short break between two runs stays unseen, so a quiet period does not prove that everything worked. Paused time is not observed.

Some good results are reused for up to a minute and show when they were measured. A full run happens at least once a minute and after certain changes. A recovery is only recorded when a later run confirms it, so not if you stop first.

Fewer checks:

```sh
netdoc --watch --watch-interval 30s example.com
```

[Everything about Watch Mode](https://networkdoctor.dev/docs/reference/)

</details>

</details>

<details markdown="1">
<summary><h3><a id="2-check-the-affected-destination-not-only-a-working-site" name="2-check-the-affected-destination-not-only-a-working-site">Check it once, while it happens</a></h3></summary>

A search page that loads does not prove that a work VPN, a game server or a meeting works. Use the name that fails:

```sh
netdoc example.com
```

A single run can miss a short break. A good result only says that the checks worked at that moment.

</details>

<details markdown="1">
<summary><h3><a id="4-interpret-the-first-change-not-just-the-final-verdict" name="4-interpret-the-first-change-not-just-the-final-verdict">What changed first?</a></h3></summary>

| First to fail | It suggests | Look at |
| --- | --- | --- |
| Interface | This device lost its link | Wi-Fi, adapter, access point, cable or port |
| Internet, with the interface up | The local link works, outside does not answer | Route, gateway, line, firewall or network rules |
| System DNS, with the internet up | Names are not found | Resolver, VPN DNS, a filter, a timeout |
| TCP, with DNS up | The name is found, the service does not connect | Port, route to it, the service, a filter |
| TLS or HTTPS, with TCP up | A later step does not finish | Certificate, proxy, web server, the application |
| Direct access, with the proxy up | This network may require the proxy | The app’s proxy settings and the network rules |
| Only IPv4 or only IPv6 | The two can take different ways | Which one the app uses |

This is evidence, not proof against a router, a provider or a firewall. DNS can time out *because* the internet is gone. A warning is not a failure. A skipped check was stopped by an earlier one.

**Example:** in the DNS lab, system DNS failed while the internet check passed. The check of the site was skipped, because its name was not found. So start with the resolver. The result does not say who caused it.

[DNS server not responding?](DNS-Server-Not-Responding) · [Ping works, but websites won’t load?](Ping-Works-but-Websites-Wont-Load)

</details>

<details markdown="1">
<summary><h3><a id="6-keep-evidence-that-another-person-can-review" name="6-keep-evidence-that-another-person-can-review">Give someone the evidence</a></h3></summary>

Note the time, the site, the error message and which checks changed.

- **An incident** saved with `w` contains everything. Keep that file to yourself.
- **A report to share:** stop Watch Mode and run this once. It is partly redacted, stays on your computer, and can’t bring back a break it missed. It does not work together with `--watch`.

  ```sh
  netdoc --support support.ndoc example.com
  ```

Review it before you share it. Names, addresses and settings can reveal private details.

</details>

<a id="bottom-line" name="bottom-line">**Still dropping?**</a> [Understand your result](Understanding-Your-Diagnosis) · [Getting Started](Getting-Started) · for a home network, [paid written help](https://networkdoctor.dev/personal-network-diagnosis/) (paused for now)
