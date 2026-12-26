# Wi-Fi Connected but No Internet? Find Where the Connection Fails

<a id="1-check-whether-the-problem-is-one-device-or-the-whole-network" name="1-check-whether-the-problem-is-one-device-or-the-whole-network">**Try a second site, then a second device on the same Wi-Fi.**</a>

- **Phone?** [Turn mobile data off](#test-a-phone) for the test. It can hide the outage.
- **Guest Wi-Fi?** Sign in first, only on the network’s real sign-in page.

**What do you see?**

<div class="results" markdown="1">
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-all-devices.svg" width="240" height="120" alt=""></picture><h2><a id="if-every-device-on-the-wi-fi-fails" name="if-every-device-on-the-wi-fi-fails">Every device fails</a></h2></summary>

**On guest Wi-Fi?** Look for the network’s real sign-in page first. At a hotel or airport, ask the staff which one it is.

**At home:**

1. Over another connection, check your provider’s outage page.
2. Is it your router, and can everyone be offline for a moment? **Restart it.** Unplug the power, wait about 30 seconds, plug it in, and wait for the usual lights.
3. Try the same sites again.

**Don’t press Reset.** That can erase the Wi-Fi name, the password and other settings. Not sure which box or cable? Follow your provider’s instructions.

**At work or school:** ask the administrator. Several devices failing together does not prove that the provider is at fault.

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-one-device.svg" width="240" height="120" alt=""></picture><h2><a id="if-only-one-device-fails" name="if-only-one-device-fails">Only one device fails</a></h2></summary>

**Compare its Wi-Fi, VPN and proxy settings** with the device that works. Keep required protection on, and change one setting at a time.

Another Wi-Fi you trust nearby? Try the same sites there:

- **It works there:** look at how this device connects at home.
- **It fails there too:** look at the device or the app.

Neither proves the cause. You see a DNS error? [DNS server not responding?](DNS-Server-Not-Responding)

<details markdown="1">
<summary>See how a name is looked up</summary>

Where you are allowed to, `nslookup example.com` shows what your DNS server answers. An address does not prove that the site accepts connections. Work names can have other answers than public DNS on purpose.

</details>

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><h2><a id="if-some-sites-work-and-others-do-not" name="if-some-sites-work-and-others-do-not">Only some sites fail</a></h2></summary>

**Test the site that fails,** not one that works.

- [Ping works, but websites won’t load?](Ping-Works-but-Websites-Wont-Load)
- [VPN connected, but websites won’t load?](VPN-Connected-but-Websites-Wont-Load)

</details>
<details class="result" markdown="1">
<summary><picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-name-found.svg" width="240" height="120" alt=""></picture><h2><a id="if-network-doctor-passes-but-the-browser-still-fails" name="if-network-doctor-passes-but-the-browser-still-fails">Network Doctor finds nothing, the browser fails</a></h2></summary>

**Try the exact address in another browser.** Then compare the proxy settings, the extensions and where the page redirects.

A good result does not repeat a whole visit, and does not prove that a sign-in works.

</details>

</div>

<details markdown="1">
<summary><a id="test-a-phone" name="test-a-phone">How do I test a phone on the same Wi-Fi?</a></summary>

Check that both devices show the same network name. Then keep Wi-Fi on and turn mobile data off: **Settings > Cellular > Cellular Data** on iPhone, or search the settings for **Mobile data** on Android. If it was on before, turn it on again afterwards.

You need mobile data now? Use another device. No second device? A second site still helps, but can’t tell you how many devices are affected.

</details>

## Find out more

**At work or school?** Ask before you run a check, and test only what you may test. It can contact the site, your DNS server, public test services and a public DNS resolver. [What it contacts](How-Network-Doctor-Works#what-it-contacts-and-what-it-does-not)

<details markdown="1">
<summary><h3><a id="2-run-a-general-connection-diagnosis" name="2-run-a-general-connection-diagnosis">Let Network Doctor check it</a></h3></summary>

[Install it](https://networkdoctor.dev/docs/installation/) (free, runs without administrator rights). This device is offline? Download the file with another one and copy it over.

```sh
netdoc
```

**Windows ZIP:** open PowerShell in the extracted folder and write `.\netdoc.exe`. **A single file:** `./FILENAME`. [It doesn’t start?](https://networkdoctor.dev/docs/installation/#check-your-installation)

Only one site fails? Run `netdoc example.com` with its name. That can contact the site and your DNS server.

It does not check your Wi-Fi password, the signal or the router itself.

<details markdown="1">
<summary>Only local checks allowed?</summary>

```sh
netdoc --no-reference-egress --public-dns=
```

This leaves out the test services and public DNS. It checks the local connection and can’t tell whether the internet is reachable. If you add a site name, it can still contact that site and your DNS server.

</details>

</details>

<details markdown="1">
<summary><h3><a id="3-read-the-first-failed-layer-not-just-the-overall-label" name="3-read-the-first-failed-layer-not-just-the-overall-label">Read the result</a></h3></summary>

Select the first **FAIL**:

| First failure | Do this |
| --- | --- |
| Interface | Check Wi-Fi and airplane mode on this device. |
| Internet | Compare another device, the router and the provider’s status. |
| DNS | Check the spelling. [DNS server not responding?](DNS-Server-Not-Responding) |

A warning is not a failure. A skipped check could not run. [What each result means](Understanding-Your-Diagnosis)

<details markdown="1">
<summary>Every pattern, for technical readers</summary>

| The checks show | It suggests | Look at |
| --- | --- | --- |
| No usable interface | It saw no active interface it could use | Adapter, airplane mode, connection, local settings |
| Interface up, direct internet fails | Being on the Wi-Fi did not reach the tested public servers | Default route, gateway, line, firewall or rules |
| Internet works, DNS for the site fails | The name was not found | Resolver, sign-in page, split DNS, spelling |
| DNS works, TCP to the site fails | An address was found, but no connection | Port, route, service, filter, way back |
| TCP works, TLS fails | The secure connection did not finish | Certificate, name, interception, server settings |
| HTTPS works, the browser fails | The checks worked at that moment | Proxy, extensions, redirects, another server, the app |
| The proxy works, direct access does not | This network may require its proxy | The approved proxy settings and the rules |

Your system’s “No internet” sign and Network Doctor each test a sample. A good sample does not mean that every site works. An HTTP error such as 403 or 503 means that something answered. Direct checks and the proxy check take separate ways. [All flags and protocols](https://networkdoctor.dev/docs/reference/#usage-details)

</details>

</details>

<details markdown="1">
<summary><h3><a id="5-capture-a-failure-that-comes-and-goes" name="5-capture-a-failure-that-comes-and-goes">It comes and goes</a></h3></summary>

Write down when it dropped, what stopped, and whether another device lost it too. [Internet keeps disconnecting?](Internet-Keeps-Disconnecting)

Watch the site that fails. `q` stops it:

```sh
netdoc --watch example.com
```

Every run creates traffic, and a short break can fall between two runs. On a restricted network, put `--no-reference-egress --public-dns=` before the site. The site and your DNS server are still contacted.

A report to share, after you stopped Watch Mode:

```sh
netdoc --support support.ndoc example.com
```

It stays on your computer, is partly redacted but not anonymous, and can’t bring back a break it missed. Review it and share only what you may disclose.

</details>

<a id="4-choose-the-next-safe-step-from-the-evidence" name="4-choose-the-next-safe-step-from-the-evidence">**Still stuck?**</a> <a id="bottom-line" name="bottom-line">More:</a> [rows that surprise people](Troubleshooting-and-FAQ) · [Getting Started](Getting-Started) · for a home network, the [optional paid diagnosis](https://networkdoctor.dev/personal-network-diagnosis/) (paused, no new requests for now). At work, ask your IT team.
