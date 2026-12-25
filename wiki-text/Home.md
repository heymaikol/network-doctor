# Network Doctor Wiki

**<a id="start-here" name="start-here">What do</a> <a id="i-have-a-network-problem" name="i-have-a-network-problem">you see?</a>**

| [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-nothing-loads.svg" width="240" height="120" alt=""></picture><br>**Wi-Fi works, internet doesn’t**](WiFi-Connected-but-No-Internet) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-drops.svg" width="240" height="120" alt=""></picture><br>**It keeps dropping**](Internet-Keeps-Disconnecting) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-no-address.svg" width="240" height="120" alt=""></picture><br>**“DNS server not responding”**](DNS-Server-Not-Responding) |
| --- | --- | --- |
| [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-some-sites.svg" width="240" height="120" alt=""></picture><br>**Some sites don’t load**](Ping-Works-but-Websites-Wont-Load) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/symptom-vpn.svg" width="240" height="120" alt=""></picture><br>**It fails with the VPN**](VPN-Connected-but-Websites-Wont-Load) | [<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/result-dns.svg" width="240" height="98" alt=""></picture><br>**I have a result from Network Doctor**](Understanding-Your-Diagnosis) |

**Something else?** [Troubleshooting and FAQ](Troubleshooting-and-FAQ)

New here? **[Install it and run it once](Getting-Started)**. It is free, runs without administrator rights, and does not change your network.

## More

<details markdown="1">
<summary><h3><a id="i-want-to-play-with-the-simulator" name="i-want-to-play-with-the-simulator">Play: find a hidden fault</a></h3></summary>

1. **[Challenge Mode](Challenge-Mode)**: find the fault before Network Doctor does. One container command, with Docker or Podman.
2. [Simulator Overview](Simulator-Overview): what it builds, and what a scenario is.
3. [Hunts and Triage](Hunts-and-Triage): faults made by a program, every night.

</details>

<details markdown="1">
<summary><h3><a id="two-commands-two-jobs" name="two-commands-two-jobs"><code>netdoc</code> or <code>netdoc-sim</code>?</a></h3></summary>

| | `netdoc` | `netdoc-sim` |
| --- | --- | --- |
| What it does | Checks your connection | Builds broken networks to test `netdoc`, or you |
| What it touches | Your real network. It sends test connections and changes nothing. | A temporary virtual network, never your real one |
| Runs on | Linux, macOS, Windows | Linux, or any system with a Linux container |
| Administrator rights | No | No |

Something is broken? You only need `netdoc`.

</details>

<details markdown="1">
<summary><h3>How it works</h3></summary>

Is the problem in your network, on the way, or at the service? It runs separate checks with a time limit each and puts the results into plain words: interface, DNS, TCP, TLS, HTTP, proxy, QUIC, encrypted DNS, path MTU.

[How Network Doctor Works](How-Network-Doctor-Works)

</details>

<details markdown="1">
<summary><h3><a id="i-want-to-contribute" name="i-want-to-contribute">Contribute</a></h3></summary>

1. **[Development and Contributing](Development-and-Contributing)**: build it, check it, open a pull request.
2. [Architecture](Architecture): the packages, and the way from a check to a diagnosis.
3. [Documentation Map](Documentation-Map): where each text belongs.

</details>

<details markdown="1">
<summary><h3><a id="authoritative-references-in-the-repository" name="authoritative-references-in-the-repository">Exact flags, formats and rules</a></h3></summary>

They live beside the code. If this wiki says something else, the repository is right: please [report it](https://github.com/heymaikol/network-doctor/issues).

| Read | For |
| --- | --- |
| `netdoc --help`, [`netdoc.1`](https://github.com/heymaikol/network-doctor/blob/main/packaging/netdoc.1) | Flags, defaults, targets |
| `netdoc-sim help`, [`netdoc-sim.1`](https://github.com/heymaikol/network-doctor/blob/main/packaging/netdoc-sim.1) | Simulator commands and exit codes |
| [Reference](https://networkdoctor.dev/docs/reference/) | Checks, JSON, exit codes, reports |
| [Install Network Doctor](https://networkdoctor.dev/docs/installation/) | Every system and package |
| [Simulator guide](https://github.com/heymaikol/network-doctor/blob/main/docs/simulation.md) | Setup, scenarios, campaigns, hunts, triage |
| `netdoc-sim scenarios`, `starters`, `authored` | What there is right now |
| [CONTRIBUTING](https://github.com/heymaikol/network-doctor/blob/main/CONTRIBUTING.md) | Package rules, validation, pull requests |
| [SECURITY](https://github.com/heymaikol/network-doctor/blob/main/SECURITY.md) | Reporting a vulnerability |

</details>

<a id="project-links" name="project-links">Project:</a> [Repository](https://github.com/heymaikol/network-doctor) · [Latest release](https://github.com/heymaikol/network-doctor/releases/latest) · [Issues](https://github.com/heymaikol/network-doctor/issues) · [Code of Conduct](https://github.com/heymaikol/network-doctor/blob/main/CODE_OF_CONDUCT.md) · [Apache License 2.0](https://github.com/heymaikol/network-doctor/blob/main/LICENSE)
