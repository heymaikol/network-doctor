---
layout: default
title: Network Doctor
description: >-
  Network Doctor is a cross-platform TUI that shows whether a broken connection
  is your network, the path, or the service. Install it, run a diagnosis, or
  try Challenge Mode.
permalink: /
---

<div class="hero" markdown="1">

# Network Doctor

**Find the layer where your connection breaks.** Network Doctor is a
cross-platform network troubleshooting TUI that turns interface, DNS, TCP, TLS,
HTTP, proxy, and path-MTU checks into one plain-English diagnosis.

Instead of handing you a wall of `ping`, `dig`, and `curl` output, it answers
the useful question: **is the problem on my network, along the path, or at the
service?**

> **Get started:** [Install and try Network Doctor](#install-and-try)
> · [Run your first diagnosis]({{ '/wiki/Getting-Started/' | relative_url }})
> · [Play Challenge Mode]({{ '/wiki/Challenge-Mode/' | relative_url }})

</div>

<figure class="demo">
  <video controls loop playsinline preload="none" width="1100" height="640"
    poster="{{ '/assets/hero-poster.png' | relative_url }}"
    tabindex="0" aria-label="Network Doctor diagnosis demo" aria-describedby="demo-caption">
    <source src="{{ '/assets/hero.mp4' | relative_url }}" type="video/mp4">
  </video>
  <p><a href="{{ '/assets/hero.mp4' | relative_url }}">Download the demo video</a>.</p>
  <figcaption id="demo-caption">Demo: diagnosing a printer hostname that will not resolve.
    DNS fails, dependent checks are skipped, and the diagnosis suggests checking name resolution.</figcaption>
</figure>

## Install and try

On **macOS or Linux with Homebrew**:

```sh
brew install network-doctor
```

On **Windows with Scoop**:

```powershell
scoop bucket add heymaikol https://github.com/heymaikol/scoop-bucket
scoop install network-doctor
```

On Linux without Homebrew, download a `.deb`, `.rpm`, or `.apk` from the
[latest release](https://github.com/heymaikol/network-doctor/releases/latest).
See [installation details]({{ '/docs/installation/' | relative_url }}) for other
options and download verification.

Then try a diagnosis in your terminal:

```sh
netdoc                   # Check your network and internet connection
netdoc github.com        # Find where a connection to one site fails
netdoc --watch github.com  # Catch an intermittent problem
```

No account is required, and ordinary diagnostics do not need root access.
Choose a failed row to read the evidence and what to try next. A passing run
means no obvious problem was found by those checks, not that every application
is guaranteed to work.

## Start here

<div class="cards" markdown="1">

- ### [I have a network problem]({{ '/wiki/Getting-Started/' | relative_url }})

  [Getting Started]({{ '/wiki/Getting-Started/' | relative_url }}) installs it
  and explains the screen.
  [Understanding Your Diagnosis]({{ '/wiki/Understanding-Your-Diagnosis/' | relative_url }})
  turns a verdict into a next action.
  [Troubleshooting and FAQ]({{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }})
  covers the rows that behave surprisingly.

- ### [I want to know how it decides]({{ '/wiki/How-Network-Doctor-Works/' | relative_url }})

  [How Network Doctor Works]({{ '/wiki/How-Network-Doctor-Works/' | relative_url }})
  explains why the probe branches are independent and why no verdict depends on
  ICMP. The exact probe table, flags, JSON schema, and exit codes are in the
  [reference]({{ '/docs/reference/' | relative_url }}).

- ### [I want to play Challenge Mode]({{ '/wiki/Challenge-Mode/' | relative_url }})

  [Challenge Mode]({{ '/wiki/Challenge-Mode/' | relative_url }}) hides a real
  fault in a throwaway virtual network and scores you against Network Doctor on
  the same one. [Simulator Overview]({{ '/wiki/Simulator-Overview/' | relative_url }})
  explains what `netdoc-sim` builds.

- ### [I want to contribute]({{ '/wiki/Development-and-Contributing/' | relative_url }})

  [Architecture]({{ '/wiki/Architecture/' | relative_url }}) covers the package
  boundaries and the probes → evidence → diagnosis flow.
  [Development and Contributing]({{ '/wiki/Development-and-Contributing/' | relative_url }})
  covers the clone, the build, and the validation gate.

</div>

## Can you beat Network Doctor?

Investigate a simulated network, submit your diagnosis, and compare it with Network Doctor's.

[Watch the Challenge Mode demonstration](https://youtu.be/dD_5fma-eNI).

<script src="{{ '/assets/challenge-video.js' | relative_url }}" defer></script>

Try it yourself in [Challenge Mode]({{ '/wiki/Challenge-Mode/' | relative_url }}).

## Common symptoms

- [Wi-Fi connected but no internet]({{ '/wiki/WiFi-Connected-but-No-Internet/' | relative_url }})
- [DNS server not responding]({{ '/wiki/DNS-Server-Not-Responding/' | relative_url }})
- [Internet keeps disconnecting]({{ '/wiki/Internet-Keeps-Disconnecting/' | relative_url }})
- [VPN connected but websites won't load]({{ '/wiki/VPN-Connected-but-Websites-Wont-Load/' | relative_url }})
- [Ping works but websites won't load]({{ '/wiki/Ping-Works-but-Websites-Wont-Load/' | relative_url }})
- [DNS resolves but nothing loads: the path is unavailable]({{ '/wiki/Understanding-Your-Diagnosis/#network-the-path-is-unavailable' | relative_url }})
- [The path works but the far end does not answer]({{ '/wiki/Understanding-Your-Diagnosis/#service-the-path-works-the-far-end-does-not' | relative_url }})
- [A name did not resolve at all]({{ '/wiki/Understanding-Your-Diagnosis/#dns-the-name-did-not-resolve' | relative_url }})
- [Telling "my network" and "their service" apart, worked through]({{ '/wiki/Understanding-Your-Diagnosis/#worked-example-telling-the-two-important-cases-apart' | relative_url }})
- [The Path MTU row warned: what to actually do]({{ '/wiki/Troubleshooting-and-FAQ/#the-path-mtu-row-warned-what-do-i-actually-do' | relative_url }})
- [How path MTU is measured without root]({{ '/wiki/How-Network-Doctor-Works/#path-mtu-without-root' | relative_url }})
- [`ping` works but Network Doctor says the network is broken, or the reverse]({{ '/wiki/Troubleshooting-and-FAQ/#why-does-ping-work-but-netdoc-says-the-network-is-broken-or-vice-versa' | relative_url }})
- [A row says WARN: is that a failure?]({{ '/wiki/Troubleshooting-and-FAQ/#a-row-says-warn-is-that-a-failure' | relative_url }})
- [A row says N/A instead of failing]({{ '/wiki/Troubleshooting-and-FAQ/#why-is-a-row-na-instead-of-failing' | relative_url }})
- [The QUIC row fails but everything else works]({{ '/wiki/Troubleshooting-and-FAQ/#the-quic-row-fails-but-everything-else-works' | relative_url }})
- [Encrypted DNS fails but `dig` works fine]({{ '/wiki/Troubleshooting-and-FAQ/#encrypted-dns-fails-but-dig-works-fine' | relative_url }})
- [TLS failure causes, from expired certificates to hostname mismatch]({{ '/docs/reference/#how-it-diagnoses' | relative_url }})
- [A port that refuses versus one that is filtered]({{ '/wiki/How-Network-Doctor-Works/#why-each-branch-is-separate' | relative_url }})

## Did Network Doctor help?

If Network Doctor saved you time, you can [sponsor its development on GitHub Sponsors](https://github.com/sponsors/heymaikol).
Your support helps fund cross-platform testing, packaging, releases, and ongoing
maintenance. Sponsorship is optional and does not affect access to the software
or how issues are prioritized.

## Still stuck?

If Network Doctor found a problem but you are still unsure what it means or
what to try next, I offer **Personal Network Diagnosis**. I personally review
your sanitized Network Doctor support report, investigate the evidence for one
networking problem, and send a written explanation of the likely cause with
specific troubleshooting steps to try next. One follow-up reply about the
diagnosis is included.

Create the sharing artifact locally with
`netdoc --support support.ndoc example.com`, or omit the target for a general
connectivity problem. Network Doctor does not upload the file.

The introductory price is **$25 USD as a one-time payment, limited to the first
5 cases**. I normally send the written diagnosis within 2 business days after
receiving the information needed to investigate the problem.

**[Request a personal diagnosis](https://tally.so/r/KYK7Y7)**

This is diagnostic assistance, not a guarantee of repair. It is separate from
ordinary project support and does not provide priority for GitHub issues,
feature requests, or development.

## Where the documentation lives

This site publishes both halves of Network Doctor's documentation. The
explanatory half is written in the
[GitHub wiki](https://github.com/heymaikol/network-doctor/wiki) and the exact
reference half lives in
[`docs/`](https://github.com/heymaikol/network-doctor/tree/main/docs) beside the
code, so each page changes in the same place it always did; see
[Documentation Map]({{ '/wiki/Documentation-Map/' | relative_url }}) for what is
authoritative where.
