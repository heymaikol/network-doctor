---
layout: doc
title: Personal Network Diagnosis
description: Get a written assessment and specific next steps for one network problem with Network Doctor's personal diagnosis service.
permalink: /personal-network-diagnosis/
---

# Personal Network Diagnosis

**What you get:** A written assessment and specific next steps for one network problem.<br>
**Introductory price: $25 USD once for the first five cases.**

**Timing:** Usually within two business days once we have the information we need. Includes one follow-up reply about the same problem. No repair guarantee or priority GitHub support.

**Not included:** remote access, ongoing system administration,
malware removal, penetration testing or security assessments.<br>
**Refunds:** If we find your
problem is outside scope before doing a meaningful investigation, we’ll refund
your payment.

<details markdown="1">
<summary>See a sample diagnosis</summary>

**Example: Websites stop loading, then recover.** This simulated case is not a customer report.

**What we observed:** The usual DNS lookup timed out. A separate TCP connection to a reference endpoint worked. Checks that needed the website’s address were skipped, so the website wasn’t tested.

**Possible causes:** The resolver may have stopped answering, the path to it may have been interrupted, or local settings may have affected the lookup. The evidence doesn’t identify the cause or establish a router or internet provider fault.

**What to try next:** During the next interruption, note the time and try a second public site. Try the same sites on another device using the same Wi-Fi. If both devices have trouble, start with the shared router and DNS settings. If only one does, start with that device.

[See the simulated example in the intermittent connection guide]({{ '/wiki/Internet-Keeps-Disconnecting/' | relative_url }}#4-interpret-the-first-change-not-just-the-final-verdict)

</details>

## Before you share a report

[Support reports]({{ '/docs/reference/' | relative_url }}#support-snapshots) redact some details but are not anonymous. Network Doctor does not upload them. Review your report and share only what you’re authorized to disclose.

If you can’t share a report safely, try the
[free troubleshooting guides]({{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}) instead.

Tally receives the contact details and report you submit. Stripe processes your payment.

<details markdown="1">
<summary id="prepare-the-report">Prepare and review your report</summary>

Choose the check that fits your problem and what your network allows.

Using the Windows ZIP? In PowerShell in the extracted folder, use
`.\netdoc.exe` in place of `netdoc` in the examples below.

**Local connection, without a target**

<pre class="wrap-command"><code>netdoc --no-reference-egress --public-dns= --support support.ndoc</code></pre>

This skips built-in reference checks and the public DNS comparison. It mostly
checks your local connection and cannot tell you whether the internet is reachable.

**One site or service**

<pre class="wrap-command"><code>netdoc --no-reference-egress --public-dns= --support support.ndoc example.com</code></pre>

Replace `example.com` with a hostname you’re authorized to test and share.
The run can still use your system resolver and contact that host.

**General internet connectivity**

Use this only if your network allows external checks. It can contact built-in
reference services and public DNS resolvers.

<pre class="wrap-command"><code>netdoc --support internet-support.ndoc</code></pre>

If Network Doctor confirms it wrote the report, open that file in a text editor
before sharing. A report can be written even if a diagnostic check fails.

</details>

Open the intake only after reviewing a report you’re authorized to share.
On the form, you’ll enter contact details, attach the report, then review and pay.

[Open the intake form on Tally](https://tally.so/r/KYK7Y7){: #diagnosis-intake .intake-link}
