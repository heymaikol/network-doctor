---
layout: doc
title: Personal Network Diagnosis
description: Get a written assessment and specific next steps for one network problem with Network Doctor's personal diagnosis service.
permalink: /personal-network-diagnosis/
---

# Personal Network Diagnosis

Get a written assessment of one network problem and specific next steps. **Introductory price: $25 USD one time for the first five cases.**

You’ll normally receive the assessment within two business days after we have the information we need. One follow-up reply about the same problem is included. This is not a repair guarantee or priority access to GitHub support.

This service does not include remote access, ongoing system administration,
malware removal, penetration testing or security assessments. If we find your
problem is outside scope before doing a meaningful investigation, we’ll refund
your payment.

## Before you share a report

[Support reports]({{ '/docs/reference/' | relative_url }}#support-snapshots) redact some details but are not anonymous. Network Doctor does not upload them. Review your report and share only what you’re authorized to disclose.

### Prepare the report

**Start with fewer external checks:**

<pre class="wrap-command"><code>netdoc --no-reference-egress --public-dns= --support support.ndoc</code></pre>

With no hostname, this mostly checks your local connection. It cannot tell you
whether the internet is reachable. If one site or service is failing, add the
hostname you’re authorized to test and share. The run can still use your system
resolver and contact that host.

**Check general internet connectivity only if your network allows external tests:**

<pre class="wrap-command"><code>netdoc --support internet-support.ndoc</code></pre>

This can contact Network Doctor’s built-in reference services and public DNS
resolvers. The report itself is not uploaded.

Using the Windows ZIP? Open PowerShell in the extracted folder and replace
`netdoc` with `.\netdoc.exe`. If Network Doctor confirms it wrote the report,
open that file in a text editor before sharing. A report can be written even
if a diagnostic check fails.

If you can’t share a report safely, try the
[free troubleshooting guides]({{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}) instead.

[Open the intake form on Tally](https://tally.so/r/KYK7Y7)

