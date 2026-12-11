---
layout: doc
title: Personal Network Diagnosis
description: Get a written assessment and specific next steps for one network problem with Network Doctor's personal diagnosis service.
permalink: /personal-network-diagnosis/
---

# Personal Network Diagnosis

Get a written assessment of one network problem and specific next steps. **Introductory price: $25 USD one time for the first five cases.**

You’ll normally receive the assessment within two business days after we have the information we need. One follow-up reply is included. This is not a repair guarantee or priority access to GitHub support.

## Before you share a report

[Support reports]({{ '/docs/reference/' | relative_url }}#support-snapshots) redact some details but are not anonymous. Network Doctor does not upload them. Review your report and share only what you’re authorized to disclose.

### Prepare the report

To start with fewer external checks, run:

<pre class="wrap-command"><code>netdoc --no-reference-egress --public-dns= --support support.ndoc</code></pre>

Using the Windows ZIP? Open PowerShell in the extracted folder and replace
`netdoc` with `.\netdoc.exe` in that command.

With no target, this restricted run mostly checks the local interface and link.
It cannot show whether you can reach the internet.

For a particular service, add the hostname you’re authorized to test and share. This skips built-in reference checks and the public second-opinion DNS check. It can still use your configured resolver and contact the target you choose. Open `support.ndoc` in a text editor and review it before you decide whether to upload it.

[Request a personal diagnosis](https://tally.so/r/KYK7Y7)

