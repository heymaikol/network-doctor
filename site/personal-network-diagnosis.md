---
layout: doc
title: Personal Network Diagnosis
description: Personal Network Diagnosis eligibility requests are paused. Find free troubleshooting help and learn what the service covers.
permalink: /personal-network-diagnosis/
---

# Personal Network Diagnosis

Eligibility requests are paused. For help now, use the [free troubleshooting guides]({{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}). When intake reopens, the service offers a written assessment and practical next steps for one issue on a home network you’re allowed to troubleshoot.

<p class="diagnosis-price" markdown="1">When requests are open, **eligibility checks are free.** A written assessment costs **$25 USD once** if you proceed (first five cases). Includes one follow-up reply about the same issue.</p>

## How it works

When eligibility requests are open:

1. Ask if your issue is a fit. We ask for your reply email, device type and what’s going wrong. There’s no payment or order at this step.
2. We may ask a few simple questions, such as whether another device has the same problem. If we can help, we’ll confirm what we can assess and send a private Stripe payment link after you agree. If it’s not a fit, we’ll point you to free help without charging you.
3. We usually send your written assessment within two business days of receiving payment and the information we need.

We may not be able to identify the cause or fix the problem. This service does not include remote access, ongoing administration, malware removal, security testing or priority GitHub support.

<details class="diagnosis-sample" markdown="1">
<summary>See a sample diagnosis</summary>

**Example: Websites stop loading, then recover.** This simulated case is not a customer report.

**What we observed:** The usual DNS lookup timed out. A separate connection to a test server worked. Checks that needed the website’s address were skipped, so the website wasn’t tested.

**Possible causes:** The resolver may have stopped answering, the path to it may have been interrupted, or local settings may have affected the lookup. The evidence doesn’t identify the cause or establish a router or internet provider fault.

**What to try next:** During the next interruption, note the time and try a second public site. Try the same sites on another device using the same Wi-Fi. If both devices have trouble, start with the shared router and DNS settings. If only one does, start with that device.

[See the simulated example in the intermittent connection guide]({{ '/wiki/Internet-Keeps-Disconnecting/' | relative_url }}#4-interpret-the-first-change-not-just-the-final-verdict)

</details>

<span id="before-you-share-a-report"></span>
<span id="prepare-the-report"></span>

## Privacy

Tally handles your eligibility request. We use your reply email to respond and deliver your assessment through Proton Mail. If you choose to pay, Stripe processes the payment and may ask for billing details. {% if site.personal_diagnosis_card_without_link_verified == true %}You don’t need to save your details with Stripe Link to pay by card. {% endif %}Don’t send reports, logs, screenshots, passwords or identifying network details through the form or by email.

We close unpaid eligibility requests after 14 days. Paid cases close after the follow-up reply or 14 days after we deliver the assessment, whichever comes first. Paid cases with delivery problems or disputes stay open while we resolve them. For closed cases, we remove case information from our active systems within 30 days. We may keep limited payment or dispute records when needed for bookkeeping or to resolve a dispute. Deletion from active systems does not mean our providers immediately erase backup copies.

## Cancellation and refunds

You can cancel before paying. If you’ve already paid and we haven’t started meaningful investigation, we’ll issue a full refund. That also applies if we discover the issue is outside our scope before meaningful investigation. Later refund requests are reviewed individually. Reply to your case email to cancel or request a refund.

## Check eligibility
{: #diagnosis-intake}

We’re not accepting new eligibility requests. When requests reopen, the free eligibility check won’t require an installation, take payment, or start an order. Don’t send reports, logs, screenshots, passwords, or identifying network details by email.

[Use the free troubleshooting guides]({{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}).
