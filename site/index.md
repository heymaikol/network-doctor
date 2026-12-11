---
layout: default
home: true
title: Network Doctor
description: >-
  Troubleshoot Wi-Fi, DNS, and connections to sites or servers. Network Doctor
  is a free terminal app for Linux, macOS, and Windows that suggests what to
  check next.
permalink: /
---

<section class="home-hero" aria-labelledby="home-title">
  <div class="hero-copy">
    <h1 id="home-title">Find what’s breaking your connection.</h1>
    <p class="hero-lead">A free, open-source terminal tool that checks DNS, network paths, and services, then shows what to try next.</p>
    <a class="home-button primary" id="install-and-try" href="{{ '/docs/installation/' | relative_url }}" aria-label="Install Network Doctor">{% include icon.html name="download" %} Install Network Doctor</a>
    <p class="home-platforms">Linux, macOS, and Windows. Install, then run <code>netdoc</code>.</p>
  </div>

  <figure class="home-demo" id="see-a-diagnosis">
    <video controls playsinline preload="none" width="1100" height="640"
      poster="{{ '/assets/hero-poster.png' | relative_url }}"
      tabindex="0" aria-label="Network Doctor diagnosis demo" aria-describedby="demo-caption">
      <source src="{{ '/assets/hero.mp4' | relative_url }}" type="video/mp4">
    </video>
    <figcaption id="demo-caption">
      <p><strong>Printer won’t resolve?</strong> DNS failed. Check the printer’s hostname and DNS record first.</p>
      <a href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}#read-the-homepage-demo">Read or download the demo</a>
    </figcaption>
  </figure>
</section>

<nav class="home-resources" id="start-here" aria-label="Learn and troubleshoot">
  <a id="common-symptoms" href="{{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}">{% include icon.html name="activity" %} Troubleshooting guide</a>
  <a id="can-you-beat-network-doctor" href="{{ '/wiki/Challenge-Mode/' | relative_url }}">{% include icon.html name="target" %} Challenge Mode</a>
</nav>

<section class="home-help" aria-labelledby="still-stuck">
  <div>
    <h2 id="still-stuck">{% include icon.html name="messages-square" %} Personal Network Diagnosis</h2>
    <p>Get written next steps. $25 USD once, for the first five cases.</p>
    <p class="home-platforms"><a href="{{ '/docs/reference/' | relative_url }}#support-snapshots">Support reports aren’t anonymous.</a> Review before sharing. Network Doctor doesn’t upload them.</p>
  </div>
  <a class="home-button" href="{{ '/personal-network-diagnosis/' | relative_url }}">See what’s included</a>
</section>
