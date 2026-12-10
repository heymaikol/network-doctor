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
    <p class="eyebrow">Free, open-source network diagnostics</p>
    <h1 id="home-title">Find where your connection breaks</h1>
    <p class="hero-lead">Network Doctor checks DNS, network paths, and services from your terminal. See what failed and what to try next.</p>
    <div class="home-actions">
      <a class="home-button primary" href="#install-and-try" aria-label="Install Network Doctor">{% include icon.html name="download" %} Install</a>
      <a class="home-button" href="#see-a-diagnosis">{% include icon.html name="circle-play" %} See a diagnosis</a>
    </div>
    <p class="home-platforms">Linux, macOS, and Windows. No account or root access needed for ordinary checks.</p>
    <nav class="home-shortcuts" aria-label="On this page">
      <a href="#common-symptoms">{% include icon.html name="activity" %} Common symptoms</a>
      <a href="#can-you-beat-network-doctor">{% include icon.html name="target" %} Challenge Mode</a>
      <a href="#still-stuck">{% include icon.html name="messages-square" %} Personal Network Diagnosis</a>
    </nav>
  </div>

  <figure class="home-demo" id="see-a-diagnosis">
    <video controls loop playsinline preload="none" width="1100" height="640"
      poster="{{ '/assets/hero-poster.png' | relative_url }}"
      tabindex="0" aria-label="Network Doctor diagnosis demo" aria-describedby="demo-caption">
      <source src="{{ '/assets/hero.mp4' | relative_url }}" type="video/mp4">
    </video>
    <figcaption id="demo-caption">
      <p><strong>Example: a printer name won’t resolve.</strong> DNS fails, checks that depend on it are skipped, so the first step is to verify the hostname and its DNS record.</p>
      <a href="{{ '/assets/hero.mp4' | relative_url }}">Download the demo video</a>
    </figcaption>
  </figure>
</section>

<section class="home-section" aria-labelledby="install-and-try">
  <h2 id="install-and-try">{% include icon.html name="terminal" %} Install and try</h2>
  <div class="install-grid">
    <div>
      <h3>macOS or Linux <span>· Homebrew</span></h3>
      <pre><code dir="ltr">brew install network-doctor</code></pre>
    </div>
    <div>
      <h3>Windows <span>· Scoop</span></h3>
      <pre><code dir="ltr">scoop bucket add heymaikol <wbr>https://github.com/heymaikol/scoop-bucket
scoop install network-doctor</code></pre>
    </div>
  </div>
  <p>Then run <code>netdoc</code>. More Linux options: <a href="https://github.com/heymaikol/network-doctor/releases/latest">release packages</a> or the <a href="https://aur.archlinux.org/packages/network-doctor">community AUR package for Arch</a>. See <a href="{{ '/docs/installation/' | relative_url }}">all install and verification options</a>.</p>
  <details class="home-details">
    <summary>Commands for specific problems</summary>
    <ul>
      <li>One website won’t load: <code>netdoc github.com</code>, using the website’s hostname.</li>
      <li>An SSH service won’t connect: <code>netdoc ssh://server.example.com</code>. For a different port, append <code>:2222</code> or the actual port.</li>
      <li>The problem comes and goes: <code>netdoc --watch github.com</code>. Watch Mode samples the connection and can miss interruptions between checks.</li>
    </ul>
    <p>Open a failed row for evidence and next steps. A passing run only means these checks did not find an obvious problem. <a href="{{ '/wiki/Getting-Started/' | relative_url }}">Follow the first-run guide</a>.</p>
  </details>
</section>

<section class="home-section" aria-labelledby="common-symptoms">
  <h2 id="common-symptoms">What’s not working?</h2>
  <ul class="symptom-grid" role="list">
    <li><a href="{{ '/wiki/WiFi-Connected-but-No-Internet/' | relative_url }}">{% include icon.html name="wifi-off" %} Wi-Fi connected, no internet</a></li>
    <li><a href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}">{% include icon.html name="globe" %} DNS server not responding</a></li>
    <li><a href="{{ '/wiki/Internet-Keeps-Disconnecting/' | relative_url }}">{% include icon.html name="activity" %} Internet keeps disconnecting</a></li>
    <li><a href="{{ '/wiki/VPN-Connected-but-Websites-Wont-Load/' | relative_url }}">{% include icon.html name="shield" %} VPN connected, sites won’t load</a></li>
    <li><a href="{{ '/wiki/Ping-Works-but-Websites-Wont-Load/' | relative_url }}">{% include icon.html name="route" %} Ping works, sites won’t load</a></li>
  </ul>
  <p class="section-links"><a href="{{ '/wiki/Understanding-Your-Diagnosis/' | relative_url }}">Understand your diagnosis</a> <a href="{{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}">Troubleshooting and FAQ</a></p>
</section>

<div class="home-section home-next">
  <section aria-labelledby="can-you-beat-network-doctor">
    <h2 id="can-you-beat-network-doctor">{% include icon.html name="target" %} Challenge Mode</h2>
    <p>Find a hidden fault in a simulated network and compare your diagnosis with Network Doctor’s.</p>
    <p><a class="home-button" href="{{ '/wiki/Challenge-Mode/' | relative_url }}">Try Challenge Mode</a></p>
    <p class="home-fine"><a href="https://youtu.be/dD_5fma-eNI">Watch the Challenge Mode demo on YouTube</a></p>
  </section>
  <section aria-labelledby="still-stuck">
    <h2 id="still-stuck">{% include icon.html name="messages-square" %} Personal Network Diagnosis</h2>
    <p>Get a written assessment of one network problem and specific next steps. <strong>Introductory price: $25 USD one time, for the first five cases.</strong></p>
    <p><a class="home-button" href="https://tally.so/r/KYK7Y7">Request a personal diagnosis</a></p>
    <p class="home-fine"><a href="{{ '/docs/reference/' | relative_url }}#support-snapshots">Support reports redact some details but are not anonymous.</a> Review yours before sharing. Network Doctor does not upload it.</p>
    <details class="home-details">
      <summary>What’s included and how to share safely</summary>
      <p>The form explains how to save a report with fewer external checks and which connections the diagnostic still makes. Share only information you’re allowed to disclose.</p>
      <p>Normally within two business days after we have the information we need. One follow-up reply is included. This is not a repair guarantee or priority access to GitHub support.</p>
    </details>
  </section>
</div>

<section class="home-section home-resources" aria-labelledby="where-the-documentation-lives">
  <div>
    <h2 id="where-the-documentation-lives">{% include icon.html name="book-open" %} Documentation</h2>
    <ul class="section-links" id="start-here" role="list">
      <li><a href="{{ '/wiki/Getting-Started/' | relative_url }}">Getting started</a></li>
      <li><a href="{{ '/docs/reference/' | relative_url }}">Command reference</a></li>
      <li><a href="{{ '/wiki/Documentation-Map/' | relative_url }}">All documentation</a></li>
      <li><a href="{{ '/wiki/Development-and-Contributing/' | relative_url }}">Contribute</a></li>
    </ul>
  </div>
  <div>
    <h2 id="did-network-doctor-help">Did Network Doctor help?</h2>
    <p><a href="https://github.com/sponsors/heymaikol">Sponsor the project</a> to support testing and maintenance. Sponsorship is optional.</p>
  </div>
</section>
