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

<section class="home-hero signal-v2" aria-labelledby="home-title">
  <div class="hero-copy">
    <div>
      <h1 id="home-title"><span>Find where your</span> <span>connection breaks.</span></h1>
    </div>
    <div class="hero-start">
      <div class="home-run">
        <a class="home-button primary" id="install-and-try" href="{{ '/docs/installation/' | relative_url }}" aria-label="Install Network Doctor">{% include icon.html name="download" %} Install<span class="install-product-name"> Network Doctor</span></a>
      </div>
      <p class="home-platforms">Free, open-source terminal app for Linux, macOS, and Windows.</p>
      <div class="hero-secondary">
        <a id="common-symptoms" href="#what-are-you-seeing">{% include icon.html name="activity" %} Get help without installing</a>
        <a class="terminal-transcript" href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}#read-the-homepage-demo">Read the demo</a>
      </div>
    </div>
  </div>

  <figure class="home-demo" id="see-a-diagnosis">
    <figcaption class="recording-rail" id="demo-caption">
      <div class="signal-label"><span aria-hidden="true"></span> Recorded diagnosis</div>
      <p><span>Example</span> <code>netdoc printer.invalid</code></p>
      <dl class="recording-observations" aria-label="Observations from this recording">
        <div><dt>Internet</dt><dd><span aria-hidden="true">✓</span> Reachable</dd></div>
        <div><dt>Name lookup</dt><dd><span aria-hidden="true">×</span> Didn’t resolve</dd></div>
      </dl>
      <p class="recording-context">The example uses a deliberately invalid name.</p>
    </figcaption>
    <p class="recording-next" id="demo-next"><strong>Try first:</strong> Check the spelling, then try a site that normally works on this network.</p>
    <video controls playsinline preload="none" width="1100" height="640"
      poster="{{ '/assets/hero-poster.webp' | relative_url }}"
      tabindex="0" aria-label="Network Doctor diagnosis demo" aria-describedby="demo-caption demo-next">
      <source src="{{ '/assets/hero.mp4' | relative_url }}" type="video/mp4">
    </video>
  </figure>
</section>

<section class="home-symptoms" aria-labelledby="what-are-you-seeing">
  <h2 id="what-are-you-seeing">What are you seeing?</h2>
  <ul>
    <li><a href="{{ '/wiki/Internet-Keeps-Disconnecting/' | relative_url }}"><img src="{{ '/assets/symptom-drops.svg' | relative_url }}" alt="" width="240" height="120"> It keeps disconnecting</a></li>
    <li><a href="{{ '/wiki/WiFi-Connected-but-No-Internet/' | relative_url }}"><img src="{{ '/assets/symptom-nothing-loads.svg' | relative_url }}" alt="" width="240" height="120"> Wi-Fi is on, but nothing loads</a></li>
    <li><a href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}"><img src="{{ '/assets/symptom-no-address.svg' | relative_url }}" alt="" width="240" height="120"> The address can’t be found</a></li>
    <li><a href="{{ '/wiki/Ping-Works-but-Websites-Wont-Load/' | relative_url }}#1-start-with-the-exact-failing-website"><img src="{{ '/assets/symptom-some-sites.svg' | relative_url }}" alt="" width="240" height="120"> Only some sites won’t load</a></li>
  </ul>
  <p><a href="{{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}">Something else? See all guides</a></p>
</section>

<section class="home-options signal-v2-options" aria-labelledby="start-here">
  <h2 id="start-here">Practice or get help</h2>
  <div class="signal-next">
    <section class="signal-lane" aria-labelledby="challenge-next">
      <h3 id="challenge-next"><a id="can-you-beat-network-doctor" href="{{ '/wiki/Challenge-Mode/' | relative_url }}">{% include icon.html name="target" %} Challenge Mode <span aria-hidden="true">→</span></a></h3>
      <p>Practice in a simulated network. Investigate, choose your diagnosis, and compare it with Network Doctor’s.</p>
    </section>
    <section class="signal-lane" aria-labelledby="still-stuck">
      <h3 id="still-stuck"><a href="{{ '/personal-network-diagnosis/' | relative_url }}">{% include icon.html name="messages-square" %} Personal Network Diagnosis <span aria-hidden="true">→</span></a></h3>
      <p>Eligibility requests are paused. When open, the eligibility check is free; written next steps cost $25 USD once if you proceed (first five cases). No report upload or remote access.</p>
    </section>
  </div>
</section>
