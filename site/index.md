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

<section class="home-intro" aria-labelledby="home-title">
  <div class="home-promise">
    <h1 id="home-title">Find where your connection breaks.</h1>
    <p class="home-lead">Network Doctor tests your connection one step at a time and tells you, in plain words, where it stops working and what to try next.</p>
    <div class="hero-start">
      <div class="home-run">
        <a class="home-button primary" id="install-and-try" href="{{ '/docs/installation/' | relative_url }}" aria-label="Install Network Doctor">{% include icon.html name="download" %} <span data-label>Install<span class="install-product-name"> Network Doctor</span></span></a>
      </div>
      <p class="home-platforms" id="home-choose" hidden>Which PC? <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_amd64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows">Intel or AMD (most PCs)</a> · <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_arm64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows">ARM</a></p>
      <p class="home-platforms" id="download-status" role="status"></p>
      <p class="home-platforms" id="home-also-windows" hidden><a href="{{ '/docs/installation/' | relative_url }}#already-use-scoop">Also available on Scoop</a>.</p>
      <p class="home-platforms" id="home-also-macos" hidden><a href="{{ '/docs/installation/' | relative_url }}#macos">Also available on Homebrew</a>: <code>brew install network-doctor</code></p>
      <p class="home-platforms" id="home-also-linux" hidden><a href="{{ '/docs/installation/' | relative_url }}#linux-package-managers">Also available through package managers</a>.</p>
      <details class="home-other" id="home-other">
        <summary>Other downloads</summary>
        <ul>
          <li>Windows: <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_amd64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows" aria-label="Windows, Intel or AMD">Intel or AMD</a> · <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_arm64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows" aria-label="Windows, ARM">ARM</a></li>
          <li>Mac: <a href="{{ '/docs/installation/' | relative_url }}#macos"><code>brew install network-doctor</code></a></li>
          <li>Debian, Ubuntu, Mint: <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_amd64.deb" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Debian, Ubuntu, Mint, Intel or AMD">Intel or AMD</a> · <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_arm64.deb" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Debian, Ubuntu, Mint, ARM">ARM</a></li>
          <li>Fedora, RHEL: <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_amd64.rpm" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Fedora, RHEL, Intel or AMD">Intel or AMD</a> · <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_arm64.rpm" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Fedora, RHEL, ARM">ARM</a></li>
          <li><a href="{{ '/docs/installation/' | relative_url }}">All ways to install, and how to check a download</a></li>
        </ul>
      </details>
    </div>
    <p class="home-fine">Free and open source, for Windows, macOS and Linux. It runs in a terminal window: you type <code>netdoc</code> and press Enter.</p>
  </div>
  <figure class="home-answer" aria-label="Example result">
    <p class="answer-command"><span><b aria-hidden="true">&gt;</b> netdoc printer.invalid</span><span>Example</span></p>
    <h2 id="answer-title"><span class="mark" aria-hidden="true">✗</span> Name lookup failed</h2>
    <p class="answer-next"><b>Next step:</b> Check the spelling, then try another site. Keep required VPN and DNS settings.</p>
    <p>No address was found. The internet works. The cause is unclear.</p>
    <ul class="answer-checks" role="list" aria-label="What was checked">
      <li class="passed"><span class="mark" aria-hidden="true">✓</span>This computer <small>Passed</small></li>
      <li class="failed"><span class="mark" aria-hidden="true">✗</span>Name lookup <small>Name not found</small></li>
      <li class="skipped"><span class="mark" aria-hidden="true">○</span>printer.invalid <small>Not checked</small></li>
      <li class="passed"><span class="mark" aria-hidden="true">✓</span>Internet check <small>Passed</small></li>
    </ul>
    <figcaption class="answer-source">From the <a href="#see-a-diagnosis">v2.7.0 recording below</a>. The name is invalid on purpose.</figcaption>
  </figure>
</section>

<section class="home-steps home-band" aria-labelledby="how-it-works">
  <div class="section-head">
    <h2 id="how-it-works">How it works</h2>
    <p>No networking knowledge needed. If you can type one command, you can run it.</p>
  </div>
  <ol class="steps" role="list">
    <li>
      <h3><span class="step-number" aria-hidden="true">1</span> Download it</h3>
      <img src="{{ '/assets/start-install.svg' | relative_url }}" width="240" height="120" alt="">
      <p>Get the file for your computer from the <a href="{{ '/docs/installation/' | relative_url }}">install guide</a>. On Windows it is a ZIP file: no installer, and no administrator rights needed.</p>
    </li>
    <li>
      <h3><span class="step-number" aria-hidden="true">2</span> Run it</h3>
      <img src="{{ '/assets/start-run.svg' | relative_url }}" width="240" height="120" alt="">
      <p>Open a terminal, type <code>netdoc</code> and press Enter. With the Windows ZIP, extract it first, then type <code>.\netdoc.exe</code> in PowerShell in that folder.</p>
    </li>
    <li>
      <h3><span class="step-number" aria-hidden="true">3</span> Read the answer</h3>
      <img src="{{ '/assets/result-dns.svg' | relative_url }}" width="368" height="150" alt="Example with four checks: this computer and the internet check passed, the name lookup failed, the website was not checked.">
      <p>The top lines say what happened and what to try next. Press <kbd>e</kbd> to see why.</p>
    </li>
  </ol>
</section>

<nav class="home-symptoms" aria-labelledby="common-symptoms">
  <div class="section-head">
    <h2 id="common-symptoms">Not ready to install? Start from what you see</h2>
    <p>Free guides you follow by hand. Nothing to download.</p>
  </div>
    <ul>
      <li><a href="{{ '/wiki/WiFi-Connected-but-No-Internet/' | relative_url }}"><img src="{{ '/assets/symptom-nothing-loads.svg' | relative_url }}" width="240" height="120" alt="">Wi-Fi connected, no internet</a></li>
      <li><a href="{{ '/wiki/Internet-Keeps-Disconnecting/' | relative_url }}"><img src="{{ '/assets/symptom-drops.svg' | relative_url }}" width="240" height="120" alt="">It keeps dropping</a></li>
      <li><a href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}"><img src="{{ '/assets/symptom-no-address.svg' | relative_url }}" width="240" height="120" alt="">“DNS server not responding”</a></li>
      <li><a href="{{ '/wiki/Ping-Works-but-Websites-Wont-Load/' | relative_url }}#1-start-with-the-exact-failing-website"><img src="{{ '/assets/symptom-some-sites.svg' | relative_url }}" width="240" height="120" alt="">Some sites don’t load</a></li>
      <li><a href="{{ '/wiki/VPN-Connected-but-Websites-Wont-Load/' | relative_url }}"><img src="{{ '/assets/symptom-vpn.svg' | relative_url }}" width="240" height="120" alt="">It fails with the VPN</a></li>
      <li><a href="{{ '/wiki/Troubleshooting-and-FAQ/' | relative_url }}"><img src="{{ '/assets/symptom-other.svg' | relative_url }}" width="240" height="120" alt="">Something else</a></li>
    </ul>
</nav>
  <script>
    // Firefox stops scrolling to a focused link as soon as a part of it shows.
    document.querySelector(".home-symptoms").addEventListener("focusin", (e) => {
      if (e.target.matches(":focus-visible")) e.target.scrollIntoView({ block: "nearest" });
    });
  </script>

<section class="home-watch home-band bay" aria-labelledby="watch-a-diagnosis">
  <div class="section-head">
    <h2 id="watch-a-diagnosis">Watch a real diagnosis</h2>
    <p>A recording of Network Doctor v2.7.0 in a terminal, from the typed command to the answer.</p>
  </div>
  <figure class="home-demo" id="see-a-diagnosis">
    <video controls playsinline preload="none" width="1870" height="1088"
      poster="{{ '/assets/hero-poster.webp' | relative_url }}"
      tabindex="0" aria-label="Network Doctor diagnosis demo" aria-describedby="demo-description">
      <source src="{{ '/assets/hero.mp4' | relative_url }}" type="video/mp4">
    </video>
    <p id="demo-description" hidden>The recording runs netdoc printer.invalid, a name that is invalid on purpose. The internet is reachable, but the name is not found. Next step: check the spelling, then try another site.</p>
    <p class="demo-transcript"><a class="terminal-transcript" href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}#read-the-homepage-demo">Read this demo as text</a></p>
  </figure>
</section>

<section class="home-options" aria-labelledby="start-here">
  <h2 id="start-here">Practice or get help</h2>
  <div class="home-lanes">
    <section class="home-lane" aria-labelledby="challenge-next">
      <h3 id="challenge-next"><a id="can-you-beat-network-doctor" href="{{ '/wiki/Challenge-Mode/' | relative_url }}">{% include icon.html name="target" %} Challenge Mode <span aria-hidden="true">→</span></a></h3>
      <p>Practice in a simulated network. Investigate, choose your diagnosis, and compare it with Network Doctor’s.</p>
    </section>
    <section class="home-lane" aria-labelledby="still-stuck">
      <h3 id="still-stuck"><a href="{{ '/personal-network-diagnosis/' | relative_url }}">{% include icon.html name="messages-square" %} Personal Network Diagnosis <span aria-hidden="true">→</span></a></h3>
      <p>Eligibility requests are paused. When open, the eligibility check is free; written next steps cost $25 USD once if you proceed (first five cases). No report upload or remote access.</p>
    </section>
  </div>
</section>
