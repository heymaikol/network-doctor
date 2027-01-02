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
        <a class="home-button primary" id="install-and-try" href="{{ '/docs/installation/' | relative_url }}" aria-label="Install Network Doctor">{% include icon.html name="download" %} <span data-label>Install<span class="install-product-name"> Network Doctor</span></span></a>
      </div>
      <p class="home-platforms" id="home-choose" hidden>Which PC? <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_amd64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows">Intel or AMD (most PCs)</a> · <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_arm64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows">ARM</a></p>
      <p class="home-platforms" id="download-status" role="status"></p>
      <p class="home-platforms" id="home-also-windows" hidden><a href="{{ '/docs/installation/' | relative_url }}#already-use-scoop">Also available on Scoop</a>.</p>
      <p class="home-platforms" id="home-also-macos" hidden><a href="{{ '/docs/installation/' | relative_url }}#macos">Also available on Homebrew</a>: <code>brew install network-doctor</code></p>
      <p class="home-platforms" id="home-also-linux" hidden><a href="{{ '/docs/installation/' | relative_url }}#linux-package-managers">Also available through package managers</a>.</p>
      <p class="home-platforms">Free, open-source app for Windows, macOS, and Linux. One typed command starts it.</p>
      <details class="home-other">
        <summary>Other downloads</summary>
        <ul>
          <li>Windows: <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_amd64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows" aria-label="Windows, Intel or AMD">Intel or AMD</a> · <a href="{{ '/docs/installation/' | relative_url }}#windows" data-asset="netdoc_{v}_windows_arm64.zip" data-next="{{ '/docs/installation/' | relative_url }}#windows" aria-label="Windows, ARM">ARM</a></li>
          <li>Mac: <a href="{{ '/docs/installation/' | relative_url }}#macos"><code>brew install network-doctor</code></a></li>
          <li>Debian, Ubuntu, Mint: <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_amd64.deb" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Debian, Ubuntu, Mint, Intel or AMD">Intel or AMD</a> · <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_arm64.deb" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Debian, Ubuntu, Mint, ARM">ARM</a></li>
          <li>Fedora, RHEL: <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_amd64.rpm" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Fedora, RHEL, Intel or AMD">Intel or AMD</a> · <a href="{{ '/docs/installation/' | relative_url }}#linux" data-asset="network-doctor_{v}_linux_arm64.rpm" data-next="{{ '/docs/installation/' | relative_url }}#linux" aria-label="Fedora, RHEL, ARM">ARM</a></li>
          <li><a href="{{ '/docs/installation/' | relative_url }}">All ways to install, and how to check a download</a></li>
        </ul>
      </details>
      <script>
        // Paper needs the whole text, and Firefox before 143 takes no style for it.
        (() => {
          const other = document.currentScript.previousElementSibling;
          let shut = false;
          addEventListener("beforeprint", () => { shut ||= !other.open; other.open = true; });
          addEventListener("afterprint", () => { if (shut) other.open = false; shut = false; });
        })();
      </script>
    </div>
  </div>

  <nav class="home-symptoms" aria-labelledby="common-symptoms">
    <h2 id="common-symptoms">What do you see?</h2>
    <p>Help without installing.</p>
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

  <figure class="home-demo" id="see-a-diagnosis">
    <figcaption class="recording-rail" id="demo-caption">
      <div class="signal-label"><span aria-hidden="true"></span> Recorded diagnosis</div>
      <p><span>Example</span> <code>netdoc printer.invalid</code></p>
      <dl class="recording-observations" aria-label="Observations from this recording">
        <div><dt>Internet</dt><dd><span aria-hidden="true">✓</span> Reachable</dd></div>
        <div><dt>Name lookup</dt><dd><span aria-hidden="true">×</span> Didn’t resolve</dd></div>
      </dl>
      <p class="recording-context">The example uses a deliberately invalid name. <a class="terminal-transcript" href="{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}#read-the-homepage-demo">Read the demo</a></p>
    </figcaption>
    <p class="recording-next" id="demo-next"><strong>Try first:</strong> Check the spelling, then try a site that normally works on this network.</p>
    <video controls playsinline preload="none" width="1100" height="640"
      poster="{{ '/assets/hero-poster.webp' | relative_url }}"
      tabindex="0" aria-label="Network Doctor diagnosis demo" aria-describedby="demo-caption demo-next">
      <source src="{{ '/assets/hero.mp4' | relative_url }}" type="video/mp4">
    </video>
  </figure>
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
