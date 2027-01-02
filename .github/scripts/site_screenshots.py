"""Photograph two builds of the site at the same sizes, for review.

    python3 .github/scripts/site_screenshots.py BEFORE_PORT AFTER_PORT

Temporary, for the v2.7.1 website redesign pull requests. Local web servers on
BEFORE_PORT and AFTER_PORT of 127.0.0.1 serve the built site of the base and
of the pull request. Each page is loaded
in Chromium with the same window, light colour scheme, reduced motion and no
network access beyond the two local servers, so the only difference between a
pair is the change itself. Two sizes are repeated in the dark colour scheme,
which the site follows from the system setting. Writes one PNG per build and size, a side by side
comparison image, metrics.json and summary.md into ./shots.

The 200 percent zoom case is a 1280x800 window at twice the pixel density: the
page lays out in 640x400 CSS pixels, as it does at 200 percent browser zoom.
"""

import base64
import json
import sys
from urllib.parse import urlunsplit
from pathlib import Path

from playwright.sync_api import sync_playwright

SIZES = [
    ("320-mobile", 320, 700, 1, "light"),
    ("390-mobile", 390, 844, 1, "light"),
    ("768-tablet", 768, 1024, 1, "light"),
    ("1366-laptop", 1366, 768, 1, "light"),
    ("1920-desktop", 1920, 1080, 1, "light"),
    ("2560-desktop", 2560, 1440, 1, "light"),
    ("1280-zoom-200", 640, 400, 2, "light"),
    ("1920-desktop-dark", 1920, 1080, 1, "dark"),
    ("2560-desktop-dark", 2560, 1440, 1, "dark"),
    # A theme picked with the header's switch, against the computer's setting.
    ("1366-picked-dark", 1366, 768, 1, "light"),
    ("1366-picked-light", 1366, 768, 1, "dark"),
]
PAGES = [
    ("home", "/"),
    ("install", "/docs/installation/"),
    ("diagnosis", "/personal-network-diagnosis/"),
    ("getting-started", "/wiki/Getting-Started/"),
    ("reference", "/docs/reference/"),
    ("wifi-guide", "/wiki/WiFi-Connected-but-No-Internet/"),
]

MEASURE = """() => {
  const doc = document.documentElement;
  const box = el => { if (!el) return null; const r = el.getBoundingClientRect(); return {left: Math.round(r.left), right: Math.round(r.right), width: Math.round(r.width), height: Math.round(r.height)}; };
  const vw = doc.clientWidth;
  const offenders = [];
  for (const el of document.querySelectorAll('body *')) {
    const r = el.getBoundingClientRect();
    if (r.width && (r.right > vw + 1 || r.left < -1) && !el.closest('.table-wrap, pre, .skip')) {
      offenders.push((el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\\s+/).join('.') : '')).slice(0, 80));
      if (offenders.length >= 5) break;
    }
  }
  const video = document.querySelector('.home-demo video');
  const tile = document.querySelector('.home-symptoms li');
  // Characters per line, averaged over each block of running text that wraps.
  let widest = 0;
  for (const el of document.querySelectorAll('main .prose p, main .prose li, #content.home p')) {
    if (el.closest('pre, table, nav') || !el.offsetParent) continue;
    const range = document.createRange();
    range.selectNodeContents(el);
    const tops = new Set([...range.getClientRects()].filter(r => r.width > 0).map(r => Math.round(r.top)));
    const text = el.textContent.replace(/\\s+/g, ' ').trim();
    if (tops.size >= 2) widest = Math.max(widest, Math.round(text.length / tops.size));
  }
  const vr = video ? video.getBoundingClientRect() : null;
  return {
    viewport: vw,
    overflow: doc.scrollWidth - vw,
    offenders,
    brand: box(document.querySelector('.brand')),
    nav: box(document.querySelector('.topnav')),
    main: box(document.querySelector('main')),
    heading: box(document.querySelector('main h1')),
    video: box(video),
    video_scale: vr ? Math.round(vr.width / 1870 * 100) / 100 : null,
    video_fits_window: vr ? vr.height <= window.innerHeight : null,
    video_top: vr ? Math.round(vr.top + window.scrollY) : null,
    video_share_of_window_height: vr ? Math.round(vr.height / window.innerHeight * 100) : null,
    tile: box(tile),
    widest_line_chars: widest,
    heading_font_loaded: document.fonts.check('700 16px "Signal Serif"'),
    page_background: getComputedStyle(document.body).backgroundColor,
    header_height: Math.round(document.querySelector('.topbar')?.getBoundingClientRect().height ?? 0),
  };
}"""


def main():
    ports = sys.argv[1:]
    if len(ports) != 2 or not all(p.isdigit() and 1024 <= int(p) <= 65535 for p in ports):
        sys.exit("usage: site_screenshots.py BEFORE_PORT AFTER_PORT")
    # Plain HTTP is right here: both servers listen on the runner's loopback only.
    before, after = (urlunsplit(("http", f"127.0.0.1:{int(p)}", "", "", "")) for p in ports)
    out = Path.cwd() / "shots"
    out.mkdir(exist_ok=True)
    allowed = (before, after)
    results = {}
    pairs = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for size, width, height, scale, scheme in SIZES:
            context = browser.new_context(
                viewport={"width": width, "height": height},
                device_scale_factor=scale,
                color_scheme=scheme,
                reduced_motion="reduce",
                locale="en-US",
                timezone_id="UTC",
            )
            if "-picked-" in size:
                context.add_init_script(f"localStorage.setItem('netdoc-theme', '{size.rsplit('-', 1)[1]}')")
            context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(allowed) else route.abort())
            page = context.new_page()
            for name, path in PAGES:
                shots = {}
                for label, base in (("before", before), ("after", after)):
                    page.goto(base + path, wait_until="networkidle")
                    page.evaluate("document.fonts.ready")
                    page.wait_for_timeout(300)
                    shot = out / f"{name}-{size}-{label}.png"
                    page.screenshot(path=shot, full_page=(name == "home"))
                    shots[label] = shot
                    if name == "home" and scale == 1:
                        # The recording alone, at the size it is drawn, to judge sharpness.
                        page.locator(".home-demo video").screenshot(path=out / f"video-{size}-{label}.png")
                    results.setdefault(name, {}).setdefault(size, {})[label] = page.evaluate(MEASURE)
                pairs.append((name, size, width, height, scale, scheme, shots))
            context.close()
        # The comparison sheets load only the two images, as data URIs.
        sheet = browser.new_page(viewport={"width": 1400, "height": 900})
        for name, size, width, height, scale, scheme, shots in pairs:
            img = lambda f: "data:image/png;base64," + base64.b64encode(f.read_bytes()).decode()
            sheet.set_content(
                "<body style='margin:0;font:600 20px system-ui;background:#fff;color:#111'>"
                f"<p style='margin:12px'>Before: main, {width}x{height} CSS px at {scale}x, {scheme} scheme</p><img src='{img(shots['before'])}' style='display:block;max-width:100%;outline:1px solid #999'>"
                f"<p style='margin:12px'>After: this pull request, same window</p><img src='{img(shots['after'])}' style='display:block;max-width:100%;outline:1px solid #999'>"
                "</body>",
                wait_until="load",
            )
            sheet.screenshot(path=out / f"compare-{name}-{size}.png", full_page=True)
        browser.close()

    (out / "metrics.json").write_text(json.dumps(results, indent=2))
    lines = ["| Page | Size | Overflow before / after (px) | Content width before / after | Video before / after | Video scale after | Video height, % of window (after) | Widest text line, chars before / after | Brand left / content left (after) |", "|---|---|---|---|---|---|---|---|---|"]
    for name, sizes in results.items():
        for size, pair in sizes.items():
            b, a = pair["before"], pair["after"]
            content = lambda m: (m["main"] or {}).get("width")
            video = lambda m: f"{m['video']['width']}x{m['video']['height']}" if m["video"] else "none"
            content_left = (a["heading"] or a["main"] or {}).get("left")
            share = a["video_share_of_window_height"]
            lines.append(f"| {name} | {size} | {b['overflow']} / {a['overflow']} | {content(b)} / {content(a)} | {video(b)} / {video(a)} | {a['video_scale'] or ''} | {'' if share is None else share} | {b['widest_line_chars']} / {a['widest_line_chars']} | {(a['brand'] or {}).get('left')} / {content_left} |")
    problems = [f"{name} {size} {label}: overflow {m['overflow']}px {m['offenders']}" for name, sizes in results.items() for size, pair in sizes.items() for label, m in pair.items() if m["overflow"] > 0 or m["offenders"]]
    lines += ["", "Horizontal overflow: " + ("none" if not problems else "; ".join(problems))]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    # Annotations reach reviewers who cannot open the run artifact.
    for name, sizes in results.items():
        cells = []
        for size, pair in sizes.items():
            b, a = pair["before"], pair["after"]
            cells.append(f"{size}: overflow {b['overflow']}/{a['overflow']}, heading font {b['heading_font_loaded']}/{a['heading_font_loaded']}, header {b.get('header_height')}/{a.get('header_height')}px, page {b.get('page_background')}/{a.get('page_background')}")
        print(f"::notice title=screenshots {name} (before/after)::" + "; ".join(cells))
    if problems:
        print("::warning title=horizontal overflow::" + "; ".join(problems)[:900])
    print("\n".join(lines))


if __name__ == "__main__":
    main()
