"""Photograph two builds of the site at the same sizes, for review.

    python3 .github/scripts/site_screenshots.py BEFORE_PORT AFTER_PORT

Temporary, for the full-width layout pull request. Local web servers on
BEFORE_PORT and AFTER_PORT of 127.0.0.1 serve the built site of the base and
of the pull request. Each page is loaded
in Chromium with the same window, light colour scheme, reduced motion and no
network access beyond the two local servers, so the only difference between a
pair is the change itself. Writes one PNG per build and size, a side by side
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
    ("390-mobile", 390, 844, 1),
    ("768-tablet", 768, 1024, 1),
    ("1366-laptop", 1366, 768, 1),
    ("1920-desktop", 1920, 1080, 1),
    ("2560-desktop", 2560, 1440, 1),
    ("1280-zoom-200", 640, 400, 2),
]
PAGES = [
    ("home", "/"),
    ("install", "/docs/installation/"),
    ("diagnosis", "/personal-network-diagnosis/"),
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
  const p = document.querySelector('main .prose > p, #content.home .signal-lane p');
  const video = document.querySelector('.home-demo video');
  const tile = document.querySelector('.home-symptoms li');
  const paragraph = p ? Math.round(p.getBoundingClientRect().width / (parseFloat(getComputedStyle(p).fontSize) * 0.5)) : null;
  return {
    viewport: vw,
    overflow: doc.scrollWidth - vw,
    offenders,
    brand: box(document.querySelector('.brand')),
    nav: box(document.querySelector('.topnav')),
    main: box(document.querySelector('main')),
    heading: box(document.querySelector('main h1')),
    video: box(video),
    video_scale: video ? Math.round(video.getBoundingClientRect().width / 1100 * 100) / 100 : null,
    video_fits_window: video ? video.getBoundingClientRect().height <= window.innerHeight : null,
    tile: box(tile),
    paragraph_ch_approx: paragraph,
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
        for size, width, height, scale in SIZES:
            context = browser.new_context(
                viewport={"width": width, "height": height},
                device_scale_factor=scale,
                color_scheme="light",
                reduced_motion="reduce",
                locale="en-US",
                timezone_id="UTC",
            )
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
                    results.setdefault(name, {}).setdefault(size, {})[label] = page.evaluate(MEASURE)
                pairs.append((name, size, width, height, scale, shots))
            context.close()
        # The comparison sheets load only the two images, as data URIs.
        sheet = browser.new_page(viewport={"width": 1400, "height": 900})
        for name, size, width, height, scale, shots in pairs:
            img = lambda f: "data:image/png;base64," + base64.b64encode(f.read_bytes()).decode()
            sheet.set_content(
                "<body style='margin:0;font:600 20px system-ui;background:#fff;color:#111'>"
                f"<p style='margin:12px'>Before: main, {width}x{height} CSS px at {scale}x</p><img src='{img(shots['before'])}' style='display:block;max-width:100%;outline:1px solid #999'>"
                f"<p style='margin:12px'>After: this pull request, same window</p><img src='{img(shots['after'])}' style='display:block;max-width:100%;outline:1px solid #999'>"
                "</body>",
                wait_until="load",
            )
            sheet.screenshot(path=out / f"compare-{name}-{size}.png", full_page=True)
        browser.close()

    (out / "metrics.json").write_text(json.dumps(results, indent=2))
    lines = ["| Page | Size | Overflow before / after (px) | Content width before / after | Video before / after | Video scale after | Brand left / content left (after) |", "|---|---|---|---|---|---|---|"]
    for name, sizes in results.items():
        for size, pair in sizes.items():
            b, a = pair["before"], pair["after"]
            content = lambda m: (m["main"] or {}).get("width")
            video = lambda m: f"{m['video']['width']}x{m['video']['height']}" if m["video"] else "none"
            content_left = (a["heading"] or a["main"] or {}).get("left")
            lines.append(f"| {name} | {size} | {b['overflow']} / {a['overflow']} | {content(b)} / {content(a)} | {video(b)} / {video(a)} | {a['video_scale'] or ''} | {(a['brand'] or {}).get('left')} / {content_left} |")
    problems = [f"{name} {size} {label}: overflow {m['overflow']}px {m['offenders']}" for name, sizes in results.items() for size, pair in sizes.items() for label, m in pair.items() if m["overflow"] > 0 or m["offenders"]]
    lines += ["", "Horizontal overflow: " + ("none" if not problems else "; ".join(problems))]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
