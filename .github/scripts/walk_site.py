"""Walk every page of a built site with the keyboard, at 200 percent zoom.

    python3 .github/scripts/walk_site.py _site [docs/installation/ ...]

Presses Tab, and Shift+Tab, through each page in Firefox without a window and
opens every folded part with Enter on the way. A control that has the focus has
to be on the screen in full, show the focus and lie under nothing, and every
control has to be reached. Of a video, a box that scrolls or anything taller
than half the window a part is enough. Uses the browser's own page zoom, not a
style.
Needs Python and Firefox, nothing else, and stays on this computer.
"""

import functools
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# The window in pixels before the zoom. A link at the end of a page was cut off
# at the first height and whole at the second.
SIZES = ((1280, 814), (1280, 900))
ZOOM = 2
PREFS = """
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("termsofuse.bypassNotification", true);
user_pref("general.smoothScroll", false);
"""
TAB, ENTER, SHIFT = "\ue004", "\ue007", "\ue008"

NAME = """const name = e => (e.ariaLabel || e.labels?.[0]?.innerText || e.innerText || e.tagName).trim().slice(0, 50);
"""
CONTROLS = """const controls = [...document.querySelectorAll(
  'a[href], button, input, select, textarea, summary, video[controls], [tabindex]')].filter(e =>
  e.tabIndex >= 0 && !e.matches(':disabled') && !e.closest('[inert]') && e.checkVisibility({visibilityProperty: true}));
// Tab stops at one radio button of a group.
const group = e => e.type === 'radio' && e.name ? controls.filter(o => o.type === 'radio' && o.name === e.name && o.form === e.form) : [e];
const missed = controls.filter(e => !group(e).some(o => 'walked' in o.dataset));
"""
# An outline that is there without the focus as well does not show the focus.
OUTLINE = """const outline = e => { const s = getComputedStyle(e); return [s.outlineStyle, s.outlineWidth, s.outlineColor].join(' '); };
"""
FOCUS = """const e = document.activeElement;
if (!e || e === document.body || e === document.documentElement) return null;
const label = e.matches('a, button, summary, input, select');
const known = 'walked' in e.dataset, same = e.dataset.walked === 'last', rects = [...e.getClientRects()], wrong = [];
for (const o of document.querySelectorAll('[data-walked=last]')) o.dataset.walked = '';
e.dataset.walked = 'last';
const inside = r => r.top >= -1 && r.left >= -1 && r.right <= innerWidth + 1 && r.bottom <= innerHeight + 1;
for (const r of rects) {
  const top = Math.max(r.top, 0), bottom = Math.min(r.bottom, innerHeight);
  if (label && r.height <= innerHeight / 2 && !inside(r) || bottom - top < Math.min(r.height, 40) - 1) {
    wrong.push(`is cut off, from ${Math.round(r.top)} to ${Math.round(r.bottom)} of ${innerHeight}`);
    break;
  }
  const hit = document.elementFromPoint((r.left + r.right) / 2, (top + bottom) / 2);
  if (!hit || !e.contains(hit) && !hit.contains(e)) { wrong.push('is covered'); break; }
}
if (!rects.length) wrong.push('has no place on the page');
const shows = x => { const s = getComputedStyle(x);
  return s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0 && !/^rgba.*, 0[)]$|[/] 0[)]$/.test(s.outlineColor)
    && x.checkVisibility({opacityProperty: true}) && outline(x) !== x.dataset.bare; };
const video = e.tagName === 'VIDEO';
// Inside a video the focus is on one of the browser's own buttons.
if (!shows(e) && !(video && (shows(e.parentElement) || !e.matches(':focus-visible')))) wrong.push('does not show the focus');
return {name: name(e), known, same, wrong, folded: e.tagName === 'SUMMARY' && !e.parentElement.open};"""


class Browser:
    """The few commands needed of Marionette, the remote control inside Firefox."""

    def __init__(self, profile):
        self.profile, self.process = profile, None

    def __enter__(self):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        Path(self.profile, "user.js").write_text(PREFS + f'user_pref("marionette.port", {port});\n')
        self.process = subprocess.Popen(
            ["firefox", "--headless", "--no-remote", "--profile", self.profile, "--marionette"],
            env=os.environ | {"MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"},  # for the zoom, which is no part of a page
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):
            try:
                self.socket = socket.create_connection(("127.0.0.1", port), timeout=30)
                break
            except OSError:
                time.sleep(0.25)
        else:
            self.process.kill()
            raise SystemExit("Firefox did not start")
        self.answers, self.number = self.socket.makefile("rb"), 0
        self._read()
        self.version = self.call("WebDriver:NewSession")["capabilities"]["browserVersion"]
        return self

    def __exit__(self, *_):
        self.answers.close()
        self.socket.close()
        self.process.kill()
        self.process.wait()

    def _read(self):
        size = b""
        while not size.endswith(b":"):
            byte = self.answers.read(1)
            if not byte:
                raise SystemExit("Firefox ended before it answered")
            size += byte
        return json.loads(self.answers.read(int(size[:-1])))

    def call(self, command, **arguments):
        self.number += 1
        message = json.dumps([0, self.number, command, arguments]).encode()
        self.socket.sendall(b"%d:" % len(message) + message)
        _, _, error, result = self._read()
        if error:
            raise SystemExit(f"Firefox, {command}: {error['error']}: {error['message']}")
        return result

    def js(self, code):
        return self.call("WebDriver:ExecuteScript", script=code, args=[])["value"]

    def press(self, *keys):
        steps = [{"type": "keyDown", "value": k} for k in keys] + [{"type": "keyUp", "value": k} for k in reversed(keys)]
        self.call("WebDriver:PerformActions", actions=[{"type": "key", "id": "keyboard", "actions": steps}])

    def show(self, address, width, height):
        """Open a page and zoom it, and return the size it then has."""
        self.call("WebDriver:Navigate", url=address)
        self.chrome("ZoomManager.zoom = 1")
        for _ in range(2):  # the window is larger than the page in it
            outer, inner = self.call("WebDriver:GetWindowRect"), self.js("return [innerWidth, innerHeight]")
            self.call("WebDriver:SetWindowRect", width=outer["width"] + width - inner[0], height=outer["height"] + height - inner[1])
        before = self.js("return [devicePixelRatio, innerWidth, innerHeight]")
        self.chrome(f"ZoomManager.zoom = {ZOOM}")
        want = [before[0] * ZOOM, width // ZOOM, height // ZOOM]
        for _ in range(100):
            now = self.js("return [devicePixelRatio, innerWidth, innerHeight]")
            if now == want:
                # The page may rearrange itself for the new width, one or two frames later.
                self.call("WebDriver:ExecuteAsyncScript", args=[],
                          script="requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(arguments[0])))")
                return f"{now[1]} x {now[2]}"
            time.sleep(0.02)
        raise SystemExit(f"{address}: the zoom gave {now}, not {want}")

    def chrome(self, code):
        self.call("Marionette:SetContext", value="chrome")
        self.js("const {ZoomManager} = window; " + code)
        self.call("Marionette:SetContext", value="content")


def on_paper(browser):
    """What a printed page leaves out: the text of a closed part, unless a style shows it on paper.

    Firefox before 143 does not know that style. There a script opens the parts for the print.
    """
    # First, while every part is as the page has it: every Firefox runs that script. It closes the parts again, but not the one that the reader has open.
    kept = browser.js("const parts = [...document.querySelectorAll('main details')], open = () => parts.map(d => d.open), first = open();"
                      "if (parts.length > 1) parts[0].open = true; const was = open();"
                      "dispatchEvent(new Event('beforeprint')); const all = open().every(Boolean); dispatchEvent(new Event('afterprint'));"
                      "const same = open().every((o, i) => o === was[i]); parts.forEach((d, i) => { d.open = first[i]; }); return all && same")
    old = not browser.js("return CSS.supports('selector(::details-content)')")
    if old:
        browser.js("dispatchEvent(new Event('beforeprint'))")
    browser.chrome("window.gBrowser.selectedBrowser.browsingContext.mediumOverride = 'print'")
    left_out = browser.js("return [...document.querySelectorAll('main details:not([open])')].filter(d => [...d.children].some(e =>"
                          "!e.matches('summary') && e.textContent.trim() && getComputedStyle(e).display !== 'none' && !e.checkVisibility()))"
                          ".map(d => d.querySelector('summary').textContent.trim().slice(0, 50))")
    browser.chrome("window.gBrowser.selectedBrowser.browsingContext.mediumOverride = ''")
    if old:
        browser.js("dispatchEvent(new Event('afterprint'))")
    return [f"{name!r} is missing on paper" for name in left_out] + ([] if kept else ["an older browser prints closed parts or leaves them open"])


def walk(browser, back):
    """Go through the page on the screen. Returns the number of stops and what is wrong."""
    wrong, stops, on_same = [], 0, 0
    browser.js(OUTLINE + "for (const e of document.querySelectorAll('body *')) e.dataset.bare = outline(e);")
    if back:
        browser.js("for (const d of document.querySelectorAll('details')) d.open = true;"
                   "const end = document.createElement('button'); end.id = 'walk-end'; end.style = 'position: fixed; opacity: 0';"
                   "document.body.append(end); end.focus();")  # a place to come from, so that the last control is walked too
    for _ in range(3000):
        browser.press(*((SHIFT, TAB) if back else (TAB,)))
        if back and not stops:
            browser.js("document.getElementById('walk-end')?.remove()")
        stop = browser.js(NAME + OUTLINE + FOCUS)
        if stop and stop["same"]:
            on_same += 1  # a video or a date has parts of its own, and keeps the focus while they are walked
            if on_same <= 20:
                continue
            wrong.append(f"{stop['name']!r} does not let the focus go")
            break
        if not stop or stop["known"]:
            break
        stops, on_same = stops + 1, 0
        wrong += [f"{stop['name']!r} {w}" for w in stop["wrong"]]
        if stop["folded"]:
            browser.press(ENTER)
            if browser.js("return !document.activeElement.parentElement.open"):
                wrong.append(f"{stop['name']!r} does not open with Enter")
    missed = browser.js(NAME + CONTROLS + "return missed.map(name)")
    return stops, wrong + [f"{m!r} is not reached" for m in missed]


def main(site, pages):
    root = Path(site).resolve()
    # Not a page: a redirect, and the line of text by which Google knows the site.
    pages = pages or sorted(str(p.relative_to(root)).removesuffix("index.html") for p in root.rglob("*.html")
                            if not (text := p.read_text()).startswith("google-site-verification:") and not re.search(r'http-equiv="refresh"', text))
    if not pages:
        raise SystemExit(f"no pages in {site}")
    if not shutil.which("firefox"):
        raise SystemExit("this check needs Firefox")

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=root))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    failed = 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        with Browser(profile) as browser:
            print(f"Firefox {browser.version}, zoom {ZOOM * 100} percent", flush=True)
            for page in pages:
                for width, height in SIZES:
                    for back in (False, True):
                        size = browser.show(f"http://127.0.0.1:{server.server_port}/{page.removeprefix('./')}", width, height)
                        paper = [] if back else on_paper(browser)  # before the walk opens a part
                        stops, wrong = walk(browser, back)
                        wrong += paper
                        if not browser.js("return document.querySelector('main')?.innerText.trim()"):
                            wrong.append("has no main part, or nothing in it")
                        if not stops:
                            wrong.append("no control was reached")
                        failed += bool(wrong)
                        print(f"{'FAIL' if wrong else 'ok'}  {page}  {size}  {'Shift+Tab' if back else 'Tab'}, {stops} stops", flush=True)
                        for line in wrong:
                            print("      " + line)
    print(f"{failed} of {len(pages) * len(SIZES) * 2} walks failed")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
