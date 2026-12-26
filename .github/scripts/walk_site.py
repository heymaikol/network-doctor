"""Walk every page of a built site with the keyboard, at 200 percent zoom.

    python3 .github/scripts/walk_site.py _site [docs/installation/ ...]

Presses Tab, and Shift+Tab, through each page in Firefox without a window and
opens every folded part with Enter on the way. A control that has the focus has
to be on the screen in full, show the focus and lie under nothing, and every
control has to be reached. Of a video, a box that scrolls or anything taller
than half the window a part is enough. Uses the browser's own page zoom, not a
style.
Needs Python and Firefox, nothing else. The proxy settings below send every other
web address, asked for by a page or by Firefox itself, to a port where nothing
listens. That is no general lock on the network.
"""

import functools
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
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
user_pref("network.dns.disablePrefetch", true);
user_pref("network.proxy.type", 2);
user_pref("network.proxy.allow_bypass", false);
user_pref("network.proxy.allow_hijacking_localhost", true);
user_pref("network.proxy.failover_direct", false);
"""
# All that is not under the address of the site goes to a port where nothing listens.
ONLY = "data:,function FindProxyForURL(url) {{ return url.startsWith('{0}') ? 'DIRECT' : 'PROXY 127.0.0.1:1'; }}"
TAB, ENTER, SHIFT = "\ue004", "\ue007", "\ue008"

NAME = """const name = e => (e.ariaLabel || e.labels?.[0]?.innerText || e.innerText || e.tagName).trim().slice(0, 50);
"""
CONTROLS = """// These need the keyboard. One that is taken out of its way, or never was in it, works for a mouse only.
const useful = 'a[href], button, input, select, textarea, summary, video[controls], audio[controls], [contenteditable=""], [contenteditable=true], [onclick]';
const controls = [...document.querySelectorAll(useful + ', [tabindex]')].filter(e =>
  (e.tabIndex >= 0 || e.matches(useful)) && !e.matches(':disabled') && !e.closest('[inert]') && e.checkVisibility({visibilityProperty: true}));
// Tab stops at one radio button of a group.
const group = e => e.type === 'radio' && e.name ? controls.filter(o => o.type === 'radio' && o.name === e.name && o.form === e.form) : [e];
const missed = controls.filter(e => !group(e).some(o => 'walked' in o.dataset));
"""
# A box around controls may only pass on the clicks on them. That one reads what was clicked, and a click on the box itself does nothing.
# ponytail: one click in a corner of the box, and only a change of the page, its address or the focus within 0.1 s counts, not a sound or a later answer of a server.
MISSED = """const done = arguments[0], passes = e => /\\btarget\\b/.test(e.getAttribute('onclick')) && e.querySelector('[data-walked]');
const wrong = missed.filter(e => !passes(e)).map(name), boxes = missed.filter(passes);
const state = () => [document.documentElement.outerHTML, location, scrollX, scrollY, controls.indexOf(document.activeElement)].join();
addEventListener('beforeunload', () => done([...wrong, ...boxes.map(name)]));  // the click left the page
const next = () => {
  if (!boxes.length) return done(wrong);
  boxes[0].scrollIntoView({block: 'nearest'});
  const before = state(), r = boxes[0].getBoundingClientRect();
  boxes[0].dispatchEvent(new MouseEvent('click', {cancelable: true, clientX: r.left + 1, clientY: r.top + 1}));
  setTimeout(() => { const box = boxes.shift(); if (state() !== before) wrong.push(name(box)); next(); }, 100);
};
next();"""
# An outline that is there without the focus as well does not show the focus.
OUTLINE = """const outline = e => { const s = getComputedStyle(e); return [s.outlineStyle, s.outlineWidth, s.outlineColor].join(' '); };
"""
FOCUS = """const e = document.activeElement;
if (!e || e === document.body || e === document.documentElement) return null;
const label = e.matches('a, button, summary, input, select');
const known = 'walked' in e.dataset, same = e.dataset.walked === 'last', rects = [...e.getClientRects()], wrong = [];
for (const o of document.querySelectorAll('[data-walked=last]')) o.dataset.walked = '';
for (const o of document.querySelectorAll('[data-ring]')) delete o.dataset.ring;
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
const shows = x => getComputedStyle(x).outlineStyle !== 'none' && outline(x) !== x.dataset.bare;
const media = e.matches('video, audio'), ring = [e, ...media ? [e.parentElement] : []].find(shows);
// Inside a video the focus is on one of the browser's own buttons.
if (!ring && !(media && !e.matches(':focus-visible'))) wrong.push('does not show the focus');
if (ring) ring.dataset.ring = '';
// Half of a ring one pixel wide, around the part that is on the screen.
const long = (from, to, end) => Math.max(0, Math.min(to, end) - Math.max(from, 0));
const enough = ring ? [...ring.getClientRects()].reduce((n, r) => n + long(r.left, r.right, innerWidth) + long(r.top, r.bottom, innerHeight), 0) : 0;
const box = (ring ?? e).getBoundingClientRect(), around = [box.left + scrollX - 20, box.top + scrollY - 20, box.width + 40, box.height + 40];
return {name: name(e), known, same, wrong, enough, around, folded: e.tagName === 'SUMMARY' && !e.parentElement.open};"""
# Runs in the window of the browser, which may take pictures of the page: how many pixels stand out, 3 to 1 or more, from the picture before.
PICTURE = """const [x, y, width, height, done] = arguments, canvas = window.document.createElementNS('http://www.w3.org/1999/xhtml', 'canvas');
window.gBrowser.selectedBrowser.browsingContext.currentWindowGlobal.drawSnapshot(new window.DOMRect(x, y, width, height), 1, 'white').then(image => {
  canvas.width = image.width; canvas.height = image.height;
  const draw = canvas.getContext('2d'); draw.drawImage(image, 0, 0);
  const now = draw.getImageData(0, 0, image.width, image.height).data, before = window.walkPicture;
  window.walkPicture = now;
  const line = c => (c /= 255) <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  const light = (d, i) => 0.2126 * line(d[i]) + 0.7152 * line(d[i + 1]) + 0.0722 * line(d[i + 2]) + 0.05;
  let count = 0;
  for (let i = 0; before && i < now.length; i += 4) {
    if (now[i] === before[i] && now[i + 1] === before[i + 1] && now[i + 2] === before[i + 2]) continue;
    const a = light(now, i), b = light(before, i);
    if (Math.max(a, b) >= 3 * Math.min(a, b)) count++;
  }
  done(count);
}, error => done(String(error)));"""


class Browser:
    """The few commands needed of Marionette, the remote control inside Firefox."""

    def __init__(self, profile, address):
        self.profile, self.address = profile, address
        self.process = self.socket = self.answers = None

    def __enter__(self):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        Path(self.profile, "user.js").write_text(
            PREFS + f'user_pref("marionette.port", {port});\nuser_pref("network.proxy.autoconfig_url", "{ONLY.format(self.address)}");\n')
        self.process = subprocess.Popen(
            ["firefox", "--headless", "--no-remote", "--profile", self.profile, "--marionette"],
            env=os.environ | {"MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"},  # for the zoom, which is no part of a page
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(120):
                try:
                    self.socket = socket.create_connection(("127.0.0.1", port), timeout=30)
                    break
                except OSError:
                    time.sleep(0.25)
            else:
                raise SystemExit("Firefox did not start")
            self.answers, self.number = self.socket.makefile("rb"), 0
            self._read()
            self.version = self.call("WebDriver:NewSession")["capabilities"]["browserVersion"]
        except BaseException:  # __exit__ runs only after a start that worked
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        for end in (self.answers, self.socket):
            if end:
                end.close()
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
        """Open a page and zoom it, and return the size it then has, or None if it sends the reader on."""
        # In a new tab, or a click that left the page before can still take this one away. It has a page to go back to.
        tab = self.call("WebDriver:NewWindow", type="tab", focus=True)["handle"]
        self.call("WebDriver:CloseWindow")
        self.call("WebDriver:SwitchToWindow", handle=tab)
        self.call("WebDriver:Navigate", url="data:,")
        self.call("WebDriver:Navigate", url=address)
        # A redirect starts when its page is there, and a script gives no answer until the next one is.
        if not self.on(address) or self.js("return !!document.querySelector('meta[http-equiv=refresh i]')") is not False:
            return None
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

    def on(self, address):
        return self.call("WebDriver:GetCurrentURL")["value"].split("#")[0] == address

    def outline_seen(self, around):
        """How many pixels of the outline the reader can tell from the page. A style alone does not know what lies under it."""
        self.call("Marionette:SetContext", value="chrome")
        self.call("WebDriver:ExecuteAsyncScript", script=PICTURE, args=around)
        self.call("Marionette:SetContext", value="content")
        self.js("const e = document.querySelector('[data-ring]'); e.dataset.style = e.getAttribute('style') ?? ''; e.style.setProperty('outline', 'none', 'important');")
        self.call("Marionette:SetContext", value="chrome")
        seen = self.call("WebDriver:ExecuteAsyncScript", script=PICTURE, args=around)["value"]
        self.call("Marionette:SetContext", value="content")
        self.js("const e = document.querySelector('[data-ring]'); e.setAttribute('style', e.dataset.style); delete e.dataset.style; delete e.dataset.ring;")
        return seen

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


def walk(browser, here, back):
    """Go through the page on the screen, whose address is here. Returns the number of stops and what is wrong."""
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
        if not stop:
            break  # out of the page, into the browser's own controls
        if stop["known"]:
            wrong.append(f"the focus goes back to {stop['name']!r}, not out of the page")
            break
        stops, on_same = stops + 1, 0
        if stop["enough"] and browser.outline_seen(stop["around"]) < stop["enough"]:
            stop["wrong"].append("does not show the focus")
        wrong += [f"{stop['name']!r} {w}" for w in stop["wrong"]]
        if stop["folded"]:
            browser.press(ENTER)
            if browser.js("return !document.activeElement.parentElement.open"):
                wrong.append(f"{stop['name']!r} does not open with Enter")
    if not browser.on(here):
        return stops, wrong + ["went to another page during the walk"]
    missed = browser.call("WebDriver:ExecuteAsyncScript", script=NAME + CONTROLS + MISSED, args=[])["value"]
    return stops, wrong + [f"{m!r} is not reached" for m in missed]


def main(site, pages):
    root = Path(site).resolve()
    if not pages:
        files = sorted(root.rglob("*.html"))
        # Not a page, only the line by which Google knows the site. The site has no redirects: one would fail, as nobody walks what it shows.
        left_out = [p for p in files if p.read_text().strip() == f"google-site-verification: {p.name}"]
        print("left out, not a page:", ", ".join(str(p.relative_to(root)) for p in left_out) or "nothing")
        pages = [str(p.relative_to(root)).removesuffix("index.html") for p in files if p not in left_out]
    if not pages:
        raise SystemExit(f"no pages in {site}")
    if not shutil.which("firefox"):
        raise SystemExit("this check needs Firefox")

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=root)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            failed, address = 0, f"http://127.0.0.1:{server.server_port}/"
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
                with Browser(profile, address) as browser:
                    print(f"Firefox {browser.version}, zoom {ZOOM * 100} percent", flush=True)
                    for page in pages:
                        for width, height in SIZES:
                            for back in (False, True):
                                here = address + urllib.parse.quote(page.removeprefix("./"))
                                size = browser.show(here, width, height)
                                if not size:
                                    failed += 1
                                    print(f"FAIL  {page}  not walked\n      sends the reader on to another page", flush=True)
                                    continue
                                # Before the walk, which opens parts and may end on another page.
                                wrong = [] if back else on_paper(browser)
                                if not browser.js("return document.querySelector('main')?.innerText.trim()"):
                                    wrong.append("has no main part, or nothing in it")
                                stops, lost = walk(browser, here, back)
                                wrong += lost
                                if not stops:
                                    wrong.append("no control was reached")
                                failed += bool(wrong)
                                print(f"{'FAIL' if wrong else 'ok'}  {page}  {size}  {'Shift+Tab' if back else 'Tab'}, {stops} stops", flush=True)
                                for line in wrong:
                                    print("      " + line)
        finally:
            server.shutdown()
            thread.join()
    print(f"{failed} of {len(pages) * len(SIZES) * 2} walks failed")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
