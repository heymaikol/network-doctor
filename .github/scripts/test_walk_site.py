"""Pages with one defect each, which the keyboard walk has to notice. Needs Firefox, as the walk does."""

import contextlib
import functools
import http.server
import io
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest.mock import patch

import walk_site

STYLE = ":focus-visible { outline: 3px solid #05c; }"
PRINT = "@media print { main details::details-content { content-visibility: visible; } }"
SCRIPT = """<script>const parts = [...document.querySelectorAll("details")], opened = [];
addEventListener("beforeprint", () => { for (const d of parts) if (!d.open) { opened.push(d); d.open = true; } });
addEventListener("afterprint", () => { for (const d of opened.splice(0)) d.open = false; });</script>"""
OLD_FIREFOX = 'user_pref("layout.css.details-content.enabled", false);\n'  # as before 143


def page(body, style=STYLE):
    return f"<!doctype html><html lang=en><title>Page</title><style>{style}</style><main>{body}</main></html>"


def walk(files, prefs="", sizes=walk_site.SIZES[:1]):
    """What the walk says about each page of a site."""
    with tempfile.TemporaryDirectory() as site, contextlib.redirect_stdout(io.StringIO()) as out, \
         patch.object(walk_site, "SIZES", sizes), patch.object(walk_site, "PREFS", walk_site.PREFS + prefs):
        for name, text in files.items():
            Path(site, name + ".html").write_text(text)
        status = walk_site.main(site, [])
    found = {}
    for line in out.getvalue().splitlines()[2:-1]:
        if line.startswith("      "):
            found[name].append(line.strip())
        else:
            name = line.split()[1].removesuffix(".html")
            found.setdefault(name, [])
    assert status == any(found.values()), out.getvalue()
    return found


class WalkTest(unittest.TestCase):
    def test_forms(self):
        lost = """<a href="#">First</a><{0} aria-label="lost" onfocus="document.querySelector('a').focus()"></{0}>"""
        trap = """<input aria-label="trap" onkeydown="if (event.key === 'Tab') event.preventDefault()">"""
        # Each of the two hands the focus to the other one.
        pair = "".join(f"""<button id="{a}" onkeydown="if (event.key === 'Tab') {{ event.preventDefault(); {b}.focus() }}">{a}</button>""" for a, b in ("xy", "yx"))
        found = walk({
            "pair": page('<a href="#">Before</a>' + pair + '<a href="#">After</a>'),
            "last-pair": page('<a href="#">Before</a>' + pair),
            "form": page("""<label>Name <input></label> <select><option>One</select> <textarea></textarea>
              <input type="date"> <label><input type="radio" name="r"> A</label> <label><input type="radio" name="r"> B</label>
              <input type="hidden"> <fieldset disabled><input></fieldset> <div inert><input></div> <button>Send</button>"""),
            **{tag: page(lost.format(tag)) for tag in ("input", "select", "textarea")},
            "trap": page(trap + '<a href="#">After</a>'),
            "last-trap": page('<a href="#">Before</a>' + trap),
        })
        self.assertEqual(found.pop("form"), [])
        self.assertIn("'After' is not reached", found["trap"])
        self.assertIn("'After' is not reached", found["pair"])
        for name in ("pair", "last-pair"):  # forwards and backwards
            self.assertEqual({w for w in found.pop(name) if "goes back" in w}, {f"the focus goes back to {b!r}, not out of the page" for b in "xy"}, name)
        for name in ("trap", "last-trap"):
            self.assertIn("'trap' does not let the focus go", found.pop(name), name)
        for tag, wrong in found.items():
            self.assertIn("'lost' is not reached", wrong, tag)

    def test_focus_that_nobody_sees(self):
        link = '<a href="#">Link</a>'
        found = walk({
            "seen": page(link),
            "none": page(link, "a { outline: none; }"),
            "transparent": page(link, "a:focus { outline: 3px solid transparent; }"),
            "clear": page(link, "a:focus { outline: 3px solid color(srgb 0 0 1 / 0); }"),
            "faded": page(link, STYLE + "a { opacity: 0; }"),
            "shadow": page(link, "a { outline: none; box-shadow: 0 0 0 3px #05c; }"),
            "always": page(link, "a { outline: 3px solid #05c; }"),
            "white-on-white": page(link, STYLE + "a:focus-visible { outline-color: white; }"),
            "faint": page(link, STYLE + "a:focus-visible { outline-color: rgb(0 85 204 / 0.1); }"),
            "cut-off-by-its-box": page(f'<div style="overflow: hidden; width: max-content">{link}</div>', STYLE + "a { display: block; }"),
        }, sizes=walk_site.SIZES)
        self.assertEqual(found.pop("seen"), [])
        for name, wrong in found.items():
            self.assertEqual(wrong.count("'Link' does not show the focus"), 4, name)  # at both heights, forwards and backwards

    def test_focus_that_only_some_walks_lose(self):
        link, clear = '<a href="#">Link</a>', ":focus-visible { outline-color: transparent; }"
        turn = """<script>addEventListener("keydown", e => { document.body.className = e.shiftKey ? "back" : "forth"; });</script>"""
        found = walk({
            "low": page(link, STYLE + f"@media (max-height: 430px) {{ {clear} }}"),
            "tall": page(link, STYLE + f"@media (min-height: 430px) {{ {clear} }}"),
            "forth": page(link + turn, STYLE + ".forth " + clear),
            "back": page(link + turn, STYLE + ".back " + clear),
            "seen": page(link + turn),
        }, sizes=walk_site.SIZES)
        self.assertEqual(found.pop("seen"), [])
        for name, wrong in found.items():
            self.assertEqual(wrong, ["'Link' does not show the focus"] * 2, name)

    def test_controls_for_a_mouse_only(self):
        link, box = '<a href="#">Link</a>', '<div onclick="{}"><button aria-label="Mouse">Mouse</button></div>'
        passes_on = "if (event.target.matches('button')) this.className = 'used'"
        found = walk({
            "link": page(link + '<a href="#" tabindex="-1">Mouse</a>'),
            "button": page(link + '<button tabindex="-1">Mouse</button>'),
            "text": page(link + '<span onclick="history.back()">Mouse</span>'),
            "box": page(link + box.format("this.className = 'used'")),
            "box-but-not-its-button": page(link + box.format("if (!event.target.closest('button')) this.className = 'used'")),
            "box-that-asks-where": page(link + box.format("if (event.target === this && event.clientX > 0 && event.clientY > 0) this.className = 'used'")),
            "box-that-leaves": page(link + box.format("if (!event.target.closest('button')) location.href = 'link.html'")),
            "box-that-goes-back": page(link + box.format("if (event.target === this) history.back()")),
            "box-with-a-lost-button": page(link + box.format(passes_on).replace("<button", '<button tabindex="-1"')),
            "passes-on": page(link + box.format(passes_on) + box.format(passes_on)),
            "heading": page(link + '<h2 tabindex="-1">A place a link can point at</h2>'),
        })
        self.assertEqual(found.pop("heading"), [])
        self.assertEqual(found.pop("passes-on"), [])
        self.assertEqual(len(found["box-with-a-lost-button"]), 4)  # the box and the button, on both walks
        for name, wrong in found.items():
            self.assertEqual({"'Mouse' is not reached"}, set(wrong), name)

    def test_link_into_a_closed_part(self):
        script = Path(__file__).parents[2].joinpath("site/assets/disclose.js").read_text()
        part = '<details><summary>Part</summary><h3 id="{}">Title</h3><p>Text</p></details>'
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile, walk_site.Browser(profile, "http://127.0.0.1/") as browser:
            for name, link in (("deep-dive", "deep-dive"), ("deep-dive", "deep%2Ddive"), ("100%25", "100%25"), ("100%", "100%"), ("100%", "100%25")):
                html = page(part.format(name)) + f"<script>{script}</script>"
                browser.call("WebDriver:Navigate", url="about:blank")  # or only the part after the # changes, on the same page
                browser.call("WebDriver:Navigate", url="data:text/html," + urllib.parse.quote(html) + "#" + link)
                got = browser.js("return [document.querySelector('details').open, document.activeElement.id]")
                self.assertEqual(got, [True, name], link)

    def test_second_click_keeps_the_place(self):
        script = Path(__file__).parents[2].joinpath("site/assets/disclose.js").read_text(encoding="utf-8")
        html = ('<!doctype html><main class="prose"><a id="go" href="#old">Go</a><p style="height: 3000px">Text</p><a id="old"></a>'
                f'<details><summary><h2>Title</h2></summary><p style="height: 3000px">Text</p></details></main><script>{script}</script>')
        click = ("scrollTo(0, 0); document.querySelector('details').open = false; const go = document.getElementById('go'); go.focus();"
                 "go.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true, ctrlKey: arguments[0]}));")
        place = "return [document.activeElement.localName, document.querySelector('details').open]"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile, walk_site.Browser(profile, "http://127.0.0.1/") as browser:
            browser.call("WebDriver:Navigate", url="data:text/html;charset=utf-8," + urllib.parse.quote(html))
            for turn in ("first", "second", "third"):
                browser.js(click.replace("arguments[0]", "false"))
                time.sleep(.3)
                self.assertEqual(browser.js(place), ["summary", True], turn)
            # Ctrl opens a new tab. This page stays as it is.
            browser.js(click.replace("arguments[0]", "true").replace("go.dispatchEvent", "addEventListener('click', e => e.preventDefault(), {once: true}); go.dispatchEvent"))
            time.sleep(.3)
            self.assertEqual(browser.js(place), ["a", False], "with Ctrl")

    def test_closed_parts_on_paper(self):
        part = "<details><summary>Part</summary><p>Text</p></details>"
        pages = {"both": page(part + SCRIPT, STYLE + PRINT), "script": page(part + SCRIPT),
                 "style": page(part, STYLE + PRINT), "neither": page(part),
                 "stays-open": page(part + SCRIPT.replace("d.open = false", ""), STYLE + PRINT)}
        missing, no_script = "'Part' is missing on paper", "an older browser prints closed parts or leaves them open"
        new = {"both": [], "script": [missing], "style": [no_script], "neither": [missing, no_script], "stays-open": [no_script]}
        old = new | {"script": [], "style": [missing, no_script]}
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile, walk_site.Browser(profile, "http://127.0.0.1/") as browser:
            knows_style = browser.js("return CSS.supports('selector(::details-content)')")
        self.assertEqual(walk(pages), new if knows_style else old)
        self.assertEqual(walk(pages, OLD_FIREFOX), old)

    def test_page_that_lost_its_content(self):
        link = '<a href="#">Link</a>'
        found = walk({
            "whole": page(link),
            "no-main": page(link).replace("main>", "div>"),
            "empty-main": page("").replace("<main>", link + "<main>"),
            "no-layout": f"<style>{STYLE}</style><h1>Page</h1>{link}",
            "nothing": "",
            "about-redirects": page(link + '<code>http-equiv="refresh"</code>').replace("main>", "div>"),
            "about-google": page(link).replace("<main>", "google-site-verification: <main>"),
            "google": "google-site-verification: google.html",
            "google-other": "google-site-verification: google.html",
        })
        self.assertEqual(found.pop("whole"), [])
        self.assertEqual(found.pop("about-google"), [])
        self.assertEqual(set(found), {"no-main", "empty-main", "no-layout", "nothing", "about-redirects", "google-other"})
        for name, wrong in found.items():
            self.assertIn("has no main part, or nothing in it", wrong, name)

    def test_page_that_sends_the_reader_on(self):
        whole = page('<a href="#">Link</a>')
        to = '<!doctype html><html lang=en><meta http-equiv="refresh" content="{}"></html>'
        found = walk({
            "whole": whole,
            "about-redirects": page('<a href="#">Link</a> <code>&lt;meta http-equiv="refresh"&gt;</code>'),
            "at-once": to.format("0; url=whole.html"),
            "later": whole + '<meta http-equiv="refresh" content="60; url=whole.html">',
            "script": whole + "<script>location.replace('whole.html')</script>",
            "while-walked": page("""<a href="#">Link</a> <button onfocus="location.replace('whole.html')">Next</button>"""),
            "same-page": whole + "<script>location.hash = 'part'</script>",
        })
        for name in ("whole", "about-redirects", "same-page"):
            self.assertEqual(found.pop(name), [], name)
        self.assertEqual(found.pop("while-walked").count("went to another page during the walk"), 2)
        self.assertEqual(found, dict.fromkeys(("at-once", "later", "script"), ["sends the reader on to another page"] * 2))

    def test_nothing_from_outside(self):
        asked = []

        class Outside(http.server.BaseHTTPRequestHandler):  # another address, on this computer
            def do_GET(self):
                asked.append(self.path)
                self.send_error(404)

            def log_message(self, *_):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Outside) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            away = f"http://127.0.0.1:{server.server_port}/"
            found = walk({"asks": page(f"""<a href="#">Link</a> <img src="{away}picture" alt=""> <iframe src="{away}frame" tabindex="-1" hidden></iframe>
              <link rel="stylesheet" href="{away}style"><script src="{away}script"></script><script>fetch("{away}data", {{mode: "no-cors"}}).catch(() => 0)</script>""")})
            server.shutdown()
        self.assertEqual((found, asked), ({"asks": []}, []))

    def test_start_that_fails(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
            browser = walk_site.Browser(profile, "http://127.0.0.1/")
            with patch.object(browser, "_read", side_effect=SystemExit("no greeting")), self.assertRaises(SystemExit):
                browser.__enter__()
            self.assertIsNotNone(browser.process.returncode)

    def test_server_ends_with_the_walk(self):
        class NoBrowser:
            version = "none"

            def __init__(self, _, address):
                self.address = "127.0.0.1", urllib.parse.urlsplit(address).port

            def __enter__(self):
                asked.append(self.address)
                socket.create_connection(self.address, 5).close()
                if fails:
                    raise SystemExit("no browser")
                return self

            def __exit__(self, *_):
                pass

        for fails in (False, True):
            with self.subTest(fails=fails), tempfile.TemporaryDirectory() as site, contextlib.redirect_stdout(io.StringIO()):
                asked, before = [], set(threading.enumerate())
                with patch.object(walk_site, "Browser", NoBrowser), patch.object(walk_site, "SIZES", ()), \
                        self.assertRaises(SystemExit) if fails else contextlib.nullcontext():
                    walk_site.main(site, ["index.html"])
                with self.assertRaises(OSError):
                    socket.create_connection(asked[0], 5).close()
                for thread in set(threading.enumerate()) - before:
                    thread.join(5)
                    self.assertFalse(thread.is_alive(), thread.name)

    def test_names_what_it_leaves_out(self):
        for name, says in (("google", "google.html"), ("page", "nothing")):
            with tempfile.TemporaryDirectory() as site, contextlib.redirect_stdout(io.StringIO()) as out:
                Path(site, "index.html").write_text(page('<a href="#">Link</a>'))
                Path(site, name + ".html").write_text("google-site-verification: google.html")
                walk_site.main(site, [])
            self.assertEqual(out.getvalue().splitlines()[0], "left out, not a page: " + says)


if __name__ == "__main__":
    unittest.main()
