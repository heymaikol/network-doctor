"""Pages with one defect each, which the keyboard walk has to notice. Needs Firefox, as the walk does."""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import walk_site

STYLE = ":focus-visible { outline: 3px solid #05c; }"


def page(body, style=STYLE):
    return f"<!doctype html><html lang=en><title>Page</title><style>{style}</style><main>{body}</main></html>"


def walk(files, prefs=""):
    """What the walk says about each page of a site."""
    with tempfile.TemporaryDirectory() as site, contextlib.redirect_stdout(io.StringIO()) as out, \
         patch.object(walk_site, "SIZES", walk_site.SIZES[:1]), patch.object(walk_site, "PREFS", walk_site.PREFS + prefs):
        for name, text in files.items():
            Path(site, name + ".html").write_text(text)
        status = walk_site.main(site, [])
    found = {}
    for line in out.getvalue().splitlines()[1:-1]:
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
        found = walk({
            "form": page("""<label>Name <input></label> <select><option>One</select> <textarea></textarea>
              <input type="date"> <label><input type="radio" name="r"> A</label> <label><input type="radio" name="r"> B</label>
              <input type="hidden"> <fieldset disabled><input></fieldset> <div inert><input></div> <button>Send</button>"""),
            **{tag: page(lost.format(tag)) for tag in ("input", "select", "textarea")},
            "trap": page("""<input onkeydown="if (event.key === 'Tab') event.preventDefault()"> <a href="#">After</a>"""),
        })
        self.assertEqual(found.pop("form"), [])
        self.assertIn("'After' is not reached", found.pop("trap"))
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
        })
        self.assertEqual(found.pop("seen"), [])
        for name, wrong in found.items():
            self.assertIn("'Link' does not show the focus", wrong, name)


if __name__ == "__main__":
    unittest.main()
