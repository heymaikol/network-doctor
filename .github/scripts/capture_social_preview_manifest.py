"""Private Linux preview manifest. Run in the preview worktree: script stock|candidate."""
import base64
import hashlib
from html.parser import HTMLParser
import json
import os
import re
import stat
import sys
import xml.etree.ElementTree as ET

ORIGIN = "https://networkdoctor.dev"
IMAGE_PATH = "assets/social-preview.png"
IMAGE = ORIGIN + "/" + IMAGE_PATH
ALT = "Network Doctor: Find where your connection breaks. A magnifier highlights a broken link in a network diagram."
VERIFY_PATH = "google4c08dfd4811462e1.html"
PAGES = (
    "/",
    "/docs/installation/",
    "/docs/reasoning-fuzzer-campaign/",
    "/docs/reasoning-fuzzer/",
    "/docs/reference/",
    "/docs/release-notes-v2/",
    "/docs/scenario-lab/",
    "/docs/simulation-challenge/",
    "/docs/simulation-hunts/",
    "/docs/simulation-scenarios/",
    "/docs/simulation/",
    "/docs/validation/",
    "/personal-network-diagnosis/",
    "/wiki/Architecture/",
    "/wiki/Challenge-Mode/",
    "/wiki/DNS-Server-Not-Responding/",
    "/wiki/Development-and-Contributing/",
    "/wiki/Documentation-Map/",
    "/wiki/Getting-Started/",
    "/wiki/How-Network-Doctor-Works/",
    "/wiki/Hunts-and-Triage/",
    "/wiki/Internet-Keeps-Disconnecting/",
    "/wiki/Ping-Works-but-Websites-Wont-Load/",
    "/wiki/Simulator-Overview/",
    "/wiki/Troubleshooting-and-FAQ/",
    "/wiki/Understanding-Your-Diagnosis/",
    "/wiki/VPN-Connected-but-Websites-Wont-Load/",
    "/wiki/WiFi-Connected-but-No-Internet/",
)
EXPECTED = sorted([ORIGIN + p for p in PAGES] + [ORIGIN + "/" + VERIFY_PATH])
TAGS = (("property", "og:image:alt"), ("name", "twitter:image:alt"))
ATTRIBUTES = {"og:image": "property", "twitter:image": "property", **{key: attr for attr, key in TAGS}}
KEYS = tuple(ATTRIBUTES)
IMAGE_SHA = "399941c0eed141548f2b74ba7871dd53248f24dd460ebb7bfc083dc8e96d71af"
VERIFY_SHA = "e4b4181f817fc6ae9071b4cfd5b8e09fb05364343a37c33ad12de14b02f1b7d3"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
sha = lambda data: hashlib.sha256(data).hexdigest()


def require(good):
    if not good:
        raise ValueError("generated preview failed a pinned manifest check")


def read(root, rel, cap):
    parts = rel.split("/")
    require(all(x and x not in (".", "..") for x in parts))
    parent = os.dup(root)
    try:
        for part in parts[:-1]:
            child = os.open(part, DIR, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], FILE, dir_fd=parent)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= cap)
            data = f.read(cap + 1)
            latest = os.fstat(f.fileno())
            require(len(data) == info.st_size == latest.st_size and
                    latest.st_mtime_ns == info.st_mtime_ns and latest.st_ctime_ns == info.st_ctime_ns)
        return data
    finally:
        os.close(parent)


class Metadata(HTMLParser):
    def __init__(self, source):
        super().__init__(convert_charrefs=True)
        self.values = {k: [] for k in KEYS}
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag != "meta":
            return
        matched = [(k, v) for k, v in attrs if k in ("name", "property") and v in self.values]
        if matched:
            keys = [k for k, _ in attrs]
            require(len(matched) == 1 and len(keys) == len(set(keys)))
            data = dict(attrs)
            require(("name" in data) != ("property" in data))
            attr, key = matched[0]
            require(attr == ATTRIBUTES[key])
            self.values[key].append(data.get("content"))


def page(root, path, candidate):
    rel = path.lstrip("/") + "index.html"
    raw = read(root, rel, 2 << 20)
    text = raw.decode("utf-8")
    heads = re.findall(r"<head\b[^>]*>.*?</head>", text, re.S | re.I)
    require(len(heads) == 1 and re.search(r"<body\b[^>]*>.*</body>", text, re.S | re.I) is not None)
    head = Metadata(heads[0]).values
    counts = {key: len(head[key]) for key in KEYS}
    require(all(head[key] == [IMAGE] for key in KEYS[:2]))
    require(all(head[key] == ([ALT] if candidate else []) for _, key in TAGS))
    # Match the existing V2 exact emitted lines, not generic meta normalization.
    stripped = raw
    for attr, key in TAGS:
        tag = f'<meta {attr}="{key}" content="{ALT}" />'.encode("utf-8")
        pattern = rb"(?m)^[ \t]*" + re.escape(tag) + rb"[ \t]*\r?\n"
        stripped, n = re.subn(pattern, b"", stripped)
        require(n == int(candidate))
    return {"url": ORIGIN + path, "path": rel, "raw": sha(raw),
            "without_alt": sha(stripped), "counts": counts}


def collect(mode):
    require(mode in ("stock", "candidate") and len(PAGES) == 28 and len(set(EXPECTED)) == 29)
    root = os.open("_site", DIR)
    try:
        xml = read(root, "sitemap.xml", 16384)
        require(re.search(rb"<!\s*(?:doctype|entity)\b", xml, re.I) is None)
        ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
        tree = ET.fromstring(xml)
        require(tree.tag == ns + "urlset" and len(tree) == len(EXPECTED))
        got = []
        for entry in tree:
            loc = entry.findall(ns + "loc")
            require(entry.tag == ns + "url" and len(loc) == 1 and len(loc[0]) == 0 and loc[0].text is not None)
            got.append(loc[0].text)
        require(sorted(got) == EXPECTED)
        verification = sha(read(root, VERIFY_PATH, 16384))
        social = sha(read(root, IMAGE_PATH, 8 << 20))
        require(verification == VERIFY_SHA and social == IMAGE_SHA)
        return {"schema": 2, "mode": mode, "content_count": len(PAGES),
                "sitemap_count": len(got), "sitemap_url_set": sha(("\n".join(EXPECTED) + "\n").encode()),
                "sitemap_raw": sha(xml), "sitemap_raw_base64": base64.b64encode(xml).decode("ascii"),
                "verification_file": verification,
                "social_image": social,
                "pages": [page(root, p, mode == "candidate") for p in PAGES]}
    finally:
        os.close(root)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        result = json.dumps(collect(sys.argv[1]), ensure_ascii=True, separators=(",", ":")) + "\n"
        require(len(result) < 40960)
    except (ValueError, OSError, ET.ParseError):
        # Do not echo artifact content, exception values, local paths, or env.
        raise SystemExit(1) from None
    sys.stdout.write(result)
