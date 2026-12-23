"""Private candidate-only Reference section collector. Run inside QA preview worktree."""
import base64
import gzip
import hashlib
from html.parser import HTMLParser
import json
import os
import re
import stat
import sys

REL = "docs/reference/index.html"
START = b'<h3 id="local-devices">Local devices</h3>'
STOP = b'<h3 id="ssh-credential-verification">SSH credential verification</h3>'
EXPECTED_BYTES = 680115
EXPECTED_SHA256 = "f8eecd6f493911b695441ee6edbd7b530ce6a45e066ae07ec9cd7ead93b5fdb2"
ASSETS = {
    "assets/style.css": ("99ebecb26b807a102ee06b8e8af6a35422a1f8f0089c7a685907447f8d7f9c8a", 1 << 20),
    "assets/docs.css": ("da9f42832e6566190bade2f90f2eb62953d3f4a043fbe2a9aefc8cd9e184d7dc", 1 << 20),
    "assets/network-doctor-logo-128.png": ("1fde55ab7e065eb8ed1c49bf3c75db6e854bd1820cdaa8dfd80b848c534a667f", 1 << 20),
    "assets/table-scroll.js": ("1ee12b6eb503039b5346132b8565b8f04d3c39a9b3b478d2ef5beda45a27d91f", 1 << 20),
    "assets/network-doctor-logo-32.png": ("a11cac057b62ed312e5e7c9c3556401cb6797065d04b070712537ca5b515181d", 1 << 20),
    "assets/favicon.ico": ("8fbea40c41992e896efb086ffec88911665562754fba930a6dcc02e730972636", 1 << 20),
    "assets/network-doctor-header.webp": ("8c08d08fa26a6838c09e6a64dc1904840341e190052ff26dc64a140457964f4c", 1 << 20),
    "assets/signal-serif.woff2": ("ce4b8463dd05870cc9bb082dc26200da6666377d3923f6d5c36965a3ad63fe51", 1 << 20),
    "assets/social-preview.png": ("399941c0eed141548f2b74ba7871dd53248f24dd460ebb7bfc083dc8e96d71af", 8 << 20),
}
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(value):
    if not value:
        raise ValueError("pinned reference evidence precondition")


def read(root, rel, cap):
    parts = rel.split("/")
    need(all(p and p not in (".", "..") for p in parts))
    parent = os.dup(root)
    try:
        for part in parts[:-1]:
            sub = os.open(part, DIR, dir_fd=parent)
            os.close(parent)
            parent = sub
        f = os.open(parts[-1], FILE, dir_fd=parent)
        with os.fdopen(f, "rb") as f:
            before = os.fstat(f.fileno())
            need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= cap)
            raw = f.read(cap + 1)
            after = os.fstat(f.fileno())
            need(len(raw) == before.st_size == after.st_size and
                 before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)
        return raw
    finally:
        os.close(parent)


class Structure(HTMLParser):
    def __init__(self, raw):
        super().__init__(convert_charrefs=True)
        self.ids = []
        self.images = []
        self.sheets = []
        self.feed(raw.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if data.get("id") in ("local-devices", "ssh-credential-verification"):
            self.ids.append((tag, data["id"]))
        if tag == "img":
            self.images.append(data.get("src"))
        if tag == "link" and data.get("rel") == "stylesheet":
            self.sheets.append(data.get("href"))


def hashes(raw):
    need(raw.count(START) == raw.count(STOP) == 1)
    start, end = raw.index(START), raw.index(STOP)
    lo, hi = raw.index(b"<body"), raw.index(b"</body>") + len(b"</body>")
    need(lo < start < end < hi and raw.count(b"</body>") == 1)
    local = raw[start:end]
    need(len(local) <= 32768 and re.search(rb"<h[1-3]\b", local[len(START):], re.I) is None)
    page, section = Structure(raw), Structure(local)
    need(page.ids == [("h3", "local-devices"), ("h3", "ssh-credential-verification")])
    need(page.images == ["/assets/network-doctor-logo-128.png"] and
         page.sheets == ["/assets/style.css", "/assets/docs.css"] and not section.images and not section.sheets)
    compressed = gzip.compress(local, compresslevel=9, mtime=0)
    need(len(compressed) <= 12288)
    return {
        "path": REL, "raw_sha256": sha(raw), "bytes": len(raw),
        "start": start, "stop": end,
        "full_prefix_sha256": sha(raw[:start]), "full_suffix_sha256": sha(raw[end:]),
        "body_prefix_sha256": sha(raw[lo:start]), "body_suffix_sha256": sha(raw[end:hi]),
        "section_sha256": sha(local), "section_bytes": len(local),
        "section_gzip_base64": base64.b64encode(compressed).decode("ascii"),
    }


if __name__ == "__main__":
    try:
        need(len(sys.argv) == 1)
        root = os.open("_site", DIR)
        try:
            raw = read(root, REL, 2 << 20)
            need(len(raw) == EXPECTED_BYTES and sha(raw) == EXPECTED_SHA256)
            receipt = hashes(raw)
            assets = {p: sha(read(root, p, cap)) for p, (_, cap) in ASSETS.items()}
            need(all(assets[p] == pin for p, (pin, _) in ASSETS.items()))
        finally:
            os.close(root)
        result = json.dumps({"schema": 1, **receipt, "assets": assets}, separators=(",", ":")) + "\n"
        need(len(result) < 18432)
    except (ValueError, OSError):
        raise SystemExit(1) from None
    sys.stdout.write(result)
