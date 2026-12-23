#!/usr/bin/env python3
"""inline.py PAGE.html SITE_ROOT OUT.html

Puts every file that a generated page loads into the page itself, so that it
can be opened without a server, without a network and without intercepting any
request. Nothing else changes: the result is checked by putting the addresses
back and comparing it with the original, byte for byte.
"""
import base64, hashlib, mimetypes, pathlib, re, sys

page, root, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]).resolve(), pathlib.Path(sys.argv[3])
mimetypes.add_type("font/woff2", ".woff2"); mimetypes.add_type("image/webp", ".webp"); mimetypes.add_type("text/javascript", ".js"); mimetypes.add_type("image/x-icon", ".ico")
used = {}

def data(address):
    path = (root / address.split("?")[0].split("#")[0].lstrip("/")).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        sys.exit(f"not in the site: {address}")
    body = path.read_bytes()
    print(hashlib.sha256(body).hexdigest(), address)
    if path.suffix == ".css":  # a style sheet can load files itself
        body = re.sub(rb'url\("?(/[^")]+)"?\)', lambda m: b'url("' + data(m[1].decode()).encode() + b'")', body)
    uri = f"data:{mimetypes.guess_type(path.name)[0]};base64,{base64.b64encode(body).decode()}"
    used[uri] = address
    return uri

old = page.read_text()
new = re.sub(r'((?:src|srcset|href)=")(/[^"]+\.(?:css|js|svg|png|webp|ico|jpg|gif)(?:\?[^"]*)?)(?=")', lambda m: m[1] + data(m[2]), old)
new = re.sub(r'(url\("?)(/[^")]+)', lambda m: m[1] + data(m[2]), new)
back = new
for uri, address in used.items():
    back = back.replace(uri, address)
assert back == old, "something other than the addresses changed"
out.write_text(new)
print(f"{len(used)} files, {len(new.encode())} bytes")
print(hashlib.sha256(old.encode()).hexdigest(), "original page")
print(hashlib.sha256(new.encode()).hexdigest(), "page in one file")
