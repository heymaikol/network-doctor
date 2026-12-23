from base64 import b64encode
from gzip import compress
from hashlib import sha256
from pathlib import Path
root = Path("_site")
rows = []
for label, name in (("HOME","index.html"),("PAID","personal-network-diagnosis/index.html"),("CSS","assets/style.css"),("INSTALL","docs/installation/index.html")):
    path = root / name
    if (any(p.is_symlink() for p in (path, *path.parents))
            or not path.is_file()
            or not path.resolve().is_relative_to(root.resolve())):
        raise SystemExit(f"Invalid public preview path: {name}")
    with path.open("rb") as file:
        data = file.read(100001)
    packed = b64encode(compress(data, mtime=0)).decode("ascii")
    if not 0 < len(data) <= 100000 or len(packed) > 24000:
        raise SystemExit(f"Public preview output out of bounds: {name}")
    rows.append((label, sha256(data).hexdigest(), packed))
for row in rows:
    print("ND_PUBLIC_PREVIEW", *row)
