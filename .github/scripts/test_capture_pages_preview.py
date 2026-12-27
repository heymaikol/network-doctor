"""Test the production preview collector with only synthetic public files."""
import base64
import gzip
import hashlib
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("capture_pages_preview.py").resolve()
FILES = {
    "HOME": ("index.html", b"<h1>Home</h1>"),
    "PAID": ("personal-network-diagnosis/index.html", b"<h1>Details</h1>"),
    "CSS": ("assets/style.css", b"body{margin:0}"),
    "INSTALL": ("docs/installation/index.html", b"<h1>Installation</h1>"),
}

class PreviewTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.work = Path(work)
        self.site = self.work / "_site"
        for name, data in FILES.values():
            path = self.site / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.last = self.site / FILES["CSS"][0]

    def capture(self):
        return subprocess.run(
            [sys.executable, str(SCRIPT)], cwd=self.work, capture_output=True,
            encoding="utf-8", timeout=5, check=False,
        )

    def assert_refuses(self, reason):
        result = self.capture()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn(reason, result.stderr)

    def test_exact_order_and_round_trip(self):
        result = self.capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [row.split() for row in result.stdout.splitlines()]
        self.assertEqual([row[1] for row in rows], list(FILES))
        for marker, label, digest, payload in rows:
            data = gzip.decompress(base64.b64decode(payload, validate=True))
            self.assertEqual(marker, "ND_PUBLIC_PREVIEW")
            self.assertEqual(data, FILES[label][1])
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())

    def test_last_file_missing(self):
        self.last.unlink()
        self.assert_refuses("Invalid public preview path")

    def test_last_file_empty(self):
        self.last.write_bytes(b"")
        self.assert_refuses("Public preview output out of bounds")

    def test_last_file_is_directory(self):
        self.last.unlink()
        self.last.mkdir()
        self.assert_refuses("Invalid public preview path")

    def test_last_file_is_symlink(self):
        self.last.unlink()
        self.last.symlink_to(self.site / "index.html")
        self.assert_refuses("Invalid public preview path")

    def test_missing_installation_refuses_without_partial_output(self):
        (self.site / FILES["INSTALL"][0]).unlink()
        self.assert_refuses("Invalid public preview path")

    def test_installation_parent_is_symlink(self):
        directory = self.site / "docs" / "installation"
        renamed = directory.rename(self.site / "compliant-looking-installation")
        directory.symlink_to(renamed, target_is_directory=True)
        self.assert_refuses("Invalid public preview path")

    def test_parent_is_symlink(self):
        asset_dir = self.site / "assets"
        renamed = asset_dir.rename(self.site / "compliant-looking-assets")
        asset_dir.symlink_to(renamed, target_is_directory=True)
        self.assert_refuses("Invalid public preview path")

    def test_staging_root_is_symlink(self):
        renamed = self.site.rename(self.work / "unexpected-site")
        self.site.symlink_to(renamed, target_is_directory=True)
        self.assert_refuses("Invalid public preview path")

    def test_raw_size_limit_even_for_compressible_data(self):
        self.last.write_bytes(b"a" * 100001)
        self.assert_refuses("Public preview output out of bounds")

    def test_encoded_size_limit_even_when_raw_size_is_below_limit(self):
        self.last.write_bytes(random.Random(0).randbytes(25000))
        self.assert_refuses("Public preview output out of bounds")

if __name__ == "__main__":
    unittest.main()
