// Run with node --test .github/scripts/test_windows_zip.mjs, without network access.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("Windows ZIP links resolve only matching published assets on click", async () => {
  const base = "https://github.com/heymaikol/network-doctor/releases";
  const guide = readFileSync("docs/installation.md", "utf8");
  const script = readFileSync("site/assets/windows-zip.js", "utf8");
  // The download page stays one plain click away, with no wait for GitHub.
  const windows = guide.slice(guide.indexOf('id="windows"'), guide.indexOf("**Extract it**"));
  assert.ok(windows.includes(`](${base}/latest), then **Assets**`));
  for (const arch of ["amd64", "arm64"]) {
    const href = base + "/latest";
    assert.ok(guide.includes(`href="${href}" data-windows-zip="${arch}"`));
    const name = `netdoc_1.2.3_windows_${arch}.zip`;
    const url = `${base}/download/v1.2.3/${name}`;
    const link = { href, textContent: arch, dataset: { windowsZip: arch }, addEventListener(type, fn) { this[type] = fn; } };
    const visits = [];
    let response;
    let requests = 0;
    runInNewContext(script, {
      AbortSignal,
      document: { querySelectorAll: () => [link] },
      location: { assign: (target) => visits.push(target) },
      fetch: async () => { requests++; return response; },
    });
    await link.click({ ctrlKey: true });
    assert.equal(requests, 0);
    const asset = { name, browser_download_url: url };
    const release = { tag_name: "v1.2.3", assets: [asset] };
    for (const body of [
      release,
      { ...release, assets: [{ name, browser_download_url: "https://example.org/" + name }] },
      { ...release, assets: [] },
      { ...release, prerelease: true },
      null,
    ]) {
      response = body ? { ok: true, json: async () => body } : { ok: false, status: 403 };
      const pending = link.click({ preventDefault() {} });
      assert.equal(link.ariaBusy, "true");
      await link.click({ preventDefault() {} });
      await pending;
      assert.equal(link.textContent, arch);
    }
    assert.deepEqual(visits, [url, href, href, href, href]);
  }
});
