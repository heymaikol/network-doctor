// Run with node --test .github/scripts/test_download.mjs, without network access.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// Loads the page script the way a browser does, once, against stand-ins.
const require = createRequire(import.meta.url);
function load(browser) {
  for (const [name, value] of Object.entries(browser)) Object.defineProperty(globalThis, name, { value, configurable: true });
  // TestDownloadLinks builds the script from site/ts/download.ts and names it here.
  const script = process.env.DOWNLOAD_JS ?? "../../site/assets/download.js";
  delete require.cache[require.resolve(script)];
  require(script);
}

test("Windows ZIP links resolve only matching published assets on click", async () => {
  const base = "https://github.com/heymaikol/network-doctor/releases";
  const guide = readFileSync("docs/installation.md", "utf8");
  // The download page stays one plain click away, with no wait for GitHub.
  const windows = guide.slice(guide.indexOf('id="windows"'), guide.indexOf("**Extract it**"));
  assert.ok(windows.includes(`](${base}/latest), then **Assets**`));
  for (const arch of ["amd64", "arm64"]) {
    const href = base + "/latest";
    assert.ok(guide.includes(`href="${href}" data-asset="netdoc_{v}_windows_${arch}.zip"`));
    const name = `netdoc_1.2.3_windows_${arch}.zip`;
    const url = `${base}/download/v1.2.3/${name}`;
    const attributes = {};
    const link = {
      href,
      textContent: arch,
      dataset: { asset: `netdoc_{v}_windows_${arch}.zip` },
      querySelector: () => null,
      addEventListener(type, fn) { this[type] = fn; },
      getAttribute: (name) => attributes[name],
      setAttribute: (name, value) => (attributes[name] = value),
      removeAttribute: (name) => delete attributes[name],
    };
    Object.defineProperty(link, "currentTarget", { value: link });
    const visits = [];
    let response;
    let requests = 0;
    load({
      document: { querySelectorAll: () => [link], getElementById: () => null },
      location: { assign: (target) => visits.push(target) },
      fetch: async () => { requests++; return response; },
    });
    await link.click({ currentTarget: link, ctrlKey: true });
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
      const pending = link.click({ currentTarget: link, preventDefault() {} });
      assert.equal(attributes["aria-busy"], "true");
      await link.click({ currentTarget: link, preventDefault() {} });
      await pending;
      assert.equal(link.textContent, arch);
    }
    assert.deepEqual(visits, [url, href, href, href, href]);
  }
});

test("only the download clicked last acts", async () => {
  const base = "https://github.com/heymaikol/network-doctor/releases";
  const archs = ["amd64", "arm64"];
  const url = (arch) => `${base}/download/v1.2.3/netdoc_1.2.3_windows_${arch}.zip`;
  const published = {
    ok: true,
    json: async () => ({
      tag_name: "v1.2.3",
      assets: archs.map((arch) => ({ name: `netdoc_1.2.3_windows_${arch}.zip`, browser_download_url: url(arch) })),
    }),
  };
  const [x64, arm] = [0, 1];
  // Each row: the links clicked, then the order GitHub answers in.
  for (const [what, clicks, answers, visited] of [
    ["the older answer comes last", [x64, arm], [[arm, true], [x64, true]], [url("arm64")]],
    ["the older answer comes first", [x64, arm], [[x64, true], [arm, true]], [url("arm64")]],
    ["the older lookup fails late", [x64, arm], [[arm, true], [x64, false]], [url("arm64")]],
    ["back to the first choice", [x64, arm, x64], [[x64, true], [arm, true]], [url("amd64")]],
    ["the latest lookup fails", [x64, arm], [[x64, true], [arm, false]], [base + "/latest"]],
  ]) {
    const waiting = [];
    const visits = [];
    const links = archs.map((arch) => {
      const attributes = {};
      return {
        href: base + "/latest",
        textContent: arch,
        dataset: { asset: `netdoc_{v}_windows_${arch}.zip` },
        querySelector: () => null,
        addEventListener(type, fn) { this[type] = fn; },
        getAttribute: (name) => attributes[name],
        setAttribute: (name, value) => (attributes[name] = value),
        removeAttribute: (name) => delete attributes[name],
      };
    });
    load({
      document: { querySelectorAll: () => links, getElementById: () => null },
      location: { assign: (target) => visits.push(target) },
      // One lookup per link, so they are answered in the order first clicked.
      fetch: () => new Promise((resolve) => waiting.push(resolve)),
    });
    const pending = clicks.map((i) => links[i].click({ currentTarget: links[i], preventDefault() {} }));
    for (const [i, ok] of answers) {
      waiting[i](ok ? published : { ok: false, status: 403 });
      await pending[clicks.indexOf(i)];
    }
    assert.deepEqual(visits, visited, what);
    assert.deepEqual(links.map((link) => [link.textContent, link.getAttribute("aria-busy")]), archs.map((arch) => [arch, undefined]), what);
  }
});

test("the home button follows the device and guesses nothing", async () => {
  const windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0 Safari/537.36";
  const mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15";
  const linux = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";
  const iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) Mobile/15E148";
  const android = "Mozilla/5.0 (Linux; Android 16; Pixel 9) Mobile Safari/537.36";
  const chromeOS = "Mozilla/5.0 (X11; CrOS x86_64 16000.0.0) Chrome/140.0";
  const x86 = { architecture: "x86", bitness: "64" };
  const arm = { architecture: "arm", bitness: "64" };
  for (const [what, userAgent, hints, touch, label, href, asset, chooses] of [
    ["Windows, Intel", windows, x86, 0, "Download for Windows", "/i/#windows", "netdoc_{v}_windows_amd64.zip"],
    ["Windows, ARM", windows, arm, 0, "Download for Windows", "/i/#windows", "netdoc_{v}_windows_arm64.zip"],
    ["Windows, 32-bit", windows, { architecture: "x86", bitness: "32" }, 0, "Download for Windows", "/i/#windows"],
    ["Windows, no processor", windows, null, 0, "Download for Windows", "/i/#windows", undefined, true],
    ["Windows, refused", windows, "refuse", 0, "Download for Windows", "/i/#windows", undefined, true],
    ["Mac, Apple chip", mac, arm, 0, "Download for macOS", "/i/#macos"],
    ["Mac, Safari", mac, null, 0, "Download for macOS", "/i/#macos"],
    ["Linux", linux, x86, 0, "Download for Linux", "/i/#linux"],
    ["iPhone", iphone, null, 5, "See how to install", "/i/"],
    ["Android", android, arm, 5, "See how to install", "/i/"],
    ["iPad posing as a Mac", mac, null, 5, "See how to install", "/i/"],
    ["ChromeOS", chromeOS, x86, 0, "Install", "/i/"],
    ["unknown", "curl/8", null, 0, "Install", "/i/"],
  ]) {
    const attributes = { href: "/i/" };
    const text = { textContent: "Install" };
    let click;
    const button = {
      dataset: {},
      querySelector: () => text,
      getAttribute: (name) => attributes[name],
      setAttribute: (name, value) => (attributes[name] = value),
      removeAttribute: (name) => delete attributes[name],
      addEventListener: (type, fn) => (click = fn),
    };
    const userAgentData = hints && {
      getHighEntropyValues: async () => {
        if (hints === "refuse") throw new Error("NotAllowedError");
        return hints;
      },
    };
    let focused = false;
    const choose = { hidden: true, querySelector: () => ({ focus: () => (focused = true) }) };
    const also = { windows: { hidden: true }, macos: { hidden: true }, linux: { hidden: true } };
    const elements = { "install-and-try": button, "home-choose": choose };
    for (const [system, line] of Object.entries(also)) elements[`home-also-${system}`] = line;
    load({
      navigator: { userAgent, userAgentData, maxTouchPoints: touch },
      document: { querySelectorAll: () => [], getElementById: (id) => elements[id] },
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual([text.textContent, attributes.href, button.dataset.asset], [label, href, asset], what);
    // One secondary line, the one for this system, and none where there is no
    // system to name.
    const system = href.split("#")[1];
    assert.deepEqual(Object.keys(also).filter((name) => !also[name].hidden), system ? [system] : [], what);
    // Only a Windows PC that will not name its processor is asked, on click.
    assert.equal(choose.hidden, true, what);
    if (chooses) {
      click({ preventDefault() {} });
      assert.deepEqual([choose.hidden, focused, attributes["aria-expanded"]], [false, true, "true"], what);
    } else {
      assert.equal(attributes["aria-expanded"], undefined, what);
    }
  }
});

test("every choice on the home page names a published kind of file", () => {
  const page = readFileSync("site/index.md", "utf8");
  const patterns = [...page.matchAll(/data-asset="([^"]+)"/g)].map((match) => match[1]);
  // No Mac file: macOS is likely to block a bare downloaded program.
  // The names the release will have. GoReleaser names a package after
  // package_name unless told otherwise, and a ZIP after its binary.
  const release = readFileSync(".goreleaser.yaml", "utf8");
  const packages = release.slice(release.indexOf("\nnfpms:"), release.indexOf("\nhomebrew_casks:"));
  const name = packages.match(/- package_name: (\S+)/)[1];
  const formats = packages.match(/formats: \[([^\]]+)\]/)[1].split(", ");
  assert.ok(!packages.includes("file_name_template"), "packages are renamed; update the links and this test");
  assert.ok(!release.includes("name_template: \"{{ .ProjectName }}_"), "archives are renamed");
  const expected = ["amd64", "arm64"].flatMap((arch) => [
    `netdoc_{v}_windows_${arch}.zip`,
    ...["deb", "rpm"].filter((format) => formats.includes(format)).map((format) => `${name}_{v}_linux_${arch}.${format}`),
  ]);
  assert.deepEqual(new Set(patterns), new Set(expected));
});

test("the closed part of the home page opens for paper and closes again", () => {
  assert.ok(readFileSync("site/index.md", "utf8").includes('<details class="home-other" id="home-other">'));
  for (const open of [false, true]) {
    const part = { open };
    const on = {};
    load({
      document: { querySelectorAll: () => [], getElementById: (id) => (id === "home-other" ? part : null) },
      addEventListener: (type, fn) => (on[type] = fn),
    });
    // Some browsers announce one print twice.
    on.beforeprint();
    on.beforeprint();
    assert.equal(part.open, true);
    on.afterprint();
    assert.equal(part.open, open);
  }
});
