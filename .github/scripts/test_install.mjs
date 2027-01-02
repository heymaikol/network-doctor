// Run with node --test .github/scripts/test_install.mjs; TestInstallPageOpensTheVisitorsSystem
// builds site/ts/install.ts and names the built script in INSTALL_JS.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);

// A stand-in page with the three systems, each heading inside its own part.
function page() {
  const made = [];
  const element = (id) => {
    const node = { id, children: [], classes: [], append(...items) { this.children.push(...items); }, after(...items) { this.children.push(...items); } };
    node.classList = { add: (name) => node.classes.push(name) };
    return node;
  };
  const parts = {};
  const links = {};
  for (const system of ["windows", "macos", "linux"]) {
    const part = { open: false, querySelector: (selector) => links[selector] ?? null };
    const heading = element(system);
    heading.closest = (selector) => (selector === "details.install-os" ? part : null);
    parts[system] = { part, heading };
  }
  for (const arch of ["amd64", "arm64"]) links[`a[data-asset="netdoc_{v}_windows_${arch}.zip"]`] = element(arch);
  return {
    parts,
    links,
    made,
    document: {
      getElementById: (id) => parts[id]?.heading ?? null,
      createElement: (tag) => { const node = element(tag); made.push(node); return node; },
    },
  };
}

async function load(agent, hints, hash = "") {
  const site = page();
  const browser = {
    document: site.document,
    location: { hash },
    navigator: {
      userAgent: agent,
      maxTouchPoints: 0,
      userAgentData: hints && { getHighEntropyValues: async () => hints },
    },
  };
  for (const [name, value] of Object.entries(browser)) Object.defineProperty(globalThis, name, { value, configurable: true });
  const script = process.env.INSTALL_JS;
  delete require.cache[require.resolve(script)];
  require(script);
  await new Promise((resolve) => setTimeout(resolve, 0));
  return site;
}

const windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
const mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
const linux = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
const phone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";

test("each computer opens its own system and names it", async () => {
  for (const [agent, system] of [[windows, "windows"], [mac, "macos"], [linux, "linux"]]) {
    const site = await load(agent);
    for (const [name, { part, heading }] of Object.entries(site.parts)) {
      assert.equal(part.open, name === system, `${system}: ${name} open`);
      assert.equal(heading.children.some((child) => child.textContent === "This computer"), name === system, `${system}: ${name} badge`);
    }
  }
});

test("a phone opens nothing", async () => {
  const site = await load(phone);
  assert.ok(Object.values(site.parts).every(({ part, heading }) => !part.open && heading.children.length === 0));
});

test("a link into the page is left to the page", async () => {
  const site = await load(windows, undefined, "#verify-your-download");
  assert.equal(site.parts.windows.part.open, false);
  assert.ok(site.parts.windows.heading.children.length > 0);
});

test("the ZIP is marked only when the browser reports a 64-bit processor", async () => {
  for (const [hints, marked] of [
    [{ architecture: "x86", bitness: "64" }, "amd64"],
    [{ architecture: "arm", bitness: "64" }, "arm64"],
    [{ architecture: "x86", bitness: "32" }, null],
    [{}, null],
    [undefined, null],
  ]) {
    const site = await load(windows, hints);
    for (const arch of ["amd64", "arm64"]) {
      const link = site.links[`a[data-asset="netdoc_{v}_windows_${arch}.zip"]`];
      assert.equal(link.classes.includes("recommended"), arch === marked, `${JSON.stringify(hints)}: ${arch}`);
    }
  }
});
