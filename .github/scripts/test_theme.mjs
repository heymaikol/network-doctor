// Run with node --test .github/scripts/test_theme.mjs; TestThemeSwitch builds
// site/ts/inline/theme.ts and names the built script in THEME_JS.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);

class CSSGroupingRule { constructor(rules = []) { this.cssRules = rules; } }
class CSSMediaRule extends CSSGroupingRule {
  constructor(text, rules = []) { super(rules); this.media = { mediaText: text }; }
}

// A stand-in page: two stylesheets with dark rules, one nested, one unreadable.
function page(stored, readyState = "complete") {
  const darkTop = new CSSMediaRule("(prefers-color-scheme: dark)");
  const darkNested = new CSSMediaRule("(prefers-color-scheme: dark)");
  const narrow = new CSSMediaRule("(max-width: 52rem)", [darkNested]);
  const motion = new CSSMediaRule("(prefers-reduced-motion: reduce)");
  // Not a plain dark rule: the switch must leave it whole.
  const joined = new CSSMediaRule("(prefers-color-scheme: dark) and (max-width: 40rem)");
  const unreadable = { get cssRules() { throw new Error("SecurityError"); } };
  const storage = new Map(stored ? [["netdoc-theme", stored]] : []);
  const made = [];
  const element = (tag) => {
    const node = {
      tag, children: [], attributes: {}, listeners: {}, textContent: "",
      append(...items) { this.children.push(...items); },
      setAttribute(name, value) { this.attributes[name] = value; },
      addEventListener(type, listener) { this.listeners[type] = listener; },
    };
    made.push(node);
    return node;
  };
  const nav = element("nav");
  const foot = element("footer");
  foot.prepend = (...items) => foot.children.unshift(...items);
  foot.querySelector = (selector) => (selector === ".theme-switch" ? foot.children.flatMap((child) => child.children).find((child) => child.tag === "button") ?? null : null);
  const root = { dataset: {}, style: { colorScheme: "", removeProperty(name) { if (name === "color-scheme") this.colorScheme = ""; } } };
  const listeners = {};
  const windowListeners = {};
  return {
    darkTop, darkNested, motion, joined, storage, nav, foot, root, made, listeners, windowListeners,
    globals: {
      window: { addEventListener: (type, listener) => { windowListeners[type] = listener; } },
      CSSGroupingRule,
      CSSMediaRule,
      localStorage: {
        getItem: (key) => storage.get(key) ?? null,
        setItem: (key, value) => storage.set(key, String(value)),
        removeItem: (key) => storage.delete(key),
      },
      document: {
        readyState,
        documentElement: root,
        styleSheets: [{ cssRules: [darkTop, motion, joined] }, { cssRules: [narrow] }, unreadable],
        querySelector: (selector) => ({ ".topbar .topnav": nav, ".sitefoot": foot })[selector] ?? null,
        createElement: element,
        addEventListener: (type, listener) => { listeners[type] = listener; },
      },
    },
  };
}

function load(stored, readyState, storage) {
  const site = page(stored, readyState);
  if (storage) site.globals.localStorage = storage;
  for (const [name, value] of Object.entries(site.globals)) Object.defineProperty(globalThis, name, { value, configurable: true });
  const script = process.env.THEME_JS;
  delete require.cache[require.resolve(script)];
  require(script);
  return site;
}

const button = (site) => site.nav.children.find((child) => child.tag === "button");
const said = (site) => site.nav.children.find((child) => child.attributes.role === "status");
const shown = (site) => button(site).children.at(-1).textContent;
// Whether each dark rule now applies on a light computer and on a dark one.
const applies = (text) => ({
  light: text.split(",").some((query) => query.trim() === "screen"),
  dark: text.split(",").some((query) => query.trim() === "screen" || query.trim() === "(prefers-color-scheme: dark)"),
});

test("with nothing stored the computer's setting decides, as before", () => {
  const site = load();
  assert.equal(site.darkTop.media.mediaText, "(prefers-color-scheme: dark)");
  assert.equal(site.darkNested.media.mediaText, "(prefers-color-scheme: dark)");
  assert.equal(site.root.dataset.theme, undefined);
  assert.equal(shown(site), "Auto");
});

test("a stored dark theme turns every dark rule on, nested ones too", () => {
  const site = load("dark");
  for (const rule of [site.darkTop, site.darkNested]) assert.deepEqual(applies(rule.media.mediaText), { light: true, dark: true });
  assert.equal(site.motion.media.mediaText, "(prefers-reduced-motion: reduce)");
  assert.equal(site.joined.media.mediaText, "(prefers-color-scheme: dark) and (max-width: 40rem)");
  // Printed pages keep dark text on white paper.
  assert.ok(!site.darkTop.media.mediaText.split(",").some((query) => query.trim() === "all"));
  assert.equal(site.root.dataset.theme, "dark");
  assert.equal(site.root.style.colorScheme, "dark");
  assert.equal(shown(site), "Dark");
});

test("a stored light theme turns every dark rule off", () => {
  const site = load("light");
  for (const rule of [site.darkTop, site.darkNested]) {
    assert.match(rule.media.mediaText, /prefers-color-scheme: dark\) and \(prefers-color-scheme: light\)/);
    assert.ok(!rule.media.mediaText.includes(","));
  }
  assert.equal(site.root.style.colorScheme, "light");
});

test("an unknown stored value is treated as Auto", () => {
  const site = load("purple");
  assert.equal(site.darkTop.media.mediaText, "(prefers-color-scheme: dark)");
  assert.equal(shown(site), "Auto");
});

test("pressing the switch goes Auto, Light, Dark, Auto and remembers it here only", () => {
  const site = load();
  const press = () => button(site).listeners.click();
  press();
  assert.equal(shown(site), "Light");
  assert.equal(site.storage.get("netdoc-theme"), "light");
  assert.equal(said(site).textContent, "Light theme");
  press();
  assert.equal(shown(site), "Dark");
  assert.deepEqual(applies(site.darkNested.media.mediaText), { light: true, dark: true });
  press();
  assert.equal(shown(site), "Auto");
  assert.equal(site.storage.has("netdoc-theme"), false);
  assert.equal(site.darkTop.media.mediaText, "(prefers-color-scheme: dark)");
  assert.equal(site.darkNested.media.mediaText, "(prefers-color-scheme: dark)");
  assert.equal(site.joined.media.mediaText, "(prefers-color-scheme: dark) and (max-width: 40rem)");
  assert.equal(site.root.dataset.theme, undefined);
  assert.equal(site.root.style.colorScheme, "");
  assert.equal(said(site).textContent, "Theme follows this computer");
});

test("the switch is added once the page has loaded", () => {
  const site = load("dark", "loading");
  assert.equal(button(site), undefined);
  // The stored theme is already applied before the page is drawn.
  assert.equal(site.root.dataset.theme, "dark");
  site.listeners.DOMContentLoaded();
  assert.equal(shown(site), "Dark");
});

test("a browser that refuses storage still gets a working switch", () => {
  const refuse = () => { throw new Error("denied"); };
  const site = load(undefined, "complete", { getItem: refuse, setItem: refuse, removeItem: refuse });
  assert.equal(shown(site), "Auto");
  button(site).listeners.click();
  assert.equal(shown(site), "Light");
  assert.equal(site.root.dataset.theme, "light");
});

test("the layout can add the switch before the page has loaded, and only once", () => {
  const site = load(undefined, "loading");
  globalThis.window.netdocThemeSwitch();
  assert.equal(shown(site), "Auto");
  site.listeners.DOMContentLoaded();
  assert.equal(site.nav.children.filter((child) => child.tag === "button").length, 1);
});

test("a choice made in another tab applies here too", () => {
  const site = load();
  site.storage.set("netdoc-theme", "dark");
  site.windowListeners.storage({ key: "netdoc-theme" });
  assert.equal(shown(site), "Dark");
  assert.equal(site.root.dataset.theme, "dark");
  site.storage.clear();
  site.windowListeners.storage({ key: null });
  assert.equal(shown(site), "Auto");
  assert.equal(site.darkTop.media.mediaText, "(prefers-color-scheme: dark)");
});

test("a second switch waits at the foot of the page for phones, and both agree", () => {
  const site = load();
  const footButton = site.foot.children[0].children.find((child) => child.tag === "button");
  assert.equal(site.foot.children[0].className, "theme-switch-place");
  footButton.listeners.click();
  assert.equal(footButton.children.at(-1).textContent, "Light");
  assert.equal(shown(site), "Light");
  assert.equal(site.storage.get("netdoc-theme"), "light");
  // Asked again, nothing is added twice.
  site.listeners.DOMContentLoaded?.();
  assert.equal(site.foot.children.length, 1);
});
