// The colour theme: Auto follows the computer's setting, as the site always
// has; Light and Dark keep one theme on every page of this site. The choice is
// kept in this browser's own storage and never sent anywhere.
//
// This script is inlined in the <head> after the stylesheets, so a stored
// choice applies before the page is drawn. Each stylesheet keeps its dark
// colours under a plain "@media (prefers-color-scheme: dark)" rule; a fixed
// choice turns those rules on or off, so no colour is written twice.
(() => {
  type Theme = "auto" | "light" | "dark";
  const key = "netdoc-theme";
  const order: Theme[] = ["auto", "light", "dark"];
  const names: Record<Theme, string> = { auto: "Auto", light: "Light", dark: "Dark" };
  const dark = "(prefers-color-scheme: dark)";
  // Always true on screen and always false, each still naming the rule it
  // stands for. Dark is for screens only: a printer drops dark backgrounds.
  const forced: Record<Theme, string> = { auto: dark, light: `${dark} and (prefers-color-scheme: light)`, dark: `screen, ${dark}` };
  // Only these three forms are rewritten, so a dark rule joined to another
  // condition is never cut short (docs_site_test.go keeps the site to the first).
  const ours = new Set(Object.values(forced));

  const stored = (): Theme => {
    try {
      const value = localStorage.getItem(key);
      return value === "light" || value === "dark" ? value : "auto";
    } catch {
      return "auto";
    }
  };

  const grouping = typeof CSSGroupingRule === "undefined" ? CSSMediaRule : CSSGroupingRule;
  const rewrite = (rules: CSSRuleList, media: string) => {
    for (const rule of Array.from(rules)) {
      if (rule instanceof CSSMediaRule && ours.has(rule.media.mediaText.replace(/:\s*/g, ": "))) rule.media.mediaText = media;
      else if (rule instanceof grouping) rewrite(rule.cssRules, media);
    }
  };

  const apply = (theme: Theme) => {
    for (const sheet of Array.from(document.styleSheets)) {
      let rules: CSSRuleList;
      try {
        rules = sheet.cssRules;
      } catch {
        continue; // Another site's stylesheet: none are used, but it can't be read.
      }
      rewrite(rules, forced[theme]);
    }
    const root = document.documentElement;
    if (theme === "auto") {
      delete root.dataset.theme;
      root.style.removeProperty("color-scheme");
    } else {
      root.dataset.theme = theme;
      root.style.colorScheme = theme;
    }
  };

  let theme = stored();
  if (theme !== "auto") apply(theme);

  // One switch in the header, and on a phone, where the header has no room,
  // one at the foot of the page instead (style.css shows one or the other).
  const shown: (() => void)[] = [];
  const refresh = () => { for (const show of shown) show(); };
  // Heard after a change, because a button's new name isn't always read out.
  const said = document.createElement("span");
  said.className = "theme-switch-said";
  said.setAttribute("role", "status");
  const press = () => {
    theme = order[(order.indexOf(theme) + 1) % order.length];
    try {
      if (theme === "auto") localStorage.removeItem(key);
      else localStorage.setItem(key, theme);
    } catch {
      // Private windows may refuse storage: the choice then lasts for this page.
    }
    apply(theme);
    refresh();
    said.textContent = theme === "auto" ? "Theme follows this computer" : `${names[theme]} theme`;
  };
  const make = () => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "theme-switch";
    button.title = "Change the colour theme. Auto follows this computer's setting.";
    const label = document.createElement("span");
    label.className = "theme-switch-label";
    label.textContent = "Theme:";
    const value = document.createElement("span");
    button.append(label, " ", value);
    button.addEventListener("click", press);
    shown.push(() => { value.textContent = names[theme]; });
    refresh();
    return button;
  };

  let inHeader = false;
  const header = () => {
    const nav = document.querySelector(".topbar .topnav");
    if (inHeader || !nav) return;
    inHeader = true;
    nav.append(make(), said);
  };
  const footer = () => {
    header();
    const foot = document.querySelector(".sitefoot");
    if (!inHeader || !foot || foot.querySelector(".theme-switch")) return;
    const place = document.createElement("p");
    place.className = "theme-switch-place";
    place.append(make());
    foot.prepend(place);
  };
  // The layout calls this straight after the header's links, so the switch is
  // there when the header is first drawn; the rest waits for the page's end.
  window.netdocThemeSwitch = header;
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", footer);
  else footer();
  // A choice made in another tab of this site.
  window.addEventListener("storage", (event) => {
    if (event.key !== key && event.key !== null) return;
    theme = stored();
    apply(theme);
    refresh();
  });
})();

declare global {
  interface Window { netdocThemeSwitch?: () => void }
}
