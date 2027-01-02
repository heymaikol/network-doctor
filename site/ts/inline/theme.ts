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
  // Always true and always false, each still naming the rule it stands for.
  const forced: Record<Theme, string> = { auto: dark, light: `${dark} and (prefers-color-scheme: light)`, dark: `all, ${dark}` };

  const stored = (): Theme => {
    try {
      const value = localStorage.getItem(key);
      return value === "light" || value === "dark" ? value : "auto";
    } catch {
      return "auto";
    }
  };

  const rewrite = (rules: CSSRuleList, media: string) => {
    for (const rule of Array.from(rules)) {
      if (rule instanceof CSSMediaRule && /prefers-color-scheme:\s*dark/.test(rule.media.mediaText)) rule.media.mediaText = media;
      else if (rule instanceof CSSGroupingRule) rewrite(rule.cssRules, media);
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

  const build = () => {
    const nav = document.querySelector(".topbar .topnav");
    if (!nav) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "theme-switch";
    const label = document.createElement("span");
    label.className = "theme-switch-label";
    label.textContent = "Theme:";
    const value = document.createElement("span");
    // Heard after a change, because a button's new name isn't always read out.
    const said = document.createElement("span");
    said.className = "theme-switch-said";
    said.setAttribute("role", "status");
    const show = () => { value.textContent = names[theme]; };
    button.title = "Change the colour theme. Auto follows this computer's setting.";
    button.append(label, " ", value);
    button.addEventListener("click", () => {
      theme = order[(order.indexOf(theme) + 1) % order.length];
      try {
        if (theme === "auto") localStorage.removeItem(key);
        else localStorage.setItem(key, theme);
      } catch {
        // Private windows may refuse storage: the choice then lasts for this page.
      }
      apply(theme);
      show();
      said.textContent = theme === "auto" ? "Theme follows this computer" : `${names[theme]} theme`;
    });
    show();
    nav.append(button, said);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", build);
  else build();
})();
