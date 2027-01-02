// The install page opens the steps for the visitor's own system and, on a
// Windows PC that reports its processor, marks the ZIP to get. Without this
// script all three systems are one click away, as before. Nothing is stored or
// sent anywhere: the browser's own report is read and forgotten.
(() => {
  type System = "windows" | "macos" | "linux";
  interface Hints { architecture?: string; bitness?: string }
  interface NavigatorWithHints extends Navigator {
    userAgentData?: { getHighEntropyValues(hints: string[]): Promise<Hints> };
  }

  const agent = navigator.userAgent;
  // A phone or tablet can't run it, so no system is opened for one.
  if (/Android|iPhone|iPad|iPod|Mobile/.test(agent) || (/Macintosh/.test(agent) && navigator.maxTouchPoints > 1)) return;
  const system: System | "" = /Windows NT/.test(agent) ? "windows" : /Macintosh/.test(agent) ? "macos" : /X11;.*Linux/.test(agent) ? "linux" : "";
  if (!system) return;
  const heading = document.getElementById(system);
  const part = heading?.closest<HTMLDetailsElement>("details.install-os");
  if (!heading || !part) return;

  const badge = document.createElement("span");
  badge.className = "this-computer";
  badge.textContent = "This computer";
  heading.append(" ", badge);
  // A link to a part of the page wins: disclose.js opens what it points at.
  if (!location.hash) part.open = true;

  if (system !== "windows") return;
  // The user agent string calls an ARM Windows PC "x64" too, so only the
  // browser's processor report can pick the ZIP.
  (async () => {
    let hints: Hints | undefined;
    try {
      hints = await (navigator as NavigatorWithHints).userAgentData?.getHighEntropyValues(["architecture", "bitness"]);
    } catch {
      return;
    }
    if (hints?.bitness !== "64") return;
    const processor = ({ x86: "amd64", arm: "arm64" } as Record<string, string | undefined>)[hints.architecture ?? ""];
    const link = processor && part.querySelector<HTMLAnchorElement>(`a[data-asset="netdoc_{v}_windows_${processor}.zip"]`);
    if (!link) return;
    link.classList.add("recommended");
    const note = document.createElement("strong");
    note.className = "this-computer";
    note.textContent = "Right for this PC";
    link.after(" ", note);
  })();
})();
