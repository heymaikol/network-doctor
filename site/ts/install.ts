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

  // The same rules as recommend() in download.ts: keep the two in step.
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
  // Heard as "Windows, This computer", with a pause, and seen as a badge.
  const pause = document.createElement("span");
  pause.className = "this-computer-pause";
  pause.textContent = ",";
  heading.append(pause, " ", badge);
  // A link to a part of the page wins: disclose.js has already opened what it
  // points at. A link that points at nothing leaves the visitor's system to open.
  if (!document.querySelector(".prose details[open]")) part.open = true;

  if (system !== "windows") return;
  // The user agent string calls an ARM Windows PC "x64" too, so only the
  // browser's processor report can pick the ZIP.
  const agentData = (navigator as NavigatorWithHints).userAgentData;
  if (!agentData) return;
  agentData.getHighEntropyValues(["architecture", "bitness"]).then(({ architecture, bitness }) => {
    if (bitness !== "64") return;
    const processor = ({ x86: "amd64", arm: "arm64" } as Record<string, string | undefined>)[architecture ?? ""];
    const link = processor && part.querySelector<HTMLAnchorElement>(`a[data-asset="netdoc_{v}_windows_${processor}.zip"]`);
    if (!link) return;
    link.classList.add("recommended");
    const note = document.createElement("strong");
    note.className = "this-computer";
    note.textContent = "Right for this PC";
    link.after(" ", note);
  }, () => {
    // A browser that won't say leaves both ZIPs as they are.
  });
})();
