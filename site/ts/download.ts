// Release file names carry the version, so GitHub is asked once, and only after a
// click. Every link also works without JavaScript. Nothing is stored or sent
// anywhere else.
// What this file reads of GitHub's answer, and of the browser's processor report.
interface Release { tag_name: string; assets: { name: string; browser_download_url: string }[]; draft: boolean; prerelease: boolean }
interface NavigatorWithHints extends Navigator {
  userAgentData?: { getHighEntropyValues(hints: string[]): Promise<{ architecture?: string; bitness?: string }> };
}

const repo = "heymaikol/network-doctor";
const status = document.getElementById("download-status");

function say(text: string, linkText?: string, href?: string) {
  if (!status) return;
  status.textContent = text + " ";
  if (!href) return;
  const link = document.createElement("a");
  link.href = href;
  link.textContent = linkText ?? "";
  status.append(link);
}

// The URL of this file in the latest stable release, or nothing.
async function latest(pattern: string): Promise<{ name: string; url: string } | undefined> {
  try {
    const response = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(4000),
    });
    if (!response.ok) return;
    const { tag_name: tag, assets, draft, prerelease }: Release = await response.json();
    if (draft || prerelease || !/^v\d+\.\d+\.\d+$/.test(tag)) return;
    const name = pattern.replace("{v}", tag.slice(1));
    const url = `https://github.com/${repo}/releases/download/${tag}/${name}`;
    if (assets.some((asset) => asset.name === name && asset.browser_download_url === url)) return { name, url };
  } catch {
    // Offline, timed out, or GitHub returned an unreadable response.
  }
}

// The link clicked last. An older lookup that answers late must not act.
let chosen: HTMLAnchorElement | undefined;

async function download(event: MouseEvent) {
  const link = event.currentTarget as HTMLAnchorElement;
  if (!link.dataset.asset || modified(event)) return;
  event.preventDefault();
  chosen = link;
  if (link.getAttribute("aria-busy")) return;
  const label = link.querySelector("[data-label]") || link;
  const before = label.textContent;
  link.setAttribute("aria-busy", "true");
  label.textContent = "Checking GitHub…";
  const file = await latest(link.dataset.asset);
  link.removeAttribute("aria-busy");
  label.textContent = before;
  if (chosen !== link) return;
  if (!file) return location.assign(link.href);
  say(`Your download should start: ${file.name}.`, "What to do next", link.dataset.next);
  location.assign(file.url);
}

for (const link of document.querySelectorAll<HTMLAnchorElement>("a[data-asset]")) link.addEventListener("click", download);

const modified = (event: MouseEvent) => event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey;

// The main button on the home page follows the visitor's device. It downloads a
// file only for Windows, and only when the browser reports the processor: the
// user agent string calls an ARM Windows PC "x64" too. Without that report the
// visitor picks between two files in place. A Mac gets the steps, because macOS
// is likely to block a bare downloaded program.
// install.ts uses the same rules to open the visitor's system: keep the two in step.
async function recommend(button: HTMLAnchorElement) {
  const agent = navigator.userAgent;
  const phone = /Android|iPhone|iPad|iPod|Mobile/.test(agent) || (/Macintosh/.test(agent) && navigator.maxTouchPoints > 1);
  const show = (text: string) => {
    button.querySelector("[data-label]")!.textContent = text;
    button.removeAttribute("aria-label");
  };
  if (phone) {
    show("See how to install");
    say("Network Doctor runs on Windows, Mac and Linux computers, not on phones.");
    return;
  }
  const system = /Windows NT/.test(agent) ? "windows" : /Macintosh/.test(agent) ? "macos" : /X11;.*Linux/.test(agent) ? "linux" : "";
  if (!system) return;
  const guide = `${button.getAttribute("href")}#${system}`;
  let hints: { architecture?: string; bitness?: string } | undefined;
  if (system === "windows") {
    try {
      hints = await (navigator as NavigatorWithHints).userAgentData?.getHighEntropyValues(["architecture", "bitness"]);
    } catch {
      // The browser declined to say.
    }
  }
  button.setAttribute("href", guide);
  show(`Download for ${{ windows: "Windows", macos: "macOS", linux: "Linux" }[system]}`);
  const also = document.getElementById(`home-also-${system}`);
  if (also) also.hidden = false;
  // A 32-bit PC runs neither file, so it gets the steps, which say so.
  if (system !== "windows" || hints?.bitness === "32") return;
  const processor = hints?.bitness === "64" && ({ x86: "amd64", arm: "arm64" } as Record<string, string | undefined>)[hints.architecture ?? ""];
  if (processor) {
    button.dataset.next = guide;
    button.dataset.asset = `netdoc_{v}_windows_${processor}.zip`;
    button.addEventListener("click", download);
    return;
  }
  const choose = document.getElementById("home-choose");
  if (!choose) return;
  button.setAttribute("aria-controls", "home-choose");
  button.setAttribute("aria-expanded", "false");
  button.addEventListener("click", (event) => {
    if (modified(event)) return;
    event.preventDefault();
    choose.hidden = false;
    button.setAttribute("aria-expanded", "true");
    choose.querySelector("a")!.focus();
  });
}

const main = document.getElementById("install-and-try") as HTMLAnchorElement | null;
if (main) recommend(main).catch(console.error);

// Paper needs the whole text, and Firefox before 143 takes no style for it. So
// the closed part of the home page opens for a print and closes again.
const other = document.getElementById("home-other") as HTMLDetailsElement | null;
if (other) {
  let shut = false;
  addEventListener("beforeprint", () => { shut ||= !other.open; other.open = true; });
  addEventListener("afterprint", () => { if (shut) other.open = false; shut = false; });
}
