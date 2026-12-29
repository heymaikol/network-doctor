// Ask GitHub only after a click. The ordinary link also works without JavaScript.
for (const link of document.querySelectorAll("a[data-windows-zip]")) {
  link.addEventListener("click", async (event) => {
    if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (link.ariaBusy === "true") return;
    const label = link.textContent;
    link.ariaBusy = "true";
    link.textContent = "Checking GitHub…";
    const repo = "heymaikol/network-doctor";
    try {
      const response = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
        credentials: "omit",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(4000),
      });
      if (response.ok) {
        const { tag_name: tag, assets, draft, prerelease } = await response.json();
        if (!draft && !prerelease && /^v\d+\.\d+\.\d+$/.test(tag)) {
          const name = `netdoc_${tag.slice(1)}_windows_${link.dataset.windowsZip}.zip`;
          const url = `https://github.com/${repo}/releases/download/${tag}/${name}`;
          if (assets.some((asset) => asset.name === name && asset.browser_download_url === url)) {
            location.assign(url);
            return;
          }
        }
      }
    } catch {
      // Offline, timed out, or GitHub returned an unreadable response.
    } finally {
      link.ariaBusy = "false";
      link.textContent = label;
    }
    location.assign(link.href);
  });
}
