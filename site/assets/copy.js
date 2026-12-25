// A copy button for every command that works as it stands. One with a name to
// fill in gets none.
if (navigator.clipboard) {
  for (const pre of document.querySelectorAll(".prose :is(.language-sh, .language-powershell) pre")) {
    const text = pre.textContent.trim();
    if (/FILENAME|X\.Y\.Z/.test(text)) continue;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = "Copy";
    button.setAttribute("aria-label", `Copy ${text}`);
    const status = document.createElement("p");
    status.className = "copy-status";
    status.setAttribute("role", "status");
    button.onclick = async () => {
      status.textContent = "";
      try {
        await navigator.clipboard.writeText(text);
        status.textContent = "\u2713 Copied";
      } catch {
        status.textContent = "Not copied. Select the text instead.";
      }
    };
    pre.after(button, status);
  }
}
