const tables = document.querySelectorAll(".table-wrap");
const labels = new Map();
for (const table of tables) {
  const caption = table.querySelector("caption")?.textContent.trim();
  if (caption) {
    labels.set(table, caption);
    continue;
  }
  let heading = table.previousElementSibling;
  while (heading && !heading.matches("summary, h2, h3, h4, h5, h6")) {
    heading = heading.previousElementSibling;
  }
  const section = heading?.textContent.trim();
  if (section) labels.set(table, section);
}
const labelCounts = new Map();
for (const label of labels.values()) labelCounts.set(label, (labelCounts.get(label) || 0) + 1);
const markScrollable = (table) => {
  // A closed part is narrower than an open one, so its tables wait until it opens.
  if (!table.closest("details:not([open])") && table.scrollWidth > table.clientWidth) {
    table.tabIndex = 0;
    table.setAttribute("role", "group");
    const label = labels.get(table);
    table.setAttribute("aria-label", label && labelCounts.get(label) === 1
      ? `Scrollable table: ${label}`
      : "Scrollable table");
  } else {
    table.removeAttribute("tabindex");
    table.removeAttribute("role");
    table.removeAttribute("aria-label");
  }
};
if (typeof ResizeObserver === "function") {
  const observer = new ResizeObserver((entries) => {
    for (const { target } of entries) markScrollable(target);
  });
  for (const table of tables) {
    markScrollable(table);
    observer.observe(table);
  }
  addEventListener("toggle", (e) => {
    for (const table of e.target.querySelectorAll?.(".table-wrap") ?? []) markScrollable(table);
  }, true);
}
