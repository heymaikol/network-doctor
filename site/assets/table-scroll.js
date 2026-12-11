const tables = document.querySelectorAll(".table-wrap");
const markScrollable = (table) => {
  if (table.scrollWidth > table.clientWidth) {
    table.tabIndex = 0;
    table.setAttribute("role", "group");
    table.setAttribute("aria-label", "Scrollable table");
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
}
