// A closed part must not hide what a link points at: open the parts around it.
(() => {
  const target = () => {
    const el = document.getElementById(location.hash.slice(1));
    if (!el) return;
    for (let d = el.closest("details"); d; d = d.parentElement.closest("details")) d.open = true;
    // The next Tab continues from here, not from the top of the page.
    if (!el.closest("summary, a[href], button")) el.tabIndex = -1;
    (el.closest("summary, a[href], button") ?? el).focus({ preventScroll: true });
    el.scrollIntoView();
  };
  addEventListener("hashchange", target);
  // A second click on the same link changes no address.
  addEventListener("click", (e) => {
    const a = e.target.closest?.('a[href^="#"]');
    if (a && a.hash === location.hash) target();
  });
  const parts = [...document.querySelectorAll(".prose details")];
  const all = (state) => { for (const d of parts) d.open = state; };
  // Paper needs the whole text. What was closed closes again, printed or not.
  const opened = [];
  addEventListener("beforeprint", () => { opened.push(...parts.filter((d) => !d.open)); all(true); });
  addEventListener("afterprint", () => { for (const d of opened.splice(0)) d.open = false; });
  const list = document.querySelector(".parts");
  if (list) {
    const button = Object.assign(document.createElement("button"), { type: "button", className: "open-all" });
    const closed = () => parts.some((d) => !d.open);
    const label = () => { button.textContent = closed() ? "Open all" : "Close all"; };
    button.onclick = () => { all(closed()); label(); };
    // By hand, by a link, by a search in the page: the button names what it will do.
    addEventListener("toggle", label, true);
    label();
    list.before(button);
  }
  target();
})();
