// A closed part must not hide what a link points at: open the parts around it.
(() => {
  // Not every screen reader lists a heading that stands in a <summary>. So a
  // copy that is only heard goes in front of the part.
  for (const title of document.querySelectorAll(".prose summary > :is(h2, h3)")) {
    const heard = document.createElement(title.localName);
    heard.className = "heard";
    heard.textContent = title.textContent;
    title.closest("details").before(heard);
    title.setAttribute("role", "presentation");
  }
  const target = () => {
    const id = location.hash.slice(1);
    let plain = id;
    try { plain = decodeURIComponent(id); } catch { /* a lone % stands for itself */ }
    let el = document.getElementById(id) ?? document.getElementById(plain);
    if (!el) return;
    // An old address stands empty in front of its title, so in the part before it.
    if (!el.textContent.trim() && !el.closest("summary")) {
      const title = [...document.querySelectorAll(".prose summary")].find((s) => el.compareDocumentPosition(s) & Node.DOCUMENT_POSITION_FOLLOWING);
      const between = document.createRange();
      between.setStartAfter(el);
      const heard = title?.parentElement.previousElementSibling;
      if (title) between.setEndBefore(heard?.matches(".heard") ? heard : title);
      if (title && !/\S/.test(between) && !between.cloneContents().querySelector("img, table, video, input, button")) el = title;
    }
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
    if (!a || a.hash !== location.hash || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    e.preventDefault(); // The browser would scroll once more and drop the focus.
    target();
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
  // Firefox stops scrolling as soon as a part of a control shows.
  addEventListener("focusin", (e) => {
    if (e.target.matches(":focus-visible")) e.target.scrollIntoView({ block: "nearest" });
  });
  target();
})();
