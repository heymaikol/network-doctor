// A closed part must not hide what a link points at: open the parts around it.
(() => {
  // Not every screen reader lists a heading that stands in a <summary>. So a
  // copy that is only heard goes in front of the part.
  for (const title of document.querySelectorAll(".prose summary > :is(h2, h3)")) {
    const heard = document.createElement(title.localName);
    heard.className = "heard";
    heard.textContent = title.textContent;
    title.closest("details")!.before(heard);
    title.setAttribute("role", "presentation");
  }
  const target = () => {
    const id = location.hash.slice(1);
    let plain = id;
    try { plain = decodeURIComponent(id); } catch { /* a lone % stands for itself */ }
    let el: Element | null = document.getElementById(id) ?? document.getElementById(plain);
    if (!el) return;
    const found: Element = el;
    // An old address stands empty in front of its title, so in the part before it.
    if (!found.textContent!.trim() && !found.closest("summary")) {
      const title = [...document.querySelectorAll(".prose summary")].find((s) => found.compareDocumentPosition(s) & Node.DOCUMENT_POSITION_FOLLOWING);
      const between = document.createRange();
      between.setStartAfter(found);
      const heard = title?.parentElement!.previousElementSibling;
      if (title) between.setEndBefore(heard?.matches(".heard") ? heard : title);
      if (title && !/\S/.test(between.toString()) && !between.cloneContents().querySelector("img, table, video, input, button")) el = title;
    }
    const at: Element = el;
    for (let d = at.closest("details"); d; d = d.parentElement!.closest("details")) d.open = true;
    // The next Tab continues from here, not from the top of the page.
    if (!at.closest("summary, a[href], button")) (at as HTMLElement).tabIndex = -1;
    ((at.closest("summary, a[href], button") ?? at) as HTMLElement).focus({ preventScroll: true });
    at.scrollIntoView();
  };
  addEventListener("hashchange", target);
  // A second click on the same link changes no address.
  addEventListener("click", (e) => {
    const a = (e.target as Element | null)?.closest?.<HTMLAnchorElement>('a[href^="#"]');
    if (a && a.hash === location.hash) target();
  });
  const parts = [...document.querySelectorAll<HTMLDetailsElement>(".prose details")];
  const all = (state: boolean) => { for (const d of parts) d.open = state; };
  // Paper needs the whole text. What was closed closes again, printed or not.
  const opened: HTMLDetailsElement[] = [];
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
    const el = e.target as Element;
    if (el.matches(":focus-visible")) el.scrollIntoView({ block: "nearest" });
  });
  target();
})();
