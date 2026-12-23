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
  target();
})();
