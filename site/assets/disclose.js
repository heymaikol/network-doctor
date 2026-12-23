// Closed parts of a page must not hide what a reader came for: open the parts
// around the target of a link, and on the installation page the reader's system.
(() => {
  const open = (el) => {
    for (let d = el?.closest("details"); d; d = d.parentElement.closest("details")) d.open = true;
  };
  const target = () => {
    const el = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    open(el);
    el?.scrollIntoView();
    return el;
  };
  addEventListener("hashchange", target);
  if (target()) return;
  const system = /Android|iPhone|iPad/.test(navigator.userAgent) ? "" :
    navigator.userAgent.match(/Windows|Mac|Linux/)?.[0];
  open(document.querySelector(".install-os #" + { Windows: "windows", Mac: "macos", Linux: "linux" }[system]));
})();
