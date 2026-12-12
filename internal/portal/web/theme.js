"use strict";
(() => {
  const key = "kiwidefender.theme";
  const system = matchMedia("(prefers-color-scheme: dark)");
  const valid = value => value === "light" || value === "dark";
  const saved = () => { try { return localStorage.getItem(key); } catch { return null; } };
  function apply(value) {
    document.documentElement.dataset.theme = value;
    const control = document.getElementById("theme");
    if (control) control.value = value;
    window.dispatchEvent(new Event("kiwi-theme"));
  }
  window.kiwiTheme = value => {
    if (!valid(value)) return;
    apply(value);
    try { localStorage.setItem(key, value); } catch { /* Private browsing may disable persistence. */ }
    for (const frame of document.querySelectorAll("iframe")) {
      try { frame.contentWindow.kiwiTheme?.(value); } catch { /* Only same-origin frames share the theme. */ }
    }
  };
  apply(valid(saved()) ? saved() : system.matches ? "dark" : "light");
  window.addEventListener("storage", event => {
    if (event.key === key) apply(valid(event.newValue) ? event.newValue : system.matches ? "dark" : "light");
  });
  system.addEventListener("change", () => { if (!valid(saved())) apply(system.matches ? "dark" : "light"); });
})();
