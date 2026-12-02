/* Theme (dark | light). Loaded synchronously in <head> so data-theme is set before first
   paint (no flash). Dark is the default; the choice is stored per browser. The switcher
   button is injected into the top bar (or fixed top-right on pages without one). */
(function () {
  const KEY = "rampart-theme";
  const root = document.documentElement;
  const read = () => { try { return localStorage.getItem(KEY); } catch (e) { return null; } };
  const valid = t => (t === "light" || t === "dark" ? t : "dark");

  function apply(t) { root.setAttribute("data-theme", t); }
  apply(valid(read()));

  const NS = "http://www.w3.org/2000/svg";
  // Lucide "sun" / "moon" (outline icons, as in the design system)
  const ICONS = {
    sun: ["circle:cx=12,cy=12,r=4", "path:d=M12 2v2", "path:d=M12 20v2", "path:d=m4.93 4.93 1.41 1.41",
          "path:d=m17.66 17.66 1.41 1.41", "path:d=M2 12h2", "path:d=M20 12h2", "path:d=m6.34 17.66-1.41 1.41",
          "path:d=m19.07 4.93-1.41 1.41"],
    moon: ["path:d=M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"],
  };
  function icon(name) {
    const svg = document.createElementNS(NS, "svg");
    for (const [k, v] of [["viewBox", "0 0 24 24"], ["width", "16"], ["height", "16"], ["fill", "none"],
      ["stroke", "currentColor"], ["stroke-width", "2"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"],
      ["aria-hidden", "true"]]) svg.setAttribute(k, v);
    for (const spec of ICONS[name]) {
      const [tag, attrs] = spec.split(/:(.*)/);
      const n = document.createElementNS(NS, tag);
      // path data contains no commas; circle attrs are "k=v,k=v"
      if (tag === "path") n.setAttribute("d", attrs.slice(2));
      else attrs.split(",").forEach(p => { const [k, v] = p.split("="); n.setAttribute(k, v); });
      svg.append(n);
    }
    return svg;
  }

  const get = () => valid(root.getAttribute("data-theme"));
  const buttons = [];
  function sync() {
    const light = get() === "light";
    for (const b of buttons) {
      // shows the theme you would switch to
      b.replaceChildren(icon(light ? "moon" : "sun"));
      // hover text is a joke (dark is the better choice); the aria-label stays plain
      b.title = light ? "Come back to the dark side. We have cookies." : "Light mode? Bold. Your retinas may file a complaint.";
      b.setAttribute("aria-label", light ? "Switch to dark mode" : "Switch to light mode");
    }
  }
  function set(t) {
    t = valid(t);
    apply(t);
    try { localStorage.setItem(KEY, t); } catch (e) { /* private mode: not persisted */ }
    sync();
    document.dispatchEvent(new CustomEvent("themechange", { detail: t }));
  }
  window.Theme = { get, set, toggle: () => set(get() === "light" ? "dark" : "light") };

  // keep several open tabs in step
  window.addEventListener("storage", e => { if (e.key === KEY) { apply(valid(e.newValue)); sync(); } });

  document.addEventListener("DOMContentLoaded", () => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "ghost theme-toggle";
    b.addEventListener("click", window.Theme.toggle);
    buttons.push(b);
    const side = document.querySelector(".topbar-side");
    if (side) side.insertBefore(b, side.querySelector(".muted") ? side.querySelector(".muted").nextSibling : side.firstChild);
    else { b.classList.add("floating"); document.body.append(b); }
    sync();
  });
})();
