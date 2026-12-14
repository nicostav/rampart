// About dialog: adds an "About" button to the top bar. Self-contained (wrapped
// in a function) because index.html does not load common.js; the dialog reuses
// the design-system .dialog classes. Content comes from GET /api/about.
(function () {
  const logout = document.getElementById("logout-btn");
  if (!logout) return;

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "ghost";
  btn.id = "about-btn";
  btn.textContent = "About";
  btn.title = "Version and build information";
  logout.parentNode.insertBefore(btn, logout);

  let overlay = null;

  function close() {
    if (overlay) overlay.hidden = true;
  }

  function row(list, label, value) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    list.append(dt, dd);
  }

  function build() {
    overlay = document.createElement("div");
    overlay.className = "dialog-overlay";
    overlay.hidden = true;
    const panel = document.createElement("div");
    panel.className = "dialog";
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-modal", "true");
    panel.setAttribute("aria-labelledby", "about-title");
    const h = document.createElement("h3");
    h.id = "about-title";
    h.textContent = "About Rampart";
    const list = document.createElement("dl");
    list.className = "about-list";
    list.id = "about-list";
    const actions = document.createElement("div");
    actions.className = "dialog-actions";
    const done = document.createElement("button");
    done.type = "button";
    done.className = "primary";
    done.textContent = "Close";
    done.addEventListener("click", close);
    actions.append(done);
    panel.append(h, list, actions);
    overlay.append(panel);
    document.body.append(overlay);
    overlay.addEventListener("click", e => { if (e.target === overlay) close(); });
    window.addEventListener("keydown", e => {
      if (e.key === "Escape" && !overlay.hidden) close();
    });
    return done;
  }

  async function open() {
    const done = overlay ? overlay.querySelector(".dialog-actions button") : build();
    const list = overlay.querySelector("#about-list");
    list.replaceChildren();
    try {
      const r = await fetch("/api/about", { cache: "no-store" });
      if (!r.ok) throw new Error(String(r.status));
      const a = await r.json();
      row(list, "Version", a.version);
      row(list, "Go runtime", a.go_version);
      row(list, "Audit rules", a.rules_version);
    } catch (e) {
      row(list, "Version", "not available (server mode only)");
    }
    overlay.hidden = false;
    done.focus();
  }

  btn.addEventListener("click", open);
})();
