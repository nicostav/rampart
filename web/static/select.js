/* Custom dropdown for <select> elements.
   The native select popup paints its selected-option highlight itself (browser blue),
   which CSS cannot recolor — so we render our own button + menu where the current
   option is brand green. The original <select> stays in the DOM (hidden) and remains
   the value/change plumbing: existing listeners and `sel.value` reads keep working. */
(function () {
  let openMenu = null; // { sel, btn, menu }
  let openedAt = 0;

  function mk(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function rebuild(sel, st) {
    const cur = sel.selectedOptions[0];
    st.btn.textContent = cur ? cur.textContent : "";
    st.menu.replaceChildren();
    for (const o of sel.options) {
      const b = mk("button", "select-opt" + (o.selected ? " current" : ""), o.textContent);
      b.type = "button";
      b.setAttribute("role", "option");
      b.setAttribute("aria-selected", String(o.selected));
      if (o.disabled) b.disabled = true;
      b.addEventListener("click", () => {
        if (sel.value !== o.value) {
          sel.value = o.value; // patched setter refreshes the label
          sel.dispatchEvent(new Event("change", { bubbles: true }));
        }
        rebuild(sel, st);
        close();
      });
      st.menu.append(b);
    }
  }

  function open(sel, st) {
    close();
    rebuild(sel, st);
    st.menu.hidden = false;
    const r = st.btn.getBoundingClientRect();
    const mw = st.menu.offsetWidth, mh = st.menu.offsetHeight;
    let left = Math.max(8, Math.min(r.left, window.innerWidth - mw - 8));
    let top = r.bottom + 4;
    if (top + mh > window.innerHeight - 8 && r.top - mh - 4 > 8) top = r.top - mh - 4; // flip up
    st.menu.style.left = left + "px";
    st.menu.style.top = top + "px";
    st.btn.setAttribute("aria-expanded", "true");
    openMenu = st;
    openedAt = performance.now();
    // preventScroll: focusing must not scroll the page, our scroll handler closes the menu
    (st.menu.querySelector(".current") || st.menu.querySelector("button"))?.focus({ preventScroll: true });
  }

  function close() {
    if (!openMenu) return;
    openMenu.menu.hidden = true;
    openMenu.btn.setAttribute("aria-expanded", "false");
    openMenu = null;
  }

  function upgrade(sel) {
    if (!sel || sel.dataset.selectKit) return;
    sel.dataset.selectKit = "1";
    sel.style.display = "none"; // hidden, but still the value/change source of truth

    const btn = mk("button", "select-btn");
    btn.type = "button";
    btn.disabled = sel.disabled;
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (sel.getAttribute("aria-label")) btn.setAttribute("aria-label", sel.getAttribute("aria-label"));

    const menu = mk("div", "select-menu"); // own class: dashboard.js hides all ".menu" on any outside click
    menu.setAttribute("role", "listbox");
    menu.hidden = true;

    const st = { sel, btn, menu };
    sel.insertAdjacentElement("afterend", btn);
    document.body.append(menu);

    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      if (openMenu && openMenu.btn === btn) close(); else open(sel, st);
    });
    btn.addEventListener("keydown", e => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); open(sel, st); }
    });

    // dynamic <option> changes (zone lists etc.) and programmatic value sets
    new MutationObserver(() => rebuild(sel, st)).observe(sel, { childList: true, subtree: true });
    const desc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
    Object.defineProperty(sel, "value", {
      configurable: true,
      get: desc.get,
      set: v => { desc.set.call(sel, v); rebuild(sel, st); },
    });

    rebuild(sel, st);
  }

  document.addEventListener("click", e => {
    if (openMenu && !openMenu.menu.contains(e.target) && !openMenu.btn.contains(e.target)) close();
  });
  // ignore scrolls right after opening — focusing the current item may scroll the page
  window.addEventListener("scroll", () => { if (performance.now() - openedAt > 150) close(); }, true);
  window.addEventListener("resize", close);
  document.addEventListener("keydown", e => {
    if (!openMenu) return;
    if (e.key === "Escape") {
      const st = openMenu;
      close();
      st.btn.focus();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const btns = [...openMenu.menu.querySelectorAll("button:not(:disabled)")];
      const i = btns.indexOf(document.activeElement);
      const n = e.key === "ArrowDown" ? (i + 1) % btns.length : (i - 1 + btns.length) % btns.length;
      if (btns[n]) btns[n].focus({ preventScroll: true });
    }
  });

  window.SelectKit = { upgrade, close };
  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("select").forEach(upgrade);
  });
})();
