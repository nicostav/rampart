/* shared by the multi-user pages (dashboard, admin): DOM/API helpers, role helpers,
   top bar (tabs, password, log out), dialogs. All text goes in via textContent —
   user and tenant names are untrusted. */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

let ME = null; // {id, name, system_admin, tenants:[{id,name,role}], must_change_password}

// ---- roles (mirror of internal/server/authz.go; the server is the authority) ----
const ROLE_RANK = { viewer: 1, editor: 2, tenant_admin: 3 };
const ROLE_LABEL = { viewer: "Viewer", editor: "Editor", tenant_admin: "Tenant admin" };
const ROLES = ["viewer", "editor", "tenant_admin"];
const roleAtLeast = (have, want) => (ROLE_RANK[have] || 0) > 0 && (ROLE_RANK[have] || 0) >= ROLE_RANK[want];

// ---- overflow menus ("⋯"), fixed-positioned so a table's overflow:auto cannot clip them ----
function closeMenus() {
  $$(".menu").forEach(m => { m.hidden = true; });
  $$(".more-btn").forEach(b => b.setAttribute("aria-expanded", "false"));
}
document.addEventListener("click", e => { if (!e.target.closest(".row-actions")) closeMenus(); });
window.addEventListener("keydown", e => { if (e.key === "Escape") closeMenus(); });
window.addEventListener("scroll", () => closeMenus(), true);

// rowMenu builds the "⋯" button + menu; items: [{label, onClick, danger}]. Append both to a .row-actions span.
function rowMenu(items) {
  const more = el("button", "ghost more-btn", "⋯");
  more.type = "button";
  more.title = "More actions";
  more.setAttribute("aria-haspopup", "menu");
  more.setAttribute("aria-expanded", "false");
  const menu = el("div", "menu");
  menu.setAttribute("role", "menu");
  menu.hidden = true;
  for (const it of items) {
    const b = el("button", it.danger ? "danger" : "", it.label);
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.addEventListener("click", () => { closeMenus(); it.onClick(); });
    menu.append(b);
  }
  more.addEventListener("click", e => {
    e.stopPropagation();
    const wasOpen = !menu.hidden;
    closeMenus();
    if (!wasOpen) {
      menu.hidden = false;
      const r = more.getBoundingClientRect();
      menu.style.top = (r.bottom + 4) + "px";
      menu.style.left = Math.max(8, r.right - menu.offsetWidth) + "px";
      more.setAttribute("aria-expanded", "true");
    }
  });
  return [more, menu];
}

// ---- API ----
async function api(path, opts = {}) {
  const r = await fetch(path, { cache: "no-store", ...opts });
  if (r.status === 401) {
    location.href = "/login.html?next=" + encodeURIComponent(location.pathname + location.hash);
    throw new Error("unauthorized");
  }
  if (r.status === 403) {
    const b = await r.clone().json().catch(() => ({}));
    if (b.code === "password_change_required") { await forcePasswordChange(); } // never returns: reloads
  }
  return r;
}

async function apiJSON(path, opts = {}) {
  const r = await api(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || r.status);
  return body;
}

const jsonReq = (method, body) => ({
  method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});

function toast(msg, kind = "ok") {
  let t = $("#toast");
  if (!t) {
    t = el("div", "toast"); t.id = "toast"; t.hidden = true;
    t.setAttribute("role", "status"); // announced by screen readers
    document.body.append(t);
  }
  t.textContent = msg;
  t.className = "toast " + kind;
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, 5000);
}

// Timestamps come from the server as RFC 3339 (UTC "Z" or with an offset); show
// them in the browser's own time zone. Anything that does not parse is shown as is.
const fmtTime = s => {
  if (!s) return "";
  const d = new Date(s);
  if (isNaN(d)) return String(s).slice(0, 19).replace("T", " ");
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};

function badge(text, tone, title) {
  const b = el("span", "badge" + (tone ? " " + tone : ""), text);
  if (title) b.title = title;
  return b;
}

// ---- dialogs ----
// bindDialog wires an existing .dialog-overlay: closes on scrim click and Escape.
function bindDialog(overlay, onClose) {
  const close = () => { overlay.hidden = true; if (onClose) onClose(); };
  overlay.addEventListener("click", e => { if (e.target === overlay) close(); });
  window.addEventListener("keydown", e => {
    if (e.key !== "Escape" || overlay.hidden) return;
    // stacked dialogs (a confirm on top of the members list): only the topmost closes
    const open = $$(".dialog-overlay").filter(o => !o.hidden);
    if (open[open.length - 1] === overlay) close();
  });
  return { open: () => { overlay.hidden = false; }, close };
}

// dialogShell builds an overlay + panel (+ optional modifier class) and returns {overlay, panel, ...bind}.
function dialogShell(title, cls, dismissable = true) {
  const overlay = el("div", "dialog-overlay");
  overlay.hidden = true;
  const panel = el("div", "dialog" + (cls ? " " + cls : ""));
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "true");
  panel.append(el("h3", null, title));
  overlay.append(panel);
  document.body.append(overlay);
  const d = dismissable ? bindDialog(overlay) : { open: () => { overlay.hidden = false; }, close: () => { overlay.hidden = true; } };
  return { overlay, panel, ...d };
}

// confirmDialog resolves true/false. danger = red confirm button.
function confirmDialog({ title, message, confirmLabel = "Confirm", danger = false }) {
  return new Promise(resolve => {
    const d = dialogShell(title, null, false); // dismissal is handled below, so no auto-bound listeners pile up
    d.panel.append(el("p", "note muted", message));
    const actions = el("div", "dialog-actions");
    const cancel = el("button", "ghost", "Cancel");
    const ok = el("button", danger ? "danger" : "primary", confirmLabel);
    cancel.type = ok.type = "button";
    actions.append(cancel, ok);
    d.panel.append(actions);
    let done = false;
    const finish = v => {
      if (done) return;
      done = true;
      d.overlay.remove();
      window.removeEventListener("keydown", onKey);
      resolve(v);
    };
    const onKey = e => { if (e.key === "Escape") finish(false); };
    window.addEventListener("keydown", onKey);
    d.overlay.addEventListener("click", e => { if (e.target === d.overlay) finish(false); });
    cancel.addEventListener("click", () => finish(false));
    ok.addEventListener("click", () => finish(true));
    d.open();
    cancel.focus(); // focus the safe action
  });
}

// ---- password change (voluntary from the top bar, forced for new/reset accounts) ----
let pwDialog = null;

function buildPasswordDialog(forced) {
  const d = dialogShell(forced ? "Choose a new password" : "Change password", null, !forced);
  const form = el("form");
  const field = (label, id, auto) => {
    const l = el("label", null, label);
    const i = el("input");
    i.type = "password";
    i.id = id;
    i.required = true;
    i.autocomplete = auto;
    l.append(i);
    form.append(l);
    return i;
  };
  if (forced) {
    form.append(el("p", "note muted", "Your password was set by an administrator. Choose your own to continue."));
  }
  const cur = field("Current password", "pw-current", "current-password");
  const nw = field("New password (8–256 characters)", "pw-new", "new-password");
  const again = field("Repeat new password", "pw-again", "new-password");
  const err = el("div", "dialog-error");
  err.setAttribute("role", "alert");
  const actions = el("div", "dialog-actions");
  if (forced) {
    const out = el("button", "ghost", "Log out");
    out.type = "button";
    out.addEventListener("click", logout);
    actions.append(out);
  } else {
    const cancel = el("button", "ghost", "Cancel");
    cancel.type = "button";
    cancel.addEventListener("click", d.close);
    actions.append(cancel);
  }
  const submit = el("button", "primary", "Change password");
  submit.type = "submit";
  actions.append(submit);
  form.append(err, actions);
  d.panel.append(form);
  form.addEventListener("submit", async e => {
    e.preventDefault();
    err.textContent = "";
    if (nw.value !== again.value) { err.textContent = "the new passwords do not match"; return; }
    submit.disabled = true;
    try {
      const r = await fetch("/api/me/password", { cache: "no-store", ...jsonReq("POST", { current: cur.value, new: nw.value }) });
      const b = await r.json().catch(() => ({}));
      if (r.status === 401) { location.href = "/login.html"; return; }
      if (!r.ok) { err.textContent = b.error || ("failed (" + r.status + ")"); return; }
      form.reset();
      if (forced) { location.reload(); return; }
      d.close();
      toast("password changed — your other sessions were signed out");
    } catch (x) {
      err.textContent = String(x);
    } finally {
      submit.disabled = false;
    }
  });
  d.form = form;
  d.first = cur;
  return d;
}

function openPasswordDialog() {
  if (!pwDialog) pwDialog = buildPasswordDialog(false);
  pwDialog.form.reset();
  pwDialog.open();
  pwDialog.first.focus();
}

// forcePasswordChange blocks the page behind a non-dismissable dialog; it never
// resolves — a successful change reloads the page.
let forcedShown = false;
function forcePasswordChange() {
  if (!forcedShown) {
    forcedShown = true;
    const d = buildPasswordDialog(true);
    d.open();
    d.first.focus();
  }
  return new Promise(() => {});
}

async function logout() {
  await fetch("/api/logout", { method: "POST" }).catch(() => {});
  location.href = "/login.html";
}

// ---- session + top bar ----
async function loadMe() {
  ME = await apiJSON("/api/me");
  if (ME.must_change_password) await forcePasswordChange();
  return ME;
}

// which admin pages this user has
function adminAccess() {
  const adminTenants = (ME.tenants || []).filter(t => t.role === "tenant_admin");
  return {
    tenants: ME.system_admin || adminTenants.length > 0,
    users: !!ME.system_admin,
    audit: ME.system_admin || adminTenants.length > 0,
    backups: !!ME.system_admin,
    adminTenants,
  };
}

// initTopbar fills the constant slots: subtitle, tabs (Firewalls is always first),
// and the password / log out buttons. active = "firewalls" | "tenants" | "users" | "audit" | "backups".
function initTopbar(active) {
  $("#subtitle").textContent = `signed in as ${ME.name}${ME.system_admin ? " (system admin)" : ""}`;
  const nav = $("nav.tabs");
  nav.replaceChildren();
  const tab = (key, label, href) => {
    const a = el("a", null, label);
    a.href = href;
    a.dataset.tab = key;
    if (key === active) a.setAttribute("aria-selected", "true");
    nav.append(a);
  };
  tab("firewalls", "Firewalls", "/dashboard.html");
  const acc = adminAccess();
  if (acc.tenants) tab("tenants", "Tenants", "/admin.html#tenants");
  if (acc.users) tab("users", "Users", "/admin.html#users");
  if (acc.audit) tab("audit", "Audit log", "/admin.html#audit");
  if (acc.backups) tab("backups", "Backups", "/admin.html#backups");

  const side = $(".topbar-side");
  const pw = el("button", "ghost", "Password");
  pw.type = "button";
  pw.title = "Change your password";
  pw.addEventListener("click", openPasswordDialog);
  const out = $("#logout-btn");
  side.insertBefore(pw, out);
  out.addEventListener("click", logout);
}

function setActiveTab(key) {
  $$("nav.tabs a").forEach(a => {
    if (a.dataset.tab === key) a.setAttribute("aria-selected", "true");
    else a.removeAttribute("aria-selected");
  });
}
