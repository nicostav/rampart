/* Firewall Config Review – frontend.
   Renders the review payload from /api/review or /api/firewalls/<id>/data
   (schema in internal/model, ported from the Python vendors/base.py contract).
   Falls back to static/data.json (parse --build-only) in pure static mode. */
"use strict";

// ---------- helpers ----------
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};
const svgEl = (tag, attrs = {}, text) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
};
const fmtBytes = n => {
  if (n === null || n === undefined) return "–";
  const u = ["B", "kB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${n.toFixed(i ? 2 : 0)} ${u[i]}`;
};

const KIND_LABEL = { internal: "internal", wan: "WAN", ipsec: "IPsec tunnel", sslvpn: "SSL-VPN", wireguard: "WireGuard" };
const FLAG_META = {
  "all-service": ["sev-high", "ALL services"],
  "any-source": ["sev-critical", "any source from internet"],
  "log": ["sev-info", "not fully logged"],
  "no-inspection": ["sev-info", "no security profiles"],
  "zero": ["sev-info", "0 B traffic"],
  "zone-mismatch": ["sev-high", "zone mismatch"],
  "unnamed": ["sev-info", "no name"],
  "disabled": ["sev-info", "disabled"],
};

// ---------- state ----------
let RAW = null;          // {generated, sites:[], links:[], paths:[], one_sided:[], audits?}
let SITES = {};          // id -> site data
let AUDITS = {};         // site id -> {findings, rules_version, rules_warnings} (server mode only)
let DATA = null;         // current site
let VIEW = null;
let zoneColor = {};
const state = { search: "", zoneAny: "", zoneSide: null, terms: [], sort: "seq", dir: 1, mapRouter: false, mapNoDeny: false, mapView: "sankey", section: "map" };
const xstate = { search: "", dir: "", any: false, link: -1 }; // link = index into RAW.links, -1 = all
const astate = { search: "", sev: "", cat: "", fam: "" };
const rstate = { search: "", site: "", sev: "", cat: "", fam: "" }; // review-wide audit table

// ---------- boot ----------
// Data source: server mode via URL hash — #fw=<id>[/section] for one firewall,
// #review=<id,id,...> for a cross-site review; sections: map|policies|objects|vpn|audit|trace|compare.
// Falls back to static/data.json for the local CLI build (parse --build-only).
let LOADED_TARGET = "";
const SECTIONS = ["map", "policies", "objects", "vpn", "audit", "trace", "compare"];

function parseHash() {
  const m = location.hash.match(/^#(fw|review)=([^/#]+)(?:\/(\w+))?/);
  if (!m) return null;
  return { mode: m[1], ids: m[2], section: SECTIONS.includes(m[3]) ? m[3] : "map" };
}

async function api(path, opts = {}) {
  const r = await fetch(path, { cache: "no-store", ...opts });
  if (r.status === 401) {
    location.href = "/login.html?next=" + encodeURIComponent(location.pathname + location.hash);
    throw new Error("unauthorized");
  }
  return r;
}

// A failed load, classified for the error page. `kind` picks the wording,
// `detail` is the raw server text (shown under "Technical details").
class LoadError extends Error {
  constructor(kind, detail, extra = {}) { super(detail); this.kind = kind; this.detail = detail; Object.assign(this, extra); }
}

async function loadFailure(r, mode) {
  const body = await r.json().catch(() => ({}));
  const detail = body.error || `HTTP ${r.status}`;
  if (r.status === 400) return new LoadError("badlink", detail, { mode });
  if (r.status === 404) return new LoadError("notfound", detail, { mode });
  if (r.status === 403) return new LoadError("forbidden", detail, { mode });
  if (r.status === 422) {
    // "<firewall>: <reason>" in a review, "parse error: <reason>" for one firewall
    const m = detail.match(/^([^:]+): (.*)$/s);
    const site = mode === "review" && m && m[1] !== "parse error" ? m[1] : "";
    return new LoadError("parse", detail, { mode, site });
  }
  return new LoadError("server", detail, { mode });
}

async function loadInitial() {
  const h = parseHash();
  try {
    if (!h && /^#(fw|review)\b/.test(location.hash)) throw new LoadError("nohash", "");
    if (h && h.mode === "fw") {
      LOADED_TARGET = `#fw=${h.ids}`;
      const r = await api(`/api/firewalls/${encodeURIComponent(h.ids)}/data`);
      if (!r.ok) throw await loadFailure(r, "fw");
      const d = await r.json();
      // audit findings for the single-firewall view (best effort: the data
      // payload alone still renders fine if the audit call fails)
      const ar = await api(`/api/firewalls/${encodeURIComponent(h.ids)}/audit`).catch(() => null);
      if (ar && ar.ok) {
        const a = await ar.json();
        d.audits = { [d.sites[0].id]: a };
      }
      return d;
    }
    if (h && h.mode === "review") {
      LOADED_TARGET = `#review=${h.ids}`;
      const r = await api("/api/review", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids: h.ids.split(",").filter(Boolean) }),
      });
      if (!r.ok) throw await loadFailure(r, "review");
      return await r.json();
    }
    // no data target in the hash: server mode routes by auth state
    const me = await fetch("/api/me", { cache: "no-store" }).catch(() => null);
    if (me && me.ok) { location.href = "/dashboard.html"; throw new Error("redirect"); }
    if (me && me.status === 401) {
      location.href = "/login.html?next=" + encodeURIComponent(location.pathname);
      throw new Error("redirect");
    }
    // pure static mode (no server): static/data.json from `parse --build-only`
    const r = await fetch("static/data.json", { cache: "no-store" });
    if (!r.ok) throw new Error(r.status);
    return await r.json();
  } catch (err) {
    if (/redirect|unauthorized/.test(String(err))) return null;
    // fetch() itself failed (server down / offline) -> TypeError
    showLoadError(err instanceof LoadError ? err
      : err instanceof TypeError ? new LoadError("network", String(err.message || err))
      : new LoadError(h ? "server" : "static", String(err.message || err)));
    return null;
  }
}

// Replace the (empty) site shell by one explanatory page; the top bar stays.
function showLoadError(e) {
  const T = {
    nohash:    ["No firewall selected", "This link doesn't point to a firewall. Pick one from the firewall list."],
    badlink:   ["This link isn't valid", "The firewall address in this link is malformed. Pick the firewall from the list instead."],
    notfound:  ["Firewall not found", e.mode === "review"
                  ? "One of the selected firewalls doesn't exist, or you don't have access to it."
                  : "This firewall doesn't exist, or you don't have access to it. It may have been deleted."],
    forbidden: ["You can't view this firewall", "Your role in this tenant doesn't allow viewing it. Ask a tenant admin if you need access."],
    parse:     [e.site ? `${e.site} couldn't be analysed` : "This configuration couldn't be analysed",
                "The uploaded configuration could not be read. Check that it is a complete export and that the firewall's vendor is set correctly, or upload a new config."],
    network:   ["Couldn't reach the server", "Check your connection and try again."],
    server:    ["Something went wrong", "The server failed to load this firewall. Try again; if it persists, check the server log."],
    static:    ["No data to show", "Open the firewall list in server mode, or build static/data.json with `rampart parse --build-only`."],
  }[e.kind];
  $("#subtitle").textContent = "";
  $("#app-body").classList.add("no-sidebar");
  $("#sidebar").hidden = true;
  $("main").hidden = true;
  const box = $("#load-error");
  box.replaceChildren(el("h2", null, T[0]), el("p", "muted", T[1]));
  if (e.detail) {
    const d = el("details", "error-detail");
    d.append(el("summary", null, "Technical details"), el("pre", null, e.detail));
    box.append(d);
  }
  const actions = el("div", "error-actions");
  const back = el("a", "btn-primary", "Back to firewalls");
  back.href = "/dashboard.html";
  actions.append(back);
  if (e.kind === "network" || e.kind === "server") {
    const retry = el("button", null, "Retry");
    retry.type = "button";
    retry.addEventListener("click", () => location.reload());
    actions.append(retry);
  }
  box.append(actions);
  box.hidden = false;
}

loadInitial().then(d => {
  if (!d) return;
  RAW = d.sites ? d : { sites: [d], links: [], paths: [], one_sided: [] };
  // normalize the audits map: /api/review sends site -> findings[] (bare
  // array), /api/firewalls/<id>/audit sends one object with .findings
  AUDITS = {};
  for (const [k, v] of Object.entries(RAW.audits || {})) {
    AUDITS[k] = Array.isArray(v)
      ? { findings: v, rules_version: RAW.rules_version, rules_warnings: RAW.rules_warnings }
      : v;
  }
  init();
});

// hash changes: new firewall/review target -> reload; new section -> switch view
window.addEventListener("hashchange", () => {
  const h = parseHash();
  if (!h) return;
  const target = `#${h.mode}=${h.ids}`;
  if (target !== LOADED_TARGET) { location.reload(); return; }
  selectSection(h.section); // works in fw and review mode (section links only exist in site views)
});

function init() {
  RAW.sites.forEach(s => { SITES[s.id] = s; });
  const names = [];
  RAW.sites.forEach(s => s.zones.forEach(z => { if (!names.includes(z.name)) names.push(z.name); }));
  // first 7 zones use the fixed dataviz palette (--series-1..7 in style.css);
  // beyond that, generate well-separated hues (golden angle) so EVERY zone
  // gets a distinct color instead of falling back to muted gray
  names.forEach((n, i) => {
    zoneColor[n] = i < 7 ? `var(--series-${i + 1})` : `hsl(${Math.round(i * 137.5 + 60) % 360} 65% 60%)`;
  });

  setupTooltip();
  setupPolicyFilters();
  setupObjectFilter();
  setupPathFilters();
  setupAuditFilters();
  setupTrace();
  setupCompare();
  $("#map-router").addEventListener("change", e => { state.mapRouter = e.target.checked; renderMap(); });
  $("#map-nodeny").addEventListener("change", e => setNoDeny(e.target.checked));
  for (const [id, mode] of [["#mv-sankey", "sankey"], ["#mv-boxes", "boxes"], ["#mv-matrix", "matrix"]]) {
    $(id).addEventListener("click", () => {
      state.mapView = mode;
      $$(".map-toggle button").forEach(b => b.classList.toggle("on", b.id === id));
      if (VIEW && VIEW !== "overview") renderNetwork();
    });
  }
  $$(".map-toggle button").forEach(b => b.classList.toggle("on", b.id === "#mv-" + state.mapView));
  // clicking empty space in the graphic clears the zone filter
  $("#network").addEventListener("click", e => {
    const t = e.target;
    if (t.id === "network" || t.id === "edges" || t.id === "sankey" || t.id === "matrix" || t.tagName === "svg") {
      clearZoneFilter();
    }
  });
  new ResizeObserver(() => { if (VIEW !== "overview") renderMap(); }).observe($("#network"));

  // top bar: hide the subtitle once it is too narrow to read (a collapsed ellipsis paints a speck),
  // and fade the tab strip's right edge while tabs are scrolled out of sight
  const fitTopbar = () => {
    const sub = $("#subtitle"), tabs = $("#view-tabs");
    sub.style.visibility = sub.clientWidth < 48 ? "hidden" : "";
    tabs.classList.toggle("overflow", tabs.scrollLeft + tabs.clientWidth < tabs.scrollWidth - 1);
  };
  const topbarRO = new ResizeObserver(fitTopbar);
  topbarRO.observe($(".topbar")); topbarRO.observe($("#subtitle")); topbarRO.observe($("#view-tabs"));
  $("#view-tabs").addEventListener("scroll", fitTopbar);
  window.addEventListener("load", fitTopbar);

  // warnings
  const wbox = $("#warnings");
  RAW.sites.forEach(s => s.meta.warnings.forEach(w => {
    const b = el("div", "warn-box", `${s.id}: ${w}`);
    wbox.append(b);
  }));

  // tabs
  const tabs = $("#view-tabs");
  const views = RAW.sites.length > 1 ? ["overview", ...RAW.sites.map(s => s.id)] : [RAW.sites[0].id];
  views.forEach(v => {
    const b = el("button", null, v === "overview" ? "Overview" : `Site ${v}`);
    b.type = "button";
    b.setAttribute("role", "tab");
    b.dataset.view = v;
    b.addEventListener("click", () => selectView(v));
    tabs.append(b);
  });
  // tabs live in the sticky top bar and are always rendered (constant top-bar height)
  // sidebar section nav: point links at the current hash target
  $$("#section-nav a, #overview-nav a").forEach(a => a.addEventListener("click", e => {
    e.preventDefault();
    goSection(a.dataset.section);
  }));
  // apply the section from the URL hash BEFORE selectView, because selectView
  // syncs the hash using state.section — reading the hash after it would
  // always see the default "map" and the deep link (#…/audit) would be lost
  const h0 = parseHash();
  if (h0 && SECTIONS.includes(h0.section)) state.section = h0.section;
  selectView(views[0]);
  if (h0 && h0.mode === "fw") selectSection(h0.section);
}

// show exactly one section of the current view (Network / Policies / Objects / VPN / Audit)
function selectSection(sec) {
  state.section = SECTIONS.includes(sec) ? sec : "map";
  const overview = VIEW === "overview";
  const ovAudit = overview && state.section === "audit"; // the review-wide audit; any other section = overview
  $("#overview").hidden = !overview || ovAudit;
  $("#review-audit").hidden = !ovAudit;
  $$(".site-view").forEach(s => { s.hidden = overview || s.id !== state.section; });
  $$("#section-nav a").forEach(a => a.classList.toggle("active", !overview && a.dataset.section === state.section));
  $$("#overview-nav a").forEach(a => a.classList.toggle("active", overview && (a.dataset.section === "audit") === ovAudit));
  if (ovAudit) renderReviewAudit();
  if (!overview) {
    if (state.section === "map") { renderNetwork(); }
    else if (state.section === "policies") renderPolicies();
    else if (state.section === "objects") renderObjects($("#o-search").value.trim().toLowerCase());
    else if (state.section === "vpn") renderVpn();
    else if (state.section === "audit") renderAudit();
    else if (state.section === "trace") renderTraceForm();
    else if (state.section === "compare") renderCompareForm();
    window.dispatchEvent(new Event("resize"));
  }
}

// Switch section programmatically (sidebar links, flow clicks, policy links).
// In server mode the URL hash is kept in sync: assigning the hash the value it
// already has fires no hashchange, which previously left the view stuck (e.g.
// a flow click switched to Policies but left the hash at #fw=<id>/map, so the
// next "Network" click was a no-op). LOADED_TARGET moves along so the hashchange
// handler does not reload the page.
function goSection(sec) {
  selectSection(sec);
  const h = parseHash();
  if (!h) return;                                   // static/CLI mode: no hash to sync
  const want = `#${h.mode}=${h.ids}/${sec}`;
  if (location.hash !== want) {
    LOADED_TARGET = `#${h.mode}=${h.ids}`;
    location.hash = want;                           // hashchange -> selectSection (idempotent)
  }
}

function selectView(v) {
  VIEW = v;
  $$("#view-tabs button").forEach(b => {
    const on = b.dataset.view === v;
    b.setAttribute("aria-selected", String(on));
    if (on) b.scrollIntoView({ inline: "nearest", block: "nearest" }); // the strip scrolls when many sites
  });
  const overview = v === "overview";
  $("#overview").hidden = !overview;
  $$(".site-view").forEach(s => { s.hidden = overview || s.id !== state.section; });
  // the sidebar exists only inside a site context; toggling it as a whole (plus the
  // no-sidebar grid class) keeps the top bar and its entries perfectly still
  $("#sidebar").hidden = false;
  $("#app-body").classList.remove("no-sidebar");
  $("#overview-nav").hidden = !overview;
  $("#section-nav").hidden = overview;
  if (overview) {
    $("#side-name").textContent = "Review";
    $("#side-meta").textContent = `${RAW.sites.length} sites`;
    $("#side-site").title = "";
    // keep the top-bar line short enough to never ellipsize; full detail on hover
    $("#subtitle").textContent = `${RAW.sites.length} sites · ${RAW.links.length} ${RAW.links.length === 1 ? "tunnel" : "tunnels"}`;
    $("#subtitle").title = `sites: ${RAW.sites.map(s => s.id).join(", ")} · generated ${RAW.generated}`;
    renderOverview();
    selectSection(state.section);
  } else {
    DATA = SITES[v];
    const m = DATA.meta;
    // same shape for every vendor: hostname plus a date. The config's own date
    // when the file carries one, else the upload date (labelled differently, as
    // it is not the export date); vendor and sources stay in the tooltip
    // the hostname is in the sidebar header now, so the top bar keeps only the (short) date
    const parts = [];
    if (m.config_date) parts.push(`config from ${m.config_date}`);
    else if (m.uploaded_at) parts.push(`uploaded ${m.uploaded_at}`);
    $("#subtitle").textContent = parts.join(" · ");
    $("#subtitle").title = `${m.hostname || v} · ${m.vendor || "?"} · sources: ${m.sources.join(", ")} · generated ${m.generated}` +
      (m.counters ? " · hit counters attached" : "");
    // long FQDNs would wrap over several lines: show the short host name only, FQDN in the tooltip
    const host = m.hostname || v, dot = host.indexOf(".");
    $("#side-name").textContent = dot > 0 ? host.slice(0, dot) : host;
    $("#side-meta").textContent = m.vendor || "";
    $("#side-site").title = host;
    $("#map-title").textContent = `Network derived from policies (${DATA.zones.length} zones)`;
    selectSection(state.section);
  }
  // server mode: keep the URL hash in sync when a site view is selected
  // programmatically (top-bar tab click, policy link from the overview) —
  // otherwise later section-nav clicks would write a stale hash. The hash
  // keeps the ORIGINAL mode+ids from the URL (firewall hex ids in fw mode,
  // not the site display name) so the URL stays reloadable: the API only
  // accepts the hex id, a site name would 404 on reload.
  const h = parseHash();
  if (h && v !== "overview") {
    const want = `#${h.mode}=${h.ids}/${state.section}`;
    if (location.hash !== want) {
      LOADED_TARGET = `#${h.mode}=${h.ids}`;
      location.hash = want;
    }
  }
  window.dispatchEvent(new Event("resize"));
}

// ---------- logout (server mode; hidden in local CLI mode) ----------
const logoutBtn = $("#logout-btn");
if (logoutBtn) {
  fetch("/api/me", { cache: "no-store" })
    .then(async r => {
      if (!r.ok) { logoutBtn.hidden = true; return; }
      // a pending password change blocks every data call: send the user to the
      // dashboard, which shows the (non-dismissable) change dialog
      const me = await r.json().catch(() => ({}));
      if (me.must_change_password) location.href = "/dashboard.html";
    })
    .catch(() => { if (logoutBtn) logoutBtn.hidden = true; });
  logoutBtn.addEventListener("click", async () => {
    await fetch("/api/logout", { method: "POST" }).catch(() => {});
    location.href = "/login.html";
  });
}

// ---------- chips / badges ----------
function zoneBadge(name) {
  const b = el("span", "zone-badge");
  const sw = el("span", "zone-swatch");
  sw.style.background = zoneColor[name] || "var(--muted)";
  b.append(sw, el("span", null, name));
  if (DATA && DATA.zones.some(z => z.name === name)) { b.dataset.zoneTip = name; b.tabIndex = 0; }
  return b;
}
function addrChip(name, zone) {
  const chip = el("span", "chip");
  chip.dataset.addr = name;
  chip.tabIndex = 0;
  const a = DATA && DATA.addresses[name];
  if (!a) { chip.textContent = name; chip.classList.add("missing"); return chip; }
  chip.append(el("span", null, name), el("span", "t", a.type || a.kind));
  return chip;
}
function svcChip(name) {
  const chip = el("span", "chip");
  chip.dataset.svc = name;
  chip.tabIndex = 0;
  const s = DATA && DATA.services[name];
  if (!s) { chip.textContent = name; chip.classList.add("missing"); return chip; }
  chip.append(el("span", null, name), el("span", "t", s.kind === "group" ? "group" : "svc"));
  return chip;
}
function flagChip(f) {
  const [sev] = FLAG_META[f.key] || ["sev-info"];
  const s = el("span", `flag ${sev}`, f.text);
  s.dataset.flag = f.key;
  s.tabIndex = 0;
  return s;
}

// ---------- site network map ----------
function zoneBox(z, { compact = false } = {}) {
  const box = el("div", "zone");
  box.dataset.zone = z.name;
  box.tabIndex = 0;
  const head = el("div", "zone-head");
  const sw = el("span", "zone-swatch");
  sw.style.background = zoneColor[z.name] || "var(--muted)";
  head.append(sw, el("span", "zone-title", z.name), el("span", "zone-kind", KIND_LABEL[z.kind] || z.kind));
  head.dataset.zoneTip = z.name;
  box.append(head);
  const sub = el("div", "zone-subnets");
  sub.textContent = z.subnets.length
    ? z.subnets.map(s => s.values.join("; ")).join(" · ")
    : (z.kind === "wan" ? "Internet (0.0.0.0/0)" : "subnets unknown");
  sub.dataset.zoneTip = z.name;
  box.append(sub);
  if (!compact) {
    const body = el("div", "zone-body");
    if (!z.objects.length) body.append(el("span", "zone-empty", 'only "all" used in policies'));
    z.objects.forEach(n => body.append(addrChip(n, z.name)));
    box.append(body);
  }
  box.addEventListener("click", e => {
    if (e.target.closest(".chip")) return;
    toggleZone(z.name);
  });
  box.addEventListener("keydown", e => { if (e.key === "Enter" && e.target === box) box.click(); });
  return box;
}

function renderMap() {
  if (state.mapView === "sankey") renderSankey();
  else if (state.mapView === "matrix") renderMatrix();
  else drawEdges();
}

function renderNetwork() {
  const mode = state.mapView;
  $("#sankey").hidden = mode !== "sankey";
  $("#matrix").hidden = mode !== "matrix";
  const boxes = mode === "boxes";
  $("#edges").style.display = boxes ? "" : "none";
  $("#row-top").hidden = !boxes;
  $("#row-bottom").hidden = !boxes;
  $("#network").style.padding = mode === "boxes" ? "" : "8px 4px";
  if (boxes) {
    const top = $("#row-top"), bottom = $("#row-bottom");
    top.replaceChildren(); bottom.replaceChildren();
    const order = { sslvpn: 0, wan: 1, wireguard: 2, ipsec: 2 };
    DATA.zones.filter(z => z.kind !== "internal").sort((a, b) => (order[a.kind] ?? 3) - (order[b.kind] ?? 3))
      .forEach(z => top.append(zoneBox(z)));
    DATA.zones.filter(z => z.kind === "internal").forEach(z => bottom.append(zoneBox(z)));
    updateZoneSelection();
  }
  renderMap();                    // synchronous: rAF is paused in hidden tabs
  requestAnimationFrame(renderMap); // redraw once layout settles
}

// Zone-map arrangement. Default: non-internal zones on top, internal below.
// With a zone selected every visible flow touches it, so the graph is a star:
// the selected zone sits alone in the middle row and its neighbours are split
// over a row above and a row below, so no line has to cross another box.
function arrangeZones(vz) {
  const top = $("#row-top"), mid = $("#row-mid"), bottom = $("#row-bottom");
  if (!top || !mid || !bottom || !DATA) return;
  const boxes = new Map($$("#network .zone").map(b => [b.dataset.zone, b]));
  const order = { sslvpn: 0, wan: 1, wireguard: 2, ipsec: 2 };
  const rank = z => order[z.kind] ?? 3;
  const hub = state.zoneAny && boxes.has(state.zoneAny) ? state.zoneAny : "";
  let topZ, midZ = [], botZ;
  if (!hub) {
    const sorted = [...DATA.zones].sort((a, b) => rank(a) - rank(b));
    topZ = sorted.filter(z => z.kind !== "internal");
    botZ = DATA.zones.filter(z => z.kind === "internal");
  } else {
    const nb = DATA.zones.filter(z => z.name !== hub && vz.has(z.name)).sort((a, b) => rank(a) - rank(b));
    midZ = DATA.zones.filter(z => z.name === hub);
    // outside zones (WAN, tunnels) first on top, the rest fills both rows evenly
    const nTop = Math.ceil(nb.length / 2);
    topZ = nb.slice(0, nTop);
    botZ = nb.slice(nTop);
  }
  top.replaceChildren(...topZ.map(z => boxes.get(z.name)).filter(Boolean));
  mid.replaceChildren(...midZ.map(z => boxes.get(z.name)).filter(Boolean));
  bottom.replaceChildren(...botZ.map(z => boxes.get(z.name)).filter(Boolean));
  // zones that drop out stay in the DOM (hidden) so they can come back
  const placed = new Set([...topZ, ...midZ, ...botZ].map(z => z.name));
  const park = hub ? bottom : top;
  boxes.forEach((b, n) => { if (!placed.has(n)) park.append(b); });
  mid.hidden = !hub;
  top.hidden = !hub ? false : !topZ.length;
  bottom.hidden = !hub ? false : !botZ.length;
  mid.style.justifyContent = top.style.justifyContent = bottom.style.justifyContent = hub ? "space-evenly" : "";
}

function updateZoneSelection() {
  const vz = new Set(visibleFlows().flatMap(f => [f.from, f.to]));
  if (state.mapView === "boxes" && $("#network .zone")) arrangeZones(vz);
  $$("#network .zone").forEach(b => {
    b.classList.toggle("selected", b.dataset.zone === state.zoneAny);
    // with an active zone filter, zones not touched by any visible flow are hidden
    b.style.display = state.zoneAny && !vz.has(b.dataset.zone) ? "none" : "";
  });
}

// set/clear the zone filter and apply it to BOTH the graphics and the table.
// side: "L" = only outgoing flows of the zone (left Sankey column),
//       "R" = only incoming flows (right column), null = both directions
function toggleZone(z, side = null) {
  state.zoneAny = state.zoneAny === z ? "" : z;
  state.zoneSide = state.zoneAny ? side : null;
  updateZoneSelection();
  renderMap();
  renderPolicies();
  // the filter hides zones and shrinks the graphic – bring it back into view
  if (state.zoneAny) $("#map").scrollIntoView({ behavior: "smooth", block: "start" });
}

function clearZoneFilter() {
  if (!state.zoneAny) return;
  state.zoneAny = "";
  state.zoneSide = null;
  updateZoneSelection();
  renderMap();
  renderPolicies();
}

// one "hide deny" state drives both the graphics and the policies table;
// both checkboxes (#map-nodeny in the network tab, #f-nodeny in the policy
// filter bar) stay in sync and Reset clears it
function setNoDeny(on) {
  state.mapNoDeny = on;
  $("#map-nodeny").checked = on;
  const fn = $("#f-nodeny"); if (fn) fn.checked = on;
  updateZoneSelection();
  renderMap();
  renderPolicies();
}

function flowTouches(f, z) { return f.split("→")[0] === z || f.split("→")[1] === z; }
// A flow only shows rules that are in effect: disabled rules never count, and
// with "hide deny flows" on only accept rules do (a mixed accept+deny pair still
// allows traffic, so it stays, counted by its accept rules). A flow left with no
// rule drops out of all three views. The policies table still lists disabled
// rules (flagged), so DATA.policies is not filtered.
function flowPols(f) {
  return f.policies.map(id => DATA.policies.find(p => p.id === id))
    .filter(p => p && p.status !== "disable" && (!state.mapNoDeny || p.action === "accept"));
}
function flowBytes(f) {
  if (!state.mapNoDeny && f.policies.length === flowPols(f).length) return f.bytes_num || 0;
  return flowPols(f).reduce((s, p) => s + (Number(p.bytes_num) || 0), 0);
}
function flowCount(f) { return flowPols(f).length; }
// flows shown in the graphics right now (router-flow + deny-flow checkboxes, zone filter)
function visibleFlows() {
  return DATA ? DATA.flows.filter(f => (state.mapRouter || f.forward || !f.router) && flowCount(f) > 0 && flowVisible(f)) : [];
}
function flowVisible(f) {
  if (!state.zoneAny) return true;
  if (state.zoneSide === "L") return f.from === state.zoneAny;
  if (state.zoneSide === "R") return f.to === state.zoneAny;
  return flowTouches(`${f.from}→${f.to}`, state.zoneAny);
}

function drawEdges() {
  const net = $("#network"), svg = $("#edges");
  if (!net || !DATA) return;
  svg.replaceChildren();
  const defs = svgEl("defs");
  for (const id of ["arrow", "arrow-all"]) {
    const m = svgEl("marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" });
    m.append(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z" }));
    defs.append(m);
  }
  svg.append(defs);
  const nr = net.getBoundingClientRect();
  // map hidden (other section active): rects are all zero — skip, the
  // ResizeObserver redraws when the map becomes visible again
  if (!nr.width && !nr.height) return;
  const boxOf = name => {
    const b = $(`#network .zone[data-zone="${CSS.escape(name)}"]`);
    if (!b) return null;
    const r = b.getBoundingClientRect();
    return { x: r.left - nr.left + r.width / 2, y: r.top - nr.top + r.height / 2, top: r.top - nr.top, bot: r.bottom - nr.top, r };
  };
  // trim an endpoint from the box center to just outside the box border along
  // the direction of travel; the svg sits UNDER the zone boxes (z-index 0),
  // so the boxes cover any overlap at the rounded corners – no gaps
  const trimToBorder = (box, towards) => {
    const dx = towards.x - box.x, dy = towards.y - box.y;
    const len = Math.hypot(dx, dy) || 1;
    const ux = dx / len, uy = dy / len;
    const tx = Math.abs(ux) > 1e-6 ? (box.r.width / 2) / Math.abs(ux) : Infinity;
    const ty = Math.abs(uy) > 1e-6 ? (box.r.height / 2) / Math.abs(uy) : Infinity;
    let t = Math.max(0, Math.min(tx, ty) - 3);       // 3px overlap under the box
    if (!isFinite(t)) t = 0;                         // coincident centers (hidden box): no NaN
    return { x: box.x + ux * t, y: box.y + uy * t };
  };
  const usedZones = new Set();
  visibleFlows().forEach(f => {
    if (f.from === f.to) return;                                   // self-loop: no line
    const a0 = boxOf(f.from), b0 = boxOf(f.to);
    if (!a0 || !b0) return;
    usedZones.add(f.from); usedZones.add(f.to);
    const a = trimToBorder(a0, b0), b = trimToBorder(b0, a0);
    const g = svgEl("g", { class: "edge-group" });
    // gentle quadratic curve so parallel edges don't overlap
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    const dx = b.x - a.x, dy = b.y - a.y;
    const len = Math.hypot(dx, dy) || 1;
    const cx = mx - (dy / len) * Math.min(40, len * 0.15);
    const cy = my + (dx / len) * Math.min(40, len * 0.15);
    const d = `M ${a.x} ${a.y} Q ${cx} ${cy} ${b.x} ${b.y}`;
    const p = svgEl("path", {
      class: "edge",
      d,
      "stroke-linecap": "round",
      "marker-end": "url(#arrow)",
    });
    p.dataset.flow = `${f.from}→${f.to}`;
    const hit = svgEl("path", { class: "edge-hit", d, "stroke-linecap": "round" });
    hit.dataset.flow = p.dataset.flow;
    if (!flowVisible(f)) g.style.display = "none";
    g.append(p, hit);
    svg.append(g);
  });
  // dim zones that have no visible edge
  $$("#network .zone").forEach(b => {
    if (state.zoneAny) return;
    b.classList.toggle("dim", usedZones.size > 0 && !usedZones.has(b.dataset.zone));
  });
  bindFlowHandlers(svg);
}

function bindFlowHandlers(container) {
  // One delegated listener set per container instead of two per element, and
  // hover state is a single class on the container (CSS does the dimming), so
  // a hover costs O(1) JS work however many flows there are.
  if (container._flowBound) { container.classList.remove("flow-hover"); container._flowReset(); return; }
  container._flowBound = true;
  const flowOf = e => e.target.closest?.("[data-flow]");
  let hovered = null;
  container._flowReset = () => { hovered = null; };
  const setHover = key => {
    if (key === hovered) return;
    if (hovered !== null) container.querySelectorAll(".flow-on").forEach(n => n.classList.remove("flow-on"));
    // Sankey: dimming N translucent ribbons repaints them all, so instead the
    // whole ribbon layer is dimmed with one group opacity and only the hovered
    // ribbons are drawn again, on top, in the overlay layer
    const hl = container.querySelector(".sankey-hl");
    if (hl) hl.replaceChildren();
    hovered = key;
    container.classList.toggle("flow-hover", key !== null);
    if (key === null) return;
    container.querySelectorAll(`[data-flow="${CSS.escape(key)}"]`).forEach(n => {
      if (hl && n.classList.contains("sankey-link")) {
        const c = n.cloneNode(false);
        c.removeAttribute("data-flow");
        c.setAttribute("fill-opacity", 0.75);
        c.setAttribute("stroke-opacity", 1);
        hl.append(c);
      } else {
        (n.closest(".edge-group") || n).classList.add("flow-on");
      }
    });
  };
  // the gap between two neighbouring ribbons must not clear and re-apply the
  // highlight (flicker): leaving a flow is debounced, entering one is instant
  let clearTimer = 0;
  container.addEventListener("click", e => {
    const t = flowOf(e);
    if (!t) return;
    const [from, to] = t.dataset.flow.split("→");
    setHover(null);
    setTerm("from", from); setTerm("to", to); state.zoneAny = ""; state.zoneSide = null;
    updateZoneSelection();
    renderMap();
    goSection("policies");
  });
  container.addEventListener("pointerover", e => {
    const t = flowOf(e);
    clearTimeout(clearTimer);
    if (t) setHover(t.dataset.flow);
    else clearTimer = setTimeout(() => setHover(null), 60);
  });
  container.addEventListener("pointerleave", () => { clearTimeout(clearTimer); setHover(null); });
}

// ---------- Sankey flow view ----------
// Two columns of zone nodes (sources left, destinations right); ribbon width
// is proportional to the flow value (bytes when counters exist, else policy
// count). Per-node cursors stack the ribbons so they never overlap
// (the d3-sankey approach used by netflow tools like Netdata/ntopng).
function renderSankey() {
  const root = $("#sankey");
  if (!root || !DATA) return;
  root.replaceChildren();
  const flows = visibleFlows();
  if (!flows.length) { root.append(el("p", "muted", "No flows to show.")); return; }

  const hasBytes = flows.some(f => flowBytes(f) > 0);
  const val = f => (hasBytes ? flowBytes(f) : 0) || flowCount(f) || 1;
  const kindRank = { sslvpn: 0, wan: 1, wireguard: 2, ipsec: 2, internal: 3 };
  const zord = z => kindRank[DATA.zones.find(x => x.name === z)?.kind] ?? 3;
  const byZone = (a, b) => zord(a) - zord(b) || a.localeCompare(b);
  const srcs = [...new Set(flows.map(f => f.from))].sort(byZone);
  const dsts = [...new Set(flows.map(f => f.to))].sort(byZone);

  const outSum = {}, inSum = {};
  flows.forEach(f => { outSum[f.from] = (outSum[f.from] || 0) + val(f); inSum[f.to] = (inSum[f.to] || 0) + val(f); });
  const maxCol = Math.max(1, ...srcs.map(z => outSum[z] || 0), ...dsts.map(z => inSum[z] || 0));

  const W = Math.max(560, root.clientWidth || 900);
  const nodeW = 150, pad = 26, gap = 30;
  const scale = 460 / maxCol;                       // px per unit
  const colH = (names, sums) => names.reduce((h, z) => h + Math.max(20, sums[z] * scale), 0) + gap * (names.length - 1);
  const H = Math.max(240, Math.ceil(Math.max(colH(srcs, outSum), colH(dsts, inSum))) + pad * 2);
  const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}` });
  root.append(svg);

  const x0 = 8, x1 = W - nodeW - 8;
  const place = (names, sums) => {
    const nodes = {};
    let y = pad;
    for (const z of names) {
      const h = Math.max(20, sums[z] * scale);
      nodes[z] = { y, h };
      y += h + gap;
    }
    return nodes;
  };
  const L = place(srcs, outSum), R = place(dsts, inSum);
  const curL = {}, curR = {};
  srcs.forEach(z => curL[z] = L[z].y);
  dsts.forEach(z => curR[z] = R[z].y);

  // ribbons first (under the node bars)
  const linkLayer = svgEl("g", { class: "sankey-links" });
  svg.append(linkLayer);
  svg.append(svgEl("g", { class: "sankey-hl", "pointer-events": "none" }));
  // sort links by source rank, then by target node y, to minimize crossings
  const sorted = [...flows].sort((a, b) =>
    (srcs.indexOf(a.from) - srcs.indexOf(b.from)) || (R[a.to].y - R[b.to].y) || byZone(a.to, b.to));
  for (const f of sorted) {
    const w = Math.max(2, val(f) * scale);
    const sy = curL[f.from], ty = curR[f.to];
    curL[f.from] = sy + w; curR[f.to] = ty + w;
    const mx = (x0 + nodeW + x1) / 2;
    const color = zoneColor[f.from] || "var(--muted)";
    const d = `M ${x0 + nodeW} ${sy} C ${mx} ${sy} ${mx} ${ty} ${x1} ${ty} ` +
              `L ${x1} ${ty + w} C ${mx} ${ty + w} ${mx} ${sy + w} ${x0 + nodeW} ${sy + w} Z`;
    const p = svgEl("path", {
      class: "sankey-link", d,
      fill: color, "fill-opacity": 0.32,
      stroke: color, "stroke-opacity": 0.55, "stroke-width": 0.8,
    });
    p.dataset.flow = `${f.from}→${f.to}`;
    linkLayer.append(p);
  }
  // zone filter: hide ribbons/nodes that don't involve the selected zone
  if (state.zoneAny) {
    $$(".sankey-link", linkLayer).forEach(l => {
      if (!flowTouches(l.dataset.flow, state.zoneAny)) l.style.display = "none";
    });
  }

  // node bars + labels
  const nodeLayer = svgEl("g");
  svg.append(nodeLayer);
  const drawNode = (z, x, node, side) => {
    const g = svgEl("g", { class: "sankey-node" });
    g.dataset.zoneTip = z;
    g.dataset.zone = z;
    g.append(svgEl("rect", { x, y: node.y, width: nodeW, height: node.h, rx: 0,
                             fill: zoneColor[z] || "var(--muted)", "fill-opacity": 0.9 }));
    const anchor = side === "L" ? x + nodeW + 6 : x - 6;
    const ta = side === "L" ? "start" : "end";
    const zone = DATA.zones.find(q => q.name === z);
    const t = svgEl("text", { x: anchor, y: node.y + node.h / 2 - (zone && zone.subnets.length ? 0 : 4), "text-anchor": ta }, z);
    g.append(t);
    if (zone && zone.subnets.length) {
      g.append(svgEl("text", { x: anchor, y: node.y + node.h / 2 + 12, "text-anchor": ta, class: "sub" },
                     zone.subnets.map(s => s.values[0].replace(/ \(subnet of.*\)/, "")).join(" ")));
    }
    g.addEventListener("click", () => toggleZone(z, side));
    nodeLayer.append(g);
  };
  srcs.forEach(z => drawNode(z, x0, L[z], "L"));
  dsts.forEach(z => drawNode(z, x1, R[z], "R"));
  // zone filter: hide nodes with no visible ribbon
  if (state.zoneAny) {
    const vz = new Set(flows.flatMap(f => [f.from, f.to]));
    $$(".sankey-node", nodeLayer).forEach(n => {
      if (!vz.has(n.dataset.zone)) n.style.display = "none";
    });
  }

  bindFlowHandlers(svg);
}

// ---------- zone x zone OD matrix ----------
function renderMatrix() {
  const root = $("#matrix");
  if (!root || !DATA) return;
  root.replaceChildren();
  // with "hide deny flows" on, a mixed accept+deny flow keeps its cell and
  // degrades to "total→accept" (e.g. 2→1); only deny-only flows drop out
  const flows = visibleFlows();
  const kindRank = { sslvpn: 0, wan: 1, wireguard: 2, ipsec: 2, internal: 3 };
  const zones = [...DATA.zones].sort((a, b) => (kindRank[a.kind] ?? 3) - (kindRank[b.kind] ?? 3) || a.name.localeCompare(b.name));
  const names = zones.map(z => z.name);
  const hasBytes = flows.some(f => flowBytes(f) > 0);
  const val = f => (hasBytes ? flowBytes(f) : 0) || flowCount(f) || 1;
  const byKey = {};
  flows.forEach(f => { byKey[f.from + "→" + f.to] = f; });
  const maxV = Math.max(1, ...flows.map(val));

  const table = el("table", "matrix");
  const thead = el("thead");
  const hr = el("tr");
  hr.append(el("th", null, "from \\ to"));
  names.forEach(n => {
    const th = el("th", "zone-h");
    th.dataset.zone = n;
    th.tabIndex = 0;
    const sw = el("span", "mx-swatch");
    sw.style.background = zoneColor[n] || "var(--muted)";
    th.append(sw, document.createTextNode(n));
    th.addEventListener("click", () => toggleZone(n));
    hr.append(th);
  });
  thead.append(hr);
  table.append(thead);
  const tbody = el("tbody");
  for (const from of names) {
    const tr = el("tr");
    const rh = el("th", "row-h");
    rh.dataset.zone = from;
    rh.tabIndex = 0;
    const sw = el("span", "mx-swatch");
    sw.style.background = zoneColor[from] || "var(--muted)";
    rh.append(sw, document.createTextNode(from));
    rh.addEventListener("click", () => toggleZone(from));
    tr.append(rh);
    for (const to of names) {
      const td = el("td", "mx");
      td.dataset.f = from; td.dataset.t = to;
      if (from === to) {
        td.classList.add("empty");
        td.textContent = "–";
      } else {
        const f = byKey[from + "→" + to];
        if (f) {
          const v = val(f);
          const alpha = 0.10 + 0.55 * (v / maxV);
          td.style.background = `color-mix(in srgb, var(--series-1) ${Math.round(alpha * 100)}%, transparent)`;
          // with the toggle on, the cell shows the real accept-only value
          // (accept bytes / accept policy count) instead of the total
          td.textContent = hasBytes ? fmtBytes(v) : String(flowCount(f));
          td.dataset.flow = `${from}→${to}`;
          td.tabIndex = 0;
        } else {
          td.classList.add("empty");
          td.textContent = "·";
        }
      }
      tr.append(td);
    }
    tbody.append(tr);
  }
  table.append(tbody);
  root.append(table);
  // zone filter: hide cells outside the selected row/column, highlight its headers
  if (state.zoneAny) {
    $$("#matrix td.mx", root).forEach(td => {
      if (td.dataset.f !== state.zoneAny && td.dataset.t !== state.zoneAny) td.style.display = "none";
    });
    $$("#matrix th[data-zone]", root).forEach(th => {
      if (th.dataset.zone === state.zoneAny) th.style.outline = "2px solid var(--text-primary)";
    });
  }
  bindFlowHandlers(root);
}

// ---------- policies ----------
function setupPolicyFilters() {
  const box = $("#f-search");
  // searching (and turning tokens into chips) happens only on Enter / picking a suggestion
  box.addEventListener("input", () => { updateSuggest(); updateCopyButton(); });
  // pasting a filter string (e.g. from Copy) applies it right away
  box.addEventListener("paste", () => setTimeout(() => { if (new RegExp(`(^|\\s)[-!]?(${FILTER_KEY_RE}):`).test(box.value)) { commitSearch(); updateSuggest(); } }, 0));
  $("#f-copy").addEventListener("click", copyFilter);
  box.addEventListener("focus", updateSuggest);
  box.addEventListener("blur", () => { $("#f-menu").hidden = true; });
  box.addEventListener("keydown", e => {
    const open = !$("#f-menu").hidden;
    if (e.key === "ArrowDown" && open) { e.preventDefault(); moveSuggest(1); }
    else if (e.key === "ArrowUp" && open) { e.preventDefault(); moveSuggest(-1); }
    else if ((e.key === "Enter" || e.key === "Tab") && open && suggest.active >= 0) { e.preventDefault(); pickSuggestion(suggest.active); }
    else if (e.key === "Escape" && open) { e.preventDefault(); $("#f-menu").hidden = true; }
    else if (e.key === "Enter") { commitSearch(); updateSuggest(); }
    else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "c" && box.selectionStart === box.selectionEnd) { e.preventDefault(); copyFilter(); }
    else if (e.key === "Backspace" && !box.value) { removeLastToken(); updateSuggest(); }
  });
  $("#f-box").addEventListener("click", e => { if (e.target.id === "f-box") box.focus(); });
  // Shift+click would extend the text selection (and the selection guard below would then
  // swallow the click), so a shift-press on a filterable value must not start one
  $("#policy-table tbody").addEventListener("mousedown", e => {
    if (e.shiftKey && e.target.closest("[data-fk]")) e.preventDefault();
  });
  $("#policy-table tbody").addEventListener("click", e => {
    const n = e.target.closest("[data-fk]");
    if (n && (e.shiftKey || !String(getSelection()).trim())) addFilter(n.dataset.fk, n.dataset.fv, e.shiftKey ? "or" : e.altKey ? "not" : "");
  });
  $("#f-nodeny").addEventListener("change", e => setNoDeny(e.target.checked));
  $("#f-reset").addEventListener("click", () => {
    Object.assign(state, { search: "", zoneAny: "", zoneSide: null, terms: [] });
    $("#f-search").value = "";
    updateZoneSelection(); renderMap();
    setNoDeny(false);
  });
  $$("#policy-table th[data-sort]").forEach(th => th.addEventListener("click", () => {
    const k = th.dataset.sort;
    state.dir = state.sort === k ? -state.dir : (k === "bytes_num" ? -1 : 1);
    state.sort = k;
    renderPolicies();
  }));
}

// Policy filters live as removable tokens inside the search box (like PAN-OS).
// Syntax: `key:value`  ·  `-key:value` (NOT)  ·  `key:a|b` (OR)  ·  values with spaces in "quotes".
// Tokens are created on Enter; a custom suggestion menu offers keys and values.
const FILTER_KEYS = {
  from:    { hint: "source zone" },
  to:      { hint: "destination zone" },
  zone:    { hint: "source or destination zone" },
  action:  { hint: "accept | deny" },
  src:     { hint: "source address (name, IP, subnet)" },
  dst:     { hint: "destination address (name, IP, subnet)" },
  service: { hint: "service name or port" },
  flag:    { hint: "finding on the rule (zero, all-service, …)" },
};
const FILTER_KEY_RE = Object.keys(FILTER_KEYS).join("|");
const VALUE_RE = '(?:"[^"]*"|[^\\s"|]+)(?:\\|(?:"[^"]*"|[^\\s"|]+))*';
const suggest = { items: [], active: -1 };

function quoteIfNeeded(v) { return /\s/.test(v) ? `"${v}"` : v; }

function flagCandidates() {
  return [{ val: "any", hint: "any finding" }, ...Object.entries(FLAG_META).map(([k, m]) => ({ val: k, hint: m[1] }))];
}

// canonical value for a typed token, or "" when it is not valid
function resolveTokenValue(key, raw) {
  const n = raw.toLowerCase();
  if (key === "from" || key === "to" || key === "zone") {
    const z = DATA.zones.find(z => z.name.toLowerCase() === n);
    return z ? z.name : "";
  }
  if (key === "action") return n === "accept" || n === "deny" ? n : "";
  if (key === "flag") return flagCandidates().some(c => c.val === n) ? n : "";
  return raw.trim();
}

function splitValues(s) {
  return [...s.matchAll(/"([^"]*)"|([^|"]+)/g)].map(m => m[1] ?? m[2]).filter(Boolean);
}

function applyToken(key, vals, neg = false) {
  // a single positive zone also drives the network map
  if (key === "zone" && !neg && vals.length === 1) { state.zoneAny = vals[0]; state.zoneSide = null; return; }
  const sig = [...vals].sort().join("\n");
  if (!state.terms.some(t => t.key === key && t.neg === neg && [...t.vals].sort().join("\n") === sig)) state.terms.push({ key, vals, neg });
}

// replace the positive from/to term (flow clicks)
function setTerm(key, val) {
  state.terms = state.terms.filter(t => !(t.key === key && !t.neg));
  state.terms.push({ key, vals: [val], neg: false });
}

function extractTokens() {
  const box = $("#f-search");
  const re = new RegExp(`(^|\\s)([-!]?)(${FILTER_KEY_RE}):(${VALUE_RE})(?=\\s|$)`, "g");
  let zone = false;
  box.value = box.value.replace(re, (m, pre, neg, key, raw) => {
    const vals = splitValues(raw).map(v => resolveTokenValue(key, v));
    if (!vals.length || vals.some(v => !v)) return m;
    applyToken(key, vals, !!neg);
    if (key === "zone") zone = true;
    return pre;
  }).replace(/^\s+/, "");
  if (zone) { updateZoneSelection(); renderMap(); }
}

function commitSearch() {
  extractTokens();
  state.search = $("#f-search").value.trim().toLowerCase();
  renderPolicies();
}

function filterTokens() {
  const t = [];
  if (state.zoneAny) t.push({ key: state.zoneSide === "L" ? "from" : state.zoneSide === "R" ? "to" : "zone", vals: [state.zoneAny], neg: false, remove: clearZoneFilter });
  for (const term of state.terms) t.push({ ...term, remove: () => { state.terms = state.terms.filter(x => x !== term); renderPolicies(); } });
  return t;
}

// make a value in the policies table clickable: click adds it to the filter,
// shift+click adds it as an alternative (OR) to the existing token of that key
function fclick(node, key, val) {
  node.dataset.fk = key;
  node.dataset.fv = val;
  node.classList.add("fclick");
  return node;
}

function addFilter(key, val, mode) {
  if (mode === "or") {
    const t = state.terms.find(t => t.key === key && !t.neg);
    if (t) { if (!t.vals.includes(val)) t.vals = [...t.vals, val]; renderPolicies(); return; }
  }
  applyToken(key, [val], mode === "not");
  if (key === "zone") { updateZoneSelection(); renderMap(); }
  renderPolicies();
}

// the whole filter as text, pasteable back into the box
function filterText() {
  const parts = filterTokens().map(t => `${t.neg ? "-" : ""}${t.key}:${t.vals.map(quoteIfNeeded).join("|")}`);
  const free = $("#f-search").value.trim();
  if (free) parts.push(free);
  return parts.join(" ");
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* insecure context etc. */ }
  const ta = el("textarea");
  ta.value = text;
  ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { /* ignore */ }
  ta.remove();
  return ok;
}

async function copyFilter() {
  const text = filterText();
  if (!text) return;
  const btn = $("#f-copy");
  const ok = await copyText(text);
  btn.textContent = ok ? "Copied" : "Failed";
  setTimeout(() => { btn.textContent = "Copy"; }, 1200);
  $("#f-search").focus();
}

function updateCopyButton() {
  $("#f-copy").hidden = !filterText();
}

function removeLastToken() {
  const t = filterTokens();
  if (t.length) t[t.length - 1].remove();
}

function renderFilterTokens() {
  updateCopyButton();
  $("#f-tokens").replaceChildren(...filterTokens().map(t => {
    const c = el("span", `ftoken k-${t.key}${t.neg ? " neg" : ""}`);
    c.append(el("span", "ftoken-k", t.neg ? `not ${t.key}` : t.key));
    const v = el("span", "ftoken-v");
    t.vals.forEach((val, i) => {
      if (i) v.append(el("span", "ftoken-or", "or"));
      if (zoneColor[val] && (t.key === "from" || t.key === "to" || t.key === "zone")) {
        const sw = el("span", "zone-swatch");
        sw.style.background = zoneColor[val];
        v.append(sw);
      }
      v.append(el("span", t.key === "action" ? `act-${val === "accept" ? "accept" : "deny"}` : null, val));
    });
    c.append(v);
    const x = el("button", "ftoken-x", "×");
    x.type = "button";
    x.title = "Remove filter";
    x.setAttribute("aria-label", `Remove ${t.key} filter`);
    x.addEventListener("click", () => { t.remove(); $("#f-search").focus(); });
    c.append(x);
    return c;
  }));
}

// ----- suggestion menu -----
// the token being typed: optional -/! prefix, optional key:, then the last |-separated value
function currentToken() {
  const v = $("#f-search").value;
  const m = new RegExp(`(?:^|\\s)([-!]?)(?:(${FILTER_KEY_RE}):)?("[^"]*|\\S*)$`).exec(v);
  const start = m.index + (m[0].length - m[0].trimStart().length);
  const body = m[3] || "";
  const bar = body.lastIndexOf("|");
  const seg = bar >= 0 && !/^"[^"]*$/.test(body) ? body.slice(bar + 1) : body;
  const segStart = v.length - seg.length;
  return { start, neg: m[1], key: m[2] || "", text: seg.replace(/^"/, ""), segStart };
}

function valueCandidates(key) {
  if (key === "from" || key === "to" || key === "zone") return DATA.zones.map(z => ({ val: z.name, hint: KIND_LABEL[z.kind] || z.kind || "" }));
  if (key === "action") return [{ val: "accept", hint: "" }, { val: "deny", hint: "" }];
  if (key === "flag") return flagCandidates();
  if (key === "src" || key === "dst") return Object.keys(DATA.addresses).map(n => ({ val: n, hint: (DATA.addresses[n].values || []).slice(0, 2).join(", ") }));
  if (key === "service") return Object.keys(DATA.services).map(n => ({ val: n, hint: (DATA.services[n].values || []).slice(0, 2).join(", ") }));
  return [];
}

function updateSuggest() {
  const menu = $("#f-menu");
  const tok = currentToken();
  const q = tok.text.toLowerCase();
  let items;
  if (tok.key) {
    items = valueCandidates(tok.key)
      .filter(c => c.val.toLowerCase().includes(q))
      .sort((a, b) => (b.val.toLowerCase().startsWith(q) ? 1 : 0) - (a.val.toLowerCase().startsWith(q) ? 1 : 0))
      .slice(0, 50)
      .map(c => ({ label: c.val, hint: c.hint, cut: tok.segStart, insert: `${quoteIfNeeded(c.val)} ` }));
  } else if (tok.text.includes(":")) {
    items = [];
  } else {
    items = Object.entries(FILTER_KEYS)
      .filter(([k]) => k.startsWith(q))
      .map(([k, d]) => ({ label: `${tok.neg}${k}:`, hint: d.hint, cut: tok.start, insert: `${tok.neg}${k}:`, keyOnly: true }));
  }
  suggest.items = items;
  suggest.active = -1;
  menu.replaceChildren(...items.map((it, i) => {
    const row = el("div", "suggest-item");
    row.setAttribute("role", "option");
    row.append(el("span", "suggest-label", it.label));
    if (it.hint) row.append(el("span", "suggest-hint", it.hint));
    row.addEventListener("mousedown", e => { e.preventDefault(); pickSuggestion(i); });
    return row;
  }));
  menu.hidden = !items.length || document.activeElement !== $("#f-search");
}

function moveSuggest(d) {
  const rows = $$("#f-menu .suggest-item");
  if (!rows.length) return;
  suggest.active = (suggest.active + d + rows.length) % rows.length;
  rows.forEach((r, i) => r.classList.toggle("active", i === suggest.active));
  rows[suggest.active].scrollIntoView({ block: "nearest" });
}

function pickSuggestion(i) {
  const it = suggest.items[i];
  if (!it) return;
  const box = $("#f-search");
  box.value = box.value.slice(0, it.cut) + it.insert;
  box.focus();
  if (it.keyOnly) { updateSuggest(); return; }
  commitSearch();
  updateSuggest();
}

function buildHaystack(p) {
  const parts = [p.name, p.comments, polNum(p.id), p.family === "ipv6" ? "ipv6" : "", ...p.srcintf, ...p.dstintf, ...p.srcaddr, ...p.dstaddr,
    ...p.service, ...p.groups, ...p.users, ...(p.conditions || [])];
  for (const a of [...p.srcaddr, ...p.dstaddr]) {
    const o = DATA.addresses[a];
    if (o) parts.push(...(o.values || []), ...(o.resolved || []));
  }
  for (const s of p.service) {
    const o = DATA.services[s];
    if (o) parts.push(...(o.values || []), ...(o.members || []));
  }
  return parts.join(" ").toLowerCase();
}

// src:/dst:/service: match whole tokens, never substrings (service:443 must not hit 8443).
function ip4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return m && m.slice(1).every(x => +x < 256) ? (((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4]) : null;
}

function wordMatches(word, q, qn, qip) {
  if (word === q) return true;
  if (qn !== null) { // numeric port: exact, or inside a range "a-b"
    const r = /^(\d+)-(\d+)$/.exec(word);
    return !!r && +r[1] <= qn && qn <= +r[2];
  }
  const [addr, bits] = word.split("/");
  if (bits === undefined) return false;
  if (addr === q) return true;
  if (qip === null || !/^\d+$/.test(bits) || +bits > 32) return false;
  const base = ip4(addr);
  if (base === null) return false;
  const size = 2 ** (32 - +bits);
  return Math.floor(base / size) === Math.floor(qip / size); // q inside addr/bits
}

function matchOne(p, key, val) {
  if (key === "action") return p.action === val;
  if (key === "from") return p.srcintf.includes(val);
  if (key === "to") return p.dstintf.includes(val);
  if (key === "zone") return p.srcintf.includes(val) || p.dstintf.includes(val);
  if (key === "flag") return val === "any" ? p.flags.length > 0 : p.flags.some(f => f.key === val);
  const names = key === "src" ? p.srcaddr : key === "dst" ? p.dstaddr : p.service;
  const dict = key === "service" ? DATA.services : DATA.addresses;
  const q = val.toLowerCase();
  const qn = key === "service" && /^\d+$/.test(q) ? +q : null;
  const qip = ip4(q);
  return names.some(n => {
    if (n.toLowerCase() === q) return true;
    const o = dict[n] || {};
    const words = [n, ...(o.values || []), ...(o.resolved || []), ...(o.members || [])]
      .join(" ").toLowerCase().split(/[\s,()]+/).filter(Boolean);
    return words.some(w => wordMatches(w, q, qn, qip));
  });
}

function termMatches(p, t) {
  return t.neg !== t.vals.some(v => matchOne(p, t.key, v));
}

function policyVisible(p, hay) {
  // "hide deny flows" also filters the policies table: deny rules are hidden
  if (state.mapNoDeny && p.action === "deny") return false;
  if (state.zoneAny) {
    if (state.zoneSide === "L" && !p.srcintf.includes(state.zoneAny)) return false;
    else if (state.zoneSide === "R" && !p.dstintf.includes(state.zoneAny)) return false;
    else if (!state.zoneSide && !p.srcintf.includes(state.zoneAny) && !p.dstintf.includes(state.zoneAny)) return false;
  }
  for (const t of state.terms) if (!termMatches(p, t)) return false;
  if (state.search && !hay.includes(state.search)) return false;
  return true;
}

function renderPolicies(highlightId) {
  if (!DATA) return;
  renderFilterTokens();
  const tb = $("#policy-table tbody");
  tb.replaceChildren();
  const rows = DATA.policies
    .map(p => ({ p, hay: buildHaystack(p) }))
    .filter(({ p, hay }) => policyVisible(p, hay))
    .sort((a, b) => {
      const k = state.sort, d = state.dir;
      const va = a.p[k], vb = b.p[k];
      if (va === undefined || va === null) return 1;
      if (vb === undefined || vb === null) return -1;
      return (typeof va === "number" ? va - vb : String(va).localeCompare(String(vb))) * d;
    });
  const fn = $("#f-nodeny"); if (fn) fn.checked = state.mapNoDeny;
  const denyHidden = state.mapNoDeny ? DATA.policies.filter(p => p.action === "deny").length : 0;
  $("#policy-count").textContent = `${rows.length} of ${DATA.policies.length} policies` + (denyHidden ? ` · ${denyHidden} deny rules hidden` : "");
  $$("#policy-table th[data-sort]").forEach(th => {
    th.classList.toggle("sorted-asc", th.dataset.sort === state.sort && state.dir === 1);
    th.classList.toggle("sorted-desc", th.dataset.sort === state.sort && state.dir === -1);
  });
  for (const { p } of rows) {
    const tr = el("tr");
    if (p.implicit) tr.classList.add("implicit");
    if (p.status === "disable") tr.classList.add("disabled");
    if (highlightId && p.id === highlightId) tr.classList.add("selected-row");
    tr.dataset.pid = p.id;

    tr.append(el("td", "num", String(p.seq)));
    const pidTd = el("td", "pid", polNum(p.id));
    if (p.family) pidTd.append(el("div", "fam-tag", p.family === "ipv6" ? "IPv6" : "IPv4+6"));
    tr.append(pidTd);
    const nameTd = el("td");
    nameTd.append(el("div", "pname", p.name || (p.chain ? `${p.chain} rule` : "(no name)")));
    if (p.comments && p.comments !== p.name) nameTd.append(el("div", "pcomment", p.comments));
    if (p.conditions && p.conditions.length) {
      const c = el("div", "pcomment pcond", `Also matches: ${p.conditions.join(", ")}`);
      c.title = "Match conditions the tool does not evaluate; this rule matches less than its zones, addresses and services say.";
      nameTd.append(c);
    }
    tr.append(nameTd);

    const zoneCell = (raw, key) => {
      const td = el("td"), list = el("span", "cell-list");
      raw.forEach(z => {
        const b = zoneBadge(z);
        list.append(DATA.zones.some(x => x.name === z) ? fclick(b, key, z) : b);
      });
      td.append(list);
      return td;
    };
    tr.append(zoneCell(p.srcintf_raw || p.srcintf, "from"), zoneCell(p.dstintf_raw || p.dstintf, "to"));

    const srcTd = el("td"), dstTd = el("td");
    const s1 = el("span", "cell-list"); p.srcaddr.forEach(a => s1.append(fclick(addrChip(a, p.srcintf[0]), "src", a)));
    const s2 = el("span", "cell-list"); p.dstaddr.forEach(a => s2.append(fclick(addrChip(a, p.dstintf[0]), "dst", a)));
    srcTd.append(s1); dstTd.append(s2);
    tr.append(srcTd, dstTd);

    const svcTd = el("td");
    const sc = el("span", "cell-list"); p.service.forEach(s => sc.append(fclick(svcChip(s), "service", s)));
    svcTd.append(sc);
    tr.append(svcTd);

    tr.append(el("td", null, [...p.groups, ...p.users].join(", ") || "–"));

    const act = el("td");
    act.append(fclick(el("span", p.action === "accept" ? "act-accept" : "act-deny", p.action), "action", p.action));
    if (p.nat === "enable") act.append(el("div", "pcomment", `NAT: ${p.poolname.join(", ") || "yes"}`));
    if (p.status === "disable") act.append(el("div", "pcomment", "disabled"));
    if (p.logtraffic && p.logtraffic !== "all") act.append(el("div", "pcomment", `log: ${p.logtraffic}`));
    tr.append(act);

    const bt = el("td", "num");
    bt.append(el("div", null, p.bytes ?? fmtBytes(p.bytes_num)));
    if (p.bytes_num) {
      const bar = el("div", "bar");
      bar.style.width = `${Math.min(100, Math.max(2, Math.log10(p.bytes_num + 1) * 12))}px`;
      bt.append(bar);
    }
    tr.append(bt);

    const fTd = el("td");
    const fc = el("span", "cell-list"); p.flags.forEach(f => fc.append(flagChip(f)));
    const sh = shadowIndex();
    const shadowedBy = sh.by.get(p.id);
    if (shadowedBy) fc.append(shadowChip(shadowedBy));
    fTd.append(fc);
    tr.append(fTd);

    tb.append(tr);
  }
  if (highlightId) {
    const row = $(`#policy-table tr[data-pid="${CSS.escape(highlightId)}"]`);
    if (row) row.scrollIntoView({ block: "center" });
  }
}

// Shadowing comes from the audit (server mode only): for the current site,
// by = policy id -> finding (which earlier rule covers it). Cached per
// findings array.
let SHADOW_CACHE = { src: null, val: null };
function shadowIndex() {
  const findings = (AUDITS[DATA && DATA.id] || {}).findings || null;
  if (SHADOW_CACHE.src === findings && SHADOW_CACHE.val) return SHADOW_CACHE.val;
  const val = { by: new Map() };
  for (const f of findings || []) {
    if (f.key !== "policy-shadowed" || !f.ref || !f.related) continue;
    const id = f.ref.replace(/^policy:/, ""), by = f.related.replace(/^policy:/, "");
    val.by.set(id, { ...f, id, by });
  }
  SHADOW_CACHE = { src: findings, val };
  return val;
}
function shadowChip(f) {
  const label = `shadowed by #${polNum(f.by)} · ${ruleLabel(f.by)}`;
  const s = el("span", `flag link sev-${f.severity}`, label);
  s.dataset.flag = "policy-shadowed";
  s.tabIndex = 0;
  s.title = `${f.text} — click to show rule #${f.by}`;
  const go = () => {
    state.search = String(f.by).toLowerCase();
    $("#f-search").value = f.by;
    renderPolicies(f.by);
  };
  s.addEventListener("click", go);
  s.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  return s;
}

// ---------- objects ----------
function setupObjectFilter() {
  $("#o-search").addEventListener("input", e => renderObjects(e.target.value.trim().toLowerCase()));
}
function renderObjects(filter) {
  if (!DATA) return;
  const tb = $("#object-table tbody");
  tb.replaceChildren();
  const rows = Object.values(DATA.addresses).filter(a =>
    !filter || a.name.toLowerCase().includes(filter) ||
    (a.values || []).some(v => v.toLowerCase().includes(filter)) ||
    (a.comment || "").toLowerCase().includes(filter));
  for (const a of rows.sort((x, y) => x.name.localeCompare(y.name))) {
    const tr = el("tr");
    const n = el("td"); n.append(el("span", "pname", a.name));
    tr.append(n, el("td", null, a.type || a.kind), el("td", null, (a.values || []).join("; ") || "–"),
               el("td", null, (a.zones || []).join(", ") || "–"),
               usedInCell(a.used_in),
               el("td", null, a.comment || ""));
    tb.append(tr);
  }
}

// "Used in policies" cell: one rule per line, labelled with the rule name
// (falls back to "<chain> rule" / "(no name)"); the id is in the tooltip.
// Click jumps to the rule in the policies table.
// Collapsed lists never exceed 5 lines: up to 5 rules fit as-is, more show
// the first 4 and the 5th line is the "+N more" toggle.
const USED_IN_MAX = 5, USED_IN_SHOWN = 4;
function usedInCell(ids) {
  const td = el("td");
  if (!ids || !ids.length) { td.textContent = "–"; return td; }
  const list = el("div");
  const toggle = el("button", "used-toggle", "");
  toggle.type = "button";
  let open = false;
  const paint = () => {
    list.replaceChildren();
    const long = ids.length > USED_IN_MAX;
    const shown = long && !open ? ids.slice(0, USED_IN_SHOWN) : ids;
    for (const id of shown) list.append(usedInLink(id));
    toggle.textContent = open ? "show fewer" : `+${ids.length - USED_IN_SHOWN} more`;
    toggle.hidden = !long;
  };
  toggle.addEventListener("click", () => { open = !open; paint(); });
  paint();
  td.append(list, toggle);
  return td;
}
function usedInLink(id) {
  const b = el("button", "used-rule", ruleLabel(id));
  b.type = "button";
  b.title = `rule #${id}`;
  b.addEventListener("click", () => {
    state.search = String(id).toLowerCase();
    $("#f-search").value = id;
    goSection("policies");
    setTimeout(() => renderPolicies(id), 0);
  });
  return b;
}

// ---------- VPN ----------
function kvTable(settings, skip = new Set()) {
  const dl = el("dl", "kv");
  for (const [k, v] of Object.entries(settings || {})) {
    if (skip.has(k)) continue;
    const val = Array.isArray(v) ? v.join(" ") : v;
    if (val === "" || val === undefined) continue;
    dl.append(el("dt", null, k), el("dd", null, String(val)));
  }
  return dl;
}
const settingsLine = s => Object.entries(s || {})
  .map(([k, v]) => { const val = Array.isArray(v) ? v.join(" ") : v; return val === "" || val === undefined ? k : `${k}=${val}`; })
  .join(" ");
function namedTable(items, firstHeader) {
  const tb = el("table");
  const thead = el("thead");
  thead.append(...[firstHeader, "Settings"].map(h => el("th", null, h)));
  tb.append(thead);
  const body = el("tbody");
  items.forEach(it => {
    const tr = el("tr");
    tr.append(el("td", null, it.name), el("td", null, settingsLine(it.settings)));
    body.append(tr);
  });
  tb.append(body);
  return tb;
}
function renderVpn() {
  const root = $("#vpn-content");
  root.replaceChildren();
  if (!DATA) return;
  const vpn = DATA.vpn || {};
  (vpn.ipsec || []).forEach(t => {
    const card = el("div");
    card.append(el("h3", null, `IPsec tunnel: ${t.name}`));
    card.append(kvTable(t.settings));
    if (t.phase2 && t.phase2.length) card.append(namedTable(t.phase2, "Phase 2"));
    if (t.local) card.append(el("p", "muted", `local: ${t.local.map(x => x.name).join(", ")} · remote: ${t.remote.map(x => x.name).join(", ")}`));
    root.append(card);
  });
  (vpn.dialup || []).forEach(t => {
    const card = el("div");
    card.append(el("h3", null, `IPsec dialup (client-to-site): ${t.name}`));
    card.append(kvTable(t.settings));
    if (t.identities && t.identities.length) card.append(namedTable(t.identities, "Identity"));
    if (t.phase2 && t.phase2.length) card.append(namedTable(t.phase2, "Phase 2 / template"));
    root.append(card);
  });
  (vpn.ipsec_proposals || []).forEach(pr => {
    const card = el("div");
    card.append(el("h3", null, `IPsec proposal: ${pr.name}`));
    card.append(kvTable(pr.settings));
    root.append(card);
  });
  if ((vpn.ipsec_modecfg || []).length) {
    const card = el("div");
    card.append(el("h3", null, "IPsec mode-config address pools"));
    vpn.ipsec_modecfg.forEach(m => card.append(el("p", "muted", `${m.name}: ${settingsLine(m.settings)}`)));
    root.append(card);
  }
  (vpn.wireguard || []).forEach(w => {
    const card = el("div");
    card.append(el("h3", null, `WireGuard: ${w.name}`));
    card.append(kvTable(w.settings));
    if (w.peers && w.peers.length) card.append(namedTable(w.peers, "Peer"));
    root.append(card);
  });
  if (vpn.ssl && (Object.keys(vpn.ssl.settings || {}).length || (vpn.ssl.portals || []).length || (vpn.ssl.auth_rules || []).length)) {
    const card = el("div");
    card.append(el("h3", null, "SSL-VPN / remote access"));
    card.append(kvTable(vpn.ssl.settings));
    (vpn.ssl.auth_rules || []).forEach(r => card.append(el("p", "muted", `auth rule ${r.id}: ${Object.entries(r).filter(([k]) => k !== "id").map(([k, v]) => `${k}=${v}`).join(" ")}`)));
    (vpn.ssl.portals || []).forEach(p => card.append(el("p", null, `portal ${p.name}: ${settingsLine(p.settings)}`)));
    root.append(card);
  }
  if (!root.children.length) root.append(el("p", "muted", "No VPN configuration in the export."));
}

// ---------- audit ----------
// Findings come from the server (GET /api/firewalls/<id>/audit, or the
// "audits" map in the /api/review payload) — computed from the YAML rule
// set. Static/CLI mode (data.json) has no audits. Findings are listed in
// the table only, never marked in the graphics.
function setupAuditFilters() {
  if (!parseHash()) { // static data.json: no server to render exports or audits
    $$("#a-fmt, #a-export, #ra-fmt, #ra-export").forEach(x => { (x.closest("label") || x).hidden = true; });
    $("#overview-nav a[data-section=audit]").hidden = true;
  }
  $("#a-search").addEventListener("input", e => { astate.search = e.target.value.trim().toLowerCase(); renderAudit(); });
  $("#a-sev").addEventListener("change", e => { astate.sev = e.target.value; renderAudit(); });
  $("#a-cat").addEventListener("change", e => { astate.cat = e.target.value; renderAudit(); });
  $("#a-fam").addEventListener("change", e => { astate.fam = e.target.value; renderAudit(); });
  $("#a-export").addEventListener("click", () => exportAudit("a", siteExportIds(), astate));
  $("#ra-export").addEventListener("click", () => exportAudit("ra", traceIds(), rstate));
  $("#ra-search").addEventListener("input", e => { rstate.search = e.target.value.trim().toLowerCase(); renderReviewAudit(); });
  for (const [id, key] of [["#ra-site", "site"], ["#ra-sev", "sev"], ["#ra-cat", "cat"], ["#ra-fam", "fam"]]) {
    $(id).addEventListener("change", e => { rstate[key] = e.target.value; renderReviewAudit(); });
  }
  $("#ra-reset").addEventListener("click", () => {
    Object.assign(rstate, { search: "", site: "", sev: "", cat: "", fam: "" });
    $("#ra-fam").value = ""; $("#ra-search").value = ""; $("#ra-site").value = ""; $("#ra-sev").value = ""; $("#ra-cat").value = "";
    renderReviewAudit();
  });
  $("#a-reset").addEventListener("click", () => {
    Object.assign(astate, { search: "", sev: "", cat: "", fam: "" });
    $("#a-fam").value = ""; $("#a-search").value = ""; $("#a-sev").value = ""; $("#a-cat").value = "";
    renderAudit();
  });
}

function auditRefLink(ref) {
  // policy:<id> / object:<name> / zone:<name> jump to the matching section
  // with the search filter pre-applied; vpn:/setting: refs are plain text.
  // The label is enriched from the loaded site data (policy name, object
  // type, zone kind) so the reference is readable without switching tabs.
  const span = el("span", "cell-list");
  const [kind, ...rest] = (ref || "").split(":");
  const val = rest.join(":");
  if (!kind || !val) return el("span", "muted", ref || "–");
  if (kind === "policy" || kind === "object" || kind === "zone") {
    let label = kind === "policy" ? `policy:${polNum(val)}` : ref;
    if (DATA && kind === "policy") {
      const p = DATA.policies.find(p => p.id === val);
      if (p) {
        const shown = `policy:${polNum(val)}${p.family === "ipv6" ? " (IPv6)" : ""}`;
        label = p.name ? `${shown} · ${p.name}` : `${shown} · ${p.chain ? p.chain + " rule" : "(no name)"}`;
      }
    } else if (DATA && kind === "object") {
      const o = DATA.addresses[val] || DATA.services[val];
      if (o) label = `${ref} · ${o.type || o.kind}`;
    } else if (DATA && kind === "zone") {
      const z = DATA.zones.find(z => z.name === val);
      if (z) label = `${ref} · ${KIND_LABEL[z.kind] || z.kind}`;
    }
    const b = el("button", "ghost ref-link", label);
    b.type = "button";
    b.title = kind === "policy" ? `policy:${polNum(val)}` : ref;
    b.addEventListener("click", () => {
      if (kind === "policy") {
        state.search = polNum(val).toLowerCase();
        $("#f-search").value = polNum(val);
        goSection("policies");
        // goSection's hashchange re-renders policies without a highlight;
        // re-apply the highlight after it ran (setTimeout, not rAF — rAF is
        // paused in hidden tabs)
        setTimeout(() => renderPolicies(val), 0);
      } else if (kind === "object") {
        $("#o-search").value = val;
        goSection("objects");
        renderObjects(val.toLowerCase());
      } else {
        state.zoneAny = val; state.zoneSide = null;
        updateZoneSelection(); goSection("map");
      }
    });
    span.append(b);
    return span;
  }
  span.append(el("span", "mono", ref));
  return span;
}

// Same predicate as Filter.Match in internal/auditexport: the export follows the table filters.
function auditMatch(f, st) {
  if (st.sev && f.severity !== st.sev) return false;
  if (st.cat && f.category !== st.cat) return false;
  if (st.fam === "ipv6" && !f.family) return false;
  if (st.fam === "ipv4" && (!(f.ref || "").startsWith("policy:") || f.family === "ipv6")) return false;
  if (st.search) {
    const hay = `${f.key} ${f.title} ${f.text} ${f.ref} ${f.cis || ""} ${f.category}`.toLowerCase();
    if (!hay.includes(st.search)) return false;
  }
  return true;
}

// Review-wide audit (overview sidebar): the findings of every site of the review
// in one table, including the cross-site findings the review merges in.
function renderReviewAudit() {
  const tb = $("#ra-table tbody");
  tb.replaceChildren();
  const sel = $("#ra-site");
  if (sel.options.length <= 1) RAW.sites.forEach(s => sel.append(new Option(s.id, s.id)));
  sel.value = rstate.site;
  const all = [];
  for (const s of RAW.sites) {
    if (rstate.site && s.id !== rstate.site) continue;
    for (const f of (AUDITS[s.id]?.findings || [])) if (auditMatch(f, rstate)) all.push({ site: s.id, f });
  }
  const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  all.sort((x, y) => (sevRank[x.f.severity] ?? 5) - (sevRank[y.f.severity] ?? 5));
  const total = RAW.sites.reduce((n, s) => n + (AUDITS[s.id]?.findings || []).length, 0);
  $("#ra-count").textContent = `${all.length} of ${total} findings`;
  for (const { site, f } of all) {
    const tr = el("tr");
    const sev = el("span", `flag sev-${f.severity}`, f.severity);
    sev.title = f.cis ? `${f.key} — ${f.cis}` : f.key;
    const sevTd = el("td"); sevTd.append(sev);
    const siteTd = el("td"); // clicking the site opens its own audit section
    const link = el("a", null, site);
    link.href = "#";
    link.addEventListener("click", e => { e.preventDefault(); selectView(site); goSection("audit"); });
    siteTd.append(link);
    const fTd = el("td");
    const nameDiv = el("div", "pname", f.title || f.key);
    if (f.family) nameDiv.append(" ", el("span", "fam-tag", f.family === "ipv6" ? "IPv6" : "IPv4+6"));
    fTd.append(nameDiv, el("div", "psum", f.text));
    const refTd = el("td"); refTd.append(el("span", "mono", f.ref && f.ref.startsWith("policy:") ? `policy:${polNum(f.ref.slice(7))}` : f.ref || ""));
    tr.append(sevTd, siteTd, el("td", null, f.category), fTd, refTd);
    tb.append(tr);
  }
  if (!all.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No findings match the filters.");
    td.colSpan = 5;
    tr.append(td);
    tb.append(tr);
  }
}

// Firewall id(s) behind the site being viewed: the hash lists the ids in the
// same order as RAW.sites (the server builds the review in request order).
function siteExportIds() {
  const ids = traceIds();
  const i = RAW.sites.findIndex(s => s.id === (DATA && DATA.id));
  return i >= 0 && ids[i] ? [ids[i]] : ids;
}

// Download the audit as json/csv/pdf. The server renders it (one place, tested)
// with the same filters the table shows; the browser only saves the bytes.
async function exportAudit(prefix, ids, st) {
  const btn = $(`#${prefix}-export`);
  const format = $(`#${prefix}-fmt`).value;
  const filter = { severity: st.sev, category: st.cat, family: st.fam, search: st.search };
  if (prefix === "ra" && st.site) { // one site picked in the review table: export just that one
    const i = RAW.sites.findIndex(s => s.id === st.site);
    if (i >= 0 && ids[i]) ids = [ids[i]];
  }
  btn.disabled = true;
  try {
    $(prefix === "ra" ? "#ra-note" : "#audit-rules-note").textContent = "";
    const r = await fetch("/api/audit/export", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids, format, filter }),
    });
    if (!r.ok) {
      const body = await r.json().catch(() => ({}));
      throw new Error(body.error || `HTTP ${r.status}`);
    }
    const name = (r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || `rampart-audit.${format}`;
    const url = URL.createObjectURL(await r.blob());
    const a = el("a");
    a.href = url; a.download = name;
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (err) {
    $(prefix === "ra" ? "#ra-note" : "#audit-rules-note").textContent = `Export failed: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

function renderAudit() {
  if (!DATA) return;
  const tb = $("#audit-table tbody");
  tb.replaceChildren();
  const res = AUDITS[DATA.id];
  const note = $("#audit-rules-note");
  if (!res) {
    $("#audit-count").textContent = "";
    note.textContent = "No audit data in static mode — use the server (or `rampart audit` on the CLI).";
    return;
  }
  const findings = res.findings || [];
  const warns = res.rules_warnings || [];
  note.textContent = warns.length ? `Rule warnings: ${warns.join("; ")}` : "";
  const rows = findings.filter(f => auditMatch(f, astate));
  $("#audit-count").textContent = `${rows.length} of ${findings.length} findings`;
  for (const f of rows) {
    const tr = el("tr");
    const sev = el("span", `flag sev-${f.severity}`, f.severity);
    sev.title = f.cis ? `${f.key} — ${f.cis}` : f.key;
    const sevTd = el("td"); sevTd.append(sev); // el() takes text, not elements
    const refTd = el("td"); refTd.append(auditRefLink(f.ref));
    tr.append(sevTd, el("td", null, f.category));
    const fTd = el("td");
    const nameDiv = el("div", "pname", f.title || f.key);
    if (f.family) nameDiv.append(" ", el("span", "fam-tag", f.family === "ipv6" ? "IPv6" : "IPv4+6"));
    fTd.append(nameDiv, el("div", "psum", f.text));
    tr.append(fTd, refTd);
    tb.append(tr);
  }
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No findings match the filters.");
    td.colSpan = 4;
    tr.append(td);
    tb.append(tr);
  }
}

// ---------- flow tester ----------
// POST /api/trace over the firewalls of the loaded hash target (one firewall,
// or every firewall of a review, so the packet can cross the tunnels). Server
// mode only: the hash carries the firewall ids, static data.json has none.
// Shows all policies of every hop in rule order: the decisive one as a card,
// the rest in a table where "shadowed" rows make rules hidden behind it visible.
const tstate = { site: "", result: null, busy: false };

function traceIds() {
  const h = parseHash();
  return h ? h.ids.split(",").filter(Boolean) : [];
}

function setupTrace() {
  const form = $("#trace-form");
  if (!form) return;
  $("#t-site").addEventListener("change", () => { fillTraceZones(); });
  $("#t-proto").addEventListener("change", syncTraceProto);
  form.addEventListener("submit", e => { e.preventDefault(); runTrace(); });
  syncTraceProto();
}

function syncTraceProto() {
  const icmp = $("#t-proto").value === "icmp";
  $("#t-port-label").textContent = icmp ? "ICMP type" : "Port";
  $("#t-port").placeholder = icmp ? "any" : "443";
  $("#t-port").max = icmp ? "255" : "65535";
  $("#t-port").min = icmp ? "0" : "1";
}

// zone choices: source zone = zones of the start firewall, destination zone =
// every zone name of the review (it is only used where no zone/tunnel owns the IP)
function fillTraceZones() {
  const site = SITES[$("#t-site").value];
  const keep = id => $(id).value;
  const sz = keep("#t-szone"), dz = keep("#t-dzone");
  const opts = (sel, first, names, cur) => {
    sel.replaceChildren(new Option(first, ""));
    names.forEach(n => sel.append(new Option(n, n)));
    sel.value = names.includes(cur) ? cur : "";
  };
  opts($("#t-szone"), "auto (from source IP)", site ? site.zones.map(z => z.name) : [], sz);
  const all = [];
  RAW.sites.forEach(s => s.zones.forEach(z => { if (!all.includes(z.name)) all.push(z.name); }));
  opts($("#t-dzone"), "auto (from destination IP)", all, dz);
}

function renderTraceForm() {
  const note = $("#trace-note");
  const ids = traceIds();
  const usable = ids.length > 0;
  note.textContent = "";
  $("#trace-form").hidden = !usable;
  if (!usable) {
    note.textContent = "The flow tester needs the server (open a firewall from the dashboard).";
    return;
  }
  const sel = $("#t-site");
  if (sel.options.length !== RAW.sites.length) {
    sel.replaceChildren(...RAW.sites.map(s => new Option(s.id, s.id)));
    sel.value = DATA ? DATA.id : RAW.sites[0].id;
    fillTraceZones();
  } else if (DATA && tstate.site !== DATA.id) {
    sel.value = DATA.id;
    fillTraceZones();
  }
  tstate.site = DATA ? DATA.id : sel.value;
  note.textContent = RAW.sites.length > 1
    ? `Follows one packet through the policies and through the tunnels across all ${RAW.sites.length} firewalls of this review.`
    : "Follows one packet through the policies of this firewall. Open a review of several firewalls to follow it through tunnels.";
  if (tstate.result) drawTrace();
}

async function runTrace() {
  const ids = traceIds();
  const err = $("#trace-error");
  err.hidden = true;
  const idx = RAW.sites.findIndex(s => s.id === $("#t-site").value);
  if (!ids.length || idx < 0 || idx >= ids.length || tstate.busy) return;
  const proto = $("#t-proto").value;
  const body = {
    ids, from: ids[idx], proto,
    src: $("#t-src").value.trim(), dst: $("#t-dst").value.trim(),
    src_zone: $("#t-szone").value, dst_zone: $("#t-dzone").value,
  };
  const port = $("#t-port").value.trim();
  if (port !== "") body.port = Number(port);
  tstate.busy = true;
  $("#t-go").disabled = true;
  try {
    const r = await api("/api/trace", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      err.textContent = d.error || `HTTP ${r.status}`;
      err.hidden = false;
      return;
    }
    tstate.result = d;
    tstate.query = body;
    drawTrace();
  } catch (e) {
    if (!/unauthorized/.test(String(e))) { err.textContent = "Trace failed: " + e; err.hidden = false; }
  } finally {
    tstate.busy = false;
    $("#t-go").disabled = false;
  }
}

const TRACE_STATUS = {
  decisive: "decides", shadowed: "shadowed", maybe: "maybe", passthrough: "passes", skipped: "no match",
};

function jumpToPolicy(siteId, id) {
  if (!id) return;
  if (VIEW !== siteId) selectView(siteId);
  state.search = id.toLowerCase();
  $("#f-search").value = id;
  goSection("policies");
  setTimeout(() => renderPolicies(id), 0);
}

function tracePolicyName(p) {
  return (p.id ? `#${polNum(p.id)} ` : "") + p.name;
}

function drawTrace() {
  const box = $("#trace-result");
  box.replaceChildren();
  const res = tstate.result;
  if (!res) return;

  // synthesized tunnel rules are not rules of the export: only shown when they decide.
  // Rules that do not match are never shown.
  const shown = h => h.policies.filter(p => p.status !== "skipped" && !(p.synthesized && p.status !== "decisive"));
  res.hops.forEach(h => box.append(traceHop(h, shown(h))));
  const last = res.hops[res.hops.length - 1];
  if (!last || last.verdict !== "accept" || !last.decisive) box.append(el("p", "trace-stop", res.summary));
  else if (res.uncertain) box.append(el("p", "note", "Some rules could not be evaluated (see “maybe”)."));
}

function traceHop(h, policies) {
  const card = el("div", "trace-hop");
  const head = el("div", "trace-hop-head");
  head.append(el("strong", null, h.site));
  const path = el("span", "mono");
  path.append(el("span", null, h.ingress), el("span", "arrow", "→"), el("span", null, h.egress || "?"));
  head.append(path);
  head.append(el("span", h.verdict === "accept" ? "act-accept" : "act-deny", h.verdict || "stopped"));
  card.append(head);
  if (h.stop) card.append(el("p", "trace-stop", h.stop));

  const rows = policies;
  if (!rows.length) return card;
  const wrap = el("div", "table-wrap trace-table");
  const t = el("table");
  const tb = el("tbody");
  rows.forEach(p => {
    const tr = el("tr", `trace-row ${p.status}`);
    tr.append(el("td", "num", String(p.seq || "")));
    const nameTd = el("td");
    if (p.id && !p.synthesized && SITES[h.site]) {
      const b = el("button", "ghost ref-link", p.name);
      b.type = "button"; b.title = "Open in the policies table";
      b.addEventListener("click", () => jumpToPolicy(h.site, p.id));
      nameTd.append(b);
    } else nameTd.append(el("span", null, p.synthesized ? p.name + " (from VPN selectors)" : p.name));
    tr.append(nameTd);
    tr.append(el("td", p.action === "accept" ? "act-accept" : "act-deny", p.action));
    const st = el("td");
    if (p.status === "shadowed") st.append(el("span", "flag trace-shadowed", "after match"));
    else if (p.status === "maybe") st.append(el("span", "flag trace-maybe", "maybe"));
    else if (p.status === "passthrough") st.append(el("span", "flag", TRACE_STATUS[p.status]));
    tr.append(st);
    // reason only where it explains something: why it is unsure or why it does not match
    const why = el("td", "trace-why");
    if (p.status === "maybe") (p.reason || "").replace(/^might also match: /, "").split("; ").forEach(r => why.append(el("div", null, r)));
    tr.append(why);
    tb.append(tr);
  });
  t.append(tb);
  wrap.append(t);
  card.append(wrap);
  return card;
}

// ---------- compare ----------
// GET /api/firewalls/<id>/diff between two uploaded config files of the viewed
// firewall. In a review (#review=...) the other firewalls are sent as peers, so
// the end-to-end paths and tunnel links with the viewed site are compared too.
// Server mode only: the hash carries the firewall ids.
const cstate = { fw: "", loading: false, busy: false, result: null };

function compareTarget() {
  const ids = traceIds();
  const i = RAW.sites.findIndex(s => s.id === (DATA && DATA.id));
  if (i < 0 || !ids[i]) return null;
  return { id: ids[i], peers: ids.filter((_, k) => k !== i) };
}

function setupCompare() {
  if (!parseHash()) $("#section-nav a[data-section=compare]").hidden = true; // static data.json: no server
  $("#compare-form").addEventListener("submit", e => { e.preventDefault(); runCompare(); });
  $("#c-export").addEventListener("click", () => runCompare($("#c-fmt").value));
}

async function renderCompareForm() {
  const note = $("#compare-note"), form = $("#compare-form");
  const target = compareTarget();
  note.textContent = "";
  form.hidden = true;
  if (!target) {
    note.textContent = "Comparing configs needs the server (open a firewall from the dashboard).";
    return;
  }
  if (cstate.fw !== target.id) {
    if (cstate.loading) return;
    cstate.loading = true;
    cstate.result = null;
    $("#compare-result").replaceChildren();
    try {
      const r = await api(`/api/firewalls/${encodeURIComponent(target.id)}`);
      const fw = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(fw.error || `HTTP ${r.status}`);
      // newest upload first; counters (.json) are not configs
      const files = (fw.files || []).filter(f => !f.name.toLowerCase().endsWith(".json"))
        .sort((a, b) => (a.uploaded_at < b.uploaded_at ? 1 : a.uploaded_at > b.uploaded_at ? -1 : 0));
      const label = f => `${f.name} (${(f.uploaded_at || "").slice(0, 10)})${f.name === fw.active_file ? " · active" : ""}`;
      for (const id of ["#c-from", "#c-to"]) $(id).replaceChildren(...files.map(f => new Option(label(f), f.name)));
      const active = files.find(f => f.name === fw.active_file) || files[0];
      const other = files.find(f => f !== active);
      if (active) $("#c-to").value = active.name;
      if (other) $("#c-from").value = other.name;
      cstate.fw = target.id;
      cstate.files = files.length;
    } catch (e) {
      note.textContent = "Could not load the config files: " + e.message;
      return;
    } finally {
      cstate.loading = false;
    }
  }
  if (cstate.files < 2) {
    note.textContent = "Upload a second version of this config (Manage configs on the dashboard) to compare.";
    return;
  }
  form.hidden = false;
  if (cstate.result) drawCompare(cstate.result);
}

function compareUrl(target, format) {
  const q = new URLSearchParams({ from: $("#c-from").value, to: $("#c-to").value });
  if (target.peers.length) q.set("peers", target.peers.join(","));
  if (format) q.set("format", format);
  return `/api/firewalls/${encodeURIComponent(target.id)}/diff?${q}`;
}

async function runCompare(format) {
  const target = compareTarget();
  const err = $("#compare-error");
  err.hidden = true;
  if (!target || cstate.busy) return;
  if ($("#c-from").value === $("#c-to").value) {
    err.textContent = "Pick two different config files.";
    err.hidden = false;
    return;
  }
  cstate.busy = true;
  $("#c-go").disabled = true; $("#c-export").disabled = true;
  try {
    const r = await api(compareUrl(target, format));
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      err.textContent = d.error || `HTTP ${r.status}`;
      err.hidden = false;
      return;
    }
    if (format) { // download: the server rendered it, the browser only saves the bytes
      const name = (r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || `rampart-compare.${format}`;
      const url = URL.createObjectURL(await r.blob());
      const a = el("a");
      a.href = url; a.download = name;
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      return;
    }
    cstate.result = await r.json();
    drawCompare(cstate.result);
  } catch (e) {
    if (!/unauthorized/.test(String(e))) { err.textContent = "Compare failed: " + e; err.hidden = false; }
  } finally {
    cstate.busy = false;
    $("#c-go").disabled = false; $("#c-export").disabled = false;
  }
}

// "field: old → new" lines of one changed item
function diffFields(fields) {
  const box = el("div", "diff-fields");
  for (const f of fields || []) {
    const row = el("div", "diff-field");
    row.append(el("span", "mono", f.field + ": "));
    row.append(el("span", "diff-old", f.old === "" ? "(none)" : f.old), el("span", "arrow", " → "), el("span", "diff-new", f.new === "" ? "(none)" : f.new));
    box.append(row);
  }
  return box;
}

function diffKind(kind) {
  const k = el("span", `flag d-${kind}`, kind);
  return k;
}

// one table: columns = header names, rows = arrays of cells (string or Node)
function diffTable(title, heads, rows) {
  const card = el("div", "diff-block");
  card.append(el("h3", null, `${title} (${rows.length})`));
  const wrap = el("div", "table-wrap");
  const tbl = el("table");
  const hr = el("tr");
  heads.forEach(h => hr.append(el("th", null, h)));
  const thead = el("thead");
  thead.append(hr);
  tbl.append(thead);
  const tb = el("tbody");
  for (const cells of rows) {
    const tr = el("tr");
    cells.forEach(c => { const td = el("td"); td.append(c instanceof Node ? c : document.createTextNode(c)); tr.append(td); });
    tb.append(tr);
  }
  tbl.append(tb);
  wrap.append(tbl);
  card.append(wrap);
  return card;
}

function drawCompare(res) {
  const box = $("#compare-result");
  box.replaceChildren();
  const m = res.meta, s = res.summary;
  const ver = (l, d) => d ? `${l} (config from ${d})` : l;
  box.append(el("p", "muted", `${ver(m.old_label, m.old_date)} → ${ver(m.new_label, m.new_date)}`));

  const total = res.policies.length + res.addresses.length + res.services.length + res.zones.length + res.vpn.length +
    res.paths.length + res.links.length + res.findings.new.length + res.findings.resolved.length;
  if (!total) {
    box.append(el("p", "note", "The two versions do not differ."));
    return;
  }

  // overview: what changed per section, and the net effect on the findings
  const sum = [["Policies", s.policies], ["Address objects", s.addresses], ["Services", s.services], ["Zones", s.zones],
    ["VPN", s.vpn], ["End-to-end paths", s.paths], ["Tunnel links", s.links]]
    .filter(([, c]) => c.added + c.removed + c.changed > 0)
    .map(([n, c]) => [n, String(c.added), String(c.removed), String(c.changed) + (n === "Policies" && s.moved ? ` (${s.moved} moved)` : "")]);
  if (sum.length) box.append(diffTable("Overview", ["Section", "Added", "Removed", "Changed"], sum));

  const fd = res.findings;
  const fsum = ["critical", "high", "medium", "low", "info"].filter(v => (fd.before[v] || 0) + (fd.after[v] || 0) > 0)
    .map(v => [el("span", `flag sev-${v}`, v), `${fd.before[v] || 0} → ${fd.after[v] || 0}`]);
  if (fsum.length) box.append(diffTable("Findings per severity", ["Severity", "Before → after"], fsum));

  // findings first: they say whether the change made the firewall better or worse
  const frow = (kind, f) => [
    kind === "new" ? el("span", "flag deny", "new") : el("span", "flag ok", "resolved"),
    el("span", `flag sev-${f.severity}`, f.severity),
    (() => { const d = el("div"); d.append(el("div", "pname", f.title || f.key), el("div", "psum", f.text)); return d; })(),
    el("span", "mono", f.ref && f.ref.startsWith("policy:") ? `policy:${polNum(f.ref.slice(7))}` : f.ref || ""),
  ];
  const frows = [...fd.new.map(f => frow("new", f)), ...fd.resolved.map(f => frow("resolved", f))];
  if (frows.length) box.append(diffTable("Findings", ["Change", "Severity", "Finding", "Reference"], frows));

  if (res.paths.length) {
    box.append(diffTable("End-to-end paths", ["Change", "Path", "Networks", "Services"], res.paths.map(p => [
      diffKind(p.kind),
      `${p.from_site}/${p.from_zone} → ${p.to_site}/${p.to_zone} via ${p.tunnel}${p.family ? " (IPv6)" : ""}`,
      `${p.src.join(", ")} → ${p.dst.join(", ")}`,
      p.kind === "changed" ? `${p.old_services || "(none)"} → ${p.new_services || "(none)"}` : (p.new_services || p.old_services || ""),
    ])));
  }
  if (res.links.length) {
    box.append(diffTable("Tunnel links", ["Change", "Link", "Details"], res.links.map(l => [
      diffKind(l.kind), `${l.a} ↔ ${l.b}`,
      l.old_match !== undefined && l.new_match !== undefined ? `selectors match: ${l.old_match} → ${l.new_match}${l.mismatch ? " — " + l.mismatch : ""}` : (l.mismatch || ""),
    ])));
  }
  if (res.policies.length) {
    box.append(diffTable("Policies", ["Change", "Policy", "Details"], res.policies.map(p => {
      const name = el("div");
      name.append(el("div", "pname", `#${polNum(p.new_id || p.old_id)}${p.name ? " " + p.name : ""}`));
      const det = el("div");
      if (p.moved) det.append(el("div", "psum", `moved from position ${p.old_pos} to ${p.new_pos}`));
      det.append(diffFields(p.fields));
      return [diffKind(p.kind === "changed" && p.moved && !(p.fields || []).length ? "moved" : p.kind), name, det];
    })));
  }
  for (const [title, list] of [["Address objects", res.addresses], ["Services", res.services], ["Zones", res.zones], ["VPN", res.vpn]]) {
    if (!list.length) continue;
    box.append(diffTable(title, ["Change", "Name", "Details"], list.map(c => [diffKind(c.kind), c.name, diffFields(c.fields)])));
  }
}

// ---------- overview ----------
function sitePair(a, b) { return [a, b].sort().join("|"); }

// paths that run through link l (either direction)
function linkPaths(l) {
  const k = sitePair(l.a.site, l.b.site);
  return RAW.paths.filter(p => sitePair(p.from_site, p.to_site) === k);
}

function siteFindings(id) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  (AUDITS[id]?.findings || []).forEach(f => { if (f.severity in c) { c[f.severity]++; c.total++; } });
  return c;
}

function renderOverview() {
  if (xstate.link >= RAW.links.length) xstate.link = -1;
  renderTopology();

  const dirSel = $("#x-dir");
  dirSel.replaceChildren(new Option("both", ""));
  [...new Set(RAW.paths.map(p => `${p.from_site} → ${p.to_site}`))].forEach(d => dirSel.append(new Option(d, d)));
  dirSel.value = xstate.dir;
  renderPaths();
  renderOneSided();
}

function selectLink(i) {
  xstate.link = i;
  renderTopology();
  renderPaths(); renderOneSided();
}

// What a firewall has configured for a tunnel, as shown inside its own card in the graph:
// its own network, and what the other firewall expects that network to be.
const selValues = list => list.flatMap(s => (s.values.length ? s.values : [s.name]));
const sameSel = (x, y) => selValues(x).slice().sort().join(",") === selValues(y).slice().sort().join(",");

function tunnelView(l, siteId) {
  const mine = siteId === l.a.site ? l.a : l.b, peer = siteId === l.a.site ? l.b : l.a;
  return { peer: peer.site, own: selValues(mine.local), expected: selValues(peer.remote), differs: !sameSel(mine.local, peer.remote) };
}

// Sites are nodes, tunnels are edges. Fixed viewBox (no measuring), so it renders the
// same in hidden tabs and scales with the card. Nodes sit on an ellipse; one or two
// sites are placed side by side. Edges are drawn first so the opaque nodes clip them.
// Selecting a tunnel grows its two cards to show each firewall's network (see tunnelView).
function renderTopology() {
  const root = $("#topo");
  root.replaceChildren();
  const sites = RAW.sites, N = sites.length;
  const W = 900, NW = 210, NH = 76, GROW = 46; // GROW = most a selected card gets taller
  const baseH = N <= 2 ? 200 : 372 + Math.max(0, N - 8) * 30;
  const sel = RAW.links[xstate.link];
  // A selected card lists its networks one per line, and below them what the peer expects when
  // that differs. It grows with the number of lines; the drawing only gets taller when that is
  // more than GROW, so the positions of the cards stay fixed.
  const ROW = 18, MAXROWS = 8;
  const shownRows = list => Math.min(list.length || 1, MAXROWS) + (list.length > MAXROWS ? 1 : 0);
  const growFor = tv => 29 + ROW * (1 + shownRows(tv.own) + (tv.differs ? 1 + shownRows(tv.expected) : 0) - 1);
  const selGrow = sel ? Math.max(growFor(tunnelView(sel, sel.a.site)), growFor(tunnelView(sel, sel.b.site))) : 0;
  const H = baseH + Math.max(0, selGrow - GROW);
  const pos = {};
  sites.forEach((s, i) => {
    if (N === 1) pos[s.id] = { x: W / 2, y: 70 };
    else if (N === 2) pos[s.id] = { x: i ? W - NW / 2 - 20 : NW / 2 + 20, y: 70 };
    else {
      const ry = (baseH - NH - GROW - 20) / 2, a = -Math.PI / 2 + (2 * Math.PI * i) / N;
      pos[s.id] = { x: W / 2 + ((W - NW) / 2 - 20) * Math.cos(a), y: 10 + NH / 2 + ry + ry * Math.sin(a) };
    }
  });

  const cardRects = sites.map(s => {
    const p = pos[s.id], inSel = sel && (s.id === sel.a.site || s.id === sel.b.site);
    return { x0: p.x - NW / 2, x1: p.x + NW / 2, y0: p.y - NH / 2, y1: p.y + NH / 2 + (inSel ? growFor(tunnelView(sel, s.id)) : 0) };
  });

  const svg = svgEl("svg", { class: "topo-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Sites and the tunnels between them" });
  svg.addEventListener("click", e => { if (e.target === svg && xstate.link >= 0) selectLink(-1); });
  const edgeLayer = svgEl("g"), labelLayer = svgEl("g"), nodeLayer = svgEl("g");
  svg.append(edgeLayer, nodeLayer, labelLayer);

  // several tunnels between the same two sites fan out as curves
  const groups = {};
  RAW.links.forEach((l, i) => (groups[sitePair(l.a.site, l.b.site)] ||= []).push(i));
  const linked = new Set();
  RAW.links.forEach((l, i) => {
    linked.add(l.a.site); linked.add(l.b.site);
    const A = pos[l.a.site], B = pos[l.b.site];
    if (!A || !B) return;
    const grp = groups[sitePair(l.a.site, l.b.site)];
    const off = (grp.indexOf(i) - (grp.length - 1) / 2) * 56;
    const dx = B.x - A.x, dy = B.y - A.y, len = Math.hypot(dx, dy) || 1;
    const C = { x: (A.x + B.x) / 2 - (dy / len) * off * 2, y: (A.y + B.y) / 2 + (dx / len) * off * 2 };
    const d = `M${A.x},${A.y} Q${C.x},${C.y} ${B.x},${B.y}`;
    const cls = "topo-edge " + (l.selectors_match ? "ok" : "bad") + (xstate.link === i ? " sel" : "") +
      (xstate.link >= 0 && xstate.link !== i ? " dim" : "");
    const nConn = buildFlows(linkPaths(l)).length;
    const tip = `${l.a.site} ${l.a.tunnel} ⇄ ${l.b.site} ${l.b.tunnel}` + (l.mismatch ? `\n${l.mismatch}` : "");
    const line = svgEl("path", { d, class: cls });
    const hit = svgEl("path", { d, class: "topo-hit" });
    const pill = svgEl("g", { class: "topo-pill" + (xstate.link === i ? " sel" : "") + (l.selectors_match ? "" : " bad") });
    const label = nConn ? `${nConn} ${nConn === 1 ? "connection" : "connections"}` : "no connections";
    const pw = Math.round(label.length * 7.4 + 22); // 12px monospace is ~7.2 units per character
    // the pill sits at the middle of the line, moved along it until it is clear of every card (a
    // selected card grows downwards and would otherwise be covered by it)
    const at = t => ({ x: (1 - t) ** 2 * A.x + 2 * (1 - t) * t * C.x + t * t * B.x, y: (1 - t) ** 2 * A.y + 2 * (1 - t) * t * C.y + t * t * B.y });
    const clear = m => !cardRects.some(r => m.x + pw / 2 + 4 > r.x0 && m.x - pw / 2 - 4 < r.x1 && m.y + 15 > r.y0 && m.y - 15 < r.y1);
    let mid = at(0.5);
    for (const t of [0.5, 0.45, 0.55, 0.4, 0.6, 0.35, 0.65, 0.3, 0.7, 0.25, 0.75]) {
      const m = at(t);
      if (clear(m)) { mid = m; break; }
    }
    pill.append(svgEl("rect", { x: mid.x - pw / 2, y: mid.y - 11, width: pw, height: 22, rx: 0 }),
      svgEl("text", { x: mid.x, y: mid.y + 4, "text-anchor": "middle" }, label));
    for (const t of [hit, pill]) {
      t.append(svgEl("title", {}, tip));
      t.addEventListener("click", () => selectLink(xstate.link === i ? -1 : i));
    }
    edgeLayer.append(line, hit);
    labelLayer.append(pill);
  });

  const trunc = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
  sites.forEach(s => {
    const p = pos[s.id], f = siteFindings(s.id);
    const inSel = sel && (s.id === sel.a.site || s.id === sel.b.site);
    const tv = inSel ? tunnelView(sel, s.id) : null;
    const grow = tv ? growFor(tv) : 0;
    const off = tv && (tv.differs || !sel.selectors_match); // something is wrong with this tunnel: red border instead of green
    const g = svgEl("g", { class: "topo-node" + (linked.has(s.id) ? "" : " alone") + (inSel ? " sel" : "") + (off ? " bad" : "") + (sel && !inSel ? " dim" : ""),
      tabindex: 0, role: "link" });
    const x0 = p.x - NW / 2 + 14;
    g.append(svgEl("title", {}, `Open ${s.id}`),
      svgEl("rect", { x: p.x - NW / 2, y: p.y - NH / 2, width: NW, height: NH + grow, rx: 0 }),
      svgEl("text", { x: x0, y: p.y - 12, class: "n-name" }, trunc(s.id, 24)),
      svgEl("text", { x: x0, y: p.y + 6, class: "n-meta" },
        `${s.meta.vendor} · ${s.zones.length} zones${linked.has(s.id) ? "" : " · no tunnel"}`),
      svgEl("text", { x: x0, y: p.y + 24, class: "n-meta" + (f.critical ? " crit" : "") },
        f.total ? `${f.total} findings${f.critical ? ` · ${f.critical} critical` : ""}` : "no findings"));
    if (tv) {
      // one network per line: the card's own networks, and below them what the peer expects when it differs
      let y = p.y + 55;
      const label = (cls, text) => { g.append(svgEl("text", { x: x0, y, class: cls }, text)); y += ROW; };
      const values = (list, none) => {
        const shown = list.length > MAXROWS ? list.slice(0, MAXROWS) : list;
        for (const v of shown.length ? shown : [none]) {
          g.append(svgEl("text", { x: x0 + 10, y, class: "n-meta n-mono" }, trunc(v, 24)));
          y += ROW;
        }
        if (list.length > MAXROWS) {
          g.append(svgEl("text", { x: x0 + 10, y, class: "n-meta" }, `+${list.length - MAXROWS} more`));
          y += ROW;
        }
      };
      g.append(svgEl("line", { x1: x0, x2: p.x + NW / 2 - 14, y1: p.y + 36, y2: p.y + 36, class: "n-sep" }));
      label("n-meta", "Network");
      values(tv.own, "none");
      if (tv.differs) {
        label("n-meta n-strong", `${tv.peer} expects`);
        values(tv.expected, "nothing");
      }
    }
    const open = () => selectView(s.id);
    g.addEventListener("click", open);
    g.addEventListener("keydown", e => { if (e.key === "Enter") open(); });
    nodeLayer.append(g);
  });

  if (!RAW.links.length) root.append(el("p", "muted", "No IPsec tunnel between the loaded sites could be matched via the selectors."));
  root.append(svg);
  if (sel && sel.mismatch) root.append(el("p", "muted", `Selectors differ: ${sel.mismatch}.`));
}

function setupPathFilters() {
  $("#x-search").addEventListener("input", e => { xstate.search = e.target.value.trim().toLowerCase(); renderPaths(); });
  $("#x-dir").addEventListener("change", e => { xstate.dir = e.target.value; renderPaths(); });
  $("#x-any").addEventListener("change", e => { xstate.any = e.target.checked; renderPaths(); });
  $("#x-reset").addEventListener("click", () => {
    Object.assign(xstate, { search: "", dir: "", any: false, link: -1 });
    $("#x-search").value = ""; $("#x-dir").value = ""; $("#x-any").checked = false;
    renderTopology(); renderPaths(); renderOneSided();
  });
}

function pathHay(p) {
  const nets = [...p.src, ...p.dst].map(s => `${s.cidr} ${s.names.join(" ")}`).join(" ");
  return `${p.from_site} ${p.from_zone} ${p.to_site} ${p.to_zone} ${p.tunnel} ${p.family || ""} ${p.services.join(" ")} ${p.ports} ${nets} ${p.out.name} ${p.in.name} ${p.out.id} ${p.in.id}`.toLowerCase();
}

// A "path" from the backend is one pair of policies (sending firewall, receiving firewall) that
// together let some networks reach each other through a tunnel. Several pairs often cover exactly the
// same networks and service, so for reading they are merged into one rule that lists every policy that
// allows it; a rule and its exact mirror (same networks and service the other way round) are then shown
// as one two-way connection. Zone "(any)" only means a policy names no interface; it is not shown.
const ANY_ZONE = "(any)";

function mergePaths(paths) {
  const rules = new Map();
  for (const p of paths) {
    const srcK = p.src.map(s => s.cidr).sort().join(","), dstK = p.dst.map(s => s.cidr).sort().join(",");
    const svcK = p.services.join(",") + "|" + p.ports;
    const key = [p.from_site, p.to_site, srcK, dstK, svcK, p.family || ""].join("|");
    let r = rules.get(key);
    if (!r) {
      r = { from_site: p.from_site, to_site: p.to_site, family: p.family || "", src: p.src, dst: p.dst, services: p.services, ports: p.ports,
        srcK, dstK, svcK, any: false, unknown: false, logged: true,
        fromZones: new Set(), toZones: new Set(), outs: new Map(), ins: new Map() };
      rules.set(key, r);
    }
    r.any ||= p.any; r.unknown ||= p.unknown; r.logged &&= p.logged;
    r.fromZones.add(p.from_zone); r.toZones.add(p.to_zone);
    r.outs.set(p.out.id, p.out); r.ins.set(p.in.id, p.in);
  }
  return [...rules.values()];
}

// connections: { fwd, rev|null } where rev is the exact mirror of fwd
function buildFlows(paths) {
  const rules = mergePaths(paths);
  const byKey = new Map(rules.map(r => [`${r.from_site}|${r.to_site}|${r.srcK}|${r.dstK}|${r.svcK}|${r.family}`, r]));
  const used = new Set(), flows = [];
  for (const r of rules) {
    if (used.has(r)) continue;
    used.add(r);
    let rev = byKey.get(`${r.to_site}|${r.from_site}|${r.dstK}|${r.srcK}|${r.svcK}|${r.family}`) || null;
    if (rev && used.has(rev)) rev = null;
    if (rev) used.add(rev);
    flows.push({ fwd: r, rev });
  }
  return flows;
}

function polLink(ref) {
  const a = el("a", "polref", ref.name || `#${polNum(ref.id)}`);
  a.href = "#";
  a.title = `#${polNum(ref.id)} · services: ${ref.services.join(", ")} · log: ${ref.log}`;
  a.addEventListener("click", e => {
    e.preventDefault();
    selectView(ref.site);
    goSection("policies");
    renderPolicies(ref.id);
  });
  return a;
}

function zoneLine(zones) {
  const real = [...zones].filter(z => z !== ANY_ZONE);
  const box = el("div", "zline");
  if (!real.length) { box.append(el("span", "muted", "any zone")); return box; }
  real.forEach(z => {
    const c = el("span", "zl");
    const sw = el("span", "mx-swatch"); sw.style.background = zoneColor[z] || "var(--muted)";
    c.append(sw, document.createTextNode(z));
    box.append(c);
  });
  return box;
}

// networks of one side: the CIDR, plus the address objects that name it (without repeating the CIDR)
function netList(nets) {
  const box = el("div", "nets");
  nets.slice(0, 4).forEach(n => {
    const row = el("div");
    row.append(el("span", "mono", n.cidr));
    const names = [...new Set(n.names.filter(x => x !== n.cidr))];
    if (names.length) row.append(el("span", "muted", ` ${names.slice(0, 2).join(", ")}${names.length > 2 ? ` +${names.length - 2}` : ""}`));
    row.title = names.join(", ");
    box.append(row);
  });
  if (nets.length > 4) box.append(el("div", "muted", `+${nets.length - 4} more networks`));
  return box;
}

function flowEnd(site, zones, nets) {
  const d = el("div", "flow-end");
  d.append(el("div", "fe-site", site), zoneLine(zones), netList(nets));
  return d;
}

// The rules behind a connection are laid out like the connection itself: the left firewall's rules under
// the left box, the right firewall's rules under the right box, and the arrow between them gives the
// direction. Position says which firewall a rule belongs to, so no labels are needed.
function polCell(refs) {
  const c = el("div", "pol-cell");
  [...refs.values()].forEach(ref => c.append(polLink(ref)));
  return c;
}

function polRow(left, right, back) {
  const row = el("div", "pol-row"), mid = el("div", "pol-mid" + (back ? " back" : ""));
  mid.append(el("div", "arrow" + (back ? " back" : "")));
  row.append(polCell(left), mid, polCell(right));
  return row;
}

function flowRow(f) {
  const { fwd, rev } = f;
  const any = fwd.any || (rev && rev.any);
  const item = el("div", "flow-item");
  const row = el("div", "flow");
  const mid = el("div", "flow-mid" + (any ? " any" : ""));
  if (fwd.family) mid.append(el("div", "fam-tag", "IPv6"));
  mid.append(el("div", "fm-svc" + (any ? " warn-text" : ""), any ? "any service" : fwd.services.join(", ") || "–"));
  if (!any && fwd.ports) mid.append(el("div", "muted", fwd.ports));
  mid.append(el("div", "arrow" + (rev ? " both" : "")));
  if (!fwd.logged || (rev && !rev.logged)) mid.append(el("div", "muted", "not fully logged"));
  if (fwd.unknown || (rev && rev.unknown)) mid.append(el("div", "muted", "service unknown"));
  row.append(flowEnd(fwd.from_site, fwd.fromZones, fwd.src), mid, flowEnd(fwd.to_site, fwd.toZones, fwd.dst));
  // left firewall = fwd.from_site: its outbound rules send, its inbound rules receive the reverse direction
  const det = el("details", "flow-pol"), rows = el("div", "pol-rows");
  rows.append(polRow(fwd.outs, fwd.ins, false));
  if (rev) rows.append(polRow(rev.ins, rev.outs, true));
  det.append(el("summary", null, "Allowed by"), rows);
  row.append(det);
  item.append(row);
  return item;
}

function renderPaths() {
  const root = $("#flow-list");
  root.replaceChildren();
  const sel = RAW.links[xstate.link];
  const selKey = sel ? sitePair(sel.a.site, sel.b.site) : "";
  const shown = RAW.paths.filter(p => {
    if (xstate.dir && `${p.from_site} → ${p.to_site}` !== xstate.dir) return false;
    if (xstate.any && !p.any) return false;
    if (xstate.search && !pathHay(p).includes(xstate.search)) return false;
    if (selKey && sitePair(p.from_site, p.to_site) !== selKey) return false;
    return true;
  });
  const flows = buildFlows(shown);
  const total = buildFlows(RAW.paths).length;
  $("#path-count").textContent = `${flows.length} of ${total} ${total === 1 ? "connection" : "connections"}`;
  if (!flows.length) { root.append(el("p", "muted", "Nothing matches the current filters.")); return; }
  // one block per pair of sites; broad (any service) connections first
  const groups = new Map();
  flows.forEach(f => {
    const k = sitePair(f.fwd.from_site, f.fwd.to_site);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(f);
  });
  for (const list of groups.values()) {
    list.sort((x, y) => ((y.fwd.any || !!y.rev?.any) - (x.fwd.any || !!x.rev?.any)) ||
      (x.fwd.src[0]?.cidr || "").localeCompare(y.fwd.src[0]?.cidr || ""));
    if (groups.size > 1) root.append(el("h3", "flow-group", `${list[0].fwd.from_site} ⇄ ${list[0].fwd.to_site}`));
    list.forEach(f => root.append(flowRow(f)));
  }
}

// Policies that only one side of a tunnel has: either the sending firewall lets traffic into the
// tunnel and the receiving firewall drops it (policy site = first site of the direction), or an inbound
// policy that nothing on the other side ever sends traffic to (policy site = second site).
// The card only exists while there is something to show; it follows the selected tunnel.
function renderOneSided() {
  const card = $("#one-sided-card"), root = $("#one-sided");
  root.replaceChildren();
  const sel = RAW.links[xstate.link];
  const selKey = sel ? sitePair(sel.a.site, sel.b.site) : "";
  const rows = RAW.one_sided.filter(o => {
    if (!selKey) return true;
    const [x, y] = o.direction.split(" → ");
    return sitePair(x, y) === selKey;
  });
  card.hidden = !rows.length;
  if (!rows.length) return;
  $("#one-sided-count").textContent = `${rows.length} of ${RAW.one_sided.length}`;
  const tb = el("table");
  const head = el("thead");
  head.append(...["Policy", "Direction", "Effect", "Why"].map(h => el("th", null, h)));
  const body = el("tbody");
  rows.forEach(o => {
    const [x, y] = o.direction.split(" → ");
    const dropped = o.site === x;
    const tr = el("tr");
    const pc = el("td");
    pc.append(el("div", "muted", o.site), polLink(o.policy));
    const eff = el("td");
    eff.append(el("span", dropped ? "warn-text" : "muted", dropped ? `dropped at ${y}` : "never reached"));
    const dirTd = el("td", null, o.direction);
    if (o.family) dirTd.append(el("div", "fam-tag", "IPv6"));
    tr.append(pc, dirTd, eff, el("td", "muted", o.reason));
    body.append(tr);
  });
  tb.append(head, body);
  const wrap = el("div", "table-wrap");
  wrap.append(tb);
  root.append(wrap);
}

// ---------- tooltip ----------
function setupTooltip() {
  const tip = $("#tooltip");
  let current = null;
  let size = null, raf = 0, lastX = 0, lastY = 0;
  const place = (x, y) => {
    // measure once per shown tooltip: reading layout on every pointermove
    // right after writing left/top forces a synchronous reflow
    const pad = 14, r = size || (size = tip.getBoundingClientRect());
    let left = x + pad, top = y + pad;
    if (left + r.width > window.innerWidth - 8) left = x - r.width - pad;
    if (top + r.height > window.innerHeight - 8) top = y - r.height - pad;
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
  };
  const targetOf = e => e.target.closest?.("[data-addr],[data-svc],[data-zone-tip],[data-flow],[data-flag],[data-pair]");
  const show = (t, x, y) => {
    const content = buildTip(t);
    if (!content.length) return;
    tip.replaceChildren(...content);
    tip.hidden = false;
    current = t;
    size = null;
    place(x, y);
  };
  const hide = () => { tip.hidden = true; current = null; };
  document.addEventListener("pointerover", e => {
    const t = targetOf(e);
    if (t && t !== current) show(t, e.clientX, e.clientY);
    else if (!t && current) hide();
  });
  document.addEventListener("pointermove", e => {
    if (!current) return;
    lastX = e.clientX; lastY = e.clientY;
    if (raf) return;                       // at most one reposition per frame
    raf = requestAnimationFrame(() => { raf = 0; if (current) place(lastX, lastY); });
  }, { passive: true });
  document.addEventListener("focusin", e => {
    const t = targetOf(e);
    if (t) { const r = t.getBoundingClientRect(); show(t, r.left, r.bottom); }
  });
  document.addEventListener("focusout", hide);
  window.addEventListener("scroll", hide, { passive: true });
}

// cap a comma list so tooltips stay compact ("a, b, c, +3 more")
function capList(items, max) {
  return items.length <= max ? items.join(", ") : `${items.slice(0, max).join(", ")}, +${items.length - max} more`;
}
// short label for an address object in a flow tooltip: resolve a single concrete
// value when it fits ("LAN-NET (10.0.0.0/8)"), keep groups/builtins as their name
function addrLabel(name) {
  const a = DATA && DATA.addresses[name];
  if (!a) return name;
  if (a.type === "any") return "any";
  const v = (a.values || [])[0];
  if (a.values && a.values.length === 1 && v && v !== name && v.length <= 24) return `${name} (${v})`;
  return name;
}

// group member line ("<name>: <values>") without the group name: strips a
// "<group>/" prefix (MikroTik address-list members are "list/address") and
// shows just the value when the name only repeats it
function shortMember(line, group) {
  const i = line.indexOf(": ");
  let name = i < 0 ? line : line.slice(0, i);
  const vals = i < 0 ? "" : line.slice(i + 2);
  if (name.startsWith(`${group}/`)) name = name.slice(group.length + 1);
  return !vals || vals === name ? name : `${name}: ${vals}`;
}
// readable rule label: its name, else "<chain> rule" / "(no name)"; id as fallback
function ruleLabel(id) {
  const p = DATA && DATA.policies.find(p => p.id === id);
  return p ? (p.name || (p.chain ? `${p.chain} rule` : "(no name)")) : `#${polNum(id)}`;
}
// Rampart prefixes FortiGate policy6 ids with "v6-" (ids are unique per table in the export); show the number as the config has it
function polNum(id) { return String(id).replace(/^v6-/, ""); }
// tooltip block "used in rules": one rule name per line, same cap as the
// Objects table (up to 5, else first 4 + "+N more")
function tipRules(ids) {
  if (!ids || !ids.length) return [];
  const shown = ids.length > USED_IN_MAX ? ids.slice(0, USED_IN_SHOWN) : ids;
  const ul = el("ul", null);
  shown.forEach(id => ul.append(el("li", null, ruleLabel(id))));
  if (shown.length < ids.length) ul.append(el("li", "muted", `+${ids.length - shown.length} more`));
  return [el("div", "tt-note", "used in rules:"), ul];
}

// lookup maps for flow tooltips, rebuilt whenever DATA is replaced; a flow's
// tooltip is built once and cloned afterwards (policies × flows is O(n²) with
// Array.find, which is what made hovering big firewalls laggy)
let _tipIdx = null;
function tipIndex() {
  if (_tipIdx && _tipIdx.data === DATA) return _tipIdx;
  return (_tipIdx = {
    data: DATA,
    flows: new Map(DATA.flows.map(f => [`${f.from}→${f.to}`, f])),
    policies: new Map(DATA.policies.map(p => [p.id, p])),
    tips: new Map(),
  });
}

function buildTip(t) {
  const out = [];
  if (t.dataset.addr && DATA) {
    const a = DATA.addresses[t.dataset.addr];
    if (a) {
      out.push(el("div", "tt-title", a.name), el("div", "tt-sub", `${a.kind} / ${a.type}`));
      if (a.kind === "group") {
        // the group's own name is the title; list just its (resolved) members
        const members = (a.resolved && a.resolved.length) ? a.resolved : (a.members || []);
        if (members.length) {
          const ul = el("ul", null);
          members.forEach(m => ul.append(el("li", null, shortMember(m, a.name))));
          out.push(ul);
        }
      } else {
        (a.values || []).forEach(v => out.push(el("div", "tt-val", v)));
      }
      out.push(...tipRules(a.used_in));
      if (a.zones && a.zones.length) out.push(el("div", "tt-note", `zones: ${a.zones.join(", ")}`));
      if (a.comment) out.push(el("div", "tt-note", a.comment));
      return out;
    }
  }
  if (t.dataset.svc && DATA) {
    const s = DATA.services[t.dataset.svc];
    if (s) {
      out.push(el("div", "tt-title", s.name));
      (s.values || []).forEach(v => out.push(el("div", "tt-val", v)));
      if (s.members) out.push(el("div", "tt-note", `members: ${s.members.join(", ")}`));
      out.push(...tipRules(s.used_in));
      return out;
    }
  }
  if (t.dataset.zoneTip && DATA) {
    const z = DATA.zones.find(z => z.name === t.dataset.zoneTip);
    if (z) {
      out.push(el("div", "tt-title", z.name), el("div", "tt-sub", `${KIND_LABEL[z.kind] || z.kind}${z.subnet_source ? " · " + z.subnet_source : ""}`));
      z.subnets.forEach(s => out.push(el("div", "tt-val", `${s.name}: ${s.values.join("; ")}`)));
      z.info.forEach(i => out.push(el("div", "tt-note", i)));
      if (z.objects.length) out.push(el("div", "tt-note", `objects: ${z.objects.join(", ")}`));
      return out;
    }
  }
  if (t.dataset.flow && DATA) {
    const [from, to] = t.dataset.flow.split("→");
    const idx = tipIndex();
    const f = idx.flows.get(t.dataset.flow);
    if (f) {
      // "hide deny flows" also hides the deny rules inside a mixed flow, so the
      // cached tooltip is per flow *and* per filter state
      const tipKey = (state.mapNoDeny ? "a:" : "") + t.dataset.flow;
      const cached = idx.tips.get(tipKey);
      if (cached) return cached.map(n => n.cloneNode(true));
      out.push(el("div", "tt-title", `${from} → ${to}`));
      const pols = f.policies.map(id => idx.policies.get(id)).filter(Boolean)
        .filter(p => p.status !== "disable" && (!state.mapNoDeny || p.action === "accept"))
        .sort((a, b) => (a.seq || 0) - (b.seq || 0));
      out.push(el("div", "tt-val", `${pols.length} policies`));
      // One block per action (accept / deny), in rule order, each with its own
      // services and addresses — merging them hid e.g. a deny-ALL rule behind
      // an accept rule's "dns". An empty service list or an ALL/any entry means
      // everything. Rules are matched top-down, so the order is shown too.
      const anySvc = p => !(p.service && p.service.length) || p.service.some(s => /^(all|any)$/i.test(s));
      const actions = [...new Set(pols.map(p => p.action))];
      for (const action of actions) {
        const ps = pols.filter(p => p.action === action);
        const services = [...new Set(ps.flatMap(p => p.service || []))];
        const svc = ps.some(anySvc) ? "any" : capList(services, 6) || "–";
        const label = action === "accept" ? "allow" : action === "deny" ? "deny" : action;
        out.push(el("div", "tt-val", `${label}: ${svc}`));
        const srcs = [...new Set(ps.flatMap(p => p.srcaddr || []))];
        const dsts = [...new Set(ps.flatMap(p => p.dstaddr || []))];
        if (srcs.length) out.push(el("div", "tt-note", `src: ${capList(srcs.map(addrLabel), 5)}`));
        if (dsts.length) out.push(el("div", "tt-note", `dst: ${capList(dsts.map(addrLabel), 5)}`));
        out.push(el("div", "tt-note", `rules: ${ps.map(p => "#" + polNum(p.id)).join(", ")}`));
      }
      if (actions.length > 1)
        out.push(el("div", "tt-note", `rule order: ${pols.map(p => `#${polNum(p.id)} ${p.action === "accept" ? "allow" : p.action}`).join(" → ")}`));
      out.push(el("div", "tt-note", `traffic: ${fmtBytes(flowBytes(f))}`));
      idx.tips.set(tipKey, out.map(n => n.cloneNode(true)));
      return out;
    }
  }
  if (t.dataset.flag) {
    const [sev, label] = FLAG_META[t.dataset.flag] || ["sev-info", t.dataset.flag];
    out.push(el("div", "tt-title", label), el("div", "tt-sub", t.textContent));
    return out;
  }
  return out;
}
