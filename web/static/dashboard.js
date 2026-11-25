/* dashboard — firewall CRUD, upload, review selection. Talks to /api/*. */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

let ME = null;
let FWS = [];          // [{id,name,vendor,owner,created,files,file_count}]
let SELECTED = new Set();
let UPLOAD_FW = null;  // firewall currently shown in the upload card

const VENDOR_TYPES = ["fortigate", "mikrotik", "opnsense", "pfsense"]; // no "auto": the type is always fixed

function closeMenus() {
  $$(".menu").forEach(m => { m.hidden = true; });
  $$(".more-btn").forEach(b => b.setAttribute("aria-expanded", "false"));
}
document.addEventListener("click", e => { if (!e.target.closest(".row-actions")) closeMenus(); });
window.addEventListener("keydown", e => { if (e.key === "Escape") closeMenus(); });
window.addEventListener("scroll", () => closeMenus(), true);

async function api(path, opts = {}) {
  const r = await fetch(path, { cache: "no-store", ...opts });
  if (r.status === 401) { location.href = "/login.html?next=" + encodeURIComponent(location.pathname); throw new Error("unauthorized"); }
  return r;
}

async function apiJSON(path, opts = {}) {
  const r = await api(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || r.status);
  return body;
}

function toast(msg, kind = "ok") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast " + kind;
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, 5000);
}

async function refresh() {
  const data = await apiJSON("/api/firewalls");
  FWS = data.firewalls;
  renderTable();
  if (UPLOAD_FW) renderUploadCard();
  updateReviewBtn();
}

function renderTable() {
  const tb = $("#fw-table tbody");
  tb.replaceChildren();
  for (const fw of FWS) {
    const tr = el("tr");
    tr.dataset.id = fw.id;

    const cbTd = el("td");
    const cb = el("input");
    cb.type = "checkbox";
    cb.checked = SELECTED.has(fw.id);
    cb.addEventListener("change", () => {
      if (cb.checked) SELECTED.add(fw.id); else SELECTED.delete(fw.id);
      updateReviewBtn();
    });
    cbTd.append(cb);
    tr.append(cbTd);

    tr.append(el("td", "pname", fw.name));

    const vTd = el("td");
    const sel = el("select");
    sel.setAttribute("aria-label", "Vendor type");
    const cur = fw.vendor || "";
    if (cur && !VENDOR_TYPES.includes(cur)) {
      // legacy rows only: shown disabled, the server fixes it to the detected
      // vendor on the next parse — it can no longer be chosen
      sel.append(new Option(cur + " (fixed on parse)", cur, true, true));
    }
    for (const v of VENDOR_TYPES) sel.append(new Option(v, v));
    if (VENDOR_TYPES.includes(cur)) sel.value = cur;
    sel.addEventListener("change", async () => {
      try {
        await apiJSON(`/api/firewalls/${fw.id}`, {
          method: "PATCH", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ vendor: sel.value }),
        });
        toast(`vendor set to ${sel.value} for ${fw.name}`);
      } catch (e) { toast(e.message, "err"); }
    });
    vTd.append(sel);
    tr.append(vTd);
    SelectKit.upgrade(sel); // custom dropdown (native popup highlight can't be recolored) — after the select is in the DOM

    tr.append(el("td", null, fw.owner));
    const filesTd = el("td", "num", String(fw.file_count));
    if (fw.active_file) {
      filesTd.append(" ", el("span", "muted", "· " + fw.active_file));
      filesTd.title = `active config: ${fw.active_file}`;
    } else {
      filesTd.title = "all uploaded files are merged";
    }
    tr.append(filesTd);
    tr.append(el("td", null, (fw.created || "").slice(0, 19).replace("T", " ")));

    const act = el("td");
    const actions = el("span", "row-actions");
    const review = el("button", null, "Review");
    review.title = "Open this firewall's config review";
    review.addEventListener("click", () => { location.href = `/index.html#fw=${fw.id}`; });
    // secondary actions live behind a "⋯" menu so the row stays clean
    const more = el("button", "ghost more-btn", "⋯");
    more.type = "button";
    more.title = "More actions";
    more.setAttribute("aria-haspopup", "menu");
    more.setAttribute("aria-expanded", "false");
    const menu = el("div", "menu");
    menu.setAttribute("role", "menu");
    menu.hidden = true;
    const up = el("button", null, "Manage configs…");
    up.setAttribute("role", "menuitem");
    up.addEventListener("click", () => { closeMenus(); openUploadDialog(fw.id); });
    const ren = el("button", null, "Rename…");
    ren.setAttribute("role", "menuitem");
    ren.addEventListener("click", () => {
      closeMenus();
      openRenameDialog(fw); // design-system Dialog, not the native prompt()
    });
    const del = el("button", "danger", "Delete…");
    del.setAttribute("role", "menuitem");
    del.addEventListener("click", () => {
      closeMenus();
      openDeleteDialog(fw); // design-system Dialog, not the native confirm()
    });
    menu.append(up, ren, del);
    more.addEventListener("click", e => {
      e.stopPropagation();
      const wasOpen = !menu.hidden;
      closeMenus();
      if (!wasOpen) {
        menu.hidden = false;
        // position: fixed so the table's overflow:auto cannot clip the menu
        const r = more.getBoundingClientRect();
        menu.style.top = (r.bottom + 4) + "px";
        menu.style.left = Math.max(8, r.right - menu.offsetWidth) + "px";
        more.setAttribute("aria-expanded", "true");
      }
    });
    actions.append(review, more, menu);
    act.append(actions);
    tr.append(act);
    tb.append(tr);
  }
  $("#select-all").checked = FWS.length > 0 && FWS.every(f => SELECTED.has(f.id));
}

function updateReviewBtn() {
  const b = $("#review-btn");
  b.disabled = SELECTED.size < 2;
  b.textContent = `Open review (${SELECTED.size})`;
}

// "Manage configs" lives in a design-system Dialog (like Rename/Delete), not in a
// block below the table: lists the firewall's uploaded files (removable) + dropzone to add more
function openUploadDialog(id) {
  UPLOAD_FW = id;
  renderUploadCard();
  $("#upload-dialog").hidden = false;
  $("#dropzone").focus();
}

function hideUpload() {
  UPLOAD_FW = null;
  $("#upload-dialog").hidden = true;
}

// ---- rename (design-system Dialog with Input, not the native prompt()) ----
let PENDING_RENAME = null; // firewall awaiting rename

function openRenameDialog(fw) {
  PENDING_RENAME = fw;
  $("#rename-title").textContent = `Rename firewall “${fw.name}”?`;
  const input = $("#rename-name");
  input.value = fw.name;
  $("#rename-dialog").hidden = false;
  input.focus();
  input.select();
}

function closeRenameDialog() {
  $("#rename-dialog").hidden = true;
  PENDING_RENAME = null;
  $("#rename-form").reset();
}

// ---- delete confirmation (design-system Dialog: scrim + elev-2 panel) ----
let PENDING_DELETE = null; // firewall awaiting confirmation

function openDeleteDialog(fw) {
  PENDING_DELETE = fw;
  $("#delete-title").textContent = `Delete firewall “${fw.name}”?`;
  $("#delete-msg").textContent =
    `This also deletes its ${fw.file_count} uploaded file(s) — it can't be undone.`;
  $("#delete-dialog").hidden = false;
  $("#delete-cancel").focus(); // focus the safe action, not the destructive one
}

function closeDeleteDialog() {
  $("#delete-dialog").hidden = true;
  PENDING_DELETE = null;
}

async function confirmDelete() {
  const fw = PENDING_DELETE;
  if (!fw) return;
  closeDeleteDialog();
  try {
    await apiJSON(`/api/firewalls/${fw.id}`, { method: "DELETE" });
    SELECTED.delete(fw.id);
    if (UPLOAD_FW === fw.id) hideUpload();
    await refresh();
    toast(`deleted ${fw.name}`);
  } catch (e) { toast(e.message, "err"); }
}

const fmtBytes = n =>
  n == null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;

async function setActiveFile(fw, name) {
  try {
    await apiJSON(`/api/firewalls/${fw.id}`, {
      method: "PATCH", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ active_file: name }),
    });
    toast(name ? `review uses ${name}` : "review uses all uploaded files (merged)");
    await refresh(); // re-renders the table and this dialog
  } catch (e) { toast(e.message, "err"); }
}

let fileSort = { key: "name", dir: 1 }; // name | size | uploaded_at

// one row per uploaded file; f == null renders the "all files (merged)" row
function fileRow(fw, f) {
  const isActive = f ? fw.active_file === f.name : fw.active_file === "";
  const tr = el("tr", isActive ? "active-row" : "");

  const useTd = el("td");
  const use = el("button", "use", isActive ? "✓ active" : "use");
  use.type = "button";
  use.title = f
    ? (isActive ? "this config is used for the review" : `use ${f.name} for the review`)
    : "parse all uploaded config files together";
  if (isActive) use.disabled = true;
  else use.addEventListener("click", () => setActiveFile(fw, f ? f.name : ""));
  useTd.append(use);

  const nameTd = el("td", "name", f ? f.name : "all files (merged)");
  if (!f) nameTd.classList.add("muted");
  if (f) nameTd.title = `${f.name} — ${fmtBytes(f.size)}, uploaded by ${f.uploaded_by || "?"} at ${(f.uploaded_at || "").slice(0, 19).replace("T", " ")}`;
  const sizeTd = el("td", "num", f ? fmtBytes(f.size) : fmtBytes((fw.files || []).reduce((s, x) => s + x.size, 0)));
  const byTd = el("td", null, f ? (f.uploaded_by || "—") : "—");
  const atTd = el("td", null, f ? (f.uploaded_at || "").slice(0, 19).replace("T", " ") : "—");

  const actTd = el("td");
  if (f) {
    const x = el("button", "del", "×");
    x.type = "button";
    x.title = `delete ${f.name}`;
    x.addEventListener("click", async () => {
      try {
        await apiJSON(`/api/firewalls/${fw.id}/files/${encodeURIComponent(f.name)}`, { method: "DELETE" });
        await refresh();
      } catch (e) { toast(e.message, "err"); }
    });
    actTd.append(x);
  }

  tr.append(useTd, nameTd, sizeTd, byTd, atTd, actTd);
  return tr;
}

function renderFileTable(fw) {
  const tb = $("#file-rows");
  tb.replaceChildren();
  const files = [...(fw.files || [])];
  const k = fileSort.key, d = fileSort.dir;
  files.sort((a, b) => {
    const va = k === "size" ? a.size : k === "uploaded_at" ? a.uploaded_at : a.name;
    const vb = k === "size" ? b.size : k === "uploaded_at" ? b.uploaded_at : b.name;
    return (va < vb ? -1 : va > vb ? 1 : 0) * d;
  });
  if (files.length > 1) tb.append(fileRow(fw, null));
  for (const f of files) tb.append(fileRow(fw, f));
  $$("#file-head th[data-sort]").forEach(th => {
    th.classList.toggle("sorted-asc", th.dataset.sort === k && d === 1);
    th.classList.toggle("sorted-desc", th.dataset.sort === k && d === -1);
  });
}

async function renderUploadCard() {
  const fw = FWS.find(f => f.id === UPLOAD_FW);
  if (!fw) { hideUpload(); return; }
  $("#upload-title").textContent = `Manage configs — ${fw.name}`;
  $("#upload-sub").textContent =
    `vendor: ${fw.vendor || "auto"} · ${fw.file_count} file(s) uploaded · review uses: ${fw.active_file || "all (merged)"}`;
  renderFileTable(fw);
}

async function uploadFiles(files) {
  if (!UPLOAD_FW || !files.length) return;
  const status = $("#upload-status");
  status.replaceChildren(el("span", null, `uploading ${files.length} file(s)…`));
  const fd = new FormData();
  for (const f of files) fd.append("files", f, f.name);
  try {
    const r = await api(`/api/firewalls/${UPLOAD_FW}/upload`, { method: "POST", body: fd });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || r.status);
    const p = body.parse || {};
    status.replaceChildren();
    if (p.ok) {
      status.append(el("span", "ok", `parsed: ${p.site} (${p.vendor}) — ${p.policies} policies, ${p.zones} zones, ${p.objects} objects`));
      (p.warnings || []).forEach(w => status.append(el("div", "err", "warning: " + w)));
    } else {
      status.append(el("span", "err", "parse error: " + (p.error || "?") + " — files saved, fix the export and re-upload"));
    }
    await refresh();
  } catch (e) {
    status.replaceChildren(el("span", "err", "upload failed: " + e.message));
  }
}

(async () => {
  try {
    ME = await apiJSON("/api/me");
    $("#subtitle").textContent = `signed in as ${ME.name}${ME.admin ? " (admin)" : ""}`;
  } catch (e) {
    return; // api() already redirected to login
  }

  $("#logout-btn").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" }).catch(() => {});
    location.href = "/login.html";
  });

  // "Add firewall" dialog (design-system Dialog: scrim + elev-2 panel)
  const dialog = $("#add-dialog");
  const openDialog = () => { dialog.hidden = false; $("#new-name").focus(); };
  const closeDialog = () => { dialog.hidden = true; $("#create-form").reset(); };
  $("#add-btn").addEventListener("click", openDialog);
  $("#add-cancel").addEventListener("click", closeDialog);
  dialog.addEventListener("click", e => { if (e.target === dialog) closeDialog(); });
  window.addEventListener("keydown", e => { if (e.key === "Escape" && !dialog.hidden) closeDialog(); });

  $("#create-form").addEventListener("submit", async e => {
    e.preventDefault();
    const name = $("#new-name").value.trim();
    if (!name) return;
    try {
      await apiJSON("/api/firewalls", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, vendor: $("#new-vendor").value }),
      });
      closeDialog();
      await refresh();
      toast(`created ${name}`);
    } catch (e2) { toast(e2.message, "err"); }
  });

  // "Rename firewall" dialog — same behavior as the Add dialog:
  // closes on Cancel / Escape / scrim click
  const renDialog = $("#rename-dialog");
  $("#rename-cancel").addEventListener("click", closeRenameDialog);
  renDialog.addEventListener("click", e => { if (e.target === renDialog) closeRenameDialog(); });
  window.addEventListener("keydown", e => { if (e.key === "Escape" && !renDialog.hidden) closeRenameDialog(); });
  $("#rename-form").addEventListener("submit", async e => {
    e.preventDefault();
    const fw = PENDING_RENAME;
    const name = $("#rename-name").value.trim();
    if (!fw || !name || name === fw.name) { closeRenameDialog(); return; }
    try {
      await apiJSON(`/api/firewalls/${fw.id}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name }),
      });
      closeRenameDialog();
      await refresh();
      toast(`renamed to ${name}`);
    } catch (e2) { toast(e2.message, "err"); }
  });

  // "Delete firewall" dialog — same behavior as the Add dialog:
  // closes on Cancel / Escape / scrim click
  const delDialog = $("#delete-dialog");
  $("#delete-cancel").addEventListener("click", closeDeleteDialog);
  delDialog.addEventListener("click", e => { if (e.target === delDialog) closeDeleteDialog(); });
  window.addEventListener("keydown", e => { if (e.key === "Escape" && !delDialog.hidden) closeDeleteDialog(); });
  $("#delete-confirm").addEventListener("click", confirmDelete);

  $("#select-all").addEventListener("change", e => {
    if (e.target.checked) FWS.forEach(f => SELECTED.add(f.id));
    else SELECTED.clear();
    renderTable();
    updateReviewBtn();
  });

  $("#review-btn").addEventListener("click", () => {
    if (SELECTED.size < 2) return;
    location.href = `/index.html#review=${[...SELECTED].join(",")}`;
  });

  // "Manage configs" dialog — closes on Close / Escape / scrim click
  const upDialog = $("#upload-dialog");
  $("#upload-close").addEventListener("click", hideUpload);
  upDialog.addEventListener("click", e => { if (e.target === upDialog) hideUpload(); });
  window.addEventListener("keydown", e => { if (e.key === "Escape" && !upDialog.hidden) hideUpload(); });

  // sortable file table headers
  $$("#file-head th[data-sort]").forEach(th => th.addEventListener("click", () => {
    const k = th.dataset.sort;
    if (fileSort.key === k) fileSort.dir *= -1; else fileSort = { key: k, dir: 1 };
    const fw = FWS.find(f => f.id === UPLOAD_FW);
    if (fw) renderFileTable(fw);
  }));

  // drag & drop + click to choose
  const dz = $("#dropzone");
  const fi = $("#file-input");
  dz.addEventListener("click", () => fi.click());
  dz.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fi.click(); } });
  fi.addEventListener("change", () => { uploadFiles([...fi.files]); fi.value = ""; });
  ["dragenter", "dragover"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove("over"); }));
  dz.addEventListener("drop", e => { uploadFiles([...e.dataTransfer.files]); });

  await refresh();
})();
