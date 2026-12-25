/* dashboard — firewall CRUD, upload, review selection. Talks to /api/*.
   Shared helpers ($, el, api, toast, roles, top bar, dialogs) live in common.js. */
"use strict";

let FWS = [];          // [{id,name,vendor,owner,created,files,file_count,tenant_id,tenant,role}]
let SELECTED = new Set();
let UPLOAD_FW = null;  // firewall currently shown in the upload card
let TENANT_FILTER = localStorage.getItem("rampart.tenant") || ""; // "" = all tenants

let VENDORS = [];      // [{name,label}] from GET /api/vendors, sorted by label; no "auto": the type is always fixed
const vendorLabel = name => (VENDORS.find(v => v.name === name) || {}).label || name;


async function refresh() {
  const data = await apiJSON("/api/firewalls");
  FWS = data.firewalls;
  const ids = new Set(FWS.map(f => f.id));
  for (const id of [...SELECTED]) if (!ids.has(id)) SELECTED.delete(id);
  renderTenantFilter();
  renderTable();
  renderEmptyNote();
  if (UPLOAD_FW) renderUploadCard();
  updateReviewBtn();
}

const visibleFWS = () => (TENANT_FILTER ? FWS.filter(f => String(f.tenant_id) === TENANT_FILTER) : FWS);
const multiTenant = () => (ME.tenants || []).length > 1;
// tenants where this user may create firewalls (editor or tenant admin)
const creatableTenants = () => (ME.tenants || []).filter(t => roleAtLeast(t.role, "editor"));

// the tenant filter only exists for users in several tenants (kept across reloads)
function renderTenantFilter() {
  const wrap = $("#tenant-filter-wrap");
  wrap.hidden = !multiTenant();
  if (!multiTenant()) { TENANT_FILTER = ""; return; }
  const sel = $("#tenant-filter");
  if (!ME.tenants.some(t => String(t.id) === TENANT_FILTER)) TENANT_FILTER = "";
  sel.replaceChildren(new Option("All tenants", ""));
  for (const t of ME.tenants) sel.append(new Option(t.name, String(t.id)));
  sel.value = TENANT_FILTER;
}

// say why the table is empty (a system admin has no data access by design)
function renderEmptyNote() {
  const note = $("#empty-note");
  note.replaceChildren();
  note.hidden = true;
  if (visibleFWS().length) return;
  note.hidden = false;
  if (!(ME.tenants || []).length) {
    note.append(ME.system_admin
      ? "You are a system admin: you manage tenants and users, but have no access to firewall data. To review a tenant's firewalls, add yourself to it under "
      : "You are not a member of any tenant yet — ask an administrator to add you.");
    if (ME.system_admin) {
      const a = el("a", null, "Tenants");
      a.href = "/admin.html#tenants";
      note.append(a, ".");
    }
  } else {
    note.append(creatableTenants().length ? "No firewalls yet — add one to get started." : "No firewalls in this tenant yet.");
  }
}

function renderTable() {
  const tb = $("#fw-table tbody");
  tb.replaceChildren();
  const showTenant = multiTenant();
  $$("#fw-table .c-tenant").forEach(th => { th.hidden = !showTenant; });
  const shown = visibleFWS();
  const tenants = new Set(shown.map(f => f.tenant_id)).size;
  $("#dash-count").textContent = shown.length
    ? `${shown.length} ${shown.length === 1 ? "entry" : "entries"}` + (showTenant ? ` in ${tenants} ${tenants === 1 ? "tenant" : "tenants"}` : "")
    : "";
  for (const fw of shown) {
    const canWrite = roleAtLeast(fw.role, "editor");
    const canDelete = roleAtLeast(fw.role, "tenant_admin");
    const tr = el("tr");
    tr.dataset.id = fw.id;

    const cbTd = el("td");
    const cb = el("input");
    cb.type = "checkbox";
    cb.checked = SELECTED.has(fw.id);
    // a review compares firewalls of one tenant: once one is picked, the others
    // from different tenants are greyed out (the server enforces the same)
    const locked = lockedTenant();
    if (locked !== null && String(fw.tenant_id) !== locked) {
      cb.disabled = true;
      tr.classList.add("row-disabled");
      tr.title = "Reviews can only combine firewalls of one tenant";
    }
    cb.addEventListener("change", () => {
      if (cb.checked) SELECTED.add(fw.id); else SELECTED.delete(fw.id);
      renderTable(); // re-evaluate which rows are selectable
      updateReviewBtn();
    });
    cbTd.append(cb);
    tr.append(cbTd);

    tr.append(el("td", "pname", fw.name)); // active config name is only shown inside the Manage configs dialog
    if (showTenant) {
      const tTd = el("td", null, fw.tenant);
      tTd.title = `your role: ${ROLE_LABEL[fw.role] || fw.role}`;
      tr.append(tTd);
    }

    const vTd = el("td", "c-vendor");
    const sel = el("select");
    sel.setAttribute("aria-label", "Vendor type");
    sel.disabled = !canWrite; // viewers read only (set before the dropdown is upgraded)
    const cur = fw.vendor || "";
    const known = VENDORS.some(v => v.name === cur);
    if (cur && !known) {
      // legacy rows only: shown disabled, the server fixes it to the detected
      // vendor on the next parse — it can no longer be chosen
      sel.append(new Option(cur + " (fixed on parse)", cur, true, true));
    }
    for (const v of VENDORS) sel.append(new Option(v.label, v.name));
    if (known) sel.value = cur;
    sel.addEventListener("change", async () => {
      try {
        await apiJSON(`/api/firewalls/${fw.id}`, {
          method: "PATCH", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ vendor: sel.value }),
        });
        toast(`type set to ${vendorLabel(sel.value)} for ${fw.name}`);
      } catch (e) { toast(e.message, "err"); }
    });
    vTd.append(sel);
    tr.append(vTd);
    SelectKit.upgrade(sel); // custom dropdown (native popup highlight can't be recolored) — after the select is in the DOM

    tr.append(el("td", null, fw.owner));
    tr.append(el("td", "num", String(fw.file_count))); // number only — stable column width
    tr.append(el("td", "c-created", fmtTime(fw.created)));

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
    // what the menu offers follows the role: viewers only look at the configs,
    // editors manage/rename, only tenant admins delete (the server enforces the same)
    const up = el("button", null, canWrite ? "Manage configs…" : "View configs…");
    up.setAttribute("role", "menuitem");
    up.addEventListener("click", () => { closeMenus(); openUploadDialog(fw.id); });
    menu.append(up);
    if (canWrite) {
      const ren = el("button", null, "Rename…");
      ren.setAttribute("role", "menuitem");
      ren.addEventListener("click", () => {
        closeMenus();
        openRenameDialog(fw); // design-system Dialog, not the native prompt()
      });
      menu.append(ren);
    }
    if (canDelete) {
      const del = el("button", "danger", "Delete…");
      del.setAttribute("role", "menuitem");
      del.addEventListener("click", () => {
        closeMenus();
        openDeleteDialog(fw); // design-system Dialog, not the native confirm()
      });
      menu.append(del);
    }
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
  const sel = selectableFWS();
  $("#select-all").checked = sel.length > 0 && sel.every(f => SELECTED.has(f.id));
}

// tenant of the current selection, or null while nothing is selected
function lockedTenant() {
  const first = FWS.find(f => SELECTED.has(f.id));
  return first ? String(first.tenant_id) : null;
}

// visible firewalls that may be (de)selected together with the current selection
function selectableFWS() {
  const locked = lockedTenant();
  const vis = visibleFWS();
  if (locked !== null) return vis.filter(f => String(f.tenant_id) === locked);
  // nothing selected yet: "select all" takes the first visible firewall's tenant
  return vis.length ? vis.filter(f => f.tenant_id === vis[0].tenant_id) : [];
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
  if (!$("#dropzone").hidden) $("#dropzone").focus();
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
    toast(`review uses ${name}`);
    await refresh(); // re-renders the table and this dialog
  } catch (e) { toast(e.message, "err"); }
}

let fileSort = { key: "name", dir: 1 }; // name | size | uploaded_at

// one row per uploaded file; exactly one is active (the review always uses a single config)
function fileRow(fw, f) {
  const isActive = fw.active_file === f.name;
  const canWrite = roleAtLeast(fw.role, "editor");
  const tr = el("tr", isActive ? "active-row" : "");

  const useTd = el("td");
  const use = el("button", "use", isActive ? "✓ active" : "use");
  use.type = "button";
  use.title = isActive ? "this config is used for the review" : `use ${f.name} for the review`;
  if (isActive || !canWrite) use.disabled = true; // viewers cannot switch the active config
  else use.addEventListener("click", () => setActiveFile(fw, f.name));
  if (!isActive && !canWrite) use.title = "viewers cannot change the active config";
  useTd.append(use);

  const nameTd = el("td", "name", f.name);
  nameTd.title = `${f.name} — ${fmtBytes(f.size)}, uploaded by ${f.uploaded_by || "?"} at ${fmtTime(f.uploaded_at)}`;
  const sizeTd = el("td", "num", fmtBytes(f.size));
  const byTd = el("td", null, f.uploaded_by || "—");
  const atTd = el("td", null, fmtTime(f.uploaded_at));

  const actTd = el("td");
  if (canWrite) {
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
  for (const f of files) tb.append(fileRow(fw, f));
  $$("#file-head th[data-sort]").forEach(th => {
    th.classList.toggle("sorted-asc", th.dataset.sort === k && d === 1);
    th.classList.toggle("sorted-desc", th.dataset.sort === k && d === -1);
  });
}

async function renderUploadCard() {
  const fw = FWS.find(f => f.id === UPLOAD_FW);
  if (!fw) { hideUpload(); return; }
  const canWrite = roleAtLeast(fw.role, "editor");
  $("#upload-title").textContent = `${canWrite ? "Manage configs" : "Configs"} — ${fw.name}`;
  $("#dropzone").hidden = !canWrite; // read-only for viewers
  // two or more config versions can be compared (counters .json files are not configs)
  const versions = (fw.files || []).filter(f => !f.name.toLowerCase().endsWith(".json")).length;
  const cmp = $("#compare-link");
  cmp.hidden = versions < 2;
  cmp.href = `/index.html#fw=${fw.id}/compare`;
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
      status.append(el("span", "ok", `parsed: ${p.site} (${vendorLabel(p.vendor)}) — ${p.policies} policies, ${p.zones} zones, ${p.objects} objects`));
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
    await loadMe(); // also shows the forced password-change dialog when one is pending
  } catch (e) {
    return; // api() already redirected to login
  }
  initTopbar("firewalls");
  try {
    VENDORS = (await apiJSON("/api/vendors")).vendors;
  } catch (e) { toast(e.message, "err"); }
  const nv = $("#new-vendor");
  for (const v of VENDORS) nv.append(new Option(v.label, v.name));
  $("#add-btn").hidden = creatableTenants().length === 0; // viewers (and tenant-less users) cannot add

  $("#tenant-filter").addEventListener("change", e => {
    TENANT_FILTER = e.target.value;
    localStorage.setItem("rampart.tenant", TENANT_FILTER);
    renderTable();
    renderEmptyNote();
    updateReviewBtn();
  });

  // "Add firewall" dialog (design-system Dialog: scrim + elev-2 panel)
  const dialog = $("#add-dialog");
  const openDialog = () => {
    // the tenant picker only appears when there is a choice; the current filter is the default
    const cands = creatableTenants();
    const sel = $("#new-tenant");
    sel.replaceChildren(...cands.map(t => new Option(t.name, String(t.id))));
    const pre = cands.find(t => String(t.id) === TENANT_FILTER) || cands[0];
    if (pre) sel.value = String(pre.id);
    $("#new-tenant-wrap").hidden = cands.length < 2;
    dialog.hidden = false;
    $("#new-name").focus();
  };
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
        body: JSON.stringify({ name, vendor: $("#new-vendor").value, tenant_id: Number($("#new-tenant").value) }),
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
    if (e.target.checked) selectableFWS().forEach(f => SELECTED.add(f.id));
    else visibleFWS().forEach(f => SELECTED.delete(f.id)); // only what is on screen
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
