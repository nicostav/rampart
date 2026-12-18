/* administration — tenants and their members, users, audit log. Talks to /api/*.
   Who sees what mirrors the server (which is the authority and re-checks everything):
   system admins manage tenants and users; tenant admins manage the members of their
   own tenants; both can read the audit log (tenant admins only for their tenants).
   Shared helpers live in common.js. */
"use strict";

const SECTIONS = ["tenants", "users", "audit", "backups"];
let TENANTS = [];          // tenants shown in the Tenants table
let USERS = [];
let MEMBERS_TENANT = null; // tenant whose members dialog is open
let TENANT_NAMES = {};     // id -> name, for the audit log
const AUDIT = { next: 0, loaded: false };

// ---------------------------------------------------------------- sections
function showSection() {
  const acc = adminAccess();
  let k = location.hash.replace("#", "");
  if (!SECTIONS.includes(k) || !acc[k]) k = SECTIONS.find(s => acc[s]);
  if (!k) { location.href = "/dashboard.html"; return; }
  SECTIONS.forEach(s => { $("#sec-" + s).hidden = s !== k; });
  setActiveTab(k);
  const load = { tenants: loadTenants, users: loadUsers, audit: loadAuditPage, backups: loadBackups }[k];
  load().catch(e => { if (e.message !== "unauthorized") toast(e.message, "err"); });
}

async function refreshView() {
  if (MEMBERS_TENANT) await renderMembers().catch(() => {});
  const k = SECTIONS.find(s => !$("#sec-" + s).hidden);
  if (k === "tenants") await loadTenants();
  if (k === "users") await loadUsers();
}

function roleSelect(sel, selected) {
  sel.replaceChildren(...ROLES.map(r => new Option(ROLE_LABEL[r], r)));
  sel.value = selected;
}

function setError(id, msg) { $(id).textContent = msg || ""; }

// ---------------------------------------------------------------- tenants
async function loadTenants() {
  const d = await apiJSON("/api/tenants");
  TENANTS = ME.system_admin ? d.tenants : d.tenants.filter(t => t.role === "tenant_admin");
  renderTenants();
}

function renderTenants() {
  const sys = ME.system_admin;
  $("#tenant-new").hidden = !sys;
  $("#tenant-table").classList.toggle("no-counts", !sys);
  const tb = $("#tenant-table tbody");
  tb.replaceChildren();
  if (!TENANTS.length) {
    const tr = el("tr");
    const td = el("td", "muted", sys ? "No tenants yet." : "You do not administer any tenant.");
    td.colSpan = 6;
    tr.append(td);
    tb.append(tr);
    return;
  }
  for (const t of TENANTS) {
    const tr = el("tr");
    tr.append(el("td", "pname", t.name));
    tr.append(el("td", "num c-count", t.member_count == null ? "" : String(t.member_count)));
    tr.append(el("td", "num c-count", t.firewall_count == null ? "" : String(t.firewall_count)));
    tr.append(el("td", t.role ? null : "muted", t.role ? ROLE_LABEL[t.role] : "—"));
    tr.append(el("td", "time", fmtTime(t.created)));
    const act = el("td");
    const box = el("span", "row-actions");
    const members = el("button", null, "Members");
    members.type = "button";
    members.addEventListener("click", () => openMembers(t));
    box.append(members);
    if (ME.system_admin) {
      const [more, menu] = rowMenu([
        { label: "Rename…", onClick: () => openTenantDialog(t) },
        { label: "Delete…", danger: true, onClick: () => deleteTenant(t) },
      ]);
      box.append(more, menu);
    }
    act.append(box);
    tr.append(act);
    tb.append(tr);
  }
}

let TENANT_EDIT = null; // tenant being renamed, null = creating
const tenantDlg = bindDialog($("#tenant-dialog"));

function openTenantDialog(t) {
  TENANT_EDIT = t || null;
  $("#tenant-dialog-title").textContent = t ? `Rename tenant “${t.name}”` : "New tenant";
  $("#tenant-submit").textContent = t ? "Rename" : "Create";
  $("#tenant-name").value = t ? t.name : "";
  setError("#tenant-error");
  tenantDlg.open();
  $("#tenant-name").focus();
  $("#tenant-name").select();
}

async function submitTenant(e) {
  e.preventDefault();
  const name = $("#tenant-name").value.trim();
  if (!name) return;
  const btn = $("#tenant-submit");
  btn.disabled = true;
  try {
    if (TENANT_EDIT) await apiJSON(`/api/tenants/${TENANT_EDIT.id}`, jsonReq("PATCH", { name }));
    else await apiJSON("/api/tenants", jsonReq("POST", { name }));
    tenantDlg.close();
    toast(TENANT_EDIT ? `renamed to ${name}` : `created tenant ${name}`);
    await loadTenants();
  } catch (x) {
    setError("#tenant-error", x.message);
  } finally {
    btn.disabled = false;
  }
}

async function deleteTenant(t) {
  const ok = await confirmDialog({
    title: `Delete tenant “${t.name}”?`,
    message: "Its memberships are removed. A tenant that still has firewalls cannot be deleted.",
    confirmLabel: "Delete", danger: true,
  });
  if (!ok) return;
  try {
    await apiJSON(`/api/tenants/${t.id}`, { method: "DELETE" });
    toast(`deleted tenant ${t.name}`);
    await loadTenants();
  } catch (x) { toast(x.message, "err"); }
}

// ---------------------------------------------------------------- members
const membersDlg = bindDialog($("#members-dialog"), () => { MEMBERS_TENANT = null; });

async function openMembers(t) {
  MEMBERS_TENANT = t;
  $("#members-title").textContent = `Members — ${t.name}`;
  $("#member-add-me").hidden = !ME.system_admin;
  $("#member-add-name").value = "";
  roleSelect($("#member-add-role"), "viewer");
  setError("#members-error");
  try {
    await renderMembers();
  } catch (x) { MEMBERS_TENANT = null; toast(x.message, "err"); return; }
  membersDlg.open();
  $("#member-add-name").focus();
}

async function renderMembers() {
  const t = MEMBERS_TENANT;
  if (!t) return;
  const d = await apiJSON(`/api/tenants/${t.id}/members`);
  const tb = $("#member-rows");
  tb.replaceChildren();
  for (const m of d.members) {
    const locked = m.system_admin && !ME.system_admin; // platform admins: tenant admins may look, not touch
    const tr = el("tr");
    const nameTd = el("td");
    nameTd.append(el("span", "pname", m.name));
    if (m.user_id === ME.id) nameTd.append(" ", badge("you"));
    if (m.system_admin) nameTd.append(" ", badge("system admin", "warning", "Platform admin who joined this tenant (break-glass access); only a system admin can change this"));
    if (m.disabled) nameTd.append(" ", badge("disabled", "error"));
    tr.append(nameTd);

    const roleTd = el("td");
    const sel = el("select");
    sel.setAttribute("aria-label", `Role of ${m.name}`);
    roleSelect(sel, m.role);
    sel.disabled = locked;
    sel.addEventListener("change", async () => {
      try {
        await apiJSON(`/api/tenants/${t.id}/members/${m.user_id}`, jsonReq("PATCH", { role: sel.value }));
        toast(`${m.name} is now ${ROLE_LABEL[sel.value]}`);
      } catch (x) { toast(x.message, "err"); }
      await renderMembers().catch(() => {});
    });
    roleTd.append(sel);
    tr.append(roleTd);

    const actTd = el("td");
    if (!locked) {
      const x = el("button", "del", "×");
      x.type = "button";
      x.title = `remove ${m.name} from ${t.name}`;
      x.addEventListener("click", async () => {
        const ok = await confirmDialog({
          title: `Remove ${m.name}?`,
          message: `${m.name} loses access to everything in “${t.name}”. Their account stays.`,
          confirmLabel: "Remove", danger: true,
        });
        if (!ok) return;
        try {
          await apiJSON(`/api/tenants/${t.id}/members/${m.user_id}`, { method: "DELETE" });
          toast(`removed ${m.name}`);
        } catch (e) { toast(e.message, "err"); }
        await refreshView();
      });
      actTd.append(x);
    }
    tr.append(actTd);
    tb.append(tr);
    SelectKit.upgrade(sel); // after the row is in the DOM
  }
}

async function addMember(name) {
  const t = MEMBERS_TENANT;
  if (!t) return;
  setError("#members-error");
  try {
    await apiJSON(`/api/tenants/${t.id}/members`, jsonReq("POST", { name, role: $("#member-add-role").value }));
    $("#member-add-name").value = "";
    toast(`added ${name}`);
    await refreshView();
  } catch (x) { setError("#members-error", x.message); }
}

// ---------------------------------------------------------------- new user
const userDlg = bindDialog($("#user-dialog"));
let USER_TENANT = null; // fixed tenant when opened from the members dialog

function randomPassword() {
  const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const buf = new Uint32Array(16);
  crypto.getRandomValues(buf);
  return [...buf].map(n => alphabet[n % alphabet.length]).join("");
}

async function openUserDialog(tenant) {
  USER_TENANT = tenant || null;
  $("#user-form").reset();
  $("#user-password").type = "password";
  setError("#user-error");
  $("#user-dialog-title").textContent = tenant ? `New user in “${tenant.name}”` : "New user";
  $("#user-admin-wrap").hidden = !ME.system_admin || !!tenant;
  const tsel = $("#user-tenant");
  if (tenant) {
    tsel.replaceChildren(new Option(tenant.name, String(tenant.id)));
    tsel.value = String(tenant.id);
    tsel.closest("label").hidden = true; // fixed: shown in the title instead
  } else {
    // system admin: any tenant or none; the list may not be loaded yet
    if (!TENANTS.length) await loadTenants().catch(() => {});
    tsel.replaceChildren(new Option("(no tenant)", ""), ...TENANTS.map(t => new Option(t.name, String(t.id))));
    tsel.value = "";
    tsel.closest("label").hidden = false;
  }
  roleSelect($("#user-role"), "viewer");
  syncUserRole();
  userDlg.open();
  $("#user-name").focus();
}

const syncUserRole = () => { $("#user-role-wrap").hidden = !$("#user-tenant").value; };

async function submitUser(e) {
  e.preventDefault();
  const name = $("#user-name").value.trim();
  const body = { name, password: $("#user-password").value };
  const tid = Number($("#user-tenant").value);
  if (tid) { body.tenant_id = tid; body.role = $("#user-role").value; }
  if (!$("#user-admin-wrap").hidden && $("#user-admin").checked) body.admin = true;
  const btn = $("#user-form button[type=submit]");
  btn.disabled = true;
  try {
    await apiJSON("/api/users", jsonReq("POST", body));
    userDlg.close();
    toast(`created ${name} — they must change the password at first sign-in`);
    await refreshView();
  } catch (x) {
    setError("#user-error", x.message);
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------- users (system admin)
async function loadUsers() {
  USERS = (await apiJSON("/api/users")).users;
  renderUsers();
}

function renderUsers() {
  const q = $("#user-search").value.trim().toLowerCase();
  const tb = $("#user-table tbody");
  tb.replaceChildren();
  for (const u of USERS) {
    if (q && !u.name.toLowerCase().includes(q)) continue;
    const self = u.id === ME.id;
    const tr = el("tr");

    const nameTd = el("td");
    nameTd.append(el("span", "pname", u.name));
    if (self) nameTd.append(" ", badge("you"));
    if (u.root) nameTd.append(" ", badge("root", "brand", "Bootstrap account: only it can modify itself"));
    if (u.system_admin) nameTd.append(" ", badge("system admin", "warning", "Manages tenants and users; no access to firewall data unless it joins a tenant"));
    tr.append(nameTd);

    const tenantsTd = el("td");
    if (u.tenants.length) {
      const row = el("span", "chip-row");
      for (const t of u.tenants) row.append(el("span", "chip", `${t.name} · ${ROLE_LABEL[t.role] || t.role}`));
      tenantsTd.append(row);
    } else {
      tenantsTd.append(el("span", "muted", "—"));
    }
    tr.append(tenantsTd);

    const st = el("td");
    if (u.disabled) st.append(badge("disabled", "error", "cannot sign in"));
    else st.append(badge("active", "success"));
    if (u.must_change_password) st.append(" ", badge("password change pending", "warning"));
    tr.append(st);

    tr.append(el("td", "time", u.last_login ? fmtTime(u.last_login) : "never"));
    tr.append(el("td", "time", fmtTime(u.created)));

    const act = el("td");
    if (u.root && !self) {
      act.append(el("span", "muted", "—"));
      act.title = "the root account can only be modified by itself";
    } else if (self) {
      act.append(el("span", "muted", "—"));
      act.title = "your own account: use “Password” in the top bar";
    } else {
      const box = el("span", "row-actions");
      const [more, menu] = rowMenu([
        { label: u.disabled ? "Enable" : "Disable", onClick: () => toggleDisabled(u) },
        { label: u.system_admin ? "Remove system admin" : "Make system admin", onClick: () => toggleSystemAdmin(u) },
        { label: "Reset password…", onClick: () => resetPassword(u) },
        { label: "Delete…", danger: true, onClick: () => deleteUser(u) },
      ]);
      box.append(more, menu);
      act.append(box);
    }
    tr.append(act);
    tb.append(tr);
  }
  if (!tb.children.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No users match.");
    td.colSpan = 6;
    tr.append(td);
    tb.append(tr);
  }
}

async function patchUser(u, body, okMsg) {
  try {
    await apiJSON(`/api/users/${u.id}`, jsonReq("PATCH", body));
    toast(okMsg);
  } catch (x) { toast(x.message, "err"); }
  await loadUsers();
}

async function toggleDisabled(u) {
  if (!u.disabled) {
    const ok = await confirmDialog({
      title: `Disable ${u.name}?`,
      message: "They are signed out immediately and cannot sign in until you enable the account again.",
      confirmLabel: "Disable", danger: true,
    });
    if (!ok) return;
  }
  await patchUser(u, { disabled: !u.disabled }, u.disabled ? `enabled ${u.name}` : `disabled ${u.name}`);
}

async function toggleSystemAdmin(u) {
  const make = !u.system_admin;
  const ok = await confirmDialog({
    title: make ? `Make ${u.name} a system admin?` : `Remove system admin from ${u.name}?`,
    message: make
      ? "System admins manage all tenants and users. They get no access to firewall data unless they join a tenant."
      : "They keep their tenant memberships.",
    confirmLabel: make ? "Make system admin" : "Remove role", danger: !make,
  });
  if (ok) await patchUser(u, { system_admin: make }, make ? `${u.name} is now a system admin` : `${u.name} is no longer a system admin`);
}

const secretDlg = bindDialog($("#secret-dialog"), () => { $("#secret-box").textContent = ""; });

async function resetPassword(u) {
  const ok = await confirmDialog({
    title: `Reset the password of ${u.name}?`,
    message: "A random one-time password is generated and shown once. All of their sessions are signed out and they must choose a new password at the next sign-in.",
    confirmLabel: "Reset password", danger: true,
  });
  if (!ok) return;
  try {
    const r = await apiJSON(`/api/users/${u.id}/reset-password`, { method: "POST" });
    $("#secret-msg").textContent = `New password for ${u.name}:`;
    $("#secret-box").textContent = r.password;
    secretDlg.open();
    $("#secret-copy").focus();
    await loadUsers();
  } catch (x) { toast(x.message, "err"); }
}

async function deleteUser(u) {
  const ok = await confirmDialog({
    title: `Delete user ${u.name}?`,
    message: "The account and its memberships are removed. Firewalls they created stay with their tenants. This can't be undone — disabling the account is the reversible alternative.",
    confirmLabel: "Delete", danger: true,
  });
  if (!ok) return;
  try {
    await apiJSON(`/api/users/${u.id}`, { method: "DELETE" });
    toast(`deleted ${u.name}`);
  } catch (x) { toast(x.message, "err"); }
  await loadUsers();
}

// ---------------------------------------------------------------- audit log
async function loadAuditPage() {
  // tenant names + the tenant filter (once per visit to the page)
  const d = await apiJSON("/api/tenants");
  TENANT_NAMES = Object.fromEntries(d.tenants.map(t => [t.id, t.name]));
  const mine = ME.system_admin ? d.tenants : d.tenants.filter(t => t.role === "tenant_admin");
  const sel = $("#audit-tenant");
  const keep = sel.value;
  sel.replaceChildren(new Option(ME.system_admin ? "All (incl. platform events)" : "All my tenants", ""),
    ...mine.map(t => new Option(t.name, String(t.id))));
  sel.value = mine.some(t => String(t.id) === keep) ? keep : "";
  await loadAudit(true);
}

async function loadAudit(reset) {
  // "load more" continues with the filters of the last applied query, not
  // whatever has been typed into the inputs since
  if (reset) {
    AUDIT.filters = {
      tenant_id: $("#audit-tenant").value,
      user: $("#audit-user").value.trim(),
      action: $("#audit-action").value.trim(),
    };
  }
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(AUDIT.filters || {})) if (v) q.set(k, v);
  if (!reset && AUDIT.next) q.set("before", String(AUDIT.next));
  const d = await apiJSON("/api/audit" + (q.toString() ? "?" + q : ""));
  const tb = $("#audit-log-table tbody");
  if (reset) tb.replaceChildren();
  for (const e of d.entries) {
    const tr = el("tr");
    tr.append(el("td", "mono time", fmtTime(e.ts)));
    tr.append(el("td", null, e.user));
    tr.append(el("td", "mono", e.action));
    tr.append(el("td", "audit-detail", e.detail));
    tr.append(el("td", e.tenant_id ? null : "muted", e.tenant_id ? (TENANT_NAMES[e.tenant_id] || `#${e.tenant_id}`) : "platform"));
    tb.append(tr);
  }
  if (reset && !d.entries.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No matching events.");
    td.colSpan = 5;
    tr.append(td);
    tb.append(tr);
  }
  AUDIT.next = d.next_before || 0;
  $("#audit-more").hidden = !AUDIT.next;
}

// ---------------------------------------------------------------- backups
let BACKUP_TIMER = null;

const fmtBytes = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MiB` : `${(n / 1073741824).toFixed(2)} GiB`;

async function loadBackups() {
  clearTimeout(BACKUP_TIMER);
  const [v, list] = await Promise.all([apiJSON("/api/admin/backup"), apiJSON("/api/admin/backups")]);
  renderBackups(v, list);
  // while a run is going (scheduled or started here) follow it until it ends
  if (v.running && !$("#sec-backups").hidden) BACKUP_TIMER = setTimeout(() => loadBackups().catch(() => {}), 2000);
}

function renderBackups(v, list) {
  const s = v.settings;
  $("#backup-run").disabled = !v.configured || v.running;
  $("#backup-run").textContent = v.running ? "Running…" : "Run now";
  const alerts = $("#backup-alerts");
  alerts.replaceChildren();
  const flag = (cls, text) => { const p = el("p", "badge " + cls, text); alerts.append(p); };
  if (!v.configured) flag("warning", "Off: FW_BACKUP_DIR is not set on the server");
  if (v.alert) flag("error", `The last ${v.status.failures} backups failed`);
  if (v.same_disk) flag("warning", "The backup location is on the same disk as the data");

  const kv = $("#backup-status");
  kv.replaceChildren();
  const row = (k, val, cls) => { kv.append(el("dt", null, k), el("dd", cls || null, val)); };
  row("Location", v.configured ? v.dir : "not set", v.configured ? "mono" : "muted");
  const st = v.status;
  row("Last backup", st.last_success && !st.last_success.startsWith("0001")
    ? `${fmtTime(st.last_success)} · ${fmtBytes(st.last_size || 0)} · ${st.last_name}` : "never", "mono");
  if (st.last_error) row("Last error", `${fmtTime(st.last_error_time)} · ${st.last_error}`, "mono");
  row("Next run", s.enabled && v.next_run ? fmtTime(v.next_run) : "not scheduled", "mono");

  $("#backup-enabled").checked = s.enabled;
  $("#backup-interval").value = s.interval;
  $("#backup-weekday").value = String(s.weekday);
  $("#backup-time").value = s.time;
  $("#backup-keep").value = s.keep;
  $("#backup-enabled").disabled = !v.configured && !s.enabled;
  syncBackupForm();

  const tb = $("#backup-table tbody");
  tb.replaceChildren();
  if (!list.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No backups yet.");
    td.colSpan = 3;
    tr.append(td);
    tb.append(tr);
  }
  for (const f of list) {
    const tr = el("tr");
    tr.append(el("td", "mono", f.name), el("td", "num", fmtBytes(f.size)), el("td", "mono time", fmtTime(f.modified)));
    tb.append(tr);
  }
}

// show only the fields the chosen interval uses
function syncBackupForm() {
  const i = $("#backup-interval").value;
  $("#backup-time-wrap").hidden = i === "6h";
  $("#backup-weekday-wrap").hidden = i !== "weekly";
}

async function saveBackup(e) {
  e.preventDefault();
  setError("#backup-error");
  const btn = $("#backup-save");
  btn.disabled = true;
  try {
    await apiJSON("/api/admin/backup", jsonReq("PUT", {
      enabled: $("#backup-enabled").checked,
      interval: $("#backup-interval").value,
      time: $("#backup-time").value || "03:00",
      weekday: parseInt($("#backup-weekday").value, 10),
      keep: parseInt($("#backup-keep").value, 10),
    }));
    toast("backup settings saved");
    await loadBackups();
  } catch (x) {
    setError("#backup-error", x.message);
  } finally {
    btn.disabled = false;
  }
}

async function runBackupNow() {
  setError("#backup-error");
  try {
    await apiJSON("/api/admin/backups", { method: "POST" });
    await loadBackups();
  } catch (x) {
    setError("#backup-error", x.message);
  }
}

// ---------------------------------------------------------------- wiring
(async () => {
  try {
    await loadMe(); // also shows the forced password-change dialog when one is pending
  } catch (e) {
    return; // api() already redirected to login
  }
  const acc = adminAccess();
  if (!acc.tenants && !acc.users && !acc.audit && !acc.backups) { location.href = "/dashboard.html"; return; }
  initTopbar(null);

  // tenants
  $("#tenant-new").addEventListener("click", () => openTenantDialog(null));
  $("#tenant-cancel").addEventListener("click", tenantDlg.close);
  $("#tenant-form").addEventListener("submit", submitTenant);

  // members
  $("#members-close").addEventListener("click", membersDlg.close);
  $("#member-add-form").addEventListener("submit", e => {
    e.preventDefault();
    addMember($("#member-add-name").value.trim());
  });
  $("#member-add-me").addEventListener("click", () => addMember(ME.name));
  $("#member-create-user").addEventListener("click", () => {
    const t = MEMBERS_TENANT;
    if (t) openUserDialog(t);
  });

  // users
  $("#user-new").addEventListener("click", () => openUserDialog(null));
  $("#user-cancel").addEventListener("click", userDlg.close);
  $("#user-form").addEventListener("submit", submitUser);
  $("#user-tenant").addEventListener("change", syncUserRole);
  $("#user-generate").addEventListener("click", () => {
    $("#user-password").value = randomPassword();
    $("#user-password").type = "text"; // so it can be read out / copied
  });
  $("#user-search").addEventListener("input", renderUsers);
  $("#secret-close").addEventListener("click", secretDlg.close);
  $("#secret-copy").addEventListener("click", async () => {
    const text = $("#secret-box").textContent;
    try {
      await navigator.clipboard.writeText(text);
      toast("copied");
    } catch (e) { // clipboard API needs a secure context; fall back to selecting the text
      const r = document.createRange();
      r.selectNodeContents($("#secret-box"));
      getSelection().removeAllRanges();
      getSelection().addRange(r);
      toast("selected — press Ctrl+C to copy");
    }
  });

  // audit
  $("#audit-apply").addEventListener("click", () => loadAudit(true).catch(e => toast(e.message, "err")));
  $("#audit-more").addEventListener("click", () => loadAudit(false).catch(e => toast(e.message, "err")));
  for (const id of ["#audit-user", "#audit-action"]) {
    $(id).addEventListener("keydown", e => { if (e.key === "Enter") $("#audit-apply").click(); });
  }
  $("#audit-tenant").addEventListener("change", () => $("#audit-apply").click());

  // backups
  $("#backup-form").addEventListener("submit", saveBackup);
  $("#backup-interval").addEventListener("change", syncBackupForm);
  $("#backup-run").addEventListener("click", runBackupNow);

  window.addEventListener("hashchange", showSection);
  showSection();
})();
