/* login page — posts to /api/login, redirects to ?next (or /dashboard.html). */
"use strict";

async function checkSession() {
  try {
    const r = await fetch("/api/me", { cache: "no-store" });
    if (r.ok) return true;
  } catch (e) { /* server unreachable */ }
  return false;
}

(async () => {
  if (await checkSession()) {
    const next = new URLSearchParams(location.search).get("next");
    location.href = next && next.startsWith("/") ? next : "/dashboard.html";
    return;
  }
  const form = document.getElementById("login-form");
  const errBox = document.getElementById("login-error");
  const btn = document.getElementById("login-submit");
  form.addEventListener("submit", async e => {
    e.preventDefault();
    errBox.textContent = "";
    btn.disabled = true;
    try {
      const r = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: document.getElementById("login-name").value.trim(),
          password: document.getElementById("login-password").value,
        }),
      });
      if (r.ok) {
        const next = new URLSearchParams(location.search).get("next");
        location.href = next && next.startsWith("/") ? next : "/dashboard.html";
        return;
      }
      const body = await r.json().catch(() => ({}));
      errBox.textContent = body.error || ("sign-in failed (" + r.status + ")");
    } catch (err) {
      errBox.textContent = "server unreachable: " + err;
    } finally {
      btn.disabled = false;
    }
  });
})();
