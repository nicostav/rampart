/* login page — posts to /api/login, redirects to ?next (or /dashboard.html). */
"use strict";

// Only same-origin absolute paths are accepted as a post-login target:
// "//evil.com" and "/\\evil.com" are rejected (browsers treat "\\" as "/").
function safeNext() {
  const next = new URLSearchParams(location.search).get("next");
  if (!next || !/^\/[^/\\]/.test(next)) return "/dashboard.html";
  try {
    const u = new URL(next, location.origin);
    if (u.origin !== location.origin) return "/dashboard.html";
    return u.pathname + u.search + u.hash;
  } catch (e) { return "/dashboard.html"; }
}

async function checkSession() {
  try {
    const r = await fetch("/api/me", { cache: "no-store" });
    if (r.ok) return true;
  } catch (e) { /* server unreachable */ }
  return false;
}

(async () => {
  if (await checkSession()) {
    location.href = safeNext();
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
        location.href = safeNext();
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
