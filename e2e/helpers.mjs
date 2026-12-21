// Shared helpers for the browser tests (run by scripts/e2e.sh inside the
// Playwright container, against a Rampart that holds the demo tenant).
//
// Environment: BASE (url of the app), PASS (admin password).
import { chromium } from "playwright";

export const BASE = process.env.BASE ?? "http://127.0.0.1:18900";
export const PASS = process.env.PASS;
if (!PASS) throw new Error("PASS is required");

// A launched browser, a logged-in context (the session cookie comes from the
// login API, so the tests do not depend on the login form) and its page.
export async function launch() {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1395, height: 900 }, locale: "en-US", timezoneId: "UTC" });
  await login(ctx);
  const page = await ctx.newPage();
  page.setDefaultTimeout(15000);
  return { browser, ctx, page };
}

export async function login(ctx, name = "admin", password = PASS) {
  const r = await ctx.request.post(`${BASE}/api/login`, { data: { name, password } });
  if (!r.ok()) throw new Error(`login failed: ${r.status()}`);
}

// Firewall name -> id (names are unique in the demo tenant).
export async function firewallIds(ctx) {
  const list = await (await ctx.request.get(`${BASE}/api/firewalls`)).json();
  const rows = Array.isArray(list) ? list : list.firewalls;
  return Object.fromEntries(rows.map(f => [f.name, f.id]));
}

// Opens a review of the named demo firewalls (a single name opens that
// firewall) and waits until the page has rendered. Returns the ids in order.
export async function openReview(page, ctx, names) {
  const idOf = await firewallIds(ctx);
  const ids = names.map(n => {
    if (!idOf[n]) throw new Error(`demo firewall "${n}" not found; is the demo loaded?`);
    return idOf[n];
  });
  await page.goto(`${BASE}/index.html#${ids.length > 1 ? "review" : "fw"}=${ids.join(",")}`);
  await page.waitForSelector(ids.length > 1 ? "#topo svg" : "#map");
  return ids;
}

// The UI replaces every <select> with its own button and menu (web/static/select.js)
// and hides the native one, so Playwright's selectOption cannot be used: open the
// custom menu and click the option with the label of `value`.
export async function pick(page, selector, value) {
  const label = (await page.locator(`${selector} option[value="${value}"]`).textContent()).trim();
  await page.click(`${selector} + .select-btn`);
  await page.locator(".select-menu:not([hidden]) .select-opt").getByText(label, { exact: true }).click();
}

// Minimal CSV reader (quoted cells, doubled quotes, newlines inside quotes).
export function parseCSV(text) {
  const rows = [];
  let row = [], cell = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; }
    else if (c !== "\r") cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
