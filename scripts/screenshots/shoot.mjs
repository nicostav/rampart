// Takes the README screenshots against a running Rampart that holds the demo
// tenant (see ../screenshots.sh, which starts everything). Runs inside the
// Playwright container; nothing here touches the host.
//
// Environment: BASE (url), PASS (admin password), OUT (output dir).
//
// DRAFT: the selectors and the trace query below were derived from reading
// the UI code, not from a run. Adjust them on the first real run.
import { chromium } from "playwright";

const BASE = process.env.BASE ?? "http://127.0.0.1:18900";
const PASS = process.env.PASS;
const OUT = process.env.OUT ?? "/out";
if (!PASS) throw new Error("PASS is required");

// The README images are 2790x1554: a 1395x777 viewport at 2x.
const VIEWPORT = { width: 1395, height: 777 };

// What to capture. `hash` is the app's URL hash; `site` (optional) is a site
// tab to open inside a multi-site review; `prep` runs before the screenshot.
const SHOTS = [
  // the firewall list (dashboard.html): no review, so `page` replaces fw/hash
  { file: "rampart-firewalls.png", theme: "dark", page: "dashboard.html",
    // the list scrolls inside .table-wrap: cap it at whole rows so no row is cut off at the bottom
    prep: async p => {
      await p.waitForSelector("#fw-table tbody tr");
      await p.evaluate(() => {
        const head = document.querySelector("#fw-table thead").offsetHeight;
        const row = document.querySelector("#fw-table tbody tr").offsetHeight;
        document.querySelector(".table-wrap").style.maxHeight = `${head + 11 * row}px`;
      });
    } },
  { file: "rampart-flow-view.png", theme: "dark", fw: ["Valdoran HQ"], section: "map",
    prep: async p => { await p.click("#mv-sankey"); } },
  { file: "rampart-zone-view.png", theme: "dark", fw: ["Valdoran HQ"], section: "map",
    prep: async p => { await p.click("#mv-boxes"); } },
  { file: "rampart-policies.png", theme: "dark", fw: ["Valdoran HQ"], section: "policies" },
  { file: "rampart-audit-dark.png", theme: "dark", fw: ["Valdoran HQ"], section: "audit" },
  { file: "rampart-audit-light.png", theme: "light", fw: ["Valdoran HQ"], section: "audit" },
  { file: "rampart-multi-fw-overview.png", theme: "dark",
    fw: ["Valdoran HQ", "Valdoran Branch 1", "Valdoran Branch 2"] },
  { file: "rampart-flow-tester.png", theme: "dark",
    fw: ["Valdoran HQ", "Valdoran Branch 1", "Valdoran Branch 2"],
    site: "Valdoran Branch 1", section: "trace",
    // branch USERS -> HQ server zone; Branch 1 users are 10.20.10.0/24
    prep: async p => {
      await p.fill("#t-src", "10.20.10.25");
      await p.fill("#t-dst", "10.10.10.10"); // an HQ address; change if it is not a file server
      await p.fill("#t-port", "445");
      await p.click("#t-go");
      await p.waitForSelector("#trace-result :text-matches('.+')", { timeout: 10000 });
    } },
];

const browser = await chromium.launch();

async function newContext(theme) {
  const ctx = await browser.newContext({
    viewport: VIEWPORT, deviceScaleFactor: 2, colorScheme: theme, locale: "en-US", timezoneId: "UTC",
  });
  // the theme is a per-browser localStorage choice (web/static/theme.js)
  await ctx.addInitScript(t => localStorage.setItem("rampart-theme", t), theme);
  const r = await ctx.request.post(`${BASE}/api/login`, { data: { name: "admin", password: PASS } });
  if (!r.ok()) throw new Error(`login failed: ${r.status()}`);
  return ctx;
}

// Firewall name -> id, from the API (names are unique in the demo tenant).
const probe = await newContext("dark");
const list = await (await probe.request.get(`${BASE}/api/firewalls`)).json();
const rows = Array.isArray(list) ? list : list.firewalls;
const idOf = Object.fromEntries(rows.map(f => [f.name, f.id]));
await probe.close();

for (const s of SHOTS) {
  const ids = (s.fw ?? []).map(n => {
    if (!idOf[n]) throw new Error(`demo firewall "${n}" not found; is the demo loaded?`);
    return idOf[n];
  });
  const ctx = await newContext(s.theme);
  const page = await ctx.newPage();
  const mode = ids.length > 1 ? "review" : "fw";
  if (s.page) await page.goto(`${BASE}/${s.page}`);
  else await page.goto(`${BASE}/index.html#${mode}=${ids.join(",")}${s.section && !s.site ? "/" + s.section : ""}`);
  await page.waitForLoadState("networkidle");
  if (s.site) {
    await page.getByRole("tab", { name: s.site }).click();
    await page.click(`a[data-section=${s.section}]`);
  }
  if (s.prep) await s.prep(page);
  // let layout and fonts settle; the CSP forbids injected styles, so caret and
  // animations are handled by the screenshot options
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${OUT}/${s.file}`, animations: "disabled", caret: "hide" });
  console.log("wrote", s.file);
  await ctx.close();
}
await browser.close();
