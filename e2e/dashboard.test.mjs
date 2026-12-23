// Login and dashboard: sign-in, the firewall list, the Add firewall dialog and
// the Manage configs dialog.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { BASE, PASS, launch } from "./helpers.mjs";

let env;
before(async () => { env = await launch(); });
after(async () => { await env.browser.close(); });

test("a wrong password stays on the login page with an error", async () => {
  const browser = await chromium.launch();
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto(`${BASE}/login.html`);
    await page.fill("#login-name", "admin");
    await page.fill("#login-password", "definitely-not-the-password");
    await page.click("#login-submit");
    await page.locator("#login-error").filter({ hasText: /\S/ }).waitFor();
    assert.match(page.url(), /login\.html/);
  } finally { await browser.close(); }
});

test("the right password opens the dashboard", async () => {
  const browser = await chromium.launch();
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto(`${BASE}/login.html`);
    await page.fill("#login-name", "admin");
    await page.fill("#login-password", PASS);
    await page.click("#login-submit");
    await page.waitForURL(/dashboard\.html/);
  } finally { await browser.close(); }
});

test("the dashboard lists the demo firewalls and selecting enables the review", async () => {
  const { page } = env;
  await page.goto(`${BASE}/dashboard.html`);
  await page.waitForSelector("#fw-table tbody tr");
  assert.ok(await page.locator("#fw-table tbody tr").count() >= 15);
  assert.equal(await page.locator("#review-btn").isDisabled(), true);
  const rows = page.locator("#fw-table tbody tr");
  await rows.nth(0).locator("input[type=checkbox]").check();
  await rows.nth(1).locator("input[type=checkbox]").check();
  assert.equal(await page.locator("#review-btn").isEnabled(), true);
  assert.match(await page.textContent("#review-btn"), /\(2\)/);
});

test("the Add firewall dialog offers every vendor by its label and closes on Escape", async () => {
  const { page } = env;
  await page.goto(`${BASE}/dashboard.html`);
  await page.waitForSelector("#add-btn:not([hidden])");
  await page.click("#add-btn");
  await page.waitForSelector("#add-dialog:not([hidden])");
  const opts = await page.locator("#new-vendor option").evaluateAll(os => os.map(o => [o.value, o.textContent]).filter(o => o[0]));
  assert.deepEqual(opts, [
    ["fortigate", "Fortinet FortiGate (FortiOS)"], ["mikrotik", "MikroTik (RouterOS)"], ["pfsense", "Netgate pfSense"],
    ["opnsense", "OPNsense"], ["panos", "Palo Alto (PAN-OS)"],
  ]);
  await page.keyboard.press("Escape");
  await page.waitForSelector("#add-dialog", { state: "hidden" });
});

test("the Manage configs dialog shows the uploaded config and closes", async () => {
  const { page } = env;
  await page.goto(`${BASE}/dashboard.html`);
  await page.waitForSelector("#fw-table tbody tr");
  const row = page.locator("#fw-table tbody tr", { hasText: "Valdoran HQ" });
  await row.getByRole("button", { name: "⋯" }).click();
  await page.getByRole("menuitem", { name: /Manage configs/ }).click();
  await page.waitForSelector("#upload-dialog:not([hidden])");
  assert.ok(await page.locator("#file-rows tr").count() >= 1, "no config file listed");
  assert.match(await page.textContent("#upload-title"), /Valdoran HQ/);
  await page.click("#upload-close");
  await page.waitForSelector("#upload-dialog", { state: "hidden" });
});
