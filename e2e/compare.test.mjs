// Config compare: the older MikroTik HQ version against the active one, alone
// and in a review with its branch (paths and tunnel links).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { launch, openReview, BASE } from "./helpers.mjs";

const HQ = "MikroTik HQ (dual-stack)";
const BR = "MikroTik Branch (dual-stack)";
let env;

before(async () => { env = await launch(); });
after(async () => { await env.browser.close(); });

async function openCompare(names) {
  const { page, ctx } = env;
  await openReview(page, ctx, names);
  if (names.length > 1) await page.getByRole("tab", { name: `Site ${HQ}` }).click();
  await page.click("a[data-section=compare]");
  await page.waitForSelector("#compare-form:not([hidden])");
}

async function compare(page) {
  await page.click("#c-go");
  await page.waitForSelector("#compare-result .diff-block");
}

test("the default selection compares the older version with the active one", async () => {
  await openCompare([HQ]);
  const { page } = env;
  assert.equal(await page.inputValue("#c-to"), "mikrotik_hq_dualstack.rsc");
  assert.equal(await page.inputValue("#c-from"), "mikrotik_hq_dualstack_prev.rsc");
  await compare(page);
  const text = await page.textContent("#compare-result");
  assert.match(text, /HTTPS in v6/, "the added rule is not listed");
  assert.match(text, /aes-128-cbc/, "the changed VPN proposal is not listed");
  // the new exposure raises findings
  assert.ok(await page.locator("#compare-result .flag.deny").count() > 0, "no new finding");
  // a single firewall has no peers: no path section
  assert.equal(await page.locator("#compare-result h3", { hasText: "End-to-end paths" }).count(), 0);
});

test("in a review the paths and the tunnel link of the site are compared too", async () => {
  await openCompare([HQ, BR]);
  const { page } = env;
  await compare(page);
  await page.waitForSelector("#compare-result h3:has-text('End-to-end paths')");
  await page.waitForSelector("#compare-result h3:has-text('Tunnel links')");
});

test("two identical choices are rejected, a download is offered", async () => {
  await openCompare([HQ]);
  const { page } = env;
  await page.evaluate(() => { document.querySelector("#c-from").value = document.querySelector("#c-to").value; });
  await page.click("#c-go");
  await page.waitForSelector("#compare-error:not([hidden])");

  await page.reload();
  await page.waitForSelector("#compare-form:not([hidden])");
  const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#c-export")]);
  assert.match(dl.suggestedFilename(), /^rampart-compare-.*\.pdf$/);
});

test("the dashboard links to the compare section for a firewall with two versions", async () => {
  const { page } = env;
  await page.goto(`${BASE}/dashboard.html`);
  await page.waitForSelector("#fw-table tbody tr");
  const row = page.locator("#fw-table tbody tr", { hasText: HQ });
  await row.getByRole("button", { name: "⋯" }).click();
  await page.getByRole("menuitem", { name: /Manage configs/ }).click();
  await page.waitForSelector("#upload-dialog:not([hidden])");
  const link = page.locator("#compare-link");
  await link.waitFor();
  assert.match(await link.getAttribute("href"), /index\.html#fw=[0-9a-f]{16}\/compare$/);
});
