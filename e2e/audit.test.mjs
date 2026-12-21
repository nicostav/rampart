// Audit tables: the Family filter, the IPv6 tags and the export that must
// equal what the table shows. Uses the dual-stack FortiGate pair of the demo
// tenant (it has IPv6 and IPv4 policies and findings on both).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { BASE, launch, openReview, firewallIds, parseCSV, pick } from "./helpers.mjs";

const PAIR = ["FortiGate HQ (dual-stack)", "FortiGate Branch (dual-stack)"];
let env, ids;

before(async () => {
  env = await launch();
  ids = await openReview(env.page, env.ctx, PAIR);
  await env.page.click("#overview-nav a[data-section=audit]");
  await env.page.waitForSelector("#ra-table tbody tr");
});
after(async () => { await env.browser.close(); });

// "12 of 40 findings" -> { shown: 12, all: 40 }
async function counts(page) {
  const t = await page.textContent("#ra-count");
  const m = t.match(/(\d+) of (\d+)/);
  assert.ok(m, `unexpected count text: "${t}"`);
  return { shown: +m[1], all: +m[2] };
}

test("IPv6 and dual-stack findings carry a family tag", async () => {
  const tags = await env.page.locator("#ra-table .fam-tag").allTextContents();
  assert.ok(tags.length > 0, "no family tag in the audit table of a dual-stack pair");
  for (const t of tags) assert.match(t, /^(IPv6|IPv4\+6)$/);
});

test("Family filter IPv6 keeps only tagged findings", async () => {
  const { page } = env;
  const all = (await counts(page)).all;
  await pick(page, "#ra-fam", "ipv6");
  const { shown } = await counts(page);
  assert.ok(shown > 0 && shown < all, `IPv6 filter shows ${shown} of ${all}`);
  const rows = await page.locator("#ra-table tbody tr").count();
  const tagged = await page.locator("#ra-table tbody tr:has(.fam-tag)").count();
  assert.equal(tagged, rows, "every row left by the IPv6 filter has a tag");
});

test("Family filter IPv4 drops IPv6-only findings and non-policy findings", async () => {
  const { page } = env;
  await pick(page, "#ra-fam", "ipv4");
  const { shown } = await counts(page);
  assert.ok(shown > 0);
  const v6only = await page.locator("#ra-table tbody tr .fam-tag", { hasText: /^IPv6$/ }).count();
  assert.equal(v6only, 0, "IPv6-only findings are still listed");
  const refs = await page.locator("#ra-table tbody tr td:last-child").allTextContents();
  for (const r of refs) assert.doesNotMatch(r, /v6-/, `IPv6 policy ref "${r}" under the IPv4 filter`);
});

test("Reset clears the Family filter", async () => {
  const { page } = env;
  await pick(page, "#ra-fam", "ipv6");
  await page.click("#ra-reset");
  assert.equal(await page.inputValue("#ra-fam"), "");
  const { shown, all } = await counts(page);
  assert.equal(shown, all);
});

test("CSV export with the IPv6 filter has a filled family column", async () => {
  const { ctx } = env;
  const r = await ctx.request.post(`${BASE}/api/audit/export`, { data: { ids, format: "csv", filter: { family: "ipv6" } } });
  assert.ok(r.ok(), `export status ${r.status()}`);
  const rows = parseCSV(await r.text());
  const head = rows[0];
  const fam = head.indexOf("family");
  assert.ok(fam >= 0, `no family column in ${head.join(",")}`);
  const data = rows.slice(1).filter(x => x.length > 1);
  assert.ok(data.length > 0, "empty export");
  for (const row of data) assert.ok(row[fam] === "ipv6" || row[fam] === "dual", `row without IPv6 family: ${row.join("|")}`);
});

test("the export equals what the table shows", async () => {
  const { page, ctx } = env;
  await pick(page, "#ra-fam", "ipv6");
  const { shown } = await counts(page);
  const r = await ctx.request.post(`${BASE}/api/audit/export`, { data: { ids, format: "csv", filter: { family: "ipv6" } } });
  const rows = parseCSV(await r.text()).slice(1).filter(x => x.length > 1);
  assert.equal(rows.length, shown, "export row count differs from the table");
});

test("single-firewall audit has the same filter", async () => {
  const { page, ctx } = env;
  const idOf = await firewallIds(ctx);
  await page.goto(`${BASE}/index.html#fw=${idOf[PAIR[0]]}`);
  await page.waitForSelector("#map");
  await page.click("a[data-section=audit]:visible");
  await page.waitForSelector("#audit-table tbody tr");
  await pick(page, "#a-fam", "ipv6");
  const rows = await page.locator("#audit-table tbody tr").count();
  const tagged = await page.locator("#audit-table tbody tr:has(.fam-tag)").count();
  assert.ok(rows > 0 && tagged === rows, `rows ${rows}, tagged ${tagged}`);
});
