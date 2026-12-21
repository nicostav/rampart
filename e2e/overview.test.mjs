// Overview graph: links, the reason for a red link, the card layout.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { launch, openReview } from "./helpers.mjs";

let env;
before(async () => { env = await launch(); });
after(async () => { await env.browser.close(); });

const TRIO = ["Valdoran HQ", "Valdoran Branch 1", "Valdoran Branch 2"];

test("Valdoran trio: two mirrored links and one red link", async () => {
  await openReview(env.page, env.ctx, TRIO);
  assert.equal(await env.page.locator(".topo-edge.ok").count(), 2);
  assert.equal(await env.page.locator(".topo-edge.bad").count(), 1);
});

test("a red link names what differs, under the graph and in the cards", async () => {
  const { page } = env;
  await openReview(page, env.ctx, TRIO);
  await page.locator(".topo-pill.bad").click();
  const line = await page.locator("#topo p.muted").textContent();
  assert.match(line, /Selectors differ/);
  assert.match(line, /172\.16\.0\.0\/16/);
  // the HQ card lists its networks one per line, nothing cut off
  const hq = page.locator(".topo-node", { hasText: "Valdoran HQ" });
  const lines = await hq.locator("text").allTextContents();
  assert.ok(lines.includes("10.10.0.0/16"), `HQ card lines: ${lines}`);
  assert.ok(lines.includes("172.16.0.0/16"), `HQ card lines: ${lines}`);
  assert.ok(lines.some(l => /Valdoran Branch 2 expects/.test(l)), `HQ card lines: ${lines}`);
  assert.ok(!lines.some(l => l.endsWith("…")), "a card line is cut off");
});

test("a connection pill never covers a card", async () => {
  const { page } = env;
  await openReview(page, env.ctx, TRIO);
  const n = await page.locator(".topo-pill").count();
  for (const sel of [-1, ...Array.from({ length: n }, (_, i) => i)]) {
    if (sel >= 0) await page.locator(".topo-pill").nth(sel).click();
    const overlaps = await page.evaluate(() => {
      const box = r => ({ x0: +r.getAttribute("x"), y0: +r.getAttribute("y"), x1: +r.getAttribute("x") + +r.getAttribute("width"), y1: +r.getAttribute("y") + +r.getAttribute("height") });
      const cards = [...document.querySelectorAll("#topo .topo-node > rect")].map(box);
      const pills = [...document.querySelectorAll("#topo .topo-pill > rect")].map(box);
      return pills.filter(p => cards.some(c => p.x1 > c.x0 && p.x0 < c.x1 && p.y1 > c.y0 && p.y0 < c.y1)).length;
    });
    assert.equal(overlaps, 0, `a pill overlaps a card with link ${sel} selected`);
  }
});

test("mirrored pairs show one green link and no reason line", async () => {
  const { page } = env;
  for (const pair of [
    ["pfSense HQ (dual-stack)", "OPNsense Branch (dual-stack)"],
    ["MikroTik HQ (dual-stack)", "MikroTik Branch (dual-stack)"],
    ["PAN-OS HQ (dual-stack, experimental)", "PAN-OS Branch (dual-stack, experimental)"],
    ["Bern", "Zurich"],
  ]) {
    await openReview(page, env.ctx, pair);
    assert.equal(await page.locator(".topo-edge.ok").count(), 1, `${pair[0]}: links`);
    assert.equal(await page.locator(".topo-edge.bad").count(), 0, `${pair[0]}: red links`);
    await page.locator(".topo-pill").first().click();
    assert.equal(await page.locator("#topo p.muted").count(), 0, `${pair[0]}: a reason line for a matching link`);
  }
});

test("dual-stack pair lists IPv6 connections", async () => {
  const { page } = env;
  await openReview(page, env.ctx, ["pfSense HQ (dual-stack)", "OPNsense Branch (dual-stack)"]);
  const tags = await page.locator(".fam-tag", { hasText: "IPv6" }).count();
  assert.ok(tags > 0, "no IPv6 tag among the connections");
});
