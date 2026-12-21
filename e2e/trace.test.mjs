// Flow tester: an IPv6 flow through the dual-stack pfSense/OPNsense pair.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { launch, openReview } from "./helpers.mjs";

const PAIR = ["pfSense HQ (dual-stack)", "OPNsense Branch (dual-stack)"];
let env;

before(async () => {
  env = await launch();
  await openReview(env.page, env.ctx, PAIR);
  await env.page.getByRole("tab", { name: PAIR[0] }).click();
  await env.page.click("a[data-section=trace]");
  await env.page.waitForSelector("#trace-form");
});
after(async () => { await env.browser.close(); });

async function trace(page, src, dst, port) {
  await page.fill("#t-src", src);
  await page.fill("#t-dst", dst);
  await page.fill("#t-port", String(port));
  await page.click("#t-go");
}

test("an IPv6 flow from the LAN to the internet is accepted by the IPv6 rule", async () => {
  const { page } = env;
  await trace(page, "2001:db8:10::5", "2001:db8:abcd::1", 443);
  await page.waitForSelector("#trace-result .trace-hop");
  assert.equal(await page.locator("#trace-result .trace-hop-head .act-accept").count(), 1, "the hop is not accepted");
  assert.equal(await page.locator("#trace-result .trace-hop-head .act-deny").count(), 0);
  assert.match(await page.textContent("#trace-result"), /LAN to Internet v6/, "the deciding rule is not named");
});

test("source and destination of different families are rejected", async () => {
  const { page } = env;
  await trace(page, "2001:db8:10::5", "8.8.8.8", 443);
  await page.waitForSelector("#trace-error:not([hidden])");
  assert.ok((await page.textContent("#trace-error")).trim().length > 0);
});

test("a non-address is rejected", async () => {
  const { page } = env;
  await trace(page, "not-an-ip", "8.8.8.8", 443);
  await page.waitForSelector("#trace-error:not([hidden])");
});
