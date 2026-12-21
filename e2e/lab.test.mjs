// The two lab pairs of the demo tenant (exports of real MikroTik and OPNsense lab
// devices): a delegated IPv6 prefix, a VTI, a client pool, a transport-mode child
// and a deliberately weak tunnel. These pin what the parsers read from them.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { BASE, launch, openReview, firewallIds } from "./helpers.mjs";

const MT = ["MikroTik Lab (prefix delegation)", "MikroTik Lab Peer"];
const OPN = ["OPNsense Lab (VTI, client pool)", "OPNsense Lab Peer"];
let env;
before(async () => { env = await launch(); });
after(async () => { await env.browser.close(); });

// the data of one firewall as the API serves it
async function siteData(name) {
  const id = (await firewallIds(env.ctx))[name];
  assert.ok(id, `demo firewall "${name}" not found`);
  const r = await env.ctx.request.get(`${BASE}/api/firewalls/${id}/data`);
  assert.ok(r.ok(), `data status ${r.status()}`);
  const d = await r.json();
  return d.sites ? d.sites[0] : d;
}

test("both lab pairs link into one green connection", async () => {
  for (const pair of [MT, OPN]) {
    await openReview(env.page, env.ctx, pair);
    assert.equal(await env.page.locator(".topo-edge.ok").count(), 1, `${pair[0]}: links`);
    assert.equal(await env.page.locator(".topo-edge.bad").count(), 0, `${pair[0]}: red links`);
  }
});

test("MikroTik: the pool prefix is the network of the delegated interface", async () => {
  const site = await siteData(MT[0]);
  const zone = site.zones.find(z => z.name === "pdlan");
  assert.ok(zone, "zone pdlan missing");
  const subnets = zone.subnets.flatMap(s => s.values).join(" ");
  assert.match(subnets, /2001:db8:100::\/48/);
  assert.match(subnets, /10\.10\.30\.0\/24/);
});

test("OPNsense: a tracked interface warns, and the WAN shows what it requests", async () => {
  await openReview(env.page, env.ctx, [OPN[0]]);
  const warnings = (await env.page.locator("#warnings .warn-box").allTextContents()).join(" | ");
  assert.match(warnings, /Interface pdlan tracks the IPv6 prefix delegated to wan/);
  const site = await siteData(OPN[0]);
  const info = n => (site.zones.find(z => z.name === n)?.info ?? []).join(" | ");
  assert.match(info("wan"), /DHCPv6.*\/56/);
  assert.match(info("pdlan"), /tracked from interface wan/);
});

test("OPNsense: the VTI is an interface zone, the client pool is its own zone", async () => {
  const site = await siteData(OPN[0]);
  const vti = site.zones.find(z => z.name === "sitevti");
  assert.equal(vti?.kind, "ipsec");
  assert.ok(!site.zones.some(z => z.name === "ipsec:site-vti"), "the VTI also has a pseudo-zone");
  const rw = site.zones.find(z => z.name === "ipsec:roadwarrior");
  assert.match(rw?.subnets.flatMap(s => s.values).join(" ") ?? "", /10\.99\.0\.0\/24/);
  assert.ok(!site.zones.some(z => z.name === "ipsec:host-transport"), "a transport-only connection became a zone");
});

test("OPNsense: the VPN tab lists the remote-access connection", async () => {
  await openReview(env.page, env.ctx, [OPN[0]]);
  await env.page.click("a[data-section=vpn]:visible");
  await env.page.waitForSelector("#vpn-content h3");
  const heads = await env.page.locator("#vpn-content h3").allTextContents();
  assert.ok(heads.some(h => /dialup.*roadwarrior/.test(h)), `VPN cards: ${heads.join(" | ")}`);
});

test("both labs' weak tunnel is reported by the audit", async () => {
  for (const name of [MT[0], OPN[0]]) {
    await openReview(env.page, env.ctx, [name]);
    await env.page.click("a[data-section=audit]:visible");
    await env.page.fill("#a-search", "site-c-weak");
    await env.page.waitForSelector("#audit-table tbody tr");
    const text = await env.page.locator("#audit-table tbody").textContent();
    assert.match(text, /Weak VPN crypto/, `${name}: no weak-crypto finding for site-c-weak`);
  }
});
