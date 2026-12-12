import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";
import test from "node:test";

const source = await readFile(new URL("./oidc.js", import.meta.url), "utf8");
const issuer = "https://identity.test";
const discovered = {
  issuer: `${issuer}/oauth2`,
  authorization_endpoint: `${issuer}/oauth2/authorize`,
  token_endpoint: `${issuer}/oauth2/token`,
  jwks_uri: `${issuer}/oauth2/keys`,
};
const reply = (data, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => data });
function harness(fetcher) {
  const requests = [];
  let now = Date.now();
  class TestDate extends Date { static now() { return now; } }
  const sandbox = {
    URL, AbortSignal, Date: TestDate,
    async fetch(url, options) {
      requests.push(String(url));
      assert.ok(options.signal instanceof AbortSignal, "Discovery and keys requests need a timeout signal");
      return fetcher(String(url), requests.length);
    },
  };
  vm.runInNewContext(source.replace(/^export /gm, "") + "\nglobalThis.api = { getOidc, getJwks };", sandbox, { filename: "oidc.js" });
  return { ...sandbox.api, requests, advance(ms) { now += ms; } };
}

test("OIDC discovery preserves oauth2 endpoints and issuer, caches 30 minutes, then refreshes", async () => {
  const h = harness(async () => reply(discovered));
  assert.equal((await h.getOidc(issuer)).token_endpoint, discovered.token_endpoint);
  assert.equal((await h.getOidc(issuer)).issuer, discovered.issuer);
  h.advance(30 * 60000 - 1);
  await h.getOidc(issuer);
  assert.equal(h.requests.length, 1);
  h.advance(1);
  await h.getOidc(issuer);
  assert.deepEqual(h.requests, [`${issuer}/.well-known/openid-configuration`, `${issuer}/.well-known/openid-configuration`]);
});

test("concurrent discovery and JWKS requests share one in-flight request each", async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const h = harness(async url => {
    await gate;
    return reply(url.endsWith("/keys") ? { keys: [{ kid: "first" }] } : discovered);
  });
  const results = Array.from({ length: 8 }, () => h.getJwks(issuer));
  const discovery = h.getOidc(issuer);
  assert.equal(h.requests.length, 1);
  release();
  const values = await Promise.all(results);
  assert.equal((await discovery).authorization_endpoint, discovered.authorization_endpoint);
  assert.ok(values.every(value => value.keys[0].kid === "first"));
  assert.deepEqual(h.requests, [`${issuer}/.well-known/openid-configuration`, discovered.jwks_uri]);
});

test("discovery retries the oauth2 discovery path when the root path is absent", async () => {
  const h = harness(async url => url === `${issuer}/.well-known/openid-configuration`
    ? reply({}, 404) : reply(discovered));
  assert.equal((await h.getOidc(issuer)).authorization_endpoint, `${issuer}/oauth2/authorize`);
  assert.deepEqual(h.requests, [`${issuer}/.well-known/openid-configuration`, `${issuer}/oauth2/.well-known/openid-configuration`]);
});

test("legacy deployments fall back to existing oauth and certs endpoints", async () => {
  const h = harness(async () => { throw new Error("No discovery support"); });
  const doc = await h.getOidc(issuer);
  assert.equal(doc.issuer, issuer);
  assert.equal(doc.authorization_endpoint, `${issuer}/oauth/authorize`);
  assert.equal(doc.token_endpoint, `${issuer}/oauth/token`);
  assert.equal(doc.jwks_uri, `${issuer}/certs`);
  await h.getOidc(issuer);
  assert.equal(h.requests.length, 2);
});

test("invalid discovery endpoint schemes and embedded credentials are rejected", async () => {
  for (const invalid of ["javascript:alert(1)", "https://name:password@identity.test/token"]) {
    const h = harness(async url => reply(url.includes("/oauth2/") ? discovered : { ...discovered, token_endpoint: invalid }));
    assert.equal((await h.getOidc(issuer)).token_endpoint, discovered.token_endpoint);
    assert.equal(h.requests.length, 2);
  }
});

test("JWKS caches ten minutes and forced refresh retrieves rotated keys", async () => {
  let kid = "first";
  const h = harness(async url => reply(url.endsWith("/keys") ? { keys: [{ kid }] } : discovered));
  assert.equal((await h.getJwks(issuer)).keys[0].kid, "first");
  kid = "rotated";
  h.advance(10 * 60000 - 1);
  assert.equal((await h.getJwks(issuer)).keys[0].kid, "first");
  assert.equal(h.requests.length, 2);
  assert.equal((await h.getJwks(issuer, true)).keys[0].kid, "rotated");
  assert.equal(h.requests.length, 3);
  h.advance(10 * 60000);
  assert.equal((await h.getJwks(issuer)).keys[0].kid, "rotated");
  assert.equal(h.requests.length, 4);
});

test("failed JWKS refresh retains prior keys for HTTP, network, and invalid-body failures", async () => {
  let failure;
  const h = harness(async url => {
    if (!url.endsWith("/keys")) return reply(discovered);
    if (failure === "http") return reply({}, 503);
    if (failure === "network") throw new Error("Network down");
    if (failure === "body") return reply({ keys: "invalid" });
    return reply({ keys: [{ kid: "trusted-old-key" }] });
  });
  await h.getJwks(issuer);
  for (const mode of ["http", "network", "body"]) {
    failure = mode;
    h.advance(10 * 60000);
    assert.equal((await h.getJwks(issuer, true)).keys[0].kid, "trusted-old-key");
  }
  failure = undefined;
  assert.equal((await h.getJwks(issuer, true)).keys[0].kid, "trusted-old-key");
});

test("a first-time failed JWKS fetch rejects and can be retried successfully", async () => {
  let fails = true;
  const h = harness(async url => reply(url.endsWith("/keys") ? (fails ? {} : { keys: [{ kid: "recovered" }] }) : discovered));
  await assert.rejects(h.getJwks(issuer), /授权站公钥格式无效/);
  fails = false;
  assert.equal((await h.getJwks(issuer)).keys[0].kid, "recovered");
  assert.equal(h.requests.filter(url => url.endsWith("/keys")).length, 2);
});
