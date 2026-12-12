import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { DatabaseSync } from "node:sqlite";
import * as nodeCrypto from "node:crypto";
import vm from "node:vm";
import test from "node:test";

const source = await readFile(new URL("./server.js", import.meta.url), "utf8");
const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "runtime-test", alg: "RS256" };
function harness(t, site = "http://test.local") {
  let database, handler, now = Date.now();
  const requests = [], timers = [];
  class TestDate extends Date { static now() { return now; } }
  const oidc = { issuer: "https://issuer.test/oauth2", authorization_endpoint: "https://issuer.test/oauth2/authorize", token_endpoint: "https://issuer.test/oauth2/token", jwks_uri: "https://issuer.test/oauth2/keys" };
  const sandbox = {
    ...nodeCrypto, crypto: nodeCrypto.webcrypto, Buffer, URL, URLSearchParams,
    AbortSignal, Date: TestDate,
    process: { env: { SESSION_SECRET: "runtime-test-session-secret", DB_PATH: ":memory:", SITE: site, ISSUER: "https://issuer.test", CLIENT_ID: "runtime-client" } },
    console: { log() {}, error() {} },
    setInterval(callback, interval) {
      const timer = { callback, interval, unreferenced: false, unref() { this.unreferenced = true; } };
      timers.push(timer);
      return timer;
    },
    DatabaseSync: class extends DatabaseSync {
      constructor(path) { super(path); database = this; }
    },
    createServer(fn) { handler = fn; return { listen() {} }; },
    async getOidc() { return oidc; },
    async getJwks() { return { keys: [jwk] }; },
    async sendWebhook(url, payload) {
      assert.equal(url, "https://hook.test/claimed");
      requests.push({ url, options: { body: JSON.stringify(payload) } });
    },
    async fetch(value, options) {
      requests.push({ url: String(value), options });
      if (String(value) === oidc.token_endpoint) {
        const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: jwk.kid })).toString("base64url");
        const payload = Buffer.from(JSON.stringify({ iss: oidc.issuer, aud: "runtime-client", exp: now / 1000 + 600, iat: now / 1000, nonce: "test-nonce", preferred_username: "Winner" })).toString("base64url");
        const signed = `${header}.${payload}`;
        const token = `${signed}.${nodeCrypto.sign("RSA-SHA256", Buffer.from(signed), privateKey).toString("base64url")}`;
        return { ok: true, json: async () => ({ id_token: token }) };
      }
      assert.equal(String(value), "https://hook.test/claimed", "Unexpected network request");
      return { ok: true };
    },
  };
  vm.runInNewContext(source.replace(/^import .*;\r?$/gm, "") +
    "\nglobalThis.testApi = { encrypt, signSession, rateMap, cookieAttrs };", sandbox, { filename: "server.js" });
  t.after(() => database.close());
  return {
    db: database, requests, timers, api: sandbox.testApi,
    now() { return now; }, advance(ms) { now += ms; },
    addPrize(prize = "secret-prize") {
      database.prepare("INSERT INTO draws(id,topic_id,topic_title,host,winners) VALUES(?,?,?,?,?)")
        .run("claim-draw", 1, "Claim test", "Host", JSON.stringify([{ username: "Winner", floor: 2, claimed: false, prize_enc: sandbox.testApi.encrypt(prize) }]));
      database.prepare("INSERT INTO settings(username,data) VALUES(?,?)")
        .run("host", JSON.stringify({ webhook: "https://hook.test/claimed" }));
    },
    async request(path, { username, method = "GET", body = {}, cookie, ip = "127.0.0.1" } = {}) {
      const req = Readable.from(method === "POST" ? [JSON.stringify(body)] : []);
      Object.assign(req, { url: path, method, headers: { cookie: cookie ?? (username ? `session=${sandbox.testApi.signSession(username)}` : "") }, socket: { remoteAddress: ip } });
      let status, headers, content;
      await handler(req, {
        writeHead(code, values) { status = code; headers = values; },
        end(value = "") { content = value; },
      });
      return { status, headers, content, json: () => JSON.parse(content) };
    },
  };
}

test("repeated and concurrent claims return the prize but audit, notify, and push only once", async t => {
  const h = harness(t);
  h.addPrize();
  const call = () => h.request("/api/claim", { username: "wInNeR", method: "POST", body: { id: "claim-draw" } });
  const responses = await Promise.all([call(), call()]);
  assert.deepEqual(responses.map(r => r.status), [200, 200]);
  assert.deepEqual(responses.map(r => r.json().repeat), [false, true]);
  assert.deepEqual(responses.map(r => r.json().prize), ["secret-prize", "secret-prize"]);
  const winnerBefore = JSON.parse(h.db.prepare("SELECT winners FROM draws WHERE id='claim-draw'").get().winners)[0];
  h.advance(1000);
  const repeated = await call();
  assert.equal(repeated.json().repeat, true);
  const winnerAfter = JSON.parse(h.db.prepare("SELECT winners FROM draws WHERE id='claim-draw'").get().winners)[0];
  assert.equal(winnerAfter.claimed, true);
  assert.equal(winnerAfter.claimed_at, winnerBefore.claimed_at);
  assert.equal(h.db.prepare("SELECT COUNT(*) n FROM audit_log WHERE action='claim'").get().n, 1);
  const notifications = h.db.prepare("SELECT * FROM notifications").all();
  assert.equal(notifications.length, 1);
  assert.equal(notifications[0].username, "host");
  assert.equal(h.requests.length, 1);
  assert.equal(JSON.parse(h.requests[0].options.body).event, "claimed");
});

test("prize authentication failure leaves the winner unclaimed and rolls back all side effects", async t => {
  const h = harness(t);
  h.addPrize();
  const row = h.db.prepare("SELECT winners FROM draws WHERE id='claim-draw'").get();
  const winners = JSON.parse(row.winners);
  const parts = winners[0].prize_enc.split(".");
  const tag = Buffer.from(parts[1], "base64");
  tag[0] ^= 1;
  parts[1] = tag.toString("base64");
  winners[0].prize_enc = parts.join(".");
  const before = JSON.stringify(winners);
  h.db.prepare("UPDATE draws SET winners=? WHERE id='claim-draw'").run(before);
  const response = await h.request("/api/claim", { username: "Winner", method: "POST", body: { id: "claim-draw" } });
  assert.equal(response.status, 400);
  assert.equal(response.json().ok, false);
  assert.equal(h.db.prepare("SELECT winners FROM draws WHERE id='claim-draw'").get().winners, before);
  assert.equal(h.db.prepare("SELECT COUNT(*) n FROM audit_log").get().n, 0);
  assert.equal(h.db.prepare("SELECT COUNT(*) n FROM notifications").get().n, 0);
  assert.equal(h.requests.length, 0);
});

test("125 health probes consume no quota and health remains available after quota exhaustion", async t => {
  const h = harness(t);
  for (let i = 0; i < 125; i++) assert.equal((await h.request("/health")).status, 200);
  assert.equal(h.api.rateMap.size, 0);
  for (let i = 0; i < 120; i++) assert.equal((await h.request("/api/notify-count")).status, 200);
  const blocked = await h.request("/api/notify-count");
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers["Retry-After"], "60");
  assert.equal((await h.request("/health")).status, 200);
  assert.equal(h.api.rateMap.get("127.0.0.1").length, 120);
});

test("periodic rate cleanup removes stale IPs and retains only recent hits", t => {
  const h = harness(t);
  const now = h.now();
  h.api.rateMap.set("stale", [now - 60000, now - 90000]);
  h.api.rateMap.set("mixed", [now - 60000, now - 59999, now]);
  const cleanup = h.timers.find(timer => timer.unreferenced);
  assert.ok(cleanup, "Rate cleanup timer must not keep the process alive");
  cleanup.callback();
  assert.equal(h.api.rateMap.has("stale"), false);
  assert.deepEqual(Array.from(h.api.rateMap.get("mixed")), [now - 59999, now]);
  h.advance(60000);
  cleanup.callback();
  assert.equal(h.api.rateMap.size, 0);
});

for (const protocol of ["http:", "https:"]) {
  test(`${protocol} login, callback and logout cookies select Secure from SITE protocol`, async t => {
    const h = harness(t, `${protocol}//test.local`);
    const login = await h.request("/login");
    assert.equal(login.status, 302);
    assert.equal(new URL(login.headers.Location).pathname, "/oauth2/authorize");
    const callback = await h.request("/oauth/callback?state=test-state&code=test-code", { cookie: "oauth=test-nonce.test-state.test-verifier" });
    assert.equal(callback.status, 302, callback.content);
    const logout = await h.request("/logout");
    assert.equal(logout.status, 302);
    const cookies = [login.headers["Set-Cookie"], ...callback.headers["Set-Cookie"], logout.headers["Set-Cookie"]];
    assert.equal(cookies.length, 4);
    for (const cookie of cookies) {
      assert.match(cookie, /HttpOnly/);
      assert.match(cookie, /SameSite=Lax/);
      assert.equal(/(?:^|;\s*)Secure(?:;|$)/.test(cookie), protocol === "https:");
    }
    assert.match(callback.headers["Set-Cookie"][0], /^session=.+Max-Age=2592000/);
    assert.match(callback.headers["Set-Cookie"][1], /^oauth=;.*Max-Age=0/);
    assert.equal(h.requests.length, 1);
    const tokenBody = h.requests[0].options.body;
    assert.equal(tokenBody.get("code_verifier"), "test-verifier");
    assert.equal(tokenBody.get("redirect_uri"), `${protocol}//test.local/oauth/callback`);
  });
}

test("callback rejects missing/mismatched state and incomplete OAuth cookies before token exchange", async t => {
  const h = harness(t);
  for (const [path, cookie] of [
    ["/oauth/callback?code=test-code", undefined],
    ["/oauth/callback?code=test-code", "oauth=test-nonce.test-state.test-verifier"],
    ["/oauth/callback?state=wrong&code=test-code", "oauth=test-nonce.test-state.test-verifier"],
    ["/oauth/callback?state=test-state&code=test-code", "oauth=test-nonce.test-state"],
    ["/oauth/callback?state=test-state", "oauth=test-nonce.test-state.test-verifier"],
  ]) {
    const response = await h.request(path, { cookie });
    assert.equal(response.status, 500);
    assert.match(response.content, /state 不匹配或登录状态已失效/);
    assert.equal(response.headers["Set-Cookie"], undefined);
  }
  assert.equal(h.requests.length, 0);
});
