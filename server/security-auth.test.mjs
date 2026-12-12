import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { DatabaseSync } from "node:sqlite";
import * as nodeCrypto from "node:crypto";
import vm from "node:vm";
import test from "node:test";

// Exercise the actual route handler with a real in-memory SQLite database.
// Only HTTP listening, timers, and remote fetches are replaced; no production
// export or privileged HTTP setup endpoint is needed to prepare test records.
const source = await readFile(new URL("./server.js", import.meta.url), "utf8");
function harness(t) {
  let database, handler, now = Date.now();
  const requests = [];
  const failures = new Set();
  const overrides = new Map();
  class TestDate extends Date { static now() { return now; } }
  const sandbox = {
    ...nodeCrypto, crypto: nodeCrypto.webcrypto, Buffer, URL, URLSearchParams,
    AbortSignal, Date: TestDate,
    process: { env: { SESSION_SECRET: "test-session-secret-at-least-16", DB_PATH: ":memory:", SITE: "http://test.local", FORUM: "https://forum.test" } },
    console: { log() {}, error() {} }, setInterval() { return { unref() {} }; },
    DatabaseSync: class extends DatabaseSync {
      constructor(path) { super(path); database = this; }
    },
    createServer(fn) { handler = fn; return { listen() {} }; },
    async fetch(value) {
      const url = new URL(value);
      requests.push(url.pathname);
      if (url.hostname === "api.drand.sh") return { ok: false };
      assert.equal(url.hostname, "forum.test", "Unexpected external request");
      const topicId = Number(url.pathname.match(/^\/t\/(\d+)/)?.[1]);
      if (failures.has(topicId)) throw new Error("Mock forum unavailable");
      const posts = Array.from({ length: 45 }, (_, i) => ({
        id: i + 1, post_number: i + 1, post_type: 1,
        username: i === 0 ? "Alice" : `member${i}`,
        cooked: `<p>reply ${i}</p>`, actions_summary: [],
      }));
      if (url.pathname.endsWith("/posts.json")) {
        const ids = new Set(url.searchParams.getAll("post_ids[]").map(Number));
        return { ok: true, json: async () => ({ post_stream: { posts: posts.filter(p => ids.has(p.id)) } }) };
      }
      const topic = overrides.get(topicId) || {
        id: topicId, title: `Topic ${topicId}`, details: { created_by: { username: "Alice" } },
        post_stream: { stream: posts.map(p => p.id), posts: [posts[0]] },
      };
      return { ok: true, json: async () => topic };
    },
  };
  vm.runInNewContext(source.replace(/^import .*;\r?$/gm, "") +
    "\nglobalThis.testApi = { signSession, joinParticipantCache };", sandbox, { filename: "server.js" });
  t.after(() => database.close());
  const api = {
    db: database, requests, failures, overrides,
    advance(ms) { now += ms; },
    cacheSize() { return sandbox.testApi.joinParticipantCache.size; },
    addAuto(id = 70, opts = { excludeOp: true }, host = "Alice") {
      database.prepare("INSERT INTO auto_draws(topic_id,host,config,seed_commitment,history) VALUES(?,?,?,?,?)")
        .run(id, host, JSON.stringify({ opts, count: 1, threshold: 50, topic_title: `Topic ${id}` }), `commit-${id}`, "[]");
    },
    async request(path, username, method = "GET", body = {}) {
      const req = Readable.from(method === "POST" ? [JSON.stringify(body)] : []);
      Object.assign(req, { url: path, method, headers: username ? { cookie: `session=${sandbox.testApi.signSession(username)}` } : {}, socket: { remoteAddress: "127.0.0.1" } });
      let status, headers, content;
      await handler(req, {
        writeHead(code, values) { status = code; headers = values; },
        end(value = "") { content = value; },
      });
      return { status, headers, content, json: () => JSON.parse(content) };
    },
  };
  for (const [id, host] of [["alice-draw", "Alice"], ["bob-draw", "Bob"]]) {
    database.prepare("INSERT INTO draws(id,topic_id,topic_title,host,participants,winners,participant_count,count,created_at) VALUES(?,?,?,?,?,?,?,?,?)")
      .run(id, host === "Alice" ? 1 : 2, `${host} private export row`, host,
        JSON.stringify([{ floor: 2, username: "member1", excerpt: `${host} reply` }]),
        JSON.stringify([{ floor: 2, username: "member1", claimed: false }]), 1, 1, "2026-12-01");
  }
  return api;
}

for (const path of ["/api/export/site", "/api/export/participants?id=alice-draw", "/api/export/winners?id=alice-draw", "/api/join-status/70"]) {
  test(`${path} rejects anonymous requests before forum access`, async t => {
    const h = harness(t);
    h.addAuto();
    assert.equal((await h.request(path)).status, 401);
    assert.equal(h.requests.length, 0);
  });
}
for (const type of ["participants", "winners"]) {
  test(`${type} export requires the draw host and accepts case-insensitive identity`, async t => {
    const h = harness(t);
    assert.equal((await h.request(`/api/export/${type}?id=alice-draw`, "Bob")).status, 403);
    const allowed = await h.request(`/api/export/${type}?id=alice-draw`, "aLiCe");
    assert.equal(allowed.status, 200);
    assert.match(allowed.headers["Content-Type"], /text\/csv/);
    assert.match(allowed.content, /member1/);
    assert.equal((await h.request(`/api/export/${type}?id=missing`, "Alice")).status, 404);
  });
}
test("site CSV contains only the signed-in host's own rows", async t => {
  const h = harness(t);
  const mine = await h.request("/api/export/site", "ALICE");
  assert.equal(mine.status, 200);
  assert.match(mine.content, /alice-draw/);
  assert.doesNotMatch(mine.content, /bob-draw|Bob private export row/);
  const empty = await h.request("/api/export/site", "Nobody");
  assert.equal(empty.status, 200);
  assert.doesNotMatch(empty.content, /alice-draw|bob-draw/);
});
test("draw authorizes before participant pagination and fails closed without an author", async t => {
  const h = harness(t);
  assert.equal((await h.request("/api/draw", undefined, "POST", { topic: 71 })).status, 401);
  assert.equal(h.requests.length, 0);
  assert.equal((await h.request("/api/draw", "Bob", "POST", { topic: 71 })).status, 403);
  assert.deepEqual(h.requests, ["/t/71.json"]);
  h.overrides.set(72, { id: 72, post_stream: { stream: [1], posts: [] } });
  assert.equal((await h.request("/api/draw", "Alice", "POST", { topic: 72 })).status, 403);
  assert.equal(h.requests.filter(p => p.endsWith("/posts.json")).length, 0);
});
test("join-status shares one 30-second snapshot across simultaneous users and the public page", async t => {
  const h = harness(t);
  h.addAuto();
  const responses = await Promise.all([
    h.request("/api/join-status/70", "Alice"),
    h.request("/api/join-status/70", "Bob"),
    h.request("/join/70"),
  ]);
  assert.deepEqual(responses.map(r => r.status), [200, 200, 200]);
  assert.equal(responses[0].json().participants.length, 44);
  assert.match(responses[2].content, /member1/);
  assert.equal(h.requests.filter(p => p === "/t/70.json").length, 1);
  assert.equal(h.requests.filter(p => p.endsWith("/posts.json")).length, 3);
  h.advance(29999);
  assert.equal((await h.request("/api/join-status/70", "Bob")).status, 200);
  assert.equal(h.requests.length, 4);
  h.advance(1);
  assert.equal((await h.request("/api/join-status/70", "Bob")).status, 200);
  assert.equal(h.requests.length, 8);
});
test("cache respects configuration changes and limits repeated failed full-list attempts", async t => {
  const h = harness(t);
  h.addAuto();
  await h.request("/api/join-status/70", "Alice");
  h.db.prepare("UPDATE auto_draws SET config=? WHERE topic_id=70")
    .run(JSON.stringify({ opts: { excludeOp: true, keyword: "absent-keyword" }, count: 1 }));
  const changed = await h.request("/api/join-status/70", "Bob");
  assert.equal(changed.json().current, 0);
  assert.equal(h.requests.length, 8);
  h.addAuto(73);
  h.failures.add(73);
  assert.equal((await h.request("/api/join-status/73", "Alice")).status, 400);
  assert.equal((await h.request("/api/join-status/73", "Bob")).status, 400);
  assert.equal(h.requests.filter(p => p === "/t/73.json").length, 1);
  h.failures.delete(73);
  h.advance(30000);
  assert.equal((await h.request("/api/join-status/73", "Bob")).status, 200);
});
test("draw re-fetches participants instead of trusting a cached public snapshot", async t => {
  const h = harness(t);
  h.addAuto(74);
  await h.request("/api/join-status/74", "Alice");
  const draw = await h.request("/api/draw", "ALICE", "POST", { topic: 74, count: 1 });
  assert.equal(draw.status, 200, draw.content);
  assert.equal(draw.json().ok, true);
  assert.equal(h.requests.filter(p => p.endsWith("/posts.json")).length, 6);
  assert.equal(h.db.prepare("SELECT host FROM draws WHERE topic_id=74").get().host, "ALICE");
});
test("participant snapshot storage remains bounded under many pending topics", async t => {
  const h = harness(t);
  for (let id = 100; id <= 200; id++) {
    h.addAuto(id);
    const response = await h.request(`/api/join-status/${id}`, "Alice");
    assert.equal(response.status, id < 200 ? 200 : 400);
  }
  assert.equal(h.cacheSize(), 100);
  assert.equal(h.requests.includes("/t/200.json"), false);
  h.advance(30000);
  assert.equal((await h.request("/api/join-status/200", "Alice")).status, 200);
  assert.equal(h.cacheSize(), 1);
});
