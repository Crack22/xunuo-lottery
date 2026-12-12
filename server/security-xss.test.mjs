// Run with: node --test server/security-xss.test.mjs (Node >= 22).
// Execute the actual server and rendered scripts using only built-in modules.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import * as crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const source = await readFile(new URL('./server.js', import.meta.url), 'utf8');
let handler;
const upstreamUser = `O'Reilly & "雪"\\\n`;
const attack = `');globalThis.pwned=1;//</ScRiPt><script>globalThis.pwned=2</script><img/src=x/onerror=alert(1)>\u2028\u2029`;
const title = `O'Reilly & "雪"\\\n${attack}`;
const serverContext = vm.createContext({
  ...crypto, crypto: crypto.webcrypto, Buffer, URL, URLSearchParams, AbortSignal,
  TextEncoder, TextDecoder, DatabaseSync, console,
  process: { env: { SESSION_SECRET: 'test-only-secret-at-least-16', DB_PATH: ':memory:', SITE: 'https://lottery.example' } },
  setInterval() { return { unref() {} }; },
  createServer(fn) { handler = fn; return { listen() {} }; },
  fetch: async (url) => ({ ok: true, json: async () => String(url).includes('/posts.json')
    ? { post_stream: { posts: [{ post_number: 2, post_type: 1, username: attack, cooked: '参加', actions_summary: [] }] } }
    : { id: 42, details: { created_by: { username: 'host' } }, post_stream: { stream: [1], posts: [] } } }),
});
vm.runInContext(source.replace(/^import .*;\r?\n/gm, '') + '\nglobalThis.xssTest = { db, esc, jsc, signSession };', serverContext);
const { db, esc, jsc, signSession } = serverContext.xssTest;
const winner = { floor: 2, username: attack, claimed: false };
const record = { id: 'xsstest', topic_id: 41, topic_title: title, host: 'host', participant_count: 1, count: 1,
  participants: JSON.stringify([winner]), winners: JSON.stringify([winner]), backups: '[]', opts: '{}',
  winner_history: '[]', predict_hits: '[]', messages: '[]', created_at: new Date().toISOString() };
const columns = Object.keys(record);
db.prepare(`INSERT INTO draws (${columns.join(',')}) VALUES (${columns.map(() => '?').join(',')})`).run(...Object.values(record));
db.prepare('INSERT INTO market_templates(name,author,config) VALUES(?,?,?)').run(attack, 'host', JSON.stringify({ keyword: attack }));
db.prepare('INSERT INTO auto_draws(topic_id,host,config,seed_commitment) VALUES(?,?,?,?)')
  .run(42, upstreamUser, JSON.stringify({ topic_title: title, count: 1, opts: {}, mode: 'count', threshold: 10 }), 'seed');

async function page(path, user = 'host') {
  let status = 200, body;
  const req = { url: path, method: 'GET', headers: user ? { cookie: 'session=' + signSession(user) } : {}, socket: { remoteAddress: 'test' } };
  const res = { writeHead(code) { status = code; }, end(value) { body = value; } };
  await handler(req, res);
  assert.equal(status, 200, body);
  return String(body);
}
function scripts(html) {
  const result = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)].map((m) => m[1]);
  for (const script of result) new vm.Script(script);
  assert.ok(!html.includes('<script>globalThis.pwned=2</script>'), 'payload must not open a new script');
  return result;
}
// A small DOM surface that rejects HTML parser sinks and records text/canvas output.
class Element {
  constructor(tag = 'div') { this.tagName = tag; this.children = []; this.style = {}; this.value = ''; this.textContent = ''; }
  set innerHTML(value) { throw new Error('Unexpected innerHTML sink: ' + value); }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.textContent = ''; this.children = children; }
  addEventListener() {}
  click() {}
  toDataURL() { return 'data:image/png;base64,'; }
}
function browser(script) {
  const elements = new Map();
  const calls = [], canvasText = [], copied = [], timers = [];
  const ctx = vm.createContext({
    console, TextEncoder, Uint8Array, crypto: crypto.webcrypto,
    document: {
      getElementById(id) { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); },
      createElement(tag) { const el = new Element(tag); el.getContext = () => ({ fillRect() {}, strokeRect() {}, fillText(text) { canvasText.push(text); }, drawImage() {} }); return el; },
      querySelectorAll() { return []; }, addEventListener() {}, body: new Element(),
    },
    Option: function(text, value) { const el = new Element('option'); el.textContent = text; el.value = value; return el; },
    Image: function() {},
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    location: { hash: '', origin: 'https://lottery.example', reload() {} },
    navigator: { clipboard: { writeText(text) { copied.push(text); } } },
    alert() {}, confirm() { return true; }, prompt() { return 'reason'; },
    fetch: async (url, options) => { calls.push({ url, options }); return { json: async () => ({ ok: true, templates: [{ name: attack, config: {} }] }) }; },
    setInterval(fn) { timers.push(fn); return timers.length; }, clearInterval() {}, setTimeout() {},
    window: { scrollTo() {} },
  });
  vm.runInContext(script, ctx);
  return { ctx, elements, calls, canvasText, copied, timers };
}
const decodeAttribute = (value) => value.replace(/&(amp|lt|gt|quot|#39);/g,
  (_, name) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" }[name]));

test('HTML and inline-script encoders preserve data and close parser escape routes', () => {
  assert.equal(esc(`&<>"'`), '&amp;&lt;&gt;&quot;&#39;');
  for (const value of [attack, upstreamUser, { nested: [title] }, undefined]) {
    const literal = jsc(value);
    assert.doesNotMatch(literal, /[<>&\u2028\u2029]/);
    assert.deepEqual(JSON.parse(literal), value === undefined ? null : value);
  }
  assert.doesNotMatch(source, /\$\{JSON\.stringify\(/, 'inline JSON literals must use the script-safe encoder');
});

test('result page handler survives HTML entity decoding; names and copied title round-trip', async () => {
  const html = await page('/r/xsstest');
  const rendered = scripts(html);
  assert.equal(rendered.length, 2);
  const b = browser(rendered.at(-1));
  assert.equal(b.ctx.winnerNames[0], '@' + attack);
  b.ctx.copyAll();
  assert.equal(b.copied[0], '🎉 中奖名单：' + title + '\n@' + attack + '\nhttps://lottery.example/s/xsstest');
  b.ctx.poster(false);
  assert.ok(b.canvasText.includes(title.slice(0, 22)));
  const attr = html.match(/onclick="([^"]*voidWinner[^\"]*)"/)[1];
  let received;
  b.ctx.voidWinner = (user) => { received = user; };
  vm.runInContext(decodeAttribute(attr), b.ctx);
  assert.equal(received, attack);
  assert.equal(b.ctx.pwned, undefined);
});

test('market JSON and saved-template names remain inert data', async () => {
  const rendered = scripts(await page('/'));
  assert.equal(rendered.length, 3);
  const market = browser(rendered.at(-1));
  assert.equal(market.ctx.marketCfgs[0].keyword, attack);
  const form = browser(rendered[1]);
  await form.ctx.loadTpls();
  const options = form.elements.get('tplSel').children;
  assert.equal(options.length, 2);
  assert.equal(options[1].textContent, attack);
  assert.equal(options[1].tagName, 'option');
  assert.equal(form.ctx.pwned, undefined);
});

test('join page follows original host and safely embeds participant/title data', async () => {
  const rendered = scripts(await page('/join/42'));
  assert.equal(rendered.length, 2);
  const b = browser(rendered.at(-1));
  assert.equal(b.ctx.partNames[0], '#2 @' + attack);
  await b.ctx.follow();
  assert.equal(JSON.parse(b.calls[0].options.body).host, upstreamUser);
  b.ctx.countdownPoster();
  assert.ok(b.canvasText.includes(title.slice(0, 22)));
  b.ctx.copyBadge();
  assert.equal(b.copied[0], '[![抽奖进度](https://lottery.example/badge/42.svg)](https://lottery.example/join/42)');
  assert.equal(b.ctx.pwned, undefined);
});

test('profile and monthly poster preserve quotes, ampersands, backslashes and newlines', async () => {
  const profile = browser(scripts(await page('/u/' + encodeURIComponent(upstreamUser))).at(-1));
  await profile.ctx.follow();
  await profile.ctx.importBlacklist();
  assert.equal(JSON.parse(profile.calls[0].options.body).host, upstreamUser);
  assert.equal(JSON.parse(profile.calls[1].options.body).from, upstreamUser);
  const panel = browser(scripts(await page('/panel', upstreamUser)).at(-1));
  panel.ctx.monthPoster();
  assert.ok(panel.canvasText.includes('@' + upstreamUser + ' · ' + new Date().toISOString().slice(0, 7)));
});

test('verification output creates text rows for HTML-bearing usernames', async () => {
  const b = browser(scripts(await page('/verify')).at(-1));
  const username = '<img/src=x/onerror=alert(1)>';
  b.ctx.document.getElementById('seed').value = 'test-seed';
  b.ctx.document.getElementById('list').value = '2 ' + username;
  await b.ctx.verify();
  const rows = b.elements.get('out').children;
  assert.equal(rows.length, 2);
  assert.equal(rows[1].textContent, '1. #2 @' + username);
  assert.equal(rows[1].children.length, 0);
});

test('big-screen winner reveal uses text nodes after the animation completes', async () => {
  const rendered = scripts(await page('/screen/xsstest'));
  assert.equal(rendered.length, 1);
  const b = browser(rendered[0]);
  b.ctx.play();
  for (let i = 0; i < 41; i++) b.timers[0]();
  const rows = b.elements.get('roll').children;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].textContent, '🎉 @' + attack);
  assert.equal(rows[0].children.length, 0);
  assert.equal(b.ctx.pwned, undefined);
});

test.after(() => db.close());
