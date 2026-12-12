// 許諾抽奖 · 服务器版
// Node.js >= 22，零依赖（node:http + node:sqlite），node server.js 直接部署。
// 配置全部走环境变量，见同目录 README.md。
import { createServer } from "node:http";
import { DatabaseSync } from "node:sqlite";
import { createHash, createHmac, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const SITE = process.env.SITE || `http://localhost:${PORT}`;
const FORUM = (process.env.FORUM || "https://forum.example.com").replace(/\/$/, "");
const ISSUER = (process.env.ISSUER || "https://connect.example.com").replace(/\/$/, "");
const CLIENT_ID = process.env.CLIENT_ID || "YOUR_CLIENT_ID";
const CLIENT_SECRET = process.env.CLIENT_SECRET || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
if (!SESSION_SECRET || SESSION_SECRET.length < 16) {
  console.error("请设置环境变量 SESSION_SECRET（至少 16 位随机字符串，丢失后已存奖品无法解密）");
  process.exit(1);
}

// ---------- 数据库（SQLite 事务保证一致性） ----------
const db = new DatabaseSync(process.env.DB_PATH || "lottery.db");
db.exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
db.exec(`
CREATE TABLE IF NOT EXISTS draws (
  id TEXT PRIMARY KEY, topic_id INTEGER UNIQUE, topic_title TEXT, host TEXT,
  status TEXT DEFAULT 'completed', seed TEXT, seed_commitment TEXT,
  drand_round INTEGER, drand_randomness TEXT, drand_ok INTEGER,
  participants_hash TEXT, rules_hash TEXT, algorithm_version INTEGER DEFAULT 1,
  participant_count INTEGER, count INTEGER, prize_desc TEXT,
  participants TEXT, winners TEXT, backups TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS auto_draws (
  topic_id INTEGER PRIMARY KEY, host TEXT, config TEXT, seed TEXT,
  seed_commitment TEXT, current INTEGER DEFAULT 0, created_at TEXT
);
CREATE TABLE IF NOT EXISTS prize_pool (
  id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, category TEXT,
  item_enc TEXT, status TEXT DEFAULT 'available', draw_id TEXT
);
CREATE TABLE IF NOT EXISTS settings (username TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, text TEXT, link TEXT,
  is_read INTEGER DEFAULT 0, created_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, action TEXT, target TEXT, created_at TEXT
);
`);
const audit = (actor, action, target) =>
  db.prepare("INSERT INTO audit_log(actor,action,target,created_at) VALUES(?,?,?,?)")
    .run(actor, action, target, new Date().toISOString());

// ---------- 工具 ----------
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const newSeed = () => randomBytes(32).toString("hex");
const newId = () => randomBytes(6).toString("base64url").toLowerCase();
function encrypt(plain) {
  const key = createHash("sha256").update(SESSION_SECRET).digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return [iv.toString("base64"), cipher.getAuthTag().toString("base64"), enc.toString("base64")].join(".");
}
function decrypt(blob) {
  const [iv, tag, enc] = blob.split(".").map((x) => Buffer.from(x, "base64"));
  const key = createHash("sha256").update(SESSION_SECRET).digest();
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
}
// 与 Cloudflare 版共用的抽奖核心算法：SHA-256 展开随机流 + Fisher-Yates（拒绝采样）
function seededShuffle(list, seed) {
  // 与 Cloudflare 版完全一致：SHA-256(seed:counter) 字节流读 32 位大端整数，
  // 32 位拒绝采样，Fisher-Yates 从尾到头。同名单同种子两版结果一致。
  const a = [...list];
  let counter = 0, buf = Buffer.alloc(0), pos = 0;
  const nextU32 = () => {
    if (pos + 4 > buf.length) { buf = createHash("sha256").update(`${seed}:${counter++}`).digest(); pos = 0; }
    const v = buf.readUInt32BE(pos); pos += 4; return v;
  };
  const randBelow = (n) => {
    const limit = Math.floor(4294967296 / n) * n;
    let v; do { v = nextU32(); } while (v >= limit);
    return v % n;
  };
  for (let i = a.length - 1; i > 0; i--) {
    const j = randBelow(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
async function fetchDrand() {
  try {
    const r = await fetch("https://api.drand.sh/public/latest", { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return null;
    const d = await r.json();
    return d.round && d.randomness ? d : null;
  } catch { return null; }
}

// ---------- 登录（OIDC，严格校验 kid/alg/iat） ----------
function signSession(username) {
  const payload = Buffer.from(JSON.stringify({ u: username, exp: Date.now() + 30 * 86400000 })).toString("base64url");
  const sig = createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}
function getSession(req) {
  const cookie = (req.headers.cookie || "").match(/session=([^;]+)/)?.[1];
  if (!cookie) return null;
  const [payload, sig] = cookie.split(".");
  if (!payload || createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url") !== sig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    return data.exp > Date.now() ? { username: data.u } : null;
  } catch { return null; }
}
async function verifyIdToken(idToken, nonce) {
  const [h, p, s] = idToken.split(".");
  const header = JSON.parse(Buffer.from(h, "base64url").toString());
  const payload = JSON.parse(Buffer.from(p, "base64url").toString());
  if (header.alg !== "RS256") throw new Error("alg 不受支持");
  const jwks = await (await fetch(`${ISSUER}/certs`)).json();
  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("找不到匹配 kid 的公钥");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key,
    Buffer.from(s, "base64url"), Buffer.from(`${h}.${p}`));
  if (!ok) throw new Error("签名无效");
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (payload.iss !== ISSUER || !auds.includes(CLIENT_ID)) throw new Error("iss/aud 不匹配");
  if (payload.exp < Date.now() / 1000) throw new Error("token 过期");
  if (payload.iat > Date.now() / 1000 + 300) throw new Error("iat 异常");
  if (nonce && payload.nonce !== nonce) throw new Error("nonce 不匹配");
  return payload;
}

// ---------- 论坛参与名单 ----------
async function fetchTopic(topicId) {
  const r = await fetch(`${FORUM}/t/${topicId}.json`);
  if (!r.ok) throw new Error("帖子不存在或无法访问");
  return r.json();
}
async function buildParticipants(topic, opts) {
  const op = topic.details?.created_by?.username || topic.post_stream.posts[0]?.username;
  const posts = [];
  const stream = topic.post_stream.stream || [];
  for (let i = 0; i < stream.length; i += 20) {
    const ids = stream.slice(i, i + 20).map((id) => `post_ids[]=${id}`).join("&");
    const r = await fetch(`${FORUM}/t/${topic.id}/posts.json?${ids}`, { signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw new Error("参与名单获取不完整，已中止开奖，请稍后重试");
    posts.push(...(await r.json()).post_stream.posts);
  }
  const keywords = (opts.keyword || "").split(/\s+/).filter(Boolean);
  const exclude = new Set((opts.exclude || "").split(/[\s,，]+/).filter(Boolean).map((x) => x.toLowerCase()));
  const seen = new Map();
  for (const post of posts.sort((a, b) => a.post_number - b.post_number)) {
    if (post.post_type !== 1 || post.deleted_at) continue;
    const user = post.username.toLowerCase();
    if (seen.has(user) || exclude.has(user)) continue;
    if (!opts.include_op && user === String(op).toLowerCase()) continue;
    const text = (post.cooked || "").replace(/<[^>]+>/g, " ");
    if (keywords.length && !keywords.some((k) => text.includes(k))) continue;
    seen.set(user, { floor: post.post_number, username: post.username, excerpt: text.trim().slice(0, 80) });
  }
  return { op, participants: [...seen.values()] };
}

// ---------- 开奖（事务：查重复 + 扣库存 + 写记录一次完成） ----------
async function createDraw({ topic, op, host, participants, count, opts, seed, seedCommitment }) {
  const useSeed = seed || newSeed();
  const drand = await fetchDrand();
  const effectiveSeed = drand ? sha256(`${useSeed}:${drand.randomness}`) : useSeed;
  const shuffled = seededShuffle(participants, effectiveSeed);
  const winners = shuffled.slice(0, count);
  const backups = shuffled.slice(count, count + (opts.backup_count || 0));
  const id = newId();
  const record = {
    id, topic_id: topic.id, topic_title: topic.title, host,
    seed: useSeed, seed_commitment: seedCommitment || sha256(useSeed),
    drand_round: drand?.round || null, drand_randomness: drand?.randomness || null,
    drand_ok: drand ? 1 : 0,
    participants_hash: sha256(participants.map((x) => `${x.floor}@${x.username}`).join(",")),
    rules_hash: sha256(JSON.stringify({ keyword: opts.keyword || "", count })),
    participant_count: participants.length, count, prize_desc: opts.prize_desc || "",
    participants: JSON.stringify(participants),
    winners: JSON.stringify(winners.map((w) => ({ ...w, claimed: false }))),
    backups: JSON.stringify(backups), created_at: new Date().toISOString(),
  };
  db.exec("BEGIN IMMEDIATE");
  try {
    const exists = db.prepare("SELECT id FROM draws WHERE topic_id=?").get(topic.id);
    if (exists) throw new Error("这个帖子已经开过奖了");
    if (opts.use_pool) {
      const items = db.prepare(
        "SELECT id,item_enc FROM prize_pool WHERE host=? AND category=? AND status='available' ORDER BY id LIMIT ?"
      ).all(host, opts.pool_category || "默认库存", count);
      if (items.length < count) throw new Error("奖品池库存不足");
      const prizes = items.map((it) => decrypt(it.item_enc));
      winners.forEach((w, i) => { w.prize_enc = encrypt(prizes[i]); });
      record.winners = JSON.stringify(winners.map((w) => ({ ...w, claimed: false })));
      for (const it of items) db.prepare("UPDATE prize_pool SET status='issued',draw_id=? WHERE id=?").run(id, it.id);
    }
    db.prepare(`INSERT INTO draws(id,topic_id,topic_title,host,seed,seed_commitment,drand_round,drand_randomness,drand_ok,participants_hash,rules_hash,participant_count,count,prize_desc,participants,winners,backups,created_at)
      VALUES(@id,@topic_id,@topic_title,@host,@seed,@seed_commitment,@drand_round,@drand_randomness,@drand_ok,@participants_hash,@rules_hash,@participant_count,@count,@prize_desc,@participants,@winners,@backups,@created_at)`).run(record);
    audit(host, "draw", id);
    for (const w of winners) notify(w.username, `🎉 你在「${topic.title}」中奖了`, `/r/${id}`);
    db.exec("COMMIT");
  } catch (e) { db.exec("ROLLBACK"); throw e; }
  return record;
}
function notify(username, text, link) {
  db.prepare("INSERT INTO notifications(username,text,link,created_at) VALUES(?,?,?,?)")
    .run(username.toLowerCase(), text, link, new Date().toISOString());
}

// ---------- 页面 ----------
const page = (title, body) => `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · 許諾抽奖</title>
<style>body{background:#0a0a0a;color:#eee;font-family:system-ui,sans-serif;max-width:860px;margin:0 auto;padding:24px}
a{color:#c9a86a}.card{background:#141414;border:1px solid #2a2a2a;border-radius:16px;padding:20px;margin:16px 0}
.btn{background:#c9a86a;color:#000;border:0;border-radius:999px;padding:12px 26px;font-weight:700;cursor:pointer}
input,textarea,select{width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px;margin:6px 0 14px}
.muted{color:#999}.gold{color:#c9a86a}</style></head><body>${body}</body></html>`;
const json = (res, data, status = 200) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
};
const readBody = (req) => new Promise((resolve, reject) => {
  let data = "", size = 0;
  req.on("data", (c) => { size += c.length; if (size > 1024 * 1024) { reject(new Error("请求体过大")); req.destroy(); } else data += c; });
  req.on("end", () => { try { resolve(JSON.parse(data || "{}")); } catch { reject(new Error("请求格式不对")); } });
  req.on("error", reject);
});

// ---------- 路由 ----------
const rateMap = new Map();
const server = createServer(async (req, res) => {
  const ip = req.socket.remoteAddress || "?";
  const now = Date.now();
  const hits = (rateMap.get(ip) || []).filter((t) => now - t < 60000);
  if (hits.length >= 120) { res.writeHead(429); return res.end("请求太频繁"); }
  hits.push(now); rateMap.set(ip, hits);
  const url = new URL(req.url, SITE);
  const path = url.pathname;
  try {
    if (path === "/health") return json(res, { ok: true });
    if (path === "/login") {
      const nonce = randomBytes(16).toString("hex");
      const state = randomBytes(16).toString("hex");
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      res.writeHead(302, {
        "Set-Cookie": `oauth=${nonce}.${state}.${verifier}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`,
        Location: `${ISSUER}/oauth/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(SITE + "/oauth/callback")}&scope=openid%20profile&nonce=${nonce}&state=${state}&code_challenge=${challenge}&code_challenge_method=S256`,
      });
      return res.end();
    }
    if (path === "/oauth/callback") {
      const [nonce, state, verifier] = (req.headers.cookie || "").match(/oauth=([^;]+)/)?.[1]?.split(".") || [];
      if (url.searchParams.get("state") !== state) throw new Error("state 不匹配");
      const tokenRes = await fetch(`${ISSUER}/oauth/token`, {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code", code: url.searchParams.get("code"),
          redirect_uri: SITE + "/oauth/callback", client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code_verifier: verifier || "",
        }),
      });
      const tokens = await tokenRes.json();
      const payload = await verifyIdToken(tokens.id_token, nonce);
      const username = payload.preferred_username || payload.name || payload.sub;
      res.writeHead(302, {
        "Set-Cookie": `session=${signSession(username)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`,
        Location: "/",
      });
      return res.end();
    }
    if (path === "/") {
      const session = getSession(req);
      const draws = db.prepare("SELECT id,topic_title,host,created_at FROM draws ORDER BY created_at DESC LIMIT 10").all();
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(page("許諾抽奖", `
        <h1>許諾<span class="gold">抽奖</span> · 服务器版</h1>
        <p class="muted">${session ? `@${esc(session.username)} · <a href="/panel">面板</a>` : `<a href="/login">用论坛账号登录</a>`}</p>
        <div class="card"><b>开奖</b>
          <label>帖子链接或 ID</label><input id="topic" placeholder="https://forum.example.com/t/topic/22">
          <label>中奖人数</label><input id="count" type="number" value="1" min="1">
          <label>关键词（可空）</label><input id="keyword">
          <label>奖品说明</label><input id="prizeDesc">
          <button class="btn" onclick="draw()">立即开奖</button> <span id="msg" class="muted"></span>
        </div>
        <div class="card"><b>最近开奖</b>${draws.map((d) => `<p><a href="/r/${d.id}">${esc(d.topic_title)}</a> <span class="muted">@${esc(d.host)}</span></p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <script>
        async function draw(){
          const topic=document.getElementById('topic').value.trim();
          const id=(topic.match(/\\d+\\/?$/)||[])[0];
          const d=await (await fetch('/api/draw',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
            topic:id,count:parseInt(document.getElementById('count').value)||1,
            keyword:document.getElementById('keyword').value,prize_desc:document.getElementById('prizeDesc').value})})).json();
          document.getElementById('msg').textContent=d.ok?'开奖完成，跳转中…':(d.error||'开奖失败');
          if(d.ok)location.href='/r/'+d.id;
        }
        </script>`));
    }
    if (path === "/api/draw" && req.method === "POST") {
      const session = getSession(req);
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const topic = await fetchTopic(Number(body.topic));
      const { op, participants } = await buildParticipants(topic, body);
      if (String(op).toLowerCase() !== session.username.toLowerCase()) {
        return json(res, { ok: false, error: "只有帖子作者本人能开奖" }, 403);
      }
      if (!participants.length) return json(res, { ok: false, error: "没有有效参与者" }, 400);
      const record = await createDraw({
        topic, op, host: session.username, participants,
        count: Math.max(1, Math.min(100, participants.length, Math.floor(Number(body.count)) || 1)), opts: body,
      });
      return json(res, { ok: true, id: record.id });
    }
    if (path.startsWith("/r/")) {
      const r = db.prepare("SELECT * FROM draws WHERE id=?").get(path.slice(3));
      if (!r) { res.writeHead(404); return res.end("开奖记录不存在"); }
      const winners = JSON.parse(r.winners);
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(page("开奖结果", `
        <h1>🎉 <span class="gold">中奖名单</span></h1>
        <p class="muted">${esc(r.topic_title)} · 参与 ${r.participant_count} 人</p>
        <div class="card">${winners.map((w) => `<p>#${w.floor} @${esc(w.username)}</p>`).join("")}</div>
        <div class="card"><b>公平验证</b>
        <p class="muted">种子：${esc(r.seed)}<br>种子哈希：${esc(r.seed_commitment)}<br>
        ${r.drand_ok ? `drand 信标：第 ${r.drand_round} 轮，${esc(r.drand_randomness)}` : "本次 drand 不可用，纯种子开奖"}<br>
        名单哈希：${esc(r.participants_hash)}<br>规则哈希：${esc(r.rules_hash)}</p></div>`));
    }
    if (path === "/panel") {
      const session = getSession(req);
      if (!session) { res.writeHead(302, { Location: "/login" }); return res.end(); }
      const pool = db.prepare("SELECT category,COUNT(*) n FROM prize_pool WHERE host=? AND status='available' GROUP BY category").all(session.username);
      const notes = db.prepare("SELECT * FROM notifications WHERE username=? ORDER BY id DESC LIMIT 20").all(session.username.toLowerCase());
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(page("面板", `
        <h1>抽奖<span class="gold">面板</span></h1>
        <div class="card"><b>奖品池</b>${pool.map((p) => `<p>${esc(p.category)}：${p.n} 份</p>`).join("") || `<p class="muted">暂无库存</p>`}
        <label>分类</label><input id="cat" value="默认库存">
        <label>奖品（一行一份）</label><textarea id="items" rows="4"></textarea>
        <button class="btn" onclick="addPool()">添加到奖品池</button></div>
        <div class="card"><b>通知</b>${notes.map((n) => `<p>${esc(n.text)}</p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <script>
        async function addPool(){
          await fetch('/api/pool',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
            category:document.getElementById('cat').value,items:document.getElementById('items').value})});
          location.reload();
        }
        </script>`));
    }
    if (path === "/api/pool" && req.method === "POST") {
      const session = getSession(req);
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const items = String(body.items || "").split("\n").map((x) => x.trim()).filter(Boolean).slice(0, 500);
      const insert = db.prepare("INSERT INTO prize_pool(host,category,item_enc) VALUES(?,?,?)");
      db.exec("BEGIN IMMEDIATE");
      try { for (const item of items) insert.run(session.username, body.category || "默认库存", encrypt(item)); db.exec("COMMIT"); }
      catch (e) { db.exec("ROLLBACK"); throw e; }
      audit(session.username, "pool_add", String(items.length));
      return json(res, { ok: true, added: items.length });
    }
    res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
    res.end(page("404", "<h1>页面不存在</h1>"));
  } catch (e) {
    console.error(e);
    if (path.startsWith("/api/")) return json(res, { ok: false, error: e.message }, 500);
    res.writeHead(500, { "Content-Type": "text/html; charset=utf-8" });
    res.end(page("出错了", `<h1>出错了</h1><p class="muted">${esc(e.message)}</p>`));
  }
});
server.listen(PORT, () => console.log(`許諾抽奖服务器版已启动：${SITE}（端口 ${PORT}）`));
