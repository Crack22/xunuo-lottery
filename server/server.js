// 許諾抽奖 · 服务器版
// Node.js >= 22，零依赖（node:http + node:sqlite），node server.js 直接部署。
// 功能与 Cloudflare 版核心对齐：自动开奖、自助领奖、替补顺延、分档、
// 参与门槛、权重/幸运数字/尾数/组队/预测玩法、公开名单、公平验证、
// 数据榜、楼主主页、订阅、黑名单、Webhook/TG 通知、奖品池分类+流水。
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
  participants_hash TEXT, rules_hash TEXT, manifest_hash TEXT,
  algorithm_version INTEGER DEFAULT 1,
  participant_count INTEGER, count INTEGER, prize_desc TEXT,
  participants TEXT, winners TEXT, backups TEXT, opts TEXT, tiers TEXT,
  claim_days INTEGER DEFAULT 0, claim_deadline TEXT, backup_mode TEXT,
  winner_history TEXT, predict_hits TEXT, from_pool INTEGER DEFAULT 0,
  pool_category TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS auto_draws (
  topic_id INTEGER PRIMARY KEY, host TEXT, config TEXT, seed TEXT,
  seed_commitment TEXT, current INTEGER DEFAULT 0, created_at TEXT
);
CREATE TABLE IF NOT EXISTS prize_pool (
  id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, category TEXT,
  item_enc TEXT, status TEXT DEFAULT 'available', draw_id TEXT
);
CREATE TABLE IF NOT EXISTS pool_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, action TEXT,
  category TEXT, amount INTEGER, detail TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS settings (username TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS follows (
  follower TEXT, host TEXT, created_at TEXT, PRIMARY KEY(follower, host)
);
CREATE TABLE IF NOT EXISTS user_age (
  username TEXT PRIMARY KEY, created_at TEXT, fetched_at INTEGER
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, text TEXT, link TEXT,
  is_read INTEGER DEFAULT 0, created_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, action TEXT, target TEXT, created_at TEXT
);
`);
// 旧库升级：补新列（已存在则忽略）
for (const col of ["manifest_hash TEXT", "opts TEXT", "tiers TEXT",
  "claim_days INTEGER DEFAULT 0", "claim_deadline TEXT", "backup_mode TEXT",
  "winner_history TEXT", "predict_hits TEXT", "from_pool INTEGER DEFAULT 0",
  "pool_category TEXT"]) {
  try { db.exec(`ALTER TABLE draws ADD COLUMN ${col}`); } catch {}
}
const audit = (actor, action, target) =>
  db.prepare("INSERT INTO audit_log(actor,action,target,created_at) VALUES(?,?,?,?)")
    .run(actor, action, target, new Date().toISOString());
function notify(username, text, link) {
  db.prepare("INSERT INTO notifications(username,text,link,created_at) VALUES(?,?,?,?)")
    .run(String(username).toLowerCase(), text, link, new Date().toISOString());
}
function poolLog(host, action, category, amount, detail) {
  db.prepare("INSERT INTO pool_log(host,action,category,amount,detail,created_at) VALUES(?,?,?,?,?,?)")
    .run(host, action, category || "", amount || 0, detail || "", new Date().toISOString());
}
function getSettings(username) {
  const row = db.prepare("SELECT data FROM settings WHERE username=?").get(String(username).toLowerCase());
  try { return row ? JSON.parse(row.data) : {}; } catch { return {}; }
}
function putSettings(username, data) {
  db.prepare("INSERT INTO settings(username,data) VALUES(?,?) ON CONFLICT(username) DO UPDATE SET data=excluded.data")
    .run(String(username).toLowerCase(), JSON.stringify(data));
}

// ---------- 工具 ----------
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const newSeed = () => randomBytes(32).toString("hex");
const newId = () => randomBytes(6).toString("base64url").toLowerCase();
const clampInt = (v, lo, hi, dflt = 0) => {
  const n = Math.floor(Number(v));
  return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : dflt;
};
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
// 权重抽奖：权重 = 1 + 回复点赞数。Efraimidis-Spirakis 加权抽样，与 CF 版同算法。
function seededWeightedOrder(list, seed) {
  let counter = 0, buf = Buffer.alloc(0), pos = 0;
  const nextU32 = () => {
    if (pos + 4 > buf.length) { buf = createHash("sha256").update(`${seed}:${counter++}`).digest(); pos = 0; }
    const v = buf.readUInt32BE(pos); pos += 4; return v;
  };
  const keyed = list.map((item) => {
    const u = (nextU32() + 1) / 4294967297;
    const w = 1 + (item.likes || 0);
    return { item, key: Math.round(Math.pow(u, 1 / w) * 1e12) };
  });
  keyed.sort((a, b) => b.key - a.key || a.item.floor - b.item.floor);
  return keyed.map((k) => k.item);
}
async function fetchDrand() {
  try {
    const r = await fetch("https://api.drand.sh/public/latest", { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return null;
    const d = await r.json();
    return d.round && d.randomness ? { round: d.round, randomness: d.randomness } : null;
  } catch { return null; }
}
async function fetchDrandRound(round) {
  try {
    const r = await fetch("https://api.drand.sh/public/" + round, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return null;
    const d = await r.json();
    return d.round && d.randomness ? { round: d.round, randomness: d.randomness } : null;
  } catch { return null; }
}

// ---------- 通知推送（Webhook + TG，token 加密存，失败不影响业务） ----------
async function pushExternal(username, event, text) {
  try {
    const s = getSettings(username);
    if (s.tg_token_enc && s.tg_chat_id) {
      const token = decrypt(s.tg_token_enc);
      fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: s.tg_chat_id, text, disable_web_page_preview: true }),
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});
    }
    if (s.webhook && /^https:\/\//.test(s.webhook)) {
      fetch(s.webhook, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event, text, site: SITE }),
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});
    }
  } catch {}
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
  const r = await fetch(`${FORUM}/t/${topicId}.json`, { signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error("帖子不存在或无法访问");
  return r.json();
}
const stripHtml = (html) => String(html || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
function normalizeOpts(body) {
  return {
    excludeOp: body.excludeOp !== false && body.exclude_op !== false,
    dedupe: true, // 底层规则：所有用户只能参与一次
    keyword: String(body.keyword || "").trim().slice(0, 200),
    exclude: String(Array.isArray(body.exclude) ? body.exclude.join(" ") : body.exclude || "")
      .split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean).slice(0, 200),
    minLen: clampInt(body.min_len, 0, 500),
    maxFloor: clampInt(body.max_floor, 0, 100000),
    minTrust: clampInt(body.min_trust, 0, 4),
    minAccountDays: clampInt(body.min_account_days, 0, 3650),
    strictAge: !!body.strict_age,
    excludeEdited: !!body.exclude_edited,
    weighted: !!body.weighted,
    tailDigit: body.tail_digit === undefined || body.tail_digit === null || body.tail_digit === ""
      ? null : clampInt(body.tail_digit, 0, 9),
    team: !!body.team,
    lucky: !!body.lucky,
    predict: !!body.predict,
  };
}
function normalizeTiers(raw) {
  if (!Array.isArray(raw)) return null;
  const tiers = raw.slice(0, 10).map((t) => ({
    pool_category: String(t.pool_category || "").trim().slice(0, 30),
    name: String(t?.name || "").trim().slice(0, 20),
    count: clampInt(t?.count, 0, 100),
  })).filter((t) => t.name && t.count > 0);
  if (!tiers.length) return null;
  const total = tiers.reduce((s, t) => s + t.count, 0);
  if (total < 1 || total > 100) return null;
  return tiers;
}
const normalizeClaimDays = (v) => { const n = parseInt(v, 10) || 0; return [0, 1, 3, 7, 15, 30].includes(n) ? n : 0; };
// 参与名单：任何一批获取失败都中止，绝不拿残缺名单开奖。
async function fetchAllPosts(topic) {
  const posts = [];
  const stream = topic.post_stream.stream || [];
  for (let i = 0; i < stream.length; i += 20) {
    const ids = stream.slice(i, i + 20).map((id) => `post_ids[]=${id}`).join("&");
    const r = await fetch(`${FORUM}/t/${topic.id}/posts.json?${ids}`, { signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw new Error("参与名单获取不完整，已中止开奖，请稍后重试");
    posts.push(...(await r.json()).post_stream.posts);
  }
  return posts;
}
function buildParticipants(posts, op, opts) {
  const keywords = (opts.keyword || "").split(/\s+/).filter(Boolean);
  const exclude = new Set((opts.exclude || []).map((x) => x.toLowerCase()));
  const byUser = new Map();
  for (const p of [...posts].sort((a, b) => a.post_number - b.post_number)) {
    if (p.post_type !== 1 || p.deleted_at) continue;
    if (!p.username || p.username === "system") continue;
    if (opts.excludeOp !== false && p.username.toLowerCase() === String(op).toLowerCase()) continue;
    if (exclude.has(p.username.toLowerCase())) continue;
    if (opts.maxFloor && p.post_number > opts.maxFloor) continue;
    if (opts.minTrust && (p.trust_level || 0) < opts.minTrust) continue;
    if (opts.excludeEdited && (p.version || 1) > 1) continue;
    const text = stripHtml(p.cooked);
    if (/帖子已被.*删除/.test(text)) continue;
    if (opts.minLen && text.replace(/\s/g, "").length < opts.minLen) continue;
    const k = p.username.toLowerCase();
    if (!byUser.has(k)) byUser.set(k, []);
    byUser.get(k).push({ p, text });
  }
  const list = [];
  for (const entries of byUser.values()) {
    // 每人只算一次：设了关键词就在该用户全部发言里找第一条命中；没设取第一条
    const chosen = keywords.length
      ? entries.find((e) => keywords.some((kw) => e.text.includes(kw)))
      : entries[0];
    if (chosen) list.push({
      floor: chosen.p.post_number,
      username: chosen.p.username,
      avatar: chosen.p.avatar_template ? FORUM + chosen.p.avatar_template.replace("{size}", "64") : "",
      created_at: chosen.p.created_at,
      excerpt: chosen.text.slice(0, 80),
      likes: (chosen.p.actions_summary || []).find((a) => a.id === 2)?.count || 0,
    });
  }
  return list.sort((a, b) => a.floor - b.floor);
}
// 注册天数门槛：查 /u/<name>.json，本地缓存 7 天；查不到保留（strictAge 时排除）
async function filterByAccountAge(participants, minDays, strict) {
  if (!minDays || !participants.length) return participants;
  const cutoff = Date.now() - minDays * 86400000;
  const out = [];
  let fetched = 0;
  for (const p of participants) {
    let created = null;
    const row = db.prepare("SELECT created_at,fetched_at FROM user_age WHERE username=?")
      .get(p.username.toLowerCase());
    if (row && Date.now() - row.fetched_at < 7 * 86400000) created = row.created_at;
    if (!created && fetched < 45) {
      fetched++;
      try {
        const r = await fetch(`${FORUM}/u/${encodeURIComponent(p.username)}.json`,
          { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(8000) });
        if (r.ok) {
          created = (await r.json()).user?.created_at || null;
          if (created) db.prepare("INSERT INTO user_age(username,created_at,fetched_at) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET created_at=excluded.created_at,fetched_at=excluded.fetched_at")
            .run(p.username.toLowerCase(), created, Date.now());
        }
      } catch {}
    }
    if (created && Date.parse(created) > cutoff) continue;
    if (!created && strict) continue;
    out.push(p);
  }
  return out;
}
async function collectParticipants(topic, opts) {
  const op = topic.details?.created_by?.username || topic.post_stream.posts[0]?.username;
  const posts = await fetchAllPosts(topic);
  const list = buildParticipants(posts, op, opts);
  return { op, participants: await filterByAccountAge(list, opts.minAccountDays || 0, !!opts.strictAge) };
}

// ---------- 奖品池 ----------
function poolStock(host) {
  return db.prepare("SELECT category,COUNT(*) n FROM prize_pool WHERE host=? AND status='available' GROUP BY category")
    .all(host);
}
async function warnPoolLow(host) {
  const s = getSettings(host);
  const threshold = clampInt(s.pool_warn, 0, 1000);
  if (!threshold) return;
  for (const row of poolStock(host)) {
    if (row.n <= threshold) {
      const text = `⚠️ 奖品池「${row.category}」只剩 ${row.n} 份，记得补充库存`;
      notify(host, text, "/panel");
      pushExternal(host, "pool_low", text);
    }
  }
}
// 事务内扣库存，返回明文奖品数组；不足抛错回滚
function takeFromPoolTx(host, category, n, drawId) {
  const cat = category || "默认库存";
  const items = db.prepare(
    "SELECT id,item_enc FROM prize_pool WHERE host=? AND category=? AND status='available' ORDER BY id LIMIT ?"
  ).all(host, cat, n);
  if (items.length < n) throw new Error(`奖品池「${cat}」库存不足（需要 ${n} 份，只剩 ${items.length} 份）`);
  for (const it of items) db.prepare("UPDATE prize_pool SET status='issued',draw_id=? WHERE id=?").run(drawId, it.id);
  poolLog(host, "draw", cat, -n, drawId);
  return items.map((it) => decrypt(it.item_enc));
}

// ---------- 开奖核心（与 CF 版同算法同规则） ----------
async function createDraw({ topic, host, participants, count, opts, tiers, seed, seedCommitment,
  claimDays = 0, prizeDesc = "", backupCount = 0, backupMode = "auto",
  manualPrizes = [], usePool = false, poolCategory = "" }) {
  const useSeed = seed || newSeed();
  let drand = null;
  if (opts.drand_target_round) {
    drand = await fetchDrandRound(opts.drand_target_round);
    if (!drand) throw new Error("drand 目标轮次随机数尚未产生或获取失败，暂停开奖稍后自动重试");
  } else {
    drand = await fetchDrand();
  }
  const effectiveSeed = drand ? sha256(`${useSeed}:${drand.randomness}`) : useSeed;
  const participantsHash = sha256(participants.map((x) => `${x.floor}@${x.username}:${x.likes || 0}`).join(","));
  const rulesHash = sha256(JSON.stringify(
    Object.keys(opts).sort().reduce((o, k) => { if (k !== "drand_target_round") o[k] = opts[k]; return o; }, { count })));
  let shuffled = opts.weighted
    ? seededWeightedOrder(participants, effectiveSeed)
    : seededShuffle(participants, effectiveSeed);
  if (opts.lucky) {
    const target = parseInt(sha256(effectiveSeed).slice(0, 4), 16) % 101;
    const numOf = (x) => { const m = String(x.excerpt || "").match(/\d{1,3}/); return m ? parseInt(m[0], 10) : 999; };
    shuffled = [...participants].sort((a, b) =>
      Math.abs(numOf(a) - target) - Math.abs(numOf(b) - target) || a.floor - b.floor);
  }
  if (opts.tailDigit !== null && opts.tailDigit !== undefined) {
    const byFloor = [...participants].sort((a, b) => a.floor - b.floor);
    shuffled = [...byFloor.filter((x) => x.floor % 10 === opts.tailDigit),
                ...byFloor.filter((x) => x.floor % 10 !== opts.tailDigit)];
  }
  const backupsWanted = clampInt(backupCount, 0, 10);
  let winners; const backups = [];
  if (tiers && tiers.length) {
    winners = []; let idx = 0;
    for (const t of tiers) {
      const group = shuffled.slice(idx, idx + t.count).sort((a, b) => a.floor - b.floor);
      for (const w of group) winners.push({ ...w, tier: t.name });
      idx += t.count;
      for (const b of shuffled.slice(idx, idx + backupsWanted))
        backups.push({ floor: b.floor, username: b.username, avatar: b.avatar, tier: t.name, status: "waiting" });
      idx += backupsWanted;
    }
  } else {
    winners = shuffled.slice(0, count).sort((a, b) => a.floor - b.floor);
    for (const b of shuffled.slice(count, count + backupsWanted))
      backups.push({ floor: b.floor, username: b.username, avatar: b.avatar, tier: null, status: "waiting" });
  }
  if (opts.team && winners.length) {
    const byFloor = [...participants].sort((a, b) => a.floor - b.floor);
    const taken = new Set(winners.map((w) => w.username.toLowerCase()));
    const expanded = [];
    for (const w of winners) {
      expanded.push(w);
      const mate = byFloor.find((x) => x.floor > w.floor && !taken.has(x.username.toLowerCase()));
      if (mate) { taken.add(mate.username.toLowerCase()); expanded.push({ ...mate, tier: w.tier || null, team_mate_of: w.username }); }
    }
    winners = expanded.sort((a, b) => a.floor - b.floor);
  }
  const predictHits = opts.predict && winners.length
    ? participants.filter((x) => {
        const m = String(x.excerpt || "").match(/猜\s*(\d)/);
        return m && parseInt(m[1], 10) === winners[0].floor % 10
          && !winners.some((w) => w.username.toLowerCase() === x.username.toLowerCase());
      }).map((x) => ({ floor: x.floor, username: x.username }))
    : [];
  const id = newId();
  const deadline = claimDays > 0 ? new Date(Date.now() + claimDays * 86400000).toISOString() : null;
  const record = {
    id, topic_id: topic.id, topic_title: topic.title, host,
    seed: useSeed, seed_commitment: seedCommitment || sha256(useSeed),
    drand_round: drand?.round || null, drand_randomness: drand?.randomness || null,
    drand_ok: drand ? 1 : 0,
    participants_hash: participantsHash, rules_hash: rulesHash,
    manifest_hash: sha256(JSON.stringify({ v: 1, participants_hash: participantsHash,
      rules_hash: rulesHash, seed_commitment: seedCommitment || null, drand_round: drand?.round || null })),
    participant_count: participants.length, count: winners.length, prize_desc: prizeDesc || "",
    participants: JSON.stringify(participants),
    opts: JSON.stringify(opts), tiers: tiers ? JSON.stringify(tiers) : null,
    claim_days: claimDays, claim_deadline: deadline,
    backup_mode: backups.length ? (backupMode === "manual" ? "manual" : "auto") : null,
    winner_history: "[]", predict_hits: JSON.stringify(predictHits),
    from_pool: usePool || (tiers || []).some((t) => t.pool_category) ? 1 : 0,
    pool_category: poolCategory || null,
    created_at: new Date().toISOString(),
  };
  // 事务：查重复 + 扣库存/分配奖品 + 写记录 + 审计 + 通知，一次完成
  db.exec("BEGIN IMMEDIATE");
  try {
    const exists = db.prepare("SELECT id FROM draws WHERE topic_id=?").get(topic.id);
    if (exists) throw new Error("这个帖子已经开过奖了");
    // 分配奖品：分档各扣各分类；非分档奖品池或手动填写
    if (tiers && tiers.length) {
      for (const t of tiers) {
        if (!t.pool_category) continue;
        const group = winners.filter((w) => w.tier === t.name);
        const prizes = takeFromPoolTx(host, t.pool_category, group.length, id);
        group.forEach((w, i) => { w.prize_enc = encrypt(prizes[i]); w.from_pool = true; w.pool_category = t.pool_category; });
      }
    } else if (usePool) {
      const prizes = takeFromPoolTx(host, poolCategory, winners.length, id);
      winners.forEach((w, i) => { w.prize_enc = encrypt(prizes[i]); w.from_pool = true; w.pool_category = poolCategory || "默认库存"; });
    }
    const manual = (manualPrizes || []).map((x) => String(x).trim()).filter(Boolean);
    let mi = 0;
    for (const w of winners) {
      if (!w.prize_enc && mi < manual.length) w.prize_enc = encrypt(manual[mi++]);
      w.claimed = false; w.claimed_at = null; w.deadline = deadline;
    }
    record.winners = JSON.stringify(winners);
    record.backups = JSON.stringify(backups);
    db.prepare(`INSERT INTO draws(id,topic_id,topic_title,host,seed,seed_commitment,drand_round,drand_randomness,drand_ok,participants_hash,rules_hash,manifest_hash,participant_count,count,prize_desc,participants,winners,backups,opts,tiers,claim_days,claim_deadline,backup_mode,winner_history,predict_hits,from_pool,pool_category,created_at)
      VALUES(@id,@topic_id,@topic_title,@host,@seed,@seed_commitment,@drand_round,@drand_randomness,@drand_ok,@participants_hash,@rules_hash,@manifest_hash,@participant_count,@count,@prize_desc,@participants,@winners,@backups,@opts,@tiers,@claim_days,@claim_deadline,@backup_mode,@winner_history,@predict_hits,@from_pool,@pool_category,@created_at)`).run(record);
    audit(host, "draw", id);
    for (const w of winners) notify(w.username, `🎉 你在「${topic.title}」中奖了，去领取奖品`, `/r/${id}`);
    db.exec("COMMIT");
  } catch (e) { db.exec("ROLLBACK"); throw e; }
  if (record.from_pool) warnPoolLow(host).catch(() => {});
  return { ...record, winners: JSON.parse(record.winners), backups };
}
function getDraw(id) {
  const r = db.prepare("SELECT * FROM draws WHERE id=?").get(id);
  if (!r) return null;
  r.winners = JSON.parse(r.winners || "[]");
  r.backups = JSON.parse(r.backups || "[]");
  r.participants = JSON.parse(r.participants || "[]");
  r.opts = JSON.parse(r.opts || "{}");
  r.tiers = r.tiers ? JSON.parse(r.tiers) : null;
  r.winner_history = JSON.parse(r.winner_history || "[]");
  r.predict_hits = JSON.parse(r.predict_hits || "[]");
  return r;
}
function saveDrawState(r) {
  db.prepare("UPDATE draws SET winners=?,backups=?,winner_history=? WHERE id=?")
    .run(JSON.stringify(r.winners), JSON.stringify(r.backups), JSON.stringify(r.winner_history), r.id);
}
// 替补顺延（事务内调用）：同档第一位等待替补顶上，奖品转移，期限重新计时
function promoteBackupTx(r, removed, reason) {
  const idx = r.backups.findIndex((b) => b.status === "waiting" && (b.tier || null) === (removed.tier || null));
  r.winner_history.push({ username: removed.username, floor: removed.floor, tier: removed.tier || null,
    reason, at: new Date().toISOString() });
  if (idx < 0) return null;
  const backup = r.backups[idx];
  backup.status = "promoted";
  const deadline = r.claim_days > 0 ? new Date(Date.now() + r.claim_days * 86400000).toISOString() : null;
  const winner = { floor: backup.floor, username: backup.username, avatar: backup.avatar,
    tier: backup.tier || null, excerpt: "", likes: 0,
    prize_enc: removed.prize_enc || null, from_pool: removed.from_pool, pool_category: removed.pool_category,
    claimed: false, claimed_at: null, deadline, promoted_from_backup: true };
  r.winners.push(winner);
  r.winners.sort((a, b) => a.floor - b.floor);
  notify(winner.username, `🎉 替补顺延：你在「${r.topic_title}」中奖了，去领取奖品`, `/r/${r.id}`);
  return winner;
}
function removeWinner(drawId, username, reason, actor) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const r = getDraw(drawId);
    if (!r) throw new Error("开奖记录不存在");
    const wi = r.winners.findIndex((w) => w.username.toLowerCase() === String(username).toLowerCase());
    if (wi < 0) throw new Error("该用户不是当前中奖人");
    const removed = r.winners[wi];
    if (removed.claimed) throw new Error("已领取奖品，不能作废/放弃");
    r.winners.splice(wi, 1);
    const promoted = promoteBackupTx(r, removed, reason);
    saveDrawState(r);
    audit(actor, "void_winner", `${drawId}:${username}`);
    db.exec("COMMIT");
    pushExternal(r.host, "replaced",
      `🔁 「${r.topic_title}」中奖人 @${removed.username} ${reason}${promoted ? `，替补 @${promoted.username} 已顺延` : "，无替补"}`);
    return { record: r, removed, promoted };
  } catch (e) { db.exec("ROLLBACK"); throw e; }
}

// ---------- 自动开奖 ----------
async function setupAuto(host, body) {
  const topicId = clampInt(body.topic, 1, 100000000);
  if (!topicId) throw new Error("帖子链接或 ID 不对");
  const topic = await fetchTopic(topicId);
  const op = topic.details?.created_by?.username || topic.post_stream.posts[0]?.username;
  if (String(op).toLowerCase() !== host.toLowerCase()) throw new Error("只有帖子作者本人能设置自动开奖");
  if (db.prepare("SELECT id FROM draws WHERE topic_id=?").get(topicId)) throw new Error("这个帖子已经开过奖了");
  const mode = ["count", "time", "either"].includes(body.mode) ? body.mode : "count";
  const threshold = clampInt(body.threshold, 1, 100000);
  const deadline = body.deadline ? new Date(body.deadline).toISOString() : null;
  if ((mode === "count" || mode === "either") && !threshold) throw new Error("满人数模式要填人数门槛");
  if ((mode === "time" || mode === "either") && !deadline) throw new Error("定时模式要填开奖时间");
  const opts = normalizeOpts(body);
  const settings = getSettings(host);
  if (Array.isArray(settings.blacklist)) opts.exclude = [...new Set([...opts.exclude, ...settings.blacklist])];
  // drand 未来轮次承诺：设置时锁定 latest+100，开奖时只取该轮，取不到暂停重试
  const latest = await fetchDrand();
  if (latest) opts.drand_target_round = latest.round + 100;
  const seed = newSeed();
  const config = {
    topic_title: topic.title, mode, threshold, deadline, opts,
    count: clampInt(body.count, 1, 100, 1), tiers: normalizeTiers(body.tiers),
    claim_days: normalizeClaimDays(body.claim_days),
    prize_desc: String(body.prize_desc || "").trim().slice(0, 100),
    backup_count: clampInt(body.backup_count, 0, 10),
    backup_mode: body.backup_mode === "manual" ? "manual" : "auto",
    manual_prizes: (Array.isArray(body.prizes) ? body.prizes : []).map((x) => String(x).slice(0, 500)).slice(0, 100),
    use_pool: !!body.use_pool, pool_category: String(body.pool_category || "").trim().slice(0, 30),
  };
  db.prepare(`INSERT INTO auto_draws(topic_id,host,config,seed,seed_commitment,current,created_at)
    VALUES(?,?,?,?,?,0,?) ON CONFLICT(topic_id) DO UPDATE SET config=excluded.config,seed=excluded.seed,seed_commitment=excluded.seed_commitment`)
    .run(topicId, host, JSON.stringify(config), seed, sha256(seed), new Date().toISOString());
  audit(host, "auto_setup", String(topicId));
  // 通知订阅者
  for (const f of db.prepare("SELECT follower FROM follows WHERE host=?").all(host.toLowerCase()))
    notify(f.follower, `🔔 你订阅的 @${host} 开了新抽奖「${topic.title}」`, `/join/${topicId}`);
  return { topic_id: topicId, seed_commitment: sha256(seed), drand_target_round: opts.drand_target_round || null };
}
let autoRunning = false;
async function checkAutoDraws() {
  if (autoRunning) return;
  autoRunning = true;
  try {
    // 过期未领自动顺延（backup_mode=auto）
    const drawn = db.prepare("SELECT id FROM draws WHERE claim_days>0 AND backup_mode='auto'").all();
    for (const { id } of drawn) {
      const r = getDraw(id);
      for (const w of [...r.winners]) {
        if (!w.claimed && w.deadline && Date.parse(w.deadline) < Date.now()
          && r.backups.some((b) => b.status === "waiting" && (b.tier || null) === (w.tier || null))) {
          try { removeWinner(id, w.username, "过期未领取", "system"); } catch {}
        }
      }
    }
    // 自动开奖检查
    for (const row of db.prepare("SELECT * FROM auto_draws").all()) {
      try {
        const cfg = JSON.parse(row.config);
        const topic = await fetchTopic(row.topic_id);
        const { participants } = await collectParticipants(topic, cfg.opts);
        db.prepare("UPDATE auto_draws SET current=? WHERE topic_id=?").run(participants.length, row.topic_id);
        const countHit = (cfg.mode === "count" || cfg.mode === "either") && participants.length >= cfg.threshold;
        const timeHit = (cfg.mode === "time" || cfg.mode === "either") && cfg.deadline && Date.now() >= Date.parse(cfg.deadline);
        if (!countHit && !timeHit) continue;
        if (!participants.length) {
          db.prepare("DELETE FROM auto_draws WHERE topic_id=?").run(row.topic_id);
          notify(row.host, `⏰ 自动开奖「${cfg.topic_title}」到期但没有有效参与者，已取消`, "/panel");
          continue;
        }
        // 满人数取最先满的 N 人为池；定时用全部
        const pool = countHit && !timeHit ? participants.slice(0, cfg.threshold) : participants;
        const count = Math.max(1, Math.min(cfg.count, pool.length));
        const record = await createDraw({
          topic, host: row.host, participants: pool, count, opts: cfg.opts, tiers: cfg.tiers,
          seed: row.seed, seedCommitment: row.seed_commitment, claimDays: cfg.claim_days,
          prizeDesc: cfg.prize_desc, backupCount: cfg.backup_count, backupMode: cfg.backup_mode,
          manualPrizes: cfg.manual_prizes, usePool: cfg.use_pool, poolCategory: cfg.pool_category,
        });
        db.prepare("DELETE FROM auto_draws WHERE topic_id=?").run(row.topic_id);
        audit(row.host, "auto_drawn", record.id);
        const text = `🎉 自动开奖完成「${cfg.topic_title}」：${record.winners.map((w) => "@" + w.username).join(" ")}`;
        notify(row.host, text, `/r/${record.id}`);
        pushExternal(row.host, "auto_drawn", text);
      } catch (e) {
        // drand 目标轮次未到/名单获取失败：保留任务，下一分钟重试
        console.error("auto check", row.topic_id, e.message);
      }
    }
  } finally { autoRunning = false; }
}
setInterval(() => checkAutoDraws().catch((e) => console.error(e)), 60000);

// ---------- 页面 ----------
const nav = (session) => `<p class="muted"><a href="/">我要开奖</a> · <a href="/panel">面板</a> · <a href="/join">可参与的抽奖</a> · <a href="/list">公开抽奖名单</a> · <a href="/stats">数据榜</a> · <a href="/me">我的抽奖</a> · <a href="/notifications">通知</a> · <a href="/verify">公平验证</a>${session ? ` · @${esc(session.username)} <a href="/logout">退出</a>` : ` · <a href="/login">用论坛账号登录</a>`}</p>`;
const page = (title, body, session = null) => `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · 許諾抽奖</title>
<style>body{background:#0a0a0a;color:#eee;font-family:system-ui,sans-serif;max-width:860px;margin:0 auto;padding:24px}
a{color:#c9a86a}.card{background:#141414;border:1px solid #2a2a2a;border-radius:16px;padding:20px;margin:16px 0}
.btn{background:#c9a86a;color:#000;border:0;border-radius:999px;padding:12px 26px;font-weight:700;cursor:pointer}
.btn2{background:#1c1c1c;color:#c9a86a;border:1px solid #c9a86a;border-radius:999px;padding:8px 18px;cursor:pointer}
input,textarea,select{width:100%;box-sizing:border-box;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px;margin:6px 0 14px}
input[type=checkbox]{width:auto}.muted{color:#999}.gold{color:#c9a86a}.row{display:flex;gap:12px;flex-wrap:wrap}.row>div{flex:1;min-width:140px}
img.av{width:28px;height:28px;border-radius:50%;vertical-align:middle}</style></head><body>${nav(session)}${body}</body></html>`;
const json = (res, data, status = 200) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
};
const html = (res, body, status = 200) => {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
  res.end(body);
};
const readBody = (req) => new Promise((resolve, reject) => {
  let data = "", size = 0;
  req.on("data", (c) => { size += c.length; if (size > 1024 * 1024) { reject(new Error("请求体过大")); req.destroy(); } else data += c; });
  req.on("end", () => { try { resolve(JSON.parse(data || "{}")); } catch { reject(new Error("请求格式不对")); } });
  req.on("error", reject);
});
const parseTopicId = (v) => {
  const m = String(v || "").match(/(\d+)\/?(?:\?.*)?$/);
  return m ? clampInt(m[1], 1, 100000000) : 0;
};
function drawFormHtml(session) {
  return `<div class="card"><b>开奖</b>
  <label>帖子链接或 ID</label><input id="topic" placeholder="${FORUM}/t/topic/22">
  <div class="row"><div><label>中奖人数</label><input id="count" type="number" value="1" min="1" max="100"></div>
  <div><label>替补人数（0-10）</label><input id="backup" type="number" value="0" min="0" max="10"></div>
  <div><label>领取期限（天，0=不限）</label><select id="claimDays"><option>0</option><option>1</option><option>3</option><option>7</option><option>15</option><option>30</option></select></div></div>
  <label>关键词（空格分隔，任意命中，可空）</label><input id="keyword">
  <label>排除名单（空格分隔，可空）</label><input id="exclude">
  <label>奖品说明</label><input id="prizeDesc">
  <label>奖品（一行一份，按中奖顺序发，可空）</label><textarea id="prizes" rows="3"></textarea>
  <label><input type="checkbox" id="usePool"> 从奖品池自动发奖</label>
  <label>奖品池分类</label><input id="poolCat" value="默认库存">
  <label>分档（每行：档位名 人数 [奖品池分类]，可空）</label><textarea id="tiers" rows="2" placeholder="一等奖 1&#10;二等奖 2 默认库存"></textarea>
  <div class="row"><div><label>最小字数</label><input id="minLen" type="number" value="0"></div>
  <div><label>信任等级下限</label><input id="minTrust" type="number" value="0" min="0" max="4"></div>
  <div><label>楼层上限</label><input id="maxFloor" type="number" value="0"></div>
  <div><label>注册天数下限</label><input id="minDays" type="number" value="0"></div></div>
  <label><input type="checkbox" id="excludeOp" checked> 排除楼主</label>
  <label><input type="checkbox" id="weighted"> 权重抽奖（1+点赞）</label>
  <label><input type="checkbox" id="lucky"> 幸运数字</label>
  <label><input type="checkbox" id="team"> 组队（中奖带下一楼）</label>
  <label><input type="checkbox" id="predict"> 预测玩法（猜尾数）</label>
  <label>尾数玩法（0-9，可空）</label><input id="tail" type="number" min="0" max="9">
  <p><button class="btn" onclick="draw()">立即开奖</button>
  <button class="btn2" onclick="autoDraw()">设置自动开奖</button> <span id="msg" class="muted"></span></p>
  <div class="row"><div><label>自动模式</label><select id="autoMode"><option value="count">满人数</option><option value="time">定时</option><option value="either">任一满足</option></select></div>
  <div><label>满人数门槛</label><input id="threshold" type="number" value="50"></div>
  <div><label>定时开奖时间</label><input id="deadline" type="datetime-local"></div></div>
  </div>
  <script>
  function payload(){
    const tiers=document.getElementById('tiers').value.split('\\n').map(s=>s.trim()).filter(Boolean).map(s=>{
      const p=s.split(/\\s+/);return{name:p[0],count:parseInt(p[1])||0,pool_category:p[2]||''};});
    return {topic:(document.getElementById('topic').value.match(/\\d+\\/?$/)||[])[0],
      count:parseInt(document.getElementById('count').value)||1,
      backup_count:parseInt(document.getElementById('backup').value)||0,
      claim_days:parseInt(document.getElementById('claimDays').value)||0,
      keyword:document.getElementById('keyword').value,exclude:document.getElementById('exclude').value,
      prize_desc:document.getElementById('prizeDesc').value,
      prizes:document.getElementById('prizes').value.split('\\n').filter(Boolean),
      use_pool:document.getElementById('usePool').checked,pool_category:document.getElementById('poolCat').value,
      tiers:tiers.length?tiers:null,
      min_len:parseInt(document.getElementById('minLen').value)||0,
      min_trust:parseInt(document.getElementById('minTrust').value)||0,
      max_floor:parseInt(document.getElementById('maxFloor').value)||0,
      min_account_days:parseInt(document.getElementById('minDays').value)||0,
      excludeOp:document.getElementById('excludeOp').checked,
      weighted:document.getElementById('weighted').checked,lucky:document.getElementById('lucky').checked,
      team:document.getElementById('team').checked,predict:document.getElementById('predict').checked,
      tail_digit:document.getElementById('tail').value};
  }
  async function post(url,body){return (await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();}
  async function draw(){const d=await post('/api/draw',payload());
    document.getElementById('msg').textContent=d.ok?'开奖完成，跳转中…':(d.error||'开奖失败');
    if(d.ok)location.href='/r/'+d.id;}
  async function autoDraw(){const b=payload();b.mode=document.getElementById('autoMode').value;
    b.threshold=parseInt(document.getElementById('threshold').value)||0;
    const dl=document.getElementById('deadline').value;b.deadline=dl?new Date(dl).toISOString():null;
    const d=await post('/api/auto-draw',b);
    document.getElementById('msg').textContent=d.ok?'自动开奖已设置，种子哈希已公布':'（'+(d.error||'设置失败')+'）';
    if(d.ok)location.href='/join/'+d.topic_id;}
  </script>`;
}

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
  const session = getSession(req);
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
    if (path === "/logout") {
      res.writeHead(302, { "Set-Cookie": "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0", Location: "/" });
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
    // ----- 首页 -----
    if (path === "/") {
      const draws = db.prepare("SELECT id,topic_title,host,prize_desc,created_at FROM draws ORDER BY created_at DESC LIMIT 10").all();
      const autos = db.prepare("SELECT topic_id,host,config,current FROM auto_draws ORDER BY created_at DESC LIMIT 10").all();
      return html(res, page("許諾抽奖", `
        <h1>許諾<span class="gold">抽奖</span> · 服务器版</h1>
        ${session ? drawFormHtml(session) : `<div class="card"><a href="/login">用论坛账号登录</a>后开奖</div>`}
        <div class="card"><b>待自动开奖</b>${autos.map((a) => {
          const c = JSON.parse(a.config);
          return `<p><a href="/join/${a.topic_id}">${esc(c.topic_title)}</a> <span class="muted">@${esc(a.host)} · 已参与 ${a.current}${c.threshold ? "/" + c.threshold : ""}</span></p>`;
        }).join("") || `<p class="muted">暂无</p>`}</div>
        <div class="card"><b>最近开奖</b>${draws.map((d) => `<p><a href="/r/${d.id}">${esc(d.topic_title)}</a> <span class="muted">@${esc(d.host)}${d.prize_desc ? " · " + esc(d.prize_desc) : ""}</span></p>`).join("") || `<p class="muted">暂无</p>`}</div>`, session));
    }
    // ----- 开奖 API -----
    if (path === "/api/draw" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const topicId = parseTopicId(body.topic);
      if (!topicId) return json(res, { ok: false, error: "帖子链接或 ID 不对" }, 400);
      const topic = await fetchTopic(topicId);
      const opts = normalizeOpts(body);
      const settings = getSettings(session.username);
      if (Array.isArray(settings.blacklist)) opts.exclude = [...new Set([...opts.exclude, ...settings.blacklist])];
      const { op, participants } = await collectParticipants(topic, opts);
      if (String(op).toLowerCase() !== session.username.toLowerCase())
        return json(res, { ok: false, error: "只有帖子作者本人能开奖" }, 403);
      if (!participants.length) return json(res, { ok: false, error: "没有有效参与者" }, 400);
      const tiers = normalizeTiers(body.tiers);
      const record = await createDraw({
        topic, host: session.username, participants, opts, tiers,
        count: clampInt(body.count, 1, Math.min(100, participants.length), 1),
        claimDays: normalizeClaimDays(body.claim_days),
        prizeDesc: String(body.prize_desc || "").trim().slice(0, 100),
        backupCount: body.backup_count, backupMode: body.backup_mode,
        manualPrizes: Array.isArray(body.prizes) ? body.prizes : [],
        usePool: !!body.use_pool, poolCategory: String(body.pool_category || "").trim().slice(0, 30),
      });
      return json(res, { ok: true, id: record.id, url: SITE + "/r/" + record.id });
    }
    if (path === "/api/auto-draw" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      body.topic = parseTopicId(body.topic);
      return json(res, { ok: true, ...(await setupAuto(session.username, body)) });
    }
    if (path === "/api/auto-draw/cancel" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const row = db.prepare("SELECT host FROM auto_draws WHERE topic_id=?").get(clampInt(body.topic_id, 1, 100000000));
      if (!row) return json(res, { ok: false, error: "没有这个自动开奖" }, 404);
      if (row.host.toLowerCase() !== session.username.toLowerCase())
        return json(res, { ok: false, error: "只有楼主能取消" }, 403);
      db.prepare("DELETE FROM auto_draws WHERE topic_id=?").run(clampInt(body.topic_id, 1, 100000000));
      audit(session.username, "auto_cancel", String(body.topic_id));
      return json(res, { ok: true });
    }
    // ----- 领奖 / 作废 / 放弃 / 补填奖品 -----
    if (path === "/api/claim" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      db.exec("BEGIN IMMEDIATE");
      try {
        const r = getDraw(String(body.id || ""));
        if (!r) throw new Error("开奖记录不存在");
        const w = r.winners.find((x) => x.username.toLowerCase() === session.username.toLowerCase());
        if (!w) throw new Error("你不是本次中奖人");
        if (!w.prize_enc) throw new Error("楼主还没填奖品");
        if (!w.claimed) {
          w.claimed = true; w.claimed_at = new Date().toISOString();
          saveDrawState(r);
          audit(session.username, "claim", r.id);
          notify(r.host, `🎁 @${session.username} 已领取「${r.topic_title}」的奖品`, `/r/${r.id}`);
        }
        db.exec("COMMIT");
        pushExternal(r.host, "claimed", `🎁 @${session.username} 已领取「${r.topic_title}」的奖品`);
        return json(res, { ok: true, prize: decrypt(w.prize_enc) });
      } catch (e) { db.exec("ROLLBACK"); throw e; }
    }
    if (path === "/api/save-prizes" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      db.exec("BEGIN IMMEDIATE");
      try {
        const r = getDraw(String(body.id || ""));
        if (!r) throw new Error("开奖记录不存在");
        if (r.host.toLowerCase() !== session.username.toLowerCase()) throw new Error("只有楼主能填奖品");
        const manual = (Array.isArray(body.prizes) ? body.prizes : []).map((x) => String(x).trim()).filter(Boolean);
        let mi = 0;
        for (const w of r.winners) if (!w.prize_enc && mi < manual.length) w.prize_enc = encrypt(manual[mi++]);
        saveDrawState(r);
        audit(session.username, "save_prizes", r.id);
        db.exec("COMMIT");
        return json(res, { ok: true, filled: mi });
      } catch (e) { db.exec("ROLLBACK"); throw e; }
    }
    if (path === "/api/void-winner" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const reason = String(body.reason || "").trim().slice(0, 200);
      if (!reason) return json(res, { ok: false, error: "作废必须填原因（会公开）" }, 400);
      const r0 = getDraw(String(body.id || ""));
      if (!r0) return json(res, { ok: false, error: "开奖记录不存在" }, 404);
      if (r0.host.toLowerCase() !== session.username.toLowerCase())
        return json(res, { ok: false, error: "只有楼主能作废中奖人" }, 403);
      const { promoted } = removeWinner(r0.id, body.username, "被楼主作废：" + reason, session.username);
      return json(res, { ok: true, promoted: promoted?.username || null });
    }
    if (path === "/api/give-up" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const { promoted } = removeWinner(String(body.id || ""), session.username, "主动放弃", session.username);
      return json(res, { ok: true, promoted: promoted?.username || null });
    }
    if (path === "/api/promote-backup" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const r0 = getDraw(String(body.id || ""));
      if (!r0) return json(res, { ok: false, error: "开奖记录不存在" }, 404);
      if (r0.host.toLowerCase() !== session.username.toLowerCase())
        return json(res, { ok: false, error: "只有楼主能手动顺延" }, 403);
      const { promoted } = removeWinner(r0.id, body.username, "楼主手动顺延（过期未领）", session.username);
      return json(res, { ok: true, promoted: promoted?.username || null });
    }
    // ----- 结果页 -----
    if (path.startsWith("/r/")) {
      const r = getDraw(path.slice(3));
      if (!r) return html(res, page("404", "<h1>开奖记录不存在</h1>", session), 404);
      const me = session?.username.toLowerCase();
      const myWin = me ? r.winners.find((w) => w.username.toLowerCase() === me) : null;
      const isHost = me && r.host.toLowerCase() === me;
      return html(res, page("开奖结果", `
        <h1>🎉 <span class="gold">中奖名单</span></h1>
        <p class="muted"><a href="${FORUM}/t/topic/${r.topic_id}" target="_blank">${esc(r.topic_title)}</a>
        · 楼主 <a href="/u/${esc(r.host)}">@${esc(r.host)}</a> · 参与 ${r.participant_count} 人
        ${r.prize_desc ? "· 奖品：" + esc(r.prize_desc) : ""}</p>
        <div class="card">${r.winners.map((w) => `<p>${w.avatar ? `<img class="av" src="${esc(w.avatar)}"> ` : ""}#${w.floor} @${esc(w.username)}${w.tier ? ` <span class="gold">${esc(w.tier)}</span>` : ""}${w.team_mate_of ? ` <span class="muted">（@${esc(w.team_mate_of)} 的队友）</span>` : ""}${w.promoted_from_backup ? ` <span class="muted">（替补顺延）</span>` : ""}
          <span class="muted">${w.claimed ? "已领取" : w.prize_enc ? "待领取" : "奖品待填"}${!w.claimed && w.deadline ? " · 截止 " + esc(w.deadline.slice(0, 10)) : ""}</span>
          ${isHost && !w.claimed ? `<button class="btn2" onclick="voidWinner('${esc(w.username)}')">作废</button>` : ""}</p>`).join("")}
        ${r.backups.length ? `<p class="muted">替补顺序：${r.backups.map((b, i) => `${i + 1}. #${b.floor} @${esc(b.username)}${b.tier ? "(" + esc(b.tier) + ")" : ""}${b.status === "promoted" ? "（已顺延）" : ""}`).join(" · ")}</p>` : ""}
        ${r.winner_history.length ? `<p class="muted">变更记录：${r.winner_history.map((h) => `@${esc(h.username)} ${esc(h.reason)}`).join("；")}</p>` : ""}
        ${r.predict_hits.length ? `<p>🔮 预测命中：${r.predict_hits.map((h) => `#${h.floor} @${esc(h.username)}`).join(" ")}</p>` : ""}
        </div>
        ${myWin ? `<div class="card"><b>你的奖品</b><p id="prize" class="muted">${myWin.prize_enc ? "点击领取后显示（领过可再看）" : "楼主还没填奖品"}</p>
          ${myWin.prize_enc ? `<button class="btn" onclick="claim()">领取奖品</button>` : ""}
          ${!myWin.claimed ? `<button class="btn2" onclick="giveUp()">放弃中奖</button>` : ""}</div>` : ""}
        ${isHost ? `<div class="card"><b>楼主补填奖品</b>
          <label>奖品（一行一份，补给还没奖品的中奖人）</label><textarea id="fillPrizes" rows="3"></textarea>
          <button class="btn" onclick="savePrizes()">保存奖品</button> <span id="msg" class="muted"></span></div>` : ""}
        <div class="card"><b>公平验证</b>
        <p>✅ 种子哈希开奖前已公布　${r.drand_ok ? "✅ drand 公共随机信标已混合" : "— 本次 drand 不可用，纯种子开奖"}　✅ 名单/规则哈希已公布</p>
        <p class="muted">种子：<span style="word-break:break-all">${esc(r.seed)}</span><br>
        种子哈希：<span style="word-break:break-all">${esc(r.seed_commitment)}</span><br>
        ${r.drand_ok ? `drand 信标：第 ${r.drand_round} 轮，随机数 <span style="word-break:break-all">${esc(r.drand_randomness)}</span>（实际洗牌种子 = SHA-256(种子 + 信标随机数)）<br>` : ""}
        参与名单哈希：<span style="word-break:break-all">${esc(r.participants_hash)}</span><br>
        开奖规则哈希：<span style="word-break:break-all">${esc(r.rules_hash)}</span><br>
        开奖清单哈希：<span style="word-break:break-all">${esc(r.manifest_hash || "")}</span><br>
        算法：${r.opts.weighted ? "权重抽奖（权重 = 1 + 回复点赞数），种子经 SHA-256 展开做加权抽样" : "种子经 SHA-256 展开为随机流，对参与名单（按楼层排序）做 Fisher-Yates 洗牌"}，取前 ${r.count} 名。
        可到 <a href="/verify">公平验证页</a> 粘贴种子和名单独立重算。</p></div>
        <script>
        async function post(url,body){return (await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();}
        async function claim(){const d=await post('/api/claim',{id:'${r.id}'});
          document.getElementById('prize').textContent=d.ok?d.prize:(d.error||'领取失败');}
        async function giveUp(){if(!confirm('确定放弃中奖？替补将顺延。'))return;
          const d=await post('/api/give-up',{id:'${r.id}'});alert(d.ok?'已放弃':'（'+d.error+'）');location.reload();}
        async function voidWinner(u){const reason=prompt('作废 @'+u+' 的原因（必填，会公开）：');if(!reason)return;
          const d=await post('/api/void-winner',{id:'${r.id}',username:u,reason});
          alert(d.ok?'已作废'+(d.promoted?'，替补 @'+d.promoted+' 已顺延':''):'（'+d.error+'）');location.reload();}
        async function savePrizes(){const d=await post('/api/save-prizes',{id:'${r.id}',
          prizes:document.getElementById('fillPrizes').value.split('\\n').filter(Boolean)});
          document.getElementById('msg').textContent=d.ok?'已补填 '+d.filled+' 份':'（'+d.error+'）';}
        </script>`, session));
    }
    // ----- 公开名单 / 待开奖 -----
    if (path === "/list") {
      const draws = db.prepare("SELECT id,topic_title,host,participant_count,count,prize_desc,created_at FROM draws ORDER BY created_at DESC LIMIT 100").all();
      return html(res, page("公开抽奖名单", `<h1>公开<span class="gold">抽奖名单</span></h1>
        <div class="card">${draws.map((d) => `<p><a href="/r/${d.id}">${esc(d.topic_title)}</a>
          <span class="muted">@${esc(d.host)} · 参与 ${d.participant_count} · 中奖 ${d.count}${d.prize_desc ? " · " + esc(d.prize_desc) : ""} · ${esc((d.created_at || "").slice(0, 10))}</span></p>`).join("") || `<p class="muted">暂无</p>`}</div>`, session));
    }
    if (path === "/join") {
      const autos = db.prepare("SELECT * FROM auto_draws ORDER BY created_at DESC").all();
      return html(res, page("可参与的抽奖", `<h1>可参与的<span class="gold">抽奖</span></h1>
        <div class="card">${autos.map((a) => {
          const c = JSON.parse(a.config);
          return `<p><a href="/join/${a.topic_id}">${esc(c.topic_title)}</a>
            <span class="muted">@${esc(a.host)} · 已参与 ${a.current}${c.threshold ? "/" + c.threshold : ""}${c.deadline ? " · 截止 " + esc(c.deadline.slice(0, 16).replace("T", " ")) : ""}${c.prize_desc ? " · " + esc(c.prize_desc) : ""}</span></p>`;
        }).join("") || `<p class="muted">暂无待开奖</p>`}</div>`, session));
    }
    if (path.startsWith("/join/")) {
      const topicId = clampInt(path.slice(6), 1, 100000000);
      const row = db.prepare("SELECT * FROM auto_draws WHERE topic_id=?").get(topicId);
      const drawn = db.prepare("SELECT id FROM draws WHERE topic_id=?").get(topicId);
      if (drawn) { res.writeHead(302, { Location: "/r/" + drawn.id }); return res.end(); }
      if (!row) return html(res, page("404", "<h1>这个帖子没有待开奖</h1>", session), 404);
      const cfg = JSON.parse(row.config);
      let participants = [], err = "";
      try {
        const topic = await fetchTopic(topicId);
        participants = (await collectParticipants(topic, cfg.opts)).participants;
        db.prepare("UPDATE auto_draws SET current=? WHERE topic_id=?").run(participants.length, topicId);
      } catch (e) { err = e.message; }
      const totalCount = cfg.tiers ? cfg.tiers.reduce((s, t) => s + t.count, 0) : cfg.count;
      const prob = participants.length ? Math.min(100, (totalCount / participants.length) * 100).toFixed(1) : "—";
      const following = session && db.prepare("SELECT 1 FROM follows WHERE follower=? AND host=?")
        .get(session.username.toLowerCase(), row.host.toLowerCase());
      return html(res, page("参与名单", `<h1>${esc(cfg.topic_title)}</h1>
        <p class="muted">楼主 <a href="/u/${esc(row.host)}">@${esc(row.host)}</a>
        ${session && session.username.toLowerCase() !== row.host.toLowerCase()
          ? `<button class="btn2" onclick="follow()">${following ? "已订阅" : "订阅楼主"}</button>` : ""}
        · 模式：${cfg.mode === "count" ? `满 ${cfg.threshold} 人开奖` : cfg.mode === "time" ? "定时开奖" : `满 ${cfg.threshold} 人或定时，任一满足`}
        ${cfg.deadline ? "· 截止 " + esc(cfg.deadline.slice(0, 16).replace("T", " ")) : ""}
        · 中奖 ${totalCount} 人 · 当前中奖概率约 ${prob}%</p>
        <p class="muted">种子哈希（设置时已公布）：<span style="word-break:break-all">${esc(row.seed_commitment)}</span>
        ${cfg.opts.drand_target_round ? `<br>drand 目标轮次：第 ${cfg.opts.drand_target_round} 轮（开奖前全世界都不知道）` : ""}</p>
        ${err ? `<p class="muted">名单获取失败：${esc(err)}</p>` : ""}
        <div class="card"><b>参与名单（${participants.length} 人）</b>
        ${participants.map((p) => `<p>${p.avatar ? `<img class="av" src="${esc(p.avatar)}"> ` : ""}#${p.floor} @${esc(p.username)} <span class="muted">${esc(p.excerpt)}</span></p>`).join("") || `<p class="muted">暂无有效参与者</p>`}</div>
        <script>async function follow(){await fetch('/api/follow',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({host:'${esc(row.host)}'})});location.reload();}</script>`, session));
    }
    if (path === "/api/follow" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const host = String(body.host || "").toLowerCase().slice(0, 60);
      if (!host || host === session.username.toLowerCase()) return json(res, { ok: false, error: "不能订阅自己" }, 400);
      const exists = db.prepare("SELECT 1 FROM follows WHERE follower=? AND host=?").get(session.username.toLowerCase(), host);
      if (exists) db.prepare("DELETE FROM follows WHERE follower=? AND host=?").run(session.username.toLowerCase(), host);
      else db.prepare("INSERT INTO follows(follower,host,created_at) VALUES(?,?,?)").run(session.username.toLowerCase(), host, new Date().toISOString());
      return json(res, { ok: true, following: !exists });
    }
    // ----- 验证 / 数据榜 / 楼主主页 / 我的 / 通知 -----
    if (path === "/verify") {
      return html(res, page("公平验证", `<h1>公平<span class="gold">验证</span></h1>
        <div class="card"><p class="muted">粘贴结果页公布的种子、drand 随机数（可空）和参与名单（每行：楼层 用户名 [点赞数]），
        本地重算洗牌顺序，与中奖名单核对。算法：实际种子 = SHA-256(种子:drand随机数)，SHA-256 展开随机流，Fisher-Yates 洗牌。</p>
        <label>种子</label><input id="seed">
        <label>drand 随机数（可空）</label><input id="drand">
        <label>参与名单</label><textarea id="list" rows="8" placeholder="2 alice 3&#10;3 bob 0"></textarea>
        <label><input type="checkbox" id="weighted"> 权重抽奖（1+点赞）</label>
        <p><button class="btn" onclick="verify()">重算</button></p>
        <div id="out"></div></div>
        <script>
        async function sha256hex(s){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));
          return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');}
        async function sha256bytes(s){return new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));}
        async function verify(){
          const seed=document.getElementById('seed').value.trim();
          const drand=document.getElementById('drand').value.trim();
          const eff=drand?await sha256hex(seed+':'+drand):seed;
          const pool=document.getElementById('list').value.split('\\n').map(s=>s.trim()).filter(Boolean).map(s=>{
            const p=s.split(/\\s+/);return{floor:parseInt(p[0])||0,username:p[1]||'',likes:parseInt(p[2])||0};})
            .sort((a,b)=>a.floor-b.floor);
          let counter=0,buf=new Uint8Array(0),pos=0;
          async function nextU32(){if(pos+4>buf.length){buf=await sha256bytes(eff+':'+counter++);pos=0;}
            const v=((buf[pos]<<24)|(buf[pos+1]<<16)|(buf[pos+2]<<8)|buf[pos+3])>>>0;pos+=4;return v;}
          let order;
          if(document.getElementById('weighted').checked){
            const keyed=[];
            for(const item of pool){const u=((await nextU32())+1)/4294967297;
              keyed.push({item,key:Math.round(Math.pow(u,1/(1+item.likes))*1e12)});}
            keyed.sort((a,b)=>b.key-a.key||a.item.floor-b.item.floor);
            order=keyed.map(k=>k.item);
          }else{
            const a=[...pool];
            for(let i=a.length-1;i>0;i--){const limit=Math.floor(4294967296/(i+1))*(i+1);
              let v;do{v=await nextU32();}while(v>=limit);const j=v%(i+1);[a[i],a[j]]=[a[j],a[i]];}
            order=a;
          }
          document.getElementById('out').innerHTML='<p class="muted">洗牌顺序（前列即中奖）：</p>'+
            order.map((p,i)=>'<p>'+(i+1)+'. #'+p.floor+' @'+p.username+'</p>').join('');
        }
        </script>`, session));
    }
    if (path === "/stats") {
      const all = db.prepare("SELECT * FROM draws ORDER BY created_at DESC LIMIT 100").all()
        .map((r) => ({ ...r, winners: JSON.parse(r.winners || "[]") }));
      const totalDraws = db.prepare("SELECT COUNT(*) n FROM draws").get().n;
      const totalParticipants = all.reduce((s, r) => s + (r.participant_count || 0), 0);
      const allWinners = all.flatMap((r) => r.winners);
      const claimed = allWinners.filter((w) => w.claimed).length;
      const winCount = {}, hostCount = {};
      for (const r of all) {
        hostCount[r.host] = (hostCount[r.host] || 0) + 1;
        for (const w of r.winners) winCount[w.username] = (winCount[w.username] || 0) + 1;
      }
      const top = (obj) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, 10);
      return html(res, page("数据榜", `<h1>数据<span class="gold">榜</span></h1>
        <div class="card"><p>累计开奖 ${totalDraws} 次 · 近 ${all.length} 次参与 ${totalParticipants} 人次 ·
        中奖 ${allWinners.length} 人 · 已领取 ${claimed}（领奖率 ${allWinners.length ? Math.round(claimed / allWinners.length * 100) : 0}%）</p></div>
        <div class="card"><b>👑 欧皇榜</b>${top(winCount).map(([u, n], i) => `<p>${i + 1}. <a href="/u/${esc(u)}">@${esc(u)}</a> 中奖 ${n} 次</p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <div class="card"><b>🎁 开奖大户</b>${top(hostCount).map(([u, n], i) => `<p>${i + 1}. <a href="/u/${esc(u)}">@${esc(u)}</a> 开奖 ${n} 次</p>`).join("") || `<p class="muted">暂无</p>`}</div>`, session));
    }
    if (path.startsWith("/u/")) {
      const name = decodeURIComponent(path.slice(3)).slice(0, 60);
      const hosted = db.prepare("SELECT id,topic_title,participant_count,count,created_at FROM draws WHERE lower(host)=lower(?) ORDER BY created_at DESC LIMIT 50").all(name);
      const autos = db.prepare("SELECT topic_id,config,current FROM auto_draws WHERE lower(host)=lower(?)").all(name);
      const followers = db.prepare("SELECT COUNT(*) n FROM follows WHERE host=?").get(name.toLowerCase()).n;
      const following = session && db.prepare("SELECT 1 FROM follows WHERE follower=? AND host=?")
        .get(session.username.toLowerCase(), name.toLowerCase());
      return html(res, page("@" + name, `<h1>@${esc(name)}</h1>
        <p class="muted">开奖 ${hosted.length} 次 · 订阅者 ${followers} 人
        ${session && session.username.toLowerCase() !== name.toLowerCase()
          ? `<button class="btn2" onclick="follow()">${following ? "已订阅" : "订阅楼主"}</button>` : ""}</p>
        <div class="card"><b>待自动开奖</b>${autos.map((a) => {
          const c = JSON.parse(a.config);
          return `<p><a href="/join/${a.topic_id}">${esc(c.topic_title)}</a> <span class="muted">已参与 ${a.current}${c.threshold ? "/" + c.threshold : ""}</span></p>`;
        }).join("") || `<p class="muted">暂无</p>`}</div>
        <div class="card"><b>开奖记录</b>${hosted.map((d) => `<p><a href="/r/${d.id}">${esc(d.topic_title)}</a>
          <span class="muted">参与 ${d.participant_count} · 中奖 ${d.count} · ${esc((d.created_at || "").slice(0, 10))}</span></p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <script>async function follow(){await fetch('/api/follow',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({host:'${esc(name)}'})});location.reload();}</script>`, session));
    }
    if (path === "/me") {
      if (!session) { res.writeHead(302, { Location: "/login" }); return res.end(); }
      const me = session.username.toLowerCase();
      const all = db.prepare("SELECT * FROM draws ORDER BY created_at DESC LIMIT 200").all();
      const mine = all.filter((r) => r.host.toLowerCase() === me);
      const won = [], joined = [];
      for (const r of all) {
        const winners = JSON.parse(r.winners || "[]");
        const w = winners.find((x) => x.username.toLowerCase() === me);
        if (w) won.push({ r, w });
        else if (JSON.parse(r.participants || "[]").some((p) => p.username.toLowerCase() === me)) joined.push(r);
      }
      const autos = db.prepare("SELECT * FROM auto_draws WHERE lower(host)=?").all(me);
      return html(res, page("我的抽奖", `<h1>我的<span class="gold">抽奖</span></h1>
        <div class="card"><b>待自动开奖</b>${autos.map((a) => {
          const c = JSON.parse(a.config);
          return `<p><a href="/join/${a.topic_id}">${esc(c.topic_title)}</a> <span class="muted">已参与 ${a.current}${c.threshold ? "/" + c.threshold : ""}</span>
            <button class="btn2" onclick="cancelAuto(${a.topic_id})">取消</button></p>`;
        }).join("") || `<p class="muted">暂无</p>`}</div>
        <div class="card"><b>我开的</b>${mine.map((d) => `<p><a href="/r/${d.id}">${esc(d.topic_title)}</a> <span class="muted">${esc((d.created_at || "").slice(0, 10))}</span></p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <div class="card"><b>我中的</b>${won.map(({ r, w }) => `<p><a href="/r/${r.id}">${esc(r.topic_title)}</a> <span class="muted">${w.claimed ? "已领取" : w.prize_enc ? "待领取" : "奖品待填"}</span></p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <div class="card"><b>我参与的</b>${joined.map((d) => `<p><a href="/r/${d.id}">${esc(d.topic_title)}</a></p>`).join("") || `<p class="muted">暂无</p>`}</div>
        <script>async function cancelAuto(id){if(!confirm('取消这个自动开奖？'))return;
          await fetch('/api/auto-draw/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic_id:id})});
          location.reload();}</script>`, session));
    }
    if (path === "/notifications") {
      if (!session) { res.writeHead(302, { Location: "/login" }); return res.end(); }
      const notes = db.prepare("SELECT * FROM notifications WHERE username=? ORDER BY id DESC LIMIT 50")
        .all(session.username.toLowerCase());
      db.prepare("UPDATE notifications SET is_read=1 WHERE username=?").run(session.username.toLowerCase());
      return html(res, page("通知", `<h1>通知<span class="gold">中心</span></h1>
        <div class="card">${notes.map((n) => `<p>${n.is_read ? "" : "🔴 "}${esc(n.text)} ${n.link ? `<a href="${esc(n.link)}">查看</a>` : ""}
          <span class="muted">${esc((n.created_at || "").slice(0, 16).replace("T", " "))}</span></p>`).join("") || `<p class="muted">暂无通知</p>`}</div>`, session));
    }
    // ----- 面板 / 设置 / 奖品池 -----
    if (path === "/panel") {
      if (!session) { res.writeHead(302, { Location: "/login" }); return res.end(); }
      const s = getSettings(session.username);
      const pool = poolStock(session.username);
      const logs = db.prepare("SELECT * FROM pool_log WHERE host=? ORDER BY id DESC LIMIT 15").all(session.username);
      const subs = db.prepare("SELECT host FROM follows WHERE follower=?").all(session.username.toLowerCase());
      const autos = db.prepare("SELECT * FROM auto_draws WHERE lower(host)=?").all(session.username.toLowerCase());
      return html(res, page("面板", `
        <h1>抽奖<span class="gold">面板</span></h1>
        <div class="card"><b>概览</b><p class="muted">待自动开奖 ${autos.length} · 奖品池库存 ${pool.reduce((n, r) => n + r.n, 0)} 份 · 我的订阅 ${subs.length}</p>
        ${subs.length ? `<p class="muted">订阅的楼主：${subs.map((x) => `<a href="/u/${esc(x.host)}">@${esc(x.host)}</a>`).join(" ")}</p>` : ""}</div>
        <div class="card" id="pool"><b>奖品池</b>${pool.map((p) => `<p>${esc(p.category)}：${p.n} 份</p>`).join("") || `<p class="muted">暂无库存</p>`}
        <label>分类</label><input id="cat" value="默认库存">
        <label>奖品（一行一份）</label><textarea id="items" rows="4"></textarea>
        <button class="btn" onclick="addPool()">添加到奖品池</button>
        <button class="btn2" onclick="clearPool()">清空该分类</button> <span id="poolMsg" class="muted"></span>
        ${logs.length ? `<p class="muted">库存流水：<br>${logs.map((l) => `${esc((l.created_at || "").slice(0, 16).replace("T", " "))} ${esc(l.action)} ${esc(l.category)} ${l.amount > 0 ? "+" : ""}${l.amount}`).join("<br>")}</p>` : ""}
        </div>
        <div class="card"><b>我的默认设置</b>
        <label>黑名单（空格分隔，开奖自动排除）</label><textarea id="blacklist" rows="2">${esc((s.blacklist || []).join(" "))}</textarea>
        <label>低库存提醒阈值（0=关）</label><input id="poolWarn" type="number" value="${clampInt(s.pool_warn, 0, 1000)}">
        </div>
        <div class="card"><b>通知与加速</b>
        <label>Webhook 地址（https）</label><input id="webhook" value="${esc(s.webhook || "")}">
        <label>TG Bot Token（${s.tg_token_enc ? "已配置，留空不改" : "未配置"}）</label><input id="tgToken" type="password">
        <label>TG Chat ID</label><input id="tgChat" value="${esc(s.tg_chat_id || "")}">
        <p><button class="btn" onclick="saveSettings()">保存设置</button>
        <button class="btn2" onclick="tgTest()">测试 TG</button> <span id="msg" class="muted"></span></p></div>
        <script>
        async function post(url,body){return (await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();}
        async function addPool(){const d=await post('/api/pool',{category:document.getElementById('cat').value,
          items:document.getElementById('items').value});
          document.getElementById('poolMsg').textContent=d.ok?'已添加 '+d.added+' 份':'（'+d.error+'）';
          if(d.ok)setTimeout(()=>location.reload(),600);}
        async function clearPool(){if(!confirm('清空该分类库存？'))return;
          const d=await post('/api/pool/clear',{category:document.getElementById('cat').value});
          document.getElementById('poolMsg').textContent=d.ok?'已清空 '+d.removed+' 份':'（'+d.error+'）';
          if(d.ok)setTimeout(()=>location.reload(),600);}
        async function saveSettings(){const d=await post('/api/settings',{
          blacklist:document.getElementById('blacklist').value,
          pool_warn:parseInt(document.getElementById('poolWarn').value)||0,
          webhook:document.getElementById('webhook').value,
          tg_token:document.getElementById('tgToken').value,tg_chat_id:document.getElementById('tgChat').value});
          document.getElementById('msg').textContent=d.ok?'已保存':'（'+d.error+'）';}
        async function tgTest(){await saveSettings();const d=await post('/api/tg-test',{});
          document.getElementById('msg').textContent=d.ok?'TG 测试成功':'（'+(d.error||'失败')+'）';}
        </script>`, session));
    }
    if (path === "/api/settings" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const s = getSettings(session.username);
      if (body.blacklist !== undefined)
        s.blacklist = String(body.blacklist).split(/[\s,，]+/).map((x) => x.trim()).filter(Boolean).slice(0, 200);
      if (body.pool_warn !== undefined) s.pool_warn = clampInt(body.pool_warn, 0, 1000);
      if (body.webhook !== undefined) {
        const hook = String(body.webhook || "").trim();
        if (hook && !/^https:\/\//.test(hook)) return json(res, { ok: false, error: "Webhook 必须是 https 地址" }, 400);
        s.webhook = hook;
      }
      if (body.tg_token) s.tg_token_enc = encrypt(String(body.tg_token).trim());
      if (body.tg_chat_id !== undefined) s.tg_chat_id = String(body.tg_chat_id).trim().slice(0, 40);
      putSettings(session.username, s);
      audit(session.username, "settings", "");
      return json(res, { ok: true });
    }
    if (path === "/api/tg-test" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const s = getSettings(session.username);
      if (!s.tg_token_enc || !s.tg_chat_id) return json(res, { ok: false, error: "先填 Bot Token 和 Chat ID" }, 400);
      try {
        const token = decrypt(s.tg_token_enc);
        const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ chat_id: s.tg_chat_id, text: "✅ 許諾抽奖 TG 通知测试成功。自动开奖完成、奖品被领取、替补顺延、奖品池库存不足时，都会发到这里。" }),
          signal: AbortSignal.timeout(5000),
        });
        const d = await r.json().catch(() => ({}));
        return d.ok ? json(res, { ok: true }) : json(res, { ok: false, error: d.description || "TG 返回 " + r.status }, 400);
      } catch (e) { return json(res, { ok: false, error: "连不上 TG：" + e.message }, 400); }
    }
    if (path === "/api/pool" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const items = String(body.items || "").split("\n").map((x) => x.trim()).filter(Boolean).slice(0, 500);
      const category = String(body.category || "默认库存").trim().slice(0, 30) || "默认库存";
      const cats = poolStock(session.username);
      if (!cats.some((c) => c.category === category) && cats.length >= 20)
        return json(res, { ok: false, error: "奖品池最多 20 个分类" }, 400);
      const insert = db.prepare("INSERT INTO prize_pool(host,category,item_enc) VALUES(?,?,?)");
      db.exec("BEGIN IMMEDIATE");
      try {
        for (const item of items) insert.run(session.username, category, encrypt(item));
        poolLog(session.username, "add", category, items.length, "");
        db.exec("COMMIT");
      } catch (e) { db.exec("ROLLBACK"); throw e; }
      audit(session.username, "pool_add", String(items.length));
      return json(res, { ok: true, added: items.length });
    }
    if (path === "/api/pool/clear" && req.method === "POST") {
      if (!session) return json(res, { ok: false, error: "请先登录" }, 401);
      const body = await readBody(req);
      const category = String(body.category || "默认库存").trim().slice(0, 30) || "默认库存";
      db.exec("BEGIN IMMEDIATE");
      try {
        const info = db.prepare("DELETE FROM prize_pool WHERE host=? AND category=? AND status='available'")
          .run(session.username, category);
        poolLog(session.username, "clear", category, -Number(info.changes), "");
        db.exec("COMMIT");
        audit(session.username, "pool_clear", category);
        return json(res, { ok: true, removed: Number(info.changes) });
      } catch (e) { db.exec("ROLLBACK"); throw e; }
    }
    return html(res, page("404", "<h1>页面不存在</h1>", session), 404);
  } catch (e) {
    console.error(e);
    if (path.startsWith("/api/")) return json(res, { ok: false, error: e.message }, 400);
    return html(res, page("出错了", `<h1>出错了</h1><p class="muted">${esc(e.message)}</p>`, session), 500);
  }
});
server.listen(PORT, () => console.log(`許諾抽奖服务器版已启动：${SITE}（端口 ${PORT}）`));
