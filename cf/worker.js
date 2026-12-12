// 許諾抽奖 - Discourse 论坛帖子抽奖
// Login: connect.example.com OAuth2/OIDC (authorization code + PKCE, id_token fallback)
// Topic data: forum.example.com Discourse public JSON
const CLIENT_ID = "YOUR_CLIENT_ID";
const ISSUER = "https://connect.example.com/oauth2";
const AUTH_URL = ISSUER + "/auth";
const TOKEN_URL = ISSUER + "/token";
const USERINFO_URL = ISSUER + "/userinfo";
const JWKS_URL = ISSUER + "/certs";
const FORUM = "https://forum.example.com";
const SITE = "https://lottery.example.com";
const REDIRECT_URI = SITE + "/oauth/callback";

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64url(bytes) {
  let s = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (const b of arr) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function randStr(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return b64url(a);
}
async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function signPayload(secret, payload) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const key = await hmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(body));
  return body + "." + b64url(new Uint8Array(sig));
}
async function verifyPayload(secret, token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const key = await hmacKey(secret);
  const ok = await crypto.subtle.verify("HMAC", key, b64urlDecode(sig), enc.encode(body));
  if (!ok) return null;
  try {
    const payload = JSON.parse(dec.decode(b64urlDecode(body)));
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
  if (payload.iat && payload.iat > Math.floor(Date.now() / 1000) + 300) throw new Error("JWT iat 异常");
    return payload;
  } catch { return null; }
}
function parseCookies(req) {
  const out = {};
  const h = req.headers.get("Cookie") || "";
  for (const part of h.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extraHeaders },
  });
}
function html(body, status = 200, extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...extraHeaders },
  });
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function getSession(env, req) {
  const cookies = parseCookies(req);
  return verifyPayload(env.SESSION_SECRET, cookies.session || "");
}

async function verifyIdToken(idToken, nonce) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("id_token 格式不对");
  const header = JSON.parse(dec.decode(b64urlDecode(parts[0])));
  const claims = JSON.parse(dec.decode(b64urlDecode(parts[1])));
  const jwks = await (await fetch(JWKS_URL)).json();
  if (header.alg !== "RS256") throw new Error("JWT alg 不受支持");
  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("找不到匹配 kid 的公钥");
  if (!jwk) throw new Error("找不到签名公钥");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlDecode(parts[2]), enc.encode(parts[0] + "." + parts[1]));
  if (!ok) throw new Error("id_token 签名验证失败");
  if (claims.iss !== ISSUER) throw new Error("iss 不匹配");
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(CLIENT_ID)) throw new Error("aud 不匹配");
  if (claims.exp < Math.floor(Date.now() / 1000)) throw new Error("id_token 已过期");
  if (nonce && claims.nonce !== nonce) throw new Error("nonce 不匹配");
  return claims;
}

function usernameOf(claims) {
  return claims.preferred_username || claims.username || claims.nickname || claims.name || claims.sub || "";
}

async function makeSession(env, claims) {
  const payload = {
    sub: claims.sub || "",
    username: usernameOf(claims),
    name: claims.name || "",
    exp: Math.floor(Date.now() / 1000) + 7 * 24 * 3600,
  };
  return signPayload(env.SESSION_SECRET, payload);
}

async function handleLogin(env, req, url) {
  const mode = url.searchParams.get("mode") === "idtoken" ? "idtoken" : "code";
  const state = randStr(24);
  const nonce = randStr(24);
  const verifier = randStr(48);
  const challenge = b64url(await sha256(verifier));
  const authCookie = await signPayload(env.SESSION_SECRET, {
    state, nonce, verifier, exp: Math.floor(Date.now() / 1000) + 600,
  });
  const p = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: "openid profile",
    state, nonce,
  });
  if (mode === "idtoken") {
    p.set("response_type", "id_token");
    p.set("response_mode", "fragment");
  } else {
    p.set("response_type", "code");
    p.set("code_challenge", challenge);
    p.set("code_challenge_method", "S256");
  }
  return new Response(null, {
    status: 302,
    headers: { Location: AUTH_URL + "?" + p.toString(), "Set-Cookie": cookie("auth", authCookie, 600) },
  });
}

async function handleCallback(env, req, url) {
  const code = url.searchParams.get("code");
  const err = url.searchParams.get("error");
  if (err) return html(page("登录失败", `<p class="err">授权失败：${esc(err)} ${esc(url.searchParams.get("error_description") || "")}</p><p><a href="/">返回首页</a></p>`), 400);
  if (!code) {
    // fragment flow (id_token) lands here, JS forwards it
    return html(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>登录中…</title></head><body style="background:#0a0a0a;color:#eee;font-family:sans-serif;text-align:center;padding-top:20vh"><p>登录中…</p><script>
const h=new URLSearchParams(location.hash.slice(1));
const id=h.get('id_token'),st=h.get('state');
if(id){fetch('/oauth/idtoken',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id_token:id,state:st})}).then(r=>r.json()).then(d=>{if(d.ok)location.href='/';else document.body.innerHTML='<p>登录失败：'+(d.error||'未知错误')+'</p><p><a style="color:#c9a86a" href="/">返回首页</a></p>';});}
else{document.body.innerHTML='<p>没有收到授权结果。</p><p><a style="color:#c9a86a" href="/">返回首页</a></p>';}
</script></body></html>`);
  }
  const cookies = parseCookies(req);
  const auth = await verifyPayload(env.SESSION_SECRET, cookies.auth || "");
  if (!auth || auth.state !== url.searchParams.get("state")) {
    return html(page("登录失败", `<p class="err">state 校验失败，请重新登录。</p><p><a href="/login">重新登录</a></p>`), 400);
  }
  async function exchange(authMethod) {
    const params = {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: auth.verifier,
    };
    const headers = { "Content-Type": "application/x-www-form-urlencoded" };
    if (authMethod === "basic" && env.CLIENT_SECRET) {
      headers.Authorization = "Basic " + btoa(encodeURIComponent(CLIENT_ID) + ":" + encodeURIComponent(env.CLIENT_SECRET));
    } else if (authMethod === "post") {
      params.client_id = CLIENT_ID;
      if (env.CLIENT_SECRET) params.client_secret = env.CLIENT_SECRET;
    } else {
      params.client_id = CLIENT_ID;
    }
    const r = await fetch(TOKEN_URL, { method: "POST", headers, body: new URLSearchParams(params).toString() });
    return { resp: r, data: await r.json().catch(() => ({})) };
  }
  let { resp: tokenResp, data: tokenData } = await exchange(env.CLIENT_SECRET ? "basic" : "none");
  if ((!tokenResp.ok || !tokenData.access_token) && env.CLIENT_SECRET && tokenData.error === "invalid_client") {
    // authorization code is single-use only after success; a failed client-auth
    // attempt may or may not consume it, retry with client_secret_post
    const retry = await exchange("post");
    if (retry.resp.ok && retry.data.access_token) { tokenResp = retry.resp; tokenData = retry.data; }
  }
  if (!tokenResp.ok || !tokenData.access_token) {
    return html(page("登录失败", `<p class="err">换取 token 失败：${esc(tokenData.error || tokenResp.status)} ${esc(tokenData.error_description || "")}</p><p><a href="/login?mode=idtoken">换一种方式登录</a></p>`), 400);
  }
  let claims = {};
  if (tokenData.id_token) {
    try { claims = await verifyIdToken(tokenData.id_token, auth.nonce); } catch (e) { claims = {}; }
  }
  try {
    const ui = await fetch(USERINFO_URL, { headers: { Authorization: "Bearer " + tokenData.access_token } });
    if (ui.ok) claims = { ...claims, ...(await ui.json()) };
  } catch {}
  if (!claims.sub) return html(page("登录失败", `<p class="err">没拿到用户信息，请重试。</p><p><a href="/login">重新登录</a></p>`), 400);
  const session = await makeSession(env, claims);
  const headers = new Headers({ Location: "/" });
  headers.append("Set-Cookie", cookie("session", session, 7 * 24 * 3600));
  headers.append("Set-Cookie", cookie("auth", "", 0));
  return new Response(null, { status: 302, headers });
}

async function handleIdToken(env, req) {
  const body = await req.json().catch(() => ({}));
  const cookies = parseCookies(req);
  const auth = await verifyPayload(env.SESSION_SECRET, cookies.auth || "");
  if (!auth || auth.state !== body.state) return json({ ok: false, error: "state 校验失败" }, 400);
  try {
    const claims = await verifyIdToken(body.id_token || "", auth.nonce);
    const session = await makeSession(env, claims);
    const headers = new Headers({ "Content-Type": "application/json; charset=utf-8" });
    headers.append("Set-Cookie", cookie("session", session, 7 * 24 * 3600));
    headers.append("Set-Cookie", cookie("auth", "", 0));
    return new Response(JSON.stringify({ ok: true }), { headers });
  } catch (e) {
    return json({ ok: false, error: e.message }, 400);
  }
}

// ---------- topic / participants ----------
function parseTopicId(input) {
  const s = String(input || "").trim();
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  const m = s.match(/\/t\/(?:[^/]+\/)?(\d+)/);
  return m ? parseInt(m[1], 10) : null;
}
function stripHtml(cooked) {
  return String(cooked || "")
    .replace(/<[^>]*>/g, " ")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ").trim();
}
async function fetchTopic(topicId) {
  const resp = await fetch(`${FORUM}/t/${topicId}.json`, { headers: { Accept: "application/json" } });
  if (!resp.ok) throw new Error(`帖子拉取失败（${resp.status}），确认链接是对的、帖子是公开的`);
  const topic = await resp.json();
  const stream = topic.post_stream?.stream || [];
  const byId = new Map();
  for (const p of topic.post_stream?.posts || []) byId.set(p.id, p);
  const missing = stream.filter((id) => !byId.has(id));
  for (let i = 0; i < missing.length; i += 50) {
    const chunk = missing.slice(i, i + 50);
    const qs = chunk.map((id) => "post_ids[]=" + id).join("&");
    const r = await fetch(`${FORUM}/t/${topicId}/posts.json?${qs}`, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`回复拉取失败（${r.status}）`);
    const data = await r.json();
    for (const p of data.post_stream?.posts || []) byId.set(p.id, p);
  }
  const posts = stream.map((id) => byId.get(id)).filter(Boolean)
    .sort((a, b) => a.post_number - b.post_number);
  const op = topic.details?.created_by?.username || posts.find((p) => p.post_number === 1)?.username || "";
  return { topic, posts, op };
}
function buildParticipants(posts, op, opts) {
  const exclude = new Set((opts.exclude || []).map((u) => u.toLowerCase()));
  const keywords = String(opts.keyword || "").split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean);
  // 先收集每个用户在本帖的全部发言（已删除的不算）
  const byUser = new Map();
  for (const p of posts) {
    if (p.post_type !== 1 || p.deleted_at || p.hidden) continue;
    if (!p.username || p.username === "system") continue;
    if (opts.excludeOp !== false && p.username.toLowerCase() === op.toLowerCase()) continue;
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
  const push = ({ p, text }) => list.push({
    floor: p.post_number,
    username: p.username,
    avatar: p.avatar_template ? FORUM + p.avatar_template.replace("{size}", "64") : "",
    created_at: p.created_at,
    excerpt: text.slice(0, 80),
    likes: (p.actions_summary || []).find((a) => a.id === 2)?.count || 0,
  });
  for (const entries of byUser.values()) {
    if (opts.dedupe) {
      // 每人只算一次：设了关键词就在该用户全部发言里找，
      // 有一条含任意一个关键词才有效，楼层取第一条命中的；没设关键词取第一条发言
      const chosen = keywords.length
        ? entries.find((e) => keywords.some((kw) => e.text.includes(kw)))
        : entries[0];
      if (chosen) push(chosen);
    } else {
      for (const e of entries) {
        if (keywords.length && !keywords.some((kw) => e.text.includes(kw))) continue;
        push(e);
      }
    }
  }
  return list.sort((a, b) => a.floor - b.floor);
}
// 注册天数门槛（防小号）：查论坛用户资料的注册时间，KV 缓存 7 天。
// 查不到的保留（不误杀），单次最多查 45 个新用户，避免超子请求上限。
async function filterByAccountAge(env, participants, minDays, strict) {
  if (!minDays || !participants.length) return participants;
  const cutoff = Date.now() - minDays * 86400000;
  const out = [];
  let fetched = 0;
  for (const p of participants) {
    let created = null;
    const cacheKey = "userage:" + p.username.toLowerCase();
    try {
      const cached = await env.LOTTERY_KV.get(cacheKey);
      if (cached) created = JSON.parse(cached).created_at;
    } catch {}
    if (!created && fetched < 45) {
      fetched++;
      try {
        const r = await fetch(`${FORUM}/u/${encodeURIComponent(p.username)}.json`, { headers: { Accept: "application/json" } });
        if (r.ok) {
          const d = await r.json();
          created = d.user?.created_at || null;
          if (created) {
            try { await env.LOTTERY_KV.put(cacheKey, JSON.stringify({ created_at: created }), { expirationTtl: 7 * 86400 }); } catch {}
          }
        }
      } catch {}
    }
    if (created && Date.parse(created) > cutoff) continue;
    if (!created && strict) continue;
    out.push(p);
  }
  return out;
}
async function buildParticipantsAsync(env, posts, op, opts) {
  const list = buildParticipants(posts, op, opts);
  return filterByAccountAge(env, list, opts.minAccountDays || 0, !!opts.strictAge);
}
// drand 公共随机信标（League of Entropy，Cloudflare 等机构共同维护）：
// 开奖时取最新一轮随机数与种子混合。信标值开奖前全世界都不知道，
// 楼主没法刷种子；轮次和随机数公布在结果页，任何人可去 drand 核对。
async function fetchDrandRound(round) {
  try {
    const r = await fetch("https://api.drand.sh/public/" + round);
    if (!r.ok) return null;
    const d = await r.json();
    return d.round && d.randomness ? { round: d.round, randomness: d.randomness } : null;
  } catch { return null; }
}
async function fetchDrand() {
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3000);
    const r = await fetch("https://api.drand.sh/public/latest", { signal: ctrl.signal });
    clearTimeout(timer);
    if (!r.ok) return null;
    const d = await r.json();
    if (!d.round || !d.randomness) return null;
    return { round: d.round, randomness: d.randomness };
  } catch { return null; }
}
// Webhook 通知：楼主在设置里填地址，自动开奖完成/领奖/替补顺延时 POST JSON 过去
// 自带 Cloudflare KV：楼主填自己的 CF API Token + KV，自动开奖进度存他自己的 KV，
// 检查频率不再受本站 KV 写入额度限制（每分钟查）。
function cfCfgOf(settings) {
  if (!settings.cf_token_enc || !settings.cf_account_id || !settings.cf_kv_ns) return null;
  return settings;
}
async function cfKv(env, settings, method, key, value) {
  const token = await decryptText(env.SESSION_SECRET, settings.cf_token_enc);
  const url = `https://api.cloudflare.com/client/v4/accounts/${settings.cf_account_id}/storage/kv/namespaces/${settings.cf_kv_ns}/values/${encodeURIComponent(key)}`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const r = await fetch(url, {
      method,
      headers: { Authorization: "Bearer " + token, "Content-Type": "text/plain" },
      body: method === "PUT" ? value : undefined,
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    return r;
  } catch (e) {
    clearTimeout(timer);
    throw e;
  }
}
async function handleCfTest(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const settings = await getSettings(env, session.username);
  if (body.cf_token) settings.cf_token_enc = await encryptText(env.SESSION_SECRET, String(body.cf_token).trim());
  if (body.cf_account_id) settings.cf_account_id = String(body.cf_account_id).trim();
  if (body.cf_kv_ns) settings.cf_kv_ns = String(body.cf_kv_ns).trim();
  if (!cfCfgOf(settings)) return json({ ok: false, error: "先填 CF API Token、Account ID 和 KV Namespace ID" }, 400);
  try {
    const stamp = "lottery-test-" + Date.now();
    const put = await cfKv(env, settings, "PUT", "xunuo-lottery-test", stamp);
    if (!put.ok) {
      const d = await put.json().catch(() => ({}));
      return json({ ok: false, error: "写入失败：" + (d.errors?.[0]?.message || put.status) + "（确认 Token 有 Workers KV Storage 编辑权限）" }, 400);
    }
    const get = await cfKv(env, settings, "GET", "xunuo-lottery-test");
    const val = get.ok ? await get.text() : "";
    await cfKv(env, settings, "DELETE", "xunuo-lottery-test").catch(() => {});
    if (val !== stamp) return json({ ok: false, error: "写入后读回不一致，检查 KV Namespace ID" }, 400);
    return json({ ok: true });
  } catch (e) {
    return json({ ok: false, error: "连不上 Cloudflare：" + e.message }, 400);
  }
}
async function sendTelegram(env, settings, text) {
  if (!settings.tg_token_enc || !settings.tg_chat_id) return { ok: false, error: "未配置 TG" };
  const token = await decryptText(env.SESSION_SECRET, settings.tg_token_enc);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: settings.tg_chat_id, text, disable_web_page_preview: true }),
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    const d = await r.json().catch(() => ({}));
    return d.ok ? { ok: true } : { ok: false, error: d.description || ("TG 返回 " + r.status) };
  } catch (e) {
    clearTimeout(timer);
    return { ok: false, error: "连不上 TG：" + e.message };
  }
}
async function handleTgTest(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const settings = await getSettings(env, session.username);
  if (body.tg_token) settings.tg_token_enc = await encryptText(env.SESSION_SECRET, String(body.tg_token).trim());
  if (body.tg_chat_id) settings.tg_chat_id = String(body.tg_chat_id).trim();
  if (!settings.tg_token_enc || !settings.tg_chat_id) {
    return json({ ok: false, error: "先填 Bot Token 和 Chat ID" }, 400);
  }
  const r = await sendTelegram(env, settings, "✅ 許諾抽奖 TG 通知测试成功。自动开奖完成、奖品被领取、替补顺延、奖品池库存不足时，都会发到这里。");
  return json(r.ok ? { ok: true } : { ok: false, error: r.error }, r.ok ? 200 : 400);
}
async function notifyWebhook(env, username, event, text, extra = {}) {
  try {
    const settings = await getSettings(env, username);
    // TG 通知（和 Webhook 并行，互不影响）
    sendTelegram(env, settings, text).catch(() => {});
    const hook = settings.webhook;
    if (!hook || !/^https:\/\//.test(hook)) return;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4000);
    await fetch(hook, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event, text, site: SITE, ...extra }),
      signal: ctrl.signal,
    });
    clearTimeout(timer);
  } catch {}
}
function secureShuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const limit = Math.floor(0x100000000 / (i + 1)) * (i + 1);
    let x;
    const buf = new Uint32Array(1);
    do { crypto.getRandomValues(buf); x = buf[0]; } while (x >= limit);
    const j = x % (i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
function hex(bytes) { return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join(""); }
async function sha256Hex(str) { return hex(await sha256(str)); }
function newSeed() { const a = new Uint8Array(32); crypto.getRandomValues(a); return hex(a); }
// 可验证洗牌：种子经 SHA-256 展开为随机流做 Fisher-Yates，结果页可一键验算。
// 自动开奖在设置时就生成种子并公布其哈希（承诺），开奖后公开种子，
// 任何人可验证种子没换过、名单抽取没作弊。
async function seededShuffle(arr, seed) {
  const a = [...arr];
  let counter = 0, buf = new Uint8Array(0), pos = 0;
  async function nextU32() {
    if (pos + 4 > buf.length) { buf = await sha256(seed + ":" + counter++); pos = 0; }
    const v = (buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3];
    pos += 4;
    return v >>> 0;
  }
  async function randBelow(n) {
    const limit = Math.floor(4294967296 / n) * n;
    let v;
    do { v = await nextU32(); } while (v >= limit);
    return v % n;
  }
  for (let i = a.length - 1; i > 0; i--) {
    const j = await randBelow(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
// 权重抽奖：权重 = 1 + 回复点赞数。Efraimidis-Spirakis 加权抽样，
// 同样由种子驱动，结果页可一键验算。
async function seededWeightedOrder(arr, seed) {
  let counter = 0, buf = new Uint8Array(0), pos = 0;
  async function nextU32() {
    if (pos + 4 > buf.length) { buf = await sha256(seed + ":" + counter++); pos = 0; }
    const v = (buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3];
    pos += 4;
    return v >>> 0;
  }
  const keyed = [];
  for (const item of arr) {
    const u = (await nextU32() + 1) / 4294967297;
    const w = 1 + (item.likes || 0);
    keyed.push({ item, key: Math.round(Math.pow(u, 1 / w) * 1e12) });
  }
  keyed.sort((a, b) => b.key - a.key || a.item.floor - b.item.floor);
  return keyed.map((k) => k.item);
}
function normalizeTiers(raw) {
  if (!Array.isArray(raw)) return null;
  const tiers = raw.slice(0, 10).map((t) => ({
    pool_category: String(t.pool_category || "").trim().slice(0, 30),
    name: String(t?.name || "").trim().slice(0, 20),
    count: Math.max(0, Math.min(100, parseInt(t?.count, 10) || 0)),
  })).filter((t) => t.name && t.count > 0);
  if (!tiers.length) return null;
  const total = tiers.reduce((s, t) => s + t.count, 0);
  if (total < 1 || total > 100) return null;
  return tiers;
}
function normalizeClaimDays(v) { const n = parseInt(v, 10) || 0; return [0, 1, 3, 7, 15, 30].includes(n) ? n : 0; }
function normalizeUnclaimedLimit(v) { const n = parseInt(v, 10) || 0; return [0, 1, 2, 3, 5].includes(n) ? n : 0; }
async function getSettings(env, username) {
  const raw = await env.LOTTERY_KV.get("settings:" + username.toLowerCase());
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { return {}; }
}
async function mergeBlacklist(env, session, opts) {
  const s = await getSettings(env, session.username);
  const bl = Array.isArray(s.blacklist) ? s.blacklist : [];
  if (bl.length) {
    const seen = new Set(opts.exclude.map((x) => x.toLowerCase()));
    for (const u of bl) if (!seen.has(String(u).toLowerCase())) opts.exclude.push(String(u));
  }
  return opts;
}
async function getUserStats(env, username) {
  const raw = await env.LOTTERY_KV.get("userstats:" + username.toLowerCase());
  if (!raw) return { unclaimed: [], claims: 0, wins: 0 };
  try {
    const s = JSON.parse(raw);
    s.unclaimed = Array.isArray(s.unclaimed) ? s.unclaimed : [];
    return s;
  } catch { return { unclaimed: [], claims: 0, wins: 0 }; }
}
async function putUserStats(env, username, stats) {
  await env.LOTTERY_KV.put("userstats:" + username.toLowerCase(), JSON.stringify(stats));
}
function unclaimedExpired(e, now = Date.now()) {
  if (e.deadline) return now > Date.parse(e.deadline);
  return now - Date.parse(e.assigned_at) > 7 * 86400000;
}
// 奖品分配后同步中奖人的未领记录：同一开奖只记一次，奖品清空则移除，期限变化则更新。
async function syncUnclaimed(env, record, prizes) {
  for (const w of record.winners) {
    const stats = await getUserStats(env, w.username);
    const entry = stats.unclaimed.find((e) => e.draw_id === record.id);
    const should = !!prizes[w.username] && !record.claimed?.[w.username];
    if (should && !entry) {
      stats.unclaimed.push({ draw_id: record.id, assigned_at: new Date().toISOString(), deadline: record.claim_deadline || null });
      stats.wins = (stats.wins || 0) + 1;
      await putUserStats(env, w.username, stats);
    } else if (!should && entry) {
      stats.unclaimed = stats.unclaimed.filter((e) => e.draw_id !== record.id);
      await putUserStats(env, w.username, stats);
    } else if (should && entry && (entry.deadline || null) !== (record.claim_deadline || null)) {
      entry.deadline = record.claim_deadline || null;
      await putUserStats(env, w.username, stats);
    }
  }
}

// draw:index 存全部开奖 id，避免每次 list（免费版 list 每天只有 1000 次）
async function getDrawIds(env) {
  const raw = await env.LOTTERY_KV.get("draw:index");
  if (raw) { try { return JSON.parse(raw); } catch {} }
  const list = await env.LOTTERY_KV.list({ prefix: "draw:", limit: 1000 });
  const ids = list.keys.map((k) => k.name.slice(5)).filter((x) => x !== "index");
  await env.LOTTERY_KV.put("draw:index", JSON.stringify(ids));
  return ids;
}
async function addDrawIndex(env, id) {
  const ids = await getDrawIds(env);
  if (!ids.includes(id)) { ids.push(id); await env.LOTTERY_KV.put("draw:index", JSON.stringify(ids.slice(-500))); }
}
async function findDrawByTopic(env, topicId) {
  const indexed = await env.LOTTERY_KV.get("topic:" + topicId);
  if (indexed) {
    const raw = await env.LOTTERY_KV.get("draw:" + indexed);
    if (raw) return JSON.parse(raw);
  }
  for (const id of await getDrawIds(env)) {
    const raw = await env.LOTTERY_KV.get("draw:" + id);
    if (!raw) continue;
    const r = JSON.parse(raw);
    if (r.topic_id === topicId) {
      await env.LOTTERY_KV.put("topic:" + topicId, r.id);
      return r;
    }
  }
  return null;
}
// 只查 topic 索引、不 list 的版本，给每分钟定时任务用。
// 设置自动开奖时已经用上面的全量检查确认没开过奖；之后真开奖（手动或自动）
// 都会写 topic 索引，所以定时任务只看索引就够，不用每分钟 list 一遍 draw。
async function findDrawByTopicIndex(env, topicId) {
  const indexed = await env.LOTTERY_KV.get("topic:" + topicId);
  if (!indexed) return null;
  const raw = await env.LOTTERY_KV.get("draw:" + indexed);
  return raw ? JSON.parse(raw) : null;
}
async function handlePreview(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const topicId = parseTopicId(body.topic);
  if (!topicId) return json({ ok: false, error: "帖子链接不对，贴完整的帖子链接或帖子 ID" }, 400);
  try {
    const { topic, posts, op } = await fetchTopic(topicId);
    const opts = await mergeRecentWinners(env, session, await mergeBlacklist(env, session, normalizeOpts(body)), body.exclude_recent);
    const participants = await buildParticipantsAsync(env, posts, op, opts);
    const existing = await findDrawByTopic(env, topicId);
    const autoRaw = await env.LOTTERY_KV.get("auto:" + topicId);
    const auto = autoRaw ? JSON.parse(autoRaw) : null;
    const seed = newSeed();
    return json({
      ok: true,
      seed_commitment: await sha256Hex(seed),
      seed_token: await encryptText(env.SESSION_SECRET, seed),
      topic: { id: topicId, title: topic.title, url: `${FORUM}/t/topic/${topicId}`, op, posts_count: topic.posts_count },
      auto_draw: auto ? { mode: auto.mode || "count", threshold: auto.threshold, draw_at: auto.draw_at || null, count: auto.count, current: participants.length, created_by: auto.created_by } : null,
      is_author: session.username.toLowerCase() === op.toLowerCase(),
      me: session.username,
      participants,
      already_drawn: existing ? { id: existing.id, url: SITE + "/r/" + existing.id, drawn_by: existing.drawn_by, created_at: existing.created_at, count: existing.count, participants_count: existing.participants_count, winners: existing.winners.map((w) => ({ floor: w.floor, username: w.username, avatar: w.avatar })) } : null,
    });
  } catch (e) {
    return json({ ok: false, error: e.message }, 400);
  }
}
function normalizeOpts(body) {
  return {
    excludeOp: body.excludeOp !== false,
    dedupe: true, // 底层规则：所有用户只能参与一次
    keyword: String(body.keyword || "").trim(),
    exclude: String(body.exclude || "").split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean),
    minLen: Math.max(0, Math.min(500, parseInt(body.min_len, 10) || 0)),
    maxFloor: Math.max(0, Math.min(100000, parseInt(body.max_floor, 10) || 0)),
    minTrust: Math.max(0, Math.min(4, parseInt(body.min_trust, 10) || 0)),
    minAccountDays: Math.max(0, Math.min(3650, parseInt(body.min_account_days, 10) || 0)),
    strictAge: !!body.strict_age,
    excludeEdited: !!body.exclude_edited,
    weighted: !!body.weighted,
    tailDigit: body.tail_digit === undefined || body.tail_digit === null || body.tail_digit === ""
      ? null : Math.max(0, Math.min(9, parseInt(body.tail_digit, 10) || 0)),
    team: !!body.team,
    lucky: !!body.lucky,
    predict: !!body.predict,
    stepAt: Math.max(0, parseInt(body.step_at, 10) || 0),
    stepAdd: Math.max(0, Math.min(50, parseInt(body.step_add, 10) || 0)),
  };
}
// 排除楼主最近 N 次抽奖的中奖者
async function mergeRecentWinners(env, session, opts, n) {
  const times = Math.max(0, Math.min(20, parseInt(n, 10) || 0));
  if (!times) return opts;
  const all = await listDraws(env, 100);
  const mine = all.filter((r) => r.drawn_by.toLowerCase() === session.username.toLowerCase()).slice(0, times);
  const seen = new Set(opts.exclude.map((x) => x.toLowerCase()));
  for (const r of mine) {
    for (const w of r.winners) {
      if (!seen.has(w.username.toLowerCase())) {
        opts.exclude.push(w.username);
        seen.add(w.username.toLowerCase());
      }
    }
  }
  return opts;
}
// 奖品池：楼主预存奖品，开奖时自动按顺序发放（加密存储）
// 按奖品分类单独库存：{ 分类名: [奖品...] }；旧版纯数组自动归入「默认库存」
async function poolStorage(env, username) {
  const settings = await getSettings(env, username).catch(() => ({}));
  if (settings.pool_on_cf && cfCfgOf(settings)) return { settings, onCf: true };
  return { settings, onCf: false };
}
async function readPoolRaw(env, username) {
  const { settings, onCf } = await poolStorage(env, username);
  if (onCf) {
    const r = await cfKv(env, settings, "GET", "xunuo-lottery-pool:" + username.toLowerCase());
    if (r.status === 404) return null;
    if (!r.ok) throw new Error("读取你自己 CF 里的奖品池失败（" + r.status + "），检查 CF Token 和 KV 配置");
    return await r.text();
  }
  return env.LOTTERY_KV.get("pool:" + username.toLowerCase());
}
async function writePoolRaw(env, username, raw) {
  const { settings, onCf } = await poolStorage(env, username);
  if (onCf) {
    const r = await cfKv(env, settings, "PUT", "xunuo-lottery-pool:" + username.toLowerCase(), raw);
    if (!r.ok) throw new Error("写入你自己 CF 里的奖品池失败（" + r.status + "），检查 CF Token 权限");
    return;
  }
  await env.LOTTERY_KV.put("pool:" + username.toLowerCase(), raw);
}
async function getPoolCats(env, username) {
  const raw = await readPoolRaw(env, username);
  if (!raw) return {};
  try {
    const data = JSON.parse(await decryptText(env.SESSION_SECRET, raw));
    if (Array.isArray(data)) return data.length ? { "默认库存": data } : {};
    return data && typeof data === "object" ? data : {};
  } catch { return {}; }
}
async function putPoolCats(env, username, cats) {
  await writePoolRaw(env, username,
    await encryptText(env.SESSION_SECRET, JSON.stringify(cats)));
}
function poolTotal(cats) {
  return Object.values(cats).reduce((n, arr) => n + (Array.isArray(arr) ? arr.length : 0), 0);
}
function poolCatList(cats) {
  return Object.entries(cats).map(([name, arr]) => ({ name, count: Array.isArray(arr) ? arr.length : 0 }));
}
async function logPool(env, username, action, category, count, note = "") {
  try {
    const key = "pool_log:" + username.toLowerCase();
    const raw = await env.LOTTERY_KV.get(key);
    const log = raw ? JSON.parse(raw) : [];
    log.unshift({ t: new Date().toISOString(), action, category, count, note });
    await env.LOTTERY_KV.put(key, JSON.stringify(log.slice(0, 200)));
  } catch {}
}
async function takeFromPool(env, username, category, count) {
  const cats = await getPoolCats(env, username);
  const cat = category && cats[category] ? category : (cats["默认库存"] ? "默认库存" : Object.keys(cats)[0]);
  const arr = cat ? cats[cat] : [];
  if (!cat || arr.length < count) {
    return { error: `奖品池「${category || cat || "默认库存"}」只有 ${arr.length} 份，不够 ${count} 位中奖人，先去面板补充` };
  }
  const taken = arr.slice(0, count);
  cats[cat] = arr.slice(count);
  await putPoolCats(env, username, cats);
  await logPool(env, username, "发放", cat, count);
  return { prizes: taken, category: cat };
}
async function takeTiersFromPool(env, username, tiers, fallbackCategory) {
  const cats = await getPoolCats(env, username);
  const plan = tiers.map((t) => {
    const wanted = t.pool_category || fallbackCategory;
    const cat = wanted && cats[wanted] ? wanted : (cats["默认库存"] ? "默认库存" : Object.keys(cats)[0]);
    return { tier: t, cat };
  });
  const need = {};
  for (const { tier, cat } of plan) need[cat] = (need[cat] || 0) + tier.count;
  for (const [cat, n] of Object.entries(need)) {
    if (!cat || (cats[cat] || []).length < n) {
      return { error: `奖品池「${cat || "默认库存"}」只有 ${(cats[cat] || []).length} 份，不够分档发放的 ${n} 份，先去面板补充` };
    }
  }
  const prizes = [];
  for (const { tier, cat } of plan) {
    prizes.push(...cats[cat].slice(0, tier.count));
    cats[cat] = cats[cat].slice(tier.count);
  }
  await putPoolCats(env, username, cats);
  for (const [cat, n] of Object.entries(need)) await logPool(env, username, "发放", cat, n, "分档");
  return { prizes, category: plan[0]?.cat || "" };
}
async function warnPoolLow(env, username) {
  try {
    const settings = await getSettings(env, username);
    if (!settings.pool_warn) return;
    const cats = await getPoolCats(env, username);
    const low = poolCatList(cats).filter((c) => c.count < settings.pool_warn);
    if (low.length) {
      await notifyWebhook(env, username, "pool_low",
        `奖品池库存不足：${low.map((c) => `「${c.name}」只剩 ${c.count} 份`).join("，")}，低于预警线 ${settings.pool_warn} 份，去面板补充：${SITE}/panel#pool`,
        { pool_count: poolTotal(cats) });
    }
  } catch {}
}
async function handlePool(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  if (req.method === "GET") {
    const cats = await getPoolCats(env, session.username);
    return json({ ok: true, count: poolTotal(cats), categories: poolCatList(cats) });
  }
  const body = await req.json().catch(() => ({}));
  const cats = await getPoolCats(env, session.username);
  const category = String(body.category || "默认库存").trim().slice(0, 30) || "默认库存";
  if (body.action === "add") {
    const lines = String(body.text || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 500);
    if (!lines.length) return json({ ok: false, error: "先填奖品，一行一份" }, 400);
    if (!cats[category] && Object.keys(cats).length >= 20) {
      return json({ ok: false, error: "奖品分类最多 20 个" }, 400);
    }
    cats[category] = [...(cats[category] || []), ...lines].slice(0, 1000);
    await putPoolCats(env, session.username, cats);
    await logPool(env, session.username, "入库", category, lines.length);
    return json({ ok: true, count: poolTotal(cats), categories: poolCatList(cats), added: lines.length, category });
  }
  if (body.action === "create_category") {
    if (cats[category]) return json({ ok: false, error: `分类「${category}」已存在` }, 400);
    if (Object.keys(cats).length >= 20) return json({ ok: false, error: "奖品分类最多 20 个" }, 400);
    cats[category] = [];
    await putPoolCats(env, session.username, cats);
    await logPool(env, session.username, "创建分类", category, 0);
    return json({ ok: true, count: poolTotal(cats), categories: poolCatList(cats), category });
  }
  if (body.action === "clear") {
    const cleared = body.category ? (cats[category] || []).length : poolTotal(cats);
    if (body.category) delete cats[category];
    else for (const k of Object.keys(cats)) delete cats[k];
    await putPoolCats(env, session.username, cats);
    await logPool(env, session.username, "清空", body.category ? category : "全部", cleared);
    return json({ ok: true, count: poolTotal(cats), categories: poolCatList(cats) });
  }
  return json({ ok: false, error: "未知操作" }, 400);
}
async function handleDraw(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const topicId = parseTopicId(body.topic);
  if (!topicId) return json({ ok: false, error: "帖子链接不对" }, 400);
  const tiers = normalizeTiers(body.tiers);
  const count = tiers
    ? tiers.reduce((s, t) => s + t.count, 0)
    : Math.max(1, Math.min(100, parseInt(body.count, 10) || 1));
  const existing = await findDrawByTopic(env, topicId);
  if (existing) {
    return json({ ok: false, error: `这个帖子已经开过奖了，每个帖子只能抽一次。开奖结果：${SITE}/r/${existing.id}`, already_drawn: { id: existing.id, url: SITE + "/r/" + existing.id } }, 400);
  }
  try {
    const { topic, posts, op } = await fetchTopic(topicId);
    if (session.username.toLowerCase() !== op.toLowerCase()) {
      return json({ ok: false, error: `只有帖子作者 @${op} 本人能给这篇帖子开奖，你当前登录的是 @${session.username}` }, 403);
    }
    const opts = await mergeRecentWinners(env, session, await mergeBlacklist(env, session, normalizeOpts(body)), body.exclude_recent);
    const participants = await buildParticipantsAsync(env, posts, op, opts);
    if (participants.length === 0) return json({ ok: false, error: "没有符合条件的参与者，检查关键词和过滤设置" }, 400);
    const drawCount = (opts.stepAt && participants.length >= opts.stepAt && !tiers)
      ? Math.min(participants.length, count + opts.stepAdd) : count;
    if (count > participants.length) return json({ ok: false, error: `参与者只有 ${participants.length} 人，中奖人数不能超过这个数` }, 400);
    let poolPrizes = null;
    let poolCategory = "";
    if (body.use_pool) {
      const taken = tiers
        ? await takeTiersFromPool(env, session.username, tiers, String(body.pool_category || "").trim())
        : await takeFromPool(env, session.username, String(body.pool_category || "").trim(), drawCount);
      if (taken.error) return json({ ok: false, error: taken.error }, 400);
      poolPrizes = taken.prizes;
      poolCategory = taken.category;
      await warnPoolLow(env, session.username);
    }
    let committedSeed = null;
    let committedHash = null;
    if (body.seed_token) {
      try {
        committedSeed = await decryptText(env.SESSION_SECRET, String(body.seed_token));
        committedHash = await sha256Hex(committedSeed);
      } catch { committedSeed = null; }
    }
    const record = await createDraw(env, {
      topicId, topic, op, drawnBy: session.username, count: drawCount, participants, opts, tiers,
      seed: committedSeed, seedCommitment: committedHash,
      claimDays: normalizeClaimDays(body.claim_days),
      unclaimedLimit: normalizeUnclaimedLimit(body.unclaimed_limit),
      prizeDesc: String(body.prize_desc || "").trim().slice(0, 100),
      backupCount: body.backup_count, backupMode: body.backup_mode,
      extra: poolPrizes ? { from_pool: true, pool_category: poolCategory } : {},
    });
    await assignPrizes(env, record, poolPrizes || (Array.isArray(body.prizes) ? body.prizes : []));
    return json({ ok: true, id: record.id, url: SITE + "/r/" + record.id, winners: record.winners, backups: record.backups, participants: participants.map((p) => ({ floor: p.floor, username: p.username, avatar: p.avatar })), participants_count: participants.length, announce_text: announceText(record), topic_url: record.topic_url });
  } catch (e) {
    return json({ ok: false, error: e.message }, 400);
  }
}

async function createDraw(env, { topicId, topic, op, drawnBy, count, participants, opts, extra, seed, seedCommitment, tiers, claimDays, unclaimedLimit, prizeDesc, backupCount, backupMode }) {
  // 并发互斥：同一帖子同时只允许一个开奖在跑（KV 锁，60 秒过期防死锁）
  const lockKey = "lock:draw:" + topicId;
  const existingLock = await env.LOTTERY_KV.get(lockKey);
  if (existingLock && Date.now() - Number(existingLock) < 60000) {
    throw new Error("这个帖子正在开奖中，请稍等几秒再试");
  }
  const alreadyDrawn = await env.LOTTERY_KV.get("topic:" + topicId);
  if (alreadyDrawn) throw new Error("这个帖子已经开过奖了");
  await env.LOTTERY_KV.put(lockKey, String(Date.now()), { expirationTtl: 120 });
  try {
    return await createDrawInner(env, { topicId, topic, op, drawnBy, count, participants, opts, extra, seed, seedCommitment, tiers, claimDays, unclaimedLimit, prizeDesc, backupCount, backupMode });
  } finally {
    await env.LOTTERY_KV.delete(lockKey).catch(() => {});
  }
}
async function createDrawInner(env, { topicId, topic, op, drawnBy, count, participants, opts, extra, seed, seedCommitment, tiers, claimDays, unclaimedLimit, prizeDesc, backupCount, backupMode }) {
  const useSeed = seed || newSeed();
  // drand 信标随机数与种子混合出实际洗牌种子；取不到信标就用原种子
  let drand = null;
  if (opts.drand_target_round) {
    drand = await fetchDrandRound(opts.drand_target_round);
    if (!drand) throw new Error("drand 目标轮次随机数尚未产生或获取失败，暂停开奖稍后自动重试");
  } else {
    drand = await fetchDrand();
  }
  const effectiveSeed = drand ? await sha256Hex(useSeed + ":" + drand.randomness) : useSeed;
  const participantsHash = await sha256Hex(participants.map((x) => x.floor + "@" + x.username + ":" + (x.likes || 0)).join(","));
  const rulesHash = await sha256Hex(JSON.stringify(Object.keys(opts).sort().reduce((o, k) => { if (k !== "drand_target_round") o[k] = opts[k]; return o; }, { count })));
  let shuffled = opts.weighted
    ? await seededWeightedOrder(participants, effectiveSeed)
    : await seededShuffle(participants, effectiveSeed);
  if (opts.lucky) {
    // 幸运数字：回复里第一个数字与种子目标数（0-100）最接近的优先
    const target = parseInt((await sha256(effectiveSeed)).slice(0, 4), 16) % 101;
    const numOf = (x) => {
      const m = String(x.excerpt || "").match(/\d{1,3}/);
      return m ? parseInt(m[0], 10) : 999;
    };
    shuffled = [...participants].sort((a, b) =>
      Math.abs(numOf(a) - target) - Math.abs(numOf(b) - target) || a.floor - b.floor);
  }
  if (opts.tailDigit !== null && opts.tailDigit !== undefined) {
    // 尾数玩法：楼层尾号命中的排前面（按楼层顺序），其余垫后
    const byFloor = [...participants].sort((a, b) => a.floor - b.floor);
    shuffled = [
      ...byFloor.filter((x) => x.floor % 10 === opts.tailDigit),
      ...byFloor.filter((x) => x.floor % 10 !== opts.tailDigit),
    ];
  }
  const backupsWanted = Math.max(0, Math.min(10, parseInt(backupCount, 10) || 0));
  let winners;
  const backups = [];
  if (tiers && tiers.length) {
    // 分档：每档中奖人后紧跟该档替补，顺序全由洗牌决定
    winners = [];
    let idx = 0;
    for (const t of tiers) {
      const group = shuffled.slice(idx, idx + t.count).sort((a, b) => a.floor - b.floor);
      for (const w of group) winners.push({ ...w, tier: t.name });
      idx += t.count;
      for (const b of shuffled.slice(idx, idx + backupsWanted)) {
        backups.push({ floor: b.floor, username: b.username, avatar: b.avatar, tier: t.name, status: "waiting" });
      }
      idx += backupsWanted;
    }
  } else {
    winners = shuffled.slice(0, count).sort((a, b) => a.floor - b.floor);
    for (const b of shuffled.slice(count, count + backupsWanted)) {
      backups.push({ floor: b.floor, username: b.username, avatar: b.avatar, tier: null, status: "waiting" });
    }
  }
  if (opts.team && winners.length) {
    // 组队：每位中奖人带上楼层相邻的下一位参与者（队友），一人只进一队
    const byFloor = [...participants].sort((a, b) => a.floor - b.floor);
    const taken = new Set(winners.map((w) => w.username.toLowerCase()));
    const expanded = [];
    for (const w of winners) {
      expanded.push(w);
      const mate = byFloor.find((x) => x.floor > w.floor && !taken.has(x.username.toLowerCase()));
      if (mate) {
        taken.add(mate.username.toLowerCase());
        expanded.push({ ...mate, tier: w.tier || null, team_mate_of: w.username });
      }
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
  const listHash = b64url(await sha256(JSON.stringify(participants.map((p) => [p.floor, p.username]))));
  const id = randStr(9).replace(/[^a-zA-Z0-9]/g, "").slice(0, 8).toLowerCase();
  const record = {
    id, topic_id: topicId, topic_title: topic.title,
    topic_url: `${FORUM}/t/topic/${topicId}`,
    op, drawn_by: drawnBy,
    count: winners.length, participants_count: participants.length,
    participants, winners, opts, list_hash: listHash,
    created_at: new Date().toISOString(),
    ...(extra || {}),
    tiers: tiers || null,
    seed: useSeed,
    seed_commitment: seedCommitment || null,
    drand_round: drand ? drand.round : null,
    drand_randomness: drand ? drand.randomness : null,
    drand_ok: !!drand,
    participants_hash: participantsHash,
    manifest_hash: await sha256Hex(JSON.stringify({ v: 1, participants_hash: participantsHash, rules_hash: rulesHash, seed_commitment: opts.seed_commitment || null, drand_round: drand?.round || null })),
    rules_hash: rulesHash,
    prize_desc: prizeDesc || "",
    backups,
    predict_hits: predictHits,
    backup_mode: backups.length ? (backupMode === "manual" ? "manual" : "auto") : null,
    winner_history: [],
    claim_days: claimDays || 0,
    claim_deadline: null,
    unclaimed_limit: unclaimedLimit || 0,
  };
  await env.LOTTERY_KV.put("draw:" + id, JSON.stringify(record));
  await addDrawIndex(env, id);
  for (const w of winners) {
    await pushNotify(env, w.username, `🎉 你在「${topic.title}」中奖了，去领取奖品`, "/r/" + id);
  }
  await env.LOTTERY_KV.put("topic:" + topicId, id);
  if (backups.length && record.backup_mode === "auto" && claimDays > 0) {
    await replaceIndexAdd(env, id);
  }
  return record;
}
// ---------- 补抽替补 ----------
// 替补顺序开奖时由洗牌定好并公布。中奖人作废/过期未领时，
// 同档第一位等待中的替补顶上，奖品转给他，领取期限重新计时。
async function replaceIndexAdd(env, drawId) {
  const raw = await env.LOTTERY_KV.get("replace:index");
  let idx = [];
  try { idx = raw ? JSON.parse(raw) : []; } catch {}
  if (!Array.isArray(idx)) idx = [];
  if (!idx.includes(drawId)) {
    idx.push(drawId);
    await env.LOTTERY_KV.put("replace:index", JSON.stringify(idx));
  }
}
async function replaceIndexRemove(env, drawId) {
  const raw = await env.LOTTERY_KV.get("replace:index");
  if (!raw) return;
  let idx;
  try { idx = JSON.parse(raw); } catch { return; }
  if (!Array.isArray(idx)) return;
  const next = idx.filter((x) => x !== drawId);
  if (next.length !== idx.length) await env.LOTTERY_KV.put("replace:index", JSON.stringify(next));
}
// 把 outWinner 移出中奖名单并顺延替补。kind: voided（楼主作废）/ expired（过期未领）
// 调用前 record 已读出；本函数负责改 record、转奖品、同步未领记录、落库。
async function replaceWinner(env, record, outUsername, kind, reason) {
  const wi = record.winners.findIndex((w) => w.username.toLowerCase() === outUsername.toLowerCase());
  if (wi < 0) return { error: "这个人不在中奖名单里" };
  const out = record.winners[wi];
  if (record.claimed?.[out.username]) return { error: "奖品已领取，不能作废或顺延" };
  const backup = (record.backups || []).find((b) =>
    b.status === "waiting" && (b.tier || null) === (out.tier || null));
  // 奖品转移
  let prizes = {};
  if (record.prizes_enc) {
    try { prizes = JSON.parse(await decryptText(env.SESSION_SECRET, record.prizes_enc)); } catch {}
  }
  const prizeText = prizes[out.username] || "";
  delete prizes[out.username];
  record.winners.splice(wi, 1);
  record.winner_history = record.winner_history || [];
  const hist = {
    username: out.username, floor: out.floor, tier: out.tier || null,
    status: kind, reason: reason || "", at: new Date().toISOString(),
    replaced_by: backup ? backup.username : null,
  };
  record.winner_history.push(hist);
  let promoted = null;
  if (backup) {
    backup.status = "promoted";
    backup.promoted_at = new Date().toISOString();
    backup.for_username = out.username;
    promoted = {
      floor: backup.floor, username: backup.username, avatar: backup.avatar,
      excerpt: "", likes: 0, tier: backup.tier || undefined,
      promoted_from_backup: true,
      claim_deadline: record.claim_days > 0
        ? new Date(Date.now() + record.claim_days * 86400000).toISOString() : null,
    };
    if (!promoted.tier) delete promoted.tier;
    record.winners.push(promoted);
    record.winners.sort((a, b) => a.floor - b.floor);
    if (prizeText) prizes[backup.username] = prizeText;
  }
  record.count = record.winners.length;
  if (Object.keys(prizes).length) {
    record.prizes_enc = await encryptText(env.SESSION_SECRET, JSON.stringify(prizes));
  } else {
    delete record.prizes_enc;
  }
  await env.LOTTERY_KV.put("draw:" + record.id, JSON.stringify(record));
  // 未领记录：移除原中奖人，给替补登记
  const outStats = await getUserStats(env, out.username);
  outStats.unclaimed = outStats.unclaimed.filter((e) => e.draw_id !== record.id);
  await putUserStats(env, out.username, outStats);
  if (promoted && prizeText) await syncUnclaimed(env, record, { [promoted.username]: prizeText });
  const stillWaiting = (record.backups || []).some((b) => b.status === "waiting");
  if (!stillWaiting) await replaceIndexRemove(env, record.id);
  await notifyWebhook(env, record.drawn_by, "replaced",
    `抽奖替补顺延：@${out.username} ${kind === "voided" ? "被作废" : "过期未领"}${reason ? `（${reason}）` : ""}` +
    (promoted ? `，替补 @${promoted.username} 顶上` : "，没有替补可顶") +
    `。结果：${SITE}/r/${record.id}`,
    { draw_id: record.id, out: out.username, promoted: promoted?.username || null });
  return { ok: true, promoted: promoted ? promoted.username : null };
}
async function handleVoidWinner(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const reason = String(body.reason || "").trim().slice(0, 100);
  if (!reason) return json({ ok: false, error: "作废必须填原因，原因会公开显示在结果页" }, 400);
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  if (record.drawn_by.toLowerCase() !== session.username.toLowerCase()) {
    return json({ ok: false, error: "只有开奖人本人能作废中奖人" }, 403);
  }
  const r = await replaceWinner(env, record, String(body.username || ""), "voided", reason);
  if (r.error) return json({ ok: false, error: r.error }, 400);
  return json({ ok: true, promoted: r.promoted });
}
async function pushNotify(env, username, text, link = "") {
  try {
    const key = "notify:" + username.toLowerCase();
    const raw = await env.LOTTERY_KV.get(key);
    const list = raw ? JSON.parse(raw) : [];
    list.unshift({ t: new Date().toISOString(), text, link, read: false });
    await env.LOTTERY_KV.put(key, JSON.stringify(list.slice(0, 50)));
  } catch {}
}
async function handleNotifications(env, req) {
  const session = await getSession(env, req);
  if (!session) return html(page("请先登录", `<p>先<a href="/login">用论坛账号登录</a>再看通知。</p>`), 401);
  const key = "notify:" + session.username.toLowerCase();
  const raw = await env.LOTTERY_KV.get(key);
  const list = raw ? JSON.parse(raw) : [];
  const rows = list.length ? list.map((n) => `<div class="card" style="${n.read ? "opacity:.65" : ""}">
    <div>${n.link ? `<a href="${esc(n.link)}">${esc(n.text)}</a>` : esc(n.text)}</div>
    <p class="muted">${esc(fmtBJ(n.t))}${n.read ? "" : " · 未读"}</p></div>`).join("")
    : `<div class="card"><p class="muted">暂无通知。中奖、替补顺延、奖品快过期、订阅的楼主开新抽奖，都会通知到这里。</p></div>`;
  if (list.some((n) => !n.read)) {
    await env.LOTTERY_KV.put(key, JSON.stringify(list.map((n) => ({ ...n, read: true }))));
  }
  return html(page("通知中心", `<h1>通知<span class="gold">中心</span></h1><div class="sub">中奖与抽奖动态</div>${navHtml("notify", userNav(session))}${rows}`));
}
async function handleFollow(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const host = String(body.host || "").trim().toLowerCase().slice(0, 60);
  if (!host) return json({ ok: false, error: "缺少楼主用户名" }, 400);
  if (host === session.username.toLowerCase()) return json({ ok: false, error: "不能订阅自己" }, 400);
  const key = "follow:" + host;
  const raw = await env.LOTTERY_KV.get(key);
  let list = raw ? JSON.parse(raw) : [];
  const me = session.username.toLowerCase();
  const following = !list.includes(me);
  list = following ? [...list, me].slice(0, 500) : list.filter((u) => u !== me);
  await env.LOTTERY_KV.put(key, JSON.stringify(list));
  const mySettings = await getSettings(env, session.username);
  const hosts = new Set(mySettings.follow_hosts || []);
  if (following) hosts.add(host); else hosts.delete(host);
  mySettings.follow_hosts = [...hosts].slice(0, 100);
  await env.LOTTERY_KV.put("settings:" + session.username.toLowerCase(), JSON.stringify(mySettings));
  return json({ ok: true, following });
}
async function notifyFollowers(env, host, text) {
  try {
    const raw = await env.LOTTERY_KV.get("follow:" + host.toLowerCase());
    if (!raw) return;
    const list = JSON.parse(raw);
    for (const user of list.slice(0, 50)) {
      const settings = await getSettings(env, user).catch(() => ({}));
      await sendTelegram(env, settings, text).catch(() => {});
      await pushNotify(env, user, text.replace(/\n/g, " "), "");
    }
  } catch {}
}
async function handleConfirmReceipt(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  const winner = record.winners.find((w) => w.username.toLowerCase() === session.username.toLowerCase());
  if (!winner) return json({ ok: false, error: "你不在中奖名单里" }, 400);
  if (!record.claimed?.[winner.username]) return json({ ok: false, error: "先领取奖品再确认" }, 400);
  record.confirmed = record.confirmed || {};
  record.confirmed[winner.username] = new Date().toISOString();
  await env.LOTTERY_KV.put("draw:" + id, JSON.stringify(record));
  await notifyWebhook(env, record.drawn_by, "claimed",
    `@${winner.username} 已确认收到奖品：${SITE}/r/${record.id}`, { draw_id: record.id });
  return json({ ok: true });
}
async function handleGiveUp(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  const winner = record.winners.find((w) => w.username.toLowerCase() === session.username.toLowerCase());
  if (!winner) return json({ ok: false, error: "你不在中奖名单里" }, 400);
  if (record.claimed?.[winner.username]) return json({ ok: false, error: "奖品已领取，不能放弃" }, 400);
  const r = await replaceWinner(env, record, winner.username, "voided", "中奖人主动放弃");
  if (r.error) return json({ ok: false, error: r.error }, 400);
  await notifyWebhook(env, record.drawn_by, "replaced",
    `中奖人 @${winner.username} 主动放弃奖品${r.promoted ? `，替补 @${r.promoted.username} 已顶上` : "，无替补顶上"}：${SITE}/r/${record.id}`, { draw_id: record.id });
  return json({ ok: true, promoted: r.promoted });
}
async function handlePromoteBackup(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  if (record.drawn_by.toLowerCase() !== session.username.toLowerCase()) {
    return json({ ok: false, error: "只有开奖人本人能顺延替补" }, 403);
  }
  const winner = record.winners.find((w) => w.username.toLowerCase() === String(body.username || "").toLowerCase());
  if (!winner) return json({ ok: false, error: "这个人不在中奖名单里" }, 400);
  const deadline = winner.claim_deadline || record.claim_deadline;
  if (!deadline || Date.now() <= Date.parse(deadline)) {
    return json({ ok: false, error: "还没过领取期限，不能顺延（要提前换人请用作废并填原因）" }, 400);
  }
  const r = await replaceWinner(env, record, winner.username, "expired", "过期未领取");
  if (r.error) return json({ ok: false, error: r.error }, 400);
  return json({ ok: true, promoted: r.promoted });
}
// 自动顺延：定时任务顺带检查 replace:index 里的抽奖
async function processAutoReplacements(env) {
  const raw = await env.LOTTERY_KV.get("replace:index");
  if (!raw) return;
  let idx;
  try { idx = JSON.parse(raw); } catch { return; }
  if (!Array.isArray(idx) || !idx.length) return;
  for (const drawId of idx.slice(0, 20)) {
    const v = await env.LOTTERY_KV.get("draw:" + drawId);
    if (!v) { await replaceIndexRemove(env, drawId); continue; }
    const record = JSON.parse(v);
    if (record.backup_mode !== "auto") { await replaceIndexRemove(env, drawId); continue; }
    let changed = true;
    while (changed) {
      changed = false;
      const expiredWinner = record.winners.find((w) => {
        if (record.claimed?.[w.username]) return false;
        const dl = w.claim_deadline || record.claim_deadline;
        return dl && Date.now() > Date.parse(dl) &&
          (record.backups || []).some((b) => b.status === "waiting" && (b.tier || null) === (w.tier || null));
      });
      if (expiredWinner) {
        const r = await replaceWinner(env, record, expiredWinner.username, "expired", "过期未领取");
        changed = !r.error;
      }
    }
    const stillWaiting = (record.backups || []).some((b) => b.status === "waiting");
    const anyUnclaimed = record.winners.some((w) => !record.claimed?.[w.username]);
    if (!stillWaiting || !anyUnclaimed) await replaceIndexRemove(env, drawId);
  }
}
// 提前填的奖品按中奖名单顺序分配，加密存入开奖记录，中奖人自助领取。
async function assignPrizes(env, record, prizeList) {
  const prizes = {};
  record.winners.forEach((w, i) => {
    const text = String(prizeList[i] || "").trim();
    if (text) prizes[w.username] = text;
  });
  if (!Object.keys(prizes).length) return;
  record.prizes_enc = await encryptText(env.SESSION_SECRET, JSON.stringify(prizes));
  if (record.claim_days > 0) {
    record.claim_deadline = new Date(Date.now() + record.claim_days * 86400000).toISOString();
  }
  await env.LOTTERY_KV.put("draw:" + record.id, JSON.stringify(record));
  await syncUnclaimed(env, record, prizes);
  if (record.claim_days > 0 && record.from_pool) {
    const rawIdx = await env.LOTTERY_KV.get("recycle:index");
    const idx = rawIdx ? JSON.parse(rawIdx) : [];
    if (!idx.includes(record.id)) {
      idx.push(record.id);
      await env.LOTTERY_KV.put("recycle:index", JSON.stringify(idx.slice(-200)));
    }
  }
}
async function processExpiryReminders(env) {
  const records = await listDrawRecords(env, 100);
  const now = Date.now();
  for (const r of records) {
    let changed = false;
    for (const w of r.winners || []) {
      const deadline = w.claim_deadline || r.claim_deadline;
      if (!deadline || r.claimed?.[w.username] || w.reminded) continue;
      const left = Date.parse(deadline) - now;
      if (left > 0 && left < 86400000) {
        w.reminded = true;
        changed = true;
        await pushNotify(env, w.username, `⏰ 你在「${r.topic_title}」的奖品快过期了，尽快领取`, "/r/" + r.id);
        const settings = await getSettings(env, w.username).catch(() => ({}));
        await sendTelegram(env, settings, `⏰ 奖品快过期：${r.topic_title}\n${SITE}/r/${r.id}`).catch(() => {});
      }
    }
    if (changed) await env.LOTTERY_KV.put("draw:" + r.id, JSON.stringify(r));
  }
}
async function processRecycle(env) {
  const raw = await env.LOTTERY_KV.get("recycle:index");
  if (!raw) return;
  let idx;
  try { idx = JSON.parse(raw); } catch { return; }
  if (!Array.isArray(idx) || !idx.length) return;
  const keep = [];
  for (const drawId of idx.slice(0, 20)) {
    const v = await env.LOTTERY_KV.get("draw:" + drawId);
    if (!v) continue;
    const record = JSON.parse(v);
    if (!record.from_pool || !record.prizes_enc) continue;
    let prizes = {};
    try { prizes = JSON.parse(await decryptText(env.SESSION_SECRET, record.prizes_enc)); } catch { continue; }
    let changed = false;
    let pending = false;
    for (const w of record.winners) {
      if (record.claimed?.[w.username] || w.recycled || !prizes[w.username]) continue;
      const dl = w.claim_deadline || record.claim_deadline;
      if (!dl) continue;
      if (Date.now() <= Date.parse(dl)) { pending = true; continue; }
      const hasBackup = (record.backups || []).some((b) => b.status === "waiting" && (b.tier || null) === (w.tier || null));
      if (hasBackup) { pending = true; continue; }
      // 过期未领且无替补：回收回奖品池原分类
      const cats = await getPoolCats(env, record.drawn_by);
      const cat = record.pool_category || "默认库存";
      cats[cat] = [...(cats[cat] || []), prizes[w.username]];
      await putPoolCats(env, record.drawn_by, cats);
      await logPool(env, record.drawn_by, "回收", cat, 1, `过期未领 @${w.username}`);
      delete prizes[w.username];
      w.recycled = true;
      changed = true;
      await notifyWebhook(env, record.drawn_by, "pool_low",
        `奖品已回收：@${w.username} 过期未领取，奖品已退回「${cat}」库存。`, { draw_id: record.id });
    }
    if (changed) {
      if (Object.keys(prizes).length) record.prizes_enc = await encryptText(env.SESSION_SECRET, JSON.stringify(prizes));
      else delete record.prizes_enc;
      await env.LOTTERY_KV.put("draw:" + record.id, JSON.stringify(record));
      await syncUnclaimed(env, record, prizes);
    }
    if (pending) keep.push(drawId);
  }
  const rest = idx.slice(20);
  const next = [...keep, ...rest];
  if (next.length !== idx.length) await env.LOTTERY_KV.put("recycle:index", JSON.stringify(next));
}
// 自动开奖触发方式：count=满人数，time=到时间，either=先到为准。
function parseAutoTrigger(body, fallback = {}) {
  const mode = ["count", "time", "either"].includes(body.mode) ? body.mode : (fallback.mode || "count");
  let threshold = parseInt(body.threshold, 10) || fallback.threshold || 0;
  let drawAt = null;
  if (mode !== "count") {
    const t = Date.parse(body.draw_at || fallback.draw_at || "");
    if (!t || t <= Date.now()) return { error: "开奖时间要填未来的时间" };
    if (t > Date.now() + 60 * 86400000) return { error: "开奖时间不能超过 60 天后" };
    drawAt = new Date(t).toISOString();
  }
  if (mode !== "time") {
    if (threshold < 2) return { error: "自动开奖人数至少填 2" };
  } else {
    threshold = null;
  }
  return { mode, threshold, draw_at: drawAt };
}
// 自动开奖：满人数 / 到时间 / 先到为准，自动抽取。
async function handleAutoDrawCreate(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const topicId = parseTopicId(body.topic);
  if (!topicId) return json({ ok: false, error: "帖子链接不对" }, 400);
  const tiers = normalizeTiers(body.tiers);
  const count = tiers
    ? tiers.reduce((s, t) => s + t.count, 0)
    : Math.max(1, Math.min(100, parseInt(body.count, 10) || 1));
  const trigger = parseAutoTrigger(body);
  if (trigger.error) return json({ ok: false, error: trigger.error }, 400);
  if (trigger.threshold && count > trigger.threshold) {
    return json({ ok: false, error: "中奖人数不能超过自动开奖人数" }, 400);
  }
  const existing = await findDrawByTopic(env, topicId);
  if (existing) return json({ ok: false, error: `这个帖子已经开过奖了。开奖结果：${SITE}/r/${existing.id}` }, 400);
  if (await env.LOTTERY_KV.get("auto:" + topicId)) {
    return json({ ok: false, error: "这个帖子已经设置了自动开奖，先取消再重新设置" }, 400);
  }
  try {
    const { topic, posts, op } = await fetchTopic(topicId);
    if (session.username.toLowerCase() !== op.toLowerCase()) {
      return json({ ok: false, error: `只有帖子作者 @${op} 本人能设置自动开奖` }, 403);
    }
    const opts = await mergeRecentWinners(env, session, await mergeBlacklist(env, session, normalizeOpts(body)), body.exclude_recent);
    const participants = await buildParticipantsAsync(env, posts, op, opts);
    let prizeList = (Array.isArray(body.prizes) ? body.prizes : [])
      .slice(0, count).map((p) => String(p || "").trim());
    let fromPool = false;
    let poolCategory = "";
    if (body.use_pool) {
      const taken = tiers
        ? await takeTiersFromPool(env, session.username, tiers, String(body.pool_category || "").trim())
        : await takeFromPool(env, session.username, String(body.pool_category || "").trim(), drawCount);
      if (taken.error) return json({ ok: false, error: taken.error }, 400);
      prizeList = taken.prizes;
      poolCategory = taken.category;
      await warnPoolLow(env, session.username);
      fromPool = true;
    }
    const seed = newSeed();
    const auto = {
      topic_id: topicId, topic_title: topic.title, op,
      created_by: session.username, count,
      mode: trigger.mode, threshold: trigger.threshold, draw_at: trigger.draw_at,
      tiers, claim_days: normalizeClaimDays(body.claim_days),
      unclaimed_limit: normalizeUnclaimedLimit(body.unclaimed_limit),
      prize_desc: String(body.prize_desc || "").trim().slice(0, 100),
      backup_count: Math.max(0, Math.min(10, parseInt(body.backup_count, 10) || 0)),
      backup_mode: body.backup_mode === "manual" ? "manual" : "auto",
      opts,
      current: participants.length,
      prizes_enc: prizeList.some(Boolean)
        ? await encryptText(env.SESSION_SECRET, JSON.stringify(prizeList)) : "",
      from_pool: fromPool, pool_category: poolCategory,
      seed_enc: await encryptText(env.SESSION_SECRET, seed),
      seed_commitment: await sha256Hex(seed),
      drand_target_round: await (async () => { const d = await fetchDrand(); return d ? d.round + 100 : null; })(),
      created_at: new Date().toISOString(),
      last_checked_at: new Date().toISOString(),
    };
    await env.LOTTERY_KV.put("auto:" + topicId, JSON.stringify(auto));
    await autoIndexAdd(env, topicId);
    // 设置时已经满足条件就立刻开奖
    await notifyFollowers(env, session.username,
      `🎲 你订阅的 @${session.username} 开了新抽奖：${topic.title}\n${SITE}/join/${topicId}`);
    const drawn = await maybeAutoDraw(env, auto);
    if (drawn) return json({ ok: true, drawn: true, id: drawn.id, url: SITE + "/r/" + drawn.id, current: participants.length, threshold: trigger.threshold, draw_at: trigger.draw_at });
    return json({ ok: true, drawn: false, current: participants.length, threshold: trigger.threshold, draw_at: trigger.draw_at, mode: trigger.mode });
  } catch (e) {
    return json({ ok: false, error: e.message }, 400);
  }
}
async function handleAutoDrawUpdate(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const topicId = parseTopicId(body.topic);
  if (!topicId) return json({ ok: false, error: "帖子链接不对" }, 400);
  const raw = await env.LOTTERY_KV.get("auto:" + topicId);
  if (!raw) return json({ ok: false, error: "这个帖子没有待开奖的自动抽奖" }, 404);
  const auto = JSON.parse(raw);
  if (auto.created_by.toLowerCase() !== session.username.toLowerCase()) {
    return json({ ok: false, error: "只有设置人本人能修改" }, 403);
  }
  const tiers = body.tiers !== undefined ? normalizeTiers(body.tiers) : (auto.tiers || null);
  const count = tiers
    ? tiers.reduce((s, t) => s + t.count, 0)
    : Math.max(1, Math.min(100, parseInt(body.count, 10) || auto.count));
  const trigger = parseAutoTrigger(body, auto);
  if (trigger.error) return json({ ok: false, error: trigger.error }, 400);
  if (trigger.threshold && count > trigger.threshold) {
    return json({ ok: false, error: "中奖人数不能超过自动开奖人数" }, 400);
  }
  auto.count = count;
  auto.mode = trigger.mode;
  auto.threshold = trigger.threshold;
  auto.draw_at = trigger.draw_at;
  auto.tiers = tiers;
  if (body.claim_days !== undefined) auto.claim_days = normalizeClaimDays(body.claim_days);
  if (body.unclaimed_limit !== undefined) auto.unclaimed_limit = normalizeUnclaimedLimit(body.unclaimed_limit);
  if (body.prize_desc !== undefined) auto.prize_desc = String(body.prize_desc || "").trim().slice(0, 100);
  if (body.backup_count !== undefined) auto.backup_count = Math.max(0, Math.min(10, parseInt(body.backup_count, 10) || 0));
  if (body.backup_mode !== undefined) auto.backup_mode = body.backup_mode === "manual" ? "manual" : "auto";
  auto.opts = await mergeRecentWinners(env, session, await mergeBlacklist(env, session, normalizeOpts(body)), body.exclude_recent);
  const prizeList = (Array.isArray(body.prizes) ? body.prizes : [])
    .slice(0, count).map((p) => String(p || "").trim());
  auto.prizes_enc = prizeList.some(Boolean)
    ? await encryptText(env.SESSION_SECRET, JSON.stringify(prizeList)) : "";
  await env.LOTTERY_KV.put("auto:" + topicId, JSON.stringify(auto));
  await autoIndexAdd(env, topicId);
  const drawn = await maybeAutoDraw(env, auto);
  if (drawn) return json({ ok: true, drawn: true, id: drawn.id, url: SITE + "/r/" + drawn.id });
  return json({ ok: true, drawn: false, current: auto.current, threshold: auto.threshold, draw_at: auto.draw_at, mode: auto.mode });
}
async function handleAutoDrawCancel(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const topicId = parseTopicId(body.topic);
  if (!topicId) return json({ ok: false, error: "帖子链接不对" }, 400);
  const raw = await env.LOTTERY_KV.get("auto:" + topicId);
  if (!raw) return json({ ok: false, error: "这个帖子没有待开奖的自动抽奖" }, 404);
  const auto = JSON.parse(raw);
  if (auto.created_by.toLowerCase() !== session.username.toLowerCase()) {
    return json({ ok: false, error: "只有设置人本人能取消" }, 403);
  }
  if (auto.from_pool && auto.prizes_enc) {
    try {
      const back = JSON.parse(await decryptText(env.SESSION_SECRET, auto.prizes_enc)).filter(Boolean);
      if (back.length) {
        const cats = await getPoolCats(env, session.username);
        const cat = auto.pool_category || "默认库存";
        cats[cat] = [...back, ...(cats[cat] || [])];
        await putPoolCats(env, session.username, cats);
        await logPool(env, session.username, "退回", cat, back.length, "取消自动开奖");
      }
    } catch {}
  }
  await env.LOTTERY_KV.delete("auto:" + topicId);
  await autoIndexRemove(env, topicId);
  return json({ ok: true });
}
// 待自动开奖索引：auto:index 存 topic_id 字符串数组。
// 定时任务每分钟只读这个键（read 额度 10 万/天），没待开奖就不 list
// （list 额度只有 1000/天，每分钟 list 一次一天 1440 次会超）。
async function autoIndexEnsure(env) {
  const raw = await env.LOTTERY_KV.get("auto:index");
  if (raw !== null) {
    try { const a = JSON.parse(raw); return Array.isArray(a) ? a.map(String) : []; } catch { return []; }
  }
  // 首次运行（升级后）：list 一次把已有待开奖收进索引，之后不再 list
  const list = await env.LOTTERY_KV.list({ prefix: "auto:", limit: 100 });
  const idx = list.keys.map((k) => k.name.slice(5)).filter((id) => id !== "index");
  await env.LOTTERY_KV.put("auto:index", JSON.stringify(idx));
  return idx;
}
async function autoIndexAdd(env, topicId) {
  const id = String(topicId);
  const idx = await autoIndexEnsure(env);
  if (!idx.includes(id)) {
    idx.push(id);
    await env.LOTTERY_KV.put("auto:index", JSON.stringify(idx));
  }
}
async function autoIndexRemove(env, topicId) {
  const id = String(topicId);
  const raw = await env.LOTTERY_KV.get("auto:index");
  if (raw === null) return;
  let idx;
  try { idx = JSON.parse(raw); } catch { return; }
  if (!Array.isArray(idx)) return;
  const next = idx.map(String).filter((x) => x !== id);
  if (next.length !== idx.length) {
    await env.LOTTERY_KV.put("auto:index", JSON.stringify(next));
  }
}
async function maybeAutoDraw(env, auto) {
  const existing = await findDrawByTopicIndex(env, auto.topic_id);
  if (existing) { await env.LOTTERY_KV.delete("auto:" + auto.topic_id); await autoIndexRemove(env, auto.topic_id); return existing; }
  const dueSoon = auto.draw_at && Date.now() >= Date.parse(auto.draw_at);
  if (!dueSoon && auto.stream_len !== undefined && auto.last_full_at
      && Date.now() - Date.parse(auto.last_full_at) < 600000) {
    try {
      const head = await (await fetch(`${FORUM}/t/${auto.topic_id}.json`, { headers: { Accept: "application/json" } })).json();
      const streamLen = head.post_stream?.stream?.length;
      if (streamLen === auto.stream_len) return null; // 回复数没变，10 分钟内不重复拉全帖
    } catch {}
  }
  const { topic, posts, op } = await fetchTopic(auto.topic_id);
  auto.stream_len = topic.post_stream?.stream?.length;
  auto.last_full_at = new Date().toISOString();
  const participants = await buildParticipantsAsync(env, posts, op, auto.opts);
  const prevCurrent = auto.current;
  auto.current = participants.length;
  if (participants.length !== prevCurrent) {
    auto.history = [...(auto.history || []), { t: new Date().toISOString(), c: participants.length }].slice(-100);
  }
  auto.last_checked_at = new Date().toISOString();
  const full = auto.threshold && participants.length >= auto.threshold;
  const due = auto.draw_at && Date.now() >= Date.parse(auto.draw_at);
  if (!full && !due) {
    // 填了自己 CF Key 的楼主：进度写他自己的 KV，不占本站额度，可每分钟查
    const hostSettings = await getSettings(env, auto.created_by).catch(() => ({}));
    if (cfCfgOf(hostSettings)) {
      await cfKv(env, hostSettings, "PUT", "xunuo-lottery-progress:" + auto.topic_id,
        JSON.stringify({ current: participants.length, last_checked_at: auto.last_checked_at, history: auto.history || [] })).catch(() => {});
      return null;
    }
    // 人数没变就不写回 KV：每分钟写一次会把写入额度（1000/天）烧完
    if (participants.length !== prevCurrent) {
      await env.LOTTERY_KV.put("auto:" + auto.topic_id, JSON.stringify(auto));
    }
    return null;
  }
  if (participants.length === 0) {
    // 到时间了没人参与，自动开奖作废
    await env.LOTTERY_KV.delete("auto:" + auto.topic_id);
    await autoIndexRemove(env, auto.topic_id);
    return null;
  }
  // 满人数只取最先达到门槛的前 threshold 名；到时间没满则全部参与者进池
  const pool = auto.threshold ? participants.slice(0, auto.threshold) : participants;
  let seed = null;
  if (auto.seed_enc) {
    try { seed = await decryptText(env.SESSION_SECRET, auto.seed_enc); } catch {}
  }
  const record = await createDraw(env, {
    topicId: auto.topic_id, topic, op, drawnBy: auto.created_by,
    count: auto.count, participants: pool, opts: { ...auto.opts, drand_target_round: auto.drand_target_round || null },
    extra: { auto: true, threshold: auto.threshold, mode: auto.mode || "count", draw_at: auto.draw_at || null, from_pool: !!auto.from_pool, pool_category: auto.pool_category || "" },
    seed, seedCommitment: auto.seed_commitment || null,
    tiers: auto.tiers || null,
    claimDays: auto.claim_days || 0,
    unclaimedLimit: auto.unclaimed_limit || 0,
    prizeDesc: auto.prize_desc || "",
    backupCount: auto.backup_count || 0,
    backupMode: auto.backup_mode || "auto",
  });
  if (auto.prizes_enc) {
    let assigned = false;
    for (let attempt = 0; attempt < 2 && !assigned; attempt++) {
      try {
        const prizeList = JSON.parse(await decryptText(env.SESSION_SECRET, auto.prizes_enc));
        await assignPrizes(env, record, prizeList);
        assigned = true;
      } catch {}
    }
    if (!assigned) {
      // 分配失败不静默：奖品密文留在记录上可恢复，并通知楼主手动处理
      record.prize_assign_failed = true;
      record.prizes_enc = auto.prizes_enc;
      await env.LOTTERY_KV.put("draw:" + record.id, JSON.stringify(record));
      await pushNotify(env, auto.created_by, "⚠️ 自动开奖奖品分配失败，请到结果页手动填奖品：" + record.topic_title, "/r/" + record.id).catch(() => {});
    }
  }
  await env.LOTTERY_KV.delete("auto:" + auto.topic_id);
  await autoIndexRemove(env, auto.topic_id);
  await notifyWebhook(env, auto.created_by, "auto_drawn",
    `自动开奖完成：${record.topic_title}，参与 ${record.participants_count} 人，中奖 ${record.winners.map((w) => "@" + w.username).join(" ")}。结果：${SITE}/r/${record.id}`,
    { draw_id: record.id, topic_id: record.topic_id });
  return record;
}
async function runAutoDraws(env) {
  await processAutoReplacements(env).catch(() => {});
  await processRecycle(env).catch(() => {});
  await processExpiryReminders(env).catch(() => {});
  const idx = await autoIndexEnsure(env);
  if (!idx.length) return; // 没待开奖：只读了索引键，不 list
  // 分批轮查：同时待开奖越多，每帖检查间隔越长（最多 2 小时查一次），
  // 保证单次运行请求数不超免费版上限（50/次），满人后 2 小时内开奖。
  // 待开奖 ≤10 个时每分钟全查；之后按批轮换，约 1200 个同时跑也能兜住。
  const slots = Math.min(120, Math.max(1, Math.ceil(idx.length / 10)));
  const minuteEpoch = Math.floor(Date.now() / 60000);
  const slot = minuteEpoch % slots;
  let batch = idx.filter((id) => Number(id) % slots === slot);
  // 填了自己 CF Key 的楼主不受轮转限制：每分钟都查（进度写他自己的 KV）
  // 为此每轮要读全部待开奖记录判断楼主，只读不写，读额度充足
  const settingsCache = new Map();
  const priority = [];
  const records = new Map();
  for (const topicId of idx) {
    const raw = await env.LOTTERY_KV.get("auto:" + topicId);
    if (!raw) continue;
    let auto;
    try { auto = JSON.parse(raw); } catch { continue; }
    records.set(topicId, auto);
    const host = (auto.created_by || "").toLowerCase();
    if (!settingsCache.has(host)) {
      settingsCache.set(host, await getSettings(env, auto.created_by).catch(() => ({})));
    }
    const hostSettings = settingsCache.get(host);
    if (cfCfgOf(hostSettings)) {
      const interval = hostSettings.check_interval_min || 1;
      if (minuteEpoch % interval === 0) priority.push(topicId);
    }
  }
  const prioritySet = new Set(priority.slice(0, 20));
  batch = batch.filter((id) => !prioritySet.has(id));
  // 轮换批内顺序：万一单批超请求上限，被跳过的下轮优先，不会一直轮不到
  if (batch.length) {
    const start = minuteEpoch % batch.length;
    batch = batch.slice(start).concat(batch.slice(0, start));
  }
  for (const topicId of [...prioritySet, ...batch]) {
    const auto = records.get(topicId);
    if (!auto) { await autoIndexRemove(env, topicId); continue; }
    try { await maybeAutoDraw(env, auto); } catch {}
  }
}

// 公布名单文本，复制贴回论坛抽奖帖公示。
function announceText(r) {
  const time = new Date(r.created_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
  const winnerLines = [];
  if (r.tiers?.length) {
    for (const t of r.tiers) {
      const group = r.winners.filter((w) => w.tier === t.name);
      if (!group.length) continue;
      winnerLines.push(`【${t.name}】`);
      for (const w of group) winnerLines.push(`- @${w.username} - ${w.floor} 楼`);
    }
  } else {
    for (const w of r.winners) winnerLines.push(`- @${w.username} - ${w.floor} 楼`);
  }
  const lines = [
    "🎉 抽奖结果",
    `帖子链接: ${r.topic_url}`,
    `帖子标题: ${r.topic_title}`,
    ...(r.prize_desc ? [`奖品: ${r.prize_desc}`] : []),
    `抽奖时间: ${time}`,
    `参与人数: ${r.participants_count} 人`,
    `中奖数量: ${r.count} 个`,
    "",
    "恭喜以下楼层中奖:",
    "--------------------------------------------------------------------------------",
    ...r.winners.map((w, i) => `[  ${i + 1}   ]  ${w.floor} 楼${w.tier ? `（${w.tier}）` : ""}，楼层链接: ${FORUM}/t/topic/${r.topic_id}/${w.floor}`),
    "",
    "### 以下为中奖用户及对应楼层：",
    ...winnerLines,
    ...((r.backups || []).filter((b) => b.status === "waiting").length ? [
      "",
      "### 替补名单（中奖人作废/过期未领时按顺序顶上）：",
      ...(r.backups || []).filter((b) => b.status === "waiting")
        .map((b, i) => `- 替补${i + 1} @${b.username} - ${b.floor} 楼${b.tier ? `（${b.tier}）` : ""}`),
    ] : []),
    ...((r.winner_history || []).length ? [
      "",
      "### 替补顺延记录：",
      ...(r.winner_history || []).map((h) =>
        `- @${h.username}（${h.floor} 楼${h.tier ? ` · ${h.tier}` : ""}）${h.status === "voided" ? `被作废，原因：${h.reason}` : "过期未领取"}` +
        (h.replaced_by ? `，由替补 @${h.replaced_by} 顶上` : "，无替补顶上")),
    ] : []),
    "",
    `开奖结果链接: ${SITE}/r/${r.id}`,
    ...(r.claim_deadline ? [`奖品领取截止: ${new Date(r.claim_deadline).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false })}（北京时间），过期作废`] : []),
  ];
  return lines.join("\n");
}

// ---------- forum user API key (one-click reply) ----------
async function aesKey(secret) {
  const hash = await sha256(secret);
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function encryptText(secret, text) {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(secret), enc.encode(text));
  return b64url(iv) + "." + b64url(new Uint8Array(ct));
}
async function decryptText(secret, data) {
  const [iv, ct] = data.split(".");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64urlDecode(iv) }, await aesKey(secret), b64urlDecode(ct));
  return dec.decode(pt);
}
async function handleSettings(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  if (req.method === "GET") {
    const s = await getSettings(env, session.username);
    const { tg_token_enc, cf_token_enc, ...safe } = s;
    return json({ ok: true, settings: { ...safe, tg_configured: !!tg_token_enc, cf_configured: !!cf_token_enc } });
  }
  const body = await req.json().catch(() => ({}));
  const settings = {
    count: Math.max(1, Math.min(100, parseInt(body.count, 10) || 1)),
    keyword: String(body.keyword || "").trim().slice(0, 50),
    exclude: String(body.exclude || "").trim().slice(0, 500),
    threshold: Math.max(2, Math.min(10000, parseInt(body.threshold, 10) || 10)),
    blacklist: String(body.blacklist || "").split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean).slice(0, 200),
  };
  if (body.pool_warn !== undefined) {
    settings.pool_warn = Math.max(0, Math.min(10000, parseInt(body.pool_warn, 10) || 0));
  } else {
    const prevWarn = await getSettings(env, session.username);
    if (prevWarn.pool_warn) settings.pool_warn = prevWarn.pool_warn;
  }
  if (body.webhook !== undefined) {
    const hook = String(body.webhook || "").trim().slice(0, 500);
    settings.webhook = /^https:\/\/[^\s]+$/.test(hook) ? hook : "";
  } else {
    const prevHook = await getSettings(env, session.username);
    if (prevHook.webhook) settings.webhook = prevHook.webhook;
  }
  {
    const prevTg = await getSettings(env, session.username);
    if (prevTg.tg_token_enc) settings.tg_token_enc = prevTg.tg_token_enc;
    if (prevTg.tg_chat_id) settings.tg_chat_id = prevTg.tg_chat_id;
    if (body.tg_token) {
      settings.tg_token_enc = await encryptText(env.SESSION_SECRET, String(body.tg_token).trim().slice(0, 200));
    }
    if (body.tg_clear) { delete settings.tg_token_enc; delete settings.tg_chat_id; }
    if (body.tg_chat_id !== undefined && String(body.tg_chat_id).trim()) {
      settings.tg_chat_id = String(body.tg_chat_id).trim().slice(0, 40);
    }
    if (prevTg.cf_token_enc) settings.cf_token_enc = prevTg.cf_token_enc;
    if (prevTg.cf_account_id) settings.cf_account_id = prevTg.cf_account_id;
    if (prevTg.cf_kv_ns) settings.cf_kv_ns = prevTg.cf_kv_ns;
    if (body.cf_token) {
      settings.cf_token_enc = await encryptText(env.SESSION_SECRET, String(body.cf_token).trim().slice(0, 200));
    }
    if (body.cf_clear) { delete settings.cf_token_enc; delete settings.cf_account_id; delete settings.cf_kv_ns; }
    if (body.cf_account_id !== undefined && String(body.cf_account_id).trim()) {
      settings.cf_account_id = String(body.cf_account_id).trim().slice(0, 64);
    }
    if (body.cf_kv_ns !== undefined && String(body.cf_kv_ns).trim()) {
      settings.cf_kv_ns = String(body.cf_kv_ns).trim().slice(0, 64);
    }
    if (prevTg.follow_hosts) settings.follow_hosts = prevTg.follow_hosts;
    if (prevTg.favorites) settings.favorites = prevTg.favorites;
    settings.announcement = String(body.announcement || prevTg.announcement || "").slice(0, 100);
    if (prevTg.blacklist_public) settings.blacklist_public = true;
    if (body.blacklist_public !== undefined) settings.blacklist_public = !!body.blacklist_public;
    if (prevTg.pool_on_cf) settings.pool_on_cf = true;
    if (body.pool_on_cf !== undefined) settings.pool_on_cf = !!body.pool_on_cf;
    if (settings.pool_on_cf && !cfCfgOf(settings)) {
      return json({ ok: false, error: "奖品池存自己 CF 前，先填好 CF API Token、Account ID 和 KV Namespace ID" }, 400);
    }
    if (prevTg.check_interval_min) settings.check_interval_min = prevTg.check_interval_min;
    if (body.check_interval_min !== undefined) {
      settings.check_interval_min = [1, 2, 5, 10, 30, 60].includes(parseInt(body.check_interval_min, 10))
        ? parseInt(body.check_interval_min, 10) : 1;
    }
  }
  if (Array.isArray(body.templates)) {
    settings.templates = body.templates.slice(0, 10)
      .filter((t) => t && typeof t === "object" && t.name && t.data && JSON.stringify(t.data).length < 4000)
      .map((t) => ({ name: String(t.name).slice(0, 30), data: t.data }));
  } else {
    const prev = await getSettings(env, session.username);
    if (Array.isArray(prev.templates)) settings.templates = prev.templates;
  }
  const prevSettings = await getSettings(env, session.username);
  await env.LOTTERY_KV.put("settings:" + session.username.toLowerCase(), JSON.stringify(settings));
  // 奖品池存储位置切换时自动迁移（加密数据原样搬运）
  if (!!prevSettings.pool_on_cf !== !!settings.pool_on_cf) {
    try {
      if (settings.pool_on_cf) {
        const raw = await env.LOTTERY_KV.get("pool:" + session.username.toLowerCase());
        if (raw) {
          const r = await cfKv(env, settings, "PUT", "xunuo-lottery-pool:" + session.username.toLowerCase(), raw);
          if (!r.ok) throw new Error("迁移到你的 CF 失败（" + r.status + "）");
          await env.LOTTERY_KV.delete("pool:" + session.username.toLowerCase());
        }
      } else if (cfCfgOf(prevSettings)) {
        const r = await cfKv(env, prevSettings, "GET", "xunuo-lottery-pool:" + session.username.toLowerCase());
        if (r.ok) {
          await env.LOTTERY_KV.put("pool:" + session.username.toLowerCase(), await r.text());
          await cfKv(env, prevSettings, "DELETE", "xunuo-lottery-pool:" + session.username.toLowerCase()).catch(() => {});
        }
      }
    } catch (e) {
      // 迁移失败回滚开关，避免奖品池读不到
      settings.pool_on_cf = !!prevSettings.pool_on_cf;
      await env.LOTTERY_KV.put("settings:" + session.username.toLowerCase(), JSON.stringify(settings));
      return json({ ok: false, error: e.message || "奖品池迁移失败，开关已回滚" }, 500);
    }
  }
  const { tg_token_enc, cf_token_enc, ...safeSettings } = settings;
  return json({ ok: true, settings: { ...safeSettings, tg_configured: !!tg_token_enc, cf_configured: !!cf_token_enc } });
}
async function handleMyStatus(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const topicId = parseTopicId(body.topic);
  if (!topicId) return json({ ok: false, error: "帖子链接不对" }, 400);
  try {
    const { topic, posts, op } = await fetchTopic(topicId);
    const draw = await findDrawByTopic(env, topicId);
    const autoRaw = await env.LOTTERY_KV.get("auto:" + topicId);
    const auto = autoRaw ? JSON.parse(autoRaw) : null;
    const opts = draw?.opts || auto?.opts || { excludeOp: true, dedupe: true, keyword: "", exclude: [] };
    const participants = await buildParticipantsAsync(env, posts, op, opts);
    const me = participants.find((p) => p.username.toLowerCase() === session.username.toLowerCase()) || null;
    const winner = draw?.winners.find((w) => w.username.toLowerCase() === session.username.toLowerCase()) || null;
    const stats = await getUserStats(env, session.username);
    return json({
      ok: true,
      topic: { id: topicId, title: topic.title, url: `${FORUM}/t/topic/${topicId}`, op },
      drawn: draw ? { id: draw.id, url: SITE + "/r/" + draw.id, created_at: draw.created_at } : null,
      auto: auto ? { mode: auto.mode || "count", threshold: auto.threshold, draw_at: auto.draw_at || null, current: participants.length, count: auto.count } : null,
      me: me ? { floor: me.floor } : null,
      winner: winner ? {
        floor: winner.floor, tier: winner.tier || null,
        claimed: !!draw.claimed?.[winner.username],
        claim_deadline: draw.claim_deadline || null,
      } : null,
      unclaimed_total: stats.unclaimed.length,
      unclaimed_expired: stats.unclaimed.filter((e) => unclaimedExpired(e)).length,
    });
  } catch (e) {
    return json({ ok: false, error: e.message }, 400);
  }
}
async function handleSavePrizes(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  if (record.drawn_by.toLowerCase() !== session.username.toLowerCase()) {
    return json({ ok: false, error: "只有开奖人本人能设置奖品" }, 403);
  }
  const prizes = {};
  for (const w of record.winners) {
    const text = String(body.prizes?.[w.username] || "").trim();
    if (text) prizes[w.username] = text;
  }
  if (Object.keys(prizes).length === 0) return json({ ok: false, error: "先填奖品内容再保存" }, 400);
  if (body.claim_days !== undefined) record.claim_days = normalizeClaimDays(body.claim_days);
  record.prizes_enc = await encryptText(env.SESSION_SECRET, JSON.stringify(prizes));
  record.claim_deadline = record.claim_days > 0
    ? new Date(Date.now() + record.claim_days * 86400000).toISOString() : null;
  await env.LOTTERY_KV.put("draw:" + id, JSON.stringify(record));
  await syncUnclaimed(env, record, prizes);
  return json({ ok: true, saved: Object.keys(prizes).length, claim_deadline: record.claim_deadline });
}
async function handleClaim(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先用论坛账号登录再领奖" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  const winner = record.winners.find((w) => w.username.toLowerCase() === session.username.toLowerCase());
  if (!winner) return json({ ok: false, error: "你不在本次中奖名单里" }, 403);
  let prizes = {};
  if (record.prizes_enc) {
    try { prizes = JSON.parse(await decryptText(env.SESSION_SECRET, record.prizes_enc)); } catch {}
  }
  const prize = prizes[winner.username];
  if (!prize) return json({ ok: false, error: "奖品还没发放，请等楼主填好奖品后再来领取" }, 400);
  record.claimed = record.claimed || {};
  const already = !!record.claimed[winner.username];
  if (!already) {
    const myDeadline = winner.claim_deadline || record.claim_deadline;
    if (myDeadline && Date.now() > Date.parse(myDeadline)) {
      return json({ ok: false, error: "已过领取期限，奖品已作废" }, 400);
    }
    const limit = record.unclaimed_limit || 0;
    if (limit > 0) {
      const stats = await getUserStats(env, winner.username);
      const expired = stats.unclaimed.filter((e) => e.draw_id !== id && unclaimedExpired(e)).length;
      if (expired >= limit) {
        return json({ ok: false, error: `你有 ${expired} 次中奖奖品过期未领取，已达到本次抽奖设置的上限（${limit} 次），不能领取本次奖品` }, 403);
      }
    }
    record.claimed[winner.username] = new Date().toISOString();
    await env.LOTTERY_KV.put("draw:" + id, JSON.stringify(record));
    const stats = await getUserStats(env, winner.username);
    stats.unclaimed = stats.unclaimed.filter((e) => e.draw_id !== id);
    stats.claims = (stats.claims || 0) + 1;
    await putUserStats(env, winner.username, stats);
    await notifyWebhook(env, record.drawn_by, "claimed",
      `奖品已被领取：@${winner.username} 领取了「${record.topic_title}」的奖品。结果：${SITE}/r/${record.id}`,
      { draw_id: record.id, username: winner.username });
  }
  return json({ ok: true, prize, floor: winner.floor });
}

// ---------- pages ----------
const CSS = `
*{box-sizing:border-box}body{margin:0;background:#0a0a0a;color:#f2f2f2;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
a{color:#c9a86a;text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:760px;margin:0 auto;padding:32px 18px 60px}
h1{font-size:30px;letter-spacing:4px;margin:8px 0 4px;font-weight:600}
h1 .gold{color:#c9a86a}
.sub{color:#999;font-size:14px;margin-bottom:16px}
.card{background:#141414;border:1px solid #262626;border-radius:14px;padding:20px;margin-bottom:16px}
label{display:block;font-size:13px;color:#bbb;margin:14px 0 6px}
input[type=text],input[type=number],input[type=password]{width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px}
select{background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff}
input:focus{outline:none;border-color:#c9a86a}
.row{display:flex;gap:12px}.row>div{flex:1}
.checks{display:flex;gap:20px;margin-top:14px;font-size:14px;color:#ccc}
.checks label{display:flex;align-items:center;gap:6px;margin:0;cursor:pointer}
.btn{display:inline-block;background:#c9a86a;color:#111;border:none;border-radius:9px;padding:12px 26px;font-size:15px;font-weight:600;cursor:pointer;margin-top:18px}
.btn.ghost{background:transparent;color:#c9a86a;border:1px solid #c9a86a}
.btn:disabled{opacity:.45;cursor:not-allowed}
.err{color:#ff8a8a}.ok{color:#9fd89f}.muted{color:#888;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:8px 6px;border-bottom:1px solid #222;text-align:left;vertical-align:middle}
th{color:#999;font-weight:500}
.avatar{width:26px;height:26px;border-radius:50%;vertical-align:middle;margin-right:8px;border:1px solid #3a3a3a}
.avatarWall img{border:1px solid #3a3a3a}
.winner{font-size:17px;padding:10px 0;border-bottom:1px solid #222}
.winner .floor{color:#c9a86a;font-weight:700;margin-right:10px}
textarea{width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#ddd;padding:10px;font-size:13px;min-height:110px}
.topbar{display:flex;justify-content:space-between;align-items:center;font-size:14px;color:#bbb}
input[type=checkbox]{accent-color:#c9a86a;width:17px;height:17px}
details{margin-bottom:16px}
summary{font-size:20px;font-weight:600;cursor:pointer;padding:10px 2px;list-style:none}
summary::-webkit-details-marker{display:none}
summary::before{content:"▸ ";color:#c9a86a}
details[open]>summary::before{content:"▾ "}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px}
.nav{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:22px}
.nav a{border:1px solid #333;color:#ddd;border-radius:999px;padding:7px 16px;font-size:14px;background:#141414}
.nav a:hover{border-color:#c9a86a;color:#c9a86a;text-decoration:none}
.nav a.active{background:#c9a86a;color:#111;border-color:#c9a86a;font-weight:600}
.nav .spacer{flex:1}
.nav .user{color:#999;font-size:14px}
.tabBtn{background:transparent;border:1px solid #333;color:#bbb;border-radius:999px;padding:7px 16px;font-size:14px;cursor:pointer}
.tabBtn.active{background:#c9a86a;color:#111;border-color:#c9a86a;font-weight:600}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px}
.stat{background:#141414;border:1px solid #262626;border-radius:14px;padding:16px 8px;text-align:center}
.stat b{font-size:26px;color:#c9a86a;display:block;line-height:1.2}
.stat span{color:#888;font-size:13px}
@media (min-width:1024px){
  .wrap{max-width:1180px}
  .cols{display:grid;grid-template-columns:1fr 1fr;gap:18px;align-items:start}
  .cardGrid{display:grid;grid-template-columns:1fr 1fr;gap:18px;align-items:start;margin-bottom:16px}
  .cardGrid>.card{margin-bottom:0}
  .stats{grid-template-columns:repeat(6,1fr)}
  .stickyCol{position:sticky;top:20px}
}
@media (max-width:600px){
  .wrap{padding:20px 14px 48px}
  h1{font-size:26px;letter-spacing:3px}
  .sub{font-size:13px;line-height:1.7;margin-bottom:18px}
  .card{padding:16px;border-radius:12px}
  label{margin:12px 0 6px}
  .card>label:first-child{margin-top:0}
  input[type=text],input[type=number],input[type=password]{padding:10px 12px;font-size:16px;height:44px}
  .row{gap:10px}
  .row label{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .checks{margin-top:12px}
  .btn{display:block;width:100%;text-align:center;padding:13px 0;margin-top:12px}
  .topbar{font-size:13px}
  table{font-size:13px}
  td,th{padding:7px 4px}
  .winner{font-size:16px}
}
@media (max-width:1023px){#advCard{display:none}}
.adv{border:1px dashed #333;border-radius:10px;padding:4px 14px 12px;margin-top:16px}
.adv>summary{font-size:14px;color:#c9a86a;padding:8px 0}
.countdown{color:#c9a86a;font-weight:600;font-variant-numeric:tabular-nums}
.avatarWall{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}
.avatarWall img{width:34px;height:34px;border-radius:50%;border:1px solid #333}
.prizeDesc{color:#c9a86a;font-weight:600}
.themeBtn{border:1px solid #333;color:#ddd;border-radius:999px;padding:7px 14px;font-size:14px;background:#141414;cursor:pointer}
.themeBtn:hover{border-color:#c9a86a;color:#c9a86a}
#drawOverlay{position:fixed;inset:0;background:rgba(5,5,5,.92);z-index:99;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:20px}
#drawOverlay .rollName{font-size:44px;font-weight:700;color:#f2f2f2;min-height:64px;word-break:break-all}
#drawOverlay .rollFloor{font-size:20px;color:#c9a86a;min-height:30px}
#drawOverlay .revealList{margin-top:18px;font-size:19px;line-height:1.9;color:#f2f2f2}
#drawOverlay .revealList .floor{color:#c9a86a;font-weight:700;margin-right:10px}
@media (max-width:700px){
  body{padding-bottom:calc(76px + env(safe-area-inset-bottom))}
  .nav{position:fixed;left:0;right:0;bottom:0;z-index:50;background:rgba(16,16,16,.96);border-top:1px solid #2a2a2a;margin:0;padding:8px 10px calc(8px + env(safe-area-inset-bottom));flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch}
  .nav a{flex:none;padding:8px 14px}
  .nav .spacer{display:none}
  .nav .user{flex:none;align-self:center}
  .themeBtn{flex:none}
  #drawOverlay .rollName{font-size:32px}
}
html.light body{background:#f6f4ef;color:#1c1c1c}
html.light .card,html.light .stat{background:#fff;border-color:#e3ddd0}
html.light .sub,html.light .muted{color:#777}
html.light label{color:#555}
html.light input[type=text],html.light input[type=number],html.light input[type=password],html.light textarea,html.light select{background:#fff!important;border-color:#d8d2c4!important;color:#1c1c1c!important}
html.light .nav a,html.light .themeBtn{background:#fff;border-color:#d8d2c4;color:#333}
html.light .nav a.active{background:#c9a86a;color:#111;border-color:#c9a86a}
html.light .tabBtn{background:#fff;border-color:#d8d2c4;color:#555}
html.light .tabBtn.active{background:#c9a86a;color:#111;border-color:#c9a86a}
html.light td,html.light th{border-bottom-color:#eee7d8}
html.light .winner{border-bottom-color:#eee7d8}
html.light .adv{border-color:#d8d2c4}
html.light .avatarWall img{border-color:#d8d2c4}
@media (max-width:700px){html.light .nav{background:rgba(255,255,255,.96);border-top-color:#e3ddd0}}
`;
function page(title, inner, og) {
  const ogTags = og ? `
<meta property="og:type" content="website">
<meta property="og:site_name" content="許諾抽奖">
<meta property="og:title" content="${esc(og.title)}">
<meta property="og:description" content="${esc(og.description)}">
<meta property="og:image" content="${esc(og.image || SITE + "/icon.svg")}">
<meta property="og:url" content="${esc(og.url || SITE + "/")}">
<meta name="twitter:card" content="summary_large_image">
<meta name="description" content="${esc(og.description)}">` : "";
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · 許諾抽奖</title>${ogTags}
<link rel="manifest" href="/manifest.json">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/icon.svg">
<meta name="theme-color" content="#0a0a0a">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="許諾抽奖"><script>try{var _t=localStorage.getItem('lottery-theme');if(_t==='light'||(!_t&&matchMedia('(prefers-color-scheme: light)').matches))document.documentElement.classList.add('light')}catch(e){}</script><style>${CSS}</style></head><body><div class="wrap"><div id="skeleton" style="height:120px;border-radius:14px;background:linear-gradient(100deg,#161616 40%,#222 50%,#161616 60%);background-size:200% 100%;animation:sk 1.2s infinite"></div><style>@keyframes sk{to{background-position:-200% 0}}</style>${inner}</div><script>document.getElementById('skeleton')?.remove();
window.toast=function(msg){
  const t=document.createElement('div');
  t.textContent=msg;
  t.style.cssText='position:fixed;left:50%;bottom:90px;transform:translateX(-50%);background:#1c1c1c;color:#c9a86a;border:1px solid #c9a86a;padding:10px 20px;border-radius:999px;z-index:999;font-size:14px';
  document.body.appendChild(t);
  setTimeout(()=>t.remove(),1800);
};
document.addEventListener('click',function(e){
  const b=e.target.closest('button');
  if(b&&b.textContent.includes('复制'))setTimeout(()=>toast('已复制'),50);
});
fetch('/api/notify-count').then(r=>r.json()).then(d=>{
  if(d.ok&&d.unread>0){
    document.title='('+d.unread+') '+document.title;
    document.querySelectorAll('.nav a').forEach(a=>{
      if(a.getAttribute('href')==='/notifications'){
        a.innerHTML='通知 <span style="background:#c9a86a;color:#000;border-radius:999px;padding:0 7px;font-size:12px;font-weight:700">'+d.unread+'</span>';
      }
    });
  }
}).catch(()=>{});

try{
  document.querySelectorAll('.card > b').forEach(function(b,i){
    b.style.cursor='pointer';b.title='点击折叠/展开';
    const key='card-fold-'+location.pathname+'-'+b.textContent.trim();
    if(localStorage.getItem(key)==='1'){[...b.parentElement.children].forEach(c=>{if(c!==b)c.style.display='none'});}
    b.addEventListener('click',function(){
      const folded=localStorage.getItem(key)==='1';
      [...b.parentElement.children].forEach(c=>{if(c!==b)c.style.display=folded?'':'none'});
      localStorage.setItem(key,folded?'0':'1');
    });
  });
}catch(e){}
</script>
<script>
function toggleTheme(){
  var light=document.documentElement.classList.toggle('light');
  try{localStorage.setItem('lottery-theme',light?'light':'dark')}catch(e){}
  document.querySelectorAll('.themeBtn').forEach(function(b){b.textContent=light?'深色':'浅色'});
}
document.querySelectorAll('.themeBtn').forEach(function(b){
  b.textContent=document.documentElement.classList.contains('light')?'深色':'浅色';
});

// 倒计时：页面上所有 .countdown[data-at] 每秒刷新
(function(){
  var els=document.querySelectorAll('.countdown[data-at]');
  if(!els.length)return;
  function fmt(ms){
    if(ms<=0)return '已到开奖时间，等待系统开奖';
    var s=Math.floor(ms/1000),d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60),sec=s%60;
    return '距开奖 '+(d?d+' 天 ':'')+h+' 小时 '+m+' 分 '+sec+' 秒';
  }
  function tick(){els.forEach(function(el){el.textContent=fmt(Date.parse(el.dataset.at)-Date.now())});}
  tick();setInterval(tick,1000);
})();
// 开奖动画：名单滚动逐个揭晓 + 彩带。participants/winners 为 [{floor,username,avatar,tier?}]
window.playDrawAnimation=function(participants,winners,done){
  var overlay=document.createElement('div');overlay.id='drawOverlay';
  overlay.innerHTML='<div class="muted" style="letter-spacing:4px">開 獎 中</div>'+
    '<div class="rollName" id="rollName">…</div><div class="rollFloor" id="rollFloor"></div>'+
    '<div class="revealList" id="revealList"></div>'+
    '<button class="btn ghost" id="skipAnim" style="margin-top:26px">跳过动画</button>';
  document.body.appendChild(overlay);
  var pool=participants.length?participants:winners;
  var revealed=[],idx=0,skipped=false,timer=null;
  function confetti(){
    var c=document.createElement('canvas');
    c.style.cssText='position:fixed;inset:0;pointer-events:none;z-index:100';
    c.width=innerWidth;c.height=innerHeight;document.body.appendChild(c);
    var x=c.getContext('2d'),parts=[];
    var colors=['#c9a86a','#f2f2f2','#e8d5a8','#8a6d3b'];
    for(var i=0;i<160;i++)parts.push({x:Math.random()*c.width,y:-20-Math.random()*c.height*0.4,
      w:6+Math.random()*6,h:8+Math.random()*8,vy:2+Math.random()*3.5,vx:-1.5+Math.random()*3,
      r:Math.random()*Math.PI,vr:-0.1+Math.random()*0.2,color:colors[i%colors.length]});
    var start=Date.now();
    (function frame(){
      x.clearRect(0,0,c.width,c.height);
      parts.forEach(function(p){
        p.x+=p.vx;p.y+=p.vy;p.r+=p.vr;
        x.save();x.translate(p.x,p.y);x.rotate(p.r);x.fillStyle=p.color;
        x.fillRect(-p.w/2,-p.h/2,p.w,p.h);x.restore();
      });
      if(Date.now()-start<3200)requestAnimationFrame(frame);else c.remove();
    })();
  }
  function finish(){
    clearTimeout(timer);
    document.getElementById('rollName').textContent='🎉 开奖完成';
    document.getElementById('rollFloor').textContent='';
    var btn=document.getElementById('skipAnim');
    btn.textContent='查看结果';
    btn.onclick=function(){overlay.remove();if(done)done();};
    confetti();
  }
  function revealNext(){
    if(skipped)return;
    if(idx>=winners.length){finish();return;}
    var w=winners[idx];
    var started=Date.now(),duration=1400+idx*250;
    (function roll(){
      if(skipped)return;
      var p=pool[Math.floor(Math.random()*pool.length)];
      document.getElementById('rollName').textContent='@'+p.username;
      document.getElementById('rollFloor').textContent='#'+p.floor+' 楼';
      var elapsed=Date.now()-started;
      if(elapsed<duration){
        timer=setTimeout(roll,40+Math.pow(elapsed/duration,2)*220);
      }else{
        document.getElementById('rollName').textContent='🎉 @'+w.username;
        document.getElementById('rollFloor').textContent='#'+w.floor+' 楼'+(w.tier?' · '+w.tier:'');
        revealed.push(w);
        document.getElementById('revealList').innerHTML=revealed.map(function(r){
          return '<div><span class="floor">#'+r.floor+'</span>@'+r.username+(r.tier?'（'+r.tier+'）':'')+'</div>';
        }).join('');
        idx++;
        timer=setTimeout(revealNext,900);
      }
    })();
  }
  document.getElementById('skipAnim').onclick=function(){
    skipped=true;clearTimeout(timer);overlay.remove();if(done)done();
  };
  revealNext();
};
</script></body></html>`;
}
function navHtml(active, right = "") {
  const items = [
    ["home", "/", "我要开奖"],
    ["panel", "/panel", "面板"],
    ["join", "/join", "可参与的抽奖"],
    ["list", "/list", "公开抽奖名单"],
    ["stats", "/stats", "数据榜"],
    ["me", "/me", "我的抽奖"],
    ["notify", "/notifications", "通知"],
  ];
  return `<div class="nav">${items.map(([k, href, label]) =>
    `<a href="${href}"${k === active ? ' class="active"' : ""}>${label}</a>`).join("")}<span class="spacer"></span>${right}<button class="themeBtn" onclick="toggleTheme()">浅色</button></div>`;
}
function userNav(session) {
  return session
    ? `<span class="user">@${esc(session.username)}</span><a href="/logout">退出</a>`
    : `<a href="/login">论坛账号登录</a>`;
}
function homePage(banner = "") {
  return page("Discourse 论坛抽奖", `
<h1>許諾<span class="gold">抽奖</span></h1>
<div class="sub">Discourse 论坛帖子抽奖 · 随机抽取回复楼层中奖</div>
${navHtml("home", '<span id="me" style="display:contents"></span>')}
${banner}
<div id="loginBox" class="card" style="display:none">
  <p>用Discourse 论坛账号登录后，就能给自己发的帖子开奖。</p>
  <a class="btn" href="/login">使用论坛账号登录</a>
</div>
<div id="mainBox" style="display:none">
<div class="cols">
<div class="col stickyCol">
  <div class="card">
    <div>
      <div><label style="margin-top:0;white-space:nowrap">配置模板</label>
        <select id="templateSelect" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="">选择模板套用…</option>
        </select></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
        <button class="btn ghost" id="saveTemplateBtn" style="margin:0;padding:10px 16px">存为模板</button>
        <button class="btn ghost" id="deleteTemplateBtn" style="margin:0;padding:10px 16px">删模板</button>
        <button class="btn ghost" id="shareCfgBtn" style="margin:0;padding:10px 16px">复制配置链接</button>
<button class="btn ghost" id="cloneLastBtn" style="margin:0;padding:10px 16px">复刻上次设置</button>
        <button class="btn ghost" id="copywritingBtn" style="margin:0;padding:10px 16px">生成抽奖帖文案</button>
        <button class="btn ghost" id="packCopyBtn" style="margin:0;padding:10px 16px">一键复制发帖整包</button>
        <button class="btn ghost" id="publishTemplateBtn" style="margin:0;padding:10px 16px">发布到模板市场</button>
      </div>
    </div>
    <label>帖子链接 <span style="color:#c9a86a">*</span></label>
    <input type="text" id="topic" placeholder="https://forum.example.com/t/topic/22">
    <label>奖品说明（选填，公开显示，比如：某站月付 CDK 一枚）</label>
    <input type="text" id="prizeDesc" placeholder="参与者能看到抽的是什么">
    <p class="muted" id="prizeHistory" style="margin:4px 0"></p>
<script>
document.getElementById('prizeDesc').addEventListener('change',async function(){
  const q=this.value.trim();
  const el=document.getElementById('prizeHistory');
  if(!q){el.textContent='';return;}
  const d=await (await fetch('/api/prize-history?q='+encodeURIComponent(q))).json();
  el.textContent=d.ok&&d.count?'历史参考：同类奖品开过 '+d.count+' 次，平均参与 '+d.avg_participants+' 人，定门槛可参考。':'';
});
</script>
    <div class="row">
      <div><label>中奖人数</label><input type="number" id="count" value="1" min="1" max="100"></div>
      <div><label>关键词过滤（选填）</label><input type="text" id="keyword" placeholder="回复需含，多个空格分隔"></div>
    </div>
    <div class="checks">
      <label><input type="checkbox" id="excludeOp" checked> 排除楼主</label>
    </div>
    <div class="checks">
      <label><input type="checkbox" id="usePool"> 从奖品池自动发奖</label>
      <select id="poolCategorySel" style="width:auto;display:inline-block;padding:6px 10px;font-size:14px;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff"><option value="">默认库存</option></select>
      <a href="/panel#pool" style="font-size:14px">去补充库存 →</a>
    </div>
    <div class="checks">
      <label><input type="checkbox" id="autoDraw"> 自动开奖（满人数或到时间自动抽）</label>
    </div>
    <div id="autoBox" style="display:none">
      <div class="checks" style="margin-top:6px">
        <label><input type="radio" name="autoMode" value="count" checked> 满人数开奖</label>
        <label><input type="radio" name="autoMode" value="time"> 定时开奖</label>
        <label><input type="radio" name="autoMode" value="either"> 满人数或到时间</label>
      </div>
      <div id="thresholdRow">
        <label>有效参与满多少人自动开奖</label>
        <input type="number" id="threshold" value="10" min="2" max="10000">
      </div>
      <div id="drawAtRow" style="display:none">
        <label>开奖时间（北京时间）</label>
        <input type="datetime-local" id="drawAt" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px;color-scheme:dark">
      </div>
      <p class="muted">按有效参与人数算：每人只算一次，设了关键词只算回复含关键词的人。系统会定时检查，满足条件后自动开奖——一般几分钟内，最多 2 小时（同时待开奖的帖子越多，检查间隔越长）。满人数开奖只取最先满的人数进入抽奖池，满人之后回复的不计入；定时开奖到时间时全部有效参与者进池。</p>
    </div>
    <div class="checks">
      <label><input type="checkbox" id="useTiers"> 分档奖励（一等奖、二等奖…）</label>
    </div>
    <div id="tierBox" style="display:none">
      <div id="tierRows"></div>
      <button class="btn ghost" id="addTierBtn" style="padding:8px 16px">+ 加一档</button>
      <p class="muted">中奖人数按各档人数合计。奖品在下面按档填写，每位中奖人一份。</p>
    </div>
    <label>提前填奖品（选填）</label>
    <div id="prizeInputs"></div>
    <div class="adv" id="advBox"><div style="font-size:15px;color:#c9a86a;font-weight:600;padding:8px 0">高级设置（门槛 / 排除 / 替补 / 领取期限）</div>
    <label>排除用户名（选填）</label>
    <input type="text" id="exclude" placeholder="">
    <div class="row">
      <div><label>回复字数门槛</label>
        <select id="minLen" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不限</option><option value="5">至少 5 字</option><option value="10">至少 10 字</option><option value="20">至少 20 字</option>
        </select></div>
      <div><label>信任等级门槛</label>
        <select id="minTrust" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不限</option><option value="1">TL1 及以上</option><option value="2">TL2 及以上</option><option value="3">TL3 及以上</option>
        </select></div>
      <div><label>只抽前 N 楼（0 不限）</label><input type="number" id="maxFloor" value="0" min="0"></div>
    </div>
    <div class="checks">
      <label style="white-space:nowrap"><input type="checkbox" id="weighted"> 按点赞权重抽奖</label>
        <label style="white-space:nowrap"><input type="checkbox" id="excludeEdited"> 排除编辑过的回复</label>
        <label style="white-space:nowrap"><input type="checkbox" id="strictAge"> 注册天数严格模式（查不到注册时间的暂不纳入）</label>
    </div>
    <label>尾数玩法（选填，填 0-9：楼层尾号命中的优先中奖，留空为随机抽）</label>
    <input type="number" id="tailDigit" min="0" max="9" placeholder="留空为随机抽">
    <div class="checks">
      <label style="white-space:nowrap"><input type="checkbox" id="teamMode"> 组队抽奖（中奖带队友）</label>
      <label style="white-space:nowrap"><input type="checkbox" id="luckyMode"> 幸运数字</label>
      <label style="white-space:nowrap"><input type="checkbox" id="predictMode"> 预测玩法（回复猜尾号）</label>
    </div>
    <div class="row">
      <div><label>阶梯奖池：参与满多少人加抽（0 不启用）</label><input type="number" id="stepAt" value="0" min="0"></div>
      <div><label>达标加抽人数</label><input type="number" id="stepAdd" value="0" min="0" max="50"></div>
    </div>
    <p class="muted">组队：每位中奖人带楼层相邻的下一位参与者一起中奖，奖品份数翻倍准备。幸运数字：回复里写 0-100 的数字，最接近种子目标数的中奖。预测：回复写「猜X」，猜中第一名中奖楼层尾号的进预测命中名单。签到帖抽奖：关键词填「签到」+ 自动开奖即可。</p>
    <div class="row">
      <div><label>注册天数门槛（防小号）</label>
        <select id="minAccountDays" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不限</option><option value="1">注册满 1 天</option><option value="7">注册满 7 天</option>
          <option value="30">注册满 30 天</option><option value="90">注册满 90 天</option>
        </select></div>
    </div>
    <div class="row">
      <div><label>排除近期中奖者</label>
        <select id="excludeRecent" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不排除</option><option value="1">排除我上次抽奖中奖者</option><option value="3">排除我最近 3 次中奖者</option>
          <option value="5">排除我最近 5 次中奖者</option><option value="10">排除我最近 10 次中奖者</option>
        </select></div>
    </div>
    <div class="row">
      <div><label>替补人数（分档时为每档替补）</label>
        <select id="backupCount" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不要替补</option><option value="1">1 人</option><option value="2">2 人</option>
          <option value="3">3 人</option><option value="5">5 人</option><option value="10">10 人</option>
        </select></div>
      <div><label>替补顺延方式</label>
        <select id="backupMode" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="auto">过期未领自动顺延</option><option value="manual">楼主手动确认顺延</option>
        </select></div>
    </div>
    <p class="muted">补抽替补：开奖时按洗牌顺序定好替补名单并公布。中奖人被楼主作废（须填原因，公开显示）或过期未领时，替补顶上领奖，领取期限重新计时。</p>
    <div class="row">
      <div><label>奖品领取期限</label>
        <select id="claimDays" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不限期</option><option value="1">1 天内领取</option><option value="3">3 天内领取</option>
          <option value="7">7 天内领取</option><option value="15">15 天内领取</option><option value="30">30 天内领取</option>
        </select></div>
      <div><label>过期未领奖限制</label>
        <select id="unclaimedLimit" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
          <option value="0">不限制</option><option value="1">累计 1 次未领禁止领奖</option><option value="2">累计 2 次未领禁止领奖</option>
          <option value="3">累计 3 次未领禁止领奖</option><option value="5">累计 5 次未领禁止领奖</option>
        </select></div>
    </div>
    <p class="muted">过期未领奖限制：中奖人以前中奖的奖品过期没领（没设期限的按发放 7 天后算过期），累计达到你设置的次数，就不能领取本次奖品。</p>
    </div>
    <button class="btn ghost" id="previewBtn">预览参与名单</button>
    <button class="btn" id="drawBtn">开奖</button>
    <button class="btn" id="autoBtn" style="display:none">设置自动开奖</button>
    <button class="btn ghost" id="postTemplateBtn">生成发帖模板</button>
    <div id="postTemplateBox" style="display:none">
      <label>发帖模板（复制贴到论坛发抽奖帖，进度图和参与链接已拼好）</label>
      <textarea id="postTemplateText" readonly style="min-height:260px"></textarea>
      <button class="btn ghost" onclick="navigator.clipboard.writeText(document.getElementById('postTemplateText').value);this.textContent='已复制'">复制发帖模板</button>
    </div>
    <p id="msg" class="muted"></p>
  </div>
  <div class="card" id="resultCard" style="display:none"></div>
  <div class="card" id="listCard" style="display:none"></div>
</div>
<div class="col stickyCol">
  <div class="card" id="advCard"><div id="advSlot"></div></div>
</div>
</div>
<div class="cols">
<div class="col">
  <div class="card"><b>配置模板市场</b><div id="marketList"><p class="muted">加载中…</p></div></div>
  <div class="card">
    <div class="tabs">
      <button class="tabBtn active" data-tab="auto">待自动开奖</button>
      <button class="tabBtn" data-tab="history">开奖记录</button>
      <button class="tabBtn" data-tab="check">参与自查</button>
      <button class="tabBtn" data-tab="settings">默认设置</button>
    </div>
    <div id="tab-auto"><div id="autoCard"><p class="muted">暂无待自动开奖。</p></div></div>
    <div id="tab-history" style="display:none"><div id="historyCard"><p class="muted">暂无开奖记录。</p></div></div>
    <div id="tab-check" style="display:none">
      <label>帖子链接</label>
      <input type="text" id="checkTopic" placeholder="粘贴抽奖帖链接，看我参与了没、中奖了没">
      <button class="btn ghost" id="checkBtn">查询</button>
      <p id="checkMsg" class="muted"></p>
    </div>
    <div id="tab-settings" style="display:none">
      <p class="muted">把左边的中奖人数、关键词、排除用户名、满人数开奖人数存为默认，下次打开自动填好。黑名单里的人在你所有抽奖里自动排除。</p>
      <label>黑名单用户名（空格或逗号分隔）</label>
      <textarea id="blacklist" style="min-height:60px" placeholder="例如：user1 user2"></textarea>
      <label style="display:block;margin:8px 0"><input type="checkbox" id="blacklistPublic"> 公开我的黑名单（其他楼主可在我的主页一键导入，联防小号）</label>
      <button class="btn ghost" id="saveSettingsBtn">保存默认设置</button>
      <p id="settingsMsg" class="muted"></p>
    </div>
  </div>
</div>
<div class="col">
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
    <b>抽奖公正性说明模板</b>
    <button class="btn ghost" style="margin:0;flex:none;width:auto;padding:10px 18px" onclick="navigator.clipboard.writeText(document.getElementById('fairText').value);this.textContent='已复制'">复制模板</button>
  </div>
  <p class="muted">复制贴到抽奖帖里，参与者能看清规则，开奖后也能自助查询结果。点下面展开看全文。</p>
  <details><summary style="font-size:15px">查看模板全文</summary>
  <textarea id="fairText" readonly style="min-height:0;height:310px;resize:none;margin-top:10px">本次抽奖使用[許諾抽奖](${SITE})开奖，规则如下：

1. 每位用户只能参与一次，重复回复不会增加中奖概率；
2. 如设置了参与关键词，系统会检查该用户在本帖的全部发言，任意一条包含关键词即为有效参与，没有则不计入名单；
3. 已删除的回复不计入参与名单；
4. 楼主不参与抽奖；
5. 每个帖子只能开奖一次，开奖后无法重新抽取，结果不可更改；
6. 中奖楼层由系统随机抽取，开奖前参与名单可公开预览核对；
7. 开奖结果公开可查：任何人都能在抽奖站的「公开抽奖名单」里贴本帖链接，查询真实中奖名单，与公布结果一致；
8. （自动开奖时）本帖设置了自动开奖：有效参与满 __ 人后系统自动开奖，只取最先满的 __ 人进入抽奖池，满人之后回复的不计入；
9. （自助领奖时）奖品通过抽奖应用自助领取：中奖人登录[許諾抽奖](${SITE})，在开奖结果页或「我的抽奖 → 我中奖的」里领取自己的奖品；
10. （设替补时）开奖同时按随机顺序定好替补名单并公布，中奖人被作废（原因公开）或过期未领取时，由替补按顺序顶上。</textarea></details>
</div>
</div>
</div>
</div>
<p class="muted">只有帖子作者本人能给自己的帖子开奖。开奖结果会生成公开链接，可贴回帖子公示。</p>
<script>
const $=id=>document.getElementById(id);
let me=null;
function opts(){return{topic:$('topic').value.trim(),count:parseInt($('count').value)||1,keyword:$('keyword').value.trim(),exclude:$('exclude').value.trim(),excludeOp:$('excludeOp').checked,
  min_len:parseInt($('minLen').value)||0,min_trust:parseInt($('minTrust').value)||0,max_floor:parseInt($('maxFloor').value)||0,
  min_account_days:parseInt($('minAccountDays').value)||0,exclude_edited:$('excludeEdited').checked,strict_age:document.getElementById('strictAge')?document.getElementById('strictAge').checked:false,
  prize_desc:$('prizeDesc').value.trim(),
  backup_count:parseInt($('backupCount').value)||0,backup_mode:$('backupMode').value,
  weighted:$('weighted').checked,team:$('teamMode').checked,lucky:$('luckyMode').checked,predict:$('predictMode').checked,step_at:parseInt($('stepAt').value)||0,step_add:parseInt($('stepAdd').value)||0,tail_digit:$('tailDigit').value===''?null:parseInt($('tailDigit').value),exclude_recent:parseInt($('excludeRecent').value)||0,use_pool:$('usePool').checked,pool_category:document.getElementById('poolCategorySel')?.value||''};}
function fmtTime(s){return new Date(s).toLocaleString('zh-CN',{hour12:false});}
function collectTiers(){
  if(!$('useTiers').checked)return null;
  const tiers=[...document.querySelectorAll('.tierRow')].map(r=>({
    name:r.querySelector('.tierName').value.trim(),
    count:parseInt(r.querySelector('.tierCount').value)||0,
    pool_category:r.querySelector('.tierPoolCat')?.value||'',
  })).filter(t=>t.name&&t.count>0);
  return tiers.length?tiers:null;
}
function prizeSettings(){
  return{tiers:collectTiers(),
    claim_days:parseInt($('claimDays').value)||0,
    unclaimed_limit:parseInt($('unclaimedLimit').value)||0,
    prizes:[...document.querySelectorAll('.prePrize')].map(i=>i.value.trim())};
}
function autoTrigger(){
  const mode=document.querySelector('input[name=autoMode]:checked').value;
  const out={mode,threshold:parseInt($('threshold').value)||0};
  if(mode!=='count'){
    const v=$('drawAt').value;
    out.draw_at=v?new Date(v).toISOString():'';
  }
  return out;
}
function autoDesc(a){
  const tierText=a.tiers&&a.tiers.length?a.tiers.map(t=>t.name+' '+t.count+' 人').join(' · '):'抽 '+a.count+' 人';
  let s='';
  if(a.threshold)s+='有效参与 '+a.current+'/'+a.threshold+' 人';
  else s+='有效参与 '+a.current+' 人';
  if(a.draw_at)s+=(a.mode==='either'?' 或 ':' · ')+fmtTime(a.draw_at)+' 开奖';
  s+=' · '+tierText;
  if(a.keyword)s+=' · 关键词「'+escapeHtml(a.keyword)+'」';
  return s;
}
function toLocalInput(iso){
  const d=new Date(iso);const p=n=>String(n).padStart(2,'0');
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+'T'+p(d.getHours())+':'+p(d.getMinutes());
}
function claimDaysOptions(sel){
  return [0,1,3,7,15,30].map(d=>'<option value="'+d+'"'+(sel===d?' selected':'')+'>'+(d===0?'不限期':d+' 天内领取')+'</option>').join('');
}
function unclaimedOptions(sel){
  return [0,1,2,3,5].map(n=>'<option value="'+n+'"'+(sel===n?' selected':'')+'>'+(n===0?'不限制':'累计 '+n+' 次未领禁止领奖')+'</option>').join('');
}
async function loadMe(){
  const d=await (await fetch('/api/me')).json();
  if(d.ok){me=d;$('me').innerHTML='<span class="user">@'+escapeHtml(d.username)+'</span><a href="/logout">退出</a>';$('mainBox').style.display='block';loadHistory();loadAutos();loadSettings();}
  else{$('me').innerHTML='<a href="/login">论坛账号登录</a>';$('loginBox').style.display='block';}
}
async function loadSettings(){
  const d=await (await fetch('/api/settings')).json();
  if(!d.ok)return;
  const s=d.settings||{};
  window._settings=s;
  try{
    const pd=await (await fetch('/api/pool')).json();
    if(pd.ok&&pd.categories){
      window._poolCats=pd.categories;
      if(pd.categories.length){
        $('poolCategorySel').innerHTML=pd.categories.map(c=>'<option value="'+escapeHtml(c.name)+'">'+escapeHtml(c.name)+'（'+c.count+' 份）</option>').join('');
      }
    }
  }catch(e){}
  if(s.count)$('count').value=s.count;
  if(s.keyword)$('keyword').value=s.keyword;
  if(s.exclude)$('exclude').value=s.exclude;
  if(s.threshold)$('threshold').value=s.threshold;
  if(Array.isArray(s.blacklist))$('blacklist').value=s.blacklist.join(' ');
  renderTemplates();
  renderPrizes();
}
function renderTemplates(){
  const templates=(window._settings&&window._settings.templates)||[];
  $('templateSelect').innerHTML='<option value="">选择模板套用…</option>'+
    templates.map((t,i)=>'<option value="'+i+'">'+escapeHtml(t.name)+'</option>').join('');
}
function currentTemplateData(){
  return{count:parseInt($('count').value)||1,keyword:$('keyword').value.trim(),exclude:$('exclude').value.trim(),
    excludeOp:$('excludeOp').checked,threshold:parseInt($('threshold').value)||10,
    mode:document.querySelector('input[name=autoMode]:checked').value,
    tiers:collectTiers(),claim_days:parseInt($('claimDays').value)||0,
    unclaimed_limit:parseInt($('unclaimedLimit').value)||0,
    min_len:parseInt($('minLen').value)||0,min_trust:parseInt($('minTrust').value)||0,
    max_floor:parseInt($('maxFloor').value)||0,weighted:$('weighted').checked,
    min_account_days:parseInt($('minAccountDays').value)||0,exclude_edited:$('excludeEdited').checked,strict_age:document.getElementById('strictAge')?document.getElementById('strictAge').checked:false,
    prize_desc:$('prizeDesc').value.trim(),
    backup_count:parseInt($('backupCount').value)||0,backup_mode:$('backupMode').value,
    exclude_recent:parseInt($('excludeRecent').value)||0};
}
function applyTemplate(t){
  const d=t.data||{};
  if(d.count)$('count').value=d.count;
  $('keyword').value=d.keyword||'';
  $('exclude').value=d.exclude||'';
  $('excludeOp').checked=d.excludeOp!==false;
  if(d.threshold)$('threshold').value=d.threshold;
  if(d.mode){const r=document.querySelector('input[name=autoMode][value="'+d.mode+'"]');if(r){r.checked=true;r.onchange&&r.onchange();}}
  $('useTiers').checked=!!(d.tiers&&d.tiers.length);
  $('useTiers').onchange&&$('useTiers').onchange();
  if(d.tiers&&d.tiers.length){renderTierRows(d.tiers);}
  $('claimDays').value=String(d.claim_days||0);
  $('unclaimedLimit').value=String(d.unclaimed_limit||0);
  $('minLen').value=String(d.min_len||0);
  $('minTrust').value=String(d.min_trust||0);
  $('maxFloor').value=d.max_floor||0;
  $('weighted').checked=!!d.weighted;
  $('excludeRecent').value=String(d.exclude_recent||0);
  $('minAccountDays').value=String(d.min_account_days||0);
  $('excludeEdited').checked=!!d.exclude_edited;
  $('prizeDesc').value=d.prize_desc||'';
  $('backupCount').value=String(d.backup_count||0);
  $('backupMode').value=d.backup_mode||'auto';
  renderPrizes();
  $('msg').innerHTML='<span class="ok">已套用模板「'+escapeHtml(t.name)+'」</span>';
}
async function saveTemplates(templates){
  const s=window._settings||{};
  const body={count:s.count||1,keyword:s.keyword||'',exclude:s.exclude||'',threshold:s.threshold||10,
    blacklist:(s.blacklist||[]).join(' '),templates};
  const d=await (await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
  if(d.ok){window._settings=d.settings;renderTemplates();}
  return d;
}
async function loadHistory(){
  const d=await (await fetch('/api/my-draws')).json();
  if(!d.ok||!d.draws.length){$('historyCard').innerHTML='<p class="muted">暂无开奖记录。</p>';return;}
  $('historyCard').innerHTML=
    '<input type="text" id="historySearch" placeholder="搜索标题" style="margin:8px 0 6px">'+
    d.draws.map(r=>'<div class="historyItem" data-title="'+escapeHtml(r.topic_title.toLowerCase())+'" style="padding:8px 0;border-bottom:1px solid #222"><a href="/r/'+r.id+'">'+escapeHtml(r.topic_title)+'</a><div class="muted">'+fmtTime(r.created_at)+' · 参与 '+r.participants_count+' 人 · 中奖 '+r.count+' 人</div></div>').join('');
  $('historySearch').addEventListener('input',function(){
    const q=this.value.trim().toLowerCase();
    document.querySelectorAll('.historyItem').forEach(c=>{c.style.display=(!q||c.dataset.title.includes(q))?'':'none';});
  });
}
async function loadAutos(){
  const d=await (await fetch('/api/my-auto')).json();
  if(!d.ok||!d.autos.length){$('autoCard').innerHTML='<p class="muted">暂无待自动开奖。</p>';return;}
  $('autoCard').innerHTML=
    '<input type="text" id="autoSearch" placeholder="搜索标题" style="margin:8px 0 6px">'+
    d.autos.map(a=>'<div class="autoItem" data-title="'+escapeHtml(a.topic_title.toLowerCase())+'" style="padding:8px 0;border-bottom:1px solid #222"><a href="'+a.topic_url+'" target="_blank">'+escapeHtml(a.topic_title)+'</a><div class="muted">'+autoDesc(a)+' · 设置于 '+fmtTime(a.created_at)+(a.seed_commitment?' · 种子哈希 '+a.seed_commitment.slice(0,12)+'…':'')+'</div>'+
    '<button class="btn ghost" style="width:auto;padding:8px 16px;margin-top:8px" onclick="toggleAutoEdit('+a.topic_id+')">查看 / 修改</button> <button class="btn ghost" style="width:auto;padding:8px 16px;margin-top:8px" onclick="cancelAutoById('+a.topic_id+')">取消自动开奖</button> <button class="btn ghost" style="width:auto;padding:8px 16px;margin-top:8px" onclick="copyBadge('+a.topic_id+',this)">复制进度图</button>'+
    '<div id="autoEdit-'+a.topic_id+'" style="display:none">'+
    '<div class="checks" style="margin-top:6px">'+
    '<label><input type="radio" name="ae-mode-'+a.topic_id+'" value="count"'+((a.mode||'count')==='count'?' checked':'')+'> 满人数</label>'+
    '<label><input type="radio" name="ae-mode-'+a.topic_id+'" value="time"'+(a.mode==='time'?' checked':'')+'> 定时</label>'+
    '<label><input type="radio" name="ae-mode-'+a.topic_id+'" value="either"'+(a.mode==='either'?' checked':'')+'> 满人数或到时间</label></div>'+
    '<div class="row"><div><label>中奖人数'+(a.tiers&&a.tiers.length?'（分档合计）':'')+'</label><input type="number" id="ae-count-'+a.topic_id+'" value="'+a.count+'" min="1" max="100"'+(a.tiers&&a.tiers.length?' disabled':'')+'></div>'+
    '<div><label>满多少人开奖</label><input type="number" id="ae-threshold-'+a.topic_id+'" value="'+(a.threshold||10)+'" min="2"></div></div>'+
    '<label>开奖时间（定时/或到时间时填，北京时间）</label><input type="datetime-local" id="ae-drawAt-'+a.topic_id+'" value="'+(a.draw_at?toLocalInput(a.draw_at):'')+'" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px;color-scheme:dark">'+
    '<label>奖品说明（选填，公开显示）</label><input type="text" id="ae-prizeDesc-'+a.topic_id+'" value="'+escapeHtml(a.prize_desc||'')+'">'+
    '<label>关键词过滤（选填）</label><input type="text" id="ae-keyword-'+a.topic_id+'" value="'+escapeHtml(a.keyword)+'">'+
    '<label>排除用户名（选填）</label><input type="text" id="ae-exclude-'+a.topic_id+'" value="'+escapeHtml(a.exclude)+'">'+
    '<div class="checks"><label><input type="checkbox" id="ae-excludeOp-'+a.topic_id+'"'+(a.excludeOp?' checked':'')+'> 排除楼主</label></div>'+
    '<div class="row"><div><label>奖品领取期限</label><select id="ae-claimDays-'+a.topic_id+'" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">'+claimDaysOptions(a.claim_days||0)+'</select></div>'+
    '<div><label>过期未领奖限制</label><select id="ae-unclaimedLimit-'+a.topic_id+'" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">'+unclaimedOptions(a.unclaimed_limit||0)+'</select></div></div>'+
    '<div class="row"><div><label>替补人数</label><select id="ae-backupCount-'+a.topic_id+'" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">'+[0,1,2,3,5,10].map(n=>'<option value="'+n+'"'+((a.backup_count||0)===n?' selected':'')+'>'+(n===0?'不要替补':n+' 人')+'</option>').join('')+'</select></div>'+
    '<div><label>替补顺延方式</label><select id="ae-backupMode-'+a.topic_id+'" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px"><option value="auto"'+(a.backup_mode!=='manual'?' selected':'')+'>过期自动顺延</option><option value="manual"'+(a.backup_mode==='manual'?' selected':'')+'>手动确认顺延</option></select></div></div>'+
    '<label>提前填奖品（选填）</label><div id="ae-prizes-'+a.topic_id+'"></div>'+
    '<button class="btn" style="width:auto;padding:10px 22px" onclick="saveAuto('+a.topic_id+')">保存修改</button> <span id="ae-msg-'+a.topic_id+'" class="muted"></span>'+
    '</div></div>').join('');
  window._autos=d.autos;
  d.autos.forEach(a=>renderAutoEditPrizes(a.topic_id,a.prizes));
  $('autoSearch').addEventListener('input',function(){
    const q=this.value.trim().toLowerCase();
    document.querySelectorAll('.autoItem').forEach(c=>{c.style.display=(!q||c.dataset.title.includes(q))?'':'none';});
  });
}
window.renderAutoEditPrizes=(topicId,prizes)=>{
  const auto=(window._autos||[]).find(a=>a.topic_id===topicId);
  const box=document.getElementById('ae-prizes-'+topicId);
  const old=prizes||[...box.querySelectorAll('.aePrize')].map(i=>i.value);
  if(auto&&auto.tiers&&auto.tiers.length){
    let idx=0;
    box.innerHTML=auto.tiers.map(t=>{
      let s='<label>'+escapeHtml(t.name)+'奖品（'+t.count+' 份）</label>';
      for(let k=0;k<t.count;k++){s+='<input type="text" class="aePrize" placeholder="'+escapeHtml(t.name)+'奖品" value="'+escapeHtml(old[idx++]||'')+'" style="margin-bottom:8px">';}
      return s;
    }).join('');
    return;
  }
  const n=Math.max(1,Math.min(100,parseInt(document.getElementById('ae-count-'+topicId).value)||1));
  box.innerHTML=Array.from({length:n},(_,i)=>'<input type="text" class="aePrize" placeholder="第 '+(i+1)+' 名奖品" value="'+escapeHtml(old[i]||'')+'" style="margin-bottom:8px">').join('');
};
window.copyBadge=(topicId,btn)=>{
  const md='![抽奖进度]('+location.origin+'/badge/'+topicId+'.svg)';
  navigator.clipboard.writeText(md);
  btn.textContent='已复制，贴到帖子里';
  setTimeout(()=>btn.textContent='复制进度图',2000);
};
window.toggleAutoEdit=(topicId)=>{
  const box=document.getElementById('autoEdit-'+topicId);
  box.style.display=box.style.display==='none'?'block':'none';
  document.getElementById('ae-count-'+topicId).oninput=()=>renderAutoEditPrizes(topicId);
};
window.saveAuto=async(topicId)=>{
  const mode=document.querySelector('input[name=ae-mode-'+topicId+']:checked').value;
  const drawAtVal=document.getElementById('ae-drawAt-'+topicId).value;
  const body={topic:String(topicId),mode,
    draw_at:mode!=='count'&&drawAtVal?new Date(drawAtVal).toISOString():'',
    count:parseInt(document.getElementById('ae-count-'+topicId).value)||1,
    threshold:parseInt(document.getElementById('ae-threshold-'+topicId).value)||0,
    keyword:document.getElementById('ae-keyword-'+topicId).value.trim(),
    exclude:document.getElementById('ae-exclude-'+topicId).value.trim(),
    excludeOp:document.getElementById('ae-excludeOp-'+topicId).checked,
    claim_days:parseInt(document.getElementById('ae-claimDays-'+topicId).value)||0,
    unclaimed_limit:parseInt(document.getElementById('ae-unclaimedLimit-'+topicId).value)||0,
    prize_desc:document.getElementById('ae-prizeDesc-'+topicId).value.trim(),
    backup_count:parseInt(document.getElementById('ae-backupCount-'+topicId).value)||0,
    backup_mode:document.getElementById('ae-backupMode-'+topicId).value,
    prizes:[...document.querySelectorAll('#ae-prizes-'+topicId+' .aePrize')].map(i=>i.value.trim())};
  const msg=document.getElementById('ae-msg-'+topicId);
  msg.textContent='保存中…';
  const d=await (await fetch('/api/auto-draw/update',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
  if(!d.ok){msg.innerHTML='<span class="err">'+escapeHtml(d.error)+'</span>';return;}
  if(d.drawn){msg.innerHTML='<span class="ok">人数已满，已开奖：<a href="'+d.url+'">查看结果</a></span>';loadHistory();setTimeout(loadAutos,1500);return;}
  msg.innerHTML='<span class="ok">已保存，当前有效参与 '+d.current+' 人'+(d.threshold?'/'+d.threshold:'')+(d.draw_at?' · '+fmtTime(d.draw_at)+' 开奖':'')+'</span>';
  setTimeout(loadAutos,1200);
};
window.cancelAutoById=async(topicId)=>{
  if(!confirm('确认取消这个帖子的自动开奖？'))return;
  const d=await (await fetch('/api/auto-draw/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic:String(topicId)})})).json();
  if(d.ok)loadAutos();else alert(d.error||'取消失败');
};
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function applyCfg(cfg){
    const set=(id,v)=>{const el=document.getElementById(id);if(el&&v!==undefined&&v!==null)el.value=v;};
    const chk=(id,v)=>{const el=document.getElementById(id);if(el&&v!==undefined)el.checked=!!v;};
    set('count',cfg.count);set('keyword',cfg.keyword);set('exclude',cfg.exclude);
    set('threshold',cfg.threshold);set('prizeDesc',cfg.prize_desc);
    set('claimDays',cfg.claim_days);set('unclaimedLimit',cfg.unclaimed_limit);
    set('backupCount',cfg.backup_count);set('backupMode',cfg.backup_mode);
set('tailDigit',cfg.tail_digit===null||cfg.tail_digit===undefined?'':cfg.tail_digit);
    chk('excludeOp',cfg.excludeOp);chk('usePool',cfg.use_pool);chk('weighted',cfg.weighted);
if(cfg.pool_category&&$('poolCategorySel'))$('poolCategorySel').value=cfg.pool_category;
    if(cfg.tiers&&cfg.tiers.length){$('useTiers').checked=true;$('useTiers').onchange();renderTierRows(cfg.tiers);}
renderPrizes();
}
$('cloneLastBtn').onclick=async()=>{
const d=await (await fetch('/api/last-config')).json();
if(!d.ok){$('msg').innerHTML='<span class="err">'+escapeHtml(d.error||'复刻失败')+'</span>';return;}
applyCfg(d.config);
$('msg').innerHTML='<span class="ok">已复刻上次「'+escapeHtml(d.config.title||'')+'」的设置，贴新帖链接即可。</span>';
};
$('copywritingBtn').onclick=()=>{
const prize=$('prizeDesc').value.trim()||'【奖品名称】';
const kw=$('keyword').value.trim();
const tiers=collectTiers();
const count=tiers?tiers.reduce((n,t)=>n+t.count,0):(parseInt($('count').value)||1);
const tierText=tiers?tiers.map(t=>t.name+' '+t.count+' 名').join(' · '):'共 '+count+' 名';
const NL=String.fromCharCode(10);
const text=[
'# 🎁 '+prize+' · 抽奖活动',
'',
'一份心意，送给论坛的朋友们。',
'',
'---',
'',
'**奖品**',
prize+'（'+tierText+'）',
'',
'**参与方式**',
'在本帖回复即可参与'+(kw?'，回复需包含关键词「'+kw+'」':'')+'。每位用户限参与一次，重复回复不增加中奖概率。',
'',
'**开奖方式**',
'使用 [許諾抽奖]('+location.origin+') 随机抽取回复楼层。随机种子哈希开奖前公布，开奖结果公开可查、可独立验证。',
'',
'**领奖方式**',
'中奖后登录抽奖站，在开奖结果页自助领取奖品。',
'',
'---',
'',
'愿好运与你不期而遇。🍀'
].join(NL);
$('postTemplateBox').style.display='block';
$('postTemplateText').value=text;
$('msg').innerHTML='<span class="ok">文案已生成，在下面复制贴到论坛发帖。</span>';
};
$('publishTemplateBtn').onclick=async()=>{
  const name=prompt('给这个配置模板起个名字，发布后其他楼主可一键套用：');
  if(!name||!name.trim())return;
  const data={...opts(),...prizeSettings()};
  delete data.topic;delete data.prizes;
  const d=await (await fetch('/api/market',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name.trim(),data})})).json();
  $('msg').innerHTML=d.ok?'<span class="ok">已发布到模板市场。</span>':'<span class="err">'+escapeHtml(d.error||'发布失败')+'</span>';
  loadMarket();
};
async function loadMarket(){
  const el=document.getElementById('marketList');
  if(!el)return;
  const d=await (await fetch('/api/market')).json();
  if(!d.ok||!d.templates.length){el.innerHTML='<p class="muted">暂无公开模板，发布第一个吧。</p>';return;}
  window._market=d.templates;
  el.innerHTML=d.templates.map((t,i)=>'<div class="winner"><b>'+escapeHtml(t.name)+'</b> <span class="muted">@'+escapeHtml(t.host)+'</span> <button class="btn ghost" style="margin:0;padding:4px 12px" onclick="applyMarket('+i+')">套用</button></div>').join('');
}
window.applyMarket=function(i){
  const t=window._market[i];
  if(t){applyCfg(t.data);$('msg').innerHTML='<span class="ok">已套用模板「'+escapeHtml(t.name)+'」。</span>';window.scrollTo({top:0,behavior:'smooth'});}
};
loadMarket();
$('packCopyBtn').onclick=async()=>{
  const topicVal=$('topic').value.trim();
  const parts=topicVal.split('/').filter(x=>x&&!isNaN(x));const m=parts.length?[null,parts[parts.length-1]]:null;
  const badge=m?'![抽奖进度]('+location.origin+'/badge/'+m[1]+'.svg)':'（先填帖子链接生成徽章）';
  $('copywritingBtn').click();
  const copy=$('postTemplateText').value;
  const fair=document.getElementById('fairText')?.value||'';
  const pack=copy+String.fromCharCode(10)+String.fromCharCode(10)+badge+String.fromCharCode(10)+String.fromCharCode(10)+fair;
  await navigator.clipboard.writeText(pack);
  $('msg').innerHTML='<span class="ok">发帖整包已复制：文案 + 进度徽章 + 公正性说明。</span>';
};
document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){
    const btn=$('autoDraw').checked?$('autoBtn'):$('drawBtn');
    if(btn&&!btn.disabled)btn.click();
  }
});
$('shareCfgBtn').onclick=()=>{
  const cfg={...opts(),...prizeSettings()};
  delete cfg.topic;delete cfg.prizes;
  const link=location.origin+'/#cfg='+btoa(unescape(encodeURIComponent(JSON.stringify(cfg))));
  navigator.clipboard.writeText(link);
  $('shareCfgBtn').textContent='已复制';
  setTimeout(()=>$('shareCfgBtn').textContent='复制配置链接',2000);
};
(function draftAutosave(){
  const ids=['topic','prizeDesc','count','keyword','exclude','threshold'];
  try{
    const saved=JSON.parse(localStorage.getItem('lottery-draft')||'null');
    if(saved&&!location.hash.includes('cfg=')){
      ids.forEach(id=>{const el=document.getElementById(id);if(el&&saved[id])el.value=saved[id];});
      if(saved.topic)$('msg').innerHTML='<span class="muted">已恢复上次没提交的草稿。</span>';
    }
  }catch(e){}
  ids.forEach(id=>{
    const el=document.getElementById(id);
    if(el)el.addEventListener('input',()=>{
      try{
        const data={};
        ids.forEach(i=>{const e=document.getElementById(i);if(e)data[i]=e.value;});
        localStorage.setItem('lottery-draft',JSON.stringify(data));
      }catch(e){}
    });
  });
})();
(function applySharedCfg(){
  const m=location.hash.match(/#cfg=([A-Za-z0-9+/=]+)/);
  if(!m)return;
  try{
 const cfg=JSON.parse(decodeURIComponent(escape(atob(m[1]))));
applyCfg(cfg);
    $('msg').innerHTML='<span class="ok">已套用分享的抽奖配置，贴上帖子链接就能开奖。</span>';
  }catch(e){}
})();
$('previewBtn').onclick=async()=>{
  $('msg').textContent='正在拉取帖子回复…';
  const d=await (await fetch('/api/preview',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(opts())})).json();
  if(!d.ok){$('msg').innerHTML='<span class="err">'+escapeHtml(d.error)+'</span>';return;}
  window._seedToken=d.seed_token||'';
  $('msg').innerHTML='帖子：'+escapeHtml(d.topic.title)+'（楼主 @'+escapeHtml(d.topic.op)+'）'+(d.is_author?'':'<span class="err"> 你不是楼主，不能给这篇帖开奖</span>')+(d.already_drawn?'<span class="err"> 这个帖子已经开过奖了，每个帖子只能抽一次，<a href="'+d.already_drawn.url+'">查看开奖结果</a></span>':'')+(d.auto_draw?'<span class="ok"> 已设置自动开奖：'+autoDesc({...d.auto_draw,keyword:''})+'</span> <button class="btn ghost" onclick="cancelAuto()">取消自动开奖</button>':'');
  $('listCard').style.display='block';
  const winnersHtml=d.already_drawn?'<b>中奖名单（真实开奖结果，参与 '+d.already_drawn.participants_count+' 人，中奖 '+d.already_drawn.count+' 人）</b>'+d.already_drawn.winners.map(w=>'<div class="winner"><span class="floor">#'+w.floor+'</span>'+(w.avatar?'<img class="avatar" src="'+w.avatar+'">':'')+'@'+escapeHtml(w.username)+'</div>').join('')+'<p><a href="'+d.already_drawn.url+'">查看完整开奖结果</a></p><hr style="border-color:#262626">':'';
 const avatarCount={};const excerptCount={};
d.participants.forEach(p=>{
if(p.avatar)avatarCount[p.avatar]=(avatarCount[p.avatar]||0)+1;
const ex=(p.excerpt||'').trim();
if(ex.length>=4)excerptCount[ex]=(excerptCount[ex]||0)+1;
});
const dupAvatars=Object.values(avatarCount).filter(n=>n>=3).length;
const dupTexts=Object.values(excerptCount).filter(n=>n>=3).length;
const altHint=(dupAvatars||dupTexts)
?'<p class="err">⚠️ 小号聚集提示：'+(dupAvatars?dupAvatars+' 组相同头像':'')+(dupAvatars&&dupTexts?'，':'')+(dupTexts?dupTexts+' 组相同回复内容':'')+'（每组 3 人以上），开奖前留意一下。</p>':'';
$('listCard').innerHTML=winnersHtml+altHint+(d.seed_commitment?'<p class="muted">本次开奖种子哈希（开奖前承诺，开奖后可验证）：'+escapeHtml(d.seed_commitment.slice(0,16))+'…</p>':'')+'<b>参与名单（'+d.participants.length+' 人）</b><table><tr><th>楼层</th><th>用户</th><th>回复</th><th>时间</th></tr>'+
    d.participants.map(p=>'<tr><td>#'+p.floor+'</td><td>'+(p.avatar?'<img class="avatar" src="'+p.avatar+'">':'')+'@'+escapeHtml(p.username)+'</td><td class="muted">'+escapeHtml(p.excerpt)+'</td><td class="muted">'+fmtTime(p.created_at)+'</td></tr>').join('')+'</table>';
};
function confirmSummary(action){
  if(!$('topic').value.trim()){$('topic').focus();$('topic').scrollIntoView({behavior:'smooth',block:'center'});$('msg').innerHTML='<span class="err">先填帖子链接。</span>';return false;}
  const ps0=prizeSettings();
  if(ps0.use_pool&&window._poolCats){
    const cat=window._poolCats.find(c=>c.name===(ps0.pool_category||'默认库存'));
    const need=ps0.tiers?ps0.tiers.reduce((n,t)=>n+t.count,0):(parseInt($('count').value)||1);
    if(cat&&cat.count<need&&!confirm('奖品池「'+cat.name+'」只有 '+cat.count+' 份，不够 '+need+' 位中奖人，继续吗？'))return false;
  }
  const o=opts();const ps=prizeSettings();
  const lines=[action+'确认：',
    '帖子：'+($('topic').value.trim()||'（没填）'),
    '中奖人数：'+(ps.tiers?ps.tiers.map(t=>t.name+' '+t.count+' 人').join('、'):o.count+' 人'),
    o.keyword?'关键词：'+o.keyword:'关键词：无',
    '排除楼主：'+(o.excludeOp?'是':'否'),
    ps.use_pool?'奖品来源：奖品池「'+(ps.pool_category||'默认库存')+'」':'奖品来源：手动填写',
    ps.backup_count?'替补：'+ps.backup_count+' 人（'+(ps.backup_mode==='manual'?'手动顺延':'自动顺延')+'）':'替补：无',
    o.tail_digit!==null&&o.tail_digit!==undefined?'尾数玩法：尾号 '+o.tail_digit:'抽取方式：随机'];
  return confirm(lines.join(String.fromCharCode(10)));
}
$('drawBtn').onclick=async()=>{
  if(!confirmSummary('开奖'))return;
  $('drawBtn').disabled=true;$('msg').textContent='开奖中…';
  const d=await (await fetch('/api/draw',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...opts(),...prizeSettings(),seed_token:window._seedToken||''})})).json();
  $('drawBtn').disabled=false;
  if(!d.ok){$('msg').innerHTML='<span class="err">'+escapeHtml(d.error)+'</span>';return;}
  try{localStorage.removeItem('lottery-draft')}catch(e){}
  $('msg').innerHTML='<span class="ok">开奖完成</span>';
  playDrawAnimation(d.participants||d.winners,d.winners);
  window._atWinners=d.winners.map(w=>'@'+w.username).join(' ');
  const md='🎉 开奖结果（参与 '+d.participants_count+' 人）\\n\\n'+d.winners.map((w,i)=>(i+1)+'. #'+w.floor+' @'+w.username).join('\\n')+'\\n\\n结果链接：'+d.url;
  $('resultCard').style.display='block';
  $('resultCard').innerHTML='<b>中奖名单</b>'+d.winners.map(w=>'<div class="winner"><span class="floor">#'+w.floor+'</span>'+(w.avatar?'<img class="avatar" src="'+w.avatar+'">':'')+'@'+escapeHtml(w.username)+'</div>').join('')+
    '<p>结果链接：<a href="'+d.url+'">'+d.url+'</a></p><label>复制这段贴回帖子公示</label><textarea id="mdText" readonly>'+escapeHtml(md)+'</textarea><button class="btn ghost" onclick="navigator.clipboard.writeText(document.getElementById(\\'mdText\\').value);this.textContent=\\'已复制\\'">复制名单</button>'+
    '<label>公布名单（复制贴回论坛抽奖帖）</label><textarea id="announceText" readonly style="min-height:180px">'+escapeHtml(d.announce_text||'')+'</textarea><button class="btn ghost" onclick="navigator.clipboard.writeText(document.getElementById(\\'announceText\\').value);this.textContent=\\'已复制\\'">复制公布名单</button>'+
    '<button class="btn ghost" onclick="navigator.clipboard.writeText(window._atWinners);this.textContent=\\'已复制\\'">复制 @中奖人</button>'+
    ((d.backups&&d.backups.length)?'<p class="muted">替补名单：'+d.backups.map((b,i)=>'替补'+(i+1)+' #'+b.floor+' @'+escapeHtml(b.username)+(b.tier?'（'+escapeHtml(b.tier)+'）':'')).join(' · ')+'</p>':'')+
    '<a class="btn" href="'+d.url+'">去发奖品</a> <a class="btn ghost" href="'+d.topic_url+'" target="_blank">去论坛回帖公布</a><p class="muted">公布名单：复制上面的名单贴回抽奖帖；发奖品：到结果页填好奖品保存，中奖人自助领取。</p>';
  loadHistory();
};
function renderPrizes(){
  const old=[...document.querySelectorAll('.prePrize')].map(i=>i.value);
  const tiers=collectTiers();
  if(tiers){
    let idx=0;
    $('prizeInputs').innerHTML=tiers.map(t=>{
      let s='<label>'+escapeHtml(t.name)+'奖品（'+t.count+' 份）</label>';
      for(let k=0;k<t.count;k++){s+='<input type="text" class="prePrize" placeholder="'+escapeHtml(t.name)+'奖品" value="'+escapeHtml(old[idx++]||'')+'" style="margin-bottom:8px">';}
      return s;
    }).join('');
    $('count').value=tiers.reduce((s,t)=>s+t.count,0);
    return;
  }
  const n=Math.max(1,Math.min(100,parseInt($('count').value)||1));
  $('prizeInputs').innerHTML=Array.from({length:n},(_,i)=>'<input type="text" class="prePrize" placeholder="第 '+(i+1)+' 名奖品" value="'+escapeHtml(old[i]||'')+'" style="margin-bottom:8px">').join('');
}
$('count').oninput=renderPrizes;
function renderTierRows(tiers){
  const data=tiers&&tiers.length?tiers:[{name:'一等奖',count:1},{name:'二等奖',count:3}];
  $('tierRows').innerHTML=data.map(t=>
    '<div class="tierRow row" style="margin-bottom:8px;align-items:end">'+
    '<div><label>档位名</label><input type="text" class="tierName" value="'+escapeHtml(t.name)+'"></div>'+
    '<div><label>人数</label><input type="number" class="tierCount" value="'+t.count+'" min="1" max="100"></div>'+
    '<div><label>奖品池分类</label><select class="tierPoolCat" style="width:100%;padding:11px 12px;font-size:15px"><option value="">跟随上方分类</option>'+
    (window._poolCats||[]).map(c=>'<option value="'+escapeHtml(c.name)+'"'+(t.pool_category===c.name?' selected':'')+'>'+escapeHtml(c.name)+'（'+c.count+' 份）</option>').join('')+'</select></div>'+
    '<div style="flex:none"><button class="btn ghost tierDel" style="margin:0;padding:10px 14px">删</button></div></div>').join('');
  document.querySelectorAll('.tierRow .tierName,.tierRow .tierCount').forEach(i=>i.oninput=renderPrizes);
  document.querySelectorAll('.tierDel').forEach(b=>b.onclick=()=>{b.closest('.tierRow').remove();renderPrizes();});
}
$('useTiers').onchange=()=>{
  const on=$('useTiers').checked;
  $('tierBox').style.display=on?'block':'none';
  $('count').disabled=on;
  if(on&&!document.querySelector('.tierRow'))renderTierRows();
  renderPrizes();
};
$('addTierBtn').onclick=()=>{
  const tiers=collectTiers()||[];
  const names=['一等奖','二等奖','三等奖','四等奖','五等奖','六等奖','七等奖','八等奖','九等奖','十等奖'];
  tiers.push({name:names[tiers.length]||('第'+(tiers.length+1)+'档'),count:1});
  renderTierRows(tiers);
  renderPrizes();
};
document.querySelectorAll('input[name=autoMode]').forEach(r=>r.onchange=()=>{
  const mode=document.querySelector('input[name=autoMode]:checked').value;
  $('thresholdRow').style.display=mode==='time'?'none':'block';
  $('drawAtRow').style.display=mode==='count'?'none':'block';
});
$('autoDraw').onchange=()=>{
  const on=$('autoDraw').checked;
  $('autoBox').style.display=on?'block':'none';
  $('autoBtn').style.display=on?'inline-block':'none';
  $('drawBtn').style.display=on?'none':'inline-block';
  
};
$('autoBtn').onclick=async()=>{
  const body={...opts(),...autoTrigger(),...prizeSettings()};
  const desc=body.mode==='time'?'到 '+fmtTime(body.draw_at)+' 自动开奖'
    :body.mode==='either'?'有效参与满 '+body.threshold+' 人或到 '+fmtTime(body.draw_at)+'，先到为准自动开奖'
    :'有效参与满 '+body.threshold+' 人后自动开奖';
  if(!confirmSummary('自动开奖（'+desc+'）'))return;
  $('autoBtn').disabled=true;$('msg').textContent='设置中…';
  const d=await (await fetch('/api/auto-draw',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
  $('autoBtn').disabled=false;
  if(!d.ok){$('msg').innerHTML='<span class="err">'+escapeHtml(d.error)+'</span>';return;}
  if(d.drawn){$('msg').innerHTML='<span class="ok">已满足条件，已自动开奖：<a href="'+d.url+'">查看结果</a></span>';loadHistory();loadAutos();return;}
  $('msg').innerHTML='<span class="ok">自动开奖已设置：当前有效参与 '+d.current+' 人'+(d.threshold?'/'+d.threshold:'')+(d.draw_at?' · '+fmtTime(d.draw_at)+' 开奖':'')+'。</span>';loadAutos();
};
window.cancelAuto=async()=>{
  if(!confirm('确认取消这个帖子的自动开奖？'))return;
  const d=await (await fetch('/api/auto-draw/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic:$('topic').value.trim()})})).json();
  $('msg').innerHTML=d.ok?'<span class="ok">自动开奖已取消</span>':'<span class="err">'+escapeHtml(d.error)+'</span>';
};
$('saveSettingsBtn').onclick=async()=>{
  const body={count:parseInt($('count').value)||1,keyword:$('keyword').value.trim(),
    exclude:$('exclude').value.trim(),threshold:parseInt($('threshold').value)||10,
    blacklist:$('blacklist').value.trim()};
  const d=await (await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
  $('settingsMsg').innerHTML=d.ok?'<span class="ok">已保存，下次打开自动填好；黑名单立即生效。</span>':'<span class="err">'+escapeHtml(d.error||'保存失败')+'</span>';
};
const tgTestBtn=document.getElementById('tgTestBtn');
if(tgTestBtn)tgTestBtn.onclick=async()=>{
  const msg=document.getElementById('tgMsg');
  msg.textContent='发送中…';
  const d=await (await fetch('/api/tg-test',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({tg_token:document.getElementById('tgToken').value.trim(),
      tg_chat_id:document.getElementById('tgChatId').value.trim()})})).json();
  msg.innerHTML=d.ok?'<span class="ok">测试消息已发送，去 TG 看看。记得点下面「保存设置」保存。</span>'
    :'<span class="err">'+escapeHtml(d.error||'发送失败')+'</span>';
};
const cfTestBtn=document.getElementById('cfTestBtn');
if(cfTestBtn)cfTestBtn.onclick=async()=>{
  const msg=document.getElementById('cfMsg');
  msg.textContent='测试中…';
  const d=await (await fetch('/api/cf-test',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({cf_token:document.getElementById('cfToken').value.trim(),
      cf_account_id:document.getElementById('cfAccountId').value.trim(),
      cf_kv_ns:document.getElementById('cfKvNs').value.trim()})})).json();
  msg.innerHTML=d.ok?'<span class="ok">连接成功，记得点下面「保存设置」保存。之后你的自动开奖每分钟检查。</span>'
    :'<span class="err">'+escapeHtml(d.error||'测试失败')+'</span>';
};
$('checkBtn').onclick=async()=>{
  const topic=$('checkTopic').value.trim();
  if(!topic){$('checkMsg').textContent='先贴帖子链接';return;}
  $('checkMsg').textContent='查询中…';
  const d=await (await fetch('/api/my-status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic})})).json();
  if(!d.ok){$('checkMsg').innerHTML='<span class="err">'+escapeHtml(d.error)+'</span>';return;}
  const lines=[];
  lines.push('帖子：'+escapeHtml(d.topic.title)+'（楼主 @'+escapeHtml(d.topic.op)+'）');
  if(d.drawn)lines.push('已开奖：<a href="'+d.drawn.url+'">查看结果</a>');
  else if(d.auto)lines.push('自动开奖进行中：'+autoDesc({...d.auto,keyword:''}));
  else lines.push('这个帖子还没设置抽奖。');
  if(d.me)lines.push('<span class="ok">你已有效参与（#'+d.me.floor+' 楼）</span>');
  else lines.push('你不在有效参与名单里（没回复、回复不含关键词，或被排除）。');
  if(d.winner){
    lines.push('<span class="ok">🎉 你中奖了（#'+d.winner.floor+' 楼'+(d.winner.tier?' · '+escapeHtml(d.winner.tier):'')+'）</span>'+
      (d.winner.claimed?'，奖品已领取。':'，<a href="'+d.drawn.url+'">去结果页领奖</a>'+(d.winner.claim_deadline?'（截止 '+fmtTime(d.winner.claim_deadline)+'）':'')+'。'));
  }
  if(d.unclaimed_total)lines.push('你有 '+d.unclaimed_total+' 份中奖奖品未领取'+(d.unclaimed_expired?'，其中 '+d.unclaimed_expired+' 份已过期':'')+'。');
  $('checkMsg').innerHTML=lines.join('<br>');
};
$('templateSelect').onchange=()=>{
  const i=parseInt($('templateSelect').value);
  const templates=(window._settings&&window._settings.templates)||[];
  if(!isNaN(i)&&templates[i])applyTemplate(templates[i]);
};
$('saveTemplateBtn').onclick=async()=>{
  const name=prompt('模板名字（比如：月付三份）');
  if(!name||!name.trim())return;
  const templates=[...((window._settings&&window._settings.templates)||[])];
  const idx=templates.findIndex(t=>t.name===name.trim());
  const entry={name:name.trim(),data:currentTemplateData()};
  if(idx>=0)templates[idx]=entry;else templates.push(entry);
  const d=await saveTemplates(templates.slice(0,10));
  $('msg').innerHTML=d.ok?'<span class="ok">模板「'+escapeHtml(name.trim())+'」已保存</span>':'<span class="err">保存失败</span>';
};
$('deleteTemplateBtn').onclick=async()=>{
  const i=parseInt($('templateSelect').value);
  const templates=[...((window._settings&&window._settings.templates)||[])];
  if(isNaN(i)||!templates[i]){$('msg').textContent='先选择要删的模板';return;}
  if(!confirm('删除模板「'+templates[i].name+'」？'))return;
  templates.splice(i,1);
  const d=await saveTemplates(templates);
  $('msg').innerHTML=d.ok?'<span class="ok">模板已删除</span>':'<span class="err">删除失败</span>';
};
document.querySelectorAll('.tabBtn').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.tabBtn').forEach(x=>x.classList.toggle('active',x===b));
  ['auto','history','check','settings'].forEach(t=>{
    document.getElementById('tab-'+t).style.display=t===b.dataset.tab?'block':'none';
  });
});
$('postTemplateBtn').onclick=()=>{
  const topicVal=$('topic').value.trim();
  const parts=topicVal.split('/').filter(x=>x&&!isNaN(x));const m=parts.length?[null,parts[parts.length-1]]:null;
  const topicId=m?m[1]:'';
  const tiers=collectTiers();
  const count=tiers?tiers.reduce((s,t)=>s+t.count,0):(parseInt($('count').value)||1);
  const tierText=tiers?tiers.map(t=>t.name+' '+t.count+' 名').join(' · '):'共 '+count+' 名';
  const prize=$('prizeDesc').value.trim();
  const lines=[];
  lines.push('# 🎁 '+(prize||'抽奖活动'));
  lines.push('');
  lines.push('一份心意，送给论坛的朋友们。');
  lines.push('');
  lines.push('---');
  lines.push('');
  lines.push('**奖品**');
  lines.push((prize||'【奖品名称】')+'（'+tierText+'）');
  lines.push('');
  lines.push('**参与方式**');
  if($('keyword').value.trim())lines.push('回复本帖，回复包含关键词「'+$('keyword').value.trim()+'」即为有效参与（多个关键词含任意一个即可）。每位用户限参与一次。');
  else lines.push('回复本帖即可参与。每位用户限参与一次，重复回复不增加中奖概率。');
  lines.push('');
  lines.push('**开奖方式**');
  if($('autoDraw').checked){
    const t=autoTrigger();
    if(t.mode==='count')lines.push('有效参与满 '+t.threshold+' 人后系统自动开奖，只取最先满的 '+t.threshold+' 人进入抽奖池，满人之后回复的不计入。');
    else if(t.mode==='time')lines.push(fmtTime(t.draw_at)+' 系统自动开奖。');
    else lines.push('有效参与满 '+t.threshold+' 人或到 '+fmtTime(t.draw_at)+'，先到为准自动开奖。');
  }else lines.push('由楼主手动开奖，随机抽取回复楼层。');
  const backupCount=parseInt($('backupCount').value)||0;
  if(backupCount)lines.push('另设替补 '+backupCount+' 人'+(tiers?'（每档）':'')+'，中奖人作废或过期未领取时按顺序顶上。');
  lines.push('');
  if(topicId){
    lines.push('![抽奖进度]('+location.origin+'/badge/'+topicId+'.svg)');
    lines.push('');
    lines.push('参与名单与中奖概率：'+location.origin+'/join/'+topicId);
    lines.push('');
  }
  lines.push('---');
  lines.push('');
  lines.push(document.getElementById('fairText').value);
  lines.push('');
  lines.push('愿好运与你不期而遇。🍀');
  $('postTemplateText').value=lines.join(String.fromCharCode(10));
  $('postTemplateBox').style.display='block';
  $('postTemplateBox').scrollIntoView({behavior:'smooth',block:'nearest'});
};
// 电脑版把高级设置挪到右栏空白处，手机版留在表单里
(function(){
  const adv=document.getElementById('advBox');
  const slot=document.getElementById('advSlot');
  const anchor=document.getElementById('previewBtn');
  function place(){
    if(window.innerWidth>=1024){
      if(adv.parentNode!==slot)slot.appendChild(adv);
      adv.open=true;
    }
    else if(adv.parentNode!==anchor.parentNode){ anchor.parentNode.insertBefore(adv,anchor); }
  }
  place();
  window.addEventListener('resize',place);
  // 两栏吸顶：栏比屏幕高时先正常滚到底部再吸住，避免底部内容够不着
  function stickTop(){
    document.querySelectorAll('.stickyCol').forEach(col=>{
      col.style.top=Math.min(20,window.innerHeight-col.offsetHeight-20)+'px';
    });
  }
  stickTop();
  window.addEventListener('resize',stickTop);
  setTimeout(stickTop,300);
})();
renderPrizes();
loadMe();
</script>`);
}
function resultPage(r, canReply, prizes, viewer) {
  const winnerRow = (w, label) => {
    const dl = w.claim_deadline || r.claim_deadline;
    const expired = !r.claimed?.[w.username] && dl && Date.now() > Date.parse(dl);
    const hasBackup = (r.backups || []).some((b) => b.status === "waiting" && (b.tier || null) === (w.tier || null));
    return `<div class="winner"><span class="floor">#${w.floor}</span>${w.avatar ? `<img class="avatar" src="${esc(w.avatar)}">` : ""}@${esc(w.username)} <span class="muted">${esc(label)}</span>${w.promoted_from_backup ? ' <span class="muted">（替补顶上）</span>' : ""}${r.claimed?.[w.username] ? ' <span class="ok">已领取</span>' : expired ? ' <span class="err">已过期未领</span>' : ""}${canReply && !r.claimed?.[w.username] ? ` <button class="btn ghost" style="width:auto;padding:4px 12px;margin:0;font-size:13px" onclick="voidWinner('${esc(w.username)}')">作废</button>${expired && hasBackup ? ` <button class="btn ghost" style="width:auto;padding:4px 12px;margin:0;font-size:13px" onclick="promoteBackup('${esc(w.username)}')">顺延替补</button>` : ""}` : ""}</div>`;
  };
  let winners;
  if (r.tiers?.length) {
    winners = r.tiers.map((t) => {
      const group = r.winners.filter((w) => w.tier === t.name);
      if (!group.length) return "";
      return `<p style="margin:14px 0 2px"><b style="color:#c9a86a">${esc(t.name)}</b> <span class="muted">${group.length} 人</span></p>` +
        group.map((w) => winnerRow(w, t.name)).join("");
    }).join("");
  } else {
    winners = r.winners.map((w, i) => winnerRow(w, `第 ${i + 1} 名`)).join("");
  }
  const participants = r.participants.map((p) =>
    `<tr class="partRow" data-user="${esc(p.username.toLowerCase())}"><td>#${p.floor}</td><td>${p.avatar ? `<img class="avatar" src="${esc(p.avatar)}">` : ""}@${esc(p.username)}</td><td class="muted">${esc(p.excerpt)}</td></tr>`).join("");
  const optsText = [
    r.opts.excludeOp ? "排除楼主" : "含楼主",
    "每人只算一次",
    r.opts.keyword ? `关键词「${r.opts.keyword}」` : "",
    r.opts.minLen ? `回复至少 ${r.opts.minLen} 字` : "",
    r.opts.maxFloor ? `只抽前 ${r.opts.maxFloor} 楼` : "",
    r.opts.minTrust ? `信任等级 TL${r.opts.minTrust}+` : "",
    r.opts.weighted ? "按回复点赞数加权" : "",
    r.opts.minAccountDays ? `注册满 ${r.opts.minAccountDays} 天` : "",
    r.opts.excludeEdited ? "排除编辑过的回复" : "",
    r.tiers?.length ? r.tiers.map((t) => `${t.name} ${t.count} 人`).join(" · ") : "",
  ].filter(Boolean).join(" · ");
  const deadlineText = r.claim_deadline
    ? `奖品领取截止 ${esc(fmtBJ(r.claim_deadline))}（北京时间），过期作废`
    : "";
  const poolJson = JSON.stringify(r.participants.map((p) => [p.floor, p.username, p.likes || 0])).replace(/</g, "\\u003c");
  const winnerFloorsJson = JSON.stringify([
    ...r.winners.map((w) => w.floor),
    ...(r.winner_history || []).map((h) => h.floor),
  ]);
  const backupFloorsJson = JSON.stringify((r.backups || []).map((b) => b.floor));
  const tiersJson = JSON.stringify(r.tiers || null);
  const claimDaysOptions = [0, 1, 3, 7, 15, 30].map((d) =>
    `<option value="${d}"${(r.claim_days || 0) === d ? " selected" : ""}>${d === 0 ? "不限期" : d + " 天内领取"}</option>`).join("");
  return page("开奖结果", `
<h1>开奖<span class="gold">结果</span></h1>
<div class="sub"><a href="${esc(r.topic_url)}">${esc(r.topic_title)}</a></div>
${navHtml("")}
<div class="cols">
<div class="col">
<div class="card">
  <p class="muted">楼主 @${esc(r.op)} · 开奖人 <a href="/u/${encodeURIComponent(r.drawn_by)}">@${esc(r.drawn_by)}</a> · ${esc(fmtBJ(r.created_at))}（北京时间）</p>
  <p class="muted">参与 ${r.participants_count} 人，抽取 ${r.count} 人 · ${esc(optsText)}${deadlineText ? ` · ${deadlineText}` : ""}</p>
  ${r.prize_desc ? `<p>奖品：<span class="prizeDesc">${esc(r.prize_desc)}</span></p>` : ""}
  ${winners}
  <p><button class="btn ghost" style="width:auto" onclick="replayDraw()">回放开奖过程</button>
  <button class="btn ghost" style="width:auto" onclick="navigator.clipboard.writeText('${r.winners.map((w) => "@" + esc(w.username)).join(" ")}');this.textContent='已复制 @中奖人'">复制 @中奖人</button>
  <button class="btn ghost" style="width:auto" onclick="copyReplyTemplate(this)">复制开奖回帖模板</button></p>
<script>
function copyReplyTemplate(btn){
  const text=${JSON.stringify(r.winners.map((w) => "@" + w.username).join(" ") + " 恭喜中奖！\n\n" + announceText(r)).replace(/</g, "\u003c")};
  navigator.clipboard.writeText(text);
  btn.textContent='已复制回帖模板';
}
</script>
</div>
<div class="card"><b>公平验证清单</b>
<p>${r.participants_hash ? "✅" : "—"} 参与名单哈希已公布（名单改动哈希即变）</p>
<p>${r.seed_commitment ? "✅" : "—"} 随机种子承诺（开奖前公布哈希）</p>
<p>${r.drand_ok ? "✅" : "⚠️"} drand 公共随机信标${r.drand_ok ? "（第 " + r.drand_round + " 轮，可去官网核对）" : "（本次不可用，纯种子开奖）"}</p>
<p>✅ 开奖算法 v1（种子经 SHA-256 展开洗牌，可独立复算）</p>
<p class="muted">普通用户看这四项全绿即可放心；想自己算的点下面重算按钮或去 /verify。</p></div>
<div class="card"><b>中奖头像墙</b><div class="avatarWall">${r.winners.filter((w) => w.avatar).map((w) => `<a href="/u/${encodeURIComponent(w.username)}"><img src="${esc(w.avatar)}" title="#${w.floor} @${esc(w.username)}" alt="@${esc(w.username)}" style="width:56px;height:56px"></a>`).join("")}</div>
${(r.predict_hits || []).length ? `<p>预测命中：${r.predict_hits.map((x) => `@${esc(x.username)}（#${x.floor} 楼）`).join("、")}</p>` : ""}
<p class="muted">短链：<a href="/s/${r.id}">${esc(SITE.replace("https://", ""))}/s/${r.id}</a>
<button class="btn ghost" onclick="copyAllResult(this)">一键复制全部（名单+短链+公布文案）</button>
<button class="btn ghost" onclick="makeWinnerPoster()">生成中奖海报</button>
<a class="btn ghost" style="display:inline-block;text-decoration:none" target="_blank" href="https://t.me/share/url?url=${encodeURIComponent(SITE + "/s/" + r.id)}&text=${encodeURIComponent("🎉 抽奖结果公布：" + r.topic_title)}">分享到 TG</a></p>
<script>
function makeWinnerPoster(){
  const winners=${JSON.stringify(r.winners.map((w) => ({ floor: w.floor, username: w.username, avatar: w.avatar || "" }))).replace(/</g, "\u003c")};
  const c=document.createElement('canvas');c.width=900;c.height=560+winners.length*90;
  const x=c.getContext('2d');
  x.fillStyle='#0a0a0a';x.fillRect(0,0,c.width,c.height);
  x.strokeStyle='#c9a86a';x.lineWidth=4;x.strokeRect(24,24,c.width-48,c.height-48);
  x.textAlign='center';
  x.fillStyle='#c9a86a';x.font='700 56px sans-serif';x.fillText('🎉 中奖名单',450,110);
  x.fillStyle='#999';x.font='28px sans-serif';x.fillText(${JSON.stringify(r.topic_title).replace(/</g, "\u003c")}.slice(0,30),450,165);
  let y=250;
  const drawRow=(w)=>{
    x.fillStyle='#eee';x.font='36px sans-serif';
    x.fillText('#'+w.floor+'  @'+w.username,450,y);
    y+=90;
  };
  winners.forEach(drawRow);
  x.fillStyle='#c9a86a';x.font='26px sans-serif';
  x.fillText('許諾抽奖 · '+location.host+'/s/${r.id}',450,c.height-60);
  const a=document.createElement('a');a.href=c.toDataURL('image/png');a.download='中奖海报.png';a.click();
}
</script>
<script>
function copyAllResult(btn){
  const text=${JSON.stringify(["🎉 中奖名单", ...r.winners.map((w, i) => (i + 1) + ". #" + w.floor + " @" + w.username), "", "结果链接：" + SITE + "/s/" + r.id, "", announceText(r)].join(String.fromCharCode(10))).replace(/</g, "\u003c")};
  navigator.clipboard.writeText(text);
  btn.textContent='已复制全部';
}
</script></div>
${(r.backups || []).length || (r.winner_history || []).length ? `<div class="card"><b>替补名单与顺延记录</b>
<p class="muted">替补顺序开奖时由随机洗牌定好。中奖人被作废（原因公开）或过期未领取时，替补按顺序顶上，奖品转给替补，领取期限重新计时。顺延方式：${r.backup_mode === "manual" ? "楼主手动确认" : "过期自动顺延"}。</p>
${(r.backups || []).map((b, i) => `<div class="winner"><span class="floor">#${b.floor}</span>${b.avatar ? `<img class="avatar" src="${esc(b.avatar)}">` : ""}@${esc(b.username)} <span class="muted">替补${i + 1}${b.tier ? ` · ${esc(b.tier)}` : ""} · ${b.status === "promoted" ? `已顶上（替 @${esc(b.for_username || "")}）` : "等待中"}</span></div>`).join("")}
${(r.winner_history || []).map((h) => `<p class="muted">@${esc(h.username)}（#${h.floor} 楼${h.tier ? ` · ${esc(h.tier)}` : ""}）${h.status === "voided" ? `被楼主作废，原因：${esc(h.reason)}` : "过期未领取"}${h.replaced_by ? `，由替补 @${esc(h.replaced_by)} 顶上` : "，无替补顶上"} · ${esc(fmtBJ(h.at))}</p>`).join("")}
</div>` : ""}
<script>
function replayDraw(){
  playDrawAnimation(${JSON.stringify(r.participants.map((x) => ({ floor: x.floor, username: x.username }))).replace(/</g, "\u003c")},
    ${JSON.stringify(r.winners.map((w) => ({ floor: w.floor, username: w.username, tier: w.tier || null }))).replace(/</g, "\u003c")});
}
async function voidWinner(username){
  const reason=prompt('作废 @'+username+' 的中奖资格？必须填原因，原因会公开显示在结果页，替补将顶上。');
  if(!reason||!reason.trim())return;
  const d=await (await fetch('/api/void-winner',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}',username,reason:reason.trim()})})).json();
  if(d.ok){alert(d.promoted?'已作废，替补 @'+d.promoted+' 已顶上。':'已作废，没有替补可顶。');location.reload();}
  else alert(d.error||'作废失败');
}
async function promoteBackup(username){
  if(!confirm('确认把 @'+username+' 的名额顺延给下一位替补？'))return;
  const d=await (await fetch('/api/promote-backup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}',username})})).json();
  if(d.ok){alert(d.promoted?'替补 @'+d.promoted+' 已顶上。':'没有替补可顶。');location.reload();}
  else alert(d.error||'顺延失败');
}
</script>
${canReply ? `<div class="card"><b>发奖品 / 公布名单</b>
<p class="muted">公布名单复制下面名单贴回抽奖帖；奖品填好保存后中奖人自助领取。</p>
<button class="btn ghost" onclick="navigator.clipboard.writeText(document.getElementById('announceText').value);this.textContent='已复制公布名单'">复制公布名单</button> <a class="btn ghost" href="${esc(r.topic_url)}" target="_blank">去论坛回帖</a>
<label>给每位中奖人填奖品（CDK、兑换码、链接等），保存后中奖人登录自助领取</label>
${r.winners.map((w) => `<label>#${w.floor} @${esc(w.username)}${w.tier ? `（${esc(w.tier)}）` : ""} ${r.claimed?.[w.username] ? '<span class="ok">已自助领取</span>' : ""}</label><input type="text" class="prizeInput" data-username="${esc(w.username)}" value="${esc(prizes?.[w.username] || "")}" placeholder="填发给 @${esc(w.username)} 的奖品">`).join("")}
<label>奖品领取期限</label>
<select id="claimDays" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">${claimDaysOptions}</select>
<button class="btn" onclick="savePrizes(this)">保存奖品（中奖人自助领取）</button>
<p id="prizeMsg" class="muted"></p>
<script>
async function savePrizes(btn){
  const prizes={};
  document.querySelectorAll('.prizeInput').forEach(i=>{if(i.value.trim())prizes[i.dataset.username]=i.value.trim();});
  if(!Object.keys(prizes).length){alert('先填奖品内容');return;}
  btn.disabled=true;btn.textContent='保存中…';
  const d=await (await fetch('/api/save-prizes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}',prizes,claim_days:parseInt(document.getElementById('claimDays').value)||0})})).json();
  btn.disabled=false;btn.textContent='保存奖品（中奖人自助领取）';
  document.getElementById('prizeMsg').textContent=d.ok?'已保存，中奖人登录后可在这个页面自助领取。':(d.error||'保存失败');
}
</script></div>` : ""}
${viewer?.isWinner ? `<div class="card"><b>🎉 你中奖了</b>
<p class="muted">中奖楼层 #${viewer.floor}${viewer.tier ? `（${esc(viewer.tier)}）` : ""}，用你的论坛账号登录后可自助领取奖品。${deadlineText ? deadlineText + "。" : ""}</p>
${viewer.prize ? `<label>你的奖品</label><input type="text" readonly value="${esc(viewer.prize)}" onclick="this.select()">
${r.confirmed?.[viewer.username]? `<p class="ok">已确认收到奖品</p>`: `<button class="btn ghost" onclick="confirmReceipt(this)">确认收到奖品</button><p id="confirmMsg" class="muted"></p>
<script>
async function confirmReceipt(btn){
btn.disabled=true;
const d=await (await fetch('/api/confirm-receipt',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}'})})).json();
document.getElementById('confirmMsg').innerHTML=d.ok?'<span class="ok">已确认，楼主能看到。</span>':'<span class="err">'+(d.error||'确认失败')+'</span>';
if(d.ok)btn.style.display='none';else btn.disabled=false;
}
</script>`}` : `<button class="btn" onclick="claimPrize(this)">自助领取奖品</button> <button class="btn ghost" onclick="giveUpPrize(this)">放弃奖品</button><p id="claimMsg" class="muted"></p>
<script>
async function claimPrize(btn){
  btn.disabled=true;btn.textContent='领取中…';
  const d=await (await fetch('/api/claim',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}'})})).json();
  if(d.ok){location.reload();return;}
  btn.disabled=false;btn.textContent='自助领取奖品';
}
async function giveUpPrize(btn){
  if(!confirm('确认放弃奖品？放弃后替补会顶上，不能恢复。'))return;
  btn.disabled=true;
  const d=await (await fetch('/api/give-up',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}'})})).json();
  if(d.ok){document.getElementById('claimMsg').innerHTML='<span class="ok">已放弃奖品'+(d.promoted?'，替补 @'+d.promoted.username+' 已顶上':'')+'。</span>';setTimeout(()=>location.reload(),1200);}
  else{document.getElementById('claimMsg').innerHTML='<span class="err">'+(d.error||'放弃失败')+'</span>';btn.disabled=false;}
}
</script>`}
</div>` : ""}
</div>
<div class="col">
${(r.messages || []).length ? `<div class="card"><b>中奖晒奖留言</b>
${(r.messages || []).map((m) => `<p>@${esc(m.username)}：${esc(m.text)} <span class="muted">${esc(fmtBJ(m.at))}</span></p>`).join("")}
</div>` : ""}
${viewer?.isWinner && viewer.prize ? `<div class="card"><b>晒奖留言</b>
<p class="muted">领到奖品了？留一句话晒一晒，会公开显示在这个页面。</p>
<input type="text" id="msgText" maxlength="100" placeholder="比如：已收到，感谢楼主！">
<button class="btn ghost" onclick="postMessage(this)">发布留言</button>
<p id="msgResult" class="muted"></p>
<script>
async function postMessage(btn){
  const text=document.getElementById('msgText').value.trim();
  if(!text)return;
  const d=await (await fetch('/api/message',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({draw_id:'${r.id}',text})})).json();
  if(d.ok)location.reload();
  else document.getElementById('msgResult').innerHTML='<span class="err">'+d.error+'</span>';
}
</script>
</div>` : ""}
<div class="card"><b>公布名单</b>
<p class="muted">把这段复制贴回论坛抽奖帖公示，中奖人登录抽奖站即可自助领取奖品。</p>
<textarea id="announceText" readonly style="min-height:200px">${esc(announceText(r))}</textarea>
<button class="btn ghost" onclick="navigator.clipboard.writeText(document.getElementById('announceText').value);this.textContent='已复制'">复制公布名单</button>
<button class="btn ghost" onclick="makePoster(this)">生成公布海报</button>
<button class="btn ghost" onclick="exportCsv('winners')">导出中奖名单 CSV</button>
<button class="btn ghost" onclick="exportCsv('participants')">导出参与名单 CSV</button>
<button class="btn ghost" onclick="downloadReceipt()">下载验证回执</button>
<script>
const POSTER=${JSON.stringify({
    title: r.topic_title,
    tiers: r.tiers || null,
    winners: r.winners.map((w) => ({ floor: w.floor, username: w.username, tier: w.tier || null })),
    participants: r.participants.map((p) => ({ floor: p.floor, username: p.username })),
    count: r.count,
    prize_desc: r.prize_desc || "",
    participants_count: r.participants_count,
    url: SITE + "/r/" + r.id,
    time: fmtBJ(r.created_at),
  }).replace(/</g, "\\u003c")};
function exportCsv(kind){
  const rows=kind==='winners'
    ?[['档位','楼层','用户名'],...POSTER.winners.map(w=>[w.tier||'',w.floor,w.username])]
    :[['楼层','用户名'],...POSTER.participants.map(p=>[p.floor,p.username])];
  const csv='\\ufeff'+rows.map(r=>r.map(c=>'"'+String(c).replace(/"/g,'""')+'"').join(',')).join('\\n');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
  a.download=(kind==='winners'?'中奖名单':'参与名单')+'.csv';
  a.click();
  URL.revokeObjectURL(a.href);
}
function downloadReceipt(){
  const receipt=${JSON.stringify({
    draw_id: r.id, topic_id: r.topic_id, topic_title: r.topic_title, topic_url: r.topic_url,
    op: r.op, drawn_by: r.drawn_by, created_at: r.created_at,
    prize_desc: r.prize_desc || "", count: r.count, participants_count: r.participants_count,
    participants: r.participants.map((x) => ({ floor: x.floor, username: x.username, likes: x.likes || 0 })),
    winners: r.winners.map((w) => ({ floor: w.floor, username: w.username, tier: w.tier || null })),
    backups: (r.backups || []).map((b) => ({ floor: b.floor, username: b.username, tier: b.tier || null, status: b.status })),
    winner_history: r.winner_history || [],
    tiers: r.tiers || null, opts: r.opts, list_hash: r.list_hash,
    seed: r.seed || null, seed_commitment: r.seed_commitment || null,
    drand_round: r.drand_round || null, drand_randomness: r.drand_randomness || null,
    algorithm: "effectiveSeed = drand ? SHA256(seed + ':' + drand_randomness) : seed; Fisher-Yates (or weighted Efraimidis-Spirakis) driven by SHA-256(seed:counter) stream with rejection sampling; winners = first count (per tier segment), backups follow in order",
    verify_url: SITE + "/verify",
    result_url: SITE + "/r/" + r.id,
  }).replace(/</g, "\u003c")};
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(receipt,null,2)],{type:'application/json'}));
  a.download='抽奖验证回执-'+receipt.draw_id+'.json';
  a.click();
  URL.revokeObjectURL(a.href);
}
async function makePoster(btn){
  btn.disabled=true;btn.textContent='生成中…';
  const W=900;
  const lines=[];
  if(POSTER.tiers){
    for(const t of POSTER.tiers){
      lines.push({text:t.name,gold:true,big:true});
      for(const w of POSTER.winners.filter(w=>w.tier===t.name))lines.push({text:'#'+w.floor+'  @'+w.username});
    }
  }else{
    POSTER.winners.forEach((w,i)=>lines.push({text:(i+1)+'. #'+w.floor+'  @'+w.username}));
  }
  const H=Math.max(1100,560+lines.length*52);
  const c=document.createElement('canvas');c.width=W;c.height=H;
  const x=c.getContext('2d');
  x.fillStyle='#0a0a0a';x.fillRect(0,0,W,H);
  x.strokeStyle='#c9a86a';x.lineWidth=3;x.strokeRect(24,24,W-48,H-48);
  x.textAlign='center';
  x.fillStyle='#f2f2f2';x.font='600 54px -apple-system,"PingFang SC","Microsoft YaHei",sans-serif';
  x.fillText('許諾',W/2-70,120);
  x.fillStyle='#c9a86a';x.fillText('抽奖',W/2+70,120);
  x.fillStyle='#999';x.font='26px -apple-system,"PingFang SC",sans-serif';
  const title=POSTER.title.length>24?POSTER.title.slice(0,24)+'…':POSTER.title;
  x.fillText(title,W/2,180);
  x.fillText('参与 '+POSTER.participants_count+' 人 · 中奖 '+POSTER.count+' 人 · '+POSTER.time,W/2,226);
  if(POSTER.prize_desc){x.fillStyle='#c9a86a';x.font='28px -apple-system,"PingFang SC",sans-serif';
    x.fillText('奖品：'+(POSTER.prize_desc.length>26?POSTER.prize_desc.slice(0,26)+'…':POSTER.prize_desc),W/2,262);x.fillStyle='#999';}
  x.strokeStyle='#333';x.lineWidth=1;
  x.beginPath();x.moveTo(90,262);x.lineTo(W-90,262);x.stroke();
  let y=340;
  for(const ln of lines){
    x.font=(ln.big?'600 36px':'32px')+' -apple-system,"PingFang SC","Microsoft YaHei",sans-serif';
    x.fillStyle=ln.gold?'#c9a86a':'#f2f2f2';
    x.fillText(ln.text,W/2,y);
    y+=52;
  }
  // 二维码（加载失败就只留链接文字）
  try{
    const img=new Image();img.crossOrigin='anonymous';
    await new Promise((res,rej)=>{img.onload=res;img.onerror=rej;
      img.src='https://api.qrserver.com/v1/create-qr-code/?size=220x220&margin=8&data='+encodeURIComponent(POSTER.url);});
    x.fillStyle='#fff';x.fillRect(W/2-118,H-330,236,236);
    x.drawImage(img,W/2-110,H-322,220,220);
  }catch(e){}
  x.fillStyle='#999';x.font='24px -apple-system,"PingFang SC",sans-serif';
  x.fillText('扫码或打开链接查看开奖结果 · 自助领取奖品',W/2,H-58);
  x.fillStyle='#c9a86a';x.font='22px monospace';
  x.fillText(POSTER.url,W/2,H-96+70);
  const a=document.createElement('a');
  a.href=c.toDataURL('image/png');
  a.download='抽奖结果海报.png';
  a.click();
  btn.disabled=false;btn.textContent='生成公布海报';
}
</script></div>
${r.seed ? `<div class="card"><b>公平验证</b>
<p class="muted">随机种子：<span style="word-break:break-all">${esc(r.seed)}</span>${r.seed_commitment ? `<br>种子哈希（设置自动开奖时已公布）：<span style="word-break:break-all">${esc(r.seed_commitment)}</span>` : ""}${r.drand_round ? `<br>drand 公共随机信标：第 ${r.drand_round} 轮，随机数 <span style="word-break:break-all">${esc(r.drand_randomness)}</span>（开奖时取自 <a href="https://api.drand.sh/public/${r.drand_round}" target="_blank">drand 官网</a>，开奖前全世界都不知道，实际洗牌种子 = SHA-256(种子 + 信标随机数)）` : (r.drand_ok === false ? `<br>本次开奖时 drand 信标不可用，已降级为纯种子开奖（种子哈希开奖前已公布，仍可验证）。` : "")}${r.participants_hash ? `<br>参与名单哈希：<span style="word-break:break-all">${esc(r.participants_hash)}</span>（名单被改动哈希就会变）<br>开奖规则哈希：<span style="word-break:break-all">${esc(r.rules_hash || "")}</span>` : ""}<br>算法：${r.opts.weighted ? `权重抽奖（权重 = 1 + 回复点赞数），种子经 SHA-256 展开为随机流做加权抽样` : `种子经 SHA-256 展开为随机流，对参与名单（按楼层排序）做 Fisher-Yates 洗牌`}，取前 ${r.count} 名。点下面按钮可当场重算核对。</p>
<button class="btn ghost" onclick="verifyDraw(this)">一键验证开奖结果</button>
<p id="verifyMsg" class="muted"></p>
<script>
async function verifyDraw(btn){
  btn.disabled=true;btn.textContent='验证中…';
  const pool=${poolJson};
  const baseSeed=${JSON.stringify(r.seed)};
  const drandRandomness=${JSON.stringify(r.drand_randomness || "")};
  const commitment=${JSON.stringify(r.seed_commitment || "")};
  const count=${r.count};
  const weighted=${r.opts.weighted ? "true" : "false"};
  const tiers=${tiersJson};
  const want=${winnerFloorsJson}.slice().sort((x,y)=>x-y);
  const wantBackups=${backupFloorsJson}.slice().sort((x,y)=>x-y);
  const enc=new TextEncoder();
  let commitOk=true;
  if(commitment){
    const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(baseSeed)));
    const hex=[...h].map(b=>b.toString(16).padStart(2,'0')).join('');
    commitOk=(hex===commitment);
  }
  let seed=baseSeed;
  if(drandRandomness){
    const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(baseSeed+':'+drandRandomness)));
    seed=[...h].map(b=>b.toString(16).padStart(2,'0')).join('');
  }
  let counter=0,buf=new Uint8Array(0),pos=0;
  async function nextU32(){
    if(pos+4>buf.length){buf=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(seed+':'+counter++)));pos=0;}
    const v=(buf[pos]<<24)|(buf[pos+1]<<16)|(buf[pos+2]<<8)|buf[pos+3];pos+=4;return v>>>0;
  }
  async function randBelow(n){const limit=Math.floor(4294967296/n)*n;let v;do{v=await nextU32();}while(v>=limit);return v%n;}
  let order;
  if(weighted){
    const keyed=[];
    for(let i=0;i<pool.length;i++){
      const u=(await nextU32()+1)/4294967297;
      const w=1+(pool[i][2]||0);
      keyed.push({i,key:Math.round(Math.pow(u,1/w)*1e12)});
    }
    keyed.sort((a,b)=>b.key-a.key||pool[a.i][0]-pool[b.i][0]);
    order=keyed.map(k=>k.i);
  }else{
    order=pool.map((p,i)=>i);
    for(let i=order.length-1;i>0;i--){const j=await randBelow(i+1);const t=order[i];order[i]=order[j];order[j]=t;}
  }
  let got=[],gotBackups=[];
  if(tiers&&tiers.length){
    const perTier=wantBackups.length?Math.round(wantBackups.length/tiers.length):0;
    let idx=0;
    for(const t of tiers){
      got.push(...order.slice(idx,idx+t.count).map(i=>pool[i][0]));
      idx+=t.count;
      gotBackups.push(...order.slice(idx,idx+perTier).map(i=>pool[i][0]));
      idx+=perTier;
    }
  }else{
    got=order.slice(0,want.length).map(i=>pool[i][0]);
    gotBackups=order.slice(want.length,want.length+wantBackups.length).map(i=>pool[i][0]);
  }
  got.sort((x,y)=>x-y);gotBackups.sort((x,y)=>x-y);
  const ok=commitOk&&JSON.stringify(got)===JSON.stringify(want)&&JSON.stringify(gotBackups)===JSON.stringify(wantBackups);
  document.getElementById('verifyMsg').innerHTML=ok
    ?'<span class="ok">验证通过：种子哈希与设置时公布一致，用公开种子'+(drandRandomness?'和 drand 信标随机数':'')+'对参与名单重新洗牌，中奖与替补楼层与公布一致。</span>'
    :'<span class="err">验证不通过：重算结果与公布不一致。</span>';
  btn.disabled=false;btn.textContent='一键验证开奖结果';
}
</script></div>` : ""}
</div>
</div>
<div class="card"><b>参与名单（${r.participants_count} 人）</b>
<table><tr><th>楼层</th><th>用户</th><th>回复</th></tr>${participants}</table>
<p class="muted">名单指纹：${esc(r.list_hash)}</p></div>`, {
    title: `抽奖结果：${r.topic_title} · 許諾抽奖`,
    description: `${r.prize_desc ? `奖品：${r.prize_desc}。` : ""}参与 ${r.participants_count} 人，中奖：${r.winners.map((w) => "@" + w.username).join(" ")}`,
    image: SITE + "/badge/" + r.topic_id + ".svg",
    url: SITE + "/r/" + r.id,
  });
}

async function listDraws(env, limit = 50) {
  const draws = [];
  for (const id of await getDrawIds(env)) {
    const v = await env.LOTTERY_KV.get("draw:" + id);
    if (!v) continue;
    const r = JSON.parse(v);
    draws.push({
      id: r.id, topic_id: r.topic_id, topic_title: r.topic_title, topic_url: r.topic_url,
      op: r.op, drawn_by: r.drawn_by, count: r.count,
      participants_count: r.participants_count, created_at: r.created_at,
      winners: r.winners.map((w) => ({ floor: w.floor, username: w.username, tier: w.tier || null })),
      tiers: r.tiers || null,
      prize_desc: r.prize_desc || "",
      backups: (r.backups || []).map((b) => ({ floor: b.floor, username: b.username, tier: b.tier || null, status: b.status })),
      claim_deadline: r.claim_deadline || null,
      claimed: Object.keys(r.claimed || {}),
      replied: !!r.reply?.post_id,
      claimed_count: Object.keys(r.claimed || {}).length,
    });
  }
  draws.sort((a, b) => b.created_at.localeCompare(a.created_at));
  return draws.slice(0, limit);
}
let _drawCache = { at: 0, records: null };
async function listDrawRecords(env, limit = 100) {
  if (_drawCache.records && Date.now() - _drawCache.at < 60000) {
    return _drawCache.records.slice(0, limit);
  }
  const records = [];
  for (const id of await getDrawIds(env)) {
    const v = await env.LOTTERY_KV.get("draw:" + id);
    if (v) records.push(JSON.parse(v));
  }
  records.sort((a, b) => b.created_at.localeCompare(a.created_at));
  _drawCache = { at: Date.now(), records };
  return records.slice(0, limit);
}
async function mergeCfProgress(env, autos) {
  const cache = new Map();
  for (const a of autos) {
    const host = (a.created_by || "").toLowerCase();
    if (!cache.has(host)) cache.set(host, await getSettings(env, a.created_by).catch(() => ({})));
    const st = cache.get(host);
    if (!cfCfgOf(st)) continue;
    try {
      const r = await cfKv(env, st, "GET", "xunuo-lottery-progress:" + a.topic_id);
      if (r.ok) {
        const prog = JSON.parse(await r.text());
        if (typeof prog.current === "number") a.current = prog.current;
        if (prog.last_checked_at) a.last_checked_at = prog.last_checked_at;
        if (Array.isArray(prog.history)) a.history = prog.history;
      }
    } catch {}
  }
  return autos;
}
async function listPendingAutos(env, limit = 30) {
  const idx = await autoIndexEnsure(env);
  const ids = idx.slice(-limit); // 最近设置的优先展示，单页请求数有上限
  const autos = [];
  for (const topicId of ids) {
    const v = await env.LOTTERY_KV.get("auto:" + topicId);
    if (!v) continue;
    const a = JSON.parse(v);
    autos.push({
      topic_id: a.topic_id, topic_title: a.topic_title,
      topic_url: `${FORUM}/t/topic/${a.topic_id}`,
      op: a.op, count: a.count, threshold: a.threshold,
      mode: a.mode || "count", draw_at: a.draw_at || null,
      tiers: a.tiers || null,
      seed_commitment: a.seed_commitment || null,
      prize_desc: a.prize_desc || "",
      current: a.current || 0, keyword: a.opts?.keyword || "",
      created_at: a.created_at, created_by: a.created_by,
    });
  }
  await mergeCfProgress(env, autos);
  // 快满的排前面（定时开奖按开奖时间近的排前面），其次新的在前
  const remainOf = (a) => a.threshold ? a.threshold - a.current : 999999;
  autos.sort((a, b) =>
    remainOf(a) - remainOf(b) ||
    String(a.draw_at || "9999").localeCompare(String(b.draw_at || "9999")) ||
    b.created_at.localeCompare(a.created_at));
  return { autos, total: idx.length };
}
function fmtBJ(iso) {
  return new Date(iso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
}
// 进度徽章图：楼主把图片贴到抽奖帖里，进度实时更新
function badgeSvg({ title, line1, line2, pct }) {
  const t = esc(String(title || "許諾抽奖").slice(0, 28));
  const bar = pct === null ? "" : `
  <rect x="24" y="82" width="592" height="10" rx="5" fill="#262626"/>
  <rect x="24" y="82" width="${Math.round(592 * Math.min(100, Math.max(0, pct)) / 100)}" height="10" rx="5" fill="#c9a86a"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="120" viewBox="0 0 640 120">
  <rect width="640" height="120" rx="14" fill="#141414"/>
  <rect x="0.5" y="0.5" width="639" height="119" rx="14" fill="none" stroke="#333"/>
  <text x="24" y="34" font-family="-apple-system,'PingFang SC','Microsoft YaHei',sans-serif" font-size="19" font-weight="600" fill="#f2f2f2">${t}</text>
  <text x="616" y="34" text-anchor="end" font-family="-apple-system,'PingFang SC',sans-serif" font-size="15" fill="#c9a86a">許諾抽奖</text>
  <text x="24" y="64" font-family="-apple-system,'PingFang SC','Microsoft YaHei',sans-serif" font-size="16" fill="#bbb">${esc(line1)}</text>
  <text x="616" y="64" text-anchor="end" font-family="-apple-system,'PingFang SC','Microsoft YaHei',sans-serif" font-size="16" fill="#c9a86a">${esc(line2)}</text>${bar}
</svg>`;
}
const badgeCheckMem = new Map();
async function handleBadge(env, topicId) {
  const headers = { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=60" };
  let autoRaw = await env.LOTTERY_KV.get("auto:" + topicId);
  if (autoRaw) {
    // 看图时实时查：数据超过 60 秒没更新就当场查一遍论坛
    // （顺带可能触发已满/到点的自动开奖），图上数字基本实时。
    const stale = (() => {
      try {
        const a0 = JSON.parse(autoRaw);
        return !a0.last_checked_at || Date.now() - Date.parse(a0.last_checked_at) > 60000;
      } catch { return false; }
    })();
    // 人数没变时不写 KV，last_checked_at 会一直旧；再加一层内存节流防刷
    const memKey = "badge:" + topicId;
    if (stale && Date.now() - (badgeCheckMem.get(memKey) || 0) > 60000) {
      badgeCheckMem.set(memKey, Date.now());
      try { await maybeAutoDraw(env, JSON.parse(autoRaw)); } catch {}
      autoRaw = await env.LOTTERY_KV.get("auto:" + topicId);
    }
  }
  if (autoRaw) {
    const a = JSON.parse(autoRaw);
    const tierText = a.tiers?.length
      ? a.tiers.map((t) => `${t.name} ${t.count} 人`).join(" · ")
      : `抽 ${a.count} 人`;
    let line1, pct = null;
    if (a.threshold) {
      const remain = a.threshold - (a.current || 0);
      line1 = `有效参与 ${a.current || 0}/${a.threshold} 人 · ${remain > 0 ? `还差 ${remain} 人` : "已满，等待开奖"}`;
      pct = Math.round((a.current || 0) / a.threshold * 100);
    } else {
      line1 = `有效参与 ${a.current || 0} 人`;
    }
    if (a.draw_at) {
      const ms = Date.parse(a.draw_at) - Date.now();
      if (ms > 0) {
        const mins = Math.floor(ms / 60000);
        const cd = mins >= 1440 ? `${Math.floor(mins / 1440)} 天 ${Math.floor(mins % 1440 / 60)} 小时`
          : mins >= 60 ? `${Math.floor(mins / 60)} 小时 ${mins % 60} 分` : `${mins} 分钟`;
        line1 += `${a.mode === "either" ? " 或 " : " · "}距开奖 ${cd}`;
      } else line1 += " · 已到开奖时间";
    }
    const line2 = a.prize_desc ? `${a.prize_desc.slice(0, 18)} · ${tierText}` : tierText;
    return new Response(badgeSvg({ title: a.topic_title, line1, line2, pct }), { headers });
  }
  const draw = await findDrawByTopicIndex(env, topicId);
  if (draw) {
    return new Response(badgeSvg({
      title: draw.topic_title,
      line1: `已开奖 · 参与 ${draw.participants_count} 人 · 中奖 ${draw.count} 人`,
      line2: "查看结果 " + SITE.replace("https://", ""),
      pct: 100,
    }), { headers });
  }
  return new Response(badgeSvg({
    title: "許諾抽奖", line1: "这个帖子还没设置抽奖", line2: SITE.replace("https://", ""), pct: null,
  }), { headers });
}
async function joinTopicPage(env, topicId) {
  const autoRaw = await env.LOTTERY_KV.get("auto:" + topicId);
  const draw = await findDrawByTopicIndex(env, topicId);
  if (!autoRaw && !draw) {
    return html(page("抽奖不存在", `<p class="err">这个帖子没有正在进行的抽奖。</p><p><a href="/join">看可参与的抽奖</a></p>`), 404);
  }
  if (draw) {
    return html(page("已开奖", `<h1>已<span class="gold">开奖</span></h1><div class="sub">${esc(draw.topic_title)}</div>${navHtml("join")}<div class="card"><p>这个帖子的抽奖已经开奖。</p><p><a href="/r/${draw.id}">查看开奖结果</a> · <a href="${esc(draw.topic_url)}" target="_blank">论坛原帖</a></p></div>`));
  }
  const a = JSON.parse(autoRaw);
  let participants = [];
  let fetchError = "";
  try {
    const { posts, op } = await fetchTopic(topicId);
    participants = await buildParticipantsAsync(env, posts, op, a.opts);
  } catch (e) { fetchError = e.message; }
  const tierText = a.tiers?.length
    ? a.tiers.map((t) => `${esc(t.name)} ${t.count} 人`).join(" · ")
    : `抽 ${a.count} 人`;
  const prob = participants.length
    ? Math.min(100, Math.round(a.count / participants.length * 100)) : null;
  const rows = participants.length ? participants.map((p) =>
    `<tr><td>#${p.floor}</td><td>${p.avatar ? `<img class="avatar" src="${esc(p.avatar)}">` : ""}@${esc(p.username)}</td><td class="muted">${esc(p.excerpt)}</td></tr>`).join("")
    : `<tr><td colspan="3" class="muted">${fetchError ? esc(fetchError) : "还没有有效参与者"}</td></tr>`;
  const wall = participants.filter((x) => x.avatar).map((x) =>
    `<a href="/u/${encodeURIComponent(x.username)}"><img src="${esc(x.avatar)}" title="#${x.floor} @${esc(x.username)}" alt="@${esc(x.username)}"></a>`).join("");
  return html(page("参与名单", `
<h1>参与<span class="gold">名单</span></h1>
<div class="sub"><a href="${FORUM}/t/topic/${topicId}" target="_blank">${esc(a.topic_title)}</a></div>
${navHtml("join")}
<div class="card">
  ${a.prize_desc ? `<p>奖品：<span class="prizeDesc">${esc(a.prize_desc)}</span></p>` : ""}
  <p class="muted">楼主 @${esc(a.op)} · ${tierText} · <span id="liveCount">${a.threshold ? `有效参与 ${participants.length}/${a.threshold} 人` : `有效参与 ${participants.length} 人`}</span>${a.draw_at ? ` · ${esc(fmtBJ(a.draw_at))} 开奖 · <span class="countdown" data-at="${esc(a.draw_at)}"></span>` : ""}<span id="liveProb">${prob !== null ? ` · 当前中奖概率约 ${prob}%` : ""}</span>${a.opts?.keyword ? ` · 回复需含关键词「${esc(a.opts.keyword)}」` : ""}</p>
  <p><a href="${FORUM}/t/topic/${topicId}" target="_blank">去论坛原帖参与</a> <span class="muted">（名单每 30 秒自动刷新）</span></p>
  ${(() => {
    const hist = a.history || [];
    if (hist.length < 2) return "";
    const max = Math.max(...hist.map((h) => h.c), a.threshold || 0, 1);
    const pts = hist.map((h, i) => `${(i / (hist.length - 1) * 560 + 20).toFixed(1)},${(90 - h.c / max * 70).toFixed(1)}`).join(" ");
    return `<p class="muted" style="margin-bottom:2px">参与人数增长（最新 ${hist[hist.length - 1].c} 人）</p>
    <svg viewBox="0 0 600 100" style="width:100%;max-width:600px;height:80px;display:block">
      <polyline points="${pts}" fill="none" stroke="#c9a86a" stroke-width="2.5"/>
      ${hist.map((h, i) => `<circle cx="${(i / (hist.length - 1) * 560 + 20).toFixed(1)}" cy="${(90 - h.c / max * 70).toFixed(1)}" r="3" fill="#c9a86a"><title>${esc(fmtBJ(h.t))} · ${h.c} 人</title></circle>`).join("")}
    </svg>`;
  })()}
  <div class="avatarWall" id="avatarWall">${wall}</div>
  <div class="row">
    <div><input type="text" id="partSearch" placeholder="搜索用户名，找找自己在不在"></div>
    <div><input type="number" id="floorJump" placeholder="输入楼层号定位"></div>
  </div>
  <p><button class="btn ghost" onclick="makePartImage()">生成参与名单图片</button>
  <button class="btn ghost" onclick="makeCountdownPoster()">生成倒计时海报</button></p>
  <div class="card"><b>留言墙</b><div id="wallList"><p class="muted">加载中…</p></div>
  <div class="row"><div><input type="text" id="wallInput" placeholder="留一句话（100 字内）"></div>
  <div style="flex:0 0 auto"><button class="btn" onclick="postWall()">留言</button></div></div></div>
<script>
async function loadWall(){
  const d=await (await fetch('/api/wall?topic=${topicId}')).json();
  const el=document.getElementById('wallList');
  el.innerHTML=d.ok&&d.messages.length?d.messages.map(m=>'<div class="winner">@'+m.username.replace(/</g,'&lt;')+' <span class="muted">'+m.text.replace(/</g,'&lt;')+'</span></div>').join(''):'<p class="muted">还没有留言，来抢沙发。</p>';
}
async function postWall(){
  const text=document.getElementById('wallInput').value.trim();
  if(!text)return;
  const d=await (await fetch('/api/wall',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic:'${topicId}',text})})).json();
  if(d.ok){document.getElementById('wallInput').value='';loadWall();}
  else alert(d.error||'留言失败');
}
loadWall();
function makeCountdownPoster(){
  const c=document.createElement('canvas');c.width=900;c.height=600;
  const x=c.getContext('2d');
  x.fillStyle='#0a0a0a';x.fillRect(0,0,900,600);
  x.strokeStyle='#c9a86a';x.lineWidth=4;x.strokeRect(24,24,852,552);
  x.textAlign='center';
  x.fillStyle='#c9a86a';x.font='700 52px sans-serif';x.fillText('🎁 抽奖进行中',450,120);
  x.fillStyle='#eee';x.font='34px sans-serif';
  const title=document.querySelector('h1')?document.querySelector('h1').textContent.trim():'';
  x.fillText(title.slice(0,26),450,200);
  const cd=document.querySelector('.countdown');
  x.fillStyle='#c9a86a';x.font='700 64px sans-serif';
  x.fillText(cd&&cd.textContent?cd.textContent:'等你来参与',450,330);
  x.fillStyle='#999';x.font='28px sans-serif';
  x.fillText(location.host+'/join/${topicId}',450,470);
  x.fillText('許諾抽奖',450,530);
  const a=document.createElement('a');a.href=c.toDataURL('image/png');a.download='抽奖海报.png';a.click();
}
</script>
<script>
document.getElementById('floorJump').addEventListener('change',function(){
  const f=parseInt(this.value);
  const row=[...document.querySelectorAll('.partRow')].find(r=>r.textContent.includes('#'+f));
  if(row){row.scrollIntoView({behavior:'smooth',block:'center'});row.style.background='#2a2416';setTimeout(()=>row.style.background='',2000);}
});
function makePartImage(){
  const rows=[...document.querySelectorAll('.partRow')].slice(0,60);
  const c=document.createElement('canvas');c.width=800;c.height=120+rows.length*44;
  const x=c.getContext('2d');
  x.fillStyle='#0a0a0a';x.fillRect(0,0,c.width,c.height);
  x.fillStyle='#c9a86a';x.font='700 34px sans-serif';x.fillText('許諾抽奖 · 参与名单',40,60);
  x.font='24px sans-serif';
  rows.forEach((r,i)=>{x.fillStyle='#eee';x.fillText(r.textContent.trim().slice(0,40),40,120+i*44);});
  const a=document.createElement('a');a.href=c.toDataURL('image/png');a.download='参与名单.png';a.click();
}
</script>
  <table><tr><th>楼层</th><th>用户</th><th>回复</th></tr><tbody id="participantRows">${rows}</tbody></table>
</div>
<script>
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function refreshJoin(){
  try{
    const d=await (await fetch('/api/join-status/${topicId}')).json();
    if(!d.ok)return;
    if(d.drawn){location.href=d.draw_url||'/join';return;}
    document.getElementById('liveCount').textContent=d.threshold
      ?'有效参与 '+d.current+'/'+d.threshold+' 人':'有效参与 '+d.current+' 人';
    document.getElementById('liveProb').textContent=d.current>0
      ?' · 当前中奖概率约 '+Math.min(100,Math.round(d.count/d.current*100))+'%':'';
    document.getElementById('avatarWall').innerHTML=d.participants.filter(p=>p.avatar)
      .map(p=>'<img src="'+escapeHtml(p.avatar)+'" title="#'+p.floor+' @'+escapeHtml(p.username)+'" alt="@'+escapeHtml(p.username)+'">').join('');
    document.getElementById('participantRows').innerHTML=d.participants.length
      ?d.participants.map(p=>'<tr class="partRow" data-user="'+escapeHtml(p.username.toLowerCase())+'"><td>#'+p.floor+'</td><td>'+(p.avatar?'<img class="avatar" src="'+escapeHtml(p.avatar)+'">':'')+'@'+escapeHtml(p.username)+'</td><td class="muted">'+escapeHtml(p.excerpt)+'</td></tr>').join('')
      :'<tr><td colspan="3" class="muted">还没有有效参与者</td></tr>';
  }catch(e){}
}
document.getElementById('partSearch').addEventListener('input',function(){
  const q=this.value.trim().toLowerCase();
  document.querySelectorAll('.partRow').forEach(r=>{r.style.display=!q||r.dataset.user.includes(q)?'':'none';});
});
setInterval(refreshJoin,30000);
</script>`));
}

function joinPage({ autos, total, records = [] }, sort = "remain") {
  if (sort === "hot") {
    const rate = (a) => {
      const hist = a.history || [];
      if (hist.length < 2) return 0;
      const hours = (Date.parse(hist[hist.length - 1].t) - Date.parse(hist[0].t)) / 3600000;
      return hours > 0 ? (hist[hist.length - 1].c - hist[0].c) / hours : 0;
    };
    autos = [...autos].sort((a, b) => rate(b) - rate(a));
  }
  if (sort === "time") {
    autos = [...autos].sort((a, b) => {
      if (a.draw_at && b.draw_at) return a.draw_at.localeCompare(b.draw_at);
      if (a.draw_at) return -1;
      if (b.draw_at) return 1;
      return (a.threshold ?? 1e9) - (b.threshold ?? 1e9);
    });
  }
 const dayLabel = (a) => {
if (!a.draw_at) return "满人数开奖";
const d = new Date(a.draw_at);
const today = new Date(); today.setHours(0, 0, 0, 0);
const diff = Math.floor((new Date(d).setHours(0, 0, 0, 0) - today) / 86400000);
if (diff <= 0) return "今天开奖";
if (diff === 1) return "明天开奖";
if (diff <= 7) return "本周开奖";
return "更晚开奖";
};
let lastLabel = "";
const rows = autos.length? autos.map((a) => {
const label = dayLabel(a);
const header = label!== lastLabel? `<h3 style="margin:18px 0 4px;color:#c9a86a;grid-column:1/-1">${label}</h3>`: "";
lastLabel = label;
    const tierText = a.tiers?.length
      ? a.tiers.map((t) => `${esc(t.name)} ${t.count} 人`).join(" · ")
      : `抽 ${a.count} 人`;
    let progress = "";
    let bar = "";
    if (a.threshold) {
      const pct = Math.min(100, Math.round(a.current / a.threshold * 100));
      const remain = a.threshold - a.current;
      progress = `有效参与 ${a.current}/${a.threshold} 人 · ${remain > 0 ? `还差 ${remain} 人` : "已满，等待开奖"}`;
      bar = `<div style="height:8px;border-radius:4px;background:#262626;overflow:hidden;margin:8px 0"><div style="height:100%;width:${pct}%;background:#c9a86a;border-radius:4px"></div></div>`;
    } else {
      progress = `有效参与 ${a.current} 人`;
    }
    const timeText = a.draw_at
      ? ` · ${a.mode === "either" ? "或 " : ""}${esc(fmtBJ(a.draw_at))} 开奖 · <span class="countdown" data-at="${esc(a.draw_at)}"></span>`
      : "";
    const prob = a.current > 0 ? Math.min(100, Math.round(a.count / a.current * 100)) : null;
 return header + `
<div class="card">
<div><a href="${esc(a.topic_url)}" target="_blank"><b>${esc(a.topic_title)}</b></a></div>
  ${a.prize_desc ? `<p>奖品：<span class="prizeDesc">${esc(a.prize_desc)}</span></p>` : ""}
  <p class="muted">楼主 @${esc(a.op)}${reputationOf(records, a.op) !== null ? `（信誉分 ${reputationOf(records, a.op)}）` : ""} <a href="#" onclick="subscribeHost('${esc(a.op)}',this);return false">订阅楼主</a> <a href="#" onclick="favoriteTopic(${a.topic_id},this);return false">☆ 收藏</a> · ${progress}${(() => {
      const hist = a.history || [];
      if (!a.threshold || hist.length < 2 || a.current >= a.threshold) return "";
      const first = hist[0], last = hist[hist.length - 1];
      const hours = (Date.parse(last.t) - Date.parse(first.t)) / 3600000;
      if (hours <= 0 || last.c <= first.c) return "";
      const rate = (last.c - first.c) / hours;
      const eta = (a.threshold - a.current) / rate;
      return eta < 1 ? " · 预计 1 小时内满人" : ` · 预计约 ${Math.round(eta)} 小时满人`;
    })()}${timeText} · ${tierText}${prob !== null ? ` · 当前中奖概率约 ${prob}%` : ""}${a.keyword ? ` · 回复需含关键词「${esc(a.keyword)}」` : ""}</p>
  ${bar}
  <p class="muted">设置于 ${esc(fmtBJ(a.created_at))}${a.seed_commitment ? ` · 随机种子哈希 ${esc(a.seed_commitment.slice(0, 12))}…` : ""} · <a href="${esc(a.topic_url)}" target="_blank">去论坛原帖参与</a> · <a href="/join/${a.topic_id}">查看参与名单</a> · <a href="/screen/${a.topic_id}" target="_blank">大屏模式</a></p>
</div>`;
  }).join("") : `<div class="card"><p class="muted">现在没有正在进行的抽奖。</p></div>`;
  return page("可参与的抽奖", `
<h1>可参与的<span class="gold">抽奖</span></h1>
<div class="sub">正在进行、还没满人的抽奖</div>
${navHtml("join")}
<p class="muted">排序：<a href="/join"${sort === "remain" ? ' style="color:#c9a86a;font-weight:700"' : ""}>快满的在前</a> / <a href="/join?sort=time"${sort === "time" ? ' style="color:#c9a86a;font-weight:700"' : ""}>开奖时间在前</a> / <a href="/join?sort=hot"${sort === "hot" ? ' style="color:#c9a86a;font-weight:700"' : ""}>热度在前</a></p>
<p class="muted">点标题去论坛原帖回复即可参与（每人只算一次${autos.some((a) => a.keyword) ? "，标了关键词的帖子回复要包含关键词才有效" : ""}）。满人后系统自动开奖，一般几分钟内，最多 2 小时。${total > autos.length ? `共 ${total} 个正在进行，只显示最近设置的 ${autos.length} 个。` : ""}</p>
<div class="cardGrid">${rows}</div>
<script>
async function favoriteTopic(tid,el){
  const d=await (await fetch('/api/favorite',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic:String(tid)})})).json();
  el.textContent=d.ok?(d.favorited?'★ 已收藏':'☆ 收藏'):(d.error||'收藏失败');
  if(window.toast)toast(d.ok?(d.favorited?'已收藏，开奖前提醒你':'已取消收藏'):(d.error||'收藏失败'));
}
async function subscribeHost(host,el){
  const d=await (await fetch('/api/follow',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({host})})).json();
  el.textContent=d.ok?(d.following?'已订阅 ✓':'订阅楼主'):(d.error||'订阅失败');
  if(window.toast)toast(d.ok?(d.following?'已订阅，TA 开新抽奖站内通知你':'已取消订阅'):(d.error||'订阅失败'));
}
</script>
<script>
try{var y=sessionStorage.getItem('joinScroll');if(y){scrollTo(0,parseInt(y));sessionStorage.removeItem('joinScroll');}}catch(e){}
setInterval(function(){
  if(document.hidden)return;
  try{sessionStorage.setItem('joinScroll',String(scrollY));}catch(e){}
  location.reload();
},60000);
</script>`);
}
function listPage(draws) {
  const rows = draws.length ? draws.map((r) => `
<div class="card drawCard" data-search="${esc((r.topic_title + " " + r.op + " " + (r.prize_desc || "") + " " + r.winners.map((w) => w.username).join(" ")).toLowerCase())}">
  <div><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a></div>
  ${r.prize_desc ? `<p>奖品：<span class="prizeDesc">${esc(r.prize_desc)}</span></p>` : ""}
  <p class="muted">楼主 @${esc(r.op)} · ${esc(new Date(r.created_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }))} · 参与 ${r.participants_count} 人 · 中奖 ${r.count} 人</p>
  <div>${r.winners.map((w) => `<span style="margin-right:14px"><span style="color:#c9a86a;font-weight:700">#${w.floor}</span> @${esc(w.username)}</span>`).join("")}</div>
  <p class="muted"><a href="${esc(r.topic_url)}" target="_blank">论坛原帖</a> · <a href="/r/${r.id}">开奖结果</a></p>
</div>`).join("") : `<div class="card"><p class="muted">还没有开奖记录。</p></div>`;
  return page("公开抽奖名单", `
<h1>公开<span class="gold">抽奖名单</span></h1>
<div class="sub">Discourse 论坛全部开奖记录</div>
${navHtml("list")}
<div class="card">
  <label>查询帖子中奖名单</label>
  <input type="text" id="q" placeholder="粘贴论坛帖子链接或话题 ID">
  <button class="btn" onclick="queryTopic()">查询</button>
  <div id="qResult"></div>
</div>
<div class="card">
  <label>筛选开奖记录（标题 / 楼主 / 奖品 / 中奖人）</label>
  <input type="text" id="filterQ" placeholder="输入关键词即时筛选">
</div>
<div class="cardGrid">${rows}</div>
<script>
document.getElementById('filterQ').addEventListener('input',function(){
  const q=this.value.trim().toLowerCase();
  document.querySelectorAll('.drawCard').forEach(function(card){
    card.style.display=(!q||card.dataset.search.includes(q))?'':'none';
  });
});
async function queryTopic(){
  const q=document.getElementById('q').value.trim();
  const box=document.getElementById('qResult');
  if(!q){box.innerHTML='<p class="err">先贴帖子链接</p>';return;}
  box.innerHTML='<p class="muted">查询中…</p>';
  const d=await (await fetch('/api/topic-draw?topic='+encodeURIComponent(q))).json();
  if(!d.ok){box.innerHTML='<p class="err">'+d.error+'</p>';return;}
  if(!d.drawn){box.innerHTML='<p class="muted">这个帖子还没开奖。</p>';return;}
  const r=d.draw;
  box.innerHTML='<p><b>'+r.topic_title.replace(/</g,'&lt;')+'</b></p><p class="muted">参与 '+r.participants_count+' 人 · 中奖 '+r.count+' 人</p>'+
    r.winners.map(w=>'<div class="winner"><span class="floor">#'+w.floor+'</span>@'+w.username+'</div>').join('')+
    '<p><a href="'+r.url+'">查看完整开奖结果</a></p>';
}
</script>`);
}

function panelPage(session, { draws, won, autos, stats, settings, poolCount, poolCats = [], poolLog = [], records }) {
  const me = session.username.toLowerCase();
  const myParticipated = (records || []).filter((r) =>
    (r.participants || []).some((x) => x.username.toLowerCase() === me)).length;
  const myWinRate = myParticipated ? Math.round(won.length / myParticipated * 100) : 0;
  const myBackups = (records || []).flatMap((r) =>
    (r.backups || []).filter((b) => b.status === "waiting" && b.username.toLowerCase() === me)
      .map((b) => ({ draw: r, backup: b })));
  const totalWinners = draws.reduce((s, r) => s + r.count, 0);
  const totalParticipants = draws.reduce((s, r) => s + r.participants_count, 0);
  const expiredCount = stats.unclaimed.filter((e) => unclaimedExpired(e)).length;
  const lastPoolAdd = (poolLog || []).find((e) => e.action === "add");
  const poolStale = poolCount > 0 && lastPoolAdd && Date.now() - Date.parse(lastPoolAdd.at) > 90 * 86400000;
  const overview = `<div class="card"><div class="row">
    <div><div style="font-size:24px;color:#c9a86a;font-weight:700">${autos.length}</div><div class="muted">待自动开奖</div></div>
    <div><div style="font-size:24px;color:#c9a86a;font-weight:700">${stats.unclaimed.length}</div><div class="muted">未领奖品</div></div>
    <div><div style="font-size:24px;color:#c9a86a;font-weight:700">${poolCount}</div><div class="muted">奖品池库存</div></div>
    <div><div style="font-size:24px;color:#c9a86a;font-weight:700">${(settings.follow_hosts || []).length}</div><div class="muted">我的订阅</div></div>
  </div>${poolStale ? `<p class="muted" style="margin-top:8px;color:#c9a86a">奖品池库存已超过 90 天没补充了，记得检查是否过期。</p>` : ""}
  ${(settings.favorites || []).length ? `<p class="muted" style="margin-top:8px">我收藏的抽奖：${settings.favorites.map((tid) => `<a href="/join/${esc(tid)}">帖子 ${esc(tid)}</a>`).join("、")}</p>` : ""}
  ${(settings.follow_hosts || []).length ? `<p class="muted" style="margin-top:8px">已订阅楼主：${settings.follow_hosts.map((h) => `<a href="/u/${encodeURIComponent(h)}">@${esc(h)}</a>`).join("、")}（TA 开新抽奖时站内通知+TG 推送）</p>` : ""}</div>`;
  const autoRows = autos.length ? autos.map((a) => {
    const tierText = a.tiers?.length
      ? a.tiers.map((t) => `${esc(t.name)} ${t.count} 人`).join(" · ")
      : `抽 ${a.count} 人`;
    let progress = a.threshold
      ? `有效参与 ${a.current}/${a.threshold} 人${a.current >= a.threshold ? " · 已满等待开奖" : ` · 还差 ${a.threshold - a.current} 人`}`
      : `有效参与 ${a.current} 人`;
    if (a.draw_at) progress += `${a.mode === "either" ? " 或 " : " · "}${esc(fmtBJ(a.draw_at))} 开奖`;
    const pct = a.threshold ? Math.min(100, Math.round(a.current / a.threshold * 100)) : null;
    return `<div style="padding:10px 0;border-bottom:1px solid #222">
  <div><a href="${esc(a.topic_url)}" target="_blank"><b>${esc(a.topic_title)}</b></a></div>
  ${a.prize_desc ? `<div>奖品：<span class="prizeDesc">${esc(a.prize_desc)}</span></div>` : ""}
  <div class="muted">${progress} · ${tierText}${a.keyword ? ` · 关键词「${esc(a.keyword)}」` : ""}${a.draw_at ? ` · <span class="countdown" data-at="${esc(a.draw_at)}"></span>` : ""}</div>
  ${pct !== null ? `<div style="height:8px;border-radius:4px;background:#262626;overflow:hidden;margin:8px 0"><div style="height:100%;width:${pct}%;background:#c9a86a;border-radius:4px"></div></div>` : ""}
  <div class="muted">设置于 ${esc(fmtBJ(a.created_at))}${a.seed_commitment ? ` · 种子哈希 ${esc(a.seed_commitment.slice(0, 12))}…` : ""} · <a href="/">去首页修改</a> · <a href="#" onclick="cancelAuto(${a.topic_id});return false">取消自动开奖</a> · <a href="#" onclick="copyBadge(${a.topic_id},this);return false">复制进度图</a> · <a href="/join/${a.topic_id}">参与名单</a></div>
</div>`;
  }).join("") : `<p class="muted">暂无待自动开奖。<a href="/">去设置</a></p>`;
  const drawRows = draws.length ? draws.map((r) => `
<div class="drawItem" data-title="${esc(r.topic_title.toLowerCase())}" style="padding:10px 0;border-bottom:1px solid #222">
  <div><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a></div>
  <div class="muted">${esc(fmtBJ(r.created_at))} · 参与 ${r.participants_count} 人 · 中奖 ${r.count} 人 · 奖品已领取 ${r.claimed_count}/${r.count}${r.claim_deadline ? ` · 领取截止 ${esc(fmtBJ(r.claim_deadline))}` : ""}</div>
  <div>${r.winners.map((w) => `<span style="margin-right:14px"><span style="color:#c9a86a;font-weight:700">#${w.floor}</span> @${esc(w.username)}${w.tier ? `（${esc(w.tier)}）` : ""}</span>`).join("")}</div>
</div>`).join("") : `<p class="muted">你还没有开过奖。<a href="/">去开奖</a></p>`;
  const wonRows = won.length ? won.map((r) => {
    const w = r.winners.find((x) => x.username.toLowerCase() === session.username.toLowerCase());
    const claimed = r.claimed.some((u) => u.toLowerCase() === session.username.toLowerCase());
    const expired = !claimed && r.claim_deadline && Date.now() > Date.parse(r.claim_deadline);
    return `<div style="padding:10px 0;border-bottom:1px solid #222">
  <div><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a></div>
  <div class="muted">楼主 @${esc(r.op)} · ${esc(fmtBJ(r.created_at))} · 中奖楼层 #${w.floor}${w.tier ? `（${esc(w.tier)}）` : ""}</div>
  <div>${claimed ? '<span class="ok">奖品已领取</span>' : expired ? '<span class="err">已过领取期限</span>' : `<a href="/r/${r.id}">去自助领取奖品</a>${r.claim_deadline ? ` <span class="muted">截止 ${esc(fmtBJ(r.claim_deadline))}</span>` : ""}`}</div>
</div>`;
  }).join("") : `<p class="muted">还没有中过奖。</p>`;
  return page("面板", `
<h1>抽奖<span class="gold">面板</span></h1>
<div class="sub">你的抽奖、待开奖、中奖和设置都在这一页。</div>
${navHtml("panel", userNav(session))}
${overview}
<div class="stats">
  <div class="stat"><b>${draws.length}</b><span>我开启的抽奖</span></div>
  <div class="stat"><b>${totalParticipants}</b><span>累计参与人数</span></div>
  <div class="stat"><b>${totalWinners}</b><span>累计中奖人数</span></div>
  <div class="stat"><b>${autos.length}</b><span>待自动开奖</span></div>
  <div class="stat"><b>${won.length}</b><span>我中奖次数</span></div>
  <div class="stat"><b>${stats.unclaimed.length}</b><span>未领奖品${expiredCount ? `（${expiredCount} 已过期）` : ""}</span></div>
</div>
<div class="cols">
<div class="col">
  <div class="card"><b>待自动开奖（${autos.length}）</b>${autoRows}</div>
  <div class="card"><b>我的开奖记录（${draws.length}）</b>
    <input type="text" id="drawSearch" placeholder="搜索标题" style="margin:10px 0 4px">
    ${drawRows}
  </div>
  <div class="card" id="pool"><b>奖品池</b>
    <p class="muted">按奖品分类单独库存（CDK、兑换码等，一行一份，加密存储）。开奖时勾选「从奖品池自动发奖」并选分类，系统从该分类按顺序发放。当前共 <b id="poolCount" style="color:#c9a86a">${poolCount || 0}</b> 份。</p>
    <div id="poolCats">${poolCats.length ? poolCats.map((c) => {
      const max = Math.max(...poolCats.map((x) => x.count), 1);
      return `<div class="winner"><span class="floor">${c.count}</span>${esc(c.name)} <span style="display:inline-block;height:10px;background:#c9a86a;border-radius:5px;vertical-align:middle;width:${Math.round(c.count / max * 160)}px"></span> <span class="muted">份</span></div>`;
    }).join("") : `<p class="muted">暂无库存，先在下面添加。</p>`}</div>
    <label>奖品分类</label>
    <select id="poolCategory" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
      ${poolCats.map((c) => `<option value="${esc(c.name)}">${esc(c.name)}（${c.count} 份）</option>`).join("")}
      <option value="__new__">＋ 新建分类…</option>
    </select>
    <input type="text" id="poolCategoryNew" placeholder="新分类名，如：月卡 CDK、兑换码" style="${poolCats.length ? "display:none;" : ""}margin-top:8px">
    <input type="text" id="poolSearch" placeholder="搜索奖品池分类" style="margin-bottom:8px">
    <textarea id="poolText" style="min-height:80px" placeholder="一行一份奖品，粘贴进来点添加"></textarea>
    <p class="muted" style="margin:6px 0"><label style="cursor:pointer;color:#c9a86a">从 txt 文件导入<input type="file" id="poolFile" accept=".txt,text/plain" style="display:none"></label><span id="poolFileMsg"></span></p>
<script>
document.getElementById('poolSearch').addEventListener('input',function(){
  const q=this.value.trim();
  const sel=document.getElementById('poolCategorySel');
  if(sel)[...sel.options].forEach(o=>{o.style.display=!q||o.text.includes(q)?'':'none';});
});
document.getElementById('poolFile').addEventListener('change',function(){
  const f=this.files[0];if(!f)return;
  f.text().then(t=>{
    const lines=t.split(String.fromCharCode(10)).map(x=>x.trim()).filter(Boolean);
    const ta=document.getElementById('poolText');
    ta.value=(ta.value.trim()?ta.value.trim()+String.fromCharCode(10):'')+lines.join(String.fromCharCode(10));
    document.getElementById('poolFileMsg').textContent=' 已导入 '+lines.length+' 行，点「添加到该分类」入库。';
  });
});
</script>
    <button class="btn ghost" id="poolCreateCatBtn">只创建分类</button>
    <button class="btn ghost" id="poolAddBtn">添加到该分类</button>
    <button class="btn ghost" id="poolClearBtn">清空该分类</button>
    <label>库存预警数量（低于这个数时面板提示并 Webhook 通知，0 为不预警）</label>
    <input type="number" id="poolWarn" min="0" value="${settings.pool_warn || 0}">
    ${settings.pool_warn && poolCount < settings.pool_warn ? `<p class="err">库存不足：池里只剩 ${poolCount} 份，低于预警线 ${settings.pool_warn} 份，快补充。</p>` : ""}
    <p id="poolMsg" class="muted"></p>
  </div>
  <div class="card"><b>奖品领取情况</b>
    ${(() => {
      const mine = records.filter((r) => r.drawn_by.toLowerCase() === session.username.toLowerCase() && r.prizes_enc);
      const unclaimed = [];
      const claimed = [];
      for (const r of mine) {
        for (const w of r.winners) {
          const item = { r, w, at: r.claimed?.[w.username] || null };
          (item.at ? claimed : unclaimed).push(item);
        }
      }
      const line = ({ r, w, at }) => `<div class="winner">@${esc(w.username)} <span class="muted">· <a href="/r/${r.id}">${esc(r.topic_title)}</a>${r.pool_category ? ` · 「${esc(r.pool_category)}」` : ""}${at ? ` · ${esc(fmtBJ(at))} 领取${r.confirmed?.[w.username]? " · 已确认收到": ""}`: (w.claim_deadline || r.claim_deadline) ? ` · 截止 ${esc(fmtBJ(w.claim_deadline || r.claim_deadline))}` : ""}</span></div>`;
      return `<p class="muted">未领取 <b style="color:#c9a86a">${unclaimed.length}</b> 份 · 已领取 <b style="color:#c9a86a">${claimed.length}</b> 份（只统计已填奖品的开奖）</p>`
        + (unclaimed.length ? `<p class="muted" style="margin-top:8px">未领取：</p>` + unclaimed.slice(0, 20).map(line).join("") : "")
        + (claimed.length ? `<p class="muted" style="margin-top:8px">已领取：</p>` + claimed.slice(0, 20).map(line).join("") : "")
        + (!unclaimed.length && !claimed.length ? `<p class="muted">暂无发奖记录。</p>` : "");
    })()}
  </div>
  <div class="card"><b>库存流水</b>
    ${poolLog.length ? poolLog.slice(0, 15).map((e) => `<div class="winner"><span class="floor">${esc(e.action)}</span>「${esc(e.category)}」${e.count ? ` ${e.count} 份` : ""} <span class="muted">${esc(fmtBJ(e.t))}${e.note ? ` · ${esc(e.note)}` : ""}</span></div>`).join("") : `<p class="muted">暂无流水，入库/发放/退回/回收都会记在这里。</p>`}
  </div>
  <div class="card"><b>我的默认设置</b>
    <p class="muted">默认中奖人数 ${settings.count || 1} · 满人数开奖 ${settings.threshold || 10} 人${settings.keyword ? ` · 关键词「${esc(settings.keyword)}」` : ""}。在首页改好数值后点「保存默认设置」更新。</p>
    <label>楼主公告（显示在你的主页，100 字内）</label>
    <input type="text" id="announcement" maxlength="100" value="${esc(settings.announcement || "")}" placeholder="比如：每周五晚开奖，欢迎订阅">
    <label>黑名单用户名（空格或逗号分隔，在你所有抽奖里自动排除）</label>
    <textarea id="blacklist" style="min-height:60px" placeholder="例如：user1 user2">${esc((settings.blacklist || []).join(" "))}</textarea>
    <button class="btn ghost" id="saveBlacklistBtn">保存设置</button>
    <p id="settingsMsg" class="muted"></p>
  </div>
</div>
<div class="col">
  <div class="card"><b>我的战绩</b>
    <p class="muted">参与抽奖 ${myParticipated} 次 · 中奖 ${won.length} 次 · 中奖率 ${myWinRate}% · 开启抽奖 ${draws.length} 次 · 未领奖品 ${stats.unclaimed.length} 份${myBackups.length ? ` · 替补等待中 ${myBackups.length} 个` : ""}</p>
    ${myBackups.map(({ draw, backup }) => `<p class="muted">替补等待：<a href="/r/${draw.id}">${esc(draw.topic_title)}</a>（#${backup.floor} 楼${backup.tier ? ` · ${esc(backup.tier)}` : ""}，中奖人作废/过期未领时顶上）</p>`).join("")}
    <button class="btn ghost" onclick="makeRecordCard(this)">生成战绩分享图</button>
  </div>
  <div class="card"><b>本月战报</b>
    ${(() => {
      const now = new Date();
      const mine = records.filter((r) => {
        const d = new Date(r.created_at);
        return r.drawn_by.toLowerCase() === session.username.toLowerCase()
          && d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth();
      });
      const parts = mine.reduce((n, r) => n + (r.participants_count || 0), 0);
      const prizes = mine.reduce((n, r) => n + (r.prizes_enc ? r.winners.length : 0), 0);
      const claimed = mine.reduce((n, r) => n + Object.keys(r.claimed || {}).length, 0);
      return `<p class="muted">本月开奖 <b style="color:#c9a86a">${mine.length}</b> 次 · 累计参与 ${parts} 人 · 发出奖品 ${prizes} 份 · 已领取 ${claimed} 份</p>
      <button class="btn ghost" onclick="makeMonthCard(this,${mine.length},${parts},${prizes},${claimed})">生成月度战报图</button>`;
    })()}
  </div>
  <div class="card"><b>我中奖的（${won.length}）</b>${wonRows}</div>
  <div class="card"><b>查我的参与状态</b>
    <label>帖子链接</label>
    <input type="text" id="checkTopic" placeholder="粘贴抽奖帖链接，看我参与了没、中奖了没">
    <button class="btn ghost" id="checkBtn">查询</button>
    <p id="checkMsg" class="muted"></p>
  </div>
  <div class="card"><b>通知与加速</b>
    <label>TG 通知 Bot Token（@BotFather 创建机器人获得，加密存储${settings.tg_token_enc ? "；已保存，留空不改" : ""}）</label>
    <input type="password" id="tgToken" placeholder="${settings.tg_token_enc ? "已保存，留空不改" : "123456:ABC-DEF…"}" autocomplete="off">
    <label>TG Chat ID（先给机器人发条消息，再用 @userinfobot 查自己的数字 ID）</label>
    <input type="text" id="tgChatId" placeholder="例如：123456789" value="${esc(settings.tg_chat_id || "")}">
    <button class="btn ghost" id="tgTestBtn">发送 TG 测试消息</button>
    <p id="tgMsg" class="muted"></p>
    <label>自带 Cloudflare 加速检查（选填）：填自己的 CF API Token，自动开奖按自定义间隔检查，不受本站额度轮转限制。Token 只需 Workers KV Storage 编辑权限，加密存储${settings.cf_token_enc ? "；已保存，留空不改" : ""}</label>
    <p class="muted" style="margin:4px 0 8px">
      <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">去创建 API Token →</a>
      · <a href="https://dash.cloudflare.com/?to=/:account/workers/kv/namespaces" target="_blank" rel="noopener">去建 KV 并复制 Namespace ID →</a>
      · <a href="https://dash.cloudflare.com/" target="_blank" rel="noopener">Account ID 在 CF 后台右侧栏 →</a>
    </p>
    <input type="password" id="cfToken" placeholder="${settings.cf_token_enc ? "已保存，留空不改" : "CF API Token"}" autocomplete="off">
    <label>Cloudflare Account ID（CF 后台右侧栏可复制）</label>
    <input type="text" id="cfAccountId" placeholder="32 位字符" value="${esc(settings.cf_account_id || "")}">
    <label>KV Namespace ID（CF 后台 Workers & Pages → KV 里建一个，复制它的 ID）</label>
    <input type="text" id="cfKvNs" placeholder="32 位字符" value="${esc(settings.cf_kv_ns || "")}">
    <label>自定义检查间隔（填了 CF Key 后生效）</label>
    <select id="checkInterval" style="width:100%;background:#0d0d0d;border:1px solid #333;border-radius:8px;color:#fff;padding:11px 12px;font-size:15px">
      ${[1, 2, 5, 10, 30, 60].map((m) => `<option value="${m}"${(settings.check_interval_min || 1) === m ? " selected" : ""}>每 ${m} 分钟检查一次</option>`).join("")}
    </select>
    <label style="display:block;margin:12px 0"><input type="checkbox" id="poolOnCf"${settings.pool_on_cf ? " checked" : ""}> 奖品池也存我自己的 CF（加密数据存你自己的 KV，不占本站额度；切换时自动迁移）</label>
    <button class="btn ghost" id="cfTestBtn">测试 Cloudflare 连接</button>
    <p id="cfMsg" class="muted"></p>
    <label>Webhook 通知地址（选填，https；自动开奖完成、奖品被领取、替补顺延时 POST JSON 通知）</label>
    <input type="text" id="webhook" placeholder="https://…" value="${esc(settings.webhook || "")}">
    <p class="muted">填好后点左栏「我的默认设置」里的保存设置生效。</p>
    <button class="btn ghost" id="exportSettingsBtn">导出我的设置备份（JSON）</button>
    <p class="muted">含默认设置和配置模板，不含任何 Token/密码。</p>
<script>
document.getElementById('exportSettingsBtn').onclick=async()=>{
  const d=await (await fetch('/api/settings')).json();
  if(!d.ok)return;
  const blob=new Blob([JSON.stringify(d.settings,null,2)],{type:'application/json'});
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  a.download='lottery-settings-backup.json';
  a.click();
};
</script>
  </div>
</div>
</div>
<script>
const $=id=>document.getElementById(id);
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function fmtTime(s){return new Date(s).toLocaleString('zh-CN',{hour12:false});}
window.cancelAuto=async(topicId)=>{
  if(!confirm('确认取消这个帖子的自动开奖？'))return;
  const d=await (await fetch('/api/auto-draw/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic:String(topicId)})})).json();
  if(d.ok)location.reload();else alert(d.error||'取消失败');
};
window.copyBadge=(topicId,el)=>{
  navigator.clipboard.writeText('![抽奖进度]('+location.origin+'/badge/'+topicId+'.svg)');
  el.textContent='已复制，贴到帖子里';
  setTimeout(()=>el.textContent='复制进度图',2000);
};
function renderPoolCats(cats,keep){
  $('poolCats').innerHTML=cats&&cats.length
    ?cats.map(c=>'<div class="winner"><span class="floor">'+c.count+'</span>'+escapeHtml(c.name)+' <span class="muted">份</span></div>').join('')
    :'<p class="muted">暂无库存，先在下面添加。</p>';
  const sel=$('poolCategory');
  sel.innerHTML=(cats||[]).map(c=>'<option value="'+escapeHtml(c.name)+'">'+escapeHtml(c.name)+'（'+c.count+' 份）</option>').join('')
    +'<option value="__new__">＋ 新建分类…</option>';
  if(keep&&(cats||[]).some(c=>c.name===keep))sel.value=keep;
  $('poolCategoryNew').style.display=sel.value==='__new__'?'':'none';
}
function poolCategoryValue(){
  const sel=$('poolCategory');
  if(sel.value==='__new__')return $('poolCategoryNew').value.trim()||'默认库存';
  return sel.value||'默认库存';
}
$('poolCategory').addEventListener('change',function(){
  $('poolCategoryNew').style.display=this.value==='__new__'?'':'none';
  if(this.value==='__new__')$('poolCategoryNew').focus();
});
$('poolCreateCatBtn').onclick=async()=>{
  const sel=$('poolCategory');
  if(sel.value!=='__new__'){sel.value='__new__';$('poolCategoryNew').style.display='';$('poolCategoryNew').focus();
    $('poolMsg').textContent='填新分类名，再点「只创建分类」。';return;}
  const category=$('poolCategoryNew').value.trim();
  if(!category){$('poolMsg').textContent='先填分类名';$('poolCategoryNew').focus();return;}
  const d=await (await fetch('/api/pool',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'create_category',category})})).json();
  if(d.ok){renderPoolCats(d.categories,category);$('poolCategoryNew').value='';
    $('poolMsg').innerHTML='<span class="ok">分类「'+escapeHtml(category)+'」已创建，之后往里面添加奖品就行。</span>';}
  else $('poolMsg').innerHTML='<span class="err">'+escapeHtml(d.error||'创建失败')+'</span>';
};
$('poolAddBtn').onclick=async()=>{
  const text=$('poolText').value.trim();
  const category=poolCategoryValue();
  if(!text){$('poolMsg').textContent='先填奖品，一行一份';return;}
  const d=await (await fetch('/api/pool',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'add',text,category})})).json();
  if(d.ok){$('poolCount').textContent=d.count;renderPoolCats(d.categories,category);$('poolText').value='';$('poolCategoryNew').value='';
    $('poolMsg').innerHTML='<span class="ok">已添加 '+d.added+' 份到「'+escapeHtml(category)+'」，共 '+d.count+' 份。</span>';}
  else $('poolMsg').innerHTML='<span class="err">'+escapeHtml(d.error||'添加失败')+'</span>';
};
$('poolClearBtn').onclick=async()=>{
  const category=poolCategoryValue();
  if(!confirm('确认清空「'+category+'」分类？里面的奖品会全部删除，其它分类不受影响。'))return;
  const d=await (await fetch('/api/pool',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'clear',category})})).json();
  if(d.ok){$('poolCount').textContent=d.count;renderPoolCats(d.categories);
    $('poolMsg').innerHTML='<span class="ok">「'+escapeHtml(category)+'」已清空。</span>';}
};
$('drawSearch').addEventListener('input',function(){
  const q=this.value.trim().toLowerCase();
  document.querySelectorAll('.drawItem').forEach(c=>{c.style.display=(!q||c.dataset.title.includes(q))?'':'none';});
});
$('saveBlacklistBtn').onclick=async()=>{
  const cur=await (await fetch('/api/settings')).json();
  const s=cur.ok?cur.settings:{};
  const body={count:s.count||1,keyword:s.keyword||'',exclude:s.exclude||'',threshold:s.threshold||10,blacklist:$('blacklist').value.trim(),announcement:document.getElementById('announcement')?document.getElementById('announcement').value:'',webhook:$('webhook').value.trim(),pool_warn:parseInt(document.getElementById('poolWarn')?.value)||0,
    tg_token:document.getElementById('tgToken')?.value.trim()||'',tg_chat_id:document.getElementById('tgChatId')?.value.trim()||'',
    cf_token:document.getElementById('cfToken')?.value.trim()||'',
    cf_account_id:document.getElementById('cfAccountId')?.value.trim()||'',
    cf_kv_ns:document.getElementById('cfKvNs')?.value.trim()||'',
    check_interval_min:parseInt(document.getElementById('checkInterval')?.value)||1,
    pool_on_cf:!!document.getElementById('poolOnCf')?.checked,
    blacklist_public:!!document.getElementById('blacklistPublic')?.checked};
  const d=await (await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
  $('settingsMsg').innerHTML=d.ok?'<span class="ok">已保存，黑名单和 Webhook 立即生效。</span>':'<span class="err">'+escapeHtml(d.error||'保存失败')+'</span>';
};
window.makeMonthCard=(btn,draws,parts,prizes,claimed)=>{
  const c=document.createElement('canvas');c.width=1000;c.height=560;
  const x=c.getContext('2d');
  x.fillStyle='#0a0a0a';x.fillRect(0,0,1000,560);
  x.strokeStyle='#c9a86a';x.lineWidth=3;x.strokeRect(24,24,952,512);
  x.fillStyle='#c9a86a';x.font='700 54px sans-serif';x.textAlign='center';
  x.fillText('許諾抽奖 · 本月战报',500,120);
  x.fillStyle='#fff';x.font='40px sans-serif';
  x.fillText('开奖 '+draws+' 次 · 累计参与 '+parts+' 人',500,230);
  x.fillText('发出奖品 '+prizes+' 份 · 已领取 '+claimed+' 份',500,320);
  x.fillStyle='#999';x.font='28px sans-serif';
  x.fillText(new Date().toLocaleDateString('zh-CN')+' · '+location.host,500,450);
  const a=document.createElement('a');
  a.href=c.toDataURL('image/png');a.download='lottery-month.png';a.click();
  btn.textContent='已生成，去下载里看';
};
window.makeRecordCard=(btn)=>{
  const W=900,H=1100;
  const c=document.createElement('canvas');c.width=W;c.height=H;
  const x=c.getContext('2d');
  x.fillStyle='#0a0a0a';x.fillRect(0,0,W,H);
  x.strokeStyle='#c9a86a';x.lineWidth=3;x.strokeRect(24,24,W-48,H-48);
  x.textAlign='center';
  x.fillStyle='#f2f2f2';x.font='600 54px -apple-system,"PingFang SC","Microsoft YaHei",sans-serif';
  x.fillText('許諾',W/2-70,120);
  x.fillStyle='#c9a86a';x.fillText('抽奖',W/2+70,120);
  x.fillStyle='#999';x.font='28px -apple-system,"PingFang SC",sans-serif';
  x.fillText('@${esc(session.username)} 的抽奖战绩',W/2,190);
  const rows=[
    ['参与抽奖','${myParticipated} 次'],
    ['中奖','${won.length} 次'],
    ['中奖率','${myWinRate}%'],
    ['开启抽奖','${draws.length} 次'],
    ['累计参与人数','${totalParticipants} 人'],
    ['累计送出名额','${totalWinners} 个'],
  ];
  let y=320;
  for(const [k,v] of rows){
    x.textAlign='left';x.fillStyle='#999';x.font='30px -apple-system,"PingFang SC",sans-serif';
    x.fillText(k,150,y);
    x.textAlign='right';x.fillStyle='#c9a86a';x.font='600 40px -apple-system,"PingFang SC",sans-serif';
    x.fillText(v,W-150,y);
    y+=92;
  }
  x.textAlign='center';x.fillStyle='#999';x.font='24px -apple-system,"PingFang SC",sans-serif';
  x.fillText('${SITE.replace("https://", "")}',W/2,H-70);
  const a=document.createElement('a');
  a.href=c.toDataURL('image/png');
  a.download='抽奖战绩卡.png';
  a.click();
};
$('checkBtn').onclick=async()=>{
  const topic=$('checkTopic').value.trim();
  if(!topic){$('checkMsg').textContent='先贴帖子链接';return;}
  $('checkMsg').textContent='查询中…';
  const d=await (await fetch('/api/my-status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic})})).json();
  if(!d.ok){$('checkMsg').innerHTML='<span class="err">'+escapeHtml(d.error)+'</span>';return;}
  const lines=[];
  lines.push('帖子：'+escapeHtml(d.topic.title)+'（楼主 @'+escapeHtml(d.topic.op)+'）');
  if(d.drawn)lines.push('已开奖：<a href="'+d.drawn.url+'">查看结果</a>');
  else if(d.auto)lines.push('自动开奖进行中：有效参与 '+d.auto.current+' 人'+(d.auto.threshold?'/'+d.auto.threshold:'')+(d.auto.draw_at?' · '+fmtTime(d.auto.draw_at)+' 开奖':''));
  else lines.push('这个帖子还没设置抽奖。');
  if(d.me)lines.push('<span class="ok">你已有效参与（#'+d.me.floor+' 楼）</span>');
  else lines.push('你不在有效参与名单里（没回复、回复不含关键词，或被排除）。');
  if(d.winner){
    lines.push('<span class="ok">🎉 你中奖了（#'+d.winner.floor+' 楼'+(d.winner.tier?' · '+escapeHtml(d.winner.tier):'')+'）</span>'+
      (d.winner.claimed?'，奖品已领取。':'，<a href="'+d.drawn.url+'">去结果页领奖</a>'+(d.winner.claim_deadline?'（截止 '+fmtTime(d.winner.claim_deadline)+'）':'')+'。'));
  }
  if(d.unclaimed_total)lines.push('你有 '+d.unclaimed_total+' 份中奖奖品未领取'+(d.unclaimed_expired?'，其中 '+d.unclaimed_expired+' 份已过期':'')+'。');
  $('checkMsg').innerHTML=lines.join('<br>');
};
</script>`);
}

function myPage(session, draws, won, participated = []) {
  const totalWinners = draws.reduce((s, r) => s + r.count, 0);
  const totalParticipants = draws.reduce((s, r) => s + r.participants_count, 0);
  const rows = draws.length ? draws.map((r) => `
<div class="card drawCard" data-title="${esc(r.topic_title.toLowerCase())}">
  <div><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a></div>
  <p class="muted">${esc(new Date(r.created_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }))} · 参与 ${r.participants_count} 人 · 中奖 ${r.count} 人 · 奖品已领取 ${r.claimed_count || 0}/${r.count}</p>
  <div>${r.winners.map((w) => `<span style="margin-right:14px"><span style="color:#c9a86a;font-weight:700">#${w.floor}</span> @${esc(w.username)}</span>`).join("")}</div>
  <p class="muted"><a href="${esc(r.topic_url)}" target="_blank">论坛原帖</a> · <a href="/r/${r.id}">开奖结果 / 发奖品</a></p>
</div>`).join("") : `<div class="card"><p class="muted">你还没有开过奖。<a href="/">去开奖</a></p></div>`;
  return page("我的抽奖", `
<h1>我的<span class="gold">抽奖</span></h1>
<div class="sub">@${esc(session.username)} 开启和中奖的抽奖</div>
${navHtml("me", userNav(session))}
<div class="card"><div class="row">
  <div><div style="font-size:28px;color:#c9a86a;font-weight:700">${draws.length}</div><div class="muted">总共开启抽奖</div></div>
  <div><div style="font-size:28px;color:#c9a86a;font-weight:700">${totalWinners}</div><div class="muted">累计中奖人数</div></div>
  <div><div style="font-size:28px;color:#c9a86a;font-weight:700">${totalParticipants}</div><div class="muted">累计参与人数</div></div>
</div></div>
<div class="card">
  <label style="margin-top:0">搜索标题</label>
  <input type="text" id="titleSearch" placeholder="输入帖子标题关键词">
</div>
<details open>
<summary>我开启的抽奖（${draws.length}）</summary>
${rows}
</details>
<details>
<summary>我参与的（${participated.length}）</summary>
${participated.length ? participated.map((r) => `<div class="card"><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a> <span class="muted">@${esc(r.drawn_by)} 开奖 · ${r.winners.some((w) => w.username.toLowerCase() === session.username.toLowerCase()) ? "已中奖" : "未中奖"}</span></div>`).join("") : `<div class="card"><p class="muted">还没有参与记录。</p></div>`}
</details>
<details open>
<summary>我中奖的（${won ? won.length : 0}）</summary>
${won && won.length ? won.map((r) => `
<div class="card drawCard" data-title="${esc(r.topic_title.toLowerCase())}">
  <div><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a></div>
  <p class="muted">楼主 @${esc(r.op)} · ${esc(new Date(r.created_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }))}</p>
  <p><a href="/r/${r.id}">去自助领取奖品</a></p>
</div>`).join("") : `<div class="card"><p class="muted">还没有中过奖。</p></div>`}
</details>
<script>
document.getElementById('titleSearch').addEventListener('input',function(){
  const q=this.value.trim().toLowerCase();
  document.querySelectorAll('.drawCard').forEach(c=>{
    c.style.display=(!q||c.dataset.title.includes(q))?'':'none';
  });
  if(q)document.querySelectorAll('details').forEach(d=>d.open=true);
});
</script>`);
}

async function handleMessage(env, req) {
  const session = await getSession(env, req);
  if (!session) return json({ ok: false, error: "请先登录" }, 401);
  const body = await req.json().catch(() => ({}));
  const id = String(body.draw_id || "").replace(/[^a-zA-Z0-9]/g, "");
  const text = String(body.text || "").trim().slice(0, 100);
  if (!text) return json({ ok: false, error: "留言不能为空" }, 400);
  const raw = await env.LOTTERY_KV.get("draw:" + id);
  if (!raw) return json({ ok: false, error: "开奖记录不存在" }, 404);
  const record = JSON.parse(raw);
  const winner = record.winners.find((w) => w.username.toLowerCase() === session.username.toLowerCase());
  if (!winner || !record.claimed?.[winner.username]) {
    return json({ ok: false, error: "只有已领取奖品的中奖人能留言晒奖" }, 403);
  }
  record.messages = (record.messages || []).filter((m) => m.username.toLowerCase() !== winner.username.toLowerCase());
  record.messages.push({ username: winner.username, text, at: new Date().toISOString() });
  await env.LOTTERY_KV.put("draw:" + id, JSON.stringify(record));
  return json({ ok: true });
}
function reputationOf(records, host) {
  const hosted = records.filter((r) => r.drawn_by.toLowerCase() === host.toLowerCase());
  if (!hosted.length) return null;
  const winners = hosted.reduce((n, r) => n + (r.winners || []).length, 0);
  const withPrize = hosted.filter((r) => r.prizes_enc || Object.keys(r.claimed || {}).length);
  const claimed = hosted.reduce((n, r) => n + Object.keys(r.claimed || {}).length, 0);
  const voids = hosted.reduce((n, r) => n + (r.winner_history || []).filter((h) => h.status === "voided" && h.reason !== "中奖人主动放弃").length, 0);
  let score = 80 + Math.min(20, hosted.length * 2);
  if (winners) score += Math.round((claimed / winners) * 10) - 5;
  score -= voids * 5;
  if (!withPrize.length) score -= 10;
  return Math.max(0, Math.min(100, score));
}
function apiDocsPage() {
  const rows = [
    ["GET /api/draws", "公开开奖名单（最近 100 次）"],
    ["GET /api/topic-draw?topic=<帖子ID>", "查帖子是否已开奖"],
    ["GET /join/<帖子ID>", "参与名单页"],
    ["GET /badge/<帖子ID>.svg", "抽奖进度徽章图"],
    ["GET /r/<记录ID>", "开奖结果页"],
    ["GET /s/<记录ID>", "结果短链（跳转）"],
    ["GET /verify", "独立验证页"],
    ["GET /stats", "全站数据榜"],
    ["Webhook", "面板设置地址后，auto_drawn / claimed / replaced / pool_low 事件 POST JSON"],
  ];
  return page("API 文档", `<h1>API <span class="gold">文档</span></h1><div class="sub">公开接口，方便接入</div>${navHtml("")}
<div class="card">${rows.map(([a, b]) => `<div class="winner"><b>${esc(a)}</b> <span class="muted">${esc(b)}</span></div>`).join("")}</div>`);
}
function screenPage(title, lines, label) {
  return page("大屏 · " + title, `
<style>.screen{text-align:center;padding:8vh 4vw}.screen .big{font-size:clamp(36px,7vw,84px);font-weight:800;line-height:1.35;color:#c9a86a}
.screen .title{font-size:clamp(22px,3.5vw,40px);margin-bottom:4vh}.screen .label{color:#999;font-size:20px;letter-spacing:6px}</style>
<div class="screen">
  <div class="label">${esc(label)}</div>
  <div class="title">${esc(title)}</div>
  <div id="roll" class="big">${esc(lines[0] || "")}</div>
  <div id="all" style="display:none">${lines.map((l) => `<div class="big">${esc(l)}</div>`).join("")}</div>
  <p class="muted" style="margin-top:6vh">許諾抽奖 · ${esc(SITE.replace("https://", ""))}</p>
</div>
<script>
const lines=${JSON.stringify(lines)};
let i=0;const roll=document.getElementById('roll');
const timer=setInterval(()=>{i=(i+1)%Math.max(lines.length,1);roll.textContent=lines[i]||'';},700);
setTimeout(()=>{clearInterval(timer);roll.style.display='none';document.getElementById('all').style.display='block';},Math.min(6000,1500+lines.length*700));
</script>`);
}
function userPage(uname, records, followers = 0, announcement = "") {
  const me = uname.toLowerCase();
  const hosted = records.filter((r) => r.drawn_by.toLowerCase() === me);
  const won = records.filter((r) => (r.winners || []).some((w) => w.username.toLowerCase() === me));
  const participated = records.filter((r) => (r.participants || []).some((x) => x.username.toLowerCase() === me));
  const totalParticipants = hosted.reduce((sum, r) => sum + (r.participants_count || 0), 0);
  const totalWinners = hosted.reduce((sum, r) => sum + (r.winners || []).length, 0);
  const totalClaimed = hosted.reduce((sum, r) => sum + Object.keys(r.claimed || {}).length, 0);
  const claimRate = totalWinners ? Math.round(totalClaimed / totalWinners * 100) : 0;
  const voidCount = hosted.reduce((sum, r) => sum + (r.winner_history || []).filter((h) => h.status === "voided").length, 0);
  const rows = hosted.length ? hosted.map((r) => `<div class="card">
  <div><a href="/r/${r.id}"><b>${esc(r.topic_title)}</b></a></div>
  ${r.prize_desc ? `<div>奖品：<span class="prizeDesc">${esc(r.prize_desc)}</span></div>` : ""}
  <p class="muted">参与 ${r.participants_count} 人 · 中奖 ${(r.winners || []).length} 人 · 已领取 ${Object.keys(r.claimed || {}).length} · ${esc(fmtBJ(r.created_at))}</p>
</div>`).join("") : `<div class="card"><p class="muted">还没有开过抽奖。</p></div>`;
  return page("@" + uname + " 的抽奖主页", `
<h1>@${esc(uname)} <span class="gold">抽奖主页</span></h1>
<div class="sub">开奖记录与信誉数据（最近 ${records.length} 次全站开奖内统计）</div>
${announcement ? `<div class="card" style="border-color:#c9a86a">📣 ${esc(announcement)}</div>` : ""}
${navHtml("")}
<p><button class="btn ghost" onclick="followHost(this)">订阅 @${esc(uname)} 的新抽奖（TG 推送）</button>
<button class="btn ghost" onclick="importBlacklist(this)">导入 TA 公开的黑名单</button> <span id="followMsg" class="muted"></span></p>
<script>
async function importBlacklist(btn){
  btn.disabled=true;
  const d=await (await fetch('/api/import-blacklist',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({host:'${esc(uname)}'})})).json();
  document.getElementById('followMsg').textContent=d.ok?'黑名单已导入合并，现在共 '+d.count+' 人':(d.error||'导入失败');
  btn.disabled=false;
}
async function followHost(btn){
  btn.disabled=true;
  const d=await (await fetch('/api/follow',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({host:'${esc(uname)}'})})).json();
  document.getElementById('followMsg').textContent=d.ok?(d.following?'已订阅，TA 开新抽奖会 TG 通知你（需在面板填好 TG 通知）':'已取消订阅'):(d.error||'操作失败，请先登录');
  btn.disabled=false;
}
</script>
<div class="stats">
  <div class="stat"><b>${hosted.length}</b><span>开启抽奖</span></div>
  <div class="stat"><b>${totalParticipants}</b><span>累计参与人次</span></div>
  <div class="stat"><b>${totalWinners}</b><span>送出名额</span></div>
  <div class="stat"><b>${claimRate}%</b><span>奖品领取率</span></div>
  <div class="stat"><b>${voidCount}</b><span>作废中奖人次数</span></div>
  <div class="stat"><b>${won.length}</b><span>自己中奖次数</span></div>
  <div class="stat"><b>${reputationOf(records, uname) ?? "-"}</b><span>楼主信誉分</span></div>
  <div class="stat"><b>${followers}</b><span>订阅者</span></div>
  <div class="stat"><b>${(() => {
    const pts = participated.length + won.length * 5 + hosted.length * 3;
    return pts >= 100 ? "王者" : pts >= 60 ? "钻石" : pts >= 35 ? "铂金" : pts >= 20 ? "黄金" : pts >= 10 ? "白银" : "青铜";
  })()}</b><span>用户等级</span></div>
</div>
<p class="muted">参与过 ${participated.length} 次抽奖，中奖率 ${participated.length ? Math.round(won.length / participated.length * 100) : 0}%。</p>
<div class="cardGrid">${rows}</div>`, {
    title: `@${uname} 的抽奖主页 · 許諾抽奖`,
    description: `开启抽奖 ${hosted.length} 次，累计参与 ${totalParticipants} 人次，奖品领取率 ${claimRate}%`,
    url: SITE + "/u/" + encodeURIComponent(uname),
  });
}
function statsPage(records) {
  const totalDraws = records.length;
  const totalParticipants = records.reduce((sum, r) => sum + (r.participants_count || 0), 0);
  const totalWinners = records.reduce((sum, r) => sum + (r.winners || []).length, 0);
  const totalClaimed = records.reduce((sum, r) => sum + Object.keys(r.claimed || {}).length, 0);
  const claimRate = totalWinners ? Math.round(totalClaimed / totalWinners * 100) : 0;
  const winCount = new Map();
  const hostCount = new Map();
  const partCount = new Map();
  for (const r of records) {
    hostCount.set(r.drawn_by, (hostCount.get(r.drawn_by) || 0) + 1);
    for (const w of r.winners || []) winCount.set(w.username, (winCount.get(w.username) || 0) + 1);
    for (const x of r.participants || []) partCount.set(x.username, (partCount.get(x.username) || 0) + 1);
  }
  const top = (map, n = 10) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
  const rankRows = (entries, unit) => entries.length
    ? entries.map(([u, c], i) => `<div class="winner"><span class="floor">${i + 1}</span><a href="/u/${encodeURIComponent(u)}">@${esc(u)}</a> <span class="muted">${c} ${unit}</span></div>`).join("")
    : `<p class="muted">暂无数据</p>`;
  const lucky = top(winCount).map(([u, c]) => {
    const parts = partCount.get(u) || 0;
    return [u, c, parts, parts ? Math.round(c / parts * 100) : 0];
  });
  return page("数据榜", `
<h1>抽奖<span class="gold">数据榜</span></h1>
<div class="sub">全站抽奖数据与排行榜（最近 ${totalDraws} 次开奖）</div>
${navHtml("stats")}
<div class="stats">
  <div class="stat"><b>${totalDraws}</b><span>总抽奖次数</span></div>
  <div class="stat"><b>${totalParticipants}</b><span>累计参与人次</span></div>
  <div class="stat"><b>${totalWinners}</b><span>累计中奖名额</span></div>
  <div class="stat"><b>${totalClaimed}</b><span>已领取奖品</span></div>
  <div class="stat"><b>${claimRate}%</b><span>奖品领取率</span></div>
  <div class="stat"><b>${partCount.size}</b><span>参与过的用户</span></div>
</div>
<div class="cols">
<div class="col">
   <div class="card"><b>每日参与趋势（近 14 天）</b>
  ${(() => {
    const days = Array.from({ length: 14 }, (_, i) => {
      const d = new Date(Date.now() - (13 - i) * 86400000);
      const key = d.toISOString().slice(0, 10);
      const n = records.filter((r) => r.created_at.slice(0, 10) === key)
        .reduce((sum, r) => sum + (r.participants_count || 0), 0);
      return { key: key.slice(5), n };
    });
    const max = Math.max(...days.map((d) => d.n), 1);
    const pts = days.map((d, i) => `${(i / 13 * 560 + 20).toFixed(1)},${(90 - d.n / max * 70).toFixed(1)}`).join(" ");
    return `<svg viewBox="0 0 600 100" style="width:100%;max-width:600px;height:80px;display:block"><polyline points="${pts}" fill="none" stroke="#c9a86a" stroke-width="2.5"/>${days.map((d, i) => `<circle cx="${(i / 13 * 560 + 20).toFixed(1)}" cy="${(90 - d.n / max * 70).toFixed(1)}" r="3" fill="#c9a86a"><title>${d.key} · ${d.n} 人次</title></circle>`).join("")}</svg>`;
  })()}
  </div>
  <div class="card"><b>楼主平均中奖率</b>
  ${[...new Set(records.map((r) => r.drawn_by))].map((h) => {
    const mine = records.filter((r) => r.drawn_by === h);
    const parts = mine.reduce((n, r) => n + (r.participants_count || 0), 0);
    const wins = mine.reduce((n, r) => n + (r.winners || []).length, 0);
    return [h, parts ? Math.round(wins / parts * 100) : 0, mine.length];
  }).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([h, rate, n], i) => `<div class="winner"><span class="floor">${i + 1}</span>@${esc(h)} <span class="muted">平均中奖率 ${rate}% · 开奖 ${n} 次</span></div>`).join("") || `<p class="muted">暂无数据</p>`}
  </div>
  <div class="card"><b>热门奖品</b>
  ${(() => {
    const freq = new Map();
    for (const r of records) {
      const desc = (r.prize_desc || "").trim();
      if (desc) freq.set(desc, (freq.get(desc) || 0) + 1);
    }
    const top = [...freq.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
    return top.length ? top.map(([d, n]) => `<span style="display:inline-block;margin:4px;padding:6px 14px;border:1px solid #c9a86a;border-radius:999px;color:#c9a86a;font-size:${13 + Math.min(n * 2, 10)}px">${esc(d)} ×${n}</span>`).join("") : `<p class="muted">暂无数据</p>`;
  })()}
  </div>
  <div class="card"><b>参与者活跃时段</b>
  ${(() => {
    const hours = Array(24).fill(0);
    for (const r of records) for (const p of r.participants || []) {
      if (p.created_at) hours[new Date(p.created_at).getUTCHours() + 8 >= 24 ? new Date(p.created_at).getUTCHours() - 16 : new Date(p.created_at).getUTCHours() + 8]++;
    }
    const max = Math.max(...hours, 1);
    const best = hours.indexOf(max);
    return `<p class="muted">最活跃时段：北京时间 ${best}:00-${best + 1}:00（${max} 人次），楼主选这个时间开奖参与最多。</p>` +
      hours.map((n, h) => n ? `<div class="winner"><span class="floor">${h}时</span><span style="display:inline-block;height:10px;background:#c9a86a;border-radius:5px;width:${Math.round(n / max * 180)}px"></span> <span class="muted">${n}</span></div>` : "").join("");
  })()}
  </div>
  <div class="card"><b>本周周报</b>
  ${(() => {
    const week = records.filter((r) => Date.now() - Date.parse(r.created_at) < 7 * 86400000);
    const parts = week.reduce((n, r) => n + (r.participants_count || 0), 0);
    const wins = week.reduce((n, r) => n + (r.winners || []).length, 0);
    return `<div class="winner">近 7 天开奖 ${week.length} 次 · 参与 ${parts} 人次 · 送出名额 ${wins} 个</div>`;
  })()}
  </div>
  <div class="card"><b>楼主信誉榜</b>
  ${[...new Set(records.map((r) => r.drawn_by))].map((h) => [h, reputationOf(records, h)]).filter(([, v]) => v !== null).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([h, v], i) => `<div class="winner"><span class="floor">${i + 1}</span>@${esc(h)} <span class="muted">信誉分 ${v}</span></div>`).join("") || `<p class="muted">暂无数据</p>`}
  </div>
  <div class="card"><b>参与来源帖子</b>
  ${[...records].sort((a, b) => (b.participants_count || 0) - (a.participants_count || 0)).slice(0, 5).map((r) => `<div class="winner"><a href="/r/${r.id}">${esc(r.topic_title)}</a> <span class="muted">${r.participants_count} 人参与</span></div>`).join("") || `<p class="muted">暂无数据</p>`}
  </div>
  <div class="card"><b>成就徽章</b>
${(() => {
const badges = [];
const winCount = new Map(), partCount2 = new Map(), firstWin = new Map();
for (const r of records) {
for (const p of r.participants || []) partCount2.set(p.username, (partCount2.get(p.username) || 0) + 1);
for (const w of r.winners || []) {
winCount.set(w.username, (winCount.get(w.username) || 0) + 1);
if (!firstWin.has(w.username)) firstWin.set(w.username, partCount2.get(w.username) || 1);
}
}
const topOf = (m) => [...m.entries()].sort((a, b) => b[1] - a[1])[0];
const luckyTop = topOf(winCount);
if (luckyTop) badges.push(`👑 欧皇 @${esc(luckyTop[0])}（中奖 ${luckyTop[1]} 次）`);
const pei = [...partCount2.entries()].filter(([u]) =>!winCount.has(u)).sort((a, b) => b[1] - a[1])[0];
if (pei && pei[1] >= 2) badges.push(`陪跑王 @${esc(pei[0])}（参与 ${pei[1]} 次还没中过）`);
const koi = [...firstWin.entries()].find(([, n]) => n <= 1);
if (koi) badges.push(`锦鲤 @${esc(koi[0])}（第一次参与就中奖）`);
const hostTop = topOf(new Map(records.map((r) => [r.drawn_by, records.filter((x) => x.drawn_by === r.drawn_by).length])));
if (hostTop) badges.push(`开奖大户 @${esc(hostTop[0])}（开奖 ${hostTop[1]} 次）`);
return badges.length? badges.map((b) => `<div class="winner">${b}</div>`).join(""): `<p class="muted">暂无徽章数据</p>`;
})()}
</div>
<div class="card"><b>欧皇榜（中奖次数）</b>
  ${lucky.length ? lucky.map(([u, c, parts, rate], i) => `<div class="winner"><span class="floor">${i + 1}</span>@${esc(u)} <span class="muted">中奖 ${c} 次 · 参与 ${parts} 次 · 中奖率 ${rate}%</span></div>`).join("") : `<p class="muted">暂无数据</p>`}
  </div>
  <div class="card"><b>中奖概率模拟器</b>
    <div class="row">
      <div><label>参与人数</label><input type="number" id="simPool" value="50" min="1"></div>
      <div><label>中奖名额</label><input type="number" id="simWin" value="3" min="1"></div>
      <div><label>替补名额</label><input type="number" id="simBackup" value="2" min="0"></div>
    </div>
    <p id="simResult" class="muted"></p>
  </div>
</div>
<div class="col">
  <div class="card"><b>开奖大户榜（开启抽奖次数）</b>${rankRows(top(hostCount), "次")}</div>
  <div class="card"><b>参与达人榜（参与次数）</b>${rankRows(top(partCount), "次")}</div>
  <div class="card"><b>最近开奖</b>
  ${records.slice(0, 5).length ? records.slice(0, 5).map((r) => `<div class="winner"><a href="/r/${r.id}">${esc(r.topic_title)}</a> <span class="muted">@${esc(r.drawn_by)} 开奖 · ${r.participants_count} 人参与 · 中奖 ${r.winners.map((w) => "@" + esc(w.username)).join(" ")}</span></div>`).join("") : `<p class="muted">暂无开奖记录</p>`}
  </div>
  <div class="card"><b>数据导出</b>
    <p class="muted">把最近 ${totalDraws} 次开奖记录导出成 CSV，自己分析用。</p>
    <button class="btn ghost" onclick="exportAllCsv()">导出全站开奖 CSV</button>
  </div>
</div>
</div>
<p class="muted">数据来自公开开奖记录，替补顶上后按当前中奖名单统计。</p>
<script>
function simCalc(){
  const pool=Math.max(1,parseInt(document.getElementById('simPool').value)||1);
  const win=Math.min(pool,Math.max(0,parseInt(document.getElementById('simWin').value)||0));
  const backup=Math.min(pool-win,Math.max(0,parseInt(document.getElementById('simBackup').value)||0));
  const pWin=(win/pool*100).toFixed(1);
  const pAny=((win+backup)/pool*100).toFixed(1);
  document.getElementById('simResult').innerHTML=
    '每位参与者中奖概率约 <b style="color:#c9a86a">'+pWin+'%</b>'+
    (backup>0?'，中奖或进替补名单概率约 <b style="color:#c9a86a">'+pAny+'%</b>':'')+
    '。参与人数越多概率越低，定门槛时可以参考。';
}
['simPool','simWin','simBackup'].forEach(id=>document.getElementById(id).addEventListener('input',simCalc));
simCalc();
function exportAllCsv(){
  const rows=${JSON.stringify([
    ["开奖时间", "帖子标题", "楼主", "奖品说明", "参与人数", "中奖人数", "已领取", "中奖人", "结果链接"],
    ...records.map((r) => [fmtBJ(r.created_at), r.topic_title, r.drawn_by, r.prize_desc || "",
      r.participants_count, (r.winners || []).length, Object.keys(r.claimed || {}).length,
      (r.winners || []).map((w) => "@" + w.username).join(" "), SITE + "/r/" + r.id]),
  ]).replace(/</g, "\u003c")};
  const csv='\\ufeff'+rows.map(r=>r.map(c=>'"'+String(c).replace(/"/g,'""')+'"').join(',')).join('\\n');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
  a.download='抽奖全站数据.csv';
  a.click();
  URL.revokeObjectURL(a.href);
}
</script>`);
}
function verifyPage() {
  return page("独立验证", `
<h1>独立<span class="gold">验证</span></h1>
<div class="sub">粘贴种子和参与名单，自己重算中奖结果</div>
${navHtml("")}
<div class="card">
  <p class="muted">把开奖结果页公布的随机种子（有 drand 信标随机数的一并填）和参与名单粘进来，点验证即可当场重算。名单格式：每行「楼层 用户名 点赞数」，点赞数选填（权重抽奖时需要），按楼层从小到大。</p>
  <label>随机种子</label>
  <input type="text" id="vSeed" placeholder="结果页公布的种子">
  <label>drand 信标随机数（选填，结果页有就填）</label>
  <input type="text" id="vDrand" placeholder="drand randomness">
  <div class="row">
    <div><label>中奖人数</label><input type="number" id="vCount" value="1" min="1"></div>
    <div><label>替补人数</label><input type="number" id="vBackups" value="0" min="0"></div>
  </div>
  <div class="checks"><label><input type="checkbox" id="vWeighted"> 权重抽奖（权重 = 1 + 点赞数）</label></div>
  <label>参与名单（每行：楼层 用户名 点赞数）</label>
  <textarea id="vPool" style="min-height:160px" placeholder="2 alice 5&#10;3 bob 0&#10;4 carol 1"></textarea>
  <label>预期中奖楼层（选填，空格分隔，填了自动核对）</label>
  <input type="text" id="vWant" placeholder="例如：4 7 9">
  <button class="btn" onclick="runVerify(this)">验证</button>
  <p id="vMsg" class="muted"></p>
</div>
<script>
async function runVerify(btn){
  const seed=document.getElementById('vSeed').value.trim();
  const drand=document.getElementById('vDrand').value.trim();
  const count=parseInt(document.getElementById('vCount').value)||1;
  const backupCount=parseInt(document.getElementById('vBackups').value)||0;
  const weighted=document.getElementById('vWeighted').checked;
  const pool=document.getElementById('vPool').value.split(/\\r?\\n/).map(l=>l.trim()).filter(Boolean).map(l=>{
    const parts=l.split(/[\\s,，]+/);
    return{floor:parseInt(parts[0])||0,username:parts[1]||'',likes:parseInt(parts[2])||0};
  }).filter(p=>p.floor>0).sort((a,b)=>a.floor-b.floor);
  const msg=document.getElementById('vMsg');
  if(!seed||!pool.length){msg.innerHTML='<span class="err">种子和参与名单都要填。</span>';return;}
  btn.disabled=true;btn.textContent='验证中…';
  const enc=new TextEncoder();
  async function shaHex(str){
    const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(str)));
    return [...h].map(b=>b.toString(16).padStart(2,'0')).join('');
  }
  const effective=drand?await shaHex(seed+':'+drand):seed;
  let counter=0,buf=new Uint8Array(0),pos=0;
  async function nextU32(){
    if(pos+4>buf.length){buf=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(effective+':'+counter++)));pos=0;}
    const v=(buf[pos]<<24)|(buf[pos+1]<<16)|(buf[pos+2]<<8)|buf[pos+3];pos+=4;return v>>>0;
  }
  async function randBelow(n){const limit=Math.floor(4294967296/n)*n;let v;do{v=await nextU32();}while(v>=limit);return v%n;}
  let order;
  if(weighted){
    const keyed=[];
    for(let i=0;i<pool.length;i++){
      const u=(await nextU32()+1)/4294967297;
      keyed.push({i,key:Math.round(Math.pow(u,1/(1+pool[i].likes))*1e12)});
    }
    keyed.sort((a,b)=>b.key-a.key||pool[a.i].floor-pool[b.i].floor);
    order=keyed.map(k=>k.i);
  }else{
    order=pool.map((p,i)=>i);
    for(let i=order.length-1;i>0;i--){const j=await randBelow(i+1);const t=order[i];order[i]=order[j];order[j]=t;}
  }
  const winners=order.slice(0,count).map(i=>pool[i]);
  const backups=order.slice(count,count+backupCount).map(i=>pool[i]);
  const want=document.getElementById('vWant').value.trim().split(/[\\s,，]+/).map(x=>parseInt(x)).filter(Boolean).sort((a,b)=>a-b);
  const got=winners.map(w=>w.floor).slice().sort((a,b)=>a-b);
  let html='重算中奖：'+winners.map(w=>'#'+w.floor+' @'+w.username).join(' · ');
  if(backups.length)html+='<br>重算替补：'+backups.map((b,i)=>'替补'+(i+1)+' #'+b.floor+' @'+b.username).join(' · ');
  if(want.length){
    html+='<br>'+(JSON.stringify(got)===JSON.stringify(want)
      ?'<span class="ok">与预期中奖楼层一致，验证通过。</span>'
      :'<span class="err">与预期中奖楼层不一致。</span>');
  }
  msg.innerHTML=html;
  btn.disabled=false;btn.textContent='验证';
}
</script>`);
}
export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runAutoDraws(env));
  },
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (path === "/") {
        const session = await getSession(env, req);
        let banner = "";
        if (session) {
          const stats = await getUserStats(env, session.username);
          const pending = (stats.unclaimed || []).filter((e) => !e.deadline || Date.now() <= Date.parse(e.deadline));
          if (pending.length) {
            const soonest = pending.map((e) => e.deadline).filter(Boolean).sort()[0];
            banner = `<div class="card" style="border-color:#c9a86a"><b style="color:#c9a86a">🎁 你有 ${pending.length} 份奖品还没领取</b>` +
              (soonest ? `<span class="muted"> · 最近一份 ${esc(fmtBJ(soonest))} 过期</span>` : "") +
              ` <a href="/me">去领取 →</a></div>`;
          }
        }
        const recent = await listDrawRecords(env, 5).catch(() => []);
        const feed = recent.length ? `<div class="card"><b>最近开奖动态</b>${recent.map((r) => `<div class="winner"><a href="/r/${r.id}">${esc(r.topic_title)}</a> <span class="muted">@${esc(r.drawn_by)} 开奖 · ${r.participants_count} 人参与 · ${esc(fmtBJ(r.created_at))}</span></div>`).join("")}</div>` : "";
        return html(homePage(banner + feed));
      }
      if (path === "/list") return html(listPage(await listDraws(env)));
      if (path === "/verify") return html(verifyPage());
      if (path === "/manifest.json") {
        return new Response(JSON.stringify({
          name: "許諾抽奖", short_name: "許諾抽奖", start_url: "/", display: "standalone",
          background_color: "#0a0a0a", theme_color: "#0a0a0a",
          icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" }],
        }), { headers: { "Content-Type": "application/manifest+json" } });
      }
      if (path === "/icon.svg") {
        return new Response(`<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512"><rect width="512" height="512" rx="96" fill="#0a0a0a"/><rect x="20" y="20" width="472" height="472" rx="80" fill="none" stroke="#c9a86a" stroke-width="6"/><text x="256" y="330" font-size="240" text-anchor="middle" fill="#c9a86a" font-family="serif" font-weight="700">許</text></svg>`,
          { headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" } });
      }
      if (path.startsWith("/u/")) {
        const uname = decodeURIComponent(path.slice(3)).slice(0, 60);
        if (!uname) return html(page("不存在", `<div class="card"><p>用户不存在。</p></div>`), 404);
        const followRaw = await env.LOTTERY_KV.get("follow:" + uname.toLowerCase());
        const hostSettings = await getSettings(env, uname);
        return html(userPage(uname, await listDrawRecords(env, 100), followRaw ? JSON.parse(followRaw).length : 0, hostSettings.announcement || ""));
      }
      if (path === "/stats") return html(statsPage(await listDrawRecords(env, 100)));
      if (path === "/notifications") return handleNotifications(env, req);
      if (path === "/api/notify-count") {
        const session = await getSession(env, req);
        if (!session) return json({ ok: true, unread: 0 });
        const raw = await env.LOTTERY_KV.get("notify:" + session.username.toLowerCase());
        const list = raw ? JSON.parse(raw) : [];
        return json({ ok: true, unread: list.filter((n) => !n.read).length });
      }
      if (path.startsWith("/s/")) {
        const sid = path.slice(3).replace(/[^a-zA-Z0-9]/g, "");
        return new Response(null, { status: 302, headers: { Location: "/r/" + sid } });
      }
      if (path === "/api-docs") return html(apiDocsPage());
      if (path.startsWith("/screen/")) {
        const id = path.slice(8).replace(/[^a-zA-Z0-9]/g, "");
        const rawDraw = await env.LOTTERY_KV.get("draw:" + id);
        if (rawDraw) {
          const r = JSON.parse(rawDraw);
          return html(screenPage(r.topic_title, r.winners.map((w) => "@" + w.username), "中奖名单"));
        }
        const rawAuto = await env.LOTTERY_KV.get("auto:" + id);
        if (rawAuto) {
          const a = JSON.parse(rawAuto);
          return html(screenPage(a.topic_title, [`有效参与 ${a.current} 人`, a.threshold ? `满 ${a.threshold} 人开奖` : "", a.draw_at ? fmtBJ(a.draw_at) + " 开奖" : ""].filter(Boolean), "抽奖进行中"));
        }
        return html(page("不存在", `<p class="err">抽奖不存在。</p>`), 404);
      }
      if (path.startsWith("/api/join-status/")) {
        const topicId = parseTopicId(path.slice(17));
        if (!topicId) return json({ ok: false, error: "帖子不存在" }, 404);
        const autoRaw = await env.LOTTERY_KV.get("auto:" + topicId);
        if (!autoRaw) {
          const draw = await findDrawByTopicIndex(env, topicId);
          return json({ ok: true, drawn: !!draw, draw_url: draw ? SITE + "/r/" + draw.id : null });
        }
        const a = JSON.parse(autoRaw);
        let participants = [];
        try {
          const { posts, op } = await fetchTopic(topicId);
          participants = await buildParticipantsAsync(env, posts, op, a.opts);
        } catch {}
        return json({ ok: true, drawn: false, current: participants.length,
          threshold: a.threshold, draw_at: a.draw_at || null, count: a.count,
          participants: participants.map((x) => ({ floor: x.floor, username: x.username, avatar: x.avatar, excerpt: x.excerpt })) });
      }
      if (path === "/join") {
        const sort = ["time", "hot"].includes(url.searchParams.get("sort")) ? url.searchParams.get("sort") : "remain";
        return html(joinPage({ ...(await listPendingAutos(env)), records: await listDrawRecords(env, 100) }, sort));
      }
      if (path.startsWith("/join/")) {
        const topicId = parseTopicId(path.slice(6));
        if (!topicId) return html(page("页面不存在", `<p>页面不存在。</p><p><a href="/join">看可参与的抽奖</a></p>`), 404);
        return joinTopicPage(env, topicId);
      }
      if (path.startsWith("/badge/")) {
        const topicId = parseTopicId(path.slice(7).replace(/\.svg$/, ""));
        if (!topicId) return new Response("not found", { status: 404 });
        return handleBadge(env, topicId);
      }
      if (path === "/panel") {
        const session = await getSession(env, req);
        if (!session) return new Response(null, { status: 302, headers: { Location: "/login" } });
        const all = await listDraws(env, 100);
        const draws = all.filter((r) => r.drawn_by.toLowerCase() === session.username.toLowerCase());
        const won = all.filter((r) => r.winners.some((w) => w.username.toLowerCase() === session.username.toLowerCase()));
        const idx = await autoIndexEnsure(env);
        const autos = [];
        for (const topicId of idx) {
          const v = await env.LOTTERY_KV.get("auto:" + topicId);
          if (!v) continue;
          const a = JSON.parse(v);
          if (a.created_by.toLowerCase() !== session.username.toLowerCase()) continue;
          autos.push({
            topic_id: a.topic_id, topic_title: a.topic_title,
            topic_url: `${FORUM}/t/topic/${a.topic_id}`,
            count: a.count, threshold: a.threshold, current: a.current || 0,
            mode: a.mode || "count", draw_at: a.draw_at || null,
            tiers: a.tiers || null, seed_commitment: a.seed_commitment || null,
            prize_desc: a.prize_desc || "",
            keyword: a.opts?.keyword || "", created_at: a.created_at,
          });
        }
        autos.sort((a, b) => b.created_at.localeCompare(a.created_at));
        const stats = await getUserStats(env, session.username);
        const settings = await getSettings(env, session.username);
        const poolCats = await getPoolCats(env, session.username);
        const poolCount = poolTotal(poolCats);
        const records = await listDrawRecords(env, 100);
        const poolLogRaw = await env.LOTTERY_KV.get("pool_log:" + session.username.toLowerCase());
        const poolLog = poolLogRaw ? JSON.parse(poolLogRaw) : [];
        return html(panelPage(session, { draws, won, autos, stats, settings, poolCount, poolCats: poolCatList(poolCats), poolLog, records }));
      }
      if (path === "/me") {
        const session = await getSession(env, req);
        if (!session) return new Response(null, { status: 302, headers: { Location: "/login" } });
        const all = await listDraws(env, 100);
        const draws = all.filter((r) => r.drawn_by.toLowerCase() === session.username.toLowerCase());
        const won = all.filter((r) => r.winners.some((w) => w.username.toLowerCase() === session.username.toLowerCase()));
        const participated = all.filter((r) => (r.participants || []).some((x) => x.username.toLowerCase() === session.username.toLowerCase()));
        return html(myPage(session, draws, won, participated));
      }
      if (path === "/api/draws") return json({ ok: true, draws: await listDraws(env) });
      if (path === "/api/topic-draw") {
        const topicId = parseTopicId(url.searchParams.get("topic") || "");
        if (!topicId) return json({ ok: false, error: "帖子链接不对" }, 400);
        const existing = await findDrawByTopic(env, topicId);
        if (!existing) return json({ ok: true, drawn: false });
        return json({ ok: true, drawn: true, draw: {
          id: existing.id, url: SITE + "/r/" + existing.id, topic_id: existing.topic_id,
          topic_title: existing.topic_title, topic_url: existing.topic_url, op: existing.op,
          count: existing.count, participants_count: existing.participants_count,
          created_at: existing.created_at,
          winners: existing.winners.map((w) => ({ floor: w.floor, username: w.username })),
        } });
      }
      if (path === "/login") return handleLogin(env, req, url);
      if (path === "/logout") {
        return new Response(null, { status: 302, headers: { Location: "/", "Set-Cookie": cookie("session", "", 0) } });
      }
      if (path === "/oauth/callback") return handleCallback(env, req, url);
      if (path === "/oauth/idtoken" && req.method === "POST") return handleIdToken(env, req);
      if (path === "/api/me") {
        const s = await getSession(env, req);
        return s ? json({ ok: true, username: s.username, name: s.name }) : json({ ok: false }, 401);
      }
      if (path === "/api/save-prizes" && req.method === "POST") return handleSavePrizes(env, req);
      if (path === "/api/claim" && req.method === "POST") return handleClaim(env, req);
      if (path === "/api/void-winner" && req.method === "POST") return handleVoidWinner(env, req);
      if (path === "/api/give-up" && req.method === "POST") return handleGiveUp(env, req);
      if (path === "/api/follow" && req.method === "POST") return handleFollow(env, req);
      if (path === "/api/wall" && req.method === "GET") {
        const tid = url.searchParams.get("topic") || "";
        const raw = await env.LOTTERY_KV.get("wall:" + tid);
        return json({ ok: true, messages: raw ? JSON.parse(raw) : [] });
      }
      if (path === "/api/wall" && req.method === "POST") {
        const session = await getSession(env, req);
        if (!session) return json({ ok: false, error: "请先登录" }, 401);
        const body = await req.json().catch(() => ({}));
        const tid = String(body.topic || "").slice(0, 20);
        const text = String(body.text || "").trim().slice(0, 100);
        if (!tid || !text) return json({ ok: false, error: "留言不能为空" }, 400);
        const raw = await env.LOTTERY_KV.get("wall:" + tid);
        let list = raw ? JSON.parse(raw) : [];
        list = list.filter((m) => m.username !== session.username);
        list.unshift({ username: session.username, text, at: new Date().toISOString() });
        await env.LOTTERY_KV.put("wall:" + tid, JSON.stringify(list.slice(0, 50)));
        return json({ ok: true });
      }
      if (path === "/api/favorite" && req.method === "POST") {
        const session = await getSession(env, req);
        if (!session) return json({ ok: false, error: "请先登录" }, 401);
        const body = await req.json().catch(() => ({}));
        const tid = String(body.topic || "").slice(0, 20);
        if (!tid) return json({ ok: false, error: "缺少帖子" }, 400);
        const settings = await getSettings(env, session.username);
        const favs = new Set(settings.favorites || []);
        const favorited = !favs.has(tid);
        if (favorited) favs.add(tid); else favs.delete(tid);
        settings.favorites = [...favs].slice(0, 100);
        await env.LOTTERY_KV.put("settings:" + session.username.toLowerCase(), JSON.stringify(settings));
        return json({ ok: true, favorited });
      }
      if (path === "/api/market" && req.method === "GET") {
        const raw = await env.LOTTERY_KV.get("market:templates");
        return json({ ok: true, templates: raw ? JSON.parse(raw) : [] });
      }
      if (path === "/api/market" && req.method === "POST") {
        const session = await getSession(env, req);
        if (!session) return json({ ok: false, error: "请先登录" }, 401);
        const body = await req.json().catch(() => ({}));
        const name = String(body.name || "").trim().slice(0, 30);
        if (!name || !body.data || JSON.stringify(body.data).length > 4000) {
          return json({ ok: false, error: "模板名称或内容不对" }, 400);
        }
        const raw = await env.LOTTERY_KV.get("market:templates");
        let list = raw ? JSON.parse(raw) : [];
        list = list.filter((t) => !(t.host === session.username && t.name === name));
        list.unshift({ host: session.username, name, data: body.data, at: new Date().toISOString() });
        await env.LOTTERY_KV.put("market:templates", JSON.stringify(list.slice(0, 50)));
        return json({ ok: true, count: Math.min(list.length, 50) });
      }
      if (path === "/api/prize-history") {
        const q = (url.searchParams.get("q") || "").trim().toLowerCase();
        if (!q) return json({ ok: true, count: 0 });
        const records = await listDrawRecords(env, 100);
        const hits = records.filter((r) => (r.prize_desc || "").toLowerCase().includes(q));
        const avg = hits.length ? Math.round(hits.reduce((n, r) => n + (r.participants_count || 0), 0) / hits.length) : 0;
        return json({ ok: true, count: hits.length, avg_participants: avg });
      }
      if (path === "/api/import-blacklist" && req.method === "POST") {
        const session = await getSession(env, req);
        if (!session) return json({ ok: false, error: "请先登录" }, 401);
        const body = await req.json().catch(() => ({}));
        const host = String(body.host || "").trim();
        const hostSettings = await getSettings(env, host).catch(() => ({}));
        if (!hostSettings.blacklist_public) return json({ ok: false, error: "对方没有公开黑名单" }, 400);
        const mine = await getSettings(env, session.username);
        const merged = [...new Set([...(mine.blacklist || []), ...(hostSettings.blacklist || [])])].slice(0, 200);
        mine.blacklist = merged;
        await env.LOTTERY_KV.put("settings:" + session.username.toLowerCase(), JSON.stringify(mine));
        return json({ ok: true, count: merged.length });
      }
      if (path === "/api/confirm-receipt" && req.method === "POST") return handleConfirmReceipt(env, req);
      if (path === "/api/promote-backup" && req.method === "POST") return handlePromoteBackup(env, req);
      if (path === "/api/message" && req.method === "POST") return handleMessage(env, req);
      if (path === "/api/tg-test" && req.method === "POST") return handleTgTest(env, req);
      if (path === "/api/cf-test" && req.method === "POST") return handleCfTest(env, req);
      if (path === "/api/settings") return handleSettings(env, req);
      if (path === "/api/pool") return handlePool(env, req);
      if (path === "/api/my-status" && req.method === "POST") return handleMyStatus(env, req);
      if (path === "/api/preview" && req.method === "POST") return handlePreview(env, req);
      if (path === "/api/draw" && req.method === "POST") return handleDraw(env, req);
      if (path === "/api/auto-draw" && req.method === "POST") return handleAutoDrawCreate(env, req);
      if (path === "/api/auto-draw/cancel" && req.method === "POST") return handleAutoDrawCancel(env, req);
      if (path === "/api/auto-draw/update" && req.method === "POST") return handleAutoDrawUpdate(env, req);
      if (path === "/api/my-auto") {
        const s = await getSession(env, req);
        if (!s) return json({ ok: false }, 401);
        const idx = await autoIndexEnsure(env);
        const autos = [];
        for (const topicId of idx) {
          const v = await env.LOTTERY_KV.get("auto:" + topicId);
          if (!v) continue;
          const a = JSON.parse(v);
          if (a.created_by.toLowerCase() === s.username.toLowerCase()) {
            let prizes = [];
            if (a.prizes_enc) {
              try { prizes = JSON.parse(await decryptText(env.SESSION_SECRET, a.prizes_enc)); } catch {}
            }
            autos.push({
              topic_id: a.topic_id, topic_title: a.topic_title,
              topic_url: `${FORUM}/t/topic/${a.topic_id}`,
              count: a.count, threshold: a.threshold, current: a.current || 0,
              mode: a.mode || "count", draw_at: a.draw_at || null,
              tiers: a.tiers || null,
              claim_days: a.claim_days || 0,
              unclaimed_limit: a.unclaimed_limit || 0,
              seed_commitment: a.seed_commitment || null,
              prize_desc: a.prize_desc || "",
              backup_count: a.backup_count || 0, backup_mode: a.backup_mode || "auto",
              keyword: a.opts?.keyword || "", exclude: (a.opts?.exclude || []).join(" "),
              excludeOp: a.opts?.excludeOp !== false, prizes,
              created_at: a.created_at,
            });
          }
        }
        autos.sort((a, b) => b.created_at.localeCompare(a.created_at));
        return json({ ok: true, autos });
      }
      if (path === "/api/last-config") {
        const s = await getSession(env, req);
        if (!s) return json({ ok: false, error: "请先登录" }, 401);
        const records = await listDrawRecords(env, 100);
        const mine = records.find((r) => r.drawn_by.toLowerCase() === s.username.toLowerCase());
        if (!mine) return json({ ok: false, error: "还没有开过抽奖，没有可复刻的设置" }, 404);
        return json({ ok: true, config: {
          count: mine.count, tiers: mine.tiers || null,
          keyword: mine.opts?.keyword || "", exclude: (mine.opts?.exclude || []).join(" "),
          excludeOp: mine.opts?.excludeOp !== false, weighted: !!mine.opts?.weighted,
          tail_digit: mine.opts?.tailDigit ?? null,
          prize_desc: mine.prize_desc || "", claim_days: mine.claim_days || 0,
          unclaimed_limit: mine.unclaimed_limit || 0,
          backup_count: (mine.backups || []).length, backup_mode: mine.backup_mode || "auto",
          use_pool: !!mine.from_pool, pool_category: mine.pool_category || "",
          title: mine.topic_title,
        }});
      }
      if (path === "/api/my-draws") {
        const s = await getSession(env, req);
        if (!s) return json({ ok: false }, 401);
        const draws = [];
        for (const id of await getDrawIds(env)) {
          const v = await env.LOTTERY_KV.get("draw:" + id);
          if (!v) continue;
          const r = JSON.parse(v);
          if (r.drawn_by.toLowerCase() === s.username.toLowerCase()) {
            draws.push({ id: r.id, topic_title: r.topic_title, count: r.count, participants_count: r.participants_count, created_at: r.created_at });
          }
        }
        draws.sort((a, b) => b.created_at.localeCompare(a.created_at));
        return json({ ok: true, draws: draws.slice(0, 20) });
      }
      if (path.startsWith("/r/")) {
        const id = path.slice(3).replace(/[^a-zA-Z0-9]/g, "");
        const v = await env.LOTTERY_KV.get("draw:" + id);
        if (!v) return html(page("结果不存在", `<p class="err">这个开奖结果不存在。</p><p><a href="/">返回首页</a></p>`), 404);
        const record = JSON.parse(v);
        const session = await getSession(env, req);
        const canReply = !!session && session.username.toLowerCase() === record.drawn_by.toLowerCase();
        let prizes = {};
        if (record.prizes_enc && (canReply || session)) {
          try { prizes = JSON.parse(await decryptText(env.SESSION_SECRET, record.prizes_enc)); } catch {}
        }
        let viewer = null;
        if (session) {
          const winner = record.winners.find((w) => w.username.toLowerCase() === session.username.toLowerCase());
          if (winner) {
            const claimed = !!record.claimed?.[winner.username];
            viewer = { isWinner: true, floor: winner.floor, tier: winner.tier || null, prize: claimed ? (prizes[winner.username] || "") : "" };
          }
        }
        return html(resultPage(record, canReply, canReply ? prizes : {}, viewer));
      }
      return html(page("页面不存在", `<p>页面不存在。</p><p><a href="/">返回首页</a></p>`), 404);
    } catch (e) {
      return html(page("出错了", `<p class="err">${esc(e.message)}</p><p><a href="/">返回首页</a></p>`), 500);
    }
  },
};
