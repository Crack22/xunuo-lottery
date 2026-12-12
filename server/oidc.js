// OIDC discovery and JWKS cache, shared by login and token verification.
const cache = new Map();
const pending = new Map();
async function cached(key, ttl, load) {
  const prior = cache.get(key);
  if (prior && Date.now() - prior.at < ttl) return prior.value;
  if (pending.has(key)) return pending.get(key);
  const task = (async () => {
    try {
      const value = await load();
      cache.set(key, { at: Date.now(), value });
      return value;
    } catch (error) {
      if (prior) return prior.value;
      throw error;
    } finally { pending.delete(key); }
  })();
  pending.set(key, task);
  return task;
}
export function getOidc(issuer) {
  return cached(`oidc:${issuer}`, 30 * 60000, async () => {
    for (const base of [issuer, `${issuer}/oauth2`]) {
      try {
        const response = await fetch(`${base}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(5000) });
        if (!response.ok) continue;
        const doc = await response.json();
        if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) continue;
        for (const field of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
          const url = new URL(doc[field]);
          if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) throw new Error('OIDC 端点无效');
        }
        return doc;
      } catch {}
    }
    // Preserve deployments without discovery support.
    return { issuer, authorization_endpoint: `${issuer}/oauth/authorize`, token_endpoint: `${issuer}/oauth/token`, jwks_uri: `${issuer}/certs` };
  });
}
export async function getJwks(issuer, refresh = false) {
  const { jwks_uri } = await getOidc(issuer);
  const key = `jwks:${jwks_uri}`;
  return cached(key, refresh ? 0 : 10 * 60000, async () => {
    const response = await fetch(jwks_uri, { signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error(`授权站公钥获取失败（${response.status}）`);
    const data = await response.json();
    if (!Array.isArray(data.keys)) throw new Error('授权站公钥格式无效');
    return data;
  });
}
