import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { checkServerIdentity } from "node:tls";

// Fail closed for special-use ranges, including transition mechanisms that can
// route an apparently public IPv6 destination to a private IPv4 endpoint.
const blockedV4 = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const ipv4Number = (address) => address.split(".").reduce((n, part) => (n << 8n) | BigInt(part), 0n);
const inPrefix = (value, base, bits, width) => value >> BigInt(width - bits) === base >> BigInt(width - bits);
function ipv6Number(address) {
  const [left, right] = address.split("::");
  const start = left ? left.split(":") : [];
  const end = right ? right.split(":") : [];
  const words = right === undefined ? start : [...start, ...Array(8 - start.length - end.length).fill("0"), ...end];
  return words.reduce((n, part) => (n << 16n) | BigInt("0x" + part), 0n);
}
export function isPublicAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    const value = ipv4Number(address);
    return !blockedV4.some(([base, bits]) => inPrefix(value, ipv4Number(base), bits, 32));
  }
  if (family !== 6 || address.includes("%") || address.includes(".")) return false;
  const value = ipv6Number(address);
  // Only currently allocated global unicast space; no ULA, link-local,
  // loopback, unspecified, multicast, mapped IPv4 or NAT64 prefixes.
  if (!inPrefix(value, ipv6Number("2000::"), 3, 128)) return false;
  return ![["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]]
    .some(([base, bits]) => inPrefix(value, ipv6Number(base), bits, 128));
}

export async function validateWebhookUrl(value, { lookup = dnsLookup, timeoutMs = 5000 } = {}) {
  let url;
  try {
    if (typeof value !== "string" || value.length > 2048) throw new Error();
    url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || !url.hostname) throw new Error();
  } catch { throw new Error("Webhook 必须是无凭据的有效 HTTPS 地址"); }
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  let addresses;
  const literalFamily = isIP(hostname);
  if (literalFamily) addresses = [{ address: hostname, family: literalFamily }];
  else {
    let timer;
    try {
      addresses = await Promise.race([
        lookup(hostname, { all: true, verbatim: true }),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("Webhook DNS 查询超时")), timeoutMs); }),
      ]);
    } catch { throw new Error("Webhook DNS 查询失败或超时"); }
    finally { clearTimeout(timer); }
  }
  // Reject mixed public/private answers rather than selecting the public answer.
  if (!Array.isArray(addresses) || !addresses.length || addresses.length > 64 ||
      addresses.some((entry) => !entry || isIP(entry.address) !== entry.family || !isPublicAddress(entry.address))) {
    throw new Error("Webhook 只能使用公网 IP，禁止本机、私网及特殊用途地址");
  }
  return { url, hostname, address: addresses[0].address, family: addresses[0].family };
}

export async function sendWebhook(value, payload, { lookup = dnsLookup, request = httpsRequest, timeoutMs = 5000 } = {}) {
  const target = await validateWebhookUrl(value, { lookup, timeoutMs });
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    let req;
    const timer = setTimeout(() => req?.destroy(new Error("Webhook 请求超时")), timeoutMs);
    const fail = (error) => { clearTimeout(timer); reject(error); };
    try {
      // Connect to the checked address directly: no second DNS lookup and no
      // pooled socket. Preserve the original hostname for Host, SNI and TLS
      // certificate verification; redirects are never followed.
      req = request({
        protocol: "https:", hostname: target.address, family: target.family,
        port: target.url.port || 443, method: "POST",
        path: target.url.pathname + target.url.search,
        servername: isIP(target.hostname) ? undefined : target.hostname,
        rejectUnauthorized: true, agent: false,
        checkServerIdentity: (_, cert) => checkServerIdentity(target.hostname, cert),
        headers: { Host: target.url.host, "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
      }, (res) => {
        const status = res.statusCode || 0;
        // No response body is needed; cap resource use even if a peer streams forever.
        res.destroy();
        clearTimeout(timer);
        if (status >= 300 && status < 400) reject(new Error("Webhook 禁止重定向"));
        else if (status < 200 || status >= 300) reject(new Error("Webhook 返回非成功状态"));
        else resolve();
      });
      req.on("error", fail);
      req.end(body);
    } catch (error) { fail(error); }
  });
}
