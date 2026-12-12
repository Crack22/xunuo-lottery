import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFile } from 'node:fs/promises';
import { isPublicAddress, validateWebhookUrl, sendWebhook } from './webhook.js';

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
function transport(status = 204) {
  const requests = [];
  function request(options, callback) {
    const req = new EventEmitter();
    const record = { options, body: null, destroyed: false };
    requests.push(record);
    req.destroy = (error) => { record.destroyed = true; if (error) req.emit('error', error); };
    req.end = (body) => {
      record.body = body;
      queueMicrotask(() => callback({ statusCode: status, headers: { location: 'https://127.0.0.1/admin' }, destroy() { record.responseDestroyed = true; } }));
    };
    return req;
  }
  return { request, requests };
}

test('public address policy excludes IPv4 private, loopback, link-local, metadata and special ranges', () => {
  for (const address of ['0.0.0.0', '0.255.0.1', '10.0.0.1', '100.64.0.1', '100.127.255.255', '127.0.0.1',
    '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.0.0.9', '192.0.2.1', '192.88.99.1',
    '192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255',
    '', 'not-an-ip', '127.1', '999.1.1.1']) assert.equal(isPublicAddress(address), false, address);
  for (const address of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '100.63.255.255', '100.128.0.1', '172.15.0.1', '172.32.0.1'])
    assert.equal(isPublicAddress(address), true, address);
});

test('IPv6 rejects mapped/compatible IPv4, local, multicast, documentation and transition addresses', () => {
  for (const address of ['::', '::1', '::127.0.0.1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:8.8.8.8',
    '64:ff9b::a00:1', '64:ff9b:1::a00:1', '100::1', 'fc00::1', 'fdff::1', 'fe80::1', 'fe80::1%lo0',
    'ff02::1', '2001::1', '2001:2::1', '2001:20::1', '2001:db8::1', '2002:7f00:1::1', '3fff::1', '3fff:fff::1'])
    assert.equal(isPublicAddress(address), false, address);
  for (const address of ['2606:4700:4700::1111', '2001:4860:4860::8888', '2a00:1450:4001::1'])
    assert.equal(isPublicAddress(address), true, address);
});

test('URL parsing rejects non-HTTPS, credentials, invalid URLs and alternate private-IP representations', async () => {
  for (const url of ['http://example.com', 'file:///etc/passwd', 'https://user:pass@example.com/', 'not a url',
    'https://127.1/', 'https://2130706433/', 'https://0x7f000001/', 'https://0177.0.0.1/',
    'https://[::1]/', 'https://[::ffff:127.0.0.1]/', 'https://[fe80::1%25lo0]/']) {
    await assert.rejects(validateWebhookUrl(url, { lookup: publicLookup }), undefined, url);
  }
  const literal = await validateWebhookUrl('https://[2606:4700:4700::1111]:8443/hook');
  assert.equal(literal.family, 6);
  assert.equal(literal.address, '2606:4700:4700::1111');
});

test('DNS validation checks every answer and fails closed on errors, empty and malformed answers', async () => {
  const answers = [[], [{ address: '10.0.0.1', family: 4 }],
    [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }],
    [{ address: '2606:4700:4700::1111', family: 6 }, { address: '::ffff:a00:1', family: 6 }],
    [{ address: '93.184.216.34', family: 6 }], [{}], null];
  for (const answer of answers) await assert.rejects(validateWebhookUrl('https://example.com/hook', { lookup: async () => answer }));
  await assert.rejects(validateWebhookUrl('https://example.com', { lookup: async () => { throw new Error('NXDOMAIN'); } }), /DNS/);
  await assert.rejects(validateWebhookUrl('https://example.com', { lookup: () => new Promise(() => {}), timeoutMs: 5 }), /DNS/);
});

test('validated IP is pinned while original hostname, TLS identity, path and custom port are retained', async () => {
  let lookups = 0;
  const lookup = async (name, options) => {
    lookups++;
    assert.equal(name, 'hooks.example.com');
    assert.deepEqual(options, { all: true, verbatim: true });
    return lookups === 1 ? [{ address: '93.184.216.34', family: 4 }] : [{ address: '127.0.0.1', family: 4 }];
  };
  const mock = transport();
  await sendWebhook('https://hooks.example.com:8443/hook?token=secret#fragment', { event: 'draw', text: '雪' }, { lookup, request: mock.request });
  assert.equal(lookups, 1, 'connection must not resolve DNS again');
  const { options, body, responseDestroyed } = mock.requests[0];
  assert.equal(options.hostname, '93.184.216.34');
  assert.equal(options.servername, 'hooks.example.com');
  assert.equal(options.headers.Host, 'hooks.example.com:8443');
  assert.equal(options.port, '8443');
  assert.equal(options.path, '/hook?token=secret');
  assert.equal(options.rejectUnauthorized, true);
  assert.equal(options.agent, false);
  assert.equal(options.method, 'POST');
  assert.equal(options.headers['Content-Length'], Buffer.byteLength(body));
  assert.deepEqual(JSON.parse(body), { event: 'draw', text: '雪' });
  assert.equal(responseDestroyed, true);
  assert.equal(options.checkServerIdentity('93.184.216.34', { subjectaltname: 'DNS:hooks.example.com' }), undefined);
  assert.ok(options.checkServerIdentity('hooks.example.com', { subjectaltname: 'DNS:attacker.example' }) instanceof Error);
  await assert.rejects(sendWebhook('https://hooks.example.com', {}, { lookup, request: mock.request }), /公网/);
  assert.equal(mock.requests.length, 1, 'rebound private IP must be rejected before any request');
});

test('redirects and unsuccessful responses are rejected without a follow-up request', async () => {
  for (const status of [301, 302, 303, 307, 308, 400, 500]) {
    const mock = transport(status);
    await assert.rejects(sendWebhook('https://example.com', {}, { lookup: publicLookup, request: mock.request }), status < 400 ? /重定向/ : /非成功/);
    assert.equal(mock.requests.length, 1);
    assert.equal(mock.requests[0].responseDestroyed, true);
  }
});

test('transport failures and stalled responses reject and clean up the request', async () => {
  let destroyed = false;
  const stalled = () => {
    const req = new EventEmitter();
    req.end = () => {};
    req.destroy = (error) => { destroyed = true; req.emit('error', error); };
    return req;
  };
  await assert.rejects(sendWebhook('https://example.com', {}, { lookup: publicLookup, request: stalled, timeoutMs: 5 }), /超时/);
  assert.equal(destroyed, true);
  await assert.rejects(sendWebhook('https://example.com', {}, { lookup: publicLookup, request() { throw new Error('transport failure'); } }), /transport failure/);
});

test('production saves and sends Webhooks through validation helper', async () => {
  const source = await readFile(new URL('./server.js', import.meta.url), 'utf8');
  assert.match(source, /if \(hook\) await validateWebhookUrl\(hook\);/);
  assert.match(source, /sendWebhook\(s\.webhook, \{ event, text, site: SITE \}\)/);
  assert.doesNotMatch(source, /fetch\(s\.webhook/);
});
