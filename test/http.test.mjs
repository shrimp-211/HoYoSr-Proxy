// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import http from 'node:http';
import { text } from 'node:stream/consumers';
import { gzipSync } from 'node:zlib';
import { listen, proxy, request, connect } from './helpers.mjs';

async function upstream(t, handler, rule, config) {
  const port = await listen(t, http.createServer(handler));
  const target = 'http://127.0.0.1:' + port;
  const server = await proxy(t, target, rule, config);
  return { server, target };
}

test('POST preserves escaped request target and body, filters hop-by-hop and credentials', async t => {
  const { server, target } = await upstream(t, async (req, res) => {
    res.setHeader('Set-Cookie', 'a=b');
    res.setHeader('Connection', 'X-Internal');
    res.setHeader('X-Internal', 'secret');
    res.end(JSON.stringify({ url: req.url, method: req.method, headers: req.headers, body: await text(req) }));
  });
  const path = '/a%2Fb/../c?key=1&key=%2B';
  const res = await request(server, 'http://API.Game.Test.' + path, {
    method: 'POST', body: 'hello 中文', headers: {
      Host: 'unrelated.test', Cookie: 'a=b', Authorization: 'secret', 'Proxy-Authorization': 'hidden',
      'Proxy-Connection': 'keep-alive', Connection: 'x-hop', 'X-Hop': 'secret', 'X-Other': 'ok',
    },
  });
  assert.equal(res.status, 200);
  const payload = JSON.parse(res.body);
  assert.equal(payload.method, 'POST');
  assert.equal(payload.url, path);
  assert.equal(payload.body, 'hello 中文');
  assert.equal(payload.headers.host, new URL(target).host);
  assert.equal(payload.headers['x-other'], 'ok');
  for (const h of ['cookie', 'authorization', 'proxy-authorization', 'proxy-connection', 'x-hop']) {
    assert.equal(payload.headers[h], undefined, h);
  }
  assert.equal(res.headers['set-cookie'], undefined);
  assert.equal(res.headers['x-internal'], undefined);
});

test('JSON links, byte count, validators and redirect Location are handled without following redirects', async t => {
  const { server, target } = await upstream(t, (req, res) => {
    res.writeHead(302, {
      'Content-Type': 'application/problem+json; charset=utf-8', 'ETag': '"old"',
      Location: 'https://WEB.game.test:444/path#fragment',
    });
    res.end('{"中文":"http://web.game.test?q=1","encoding":"' + req.headers['accept-encoding'] + '"}');
  }, { rewriteHosts: ['web.game.test'] });
  const res = await request(server, 'http://game.test/');
  assert.equal(res.status, 302);
  assert.equal(res.headers.location, target + '/path#fragment');
  assert.equal(res.headers.etag, undefined);
  assert.equal(Number(res.headers['content-length']), res.body.length);
  assert.deepEqual(JSON.parse(res.body), { 中文: target + '?q=1', encoding: 'identity' });
});

test('oversized fixed or chunked bodies pass without losing a byte', async t => {
  const payload = Buffer.from('https://web.game.test/内容\n'.repeat(20000));
  const { server } = await upstream(t, (req, res) => {
    res.setHeader('Content-Type', 'text/plain');
    if (req.url === '/fixed') res.setHeader('Content-Length', payload.length);
    res.write(payload.subarray(0, 29));
    res.write(payload.subarray(29, 8096));
    res.end(payload.subarray(8096));
  }, { rewriteHosts: ['web.game.test'] }, { maxRewriteBytes: 100 });
  for (const path of ['/fixed', '/chunked']) {
    const res = await request(server, 'http://game.test' + path);
    assert.deepEqual(res.body, payload);
  }
});

test('binary, gzip, ranges, no-transform and HEAD are never rewritten', async t => {
  const raw = Buffer.from('https://web.game.test/path');
  const gzip = gzipSync(raw);
  const { server } = await upstream(t, (req, res) => {
    res.setHeader('Content-Type', req.url === '/binary' ? 'application/octet-stream' : 'text/html');
    if (req.url === '/gzip') res.setHeader('Content-Encoding', 'gzip');
    if (req.url === '/range') res.statusCode = 206;
    if (req.url === '/fixed') res.setHeader('Cache-Control', 'private, no-transform');
    if (req.method === 'HEAD') res.setHeader('Content-Length', raw.length);
    res.end(req.url === '/gzip' ? gzip : raw);
  }, { rewriteHosts: ['web.game.test'] });
  for (const path of ['/binary', '/gzip', '/range', '/fixed', '/req']) {
    const headers = path === '/req' ? { 'Cache-Control': 'no-transform' } : {};
    const res = await request(server, 'http://game.test' + path, { headers });
    assert.deepEqual(res.body, path === '/gzip' ? gzip : raw);
  }
  const head = await request(server, 'http://game.test/', { method: 'HEAD' });
  assert.equal(head.body.length, 0);
  assert.equal(Number(head.headers['content-length']), raw.length);
});

test('a keep-alive connection is routed on each request; credentials require opt-in', async t => {
  const { server } = await upstream(t, (req, res) => {
    res.setHeader('Set-Cookie', 'example=test');
    res.end(req.headers.cookie + ' ' + req.headers.authorization);
  }, { forwardCredentials: true }, { unmatched: 'deny' });
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());
  const req = await request(server, 'http://game.test/', {
    agent, headers: { Cookie: 'example=test', Authorization: 'demo' },
  });
  assert.equal(req.body.toString(), 'example=test demo');
  assert.deepEqual(req.headers['set-cookie'], ['example=test']);
  assert.equal((await request(server, 'http://evilgame.test/', { agent })).status, 403);
});

test('reject origin-form, non-HTTP schemes, blocked destinations and invalid CONNECT', async t => {
  const server = await proxy(t);
  for (const path of ['/', 'https://game.test/', 'http://user@example.org/']) {
    assert.equal((await request(server, path)).status, 400);
  }
  for (const path of ['http://127.0.0.1/', 'http://[::1]/', 'http://example.org:25/']) {
    assert.equal((await request(server, path)).status, 403);
  }
  assert.equal((await connect(t, server, '127.0.0.1:443')).status, 403);
  assert.equal((await connect(t, server, 'example.org:25')).status, 403);
  assert.equal((await connect(t, server, 'example.org')).status, 400);
});

test('CONNECT to a plaintext rule fails closed without a domain certificate', async t => {
  const server = await proxy(t, 'http://127.0.0.1:21000');
  assert.equal((await connect(t, server, 'game.test:443')).status, 502);
});

test('return 504 while an upstream never sends headers', async t => {
  const { server } = await upstream(t, () => {}, {}, { timeoutMs: 1000 });
  assert.equal((await request(server, 'http://game.test/')).status, 504);
});

test('HTTP upstream failure returns 502, does not leak a stack or destination', async t => {
  const backend = http.createServer();
  const port = await listen(t, backend);
  await new Promise(resolve => backend.close(resolve));
  const server = await proxy(t, 'http://127.0.0.1:' + port);
  const res = await request(server, 'http://game.test/');
  assert.equal(res.status, 502);
  assert.equal(res.body.length, 0);
});
