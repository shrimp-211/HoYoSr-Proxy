// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test, { before, after } from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { once } from 'node:events';
import { text } from 'node:stream/consumers';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { listen, proxy, request, connect } from './helpers.mjs';

let dir, certFile, keyFile, cert, key;
before(() => {
  dir = mkdtempSync(join(tmpdir(), 'hoyosr-test-'));
  certFile = join(dir, 'demo.pem');
  keyFile = join(dir, 'demo.key');
  execFileSync('openssl', [
    'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes', '-days', '1', '-subj', '/CN=game.test',
    '-addext', 'subjectAltName=DNS:game.test,DNS:api.game.test,IP:127.0.0.1',
    '-keyout', keyFile, '-out', certFile,
  ], { stdio: 'pipe' });
  cert = readFileSync(certFile);
  key = readFileSync(keyFile);
});
after(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

async function overTLS(t, server, host = 'game.test', sni = 'game.test') {
  const { status, socket } = await connect(t, server, 'game.test:443');
  assert.equal(status, 200);
  const stream = tls.connect({ socket, servername: sni, ca: cert, ALPNProtocols: ['http/1.1'] });
  stream.on('error', () => {});
  t.after(() => stream.destroy());
  await once(stream, 'secureConnect');
  assert.equal(stream.authorized, true);
  stream.write('GET /abc?a=1 HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n\r\n');
  return text(stream);
}

test('CONNECT preserves bytes pipelined after the headers; shutdown frees tunnels', async t => {
  const port = await listen(t, net.createServer(s => s.pipe(s)));
  const server = await proxy(t, 'https://127.0.0.1:' + port);
  const { status, socket } = await connect(t, server, 'game.test:443', 'first-packet');
  assert.equal(status, 200);
  const data = once(socket, 'data');
  socket.resume();
  assert.equal((await data)[0].toString(), 'first-packet');
  const closed = once(socket, 'close');
  await server.close(10);
  await closed;
});

test('failed CONNECT returns 502 before any success response', async t => {
  const backend = net.createServer();
  const port = await listen(t, backend);
  await new Promise(resolve => backend.close(resolve));
  const server = await proxy(t, 'https://127.0.0.1:' + port);
  assert.equal((await connect(t, server, 'game.test:443')).status, 502);
});

test('unmodified TLS tunnel preserves SNI and encrypted response bytes', async t => {
  const backend = https.createServer({ key, cert }, (req, res) => {
    res.end(req.socket.servername + ' ' + req.headers.host + ' https://web.game.test/path');
  });
  const port = await listen(t, backend);
  const server = await proxy(t, 'https://127.0.0.1:' + port, { rewriteHosts: ['web.game.test'] });
  const response = await overTLS(t, server);
  assert.match(response, /^HTTP\/1.1 200/);
  assert.ok(response.endsWith('game.test game.test https://web.game.test/path'));
});

test('explicit domain certificate permits TLS to HTTP and scoped rewriting', async t => {
  const port = await listen(t, http.createServer((req, res) => {
    res.setHeader('Content-Type', 'text/plain');
    res.end(req.url + ' https://web.game.test/path');
  }));
  const origin = 'http://127.0.0.1:' + port;
  const server = await proxy(t, origin, { tls: { certFile, keyFile }, rewriteHosts: ['web.game.test'] });
  const response = await overTLS(t, server);
  assert.match(response, /^HTTP\/1.1 200/);
  assert.ok(response.endsWith('/abc?a=1 ' + origin + '/path'));
  assert.match(await overTLS(t, server, 'api.game.test'), /^HTTP\/1.1 400/);
  assert.equal((await connect(t, server, 'other.game.test:443')).status, 403);
});

test('mismatched SNI cannot reach a different virtual host', async t => {
  let received = 0;
  const port = await listen(t, http.createServer((_req, res) => { received++; res.end(); }));
  const server = await proxy(t, 'http://127.0.0.1:' + port, { tls: { certFile, keyFile } });
  const result = await overTLS(t, server, 'game.test', 'api.game.test').catch(() => '');
  assert.equal(result, '');
  assert.equal(received, 0);
});

test('verify HTTPS backend by default and accept a per-rule private CA', async t => {
  const port = await listen(t, https.createServer({ key, cert }, (req, res) => res.end('trusted')));
  const target = 'https://127.0.0.1:' + port;
  const strict = await proxy(t, target);
  assert.equal((await request(strict, 'http://game.test/')).status, 502);
  const custom = await proxy(t, target, { caFile: certFile, tls: { certFile, keyFile } });
  assert.equal((await request(custom, 'http://game.test/')).body.toString(), 'trusted');
  assert.ok((await overTLS(t, custom)).endsWith('trusted'));
});

test('switching profiles terminates an existing TLS session using a supplied certificate', async t => {
  const one = await listen(t, http.createServer((_req, res) => res.end('one')));
  const two = await listen(t, http.createServer((_req, res) => res.end('two')));
  const server = await proxy(t, '@server', { tls: { certFile, keyFile } }, {
    panel: {}, servers: [
      { id: 'one', target: 'http://127.0.0.1:' + one },
      { id: 'two', target: 'http://127.0.0.1:' + two },
    ],
  });
  const { socket } = await connect(t, server, 'game.test:443');
  const client = tls.connect({ socket, servername: 'game.test', ca: cert });
  client.on('error', () => {});
  await once(client, 'secureConnect');
  client.write('GET / HTTP/1.1\r\nHost: game.test\r\n\r\n');
  assert.match((await once(client, 'data'))[0].toString(), /one$/);
  const closed = new Promise(resolve => client.once('close', resolve));
  const res = await request(server, '/api/select/two', { method: 'POST', headers: { 'X-HoYoSr': 'panel' } });
  assert.equal(res.status, 200);
  await closed;
  assert.ok((await overTLS(t, server)).endsWith('two'));
});
