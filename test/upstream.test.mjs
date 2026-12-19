// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { connect, request, listen, proxy } from './helpers.mjs';

const authEnv = 'HOYOSR_TEST_OUTBOUND';
process.env[authEnv] = 'tester:samplepassword';
const path = 'http://game.test/one?q=2';
function bridge(socket, port, head, ready) {
  const dest = net.connect(port, '127.0.0.1');
  dest.on('error', () => socket.destroy());
  socket.once('close', () => dest.destroy());
  dest.once('connect', () => {
    socket.write(ready);
    if (head?.length) dest.write(head);
    socket.pipe(dest).pipe(socket);
  });
}

function forwarder(server, target, seen) {
  server.on('connect', (req, socket, head) => {
    seen.push({ url: req.url, auth: req.headers['proxy-authorization'] });
    bridge(socket, target, head, 'HTTP/1.1 200 Connection Established\r\n\r\n');
  });
  return server;
}

test('authenticated HTTP CONNECT forwards HTTP without leaking credentials to the destination', async t => {
  const target = await listen(t, http.createServer((req,res) => {
    res.end(req.url + ' ' + (req.headers['proxy-authorization'] || 'clean'));
  }));
  const seen = [];
  const port = await listen(t, forwarder(http.createServer(), target, seen));
  const server = await proxy(t, 'http://example.test:8888', {}, {
    upstream: { url: 'http://127.0.0.1:' + port, authEnv },
  });
  const res = await request(server, path, { headers: { 'Proxy-Authorization': 'Basic unrelated' } });
  assert.equal(res.status, 200);
  assert.equal(res.body.toString(), '/one?q=2 clean');
  assert.deepEqual(seen, [{ url: 'example.test:8888', auth: 'Basic ' + Buffer.from(process.env[authEnv]).toString('base64') }]);
});

test('HTTPS proxy and HTTPS origin validate independent TLS sessions', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'upstream-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const caFile = join(dir, 'test.pem'), keyFile = join(dir, 'test.key');
  execFileSync('openssl', ['req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
    '-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
    '-keyout',keyFile,'-out',caFile], { stdio: 'pipe' });
  const credentials = { key: readFileSync(keyFile), cert: readFileSync(caFile) };
  const target = await listen(t, https.createServer(credentials, (_req,res) => res.end('protected')));
  const seen = [];
  const port = await listen(t, forwarder(https.createServer(credentials), target, seen));
  const url = 'https://127.0.0.1:' + port;
  const origin = 'https://127.0.0.1:' + target;
  const strict = await proxy(t, origin, { caFile }, { upstream: { url } });
  assert.equal((await request(strict, path)).status, 502);
  assert.equal(seen.length, 0);
  const server = await proxy(t, origin, { caFile }, { upstream: { url, caFile } });
  const res = await request(server, path);
  assert.equal(res.status, 200);
  assert.equal(res.body.toString(), 'protected');
  assert.equal(seen[0].url, '127.0.0.1:' + target);
});

test('chained tunnels preserve early data; unmatched clients still obey policy', async t => {
  const target = await listen(t, net.createServer(s => s.pipe(s)));
  const seen = [];
  const port = await listen(t, forwarder(http.createServer(), target, seen));
  const server = await proxy(t, 'https://example.test', {}, {
    upstream: { url: 'http://127.0.0.1:' + port },
  });
  assert.equal((await connect(t, server, '127.0.0.1:443')).status, 403);
  assert.equal((await connect(t, server, 'example.test:25')).status, 403);
  for (const name of ['game.test:443', '1.1.1.1:443']) {
    const { socket, status } = await connect(t, server, name, 'early');
    assert.equal(status, 200);
    const data = once(socket, 'data');
    socket.resume();
    assert.equal((await data)[0].toString(), 'early');
    socket.destroy();
  }
  assert.deepEqual(seen.map(r => r.url), ['example.test:443','1.1.1.1:443']);
});

test('SOCKS5 optional authentication, split replies and upstream-side target name', async t => {
  const backend = await listen(t, http.createServer((_req,res) => res.end('proxied')));
  const seen = [];
  const port = await listen(t, net.createServer(socket => {
    let step = 0;
    function receive(buf) {
      if (step === 0) {
        seen.push([...buf]);
        step = buf[2] === 2 ? 1 : 2;
        socket.write(Buffer.from([5]));
        setImmediate(() => socket.write(Buffer.from([buf[2]])));
      } else if (step === 1) {
        seen.push(buf.subarray(2, 2 + buf[1]).toString() + ':' + buf.subarray(3 + buf[1]).toString());
        step++;
        socket.write(Buffer.from([1,0]));
      } else {
        seen.push(buf.subarray(5, 5 + buf[4]).toString() + ':' + buf.readUInt16BE(buf.length - 2));
        socket.off('data', receive);
        bridge(socket, backend, null, Buffer.from([5,0,0,1,127,0,0,1,0,80]));
      }
    }
    socket.on('data', receive);
  }));
  for (const auth of [undefined, authEnv]) {
    const server = await proxy(t, 'http://upstream.test:5010', {}, {
      upstream: { url: 'socks5://127.0.0.1:' + port, authEnv: auth },
    });
    assert.equal((await request(server, path)).body.toString(), 'proxied');
  }
  assert.deepEqual(seen, [[5,1,0], 'upstream.test:5010', [5,1,2], process.env[authEnv], 'upstream.test:5010']);
});

test('upstream rejection or timeout never falls back to a direct connection', async t => {
  let reached = 0;
  const target = await listen(t, http.createServer((req,res) => { reached++; res.end(); }));
  const failed = http.createServer();
  failed.on('connect', (_req,s) => s.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n'));
  const denied = await listen(t, failed);
  const silent = await listen(t, net.createServer());
  for (const [port, status] of [[denied,502], [silent,504]]) {
    const server = await proxy(t, 'http://127.0.0.1:' + target, {}, {
      upstream: { url: 'http://127.0.0.1:' + port }, timeoutMs: 1000,
    });
    assert.equal((await request(server, path)).status, status);
  }
  assert.equal(reached, 0);
  const scoped = await proxy(t, 'http://127.0.0.1:' + target, {}, {
    upstream: { url: 'http://127.0.0.1:' + denied, scope: 'unmatched' },
  });
  assert.equal((await request(scoped, path)).status, 200);
  assert.equal(reached, 1);
});

test('switching profiles changes the upstream even when the target URL stays the same', async t => {
  const seen = [];
  const target = await listen(t, http.createServer((_req,res) => res.end('direct')));
  const other = await listen(t, http.createServer((_req,res) => res.end('upstream')));
  const port = await listen(t, forwarder(http.createServer(), other, seen));
  const server = await proxy(t, 'http://127.0.0.1:' + target, {}, {
    panel: {}, upstream: { url: 'http://127.0.0.1:' + port },
    servers: [{ id: 'one', upstream: null }, { id: 'two' }],
  });
  assert.equal((await request(server, path)).body.toString(), 'direct');
  const agent = new http.Agent({ keepAlive: true });
  t.after(() => agent.destroy());
  for (const [id, via] of [['two','upstream'], ['one','direct'], ['two','upstream']]) {
    assert.equal((await request(server, '/api/select/' + id, {
      method: 'POST', headers: { 'X-HoYoSr': 'panel' },
    })).status, 200);
    assert.equal((await request(server, path, { agent })).body.toString(), via);
  }
  assert.equal(seen.length, 2);
});
