// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { configure } from '../src/config.mjs';
import { generateRsaKeyPair, parseServerJson, publicKeyPemFrom } from '../src/openshen.mjs';
import { patchClientPermitted } from '../src/patch-server.mjs';
import { listen, proxy, request, connect } from './helpers.mjs';

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'hoyo-server-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('patchServer serves /healthz and /server.json with a generated dispatch key', async t => {
  const dir = tempDir(t);
  const targetPort = await listen(t, http.createServer((_req, res) => res.end('ok')));
  const target = 'http://127.0.0.1:' + targetPort;
  const server = await proxy(t, undefined, {}, {
    unmatched: 'deny',
    patchProxy: { target },
    patchServer: { socials: { discord: 'https://discord.gg/x' } },
  }, dir);

  const health = await request(server, '/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.body.toString(), 'ok\n');

  const res = await request(server, '/server.json?token=abc');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /application\/json/);
  const parsed = parseServerJson(res.status, res.body);
  assert.ok(parsed, 'server.json passes the patch validation');
  assert.equal(parsed.sdkServer, target);
  assert.equal(parsed.dispatchServer, target);
  assert.equal(parsed.sdkKey, null);
  assert.deepEqual(parsed.socials.map(item => item.network), ['discord']);

  const keyFile = join(dir, 'patch', 'dispatch-key.pem');
  assert.equal(existsSync(keyFile), true);
  const publicPem = publicKeyPemFrom(readFileSync(keyFile, 'utf8'));
  assert.equal(parsed.dispatchKey.trim(), publicPem.trim());

  const head = await request(server, '/server.json', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.body.length, 0);
  assert.ok(Number(head.headers['content-length']) > 0);
  assert.equal((await request(server, '/server.json', { method: 'POST' })).status, 405);
  assert.equal((await request(server, '/other')).status, 400);
});

test('invalid socials in patchServer config fail at configure time', () => {
  assert.throws(() => configure({
    patchServer: { socials: { youtube: 'javascript:alert(1)' } },
    patchProxy: { target: 'http://127.0.0.1:21000' },
  }), /socials\.youtube/);
  assert.throws(() => configure({
    patchServer: { socials: { unknown: 'https://x.test' } },
    patchProxy: { target: 'http://127.0.0.1:21000' },
  }), /Unknown social/);
});

test('inline keys, private key files and explicit origins fill server.json', async t => {
  const dir = tempDir(t);
  const pair = generateRsaKeyPair();
  const server = await proxy(t, undefined, {}, {
    patchServer: {
      sdkServer: 'https://play.example.org/',
      dispatchServer: 'https://dispatch.example.org',
      dispatchKey: pair.publicKeyPem,
      sdkKey: pair.sdkKey,
      socials: { homepage: 'https://play.example.org', discord: '' },
    },
  }, dir);
  const res = await request(server, '/server.json');
  const parsed = parseServerJson(res.status, res.body);
  assert.equal(parsed.sdkServer, 'https://play.example.org');
  assert.equal(parsed.dispatchServer, 'https://dispatch.example.org');
  assert.equal(parsed.sdkKey, pair.sdkKey);
  assert.equal(parsed.dispatchKey.trim(), pair.publicKeyPem.trim());
  assert.deepEqual(parsed.socials, [{ network: 'homepage', url: 'https://play.example.org/' }]);

  const keyFile = join(dir, 'keys', 'private.pem');
  mkdirSync(join(dir, 'keys'), { recursive: true });
  writeFileSync(keyFile, pair.privateKeyPem, { mode: 0o600 });
  const second = await proxy(t, undefined, {}, {
    patchServer: {
      sdkServer: 'https://play.example.org',
      dispatchServer: 'https://play.example.org',
      dispatchKeyFile: keyFile,
    },
  }, dir);
  const fromFile = parseServerJson(200, (await request(second, '/server.json')).body);
  assert.equal(fromFile.dispatchKey.trim(), pair.publicKeyPem.trim());
  assert.equal(fromFile.socials.length, 0);
});

test('@target follows the server selected in the panel for each device', async t => {
  const dir = tempDir(t);
  const one = await listen(t, http.createServer((_req, res) => res.end('one')));
  const two = await listen(t, http.createServer((_req, res) => res.end('two')));
  const server = await proxy(t, undefined, {}, {
    panel: { remember: true },
    activeServer: 'one',
    servers: [
      { id: 'one', target: 'http://127.0.0.1:' + one },
      { id: 'two', target: 'http://127.0.0.1:' + two },
    ],
    rules: [{ domains: ['game.test'], target: '@server' }],
    patchProxy: { target: '@server' },
    patchServer: {},
  }, dir);

  let parsed = parseServerJson(200, (await request(server, '/server.json')).body);
  assert.equal(parsed.sdkServer, 'http://127.0.0.1:' + one);
  assert.equal(parsed.dispatchServer, 'http://127.0.0.1:' + one);

  const selected = await request(server, '/api/select/two', {
    method: 'POST', headers: { 'X-HoYoSr': 'panel' },
  });
  assert.equal(selected.status, 200);
  parsed = parseServerJson(200, (await request(server, '/server.json')).body);
  assert.equal(parsed.sdkServer, 'http://127.0.0.1:' + two);
  assert.equal(parsed.dispatchServer, 'http://127.0.0.1:' + two);
  assert.equal(parsed.dispatchKey.trim(),
    publicKeyPemFrom(readFileSync(join(dir, 'patch', 'dispatch-key.pem'), 'utf8')).trim());
});

test('a dedicated patch listener separates patch clients from proxy clients', async t => {
  const dir = tempDir(t);
  const targetPort = await listen(t, http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ host: req.headers.host }));
  }));
  const target = 'http://127.0.0.1:' + targetPort;
  const server = await proxy(t, undefined, {}, {
    patchProxy: { target },
    patchServer: { listen: '127.0.0.1', port: 0, socials: { discord: 'https://discord.gg/x' } },
  }, dir);
  assert.equal(server.patchAddress.address, '127.0.0.1');
  assert.notEqual(server.patchAddress.port, server.address.port);

  const patchClient = { address: server.patchAddress };
  const health = await request(patchClient, '/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.body.toString(), 'ok\n');
  const doc = parseServerJson(200, (await request(patchClient, '/server.json')).body);
  assert.ok(doc);
  assert.equal(doc.sdkServer, target);
  assert.equal(doc.dispatchServer, target);
  assert.deepEqual(doc.socials.map(item => item.network), ['discord']);

  // Proxy clients cannot use the proxy port for discovery when a dedicated listener exists.
  assert.equal((await request(server, '/server.json')).status, 400);
  // Patch clients cannot use the dedicated port as a proxy.
  assert.equal((await request(patchClient, 'http://api.hoyoverse.com/ping')).status, 400);
  const tunnel = await connect(t, patchClient, 'api.hoyoverse.com:443');
  assert.equal(tunnel.status, 405);
  assert.equal((await request(patchClient, '/other')).status, 400);
  // Proxy clients keep working on the proxy port.
  const proxied = await request(server, 'http://api.hoyoverse.com/ping');
  assert.equal(proxied.status, 200);
  assert.equal(JSON.parse(proxied.body).host, '127.0.0.1:' + targetPort);
});

test('patchServer listener and client policy are validated', () => {
  assert.throws(() => configure({
    port: 7896,
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { listen: '127.0.0.1', port: 7896 },
  }), /different port or address/);
  const dedicated = configure({
    port: 7896,
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { port: 8080 },
  });
  assert.equal(dedicated.patchServer.dedicated, true);
  assert.equal(dedicated.patchServer.listen, '127.0.0.1');
  assert.equal(dedicated.patchServer.port, 8080);
  assert.equal(dedicated.patchServer.local, true);

  assert.throws(() => configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { listen: '192.168.1.10', port: 8080 },
  }), /requires patchServer\.allowedClients/);
  const lan = configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { listen: '192.168.1.11', port: 8080, allowedClients: ['192.168.1.20'] },
  });
  assert.equal(lan.patchServer.local, false);
  assert.equal(patchClientPermitted(lan.patchServer, '192.168.1.20'), true);
  assert.equal(patchClientPermitted(lan.patchServer, '192.168.1.21'), false);

  const shared = configure({
    listen: '192.168.1.10', port: 7896, allowedClients: ['192.168.1.20'],
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { allowedClients: ['192.168.1.21'] },
  });
  assert.equal(shared.patchServer.dedicated, false);
  assert.equal(patchClientPermitted(shared.patchServer, '192.168.1.21'), true);
  assert.equal(patchClientPermitted(shared.patchServer, '192.168.1.20'), false);

  assert.throws(() => configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { allowedClients: ['192.168.1.20'] },
  }), /non-loopback listen address/);
  assert.throws(() => configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { listen: '0.0.0.0', port: 8080, allowedClients: ['192.168.1.20'] },
  }), /loopback or one private/);
  assert.throws(() => configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { listen: '192.168.1.11', port: 8080, allowedClients: ['8.8.8.8'] },
  }), /private client/);
  assert.throws(() => configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { port: 70000 },
  }), /patchServer\.port/);
});

test('patchServer configuration is validated', () => {
  assert.throws(() => configure({ patchServer: {} }), /requires patchProxy/);
  assert.throws(() => configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { sdkServer: 'https://x.test/path' },
  }), /sdkServer/);
  assert.throws(() => configure({
    patchServer: { sdkServer: 'https://a.test', dispatchServer: 'https://a.test', dispatchKey: 'bad' },
  }), /RSA-2048/);
  assert.throws(() => configure({
    patchServer: { sdkServer: 'https://a.test', dispatchServer: 'https://a.test', sdkKey: '<RSAKeyValue/>' },
  }), /RSAKeyValue/);
  assert.throws(() => configure({
    patchServer: {
      sdkServer: 'https://a.test', dispatchServer: 'https://a.test',
      dispatchKey: 'inline', dispatchKeyFile: 'file',
    },
  }), /only one/);
  assert.throws(() => configure({
    patchServer: { sdkServer: 'https://a.test', dispatchServer: 'https://a.test', dispatchKeyFile: 'missing.pem' },
  }), /dispatchKeyFile/);
  assert.ok(configure({
    patchProxy: { target: 'http://127.0.0.1:21000' },
    patchServer: { sdkServer: '@target', dispatchServer: 'https://dispatch.test' },
  }).patchServer);
});
