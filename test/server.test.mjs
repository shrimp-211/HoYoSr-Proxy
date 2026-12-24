// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { configure } from '../src/config.mjs';
import { generateRsaKeyPair, parseServerJson, publicKeyPemFrom } from '../src/openshen.mjs';
import { listen, proxy, request } from './helpers.mjs';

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
