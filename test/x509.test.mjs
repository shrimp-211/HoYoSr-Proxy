// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { text } from 'node:stream/consumers';
import http from 'node:http';
import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { createAuthority, generateCA, inspectAuthority } from '../src/x509.mjs';
import { configure } from '../src/config.mjs';
import { listen, proxy, connect } from './helpers.mjs';

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'hoyo-x509-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('CA is generated, persisted and reused; leaves chain to it with DNS and IP SANs', t => {
  const dir = tempDir(t);
  const options = { certFile: join(dir, 'patch', 'ca.pem'), keyFile: join(dir, 'patch', 'ca-key.pem') };
  const ca = createAuthority(options);
  assert.equal(ca.cert.ca, true);
  assert.equal(ca.cert.verify(ca.cert.publicKey), true);
  assert.ok(readFileSync(options.certFile, 'utf8').includes('BEGIN CERTIFICATE'));
  assert.ok(readFileSync(options.keyFile, 'utf8').includes('PRIVATE KEY'));
  assert.equal(statSync(options.keyFile).isFile(), true);

  const again = createAuthority(options);
  assert.equal(again.cert.fingerprint256, ca.cert.fingerprint256);
  assert.equal(inspectAuthority(options).cert.fingerprint256, ca.cert.fingerprint256);

  const dns = ca.leaf('api.game.test');
  assert.equal(dns.cert.verify(ca.cert.publicKey), true);
  assert.equal(dns.cert.ca, false);
  assert.equal(dns.cert.checkHost('api.game.test'), 'api.game.test');
  assert.equal(dns.cert.checkHost('game.test'), undefined);

  const ip4 = ca.leaf('127.0.0.1');
  assert.equal(ip4.cert.verify(ca.cert.publicKey), true);
  assert.equal(ip4.cert.checkIP('127.0.0.1'), '127.0.0.1');

  const ip6 = ca.leaf('::1');
  assert.equal(ip6.cert.verify(ca.cert.publicKey), true);
  assert.equal(ip6.cert.checkIP('::1'), '::1');

  assert.equal(ca.leaf('api.game.test').certPem, dns.certPem, 'leaf is cached');
});

test('a CA nearing expiry or with a mismatched key is rebuilt', t => {
  const dir = tempDir(t);
  const options = { certFile: join(dir, 'ca.pem'), keyFile: join(dir, 'ca-key.pem') };
  const old = generateCA({ days: 1, commonName: 'Old CA' });
  writeFileSync(options.certFile, old.certPem);
  writeFileSync(options.keyFile, old.keyPem);
  assert.equal(inspectAuthority(options), null, 'expiring CA is not usable');
  const fresh = createAuthority(options);
  assert.notEqual(fresh.cert.fingerprint256, old.cert.fingerprint256);
  assert.equal(fresh.cert.ca, true);
  assert.ok(new Date(fresh.cert.validTo).getTime() > Date.now() + 365 * 86400 * 1000);
});

test('a loaded CA with a custom subject signs leaves that verify against it', t => {
  const dir = tempDir(t);
  const options = { certFile: join(dir, 'ca.pem'), keyFile: join(dir, 'ca-key.pem') };
  const external = generateCA({ commonName: 'External CA', organization: 'Example Org' });
  writeFileSync(options.certFile, external.certPem);
  writeFileSync(options.keyFile, external.keyPem);
  const ca = createAuthority(options);
  assert.equal(ca.cert.fingerprint256, external.cert.fingerprint256);
  const leaf = ca.leaf('game.test');
  assert.equal(leaf.cert.verify(external.cert.publicKey), true);
  assert.equal(new X509Certificate(leaf.certPem).issuer.includes('External CA'), true);
});

test('mitm: true terminates HTTPS with the built-in CA and forwards to a plain HTTP target', async t => {
  const dir = tempDir(t);
  const target = await listen(t, http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({
      host: req.headers.host,
      rsa_public_key: 'A'.repeat(80),
      link: 'https://account.hoyoverse.com/login?a=1',
      encoding: req.headers['accept-encoding'],
    }));
  }));
  const server = await proxy(t, 'http://127.0.0.1:' + target, {
    mitm: true, patch: { rsaPatch: true, webRedirect: true },
  }, {
    unmatched: 'deny',
    ca: { certFile: join(dir, 'ca.pem'), keyFile: join(dir, 'ca-key.pem') },
  }, dir);
  const caPem = readFileSync(join(dir, 'ca.pem'), 'utf8');

  const { status, socket } = await connect(t, server, 'game.test:443');
  assert.equal(status, 200);
  const stream = tls.connect({ socket, servername: 'game.test', ca: caPem, ALPNProtocols: ['http/1.1'] });
  stream.on('error', () => {});
  t.after(() => stream.destroy());
  await once(stream, 'secureConnect');
  assert.equal(stream.authorized, true);
  stream.write('GET /ping HTTP/1.1\r\nHost: game.test\r\nConnection: close\r\n\r\n');
  const raw = await text(stream);
  assert.match(raw, /^HTTP\/1\.1 200/);
  const body = JSON.parse(raw.slice(raw.indexOf('\r\n\r\n') + 4));
  assert.equal(body.host, '127.0.0.1:' + target);
  assert.notEqual(body.rsa_public_key, 'A'.repeat(80));
  assert.match(body.rsa_public_key, /^<RSAKeyValue>/);
  assert.equal(body.link, 'http://127.0.0.1:' + target + '/login?a=1');
  assert.equal(body.encoding, 'identity');
});

test('mitm and tls cannot be combined', () => {
  assert.throws(() => configure({
    rules: [{ domains: ['game.test'], target: 'http://127.0.0.1:1', mitm: true, tls: { certFile: 'a', keyFile: 'b' } }],
  }), /mitm and tls/);
});
