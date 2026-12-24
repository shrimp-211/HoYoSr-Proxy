// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { text } from 'node:stream/consumers';
import {
  DEFAULT_RSA_KEY, EC2B_LENGTH, extractEc2b, isGatewayPath, patchRsaInBody,
} from '../src/patch.mjs';
import { configure } from '../src/config.mjs';
import { listen, proxy, request } from './helpers.mjs';

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'hoyo-patch-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fakeEc2b(fill) {
  const blob = Buffer.alloc(EC2B_LENGTH, fill);
  blob.write('Ec2b', 0, 'ascii');
  return blob;
}

test('RSA public keys are replaced in JSON fields and XML blocks only for text content', () => {
  const body = JSON.stringify({
    rsa_public_key: 'A'.repeat(64),
    client_secret_key: 'B'.repeat(64),
    dispatch_seed: 'C'.repeat(64),
    other: 'D'.repeat(64),
    xml: '<RSAKeyValue><Exponent>AQAB</Exponent><Modulus>' + 'E'.repeat(300) + '</Modulus></RSAKeyValue>',
  });
  const out = patchRsaInBody(body, 'application/json; charset=utf-8', DEFAULT_RSA_KEY);
  const parsed = JSON.parse(out);
  assert.equal(parsed.rsa_public_key, DEFAULT_RSA_KEY);
  assert.equal(parsed.client_secret_key, DEFAULT_RSA_KEY);
  assert.equal(parsed.dispatch_seed, DEFAULT_RSA_KEY);
  assert.equal(parsed.other, 'D'.repeat(64));
  assert.equal(parsed.xml, DEFAULT_RSA_KEY);

  assert.equal(patchRsaInBody(body, 'application/octet-stream', DEFAULT_RSA_KEY), body);
  assert.equal(patchRsaInBody(body, 'application/json', ''), body);

  const key = '<RSAKeyValue>$1$&</RSAKeyValue>';
  const literal = patchRsaInBody(JSON.stringify({ rsa_public_key: 'A'.repeat(64) }), 'application/json', key);
  assert.equal(JSON.parse(literal).rsa_public_key, key);
  const textBody = 'key=<RSAKeyValue><Modulus>x</Modulus></RSAKeyValue>';
  assert.equal(patchRsaInBody(textBody, 'text/plain', key), 'key=' + key);
});

test('Ec2b extraction handles raw and double-base64 protobuf payloads', () => {
  const blob = fakeEc2b(0x11);

  const outer = Buffer.concat([Buffer.alloc(400, 0x22), blob, Buffer.alloc(10)]);
  assert.deepEqual(extractEc2b(Buffer.from(outer.toString('base64'), 'ascii')), blob);

  const inner = Buffer.concat([blob, Buffer.alloc(300, 0x33)]);
  const outerWrap = Buffer.from(inner.toString('base64'), 'ascii');
  const double = Buffer.from(outerWrap.toString('base64'), 'ascii');
  assert.deepEqual(extractEc2b(double), blob);

  assert.equal(extractEc2b(Buffer.from('no key here'.repeat(100))), null);
  const shortBlob = blob.subarray(0, EC2B_LENGTH - 10);
  const shortOuter = Buffer.concat([Buffer.alloc(400, 0x22), shortBlob]);
  assert.equal(extractEc2b(Buffer.from(shortOuter.toString('base64'))), null);
  assert.equal(isGatewayPath('/query_gateway?version=1'), true);
  assert.equal(isGatewayPath('/getConfig'), false);
});

test('patchProxy redirects miHoYo domains, patches RSA keys, rewrites web hosts and keeps credentials', async t => {
  const dir = tempDir(t);
  let seen;
  const targetPort = await listen(t, http.createServer(async (req, res) => {
    seen = req.headers;
    await text(req);
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({
      rsa_public_key: 'A'.repeat(64),
      client_secret_key: 'B'.repeat(64),
      dispatch_seed: 'C'.repeat(64),
      xml: '<RSAKeyValue><Exponent>AQAB</Exponent><Modulus>' + 'E'.repeat(300) + '</Modulus></RSAKeyValue>',
      account: 'https://ACCOUNT.hoyoverse.com/login?x=1',
      sdk: 'https://sdk-os-static.hoyoverse.com/static/app.js',
      untouched: 'https://example.com/z',
    }));
  }));
  const target = 'http://127.0.0.1:' + targetPort;
  const server = await proxy(t, undefined, {}, {
    patchProxy: { target },
  }, dir);

  const res = await request(server, 'http://api.hoyoverse.com/dispatch?a=1', {
    headers: { Cookie: 'session=1', Authorization: 'Bearer demo' },
  });
  assert.equal(res.status, 200);
  assert.equal(seen.host, '127.0.0.1:' + targetPort);
  assert.equal(seen.cookie, 'session=1');
  assert.equal(seen.authorization, 'Bearer demo');
  assert.equal(seen['accept-encoding'], 'identity');
  const body = JSON.parse(res.body);
  assert.equal(body.rsa_public_key, DEFAULT_RSA_KEY);
  assert.equal(body.client_secret_key, DEFAULT_RSA_KEY);
  assert.equal(body.dispatch_seed, DEFAULT_RSA_KEY);
  assert.equal(body.xml, DEFAULT_RSA_KEY);
  assert.equal(body.account, target + '/login?x=1');
  assert.equal(body.sdk, target + '/static/app.js');
  assert.equal(body.untouched, 'https://example.com/z');
  assert.equal(Number(res.headers['content-length']), res.body.length);
  assert.equal(existsSync(join(dir, 'patch', 'hoyo-ca.pem')), true, 'built-in CA is created');
});

test('patchProxy captures the Ec2b blob once from query_gateway and writes it atomically', async t => {
  const dir = tempDir(t);
  const blobA = fakeEc2b(0x11);
  const blobB = fakeEc2b(0x33);
  const bodyFor = blob => Buffer.concat([Buffer.alloc(300, 0x22), blob]);
  let current = blobA;
  const targetPort = await listen(t, http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/octet-stream');
    res.end(bodyFor(current).toString('base64'));
  }));
  const ec2bFile = join(dir, 'patch', 'ec2b.bin');
  const server = await proxy(t, undefined, {}, {
    patchProxy: {
      target: 'http://127.0.0.1:' + targetPort, rsaPatch: false, webRedirect: false, ec2bFile,
    },
  }, dir);

  const first = await request(server, 'http://dispatch.hoyoverse.com/query_gateway?version=1');
  assert.equal(first.status, 200);
  assert.deepEqual(first.body, Buffer.from(bodyFor(blobA).toString('base64')));
  assert.deepEqual(readFileSync(ec2bFile), blobA);
  assert.equal(existsSync(ec2bFile + '.tmp'), false);

  current = blobB;
  const second = await request(server, 'http://dispatch.hoyoverse.com/query_gateway?version=1');
  assert.equal(second.status, 200);
  assert.deepEqual(second.body, Buffer.from(bodyFor(blobB).toString('base64')));
  assert.deepEqual(readFileSync(ec2bFile), blobA, 'capture is one-shot');
});

test('rule-level patch options rewrite only configured hosts and reject conflicts', async t => {
  const targetPort = await listen(t, http.createServer((req, res) => {
    res.setHeader('Content-Type', 'text/plain');
    res.end('https://cdn.test/a https://other.test/b ' + JSON.stringify({ rsa_public_key: 'A'.repeat(64) }));
  }));
  const target = 'http://127.0.0.1:' + targetPort;
  const server = await proxy(t, target, {
    patch: { rsaPatch: true, webRedirect: true, webHosts: ['cdn.test'] },
  });
  const res = await request(server, 'http://game.test/');
  const expected = target + '/a https://other.test/b ' + JSON.stringify({ rsa_public_key: DEFAULT_RSA_KEY });
  assert.equal(res.body.toString(), expected);

  assert.throws(() => configure({
    rules: [{ domains: ['game.test'], target, patch: { webRedirect: false, webHosts: ['cdn.test'] } }],
  }), /conflicts/);
  assert.throws(() => configure({
    rules: [{ domains: ['game.test'], target, patch: { rsaPatch: false, rsaKey: DEFAULT_RSA_KEY } }],
  }), /conflicts/);
  assert.throws(() => configure({
    patchProxy: { target, domains: ['*.hoyoverse.com'] },
  }));
  assert.throws(() => configure({ patchProxy: { target: 'not-an-origin' } }));
});

test('patch options default the body cap to 8 MiB and binary responses stay untouched', async t => {
  assert.equal(configure({}).maxRewriteBytes, 1048576);
  assert.equal(configure({ patchProxy: { target: 'http://127.0.0.1:21000' } }).maxRewriteBytes, 8388608);
  assert.equal(configure({
    rules: [{ domains: ['game.test'], target: 'http://127.0.0.1:21000', patch: { rsaPatch: true } }],
  }).maxRewriteBytes, 8388608);
  assert.equal(configure({
    patchProxy: { target: 'http://127.0.0.1:21000' }, maxRewriteBytes: 4096,
  }).maxRewriteBytes, 4096);

  const payload = Buffer.from([0x00, 0xff, ...Buffer.from('rsa_public_key https://account.hoyoverse.com/')]);
  const targetPort = await listen(t, http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/octet-stream');
    res.end(payload);
  }));
  const server = await proxy(t, undefined, {}, {
    patchProxy: { target: 'http://127.0.0.1:' + targetPort },
  }, tempDir(t));
  const res = await request(server, 'http://api.hoyoverse.com/blob');
  assert.deepEqual(res.body, payload);
});
