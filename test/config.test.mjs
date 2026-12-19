// SPDX-License-Identifier: MPL-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { authority, configure, loadConfig } from '../src/config.mjs';
import { allowed, publicAddress, publicLookup } from '../src/direct.mjs';
import { rewrite } from '../src/response.mjs';

const rule = { domains: ['Game.Test.'], target: 'https://origin.game.test' };

test('built-in and sample ports agree; explicit ports take precedence', () => {
  assert.equal(configure({}).port, 7896);
  assert.equal(loadConfig('config.example.json').port, 7896);
  assert.equal(configure({ port: 9090 }).port, 9090);
  assert.equal(configure({ port: 0 }).port, 0);
});

test('match by label, prefer longest domain, exclude target', () => {
  const child = { domains: ['cn.game.test'], target: 'https://cn.test' };
  const config = configure({ rules: [rule, child] });
  assert.equal(config.match('game.test').target.host, 'origin.game.test');
  assert.equal(config.match('a.b.cn.game.test').target.host, 'cn.test');
  for (const host of ['game.test.bad', 'evilgame.test', 'origin.game.test', 'unrelated.test']) {
    assert.equal(config.match(host), undefined);
  }
  assert.equal(loadConfig('config.example.json').match('api.game.test').target.port, 21000);
});

test('reject malformed or ambiguous config before listening', () => {
  for (const value of [
    { listen: '0.0.0.0' }, { listen: '::' }, { port: 70000 }, { unmatched: 'allow' },
    { directPorts: [0] }, { timeout: 1 }, { timeoutMs: -1 }, { maxConnections: 0 },
    { maxRewriteBytes: 99999999 }, { rules: [rule, rule] }, { rules: [{}] },
    { rules: [{ ...rule, domains: ['*.test'] }] }, { rules: [{ ...rule, forwardCredentials: 'yes' }] },
  ]) assert.throws(() => configure(value));
  for (const target of [
    'file:///etc', 'http://user@test', 'http://a.test/path', 'https://a.test?q',
    'https://a.test#frag', 'http://127.0.0.1:7896', 'https://127.1', 'http://a.test:0',
  ]) assert.throws(() => configure({ rules: [{ ...rule, target }] }));
});

test('parse CONNECT authorities and reject ambiguous numeric addresses', () => {
  assert.deepEqual(authority('API.Game.Test.:443'), { host: 'api.game.test', port: 443 });
  assert.deepEqual(authority('[::1]:442'), { host: '::1', port: 442 });
  for (const h of ['a.test', 'a.test:65536', 'name@a.test:443', '::1:80', '0x7f000001:443',
    '0177.0.0.1:80', '2130706433:80', 'a..test:80', 'a.test:00']) assert.throws(() => authority(h));
});

test('direct connections filter both literal addresses and resolved IPs', async () => {
  for (const ip of ['0.0.0.0', '127.0.0.1', '100.100.100.200', '192.168.0.10', '10.1.1.1',
    '172.19.0.1', '169.254.169.254', '::1', '::ffff:127.0.0.1', 'fd00::1', 'fe80::1',
    '2001:db8::1', '224.1.2.3']) assert.equal(publicAddress(ip), false, ip);
  for (const ip of ['1.1.1.1', '2606:4700:4700::1111']) assert.ok(publicAddress(ip));
  assert.ok(allowed(configure({}), { host: 'example.org', port: 443 }));
  assert.ok(!allowed(configure({}), { host: 'example.org', port: 25 }));
  await new Promise((resolve, reject) => publicLookup('localhost', { all: true }, err => {
    if (err?.code === 'EPOLICY') resolve();
    else reject(new Error('localhost must be blocked'));
  }));
});

test('exact web hosts and bounded URL expansion', () => {
  const cfg = configure({ rules: [{ ...rule, rewriteHosts: ['web.test'] }] });
  const r = cfg.match('game.test');
  const input = 'https://web.test.bad/ https://web.test@other.test/ https://x.web.test/';
  assert.equal(rewrite(input, r, 1000), input);
  const short = 'http://web.test/?q=2#h';
  assert.equal(rewrite(short, r, short.length), short);
  assert.equal(rewrite(short, r, 1000), 'https://origin.game.test/?q=2#h');
});
