// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import http from 'node:http';
import net from 'node:net';
import { once, EventEmitter } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { configure, loadConfig } from '../src/config.mjs';
import { start } from '../src/proxy.mjs';
import { controls } from '../src/panel.mjs';
import { connect, request, listen } from './helpers.mjs';

const headers = { 'X-HoYoSr': 'panel' };
const mobile = { listen: '192.168.1.20', allowedClients: ['192.168.1.40','192.168.1.41'] };
const servers = [{ id: 'a' }, { id: 'b' }];
const rules = [{ domains: ['game.test'], target: '@server' }];

test('reject open proxies, missing credentials, missing targets and ambiguous profiles', () => {
  for (const input of [
    { listen: '192.168.1.1' }, { ...mobile, listen: '8.8.8.8' }, { ...mobile, allowedClients: ['*'] },
    { ...mobile, panel: {} }, { servers: [] }, { servers: [servers[0], servers[0]] },
    { activeServer: 'missing' }, { servers, rules }, { servers: [{ id: 'a', target: 'http://a.test' }] },
    { upstream: { url: 'http://127.0.0.1:7896' } }, { upstream: { url: 'http://user:pass@a.test' } },
    { upstream: { url: 'socks5://a.test', authEnv: 'HOYOSR_MISSING_TEST_SECRET' } },
  ]) assert.throws(() => configure(input));
});

test('each allowed client has an independent selection; forwarded IP is ignored', () => {
  process.env.HOYOSR_TEST_PANEL = 'demo-test-token-0001';
  const state = controls(configure({ ...mobile, panel: { tokenEnv: 'HOYOSR_TEST_PANEL' }, servers }));
  const [a,b] = mobile.allowedClients.map(ip => Object.assign(new EventEmitter(), { remoteAddress: ip, localPort: 7896 }));
  assert.ok(state.permits(a.remoteAddress));
  assert.ok(!state.permits('192.168.1.99'));
  const req = {
    socket: a, url: '/api/select/b', method: 'POST',
    headers: { host: mobile.listen + ':7896', 'x-hoyosr': 'panel', 'x-forwarded-for': b.remoteAddress,
      authorization: 'Bearer ' + process.env.HOYOSR_TEST_PANEL },
  };
  state.handle(req, { writeHead: status => assert.equal(status, 200), end: () => {} });
  assert.equal(state.route(a).id, 'b');
  assert.equal(state.route(b).id, 'a');
});

test('panel routes real HTTP traffic and remembers the selected profile across restarts', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'hoyosr-panel-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'config.json');
  const profiles = [];
  for (const id of ['a','b']) {
    const port = await listen(t, http.createServer((_req,res) => res.end(id)));
    profiles.push({ id, target: 'http://127.0.0.1:' + port });
  }
  writeFileSync(path, JSON.stringify({ port: 0, panel: { remember: true }, servers: profiles, rules }));
  const proxy = await start(loadConfig(path));
  t.after(() => proxy.close());
  const get = async server => (await request(server, 'http://game.test/test')).body.toString();
  assert.equal(await get(proxy), 'a');
  const self = 'http://127.0.0.1:' + proxy.address.port;
  assert.equal((await request(proxy, self + '/')).status, 200);
  assert.equal((await request(proxy, '/api/select/b', { method: 'POST', headers })).status, 200);
  assert.equal(await get(proxy), 'b');
  assert.deepEqual(JSON.parse(readFileSync(path + '.state.json')), { '127.0.0.1':'b' });
  await proxy.close();
  const again = await start(loadConfig(path));
  t.after(() => again.close());
  assert.equal(await get(again), 'b');
});

test('control API validates token, origin, method and server id; returns no upstream credentials', async t => {
  process.env.HOYOSR_TEST_PANEL = 'demo-test-token-0001';
  process.env.HOYOSR_TEST_ACCOUNT = 'mobile:test-secret';
  const proxy = await start(configure({
    port: 0, servers, panel: { tokenEnv: 'HOYOSR_TEST_PANEL' }, proxyAuthEnv: 'HOYOSR_TEST_ACCOUNT',
    upstream: { url: 'https://internal.test', authEnv: 'HOYOSR_TEST_ACCOUNT' },
  }));
  t.after(() => proxy.close());
  const auth = { ...headers, authorization: 'Bearer ' + process.env.HOYOSR_TEST_PANEL };
  assert.equal((await request(proxy, '/api/status')).status, 403);
  assert.equal((await request(proxy, '/api/status', { headers })).status, 401);
  assert.equal((await request(proxy, '/api/select/a', { headers: auth })).status, 404);
  assert.equal((await request(proxy, '/api/select/other', { method: 'POST', headers: auth })).status, 404);
  assert.equal((await request(proxy, '/api/select/b', { method: 'POST', headers: { ...auth, origin: 'http://other.test' } })).status, 403);
  const result = await request(proxy, '/api/status', { headers: auth });
  assert.equal(result.status, 200);
  assert.equal(JSON.parse(result.body).active, 'a');
  assert.doesNotMatch(result.body.toString(), /secret|internal\.test|token/);
  assert.equal((await request(proxy, 'http://game.test/')).status, 407);
  assert.equal((await connect(t, proxy, 'game.test:443')).status, 407);
  const basic = 'Basic ' + Buffer.from(process.env.HOYOSR_TEST_ACCOUNT).toString('base64');
  assert.equal((await request(proxy, 'http://127.0.0.1/', { headers: { 'Proxy-Authorization': basic } })).status, 403);
});

test('switching closes old CONNECT sessions before a client reconnects', async t => {
  const profiles = [];
  for (const id of ['a','b']) {
    const port = await listen(t, net.createServer(s => s.write(id)));
    profiles.push({ id, target: 'https://127.0.0.1:' + port });
  }
  const proxy = await start(configure({ port: 0, servers: profiles, panel: {}, rules }));
  t.after(() => proxy.close());
  for (const id of ['a','b']) {
    const { socket } = await connect(t, proxy, 'game.test:443');
    const data = once(socket, 'data');
    socket.resume();
    assert.equal((await data)[0].toString(), id);
    if (id === 'a') {
      const closed = once(socket, 'close');
      assert.equal((await request(proxy, '/api/select/b', { method: 'POST', headers })).status, 200);
      await closed;
    }
  }
});
