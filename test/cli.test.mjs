// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openShenToml, parseServerJson } from '../src/openshen.mjs';

const cli = fileURLToPath(new URL('../src/cli.mjs', import.meta.url));

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'hoyo-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function run(cwd, ...args) {
  return execFileSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8' });
}

test('ca export, info and --check do not create files during validation', t => {
  const dir = tempDir(t);
  assert.match(run(dir, 'ca', 'info'), /No usable CA/);
  assert.equal(existsSync(join(dir, 'patch')), false);

  writeFileSync(join(dir, 'config.json'), JSON.stringify({
    port: 7896,
    patchProxy: { target: 'https://server.example' },
    patchServer: {},
    rules: [],
  }));
  const checked = run(dir, '--check');
  assert.match(checked, /Configuration OK: config\.json/);
  assert.equal(existsSync(join(dir, 'patch')), false, '--check writes nothing');

  const exported = run(dir, 'ca', 'export', '--out', 'ca.pem');
  assert.match(exported, /CA certificate written/);
  assert.match(readFileSync(join(dir, 'ca.pem'), 'utf8'), /^-----BEGIN CERTIFICATE-----/);
  const info = run(dir, 'ca', 'info');
  assert.match(info, /Fingerprint \(SHA-256\)/);
  assert.match(info, /Subject: CN=HoYo-Proxy CA/);

  const pem = run(dir, 'ca', 'export');
  assert.match(pem, /^-----BEGIN CERTIFICATE-----/);
});

test('server-json, patch-config and server-toml write valid artifacts', t => {
  const dir = tempDir(t);
  run(dir, 'server-json', '--sdk-server', 'https://play.example.org',
    '--dispatch-server', 'http://127.0.0.1:8080',
    '--social', 'discord=https://discord.gg/x', '--out', 'out/server.json');
  const parsed = parseServerJson(200, readFileSync(join(dir, 'out', 'server.json')));
  assert.ok(parsed);
  assert.equal(parsed.sdkServer, 'https://play.example.org');
  assert.equal(parsed.dispatchServer, 'http://127.0.0.1:8080');
  assert.deepEqual(parsed.socials.map(item => item.network), ['discord']);
  assert.equal(existsSync(join(dir, 'patch', 'dispatch-key.pem')), true);

  run(dir, 'patch-config', '--out', 'patch-config.toml', '--address', '192.168.1.20',
    '--port', '8080', '--chainload', 'mods/gm_overlay.dll');
  let text = readFileSync(join(dir, 'patch-config.toml'), 'utf8');
  assert.match(text, /^address = "192\.168\.1\.20"$/m);
  assert.match(text, /^port = 8080$/m);
  assert.match(text, /^chainload = \["mods\/gm_overlay\.dll"\]$/m);
  run(dir, 'patch-config', '--out', 'patch-config.toml', '--remove-chainload', 'Mods\\gm_overlay.dll');
  text = readFileSync(join(dir, 'patch-config.toml'), 'utf8');
  assert.match(text, /^chainload = \[\]$/m);
  assert.doesNotMatch(text, /gm_overlay/);
  assert.match(text, /address = "192\.168\.1\.20"/);

  run(dir, 'server-toml', '--out', 'server/open-shen.toml', '--admin-token', 'secret-token',
    '--resources', 'resources.zip', '--social', 'discord=https://discord.gg/x');
  const toml = readFileSync(join(dir, 'server', 'open-shen.toml'), 'utf8');
  assert.equal(toml, openShenToml({
    region: 'local', resources: join(dir, 'resources.zip'), adminToken: 'secret-token',
    socials: { discord: 'https://discord.gg/x' },
  }));
  assert.match(toml, /\[sdk\.socials\]\ndiscord = "https:\/\/discord\.gg\/x"/);
});

test('artifact commands report bad input without writing', t => {
  const dir = tempDir(t);
  assert.throws(() => run(dir, 'patch-config', '--out', 'x.toml'), /Provide --address/);
  assert.equal(existsSync(join(dir, 'x.toml')), false);
  assert.throws(() => run(dir, 'server-json'), /Provide --sdk-server/);
  assert.throws(() => run(dir, 'server-toml', '--http-port', '0'), /http-port/);
  assert.throws(() => run(dir, 'unknown-command'), /Unknown command/);
});
