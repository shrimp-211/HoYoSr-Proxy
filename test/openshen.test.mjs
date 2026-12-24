// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import {
  buildServerJson, formatServerAddress, generateRsaKeyPair, isHostName, isRsa2048Pem,
  isRsaKeyValue, openShenToml, parseServerAddress, parseServerJson, parseSocials,
  serverCandidates, serverJsonUrl, setChainload, setChainloadInFile, unlistedChainload,
  updatePatchConfig,
} from '../src/openshen.mjs';

const DEFAULT_TOML = `[server]
region = "local"
shutdown_timeout_ms = 90000

[metrics]
enabled = false

[broker]
kind = "in_process"

[resources]
path = "/home/user/.local/share/open-shen/resources.zip"

[crypto]
keys_dir = "resources/keys"

[sdk]
regions = ["local"]
auto_create = true
gate_address = "127.0.0.1:22102"
default_permissions = ["*"]

[sdk.http]
listen = "127.0.0.1:8080"

[sdk.database]
url = "sqlite://data/accounts.db"

[dispatch]

[dispatch.regions.local]
title = "Open Shen"
accept_versions = ["7.2"]

[gate]
listen = "127.0.0.1:22102"

[node]

[multi]
services = ["mail", "social", "offline", "activity", "blueprint", "mp", "match", "gcg"]

[admin]
listen = "127.0.0.1:22400"

[[admin.tokens]]
name = "compass"
token = "unused"
permissions = "*"

[dbgate.database]
url = "sqlite://data/region-local.db"

[game.tunnel]
listen = "mem"
`;

const ADVERTISED_TOML = `[server]
region = "friends_1"
shutdown_timeout_ms = 90000

[metrics]
enabled = false

[broker]
kind = "in_process"

[resources]
path = 'C:\\Users\\Player\\AppData\\Roaming\\Open Shen\\resources.zip'

[crypto]
keys_dir = "resources/keys"

[sdk]
regions = ["friends_1"]
auto_create = false
gate_address = "play.example.org:41022"
login_failures_per_address = 1000

[sdk.http]
listen = "127.0.0.1:18080"

[sdk.database]
url = "sqlite://data/accounts.db"

[dispatch]
cur_region_limit_per_minute = 1000

[dispatch.regions.friends_1]
title = "Open Shen"
accept_versions = ["7.2"]

[gate]
listen = "127.0.0.1:22202"
advertise_domain = "play.example.org"
advertise_port = 41022

[gate.kcp]
connects_per_second_per_ip = 500

[node]

[multi]
services = ["mail", "social", "offline", "activity", "blueprint", "mp", "match", "gcg"]

[admin]
listen = "127.0.0.1:22400"

[[admin.tokens]]
name = "compass"
token = "unused"
permissions = "*"

[dbgate.database]
url = "sqlite://data/region-friends_1.db"

[game.tunnel]
listen = "mem"
`;

function stripHeader(text) {
  return text.replace(/^#[^\n]*\n\n/, '');
}

test('server addresses round-trip like ys-compass', () => {
  const shown = text => formatServerAddress(parseServerAddress(text));
  assert.equal(shown('https://play.example.org'), 'https://play.example.org');
  assert.equal(shown('HTTPS://play.example.org:443/'), 'https://play.example.org/');
  assert.equal(shown('http://[::1]:8080/eu?x=1'), 'http://[::1]:8080/eu?x=1');
  assert.equal(shown('play.example.org:8080'), 'play.example.org:8080');
  assert.equal(shown('openshen.net'), 'openshen.net');
  assert.equal(shown('[::1]'), '[::1]');

  const bare = parseServerAddress('openshen.net');
  assert.equal(bare.bareHost, true);
  assert.equal(bare.scheme, null);
  assert.equal(bare.port, 8080);
  assert.equal(parseServerAddress('play.example.org:8080').bareHost, false);
  assert.equal(parseServerAddress('[::1]').bareHost, true);
  assert.equal(parseServerAddress('[::1]:9090').bareHost, false);

  const tries = serverCandidates(parseServerAddress('openshen.net')).map(formatServerAddress);
  assert.deepEqual(tries, ['https://openshen.net', 'http://openshen.net', 'http://openshen.net:8080']);
  assert.deepEqual(serverCandidates(parseServerAddress('[::1]')).map(formatServerAddress)[0], 'https://[::1]');
  const typed = parseServerAddress('https://openshen.net:8443/eu?token=abc');
  assert.deepEqual(serverCandidates(typed).map(formatServerAddress), ['https://openshen.net:8443/eu?token=abc']);

  for (const [input, pattern] of [
    ['', /empty/], ['a b', /whitespace/], ['http://x#f', /fragment/],
    ['ftp://x', /not http:\/\/ or https:\/\//], ['play.example.org:443', /type `https:\/\/play\.example\.org`/],
    ['::1', /brackets/], ['a_b.test', /not a host name or IP/], ['host:0', /not a port/],
    ['http://user@x', /not a host name or IP/],
  ]) {
    assert.throws(() => parseServerAddress(input), pattern, input);
  }
  assert.equal(isHostName('play.example.org'), true);
  assert.equal(isHostName('1.2.3.4'), true);
  assert.equal(isHostName('1.2.3'), false);
  assert.equal(isHostName('a_b.example.org'), false);
});

test('server.json is fetched where the patch fetches it', () => {
  const url = text => serverJsonUrl(parseServerAddress(text));
  assert.equal(url('play.example.org:8080'), 'http://play.example.org:8080/server.json');
  assert.equal(url('HTTPS://play.example.org:443/'), 'https://play.example.org/server.json');
  assert.equal(url('https://play.example.org/?token=abc'), 'https://play.example.org/server.json?token=abc');
  assert.equal(url('https://play.example.org?token=abc'), 'https://play.example.org/server.json?token=abc');
  assert.equal(url('[::1]:9090'), 'http://[::1]:9090/server.json');
  assert.equal(url('http://[::1]:8081/eu/config.json'), 'http://[::1]:8081/eu/config.json');
});

test('RSA-2048 PEM and RSAKeyValue XML validation matches the patch', () => {
  const pair = generateRsaKeyPair();
  assert.equal(isRsa2048Pem(pair.publicKeyPem), true);
  assert.equal(isRsa2048Pem(pair.publicKeyPem.replace(/\n/g, '')), true);
  const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 })
    .publicKey.export({ type: 'spki', format: 'pem' });
  assert.equal(isRsa2048Pem(rsa1024), false);
  assert.equal(isRsa2048Pem(pair.publicKeyPem.slice(0, -10)), false);
  assert.equal(isRsa2048Pem('not a key'), false);

  assert.equal(isRsaKeyValue(pair.sdkKey), true);
  assert.equal(isRsaKeyValue('<RSAKeyValue><Exponent>AQAB</Exponent><Modulus>s8en</Modulus></RSAKeyValue>'), true);
  assert.equal(isRsaKeyValue('<RSAKeyValue><Modulus>s8en</Modulus></RSAKeyValue>'), false);
  assert.equal(isRsaKeyValue('<RSAKeyValue><Exponent>AQAB</Exponent><Modulus></Modulus></RSAKeyValue>'), false);
  assert.equal(isRsaKeyValue(pair.sdkKey + '\0'), false);
});

test('server.json documents are built and validated with the patch rules', () => {
  const pair = generateRsaKeyPair();
  const text = buildServerJson({
    sdkServer: 'https://play.example.org/',
    dispatchServer: 'http://[::1]:8080',
    dispatchKey: pair.publicKeyPem,
    sdkKey: pair.sdkKey,
    socials: { discord: 'https://discord.gg/x', homepage: 'https://play.example.org' },
  });
  const parsed = parseServerJson(200, Buffer.from(text));
  assert.equal(parsed.sdkServer, 'https://play.example.org');
  assert.equal(parsed.dispatchServer, 'http://[::1]:8080');
  assert.equal(parsed.sdkKey, pair.sdkKey);
  assert.equal(parsed.dispatchKey.trim(), pair.publicKeyPem.trim());
  assert.deepEqual(parsed.socials.map(s => s.network), ['discord', 'homepage']);

  assert.equal(parseServerJson(404, text), null);
  assert.equal(parseServerJson(200, 'not json'), null);
  assert.equal(parseServerJson(200, text + ' '.repeat(70 * 1024)), null);
  assert.equal(parseServerJson(200, JSON.stringify({ socials: {} })), null);

  const withBadKey = JSON.parse(text);
  withBadKey.dispatchKey = 'bad';
  assert.equal(parseServerJson(200, JSON.stringify(withBadKey)), null);
  const withBadSdk = JSON.parse(text);
  withBadSdk.sdkKey = '<RSAKeyValue>';
  assert.equal(parseServerJson(200, JSON.stringify(withBadSdk)), null);
  const nullSdk = JSON.parse(text);
  nullSdk.sdkKey = null;
  assert.ok(parseServerJson(200, JSON.stringify(nullSdk)));
  const badOrigin = JSON.parse(text);
  badOrigin.sdkServer = 'https://play.example.org/path';
  assert.equal(parseServerJson(200, JSON.stringify(badOrigin)), null);

  assert.throws(() => buildServerJson({
    sdkServer: 'https://play.example.org', dispatchServer: 'https://play.example.org',
    dispatchKey: 'bad',
  }), /RSA-2048/);
  assert.throws(() => buildServerJson({
    sdkServer: 'https://play.example.org', dispatchServer: 'https://play.example.org',
    dispatchKey: pair.publicKeyPem, sdkKey: '<RSAKeyValue/>',
  }), /RSAKeyValue/);
  assert.throws(() => buildServerJson({
    sdkServer: 'https://play.example.org', dispatchServer: 'https://play.example.org',
    dispatchKey: pair.publicKeyPem, socials: { youtube: 'javascript:alert(1)' },
  }), /Invalid social link/);
  assert.throws(() => buildServerJson({
    sdkServer: 'https://play.example.org', dispatchServer: 'https://play.example.org',
    dispatchKey: pair.publicKeyPem, socials: { unknown: 'https://x.test' },
  }), /Unknown social/);
});

test('socials are filtered and kept in rail order', () => {
  const found = parseSocials({
    homepage: 'https://play.example.org/',
    whatsapp: 'https://wa.me/1',
    messenger: 'https://m.me/x',
    reddit: 'https://reddit.com/r/x',
    discord: 'https://discord.gg/x',
    twitter: 'https://x.com/x',
    youtube: 'http://youtube.com/@x',
    unknown: 'https://ignored.test/',
  });
  assert.deepEqual(found.map(item => item.network),
    ['youtube', 'twitter', 'discord', 'reddit', 'messenger', 'whatsapp', 'homepage']);
  assert.deepEqual(parseSocials({ discord: 'javascript:alert(1)', youtube: 'https://u:p@x.test/' }), []);
  assert.deepEqual(parseSocials(null), []);
  assert.deepEqual(parseSocials(['https://discord.gg/x']), []);
});

test('chainload editing preserves comments, other keys and path spelling', () => {
  const example = 'address = "192.168.1.20"   # the host\nport = 8080\n' +
    '# DLLs loaded in order once the patch is in.\nchainload = ["mods/other.dll"]\n';
  const added = setChainload(example, 'mods/gm_overlay.dll', 'add');
  assert.equal(added, example.replace('["mods/other.dll"]', '["mods/other.dll", "mods/gm_overlay.dll"]'));
  assert.equal(setChainload(added, 'mods/gm_overlay.dll', 'add'), added);
  const windows = "chainload = ['Mods\\gm_overlay.dll']\n";
  assert.equal(setChainload(windows, 'mods/gm_overlay.dll', 'add'), windows);
  const removed = setChainload(added, 'mods/gm_overlay.dll', 'remove');
  assert.equal(removed, example);
  assert.equal(setChainload('port = 8080\n', 'mods/gm_overlay.dll', 'remove'), 'port = 8080\n');
  assert.equal(setChainload('port = 8080\n', 'mods/gm_overlay.dll', 'add'),
    'port = 8080\nchainload = ["mods/gm_overlay.dll"]\n');
  assert.throws(() => setChainload('chainload = "x.dll"\n', 'mods/a.dll', 'add'), /not a list/);

  assert.deepEqual(unlistedChainload(example, ['mods/other.dll', 'mods/gm_overlay.dll']), ['mods/gm_overlay.dll']);

  const dir = mkdtempSync(join(tmpdir(), 'hoyo-patchcfg-'));
  try {
    const file = join(dir, 'config.toml');
    setChainloadInFile(file, 'mods/gm_overlay.dll', 'remove');
    assert.equal(existsSync(file), false);
    setChainloadInFile(file, 'mods/gm_overlay.dll', 'add');
    assert.equal(readFileSync(file, 'utf8'), 'chainload = ["mods/gm_overlay.dll"]\n');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('patch config generation updates address and port without touching comments', () => {
  let text = '# Copy beside the game executable as config.toml.\n' +
    'address = "192.168.1.20"   # the host\nport = 8080\n';
  text = updatePatchConfig(text, {
    address: '10.0.0.5', port: 9090, add: ['mods/gm_overlay.dll'], remove: [],
  });
  assert.match(text, /^address = "10\.0\.0\.5"   # the host$/m);
  assert.match(text, /^port = 9090$/m);
  assert.match(text, /^chainload = \["mods\/gm_overlay\.dll"\]$/m);
  text = updatePatchConfig(text, { remove: ['mods/gm_overlay.dll'] });
  assert.match(text, /^chainload = \[\]$/m);
  assert.doesNotMatch(text, /gm_overlay/);
});

test('open-shen.toml matches the local-only and advertised golden layouts', () => {
  const local = openShenToml({
    region: 'local',
    resources: '/home/user/.local/share/open-shen/resources.zip',
    adminToken: 'unused',
  });
  assert.equal(stripHeader(local), DEFAULT_TOML);

  const advertised = openShenToml({
    region: 'friends_1',
    httpPort: 18080,
    gamePort: 22202,
    advertiseHost: 'play.example.org',
    advertisePort: 41022,
    resources: 'C:\\Users\\Player\\AppData\\Roaming\\Open Shen\\resources.zip',
    adminToken: 'unused',
  });
  assert.equal(stripHeader(advertised), ADVERTISED_TOML);

  const withSocials = openShenToml({
    region: 'local', resources: '/res.zip', adminToken: 'token',
    socials: { discord: 'https://discord.gg/x', youtube: 'https://youtube.com/@x' },
  });
  assert.match(withSocials, /\[sdk\.socials\]\nyoutube = "https:\/\/youtube\.com\/@x"\ndiscord = "https:\/\/discord\.gg\/x"\n/);

  const byIp = openShenToml({
    region: 'local', resources: '/res.zip', adminToken: 'token',
    advertiseHost: '203.0.113.7', advertisePort: 41000,
  });
  assert.match(byIp, /advertise_host = "203\.0\.113\.7"\nadvertise_port = 41000/);
  assert.match(byIp, /gate_address = "203\.0\.113\.7:41000"/);
  assert.equal(/default_permissions/.test(byIp), false);
  assert.equal(/login_failures_per_address/.test(byIp), true);

  assert.throws(() => openShenToml({ region: 'bad region' }), /Invalid region/);
  assert.throws(() => openShenToml({ httpPort: 80, gamePort: 80, adminPort: 81 }), /distinct/);
  assert.throws(() => openShenToml({ advertiseHost: 'a_b.test' }), /Invalid advertise host/);
  assert.throws(() => openShenToml({ socials: { unknown: 'https://x.test' } }), /Unknown social/);
});
