#!/usr/bin/env node
// SPDX-License-Identifier: MPL-2.0
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { configure, loadConfig } from './config.mjs';
import { start } from './proxy.mjs';
import { createAuthority, inspectAuthority } from './x509.mjs';
import {
  buildServerJson, generateRsaKeyPair, isHostName, isRsa2048Pem, openShenToml,
  publicKeyPemFrom, updatePatchConfig,
} from './openshen.mjs';

const HELP = `Usage:
  node src/cli.mjs [serve] [-c config.json] [--check] [--install-ca]

  Proxy commands (default ./config.json when present):
    serve                      Start the proxy (default command)
    --check                    Validate the configuration without starting or writing files
    --install-ca               Trust the built-in CA (Windows certutil; guidance elsewhere)

  Artifact commands:
    node src/cli.mjs ca export  [-c config.json] [--out file.pem]
    node src/cli.mjs ca info    [-c config.json]
    node src/cli.mjs ca install [-c config.json]
    node src/cli.mjs server-json [-c config.json] [--sdk-server URL] [--dispatch-server URL]
                                 [--key-file file.pem] [--sdk-key XML] [--social k=url]...
                                 [--out server.json]
    node src/cli.mjs patch-config [--out config.toml] [--address HOST] [--port N]
                                  [--chainload entry]... [--remove-chainload entry]...
    node src/cli.mjs server-toml [--out open-shen.toml] [--region R] [--title T]
                                 [--bind ADDR] [--http-port N] [--game-port N]
                                 [--admin-port N] [--advertise-host H]
                                 [--advertise-port N] [--resources PATH]
                                 [--admin-token T] [--accept-version V]...
                                 [--social k=url]... [--auto-create]
`;

function parsePort(value, label, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || !/^[0-9]+$/.test(value)) {
    throw new Error(label + ' must be an integer in [1, 65535]');
  }
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(label + ' must be an integer in [1, 65535]');
  }
  return port;
}

function socialMap(items) {
  const socials = {};
  for (const item of items ?? []) {
    const eq = item.indexOf('=');
    if (eq <= 0) throw new Error('Expected --social key=url, got: ' + item);
    socials[item.slice(0, eq)] = item.slice(eq + 1);
  }
  return socials;
}

function configured(values) {
  const path = values.config ?? (existsSync('config.json') ? 'config.json' : undefined);
  return { config: path === undefined ? configure({}) : loadConfig(path), path };
}

function optionalConfig(values) {
  if (values.config !== undefined) return { config: loadConfig(values.config), path: values.config };
  if (existsSync('config.json')) return { config: loadConfig('config.json'), path: 'config.json' };
  return { config: undefined, path: undefined };
}

function installTrust(ca) {
  if (process.platform === 'win32') {
    let result = spawnSync('certutil', ['-addstore', 'Root', ca.certFile], { encoding: 'utf8' });
    if (result.status !== 0) {
      result = spawnSync('certutil', ['-addstore', '-user', 'Root', ca.certFile], { encoding: 'utf8' });
    }
    if (result.status !== 0) {
      const detail = (result.stderr || result.stdout || result.error?.message || 'unknown error').trim();
      throw new Error('certutil failed: ' + detail);
    }
    console.log('Installed CA certificate into the Windows trusted root store: ' + ca.certFile);
    return;
  }
  console.log('Import this CA certificate into the client trust store: ' + ca.certFile);
  if (process.platform === 'darwin') {
    console.log('  macOS: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "' +
      ca.certFile + '"');
  } else {
    console.log('  Debian/Ubuntu: sudo cp "' + ca.certFile +
      '" /usr/local/share/ca-certificates/hoyo-proxy-ca.crt && sudo update-ca-certificates');
  }
  console.log('  Android/iOS: install the PEM file as a user CA certificate.');
  console.log('  Firefox (NSS): certutil -A -n "HoYo-Proxy CA" -t "C,," -i "' + ca.certFile +
    '" -d sql:$HOME/.pki/nssdb');
}

function ensurePublicKeyFile(file) {
  let pem;
  if (existsSync(file)) {
    pem = publicKeyPemFrom(readFileSync(file, 'utf8'));
  } else {
    const pair = generateRsaKeyPair();
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, pair.privateKeyPem, { mode: 0o600 });
    pem = pair.publicKeyPem;
  }
  if (!isRsa2048Pem(pem)) throw new Error('Key file must hold an RSA-2048 key: ' + file);
  return pem;
}

async function serve(args) {
  const { values } = parseArgs({
    args,
    options: {
      config: { type: 'string', short: 'c' },
      check: { type: 'boolean' },
      'install-ca': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    const defaults = configure({});
    console.log(HELP +
      '\nDefault: ./config.json if present, otherwise direct proxy on ' +
      defaults.listen + ':' + defaults.port + '.\n');
    return;
  }
  const { config, path } = configured(values);
  if (values.check) {
    console.log('Configuration OK:', path ?? 'built-in defaults');
    return;
  }
  if (values['install-ca']) {
    installTrust(createAuthority(config.ca));
  }
  const proxy = await start(config);
  const { address, port } = proxy.address;
  const host = address.includes(':') ? '[' + address + ']' : address;
  console.log('HoYo-Proxy listening on http://' + host + ':' + port + ' (' +
    (path ?? 'built-in defaults') + ')');
  if (config.panel) console.log('Server panel: http://' + host + ':' + port + '/');
  if (config.patchServer) {
    const patch = proxy.patchAddress;
    const patchHost = patch.address.includes(':') ? '[' + patch.address + ']' : patch.address;
    console.log('Patch server: http://' + patchHost + ':' + patch.port + '/server.json' +
      (config.patchServer.dedicated ? ' (dedicated patch client listener)' : ' (shared with proxy port)'));
  }
  const shutdown = () => proxy.close(3000);
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

function caCommand(args) {
  const [action, ...rest] = args;
  if (!['export', 'info', 'install'].includes(action)) {
    throw new Error('Usage: node src/cli.mjs ca export|info|install [-c config.json]');
  }
  const { values } = parseArgs({
    args: rest,
    options: {
      config: { type: 'string', short: 'c' },
      out: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log('ca export|info|install [-c config.json] [--out file.pem]');
    return;
  }
  const { config } = configured(values);
  if (action === 'info') {
    const ca = inspectAuthority(config.ca);
    if (!ca) {
      console.log('No usable CA at ' + config.ca.certFile + ' and ' + config.ca.keyFile);
      console.log('Run `node src/cli.mjs ca export` to create one.');
      return;
    }
    console.log('CA certificate: ' + ca.certFile);
    console.log('CA private key: ' + ca.keyFile);
    console.log('Subject: ' + ca.cert.subject.replace(/\n/g, ', '));
    console.log('Fingerprint (SHA-256): ' + ca.cert.fingerprint256);
    console.log('Valid: ' + ca.cert.validFrom + ' -> ' + ca.cert.validTo);
    return;
  }
  const ca = createAuthority(config.ca);
  if (action === 'export') {
    if (values.out !== undefined) {
      const output = resolve(values.out);
      mkdirSync(dirname(output), { recursive: true });
      writeFileSync(output, ca.certPem, { mode: 0o644 });
      console.log('CA certificate written to ' + output);
    } else {
      process.stdout.write(ca.certPem);
    }
    return;
  }
  installTrust(ca);
}

function serverJsonCommand(args) {
  const { values } = parseArgs({
    args,
    options: {
      config: { type: 'string', short: 'c' },
      'sdk-server': { type: 'string' },
      'dispatch-server': { type: 'string' },
      'key-file': { type: 'string' },
      'sdk-key': { type: 'string' },
      social: { type: 'string', multiple: true },
      out: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log('server-json [-c config.json] [--sdk-server URL] [--dispatch-server URL] ' +
      '[--key-file file.pem] [--sdk-key XML] [--social k=url]... [--out server.json]');
    return;
  }
  const { config } = optionalConfig(values);
  const ps = config?.patchServer;
  const patchTarget = config?.patchProxy && config.patchProxy.target !== '@server'
    ? config.patchProxy.target : undefined;
  const sdkServer = values['sdk-server'] ??
    (ps && ps.sdkServer !== '@target' ? ps.sdkServer : patchTarget);
  if (!sdkServer) {
    throw new Error('Provide --sdk-server (or a config with patchProxy/patchServer origins)');
  }
  const dispatchServer = values['dispatch-server'] ??
    (ps && ps.dispatchServer !== '@target' ? ps.dispatchServer : sdkServer);
  let dispatchKey;
  if (values['key-file'] !== undefined) {
    dispatchKey = ensurePublicKeyFile(resolve(values['key-file']));
  } else if (ps?.dispatchKeyPem) {
    dispatchKey = ps.dispatchKeyPem;
  } else {
    dispatchKey = ensurePublicKeyFile(ps?.dispatchKeyFile ?? resolve('patch/dispatch-key.pem'));
  }
  const sdkKey = values['sdk-key'] ?? ps?.sdkKey ?? undefined;
  const rawSocials = values.social !== undefined ? socialMap(values.social) : (ps?.socials ?? {});
  const text = buildServerJson({ sdkServer, dispatchServer, dispatchKey, sdkKey, socials: rawSocials });
  const output = resolve(values.out ?? 'server.json');
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, text, { mode: 0o644 });
  console.log('server.json written to ' + output);
}

function patchConfigCommand(args) {
  const { values } = parseArgs({
    args,
    options: {
      out: { type: 'string' },
      address: { type: 'string' },
      port: { type: 'string' },
      chainload: { type: 'string', multiple: true },
      'remove-chainload': { type: 'string', multiple: true },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log('patch-config [--out config.toml] [--address HOST] [--port N] ' +
      '[--chainload entry]... [--remove-chainload entry]...');
    return;
  }
  const output = resolve(values.out ?? 'config.toml');
  let text = existsSync(output) ? readFileSync(output, 'utf8') : '';
  if (!text && values.address === undefined) {
    throw new Error('Provide --address HOST (the file does not exist yet)');
  }
  if (values.address !== undefined && !isHostName(values.address)) {
    throw new Error('`' + values.address + '` is not a host name or IP address');
  }
  const port = values.port !== undefined ? parsePort(values.port, 'port')
    : (text ? undefined : 8080);
  if (!text) text = '# Copy beside the game executable as config.toml.\n';
  text = updatePatchConfig(text, {
    address: values.address,
    port,
    add: values.chainload ?? [],
    remove: values['remove-chainload'] ?? [],
  });
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, text, { mode: 0o644 });
  console.log('Patch config written to ' + output);
}

function serverTomlCommand(args) {
  const { values } = parseArgs({
    args,
    options: {
      out: { type: 'string' },
      region: { type: 'string' },
      title: { type: 'string' },
      bind: { type: 'string' },
      'http-port': { type: 'string' },
      'game-port': { type: 'string' },
      'admin-port': { type: 'string' },
      'advertise-host': { type: 'string' },
      'advertise-port': { type: 'string' },
      resources: { type: 'string' },
      'admin-token': { type: 'string' },
      'accept-version': { type: 'string', multiple: true },
      social: { type: 'string', multiple: true },
      'auto-create': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log('server-toml [--out open-shen.toml] [--region R] [--title T] [--bind ADDR] ' +
      '[--http-port N] [--game-port N] [--admin-port N] [--advertise-host H] ' +
      '[--advertise-port N] [--resources PATH] [--admin-token T] [--accept-version V]... ' +
      '[--social k=url]... [--auto-create]');
    return;
  }
  const options = {
    region: values.region,
    title: values.title,
    bind: values.bind,
    httpPort: parsePort(values['http-port'], 'http-port', undefined),
    gamePort: parsePort(values['game-port'], 'game-port', undefined),
    adminPort: parsePort(values['admin-port'], 'admin-port', undefined),
    advertiseHost: values['advertise-host'],
    advertisePort: parsePort(values['advertise-port'], 'advertise-port', undefined),
    resources: values.resources === undefined ? resolve('resources.zip') : resolve(values.resources),
    adminToken: values['admin-token'],
    acceptVersions: values['accept-version'],
    socials: values.social !== undefined ? socialMap(values.social) : {},
    autoCreate: values['auto-create'] ? true : undefined,
  };
  for (const key of Object.keys(options)) {
    if (options[key] === undefined) delete options[key];
  }
  // advertise-port without advertise-host still marks a remote layout.
  if (values['advertise-port'] !== undefined) options.remote = true;
  const text = openShenToml(options);
  const output = resolve(values.out ?? 'open-shen.toml');
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, text, { mode: 0o600 });
  console.log('open-shen.toml written to ' + output);
}

async function main() {
  const args = process.argv.slice(2);
  const [first] = args;
  if (first === 'help' || first === '--help' || first === '-h') {
    console.log(HELP);
    return;
  }
  if (first === undefined || first.startsWith('-') || first === 'serve') {
    return serve(first === 'serve' ? args.slice(1) : args);
  }
  if (first === 'ca') return caCommand(args.slice(1));
  if (first === 'server-json') return serverJsonCommand(args.slice(1));
  if (first === 'patch-config') return patchConfigCommand(args.slice(1));
  if (first === 'server-toml') return serverTomlCommand(args.slice(1));
  throw new Error('Unknown command: ' + first + ' (run --help)');
}

main().catch(err => {
  console.error('HoYo-Proxy:', err.message);
  process.exitCode = 1;
});
