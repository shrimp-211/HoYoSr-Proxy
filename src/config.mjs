// SPDX-License-Identifier: MPL-2.0
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { X509Certificate } from 'node:crypto';
import { createSecureContext } from 'node:tls';

function fields(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(label + ' must be an object');
  }
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) throw new Error('Unknown field: ' + label + '.' + key);
  }
}

function integer(n, min, max, label) {
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(label + ' must be an integer in [' + min + ', ' + max + ']');
  }
  return n;
}

export function dnsName(value) {
  if (typeof value !== 'string') throw new Error('Expected a DNS name');
  const h = value.toLowerCase().replace(/\.$/, '');
  if (h.length > 253 || !h.split('.').every(l => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))
      || /^[0-9.]+$/.test(h) || new URL('http://' + h).hostname !== h) {
    throw new Error('Invalid DNS name');
  }
  return h;
}

export function authority(value, defaultPort) {
  const m = typeof value === 'string' && /^(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?$/.exec(value);
  if (!m) throw new Error('Invalid authority');
  let host = m[1];
  if (host.startsWith('[')) {
    if (isIP(host.slice(1, -1)) !== 6) throw new Error('Invalid IPv6 address');
    host = new URL('http://' + host).hostname.slice(1, -1);
  } else if (!isIP(host)) {
    host = dnsName(host);
  }
  const port = integer(m[2] ? Number(m[2]) : defaultPort, 1, 65535, 'port');
  return { host, port };
}

function list(value, label, parse) {
  if (!Array.isArray(value)) throw new Error(label + ' must be an array');
  return value.map(parse);
}

function parseRule(input, directory) {
  fields(input, ['domains', 'target', 'rewriteHosts', 'forwardCredentials', 'tls', 'caFile'], 'rule');
  const domains = list(input.domains, 'domains', dnsName);
  if (!domains.length) throw new Error('Rule needs at least one domain');
  const parts = typeof input.target === 'string' && /^(https?):\/\/([^/?#]+)\/?$/.exec(input.target);
  if (!parts) throw new Error('target must be an HTTP(S) origin without path, query or credentials');
  const { host, port } = authority(parts[2], parts[1] === 'https' ? 443 : 80);
  const url = new URL(input.target);
  const target = { host, port, origin: url.origin, authority: url.host, secure: parts[1] === 'https' };
  const rewriteHosts = new Set(list(input.rewriteHosts ?? [], 'rewriteHosts', dnsName));
  const forwardCredentials = input.forwardCredentials ?? false;
  if (typeof forwardCredentials !== 'boolean') throw new Error('forwardCredentials must be boolean');
  const read = file => readFileSync(resolve(directory, file));
  if (input.caFile !== undefined) {
    if (!target.secure) throw new Error('caFile requires an HTTPS target');
    target.ca = read(input.caFile);
    new X509Certificate(target.ca);
  }
  let tls;
  if (input.tls !== undefined) {
    fields(input.tls, ['certFile', 'keyFile'], 'tls');
    const cert = read(input.tls.certFile);
    const key = read(input.tls.keyFile);
    tls = {
      certificate: new X509Certificate(cert),
      context: createSecureContext({ cert, key, minVersion: 'TLSv1.2' }),
    };
  }
  return { domains, target, rewriteHosts, forwardCredentials, tls };
}

function privateIP(ip) {
  return isIP(ip) === 4 && /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/.test(ip);
}

function secret(name, token = false) {
  if (typeof name !== 'string' || !/^[A-Z_][A-Z0-9_]*$/.test(name)) throw new Error('Invalid secret environment variable name');
  const value = process.env[name] || '';
  if (token ? !/^[!-~]{16,256}$/.test(value) : !/^[!-9;-~]{1,255}:[ -~]{1,255}$/.test(value)) {
    throw new Error('Set ' + name + (token ? ' to a 16–256 character token' : ' to username:password'));
  }
  return value;
}

function parseUpstream(input, directory, checkSelf) {
  if (input == null) return;
  fields(input, ['url', 'authEnv', 'caFile', 'scope'], 'upstream');
  const match = typeof input.url === 'string' && /^(https?|socks5):\/\/([^/?#]+)\/?$/.exec(input.url);
  if (!match) throw new Error('upstream.url must be an HTTP, HTTPS or SOCKS5 origin');
  const protocol = match[1];
  const { host, port } = authority(match[2], { http: 80, https: 443, socks5: 1080 }[protocol]);
  checkSelf(host, port);
  const scope = input.scope ?? 'all';
  if (!['all', 'matched', 'unmatched'].includes(scope)) throw new Error('Invalid upstream scope');
  const auth = input.authEnv === undefined ? undefined : secret(input.authEnv);
  let ca;
  if (input.caFile !== undefined) {
    if (protocol !== 'https') throw new Error('Upstream caFile requires HTTPS');
    ca = readFileSync(resolve(directory, input.caFile));
    new X509Certificate(ca);
  }
  return { protocol, host, port, scope, auth, ca };
}

function buildRoute(input, rules, directory, checkSelf, defaultUpstream) {
  fields(input, ['id', 'name', 'target', 'upstream'], 'server');
  const { id, name = id, upstream = defaultUpstream } = input;
  if (typeof id !== 'string' || !/^[a-zA-Z0-9_-]{1,48}$/.test(id)) throw new Error('Invalid server id');
  if (typeof name !== 'string' || !name.trim() || name.length > 80) throw new Error('Invalid server name');
  if (input.target !== undefined && !rules.some(r => r?.target === '@server')) {
    throw new Error('Server target requires a rule with target "@server"');
  }
  const byDomain = new Map();
  const targets = new Set();
  for (const item of rules) {
    const rule = parseRule(item?.target === '@server' ? { ...item, target: input.target } : item, directory);
    checkSelf(rule.target.host, rule.target.port);
    targets.add(rule.target.host);
    for (const domain of rule.domains) {
      if (byDomain.has(domain)) throw new Error('Duplicate domain: ' + domain);
      byDomain.set(domain, rule);
    }
  }
  function match(host) {
    if (targets.has(host) || isIP(host)) return;
    for (let name = host; name; ) {
      if (byDomain.has(name)) return byDomain.get(name);
      const dot = name.indexOf('.');
      if (dot < 0) return;
      name = name.slice(dot + 1);
    }
  }
  return { id, name, match, upstream: parseUpstream(upstream, directory, checkSelf) };
}

export function configure(input, directory = process.cwd()) {
  fields(input, ['listen', 'port', 'unmatched', 'directPorts', 'timeoutMs',
    'maxConnections', 'maxRewriteBytes', 'rules', 'servers', 'activeServer', 'upstream',
    'allowedClients', 'panel', 'proxyAuthEnv'], 'config');
  const {
    listen = '127.0.0.1', port = 7896, unmatched = 'direct', directPorts = [80, 443],
    timeoutMs = 30000, maxConnections = 128, maxRewriteBytes = 1048576, rules = [],
  } = input;
  const local = ['127.0.0.1', '::1'].includes(listen);
  if (!local && !privateIP(listen)) throw new Error('Bind to loopback or one private LAN/VPN IPv4 address');
  const clients = new Set(list(input.allowedClients ?? [], 'allowedClients', ip => {
    if (!privateIP(ip)) throw new Error('Use individual private client IPv4 addresses');
    return ip;
  }));
  if (!local && !clients.size) throw new Error('Non-loopback listeners require allowedClients');
  const auth = input.proxyAuthEnv === undefined ? null : secret(input.proxyAuthEnv);
  const proxyAuth = auth && 'Basic ' + Buffer.from(auth).toString('base64');
  let panel;
  if (input.panel !== undefined) {
    fields(input.panel, ['tokenEnv', 'remember'], 'panel');
    const { tokenEnv, remember = false } = input.panel;
    if (typeof remember !== 'boolean') throw new Error('panel.remember must be boolean');
    if (!local && !tokenEnv) throw new Error('Set panel.tokenEnv for LAN/VPN access');
    panel = { token: tokenEnv === undefined ? null : secret(tokenEnv, true), remember };
  }
  if (!['direct', 'deny'].includes(unmatched)) throw new Error('unmatched must be direct or deny');
  integer(port, 0, 65535, 'port');
  integer(timeoutMs, 1000, 600000, 'timeoutMs');
  integer(maxConnections, 1, 2048, 'maxConnections');
  integer(maxRewriteBytes, 0, 8388608, 'maxRewriteBytes');
  const ports = new Set(list(directPorts, 'directPorts', p => integer(p, 1, 65535, 'directPort')));
  const checkSelf = (host, targetPort) => {
    if (['localhost', '127.0.0.1', '::1', listen].includes(host) && port === targetPort) {
      throw new Error('Target points back to the proxy');
    }
  };
  if (!Array.isArray(rules)) throw new Error('rules must be an array');
  const servers = new Map();
  const entries = input.servers === undefined ? [{ id: 'default', name: '默认线路' }] : input.servers;
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > 64) throw new Error('Expected 1–64 servers');
  for (const entry of entries) {
    const route = buildRoute(entry, rules, directory, checkSelf, input.upstream);
    if (servers.has(route.id)) throw new Error('Duplicate server id');
    servers.set(route.id, route);
  }
  const activeServer = input.activeServer ?? entries[0].id;
  if (!servers.has(activeServer)) throw new Error('Invalid activeServer');
  return { listen, port, unmatched, ports, timeoutMs, maxConnections, maxRewriteBytes,
    servers, activeServer, panel, proxyAuth, clients, local, ...servers.get(activeServer) };
}

export function loadConfig(path) {
  const config = configure(JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, '')), dirname(resolve(path)));
  if (config.panel?.remember) config.statePath = resolve(path) + '.state.json';
  return config;
}
