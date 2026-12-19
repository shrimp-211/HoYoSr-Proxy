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

export function configure(input, directory = process.cwd()) {
  fields(input, ['listen', 'port', 'unmatched', 'directPorts', 'timeoutMs',
    'maxConnections', 'maxRewriteBytes', 'rules'], 'config');
  const {
    listen = '127.0.0.1', port = 7896, unmatched = 'direct', directPorts = [80, 443],
    timeoutMs = 30000, maxConnections = 128, maxRewriteBytes = 1048576, rules = [],
  } = input;
  if (!['127.0.0.1', '::1'].includes(listen)) throw new Error('listen must be 127.0.0.1 or ::1');
  if (!['direct', 'deny'].includes(unmatched)) throw new Error('unmatched must be direct or deny');
  integer(port, 0, 65535, 'port');
  integer(timeoutMs, 1000, 600000, 'timeoutMs');
  integer(maxConnections, 1, 2048, 'maxConnections');
  integer(maxRewriteBytes, 0, 8388608, 'maxRewriteBytes');
  const ports = new Set(list(directPorts, 'directPorts', p => integer(p, 1, 65535, 'directPort')));
  const byDomain = new Map();
  const targets = new Set();
  for (const rule of list(rules, 'rules', r => parseRule(r, directory))) {
    const { host, port: upstreamPort } = rule.target;
    if (['localhost', '127.0.0.1', '::1'].includes(host) && port === upstreamPort) {
      throw new Error('Target points back to the proxy');
    }
    targets.add(host);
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
  return { listen, port, unmatched, ports, timeoutMs, maxConnections, maxRewriteBytes, match };
}

export function loadConfig(path) {
  return configure(JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, '')), dirname(resolve(path)));
}
