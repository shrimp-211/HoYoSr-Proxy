// SPDX-License-Identifier: MPL-2.0
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { X509Certificate } from 'node:crypto';
import { createSecureContext } from 'node:tls';
import { DEFAULT_RSA_KEY, DEFAULT_REDIRECT_DOMAINS, DEFAULT_WEB_HOSTS } from './patch.mjs';
import {
  SOCIAL_KEYS, isRsa2048Pem, isRsaKeyValue, normalizeOrigin, publicKeyPemFrom, webLink,
} from './openshen.mjs';

const PATCH_PROXY = Symbol('patchProxy rule');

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

function hostSet(value, label, fallback) {
  if (value === undefined) return new Set(fallback ?? []);
  if (typeof value === 'string') {
    return new Set(value.split(/[,\r\n]+/).map(item => item.trim()).filter(Boolean).map(dnsName));
  }
  return new Set(list(value, label, dnsName));
}

function parsePatch(input, directory, defaults, label) {
  if (input === undefined) return { rsaKey: null, rewriteHosts: new Set(), ec2bFile: null };
  fields(input, ['rsaPatch', 'rsaKey', 'webRedirect', 'webHosts', 'ec2bFile'], label);
  const { rsaPatch, rsaKey, webRedirect, webHosts, ec2bFile } = input;
  if (rsaPatch !== undefined && typeof rsaPatch !== 'boolean') throw new Error(label + '.rsaPatch must be boolean');
  if (rsaKey !== undefined && (typeof rsaKey !== 'string' || !rsaKey.trim())) {
    throw new Error(label + '.rsaKey must be a non-empty string');
  }
  const rsaEnabled = rsaPatch !== undefined ? rsaPatch
    : (rsaKey !== undefined ? true : (defaults.rsaPatch ?? false));
  if (!rsaEnabled && rsaKey !== undefined) throw new Error(label + ': rsaPatch false conflicts with rsaKey');
  const rsaKeyResolved = rsaEnabled ? (rsaKey ?? defaults.rsaKey ?? DEFAULT_RSA_KEY) : null;

  if (webRedirect !== undefined && typeof webRedirect !== 'boolean') {
    throw new Error(label + '.webRedirect must be boolean');
  }
  const redirect = webRedirect !== undefined ? webRedirect
    : (webHosts !== undefined ? true : (defaults.webRedirect ?? false));
  if (!redirect && webHosts !== undefined) throw new Error(label + ': webRedirect false conflicts with webHosts');
  const rewriteHosts = redirect
    ? hostSet(webHosts, label + '.webHosts', defaults.webHosts ?? DEFAULT_WEB_HOSTS)
    : new Set();

  let ec2b = null;
  if (ec2bFile !== undefined) {
    if (typeof ec2bFile !== 'string' || !ec2bFile.trim()) {
      throw new Error(label + '.ec2bFile must be a non-empty path');
    }
    ec2b = resolve(directory, ec2bFile);
  }
  return { rsaKey: rsaKeyResolved, rewriteHosts, ec2bFile: ec2b };
}

function parseAuthority(input, directory) {
  const ca = input ?? {};
  fields(ca, ['certFile', 'keyFile', 'commonName', 'organization'], 'ca');
  for (const key of ['certFile', 'keyFile']) {
    if (ca[key] !== undefined && (typeof ca[key] !== 'string' || !ca[key].trim())) {
      throw new Error('ca.' + key + ' must be a non-empty path');
    }
  }
  const commonName = ca.commonName ?? 'HoYo-Proxy CA';
  const organization = ca.organization ?? 'HoYo-Proxy';
  if (typeof commonName !== 'string' || !commonName.trim() || commonName.length > 64) {
    throw new Error('ca.commonName must be a non-empty string up to 64 characters');
  }
  if (typeof organization !== 'string' || organization.length > 64) {
    throw new Error('ca.organization must be a string up to 64 characters');
  }
  return {
    certFile: resolve(directory, ca.certFile ?? 'patch/hoyo-ca.pem'),
    keyFile: resolve(directory, ca.keyFile ?? 'patch/hoyo-ca-key.pem'),
    commonName, organization,
  };
}

function parsePatchServer(input, directory, hasPatchProxy, proxy) {
  fields(input, ['sdkServer', 'dispatchServer', 'dispatchKey', 'dispatchKeyFile', 'sdkKey', 'socials',
    'listen', 'port', 'allowedClients'], 'patchServer');
  const dedicated = input.listen !== undefined || input.port !== undefined;
  const listen = input.listen ?? proxy.listen;
  if (typeof listen !== 'string') throw new Error('patchServer.listen must be a loopback or private IPv4 address');
  const local = ['127.0.0.1', '::1'].includes(listen);
  if (!local && !privateIP(listen)) {
    throw new Error('patchServer.listen must be loopback or one private LAN/VPN IPv4 address');
  }
  const port = input.port === undefined ? proxy.port : integer(input.port, 0, 65535, 'patchServer.port');
  if (dedicated && port !== 0 && listen === proxy.listen && port === proxy.port) {
    throw new Error('patchServer must use a different port or address from the proxy listener ' +
      '(set patchServer.listen or patchServer.port, or omit both to share the proxy port)');
  }
  const clients = input.allowedClients === undefined ? null
    : new Set(list(input.allowedClients, 'patchServer.allowedClients', ip => {
      if (!privateIP(ip)) throw new Error('Use individual private client IPv4 addresses');
      return ip;
    }));
  if (dedicated && !local && !clients?.size) {
    throw new Error('Non-loopback patchServer.listen requires patchServer.allowedClients');
  }
  if (local && input.allowedClients !== undefined) {
    throw new Error('patchServer.allowedClients requires a non-loopback listen address');
  }
  const origin = (value, label) => {
    if (value === '@target') {
      if (!hasPatchProxy) throw new Error('patchServer.' + label + ' "@target" requires patchProxy');
      return '@target';
    }
    if (typeof value !== 'string') throw new Error('patchServer.' + label + ' must be an origin or "@target"');
    try {
      return normalizeOrigin(value);
    } catch (err) {
      throw new Error('patchServer.' + label + ': ' + err.message);
    }
  };
  const sdkServer = origin(input.sdkServer ?? '@target', 'sdkServer');
  const dispatchServer = origin(input.dispatchServer ?? '@target', 'dispatchServer');
  let sdkKey = null;
  if (input.sdkKey !== undefined) {
    if (!isRsaKeyValue(input.sdkKey)) throw new Error('patchServer.sdkKey must be an <RSAKeyValue> XML key');
    sdkKey = input.sdkKey;
  }
  if (input.dispatchKey !== undefined && input.dispatchKeyFile !== undefined) {
    throw new Error('Set only one of patchServer.dispatchKey and patchServer.dispatchKeyFile');
  }
  let dispatchKeyPem = null;
  let dispatchKeyFile;
  if (input.dispatchKey !== undefined) {
    if (typeof input.dispatchKey !== 'string' || !isRsa2048Pem(input.dispatchKey)) {
      throw new Error('patchServer.dispatchKey must be an RSA-2048 SPKI PEM public key');
    }
    dispatchKeyPem = input.dispatchKey.trim() + '\n';
  } else if (input.dispatchKeyFile !== undefined) {
    if (typeof input.dispatchKeyFile !== 'string' || !input.dispatchKeyFile.trim()) {
      throw new Error('patchServer.dispatchKeyFile must be a non-empty path');
    }
    dispatchKeyFile = resolve(directory, input.dispatchKeyFile);
    let pem;
    try {
      pem = publicKeyPemFrom(readFileSync(dispatchKeyFile, 'utf8'));
    } catch (err) {
      throw new Error('patchServer.dispatchKeyFile: ' + err.message);
    }
    if (!isRsa2048Pem(pem)) throw new Error('patchServer.dispatchKeyFile must hold an RSA-2048 key');
    dispatchKeyPem = pem;
  } else {
    dispatchKeyFile = resolve(directory, 'patch/dispatch-key.pem');
  }
  const socials = {};
  if (input.socials !== undefined) {
    if (!input.socials || typeof input.socials !== 'object' || Array.isArray(input.socials)) {
      throw new Error('patchServer.socials must be an object');
    }
    for (const [key, value] of Object.entries(input.socials)) {
      if (!SOCIAL_KEYS.includes(key)) throw new Error('Unknown social network: ' + key);
      if (typeof value !== 'string') throw new Error('patchServer.socials.' + key + ' must be a string');
      if (value === '') continue;
      const link = webLink(value);
      if (!link) throw new Error('patchServer.socials.' + key + ' must be an http(s) link without user info');
      socials[key] = link;
    }
  }
  return {
    sdkServer, dispatchServer, sdkKey, dispatchKeyPem, dispatchKeyFile, socials,
    dedicated, listen, port, clients, local,
  };
}

function parseRule(input, directory) {
  fields(input, ['domains', 'target', 'rewriteHosts', 'forwardCredentials', 'tls', 'caFile', 'mitm', 'patch'], 'rule');
  const domains = list(input.domains, 'domains', dnsName);
  if (!domains.length) throw new Error('Rule needs at least one domain');
  const parts = typeof input.target === 'string' && /^(https?):\/\/([^/?#]+)\/?$/.exec(input.target);
  if (!parts) throw new Error('target must be an HTTP(S) origin without path, query or credentials');
  const { host, port } = authority(parts[2], parts[1] === 'https' ? 443 : 80);
  const url = new URL(input.target);
  const target = { host, port, origin: url.origin, authority: url.host, secure: parts[1] === 'https' };
  const forwardCredentials = input.forwardCredentials ?? false;
  if (typeof forwardCredentials !== 'boolean') throw new Error('forwardCredentials must be boolean');
  const mitm = input.mitm ?? false;
  if (typeof mitm !== 'boolean') throw new Error('mitm must be boolean');
  if (mitm && input.tls !== undefined) throw new Error('A rule cannot set both mitm and tls');
  const patch = parsePatch(input.patch, directory, {}, 'rule.patch');
  const rewriteHosts = new Set([
    ...list(input.rewriteHosts ?? [], 'rewriteHosts', dnsName),
    ...patch.rewriteHosts,
  ]);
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
  return {
    domains, target, rewriteHosts, forwardCredentials, tls, mitm,
    rsaKey: patch.rsaKey, ec2bFile: patch.ec2bFile,
  };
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

function buildRoute(input, rules, directory, checkSelf, defaultUpstream, patchRule) {
  fields(input, ['id', 'name', 'target', 'upstream'], 'server');
  const { id, name = id, upstream = defaultUpstream } = input;
  if (typeof id !== 'string' || !/^[a-zA-Z0-9_-]{1,48}$/.test(id)) throw new Error('Invalid server id');
  if (typeof name !== 'string' || !name.trim() || name.length > 80) throw new Error('Invalid server name');
  const allRules = patchRule ? [...rules, patchRule] : rules;
  if (input.target !== undefined && !allRules.some(r => r?.target === '@server')) {
    throw new Error('Server target requires a rule with target "@server"');
  }
  const byDomain = new Map();
  const targets = new Set();
  let mitm = false;
  let patchTarget;
  for (const item of allRules) {
    const rule = parseRule(item?.target === '@server' ? { ...item, target: input.target } : item, directory);
    checkSelf(rule.target.host, rule.target.port);
    targets.add(rule.target.host);
    if (rule.mitm) mitm = true;
    if (item?.[PATCH_PROXY]) patchTarget = rule.target;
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
  return {
    id, name, match, mitm, patchTarget,
    upstream: parseUpstream(upstream, directory, checkSelf),
  };
}

export function configure(input, directory = process.cwd()) {
  fields(input, ['listen', 'port', 'unmatched', 'directPorts', 'timeoutMs',
    'maxConnections', 'maxRewriteBytes', 'rules', 'servers', 'activeServer', 'upstream',
    'allowedClients', 'panel', 'proxyAuthEnv', 'ca', 'patchProxy', 'patchServer'], 'config');
  const {
    listen = '127.0.0.1', port = 7896, unmatched = 'direct', directPorts = [80, 443],
    timeoutMs = 30000, maxConnections = 128, rules = [],
  } = input;
  const ca = parseAuthority(input.ca, directory);
  if (!Array.isArray(rules)) throw new Error('rules must be an array');
  const maxRewriteBytes = input.maxRewriteBytes ??
    (input.patchProxy !== undefined || rules.some(r => r?.patch !== undefined) ? 8388608 : 1048576);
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
  let patchRule;
  let patchProxy;
  if (input.patchProxy !== undefined) {
    const proxy = input.patchProxy;
    fields(proxy, ['target', 'domains', 'rsaPatch', 'rsaKey', 'webRedirect', 'webHosts',
      'ec2bFile', 'forwardCredentials'], 'patchProxy');
    const domains = list(proxy.domains ?? DEFAULT_REDIRECT_DOMAINS, 'patchProxy.domains', dnsName);
    if (!domains.length) throw new Error('patchProxy needs at least one domain');
    const forwardCredentials = proxy.forwardCredentials ?? true;
    if (typeof forwardCredentials !== 'boolean') throw new Error('patchProxy.forwardCredentials must be boolean');
    patchRule = {
      domains, target: proxy.target, mitm: true, forwardCredentials,
      patch: {
        rsaPatch: proxy.rsaPatch ?? true, rsaKey: proxy.rsaKey,
        webRedirect: proxy.webRedirect ?? true, webHosts: proxy.webHosts,
        ec2bFile: proxy.ec2bFile,
      },
      [PATCH_PROXY]: true,
    };
    patchProxy = { target: proxy.target, domains };
  }
  const patchServer = input.patchServer === undefined ? undefined
    : parsePatchServer(input.patchServer, directory, patchProxy !== undefined, { listen, port });
  const servers = new Map();
  const entries = input.servers === undefined ? [{ id: 'default', name: '默认线路' }] : input.servers;
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > 64) throw new Error('Expected 1–64 servers');
  for (const entry of entries) {
    const route = buildRoute(entry, rules, directory, checkSelf, input.upstream, patchRule);
    if (servers.has(route.id)) throw new Error('Duplicate server id');
    servers.set(route.id, route);
  }
  const activeServer = input.activeServer ?? entries[0].id;
  if (!servers.has(activeServer)) throw new Error('Invalid activeServer');
  const usesCa = [...servers.values()].some(route => route.mitm);
  return { listen, port, unmatched, ports, timeoutMs, maxConnections, maxRewriteBytes,
    servers, activeServer, panel, proxyAuth, clients, local, ca, patchProxy, patchServer, usesCa,
    ...servers.get(activeServer) };
}

export function loadConfig(path) {
  const config = configure(JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, '')), dirname(resolve(path)));
  if (config.panel?.remember) config.statePath = resolve(path) + '.state.json';
  return config;
}
