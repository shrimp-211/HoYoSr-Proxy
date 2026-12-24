// SPDX-License-Identifier: MPL-2.0
// "Server mode": serves the Open Shen client patch's discovery endpoints
// (/server.json and /healthz) from the proxy's own listener.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { generateRsaKeyPair, isRsa2048Pem, publicKeyPemFrom } from './openshen.mjs';

export function preparePatchServer(config) {
  const server = config.patchServer;
  if (!server || server.dispatchKeyPem) return;
  const file = server.dispatchKeyFile;
  let publicPem;
  if (existsSync(file)) {
    publicPem = publicKeyPemFrom(readFileSync(file, 'utf8'));
  } else {
    const pair = generateRsaKeyPair();
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, pair.privateKeyPem, { mode: 0o600 });
    publicPem = pair.publicKeyPem;
  }
  if (!isRsa2048Pem(publicPem)) throw new Error('patchServer dispatch key must be an RSA-2048 key');
  server.dispatchKeyPem = publicPem;
}

export function serverJsonDocument(routed) {
  const server = routed.patchServer;
  const target = routed.patchTarget?.origin;
  const resolve = value => {
    if (value !== '@target') return value;
    if (!target) throw new Error('patchServer "@target" has no patchProxy target');
    return target;
  };
  const doc = {
    sdkServer: resolve(server.sdkServer),
    dispatchServer: resolve(server.dispatchServer),
  };
  if (server.sdkKey) doc.sdkKey = server.sdkKey;
  doc.dispatchKey = server.dispatchKeyPem;
  if (server.socials && Object.keys(server.socials).length) doc.socials = server.socials;
  return doc;
}

function send(req, res, status, body, type, extra = {}) {
  const payload = Buffer.from(body);
  res.writeHead(status, {
    'Content-Type': type,
    'Content-Length': payload.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extra,
  });
  res.end(req.method === 'HEAD' ? undefined : payload);
}

// Whether a request is for the patch client (Open Shen client patch) discovery
// endpoints, as opposed to a proxy client's CONNECT or absolute-form request.
export function isPatchPath(url) {
  if (typeof url !== 'string' || !url.startsWith('/')) return false;
  const path = url.split('?')[0];
  return path === '/healthz' || path === '/server.json';
}

// Access policy for patch clients, separate from the proxy clients' policy.
export function patchClientPermitted(server, ip) {
  if (server.local) return ip === server.listen;
  if (server.clients) return server.clients.has(ip);
  return true;
}

// Handles origin-form GET/HEAD /healthz and /server.json. Returns true when it
// answered the request.
export function servePatchServer(req, res, routed) {
  if (!routed.patchServer) return false;
  if (!isPatchPath(req.url)) return false;
  const path = req.url.split('?')[0];
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    send(req, res, 405, 'Method Not Allowed\n', 'text/plain; charset=utf-8', { Allow: 'GET, HEAD' });
    return true;
  }
  if (path === '/healthz') {
    send(req, res, 200, 'ok\n', 'text/plain; charset=utf-8');
    return true;
  }
  let text;
  try {
    text = JSON.stringify(serverJsonDocument(routed), null, 2) + '\n';
  } catch (err) {
    send(req, res, 503, JSON.stringify({ error: err.message }) + '\n', 'application/json; charset=utf-8');
    return true;
  }
  send(req, res, 200, text, 'application/json; charset=utf-8');
  return true;
}
