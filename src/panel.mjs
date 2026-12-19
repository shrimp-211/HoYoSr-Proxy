// SPDX-License-Identifier: MPL-2.0
import { readFileSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import { timingSafeEqual, randomUUID } from 'node:crypto';

const assets = new Map([
  ['/', ['text/html', 'index.html']],
  ['/panel.css', ['text/css', 'panel.css']],
  ['/panel.js', ['text/javascript', 'panel.js']],
]);

function equal(value, expected) {
  const a = Buffer.from(value ?? '');
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function authorized(req, config) {
  return !config.proxyAuth || equal(req.headers['proxy-authorization'], config.proxyAuth);
}

function save(path, selections) {
  if (!path) return;
  const temp = path + '.' + randomUUID();
  try {
    writeFileSync(temp, JSON.stringify(Object.fromEntries(selections)) + '\n', { flag: 'wx', mode: 0o600 });
    renameSync(temp, path);
  } finally {
    rmSync(temp, { force: true });
  }
}

export function controls(config) {
  const { servers, activeServer, listen, statePath, panel, clients, local } = config;
  const selections = new Map();
  const tunnels = new Map();
  const permits = ip => local ? ip === listen : clients.has(ip);
  if (statePath) {
    try {
      const state = JSON.parse(readFileSync(statePath, 'utf8'));
      for (const [ip, id] of Object.entries(state)) {
        if (permits(ip) && servers.has(id)) selections.set(ip, id);
      }
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
  }
  const files = new Map();
  if (panel) {
    for (const [path, [type, name]] of assets) {
      files.set(path, { type, data: readFileSync(new URL('../web/' + name, import.meta.url)) });
    }
  }
  const options = [...servers.values()].map(({ id, name, upstream }) => ({
    id, name, protocol: upstream?.protocol || 'direct', scope: upstream?.scope || null,
  }));
  const current = ip => selections.get(ip) ?? activeServer;
  function track(socket) {
    const ip = socket.remoteAddress;
    const group = tunnels.get(ip) ?? new Set();
    tunnels.set(ip, group);
    group.add(socket);
    socket.once('close', () => {
      group.delete(socket);
      if (!group.size && tunnels.get(ip) === group) tunnels.delete(ip);
    });
  }
  function switchTo(ip, id) {
    if (id === current(ip)) return;
    const next = new Map(selections).set(ip, id);
    save(statePath, next);
    selections.set(ip, id);
    // Existing TLS connections cannot be moved to a different destination.
    for (const s of tunnels.get(ip) ?? []) s.destroy();
    tunnels.delete(ip);
  }
  function handle(req, res) {
    if (!panel) return false;
    const ip = req.socket.remoteAddress;
    const host = (listen === '::1' ? '[::1]' : listen) + ':' + req.socket.localPort;
    const origin = 'http://' + host;
    const path = req.url.startsWith(origin + '/') ? req.url.slice(origin.length) : req.url;
    if (!path.startsWith('/') || req.headers.host !== host) return false;
    const send = (status, body = '', type = 'text/plain') => {
      res.writeHead(status, {
        'Content-Type': type + '; charset=utf-8', 'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "default-src 'none'; img-src data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      });
      res.end(body);
      return true;
    };
    if (req.headers['transfer-encoding'] || Number(req.headers['content-length'] || 0)) return send(400);
    const asset = files.get(path);
    if (asset && req.method === 'GET') return send(200, asset.data, asset.type);
    if (req.headers['x-hoyosr'] !== 'panel' || (req.headers.origin && req.headers.origin !== origin)) {
      return send(403);
    }
    if (panel.token && !equal(req.headers.authorization, 'Bearer ' + panel.token)) return send(401);
    const match = /^\/api\/select\/([a-zA-Z0-9_-]{1,48})$/.exec(path);
    if (match && req.method === 'POST') {
      if (!servers.has(match[1])) return send(404);
      try { switchTo(ip, match[1]); } catch { return send(500); }
    } else if (req.method !== 'GET' || path !== '/api/status') return send(404);
    return send(200, JSON.stringify({
      address: host, client: ip, active: current(ip), servers: options,
      remember: Boolean(statePath), connections: tunnels.get(ip)?.size || 0,
    }), 'application/json');
  }
  return {
    track, permits, handle,
    route: socket => ({ ...config, ...servers.get(current(socket.remoteAddress)) }),
  };
}
