// SPDX-License-Identifier: MPL-2.0
import http from 'node:http';
import https from 'node:https';
import { once } from 'node:events';
import { authorized, controls } from './panel.mjs';
import { via, through, secureSocket } from './upstream.mjs';
import { authority } from './config.mjs';
import { allowed, publicLookup } from './direct.mjs';
import { endToEnd, noTransform, respond } from './response.mjs';
import { refuse, session, tunnel } from './tunnel.mjs';
import { createAuthority } from './x509.mjs';
import { isGatewayPath } from './patch.mjs';
import {
  isPatchPath, patchClientPermitted, preparePatchServer, servePatchServer,
} from './patch-server.mjs';

function fail(res, code) {
  if (res.destroyed || res.writableEnded) return;
  if (res.headersSent) return res.destroy();
  res.writeHead(code, { 'content-length': 0, connection: 'close' });
  res.end();
}

function route(req, config) {
  const secure = req.socket[session];
  if (req.url.includes('#') || req.url.includes('\\')) throw new Error('Invalid URL');
  if (secure) {
    const { host, port } = authority(req.headers.host, 443);
    if (!req.url.startsWith('/') || host !== secure.origin.host || port !== secure.origin.port) {
      throw new Error('Mismatched CONNECT authority');
    }
    return { rule: secure.rule, target: secure.rule.target, path: req.url };
  }

  // Accept only absolute-form requests on the public-facing proxy socket.
  // Keep the original path bytes, including escaped slashes, dots and queries.
  const parts = /^http:\/\/([^/?#]+)(.*)$/i.exec(req.url);
  if (!parts) throw new Error('Expected absolute HTTP URL');
  const origin = authority(parts[1], 80);
  const rule = config.match(origin.host);
  if (!rule && !allowed(config, origin)) return;
  const target = rule?.target ?? { ...origin, authority: parts[1], secure: false };
  const path = parts[2].startsWith('/') ? parts[2] : '/' + parts[2];
  return { rule, target, path };
}

function forward(req, res, config, agents, state) {
  let result;
  try {
    result = route(req, config);
  } catch {
    return fail(res, 400);
  }
  if (!result) return fail(res, 403);
  const { rule, target, path } = result;
  const headers = endToEnd(req.headers);
  headers.host = target.authority;
  if (rule && !rule.forwardCredentials) {
    delete headers.authorization;
    delete headers.cookie;
  }
  const limit = noTransform(req.headers) ? 0 : config.maxRewriteBytes;
  const capturePending = Boolean(rule?.ec2bFile) && !state.ec2bDone && isGatewayPath(path);
  if ((limit && rule && (rule.rewriteHosts.size || rule.rsaKey)) || capturePending) {
    headers['accept-encoding'] = 'identity';
  }
  const transport = target.secure ? https : http;
  const options = {
    hostname: target.host, port: target.port, path, headers, method: req.method,
    lookup: rule ? undefined : publicLookup,
    agent: rule ? (target.secure ? agents.https : agents.http) : agents.direct,
    ca: target.ca, rejectUnauthorized: true,
  };
  const proxy = via(config, Boolean(rule));
  const controller = new AbortController();
  if (proxy) {
    // A dedicated socket prevents pooled connections crossing profile boundaries.
    delete options.agent;
    options.createConnection = (_options, done) => {
      through(proxy, target, Boolean(rule), controller.signal).then(socket => {
        if (controller.signal.aborted) {
          socket.destroy();
          throw new Error('Cancelled');
        }
        return target.secure ? secureSocket(socket, target) : socket;
      }).then(socket => done(null, socket), done);
    };
  }
  let out;
  try {
    out = transport.request(options);
  } catch {
    return fail(res, 400);
  }
  let incoming;
  const timer = setTimeout(() => {
    controller.abort();
    fail(res, 504);
    out.destroy();
  }, config.timeoutMs);
  out.once('close', () => clearTimeout(timer));
  out.on('error', err => fail(res, err.code === 'EPOLICY' ? 403 : 502));
  out.once('response', upstream => {
    clearTimeout(timer);
    incoming = upstream;
    upstream.on('error', () => fail(res, 502));
    const capture = capturePending ? { file: rule.ec2bFile, state } : null;
    respond(upstream, res, req, rule, limit, capture).catch(() => {
      upstream.destroy();
      fail(res, 502);
    });
  });
  out.setTimeout(config.timeoutMs, () => {
    controller.abort();
    fail(res, 504);
    out.destroy();
  });
  res.once('close', () => {
    if (!res.writableFinished || !req.complete) {
      controller.abort();
      incoming?.destroy();
      out.destroy();
    }
  });
  req.on('error', () => out.destroy());
  req.pipe(out);
}

export async function start(config) {
  const { maxConnections, timeoutMs } = config;
  preparePatchServer(config);
  if (config.usesCa) config.authority = createAuthority(config.ca);
  const state = { ec2bDone: false };
  const control = controls(config);
  const agentOptions = {
    keepAlive: true, maxTotalSockets: maxConnections, maxFreeSockets: 8, timeout: timeoutMs,
  };
  const agents = {
    direct: new http.Agent(agentOptions),
    http: new http.Agent(agentOptions),
    https: new https.Agent(agentOptions),
  };
  const sockets = new Set();
  let active = 0;
  let stopping = false;
  const handler = (req, res) => {
    if (stopping || active >= maxConnections) return fail(res, 503);
    const routed = control.route(req.socket);
    if (!req.socket[session]) {
      if (!control.permits(req.socket.remoteAddress)) return fail(res, 403);
      const patchServer = config.patchServer;
      if (patchServer && !patchServer.dedicated && isPatchPath(req.url)) {
        // Patch clients have their own access policy, separate from proxy clients.
        if (!patchClientPermitted(patchServer, req.socket.remoteAddress)) return fail(res, 403);
        if (servePatchServer(req, res, routed)) return;
      }
      if (control.handle(req, res)) return;
      if (!authorized(req, config)) {
        res.setHeader('Proxy-Authenticate', 'Basic realm="HoYo-Proxy"');
        return fail(res, 407);
      }
    }
    active++;
    res.once('close', () => active--);
    forward(req, res, routed, agents, state);
  };
  const options = {
    headersTimeout: Math.min(timeoutMs, 15000), requestTimeout: timeoutMs,
    keepAliveTimeout: Math.min(timeoutMs, 5000), maxHeaderSize: 32768,
  };
  const server = http.createServer(options, handler);
  const inner = http.createServer(options, handler);
  for (const listener of [server, inner]) {
    // Give upstream timers time to send a 504 before closing an idle client.
    listener.setTimeout(timeoutMs + 1000, socket => socket.destroy());
    listener.maxRequestsPerSocket = 500;
    listener.on('upgrade', (_req, socket) => refuse(socket, 501));
    listener.on('clientError', (_err, socket) => socket.destroy());
  }
  server.maxConnections = maxConnections;
  server.on('connection', socket => {
    if (!control.permits(socket.remoteAddress)) return socket.destroy();
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  server.on('connect', (req, socket, head) => {
    if (!control.permits(socket.remoteAddress)) return socket.destroy();
    if (!authorized(req, config)) return refuse(socket, 407);
    control.track(socket);
    tunnel(req, socket, head, control.route(socket), inner);
  });
  inner.on('connect', (_req, socket) => refuse(socket, 403));

  // A dedicated listener serves only the patch client's discovery endpoints,
  // keeping proxy clients and patch clients on separate ports and allowlists.
  const dedicated = config.patchServer?.dedicated ? config.patchServer : null;
  let patchListener;
  if (dedicated) {
    patchListener = http.createServer(options, (req, res) => {
      if (stopping) return fail(res, 503);
      if (!patchClientPermitted(dedicated, req.socket.remoteAddress)) return fail(res, 403);
      if (!servePatchServer(req, res, control.route(req.socket))) return fail(res, 400);
    });
    patchListener.setTimeout(timeoutMs + 1000, socket => socket.destroy());
    patchListener.maxRequestsPerSocket = 500;
    patchListener.on('upgrade', (_req, socket) => refuse(socket, 501));
    patchListener.on('clientError', (_err, socket) => socket.destroy());
    patchListener.maxConnections = maxConnections;
    patchListener.on('connection', socket => {
      if (!patchClientPermitted(dedicated, socket.remoteAddress)) return socket.destroy();
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
    patchListener.on('connect', (_req, socket) => refuse(socket, 405));
  }
  server.listen(config.port, config.listen);
  await once(server, 'listening');
  if (patchListener) {
    patchListener.listen(dedicated.port, dedicated.listen);
    await once(patchListener, 'listening');
  }

  let closing;
  return {
    address: server.address(),
    patchAddress: config.patchServer ? (patchListener ? patchListener.address() : server.address()) : null,
    close(graceMs = 0) {
      if (closing) return closing;
      stopping = true;
      closing = new Promise(resolve => {
        const timer = setTimeout(() => {
          for (const socket of sockets) socket.destroy();
        }, graceMs);
        let pending = patchListener ? 2 : 1;
        const done = () => {
          if (--pending > 0) return;
          clearTimeout(timer);
          for (const agent of Object.values(agents)) agent.destroy();
          resolve();
        };
        server.close(done);
        if (patchListener) patchListener.close(done);
      });
      return closing;
    },
  };
}
