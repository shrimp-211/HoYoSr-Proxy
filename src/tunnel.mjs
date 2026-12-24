// SPDX-License-Identifier: MPL-2.0
import { STATUS_CODES } from 'node:http';
import { once } from 'node:events';
import { connect } from 'node:net';
import { TLSSocket } from 'node:tls';
import { authority, dnsName } from './config.mjs';
import { allowed, publicLookup } from './direct.mjs';
import { via, through } from './upstream.mjs';

export const session = Symbol('CONNECT authority');
const established = 'HTTP/1.1 200 Connection Established\r\n\r\n';

export function refuse(socket, code) {
  if (!socket.destroyed && !socket.writableEnded) {
    const challenge = code === 407 ? '\r\nProxy-Authenticate: Basic realm="HoYo-Proxy"' : '';
    socket.end('HTTP/1.1 ' + code + ' ' + STATUS_CODES[code] + challenge +
      '\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    socket.setTimeout(1000, () => socket.destroy());
  }
}

function terminate(client, head, origin, rule, inner, timeout, autoContext) {
  if (!autoContext && !rule.tls.certificate.checkHost(origin.host, { subject: 'never' })) return refuse(client, 403);
  client.write(established);
  if (head.length) client.unshift(head);
  const stream = new TLSSocket(client, {
    isServer: true,
    secureContext: autoContext || rule.tls.context,
    ALPNProtocols: ['http/1.1'],
  });
  const deadline = setTimeout(() => stream.destroy(), timeout);
  stream.once('close', () => clearTimeout(deadline));
  stream.on('error', () => stream.destroy());
  stream.once('secure', () => {
    clearTimeout(deadline);
    try {
      if (stream.servername && dnsName(stream.servername) !== origin.host) return stream.destroy();
    } catch {
      return stream.destroy();
    }
    stream[session] = { origin, rule };
    inner.emit('connection', stream);
    stream.resume();
  });
}

async function relay(client, head, destination, matched, config) {
  const proxy = via(config, matched);
  const controller = new AbortController();
  const { signal } = controller;
  let upstream;
  const timer = setTimeout(() => {
    refuse(client, 504);
    controller.abort();
  }, config.timeoutMs);
  client.once('close', () => {
    controller.abort();
    upstream?.destroy();
  });
  try {
    if (proxy) upstream = await through(proxy, destination, matched, signal);
    else {
      upstream = connect({
        host: destination.host, port: destination.port,
        lookup: matched ? undefined : publicLookup, signal,
      });
      await once(upstream, 'connect', { signal });
    }
    if (signal.aborted || client.destroyed || client.writableEnded) return upstream.destroy();
    upstream.once('close', () => { if (!client.destroyed) client.end(); });
    upstream.on('error', () => client.destroy());
    client.write(established);
    if (head.length) upstream.write(head);
    upstream.setTimeout(config.timeoutMs, () => upstream.destroy());
    client.pipe(upstream).pipe(client);
  } catch (err) {
    upstream?.destroy();
    if (!signal.aborted) refuse(client, err.code === 'EPOLICY' ? 403 : 502);
  } finally {
    clearTimeout(timer);
  }
}

export function tunnel(req, client, head, config, inner) {
  client.on('error', () => client.destroy());
  client.pause();
  client.setTimeout(config.timeoutMs + 1000, () => client.destroy());
  if (req.headers['transfer-encoding'] || Number(req.headers['content-length'] || 0) !== 0) {
    return refuse(client, 400);
  }
  let origin;
  try {
    origin = authority(req.url);
  } catch {
    return refuse(client, 400);
  }
  const rule = config.match(origin.host);
  if (!rule) {
    if (!allowed(config, origin)) return refuse(client, 403);
    return relay(client, head, origin, false, config);
  }
  if (rule.tls) return terminate(client, head, origin, rule, inner, config.timeoutMs);
  if (rule.mitm) {
    if (!config.authority) return refuse(client, 502);
    let context;
    try {
      context = config.authority.contextFor(origin.host);
    } catch {
      return refuse(client, 502);
    }
    return terminate(client, head, origin, rule, inner, config.timeoutMs, context);
  }
  // Sending a TLS stream to a plaintext HTTP backend would never work.
  if (!rule.target.secure) return refuse(client, 502);
  relay(client, head, rule.target, true, config);
}
