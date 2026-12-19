// SPDX-License-Identifier: MPL-2.0
import { STATUS_CODES } from 'node:http';
import { connect } from 'node:net';
import { TLSSocket } from 'node:tls';
import { authority, dnsName } from './config.mjs';
import { allowed, publicLookup } from './direct.mjs';

export const session = Symbol('CONNECT authority');
const established = 'HTTP/1.1 200 Connection Established\r\n\r\n';

export function refuse(socket, code) {
  if (!socket.destroyed && !socket.writableEnded) {
    socket.end('HTTP/1.1 ' + code + ' ' + STATUS_CODES[code] +
      '\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    socket.setTimeout(1000, () => socket.destroy());
  }
}

function terminate(client, head, origin, rule, inner, timeout) {
  if (!rule.tls.certificate.checkHost(origin.host, { subject: 'never' })) return refuse(client, 403);
  client.write(established);
  if (head.length) client.unshift(head);
  const stream = new TLSSocket(client, {
    isServer: true,
    secureContext: rule.tls.context,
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

function relay(client, head, destination, direct, timeout) {
  const upstream = connect({
    host: destination.host, port: destination.port,
    lookup: direct ? publicLookup : undefined,
  });
  let ready = false;
  const timer = setTimeout(() => {
    if (!ready) refuse(client, 504);
    upstream.destroy();
  }, timeout);
  upstream.once('close', () => {
    clearTimeout(timer);
    if (ready && !client.destroyed) client.end();
  });
  client.once('close', () => upstream.destroy());
  upstream.on('error', err => {
    if (ready) client.destroy();
    else refuse(client, err.code === 'EPOLICY' ? 403 : 502);
  });
  upstream.once('connect', () => {
    clearTimeout(timer);
    if (client.destroyed || client.writableEnded) return upstream.destroy();
    ready = true;
    client.write(established);
    if (head.length) upstream.write(head);
    upstream.setTimeout(timeout, () => upstream.destroy());
    client.pipe(upstream).pipe(client);
  });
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
    return relay(client, head, origin, true, config.timeoutMs);
  }
  if (rule.tls) return terminate(client, head, origin, rule, inner, config.timeoutMs);
  // Sending a TLS stream to a plaintext HTTP backend would never work.
  if (!rule.target.secure) return refuse(client, 502);
  relay(client, head, rule.target, false, config.timeoutMs);
}
