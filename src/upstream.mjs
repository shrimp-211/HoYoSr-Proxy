// SPDX-License-Identifier: MPL-2.0
import net from 'node:net';
import tls from 'node:tls';
import { once } from 'node:events';
import { publicLookup } from './direct.mjs';

export function via(config, matched) {
  const proxy = config.upstream;
  if (!proxy || (proxy.scope === 'matched' && !matched) || (proxy.scope === 'unmatched' && matched)) return;
  return proxy;
}

function checkedDestination(host, matched) {
  if (matched || net.isIP(host)) return host;
  return new Promise((resolve, reject) => publicLookup(host, { all: true }, (err, records) => {
    if (err) return reject(err);
    resolve((records.find(r => r.family === 4) || records[0]).address);
  }));
}

export function secureSocket(socket, { host, ca }) {
  return tls.connect({
    socket, host, ca, rejectUnauthorized: true, minVersion: 'TLSv1.2',
    servername: net.isIP(host) ? undefined : host, ALPNProtocols: ['http/1.1'],
  });
}

// Read exactly one frame. Bytes beyond the handshake belong to the caller.
function receive(socket, count) {
  return new Promise((resolve, reject) => {
    const clean = () => {
      socket.off('readable', read);
      socket.off('close', closed);
      socket.off('end', closed);
      socket.off('error', closed);
    };
    const closed = () => { clean(); reject(new Error('Upstream closed during negotiation')); };
    function read() {
      const frame = socket.read(count);
      if (frame) { clean(); resolve(frame); }
      else if (socket.destroyed || socket.readableEnded) closed();
    }
    socket.on('readable', read);
    socket.once('close', closed);
    socket.once('end', closed);
    socket.once('error', closed);
    read();
  });
}

async function httpConnect(socket, host, port, auth) {
  const addr = (net.isIP(host) === 6 ? '[' + host + ']' : host) + ':' + port;
  const header = auth ? 'Proxy-Authorization: Basic ' + Buffer.from(auth).toString('base64') + '\r\n' : '';
  socket.write('CONNECT ' + addr + ' HTTP/1.1\r\nHost: ' + addr + '\r\n' + header + '\r\n');
  let buf = Buffer.alloc(0);
  for (;;) {
    buf = Buffer.concat([buf, await receive(socket, socket.readableLength || 1)]);
    const end = buf.indexOf('\r\n\r\n');
    if (end > 16384 || (end < 0 && buf.length > 16384)) throw new Error('Upstream headers too large');
    if (end < 0) continue;
    if (!/^HTTP\/1\.[01] 2\d\d(?: |\r)/.test(buf.toString('latin1', 0, end + 2))) {
      throw new Error('Upstream rejected CONNECT');
    }
    if (buf.length > end + 4) socket.unshift(buf.subarray(end + 4));
    return;
  }
}

function socksAddress(host) {
  if (net.isIPv4(host)) return Buffer.from([1, ...host.split('.').map(Number)]);
  if (net.isIPv6(host)) {
    const [left, right = ''] = new URL('http://[' + host + ']').hostname.slice(1, -1).split('::');
    const words = part => part ? part.split(':') : [];
    const a = words(left), b = words(right);
    const bytes = Buffer.alloc(17);
    bytes[0] = 4;
    a.forEach((word, i) => bytes.writeUInt16BE(parseInt(word, 16), 1 + 2 * i));
    b.forEach((word, i) => bytes.writeUInt16BE(parseInt(word, 16), 1 + 2 * (8 - b.length + i)));
    return bytes;
  }
  return Buffer.concat([Buffer.from([3, host.length]), Buffer.from(host)]);
}

async function socksConnect(socket, host, port, auth) {
  const method = auth ? 2 : 0;
  socket.write(Buffer.from([5, 1, method]));
  const choice = await receive(socket, 2);
  if (choice[0] !== 5 || choice[1] !== method) throw new Error('Unsupported SOCKS5 method');
  if (auth) {
    const sep = auth.indexOf(':');
    const user = Buffer.from(auth.slice(0, sep)), password = Buffer.from(auth.slice(sep + 1));
    socket.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([password.length]), password]));
    const reply = await receive(socket, 2);
    if (reply[0] !== 1 || reply[1] !== 0) throw new Error('SOCKS5 authentication failed');
  }
  socket.write(Buffer.concat([Buffer.from([5, 1, 0]), socksAddress(host), Buffer.from([port >> 8, port & 255])]));
  const reply = await receive(socket, 4);
  if (reply[0] !== 5 || reply[1] || reply[2]) throw new Error('SOCKS5 connection failed');
  const size = reply[3] === 3 ? (await receive(socket, 1))[0] : ({ 1: 4, 4: 16 })[reply[3]];
  if (!size) throw new Error('Invalid SOCKS5 address');
  await receive(socket, size + 2);
}

export async function through(proxy, destination, matched, signal) {
  const host = await checkedDestination(destination.host, matched);
  signal.throwIfAborted();
  let socket = net.connect({ host: proxy.host, port: proxy.port });
  const abort = () => socket.destroy();
  signal.addEventListener('abort', abort, { once: true });
  try {
    await once(socket, 'connect', { signal });
    if (proxy.protocol === 'https') {
      socket = secureSocket(socket, proxy);
      await once(socket, 'secureConnect', { signal });
    }
    if (proxy.protocol === 'socks5') await socksConnect(socket, host, destination.port, proxy.auth);
    else await httpConnect(socket, host, destination.port, proxy.auth);
    signal.throwIfAborted();
    return socket;
  } catch (err) {
    socket.destroy();
    throw err;
  } finally {
    signal.removeEventListener('abort', abort);
  }
}
