// SPDX-License-Identifier: MPL-2.0
import { once } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import { buffer } from 'node:stream/consumers';
import { configure } from '../src/config.mjs';
import { start } from '../src/proxy.mjs';

export async function listen(t, server) {
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => {});
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    for (const s of sockets) s.destroy();
    server.close();
  });
  return server.address().port;
}

export async function proxy(t, target, options = {}, extra = {}, directory) {
  const rules = target ? [{ domains: ['game.test'], target, ...options }] : [];
  const server = await start(configure({ rules, port: 0, timeoutMs: 3000, ...extra }, directory));
  t.after(() => server.close());
  return server;
}

export async function request(server, path, { body, ...options } = {}) {
  const req = http.request({
    host: '127.0.0.1', port: server.address.port, path, agent: false, ...options,
  });
  req.end(body);
  const [res] = await once(req, 'response');
  return { status: res.statusCode, headers: res.headers, body: await buffer(res) };
}

export async function connect(t, server, authority, head = '') {
  const socket = net.connect(server.address.port, '127.0.0.1');
  socket.on('error', () => {});
  t.after(() => socket.destroy());
  socket.setTimeout(5000, () => socket.destroy(new Error('CONNECT timed out')));
  socket.write('CONNECT ' + authority + ' HTTP/1.1\r\nHost: ' + authority + '\r\n\r\n' + head);
  let data = Buffer.alloc(0);
  while (data.indexOf('\r\n\r\n') < 0) {
    const [part] = await once(socket, 'data');
    data = Buffer.concat([data, part]);
  }
  socket.pause();
  const end = data.indexOf('\r\n\r\n') + 4;
  if (end < data.length) socket.unshift(data.subarray(end));
  return { status: Number(data.toString('ascii', 9, 12)), socket };
}
