// SPDX-License-Identifier: MPL-2.0
import { createServer } from 'node:http';

const backend = createServer((req, res) => {
  req.resume();
  res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify({
    service: 'HoYoSr-Proxy demo',
    method: req.method,
    path: req.url,
    link: 'https://web.game.test/news',
  }) + '\n');
});
backend.listen(21000, '127.0.0.1', () => console.log('Demo backend: http://127.0.0.1:21000'));
