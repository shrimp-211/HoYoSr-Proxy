#!/usr/bin/env node
// SPDX-License-Identifier: MPL-2.0
import { existsSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { configure, loadConfig } from './config.mjs';
import { start } from './proxy.mjs';

async function main() {
  const { values } = parseArgs({ options: {
    config: { type: 'string', short: 'c' },
    check: { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  } });
  if (values.help) {
    const defaults = configure({});
    console.log('Usage: node src/cli.mjs [-c config.json] [--check]\n' +
      'Default: ./config.json if present, otherwise direct proxy on ' +
      defaults.listen + ':' + defaults.port + '.');
    return;
  }
  const path = values.config ?? (existsSync('config.json') ? 'config.json' : undefined);
  const config = path === undefined ? configure({}) : loadConfig(path);
  if (values.check) {
    console.log('Configuration OK:', path ?? 'built-in defaults');
    return;
  }
  const proxy = await start(config);
  const { address, port } = proxy.address;
  console.log('HoYoSr-Proxy listening on http://' + (address.includes(':') ? '[' + address + ']' : address) +
    ':' + port + ' (' + (path ?? 'built-in defaults') + ')');
  if (config.panel) console.log('Server panel: http://' +
    (address.includes(':') ? '[' + address + ']' : address) + ':' + port + '/');
  const shutdown = () => proxy.close(3000);
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

main().catch(err => {
  console.error('HoYoSr-Proxy:', err.message);
  process.exitCode = 1;
});
