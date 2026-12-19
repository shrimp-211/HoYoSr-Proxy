// SPDX-License-Identifier: MPL-2.0
import { loadConfig } from '../src/config.mjs';
import { start } from '../src/proxy.mjs';
import { demo } from './backend.mjs';

demo(21001);
await start(loadConfig('config.switch.example.json'));
console.log('Server panel: http://127.0.0.1:7896/');
