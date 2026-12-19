// SPDX-License-Identifier: MPL-2.0
import { lookup } from 'node:dns';
import { BlockList, isIP } from 'node:net';

const blocked = new BlockList();
for (const subnet of [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
  '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
  '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20',
]) {
  const [ip, bits] = subnet.split('/');
  blocked.addSubnet(ip, Number(bits), isIP(ip) === 4 ? 'ipv4' : 'ipv6');
}
const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');

export function publicAddress(address) {
  if (isIP(address) === 4) return !blocked.check(address);
  return isIP(address) === 6 && globalV6.check(address, 'ipv6') && !blocked.check(address, 'ipv6');
}

// Filter the actual dial candidates. A second DNS lookup would create a race.
export function publicLookup(host, options, callback) {
  lookup(host, { all: true, family: options.family || 0 }, (error, records) => {
    if (error) return callback(error);
    const safe = records.filter(r => publicAddress(r.address));
    if (!safe.length) return callback(Object.assign(new Error('Blocked address'), { code: 'EPOLICY' }));
    if (options.all) callback(null, safe);
    else callback(null, safe[0].address, safe[0].family);
  });
}

export function allowed(config, { host, port }) {
  return config.unmatched === 'direct' && config.ports.has(port) &&
    (isIP(host) ? publicAddress(host) : host !== 'localhost' && !host.endsWith('.localhost'));
}
