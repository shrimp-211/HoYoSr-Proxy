// SPDX-License-Identifier: MPL-2.0
import { pipeline } from 'node:stream/promises';

const hop = [
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
];

export function endToEnd(headers) {
  const outgoing = Object.assign(Object.create(null), headers);
  for (const name of (headers.connection || '').toLowerCase().split(',')) delete outgoing[name.trim()];
  for (const name of hop) delete outgoing[name];
  return outgoing;
}

const link = /\bhttps?:\/\/([a-z0-9.-]+)(?::[0-9]{1,5})?(?=[/?#\s"'<>)]|$)/gi;

export function rewrite(text, rule, limit) {
  let length = text.length;
  const result = text.replace(link, (original, host) => {
    const name = host.toLowerCase().replace(/\.$/, '');
    if (name === rule.target.host || !rule.rewriteHosts.has(name) || length > limit) return original;
    length += rule.target.origin.length - original.length;
    return rule.target.origin;
  });
  return length > limit ? text : result;
}

export function noTransform(headers) {
  return /(?:^|,)\s*no-transform\s*(?:,|$)/i.test(headers['cache-control'] || '');
}

function canRewrite(headers, limit) {
  const type = (headers['content-type'] || '').toLowerCase().split(';')[0].trim();
  const text = type.startsWith('text/') || type === 'application/json' ||
    type.endsWith('+json') || type === 'application/javascript';
  return text && !headers['content-range'] && !noTransform(headers) &&
    (!headers['content-encoding'] || headers['content-encoding'].toLowerCase() === 'identity') &&
    Number(headers['content-length'] || 0) <= limit;
}

export async function respond(upstream, response, method, rule, limit) {
  const headers = endToEnd(upstream.headers);
  const status = upstream.statusCode;
  if (rule && !rule.forwardCredentials) {
    delete headers['set-cookie'];
    delete headers['www-authenticate'];
  }
  if (rule?.rewriteHosts.size && !noTransform(upstream.headers) && headers.location) {
    // Only replace the leading origin. Nested URLs in a query are data.
    const origin = /^https?:\/\/[^/?#\s]+/i.exec(headers.location)?.[0];
    if (origin) headers.location = rewrite(origin, rule, 16384) + headers.location.slice(origin.length);
  }
  if (!rule?.rewriteHosts.size || !limit || method === 'HEAD' ||
      [204, 205, 206, 304].includes(status) || !canRewrite(headers, limit)) {
    response.writeHead(status, headers);
    await pipeline(upstream, response);
    return;
  }

  let size = 0;
  const chunks = [];
  const iterator = upstream[Symbol.asyncIterator]();
  for (;;) {
    const { value, done } = await iterator.next();
    if (done) break;
    chunks.push(value);
    size += value.length;
    if (size > limit) {
      // Unknown-length response exceeded the cap. Replay the prefix and stream
      // the rest from the very same iterator, without truncating any bytes.
      response.writeHead(status, headers);
      await pipeline((async function* () {
        yield* chunks;
        chunks.length = 0;
        yield* iterator;
      })(), response);
      return;
    }
  }

  // Latin-1 is a reversible byte mapping. Only ASCII URL components change.
  const raw = Buffer.concat(chunks, size).toString('latin1');
  const result = rewrite(raw, rule, limit);
  if (result !== raw) {
    for (const key of ['etag', 'digest', 'content-digest', 'repr-digest', 'content-md5',
      'last-modified', 'accept-ranges']) delete headers[key];
    headers['content-length'] = Buffer.byteLength(result, 'latin1');
  }
  response.writeHead(status, headers);
  response.end(result, 'latin1');
}
