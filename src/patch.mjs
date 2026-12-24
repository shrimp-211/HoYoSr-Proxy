// SPDX-License-Identifier: MPL-2.0
// Runtime patching behaviour matching CyreneLauncher's pkg/patch-proxy:
// default miHoYo domains, default RSA key and web hosts, RSA public-key
// replacement, URL rewriting hosts and the Ec2b key capture.
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export const DEFAULT_RSA_KEY = '<RSAKeyValue><Exponent>AQAB</Exponent><Modulus>qb76pH8/rX3p3+GDjfs8ZUGtBbQk7DJ5PdT1FIDL2UKbFQ4aorPmuPKA7qVEspV5XsLil6Ii+FzxrQuemgpuikzzjRUwklGy7iv1QcDIuB+b4+qQcecNGROT32ACgnIiKbrzAedehP9TbfNyXpGuaWIaWRVyvliktrb3td78/ljB+UJvrXOLkky5YopWdUn1kp4LQ70KsjbG5ocjMyIGk+RdmmgNJRduEIaT//gPNKH2TjPABaaEPb8FgCgTQ2yimt8NsxZzH8ZpmQzFievyU5Nlz4KxlvRypQbwNe0paQ7pOefhLSJ9NEanxqyzajgildVtf9ozftRnXiNy+EQ3CQ==</Modulus></RSAKeyValue>';

export const DEFAULT_WEB_HOSTS = [
  'account.hoyoverse.com',
  'user.hoyoverse.com',
  'sdk.hoyoverse.com',
  'webstatic.hoyoverse.com',
  'webstatic-sea.hoyoverse.com',
  'hkrpg-sdk-os-static.hoyoverse.com',
  'sdk-os-static.hoyoverse.com',
];

// Domain suffixes whose traffic is redirected and MITM'd by patchProxy.
export const DEFAULT_REDIRECT_DOMAINS = [
  'hoyoverse.com',
  'mihoyo.com',
  'yuanshen.com',
  'starrails.com',
  'bhsr.com',
  'bh3.com',
  'honkaiimpact3.com',
  'zenlesszonezero.com',
];

export const EC2B_LENGTH = 2076;
const EC2B_MAGIC = Buffer.from('Ec2b', 'ascii');

const rsaFieldRE = /("(?:rsa_public_key|client_secret_key|dispatch_seed)"\s*:\s*")([A-Za-z0-9+/=]{64,})(")/g;
const rsaXmlRE = /<RSAKeyValue>[\s\S]+?<\/RSAKeyValue>/g;

export function isTextContent(contentType) {
  const ct = String(contentType || '').toLowerCase();
  return ct.includes('json') || ct.includes('html') || ct.includes('javascript') || ct.includes('text');
}

// Replaces known RSA public-key fields and <RSAKeyValue> blocks in a latin-1
// decoded body. Non-text content is returned unchanged.
export function patchRsaInBody(text, contentType, targetKey) {
  if (!targetKey) return text;
  const ct = String(contentType || '').toLowerCase();
  if (!ct.includes('json') && !ct.includes('text')) return text;
  let out = text;
  if (out.includes('rsa_public_key') || out.includes('client_secret_key') || out.includes('dispatch_seed')) {
    const replacement = '$1' + targetKey.replaceAll('$', '$$') + '$3';
    out = out.replace(rsaFieldRE, replacement);
  }
  if (out.includes('<RSAKeyValue>')) {
    out = out.replace(rsaXmlRE, () => targetKey);
  }
  return out;
}

export function isGatewayPath(path) {
  return String(path || '').toLowerCase().includes('query_gateway');
}

function isBase64Byte(byte) {
  return (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a) ||
    (byte >= 0x30 && byte <= 0x39) || byte === 0x2b || byte === 0x2f || byte === 0x3d;
}

function tryBase64(run) {
  let length = run.length;
  while (length > 0 && run[length - 1] === 0x3d) length--;
  length -= length % 4;
  if (length < 4) return null;
  const text = run.subarray(0, length).toString('ascii');
  if (!/^[A-Za-z0-9+/]+$/.test(text)) return null;
  return Buffer.from(text, 'base64');
}

// Decodes every base64 run of at least 256 characters found in data.
function base64Runs(data) {
  const out = [];
  for (let i = 0; i < data.length;) {
    if (!isBase64Byte(data[i])) { i++; continue; }
    let j = i;
    while (j < data.length && isBase64Byte(data[j])) j++;
    if (j - i >= 256) {
      const decoded = tryBase64(data.subarray(i, j));
      if (decoded) out.push(decoded);
    }
    i = j;
  }
  return out;
}

// Finds the raw 2076-byte Ec2b key blob inside a query_gateway response.
export function extractEc2b(body) {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1');
  for (const outer of base64Runs(data)) {
    const at = outer.indexOf(EC2B_MAGIC);
    if (at >= 0 && outer.length - at >= EC2B_LENGTH) return outer.subarray(at, at + EC2B_LENGTH);
    for (const inner of base64Runs(outer)) {
      if (inner.length >= EC2B_LENGTH && inner.subarray(0, 4).equals(EC2B_MAGIC)) {
        return inner.subarray(0, EC2B_LENGTH);
      }
    }
  }
  return null;
}

// Writes the blob atomically (temp file then rename) so a reader never sees a
// partial key. Returns true when the file was replaced.
export function writeEc2bFile(path, blob) {
  mkdirSync(dirname(path), { recursive: true });
  const temp = path + '.tmp';
  try {
    writeFileSync(temp, blob, { mode: 0o644 });
    renameSync(temp, path);
    return true;
  } catch {
    rmSync(temp, { force: true });
    return false;
  }
}
