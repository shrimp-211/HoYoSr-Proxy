// SPDX-License-Identifier: MPL-2.0
// Minimal DER/X.509 builder for the built-in MITM CA and per-host leaf
// certificates. Uses only node:crypto, so no OpenSSL or npm package is needed.
import {
  X509Certificate, createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
  randomBytes, sign,
} from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname } from 'node:path';
import { createSecureContext } from 'node:tls';

const OID = {
  commonName: '2.5.4.3',
  organization: '2.5.4.10',
  ecdsaWithSHA256: '1.2.840.10045.4.3.2',
  basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15',
  extKeyUsage: '2.5.29.37',
  subjectAltName: '2.5.29.17',
  subjectKeyIdentifier: '2.5.29.14',
  authorityKeyIdentifier: '2.5.29.35',
  serverAuth: '1.3.6.1.5.5.7.3.1',
};

const CA_DAYS = 3650;
const LEAF_DAYS = 365;
const RENEW_BEFORE_MS = 48 * 3600 * 1000;
const MAX_CACHED_LEAVES = 256;

function encodeLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  for (let n = length; n > 0; n >>= 8) bytes.unshift(n & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, content) {
  const body = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(body.length), body]);
}

function concat(items) {
  return Buffer.concat(items.filter(Boolean));
}

const sequence = (...items) => tlv(0x30, concat(items));
const setOf = (...items) => tlv(0x31, concat(items));
const octetString = value => tlv(0x04, value);
const utf8String = value => tlv(0x0c, Buffer.from(value, 'utf8'));

function boolean(value) {
  return tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function integer(value) {
  let bytes = Buffer.isBuffer(value) ? Buffer.from(value) : Buffer.from([value]);
  while (bytes.length > 1 && bytes[0] === 0) bytes = bytes.subarray(1);
  if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
  return tlv(0x02, bytes);
}

function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk = [part & 0x7f];
    for (let n = part >> 7; n > 0; n >>= 7) chunk.unshift(0x80 | (n & 0x7f));
    bytes.push(...chunk);
  }
  return tlv(0x06, Buffer.from(bytes));
}

function bitString(bytes, unused = 0) {
  return tlv(0x03, Buffer.concat([Buffer.from([unused]), Buffer.from(bytes)]));
}

function time(date) {
  const pad = (n, width = 2) => String(n).padStart(width, '0');
  const year = date.getUTCFullYear();
  const rest = pad(date.getUTCMonth() + 1) + pad(date.getUTCDate()) +
    pad(date.getUTCHours()) + pad(date.getUTCMinutes()) + pad(date.getUTCSeconds()) + 'Z';
  if (year >= 1950 && year < 2050) return tlv(0x17, Buffer.from(pad(year % 100) + rest, 'ascii'));
  return tlv(0x18, Buffer.from(pad(year, 4) + rest, 'ascii'));
}

function name(entries) {
  return sequence(...entries.map(([type, value]) =>
    setOf(sequence(oid(type), utf8String(value)))));
}

function extension(type, critical, value) {
  return sequence(oid(type), critical ? boolean(true) : null, octetString(value));
}

function randomSerial() {
  const serial = randomBytes(16);
  serial[0] &= 0x7f;
  if (serial.every(b => b === 0)) serial[serial.length - 1] = 1;
  return integer(serial);
}

function readTLV(buffer, offset) {
  if (offset >= buffer.length) throw new Error('Truncated DER');
  const tag = buffer[offset];
  let length = buffer[offset + 1];
  let header = 2;
  if (length === undefined) throw new Error('Truncated DER');
  if (length & 0x80) {
    const count = length & 0x7f;
    if (!count || count > 4 || offset + 2 + count > buffer.length) throw new Error('Invalid DER length');
    length = 0;
    for (let i = 0; i < count; i++) length = (length * 256) + buffer[offset + 2 + i];
    header += count;
  }
  const contentStart = offset + header;
  const end = contentStart + length;
  if (end > buffer.length) throw new Error('Truncated DER');
  return { tag, start: offset, contentStart, end };
}

// The subject Name TLV of a DER certificate, so a loaded CA's issuer bytes
// match its own subject exactly even when it wasn't generated here.
function subjectDer(certDer) {
  const cert = readTLV(certDer, 0);
  const tbs = readTLV(certDer, cert.contentStart);
  let at = tbs.contentStart;
  let first = readTLV(certDer, at);
  if (first.tag === 0xa0) { at = first.end; first = readTLV(certDer, at); }
  // serialNumber, signature, issuer, validity, subject
  at = first.end;
  at = readTLV(certDer, at).end;
  at = readTLV(certDer, at).end;
  at = readTLV(certDer, at).end;
  const subject = readTLV(certDer, at);
  if (subject.tag !== 0x30) throw new Error('Invalid certificate subject');
  return certDer.subarray(subject.start, subject.end);
}

// The subjectPublicKey BIT STRING contents of a SubjectPublicKeyInfo.
function spkiKeyBits(spkiDer) {
  const spki = readTLV(spkiDer, 0);
  const algorithm = readTLV(spkiDer, spki.contentStart);
  const bits = readTLV(spkiDer, algorithm.end);
  if (bits.tag !== 0x03) throw new Error('Invalid public key');
  return spkiDer.subarray(bits.contentStart + 1, bits.end);
}

function keyIdentifier(spkiDer) {
  return createHash('sha1').update(spkiKeyBits(spkiDer)).digest();
}

function ipBytes(address) {
  if (isIP(address) === 4) return Buffer.from(address.split('.').map(Number));
  const [left, right = ''] = address.split('::');
  const words = part => part ? part.split(':') : [];
  const a = words(left), b = words(right);
  if (a.length + b.length > 8) throw new Error('Invalid IPv6 address');
  const groups = new Array(8).fill(0);
  a.forEach((word, i) => { groups[i] = parseInt(word, 16); });
  b.forEach((word, i) => { groups[8 - b.length + i] = parseInt(word, 16); });
  const bytes = Buffer.alloc(16);
  groups.forEach((word, i) => bytes.writeUInt16BE(word, i * 2));
  return bytes;
}

function toPem(label, der) {
  const text = der.toString('base64').match(/.{1,64}/g).join('\n');
  return '-----BEGIN ' + label + '-----\n' + text + '\n-----END ' + label + '-----\n';
}

function generateKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  return { publicKey, privateKey, spki, keyPem };
}

const SIGNATURE_ALGORITHM = sequence(oid(OID.ecdsaWithSHA256));

export function generateCA({ commonName = 'HoYo-Proxy CA', organization = 'HoYo-Proxy',
  days = CA_DAYS, now = new Date() } = {}) {
  const { privateKey, spki, keyPem } = generateKey();
  const ski = keyIdentifier(spki);
  const subject = name([[OID.commonName, commonName], [OID.organization, organization]]);
  const notBefore = new Date(now.getTime() - 3600 * 1000);
  const notAfter = new Date(now.getTime() + days * 86400 * 1000);
  const extensions = sequence(
    extension(OID.basicConstraints, true, sequence(boolean(true))),
    extension(OID.keyUsage, true, bitString([0x06], 2)), // keyCertSign | cRLSign
    extension(OID.subjectKeyIdentifier, false, octetString(ski)),
  );
  const tbs = sequence(
    tlv(0xa0, integer(2)),
    randomSerial(),
    SIGNATURE_ALGORITHM,
    subject,
    sequence(time(notBefore), time(notAfter)),
    subject,
    spki,
    tlv(0xa3, extensions),
  );
  const signature = sign('sha256', tbs, privateKey);
  const certPem = toPem('CERTIFICATE', sequence(tbs, SIGNATURE_ALGORITHM, bitString(signature)));
  return { certPem, keyPem, cert: new X509Certificate(certPem), privateKey };
}

export function issueLeaf(ca, hostname, { organization = 'HoYo-Proxy', days = LEAF_DAYS,
  now = new Date() } = {}) {
  const { privateKey, spki, keyPem } = generateKey();
  const ski = keyIdentifier(spki);
  const ip = isIP(hostname);
  const sans = ip ? tlv(0x87, ipBytes(hostname)) : tlv(0x82, Buffer.from(hostname, 'ascii'));
  const subject = name([[OID.commonName, hostname], [OID.organization, organization]]);
  const notBefore = new Date(now.getTime() - 60 * 1000);
  const notAfter = new Date(now.getTime() + days * 86400 * 1000);
  const extensions = sequence(
    extension(OID.keyUsage, true, bitString([0x80], 7)), // digitalSignature
    extension(OID.extKeyUsage, false, sequence(oid(OID.serverAuth))),
    extension(OID.subjectAltName, false, sequence(sans)),
    extension(OID.authorityKeyIdentifier, false, sequence(tlv(0x80, ca.keyIdentifier))),
    extension(OID.subjectKeyIdentifier, false, octetString(ski)),
  );
  const tbs = sequence(
    tlv(0xa0, integer(2)),
    randomSerial(),
    SIGNATURE_ALGORITHM,
    ca.subjectDer,
    sequence(time(notBefore), time(notAfter)),
    subject,
    spki,
    tlv(0xa3, extensions),
  );
  const signature = sign('sha256', tbs, ca.privateKey);
  const certPem = toPem('CERTIFICATE', sequence(tbs, SIGNATURE_ALGORITHM, bitString(signature)));
  return { certPem, keyPem, cert: new X509Certificate(certPem) };
}

function writePair(certFile, keyFile, certPem, keyPem) {
  if (certFile) {
    mkdirSync(dirname(certFile), { recursive: true });
    writeFileSync(certFile, certPem, { mode: 0o644 });
  }
  if (keyFile) {
    mkdirSync(dirname(keyFile), { recursive: true });
    writeFileSync(keyFile, keyPem, { mode: 0o600 });
  }
}

function loadPair(certFile, keyFile, now) {
  if (!certFile || !keyFile) return null;
  try {
    const certPem = readFileSync(certFile, 'utf8');
    const keyPem = readFileSync(keyFile, 'utf8');
    const cert = new X509Certificate(certPem);
    const privateKey = createPrivateKey(keyPem);
    if (!cert.ca) return null;
    // Leaves are signed with ECDSA-SHA256, so the CA key must be an EC key.
    if (privateKey.asymmetricKeyType !== 'ec') return null;
    if (new Date(cert.validTo).getTime() - now.getTime() <= RENEW_BEFORE_MS) return null;
    const certKey = cert.publicKey.export({ type: 'spki', format: 'der' });
    const keyPublic = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
    if (!certKey.equals(keyPublic)) return null;
    return { certPem, keyPem, cert, privateKey };
  } catch {
    return null;
  }
}

function state(ca, certFile, keyFile) {
  const certDer = ca.cert.raw;
  const spki = ca.cert.publicKey.export({ type: 'spki', format: 'der' });
  return {
    ...ca,
    certFile,
    keyFile,
    subjectDer: subjectDer(certDer),
    keyIdentifier: keyIdentifier(spki),
  };
}

export function createAuthority({ certFile, keyFile, commonName = 'HoYo-Proxy CA',
  organization = 'HoYo-Proxy' } = {}, now = new Date()) {
  let ca = loadPair(certFile, keyFile, now);
  if (!ca) {
    ca = generateCA({ commonName, organization, now });
    writePair(certFile, keyFile, ca.certPem, ca.keyPem);
  }
  const base = state(ca, certFile, keyFile);
  const leaves = new Map();
  function leaf(hostname) {
    const name = String(hostname).toLowerCase();
    let found = leaves.get(name);
    if (!found) {
      const issued = issueLeaf(base, name, { organization });
      found = {
        ...issued,
        context: createSecureContext({
          key: issued.keyPem, cert: issued.certPem, minVersion: 'TLSv1.2',
        }),
      };
      if (leaves.size >= MAX_CACHED_LEAVES) leaves.delete(leaves.keys().next().value);
      leaves.set(name, found);
    }
    return found;
  }
  return {
    ...base,
    leaf,
    contextFor: hostname => leaf(hostname).context,
  };
}

// Inspect without creating or changing anything; null when no usable CA exists.
export function inspectAuthority({ certFile, keyFile, commonName, organization } = {}, now = new Date()) {
  const ca = loadPair(certFile, keyFile, now);
  if (!ca) return null;
  return state(ca, certFile, keyFile);
}
