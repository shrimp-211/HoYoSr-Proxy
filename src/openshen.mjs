// SPDX-License-Identifier: MPL-2.0
// Behaviour compatible with ys-compass (Open Shen): server address parsing,
// server.json validation/generation, socials filtering, the client patch's
// config.toml chainload editing and open-shen.toml generation.
import {
  createPublicKey, generateKeyPairSync, randomBytes,
} from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';

export const DEFAULT_HTTP_PORT = 8080;
export const DEFAULT_GAME_PORT = 22102;
export const DEFAULT_ADMIN_PORT = 22400;
export const DEFAULT_SHUTDOWN_TIMEOUT_MS = 90000;
export const MAX_SERVER_JSON_BYTES = 64 * 1024;

export const SOCIAL_KEYS = ['youtube', 'twitter', 'discord', 'reddit', 'messenger', 'whatsapp', 'homepage'];
export const MULTI_SERVICES = ['mail', 'social', 'offline', 'activity', 'blueprint', 'mp', 'match', 'gcg'];

const PEM_HEADER = '-----BEGIN PUBLIC KEY-----';
const PEM_FOOTER = '-----END PUBLIC KEY-----';
// SPKI and PKCS#1 headers of an RSA-2048 key, up to its modulus.
const RSA_2048_SPKI_HEAD = Buffer.from([
  0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
  0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01,
  0x00,
]);
const EXPONENT_65537_DER = Buffer.from([0x02, 0x03, 0x01, 0x00, 0x01]);
const RSA_2048_SPKI_LENGTH = 294;

function addressError(message) {
  return new Error(message);
}

export function isHostName(host) {
  if (typeof host !== 'string' || !host || host.length > 253) return false;
  if (isIP(host)) return true;
  const labels = host.split('.');
  if (!labels.every(label => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label))) return false;
  // Dotted digits that aren't a valid IPv4 (such as 1.2.3 or 999.1.1.1) are not host names.
  if (labels.every(label => /^[0-9]+$/.test(label))) return isIP(host) === 4;
  return true;
}

function isHostedHost(host) {
  return !host.includes('_') && isHostName(host);
}

function defaultPort(scheme) {
  return scheme === 'https' ? 443 : 80;
}

function parsePortText(text, defaultPortNumber) {
  if (text === undefined) return defaultPortNumber;
  if (!/^[0-9]+$/.test(text)) throw addressError('`' + text + '` is not a port from 1 to 65535');
  const port = Number(text);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw addressError('`' + text + '` is not a port from 1 to 65535');
  }
  return port;
}

function parseHostPort(input, fallbackPort) {
  const text = String(input ?? '').trim();
  if (!text) throw addressError('the address is empty');
  if (/\s/.test(text)) throw addressError('the address has whitespace in it');
  if (text.includes('://')) throw addressError('the address has a scheme; type only host[:port]');
  let host, portText;
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close < 0) throw addressError('`' + text + '` is not a host name or IP address');
    const v6 = text.slice(1, close);
    if (isIP(v6) !== 6) throw addressError('`' + v6 + '` is not a host name or IP address');
    const rest = text.slice(close + 1);
    if (rest === '') portText = undefined;
    else if (rest.startsWith(':')) portText = rest.slice(1);
    else throw addressError('`' + rest + '` is not a port from 1 to 65535');
    host = v6;
  } else if ((text.match(/:/g) || []).length > 1) {
    throw addressError('an IPv6 address needs brackets, as in [::1]:8080');
  } else {
    const colon = text.indexOf(':');
    host = colon < 0 ? text : text.slice(0, colon);
    portText = colon < 0 ? undefined : text.slice(colon + 1);
    if (!isHostedHost(host)) throw addressError('`' + host + '` is not a host name or IP address');
  }
  return { host, port: parsePortText(portText, fallbackPort) };
}

function addressText(address, { bareAsHttp = false } = {}) {
  const scheme = address.scheme ?? (bareAsHttp ? 'http' : null);
  let text = scheme ? scheme + '://' : '';
  text += address.host.includes(':') ? '[' + address.host + ']' : address.host;
  const omitPort = address.scheme
    ? address.port === defaultPort(address.scheme)
    : address.bareHost && !bareAsHttp;
  if (!omitPort) text += ':' + address.port;
  return text + address.path;
}

// Parses `http(s)://host[:port][path]` or a bare `host[:port]` like the client
// patch and ys-compass do.
export function parseServerAddress(input) {
  const text = String(input ?? '').trim();
  if (/\s/.test(text)) throw addressError('the address has whitespace in it');
  if (text.includes('#')) throw addressError('the patch drops a `#fragment`, so leave it out');
  const split = text.indexOf('://');
  if (split < 0) {
    const { host, port } = parseHostPort(text, DEFAULT_HTTP_PORT);
    if (port === 443) {
      const url = addressText({ scheme: 'https', host, port, path: '', bareHost: false });
      throw addressError('port 443 without a scheme is plain http; type `' + url + '` instead');
    }
    const lastColon = text.lastIndexOf(':');
    const portTyped = lastColon >= 0 && text.slice(lastColon + 1) !== '' &&
      !text.slice(lastColon + 1).endsWith(']');
    return { scheme: null, host, port, path: '', bareHost: !portTyped };
  }
  const rawScheme = text.slice(0, split);
  const scheme = rawScheme.toLowerCase();
  if (!scheme) throw addressError('`' + text + '` is not a host name or IP address');
  if (scheme !== 'http' && scheme !== 'https') {
    throw addressError('`' + rawScheme + '://` is not http:// or https://');
  }
  const rest = text.slice(split + 3);
  let cut = rest.length;
  for (const ch of ['/', '?']) {
    const at = rest.indexOf(ch);
    if (at >= 0 && at < cut) cut = at;
  }
  const authority = rest.slice(0, cut);
  const path = rest.slice(cut);
  if (!authority) throw addressError('`` is not a host name or IP address');
  const { host, port } = parseHostPort(authority, defaultPort(scheme));
  return { scheme, host, port, path, bareHost: false };
}

export function formatServerAddress(address) {
  return addressText(address);
}

// The origins `hosted::resolve` tries: bare hosts over https, http, then http on 8080.
export function serverCandidates(address) {
  if (!address.bareHost) return [address];
  return [
    { ...address, scheme: 'https', port: 443, bareHost: false },
    { ...address, scheme: 'http', port: 80, bareHost: false },
    { ...address, scheme: 'http', port: DEFAULT_HTTP_PORT, bareHost: false },
  ];
}

// Where the patch fetches server.json: `/server.json` for no path or `/`.
export function serverJsonUrl(address) {
  const typed = address.path;
  const q = typed.indexOf('?');
  const pathPart = q < 0 ? typed : typed.slice(0, q);
  const query = q < 0 ? '' : typed.slice(q);
  const path = pathPart === '' || pathPart === '/' ? '/server.json' : pathPart;
  const origin = addressText({ ...address, path: '' }, { bareAsHttp: true });
  return origin + path + query;
}

export function isOrigin(text) {
  try {
    const address = parseServerAddress(text);
    return address.scheme !== null && (address.path === '' || address.path === '/');
  } catch {
    return false;
  }
}

// Normalizes an origin to scheme://host[:port] (no trailing slash).
export function normalizeOrigin(text) {
  const address = parseServerAddress(text);
  if (!address.scheme || (address.path !== '' && address.path !== '/')) {
    throw addressError('`' + text + '` is not an http(s) origin');
  }
  return addressText({ ...address, path: '' });
}

export function isRsa2048Pem(pem) {
  if (typeof pem !== 'string') return false;
  const trimmed = pem.trim();
  if (!trimmed.startsWith(PEM_HEADER) || !trimmed.endsWith(PEM_FOOTER)) return false;
  const body = trimmed.slice(PEM_HEADER.length, trimmed.length - PEM_FOOTER.length);
  const compact = body.replace(/[\t\n\f\r ]+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(compact) || compact.length % 4 !== 0) return false;
  const der = Buffer.from(compact, 'base64');
  return der.length === RSA_2048_SPKI_LENGTH &&
    der.subarray(0, RSA_2048_SPKI_HEAD.length).equals(RSA_2048_SPKI_HEAD) &&
    der.subarray(der.length - EXPONENT_65537_DER.length).equals(EXPONENT_65537_DER);
}

export function isRsaKeyValue(xml) {
  if (typeof xml !== 'string' || xml.includes('\0')) return false;
  if (!xml.startsWith('<RSAKeyValue>') || !xml.endsWith('</RSAKeyValue>')) return false;
  const body = xml.slice('<RSAKeyValue>'.length, xml.length - '</RSAKeyValue>'.length);
  return ['Modulus', 'Exponent'].every(name => {
    const open = '<' + name + '>', close = '</' + name + '>';
    const start = body.indexOf(open);
    if (start < 0) return false;
    const rest = body.slice(start + open.length);
    const end = rest.indexOf(close);
    if (end <= 0) return false;
    const value = rest.slice(0, end);
    return /^[A-Za-z0-9+/]+={0,2}$/.test(value) && value.length % 4 === 0;
  });
}

// An http(s) link with a host and no user info, normalized as URL#href writes it.
export function webLink(text) {
  if (typeof text !== 'string') return null;
  if (!text.startsWith('http://') && !text.startsWith('https://')) return null;
  let url;
  try { url = new URL(text); } catch { return null; }
  if (!url.hostname || url.username || url.password) return null;
  return url.href;
}

// Known networks in display order, keeping only valid web links.
export function parseSocials(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return [];
  const out = [];
  for (const key of SOCIAL_KEYS) {
    const raw = value[key];
    if (typeof raw !== 'string') continue;
    const url = webLink(raw);
    if (url) out.push({ network: key, url });
  }
  return out;
}

// Validates a server.json body the way the client patch does.
// Returns { sdkServer, dispatchServer, sdkKey, dispatchKey, socials } or null.
export function parseServerJson(status, body) {
  if (status !== 200) return null;
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body);
  if (bytes.length > MAX_SERVER_JSON_BYTES) return null;
  let json;
  try { json = JSON.parse(bytes.toString('utf8')); } catch { return null; }
  if (!json || typeof json !== 'object' || Array.isArray(json)) return null;
  const { sdkServer, dispatchServer, dispatchKey } = json;
  const sdkKey = json.sdkKey;
  if (typeof sdkServer !== 'string' || !isOrigin(sdkServer)) return null;
  if (typeof dispatchServer !== 'string' || !isOrigin(dispatchServer)) return null;
  if (typeof dispatchKey !== 'string' || !isRsa2048Pem(dispatchKey)) return null;
  if (sdkKey !== undefined && sdkKey !== null && (typeof sdkKey !== 'string' || !isRsaKeyValue(sdkKey))) return null;
  return {
    sdkServer, dispatchServer,
    sdkKey: sdkKey ?? null,
    dispatchKey,
    socials: parseSocials(json.socials),
  };
}

// Generates an RSA-2048 key pair, its SPKI PEM and the <RSAKeyValue> XML form.
export function generateRsaKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048, publicExponent: 0x10001,
  });
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const jwk = publicKey.export({ format: 'jwk' });
  const modulus = Buffer.from(jwk.n, 'base64url').toString('base64');
  const exponent = Buffer.from(jwk.e, 'base64url').toString('base64');
  const sdkKey = '<RSAKeyValue><Modulus>' + modulus + '</Modulus><Exponent>' + exponent +
    '</Exponent></RSAKeyValue>';
  return { publicKeyPem, privateKeyPem, sdkKey };
}

// The public SPKI PEM of any RSA public or private PEM key.
export function publicKeyPemFrom(pem) {
  return createPublicKey(pem).export({ type: 'spki', format: 'pem' });
}

// Validates and serializes a server.json document.
export function buildServerJson({ sdkServer, dispatchServer, dispatchKey, sdkKey, socials }) {
  const sdk = normalizeOrigin(sdkServer);
  const dispatch = normalizeOrigin(dispatchServer);
  if (!isRsa2048Pem(dispatchKey)) throw new Error('dispatchKey must be an RSA-2048 SPKI PEM public key');
  if (sdkKey !== undefined && sdkKey !== null && !isRsaKeyValue(sdkKey)) {
    throw new Error('sdkKey must be an <RSAKeyValue> XML key');
  }
  const doc = { sdkServer: sdk, dispatchServer: dispatch };
  if (sdkKey !== undefined && sdkKey !== null) doc.sdkKey = sdkKey;
  doc.dispatchKey = dispatchKey.trim() + '\n';
  if (socials && typeof socials === 'object' && !Array.isArray(socials)) {
    const kept = {};
    for (const [key, value] of Object.entries(socials)) {
      if (!SOCIAL_KEYS.includes(key)) throw new Error('Unknown social network: ' + key);
      if (value === '' || value === undefined || value === null) continue;
      const link = webLink(value);
      if (!link) throw new Error('Invalid social link for ' + key + ': ' + value);
      kept[key] = link;
    }
    if (Object.keys(kept).length) doc.socials = kept;
  }
  const text = JSON.stringify(doc, null, 2) + '\n';
  if (!parseServerJson(200, text)) throw new Error('Generated server.json failed validation');
  return text;
}

// --- Client patch config.toml editing -------------------------------------

function tomlString(value) {
  if (value.includes('\\') && !value.includes("'") && !/[\u0000-\u001f\u007f]/.test(value)) {
    return "'" + value + "'";
  }
  let out = '"';
  for (const ch of value) {
    const code = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (code < 0x20 || code === 0x7f) out += '\\u' + code.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out + '"';
}

function decodeTomlString(token) {
  if (token.length >= 2 && token[0] === "'" && token.endsWith("'")) {
    return token.slice(1, -1);
  }
  if (token.length >= 2 && token[0] === '"' && token.endsWith('"')) {
    const body = token.slice(1, -1);
    let out = '';
    for (let i = 0; i < body.length; i++) {
      const ch = body[i];
      if (ch !== '\\') { out += ch; continue; }
      const next = body[++i];
      if (next === 'n') out += '\n';
      else if (next === 't') out += '\t';
      else if (next === 'r') out += '\r';
      else if (next === 'b') out += '\b';
      else if (next === 'f') out += '\f';
      else if (next === '"') out += '"';
      else if (next === '\\') out += '\\';
      else if (next === 'u') { out += String.fromCodePoint(parseInt(body.slice(i + 1, i + 5), 16)); i += 4; }
      else if (next === 'U') { out += String.fromCodePoint(parseInt(body.slice(i + 1, i + 9), 16)); i += 8; }
      else return null;
    }
    return out;
  }
  return null;
}

function sameTomlPath(left, right) {
  return left.replaceAll('\\', '/').toLowerCase() === right.replaceAll('\\', '/').toLowerCase();
}

// Splits text into line strings that keep their own line endings.
function splitLines(text) {
  return text.match(/[^\n]*\n|[^\n]+$/g) ?? [];
}

function isTableHeader(line) {
  return /^\s*\[/.test(line);
}

// Finds the top-level `chainload = [...]` assignment before the first table.
function findChainload(text) {
  const lines = splitLines(text);
  let offset = 0;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (isTableHeader(line)) break;
    const match = /^[ \t]*chainload[ \t]*=/.exec(line);
    if (!match) { offset += line.length; continue; }
    const lineStart = offset;
    const valueAt = lineStart + line.indexOf('=', match[0].length - 1) + 1;
    let i = valueAt;
    while (i < text.length && /[ \t]/.test(text[i])) i++;
    if (text[i] !== '[') {
      throw new Error('config.toml: `chainload` is not a list of paths');
    }
    const open = i;
    const tokens = [];
    i++;
    let current = '';
    let depth = 0;
    let end = -1;
    let inStringQuote = null;
    const flush = () => {
      const token = current.trim();
      if (token) tokens.push(token);
      current = '';
    };
    while (i < text.length) {
      const ch = text[i];
      if (inStringQuote) {
        current += ch;
        if (inStringQuote === '"' && ch === '\\') { current += text[i + 1] ?? ''; i += 2; continue; }
        if (ch === inStringQuote) inStringQuote = null;
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") { inStringQuote = ch; current += ch; i++; continue; }
      if (ch === '#' && depth === 0) {
        while (i < text.length && text[i] !== '\n') i++;
        continue;
      }
      if (ch === '[') { depth++; if (depth === 1) { i++; continue; } current += ch; i++; continue; }
      if (ch === ']') {
        if (depth === 0) {
          flush();
          end = i + 1;
          break;
        }
        depth--;
        current += ch;
        i++;
        continue;
      }
      if (ch === ',' && depth === 0) { flush(); i++; continue; }
      current += ch;
      i++;
    }
    if (end < 0) throw new Error('config.toml: unterminated `chainload` list');
    return { start: open, end, tokens, lineStart, lineEnd: lineStart + line.length };
  }
  return null;
}

function renderChainload(tokens) {
  return '[' + tokens.join(', ') + ']';
}

export function setChainload(text, entry, change) {
  const found = findChainload(text);
  if (!found) {
    if (change !== 'add') return text;
    const line = 'chainload = ' + renderChainload([tomlString(entry)]) + '\n';
    if (!text) return line;
    return text + (text.endsWith('\n') ? '' : '\n') + line;
  }
  const values = found.tokens.map(token => decodeTomlString(token.trim()));
  const listed = values.some(value => value !== null && sameTomlPath(value, entry));
  let tokens = found.tokens;
  if (change === 'add') {
    if (listed) return text;
    tokens = [...tokens, tomlString(entry)];
  } else {
    if (!listed) return text;
    tokens = found.tokens.filter((_token, i) => values[i] === null || !sameTomlPath(values[i], entry));
  }
  return text.slice(0, found.start) + renderChainload(tokens) + text.slice(found.end);
}

export function unlistedChainload(text, entries) {
  const missing = [];
  let current = text;
  for (const entry of entries) {
    const next = setChainload(current, entry, 'add');
    if (next !== current) missing.push(entry);
    current = next;
  }
  return missing;
}

export function setChainloadInFile(path, entry, change) {
  let text = '';
  try { text = readFileSync(path, 'utf8'); } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const edited = setChainload(text, entry, change);
  if (edited !== text) writeFileSync(path, edited);
}

// Updates a top-level string/number assignment, keeping trailing comments.
function setTopLevelValue(text, key, literal) {
  const lines = splitLines(text);
  let headerIndex = lines.length;
  for (let i = 0; i < lines.length; i++) {
    if (isTableHeader(lines[i])) { headerIndex = i; break; }
  }
  const pattern = new RegExp(
    '^([ \\t]*' + key + '[ \\t]*=[ \\t]*)(?:"(?:[^"\\\\]|\\\\.)*"|\'[^\']*\'|[^#\\r\\n]*?)([ \\t]*(?:#[^\\r\\n]*)?)(\\r?\\n)?$',
  );
  for (let i = 0; i < headerIndex; i++) {
    const match = pattern.exec(lines[i]);
    if (match) {
      lines[i] = match[1] + literal + match[2] + (match[3] ?? '');
      return lines.join('');
    }
  }
  const next = key + ' = ' + literal + '\n';
  if (headerIndex < lines.length) {
    lines.splice(headerIndex, 0, next);
    return lines.join('');
  }
  if (!text) return next;
  return text + (text.endsWith('\n') ? '' : '\n') + next;
}

// Creates or updates the client patch's config.toml. address/port are optional
// when the file already exists; chainload entries are added/removed in place.
export function updatePatchConfig(text, { address, port, add = [], remove = [] } = {}) {
  let out = text ?? '';
  if (address !== undefined) {
    if (typeof address !== 'string' || !isHostedHost(address)) {
      throw new Error('`' + address + '` is not a host name or IP address');
    }
    out = setTopLevelValue(out, 'address', tomlString(address));
  }
  if (port !== undefined) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('port must be an integer in [1, 65535]');
    }
    out = setTopLevelValue(out, 'port', String(port));
  }
  for (const entry of add) out = setChainload(out, entry, 'add');
  for (const entry of remove) out = setChainload(out, entry, 'remove');
  return out;
}

export function patchConfigToml({ address, port = DEFAULT_HTTP_PORT, chainload = [] }) {
  let text = '# Copy beside the game executable as config.toml.\n';
  text = setTopLevelValue(text, 'address', tomlString(address));
  text = setTopLevelValue(text, 'port', String(port));
  for (const entry of chainload) text = setChainload(text, entry, 'add');
  return text;
}

// --- open-shen.toml generation ---------------------------------------------

function tomlBasicString(value) {
  return tomlString(String(value));
}

function tomlArray(values) {
  return '[' + values.map(value => tomlBasicString(value)).join(', ') + ']';
}

export function isRegionName(name) {
  return typeof name === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(name);
}

// Builds a complete open-shen.toml, matching ys-compass's default (Local only)
// and advertised (frp / tunnel) layouts.
export function openShenToml(options = {}) {
  const region = options.region ?? 'local';
  if (!isRegionName(region)) throw new Error('Invalid region name: ' + region);
  const httpPort = options.httpPort ?? DEFAULT_HTTP_PORT;
  const gamePort = options.gamePort ?? DEFAULT_GAME_PORT;
  const adminPort = options.adminPort ?? DEFAULT_ADMIN_PORT;
  for (const [label, value] of [['httpPort', httpPort], ['gamePort', gamePort], ['adminPort', adminPort]]) {
    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      throw new Error(label + ' must be an integer in [1, 65535]');
    }
  }
  if (new Set([httpPort, gamePort, adminPort]).size !== 3) {
    throw new Error('HTTP, game and admin ports must be distinct');
  }
  const bind = options.bind ?? '127.0.0.1';
  if (!isHostName(bind)) throw new Error('Invalid bind address: ' + bind);
  const advertiseHost = options.advertiseHost ?? '';
  const advertisePort = options.advertisePort;
  if (advertiseHost && !isHostName(advertiseHost)) {
    throw new Error('Invalid advertise host: ' + advertiseHost);
  }
  if (advertisePort !== undefined && (!Number.isInteger(advertisePort) || advertisePort < 1 || advertisePort > 65535)) {
    throw new Error('advertisePort must be an integer in [1, 65535]');
  }
  const remote = Boolean(advertiseHost) || Boolean(options.remote);
  const autoCreate = options.autoCreate ?? !remote;
  const resources = options.resources ?? 'resources.zip';
  const adminToken = options.adminToken ?? randomBytes(32).toString('hex');
  if (typeof adminToken !== 'string' || !adminToken || /[\r\n]/.test(adminToken)) {
    throw new Error('Invalid admin token');
  }
  const title = options.title ?? 'Open Shen';
  const acceptVersions = options.acceptVersions ?? ['7.2'];
  const socials = {};
  for (const [key, value] of Object.entries(options.socials ?? {})) {
    if (!SOCIAL_KEYS.includes(key)) throw new Error('Unknown social network: ' + key);
    if (value === '' || value === undefined || value === null) continue;
    const link = webLink(value);
    if (!link) throw new Error('Invalid social link for ' + key + ': ' + value);
    socials[key] = link;
  }

  const advertiseIsIp = advertiseHost ? isIP(advertiseHost) !== 0 : false;
  const gateHost = advertiseHost || (bind === '0.0.0.0' || bind === '::' ? '127.0.0.1' : bind);
  const gatePort = advertisePort ?? gamePort;
  const hostPort = (host, port) => (host.includes(':') ? '[' + host + ']' : host) + ':' + port;
  const gateAddress = hostPort(gateHost, gatePort);

  const sections = [];
  sections.push('# Written by HoYo-Proxy. Edit this file by hand; HoYo-Proxy never overwrites it.');
  sections.push('[server]\nregion = ' + tomlBasicString(region) +
    '\nshutdown_timeout_ms = ' + DEFAULT_SHUTDOWN_TIMEOUT_MS);
  sections.push('[metrics]\nenabled = false');
  sections.push('[broker]\nkind = "in_process"');
  sections.push('[resources]\npath = ' + tomlString(resources));
  sections.push('[crypto]\nkeys_dir = "resources/keys"');
  const sdkLines = [
    '[sdk]',
    'regions = ' + tomlArray([region]),
    'auto_create = ' + (autoCreate ? 'true' : 'false'),
    'gate_address = ' + tomlBasicString(gateAddress),
  ];
  if (remote) sdkLines.push('login_failures_per_address = 1000');
  else sdkLines.push('default_permissions = ["*"]');
  sections.push(sdkLines.join('\n'));
  sections.push('[sdk.http]\nlisten = ' + tomlBasicString(hostPort(bind, httpPort)));
  sections.push('[sdk.database]\nurl = "sqlite://data/accounts.db"');
  if (Object.keys(socials).length) {
    const lines = ['[sdk.socials]'];
    for (const key of SOCIAL_KEYS) {
      if (socials[key]) lines.push(key + ' = ' + tomlBasicString(socials[key]));
    }
    sections.push(lines.join('\n'));
  }
  const dispatchLines = ['[dispatch]'];
  if (remote) dispatchLines.push('cur_region_limit_per_minute = 1000');
  sections.push(dispatchLines.join('\n'));
  sections.push('[dispatch.regions.' + region + ']\ntitle = ' + tomlBasicString(title) +
    '\naccept_versions = ' + tomlArray(acceptVersions));
  const gateLines = [
    '[gate]',
    'listen = ' + tomlBasicString(hostPort(bind, gamePort)),
  ];
  if (advertiseHost) {
    gateLines.push((advertiseIsIp ? 'advertise_host = ' : 'advertise_domain = ') + tomlBasicString(advertiseHost));
    gateLines.push('advertise_port = ' + gatePort);
  }
  sections.push(gateLines.join('\n'));
  if (remote) sections.push('[gate.kcp]\nconnects_per_second_per_ip = 500');
  sections.push('[node]');
  sections.push('[multi]\nservices = ' + tomlArray(options.multiServices ?? MULTI_SERVICES));
  sections.push('[admin]\nlisten = ' + tomlBasicString(hostPort(bind, adminPort)));
  sections.push('[[admin.tokens]]\nname = "compass"\ntoken = ' + tomlBasicString(adminToken) +
    '\npermissions = "*"');
  sections.push('[dbgate.database]\nurl = ' + tomlBasicString('sqlite://data/region-' + region + '.db'));
  sections.push('[game.tunnel]\nlisten = "mem"');
  return sections.join('\n\n') + '\n';
}
