// Pure-TypeScript RFC 1321 MD5 + Web Crypto API SHA-1/256/384/512, Base64/Hex/URL, JWT & Wordlist Cracker

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = Array.from({ length: 64 }, (_, i) =>
  Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0,
);

export function md5Bytes(input: Uint8Array): string {
  const origBitLen = input.length * 8;
  const padLen = ((56 - ((input.length + 1) % 64)) + 64) % 64;
  const padded = new Uint8Array(input.length + 1 + padLen + 8);
  padded.set(input, 0);
  padded[input.length] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, origBitLen >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(origBitLen / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const m = new Uint32Array(16);

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let j = 0; j < 16; j++) {
      m[j] = view.getUint32(offset + j * 4, true);
    }

    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    for (let i = 0; i < 64; i++) {
      let f = 0;
      let g = 0;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }

      const temp = d;
      d = c;
      c = b;
      const sum = (a + f + MD5_K[i] + m[g]) >>> 0;
      const shift = MD5_S[i];
      const rot = ((sum << shift) | (sum >>> (32 - shift))) >>> 0;
      b = (b + rot) >>> 0;
      a = temp;
    }

    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const toLeHex = (n: number) =>
    [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('');

  return toLeHex(a0) + toLeHex(b0) + toLeHex(c0) + toLeHex(d0);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function subtleDigestHex(
  algo: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512',
  data: Uint8Array,
): Promise<string> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const hashBuf = await crypto.subtle.digest(algo, copy.buffer);
  return bytesToHex(new Uint8Array(hashBuf));
}

export async function hashTextAll(text: string): Promise<{
  md5: string;
  sha1: string;
  sha256: string;
  sha384: string;
  sha512: string;
  base64: string;
  hex: string;
  urlEncoded: string;
}> {
  const bytes = new TextEncoder().encode(text);
  const [sha1, sha256, sha384, sha512] = await Promise.all([
    subtleDigestHex('SHA-1', bytes),
    subtleDigestHex('SHA-256', bytes),
    subtleDigestHex('SHA-384', bytes),
    subtleDigestHex('SHA-512', bytes),
  ]);

  return {
    md5: md5Bytes(bytes),
    sha1,
    sha256,
    sha384,
    sha512,
    base64: base64EncodeUtf8(text),
    hex: bytesToHex(bytes),
    urlEncoded: encodeURIComponent(text),
  };
}

export const BASE64_SECURITY_NOTE =
  '[Note: Base64 is reversible encoding for data transport, NOT encryption — provides zero confidentiality.]';

export function formatBase64OutputWithNotice(output: string): string {
  return `${output}\n\n${BASE64_SECURITY_NOTE}`;
}

export function base64EncodeUtf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64DecodeUtf8(b64: string): string {
  const normalized = b64.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '==='.slice((normalized.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export function hexDecodeUtf8(hexStr: string): string {
  const clean = hexStr.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (!/^[a-fA-F0-9]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('Invalid hexadecimal string (must contain an even number of hex digits).');
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export interface JwtDecodeResult {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signaturePresent: boolean;
  signatureLengthBytes: number;
  algorithm: string;
  issuedAt?: string;
  notBefore?: string;
  expiresAt?: string;
  expirationStatus: string;
  securityNotes: string[];
}

function decodeBase64UrlJson(segment: string, label: string): Record<string, unknown> {
  try {
    const jsonStr = base64DecodeUtf8(segment);
    const parsed = JSON.parse(jsonStr);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`${label} is not a JSON object`);
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    throw new Error(
      `Failed to decode JWT ${label}: ${err instanceof Error ? err.message : 'malformed Base64URL JSON'}`,
    );
  }
}

function formatTimeDelta(deltaSec: number): string {
  const abs = Math.abs(Math.round(deltaSec));
  if (abs < 60) return `${abs}s`;
  if (abs < 3600) return `${Math.floor(abs / 60)}m ${abs % 60}s`;
  if (abs < 86400) return `${Math.floor(abs / 3600)}h ${Math.floor((abs % 3600) / 60)}m`;
  return `${Math.floor(abs / 86400)}d ${Math.floor((abs % 86400) / 3600)}h`;
}

export function decodeJwtLocal(rawToken: string): JwtDecodeResult {
  const token = rawToken.trim().replace(/^Bearer\s+/i, '');
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT format. Expected 3 dot-separated segments (header.payload.signature).');
  }

  const [rawHeader, rawPayload, rawSig] = parts;
  const header = decodeBase64UrlJson(rawHeader, 'header');
  const payload = decodeBase64UrlJson(rawPayload, 'payload');

  const algorithm = typeof header.alg === 'string' ? header.alg : 'unknown';
  const signaturePresent = rawSig.length > 0;
  const sigPad = rawSig.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((rawSig.length + 3) % 4);
  let signatureLengthBytes = 0;
  try {
    signatureLengthBytes = signaturePresent ? atob(sigPad).length : 0;
  } catch {
    signatureLengthBytes = 0;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const issuedAt =
    typeof payload.iat === 'number' ? new Date(payload.iat * 1000).toISOString() : undefined;
  const notBefore =
    typeof payload.nbf === 'number' ? new Date(payload.nbf * 1000).toISOString() : undefined;
  const expiresAt =
    typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : undefined;

  let expirationStatus = 'NO EXPIRATION CLAIM (exp missing)';
  if (typeof payload.exp === 'number') {
    const diff = payload.exp - nowSec;
    if (diff < 0) {
      expirationStatus = `EXPIRED (${formatTimeDelta(diff)} ago)`;
    } else {
      expirationStatus = `VALID (expires in ${formatTimeDelta(diff)})`;
    }
  }

  const securityNotes: string[] = [];
  if (algorithm.toLowerCase() === 'none' || !signaturePresent) {
    securityNotes.push('CRITICAL: Unsigned token (alg=none or empty signature) — must be rejected by servers.');
  }
  if (typeof payload.exp !== 'number') {
    securityNotes.push('WARNING: Missing "exp" claim — token never expires if accepted.');
  }
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec) {
    securityNotes.push(`INFO: Token not valid yet (nbf is ${formatTimeDelta(payload.nbf - nowSec)} in the future).`);
  }
  if (header.jwk || header.jku || header.x5u) {
    securityNotes.push('NOTICE: Embedded key/URL header (jwk/jku/x5u) present — verify server strictly pins allowed keys.');
  }

  return {
    header,
    payload,
    signaturePresent,
    signatureLengthBytes,
    algorithm,
    issuedAt,
    notBefore,
    expiresAt,
    expirationStatus,
    securityNotes,
  };
}

// Curated built-in weak password & CTF wordlist for instant browser dictionary testing
const COMMON_WEAK_PASSWORDS = [
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111',
  '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein',
  'shadow', 'master', '666666', 'qwertyuiop', '123321', 'mustang', '1234567890', 'michael',
  '654321', 'superman', '1qaz2wsx', '7777777', '121212', '000000', 'qazwsx', '123qwe',
  'killer', 'trustno1', 'jordan', 'jennifer', 'zxcvbnm', 'asdfgh', 'hunter', 'buster',
  'soccer', 'harley', 'batman', 'andrew', 'tigger', 'sunshine', 'iloveyou', '2000',
  'charlie', 'robert', 'thomas', 'hockey', 'ranger', 'daniel', 'starwars', 'klaster',
  '112233', 'george', 'computer', 'michelle', 'jessica', 'pepper', '1111', 'zxcvbn',
  '555555', '11111111', '131313', 'freedom', '777777', 'pass', 'maggie', '159753',
  'aaaaaa', 'ginger', 'princess', 'joshua', 'cheese', 'amanda', 'summer', 'love',
  'ashley', 'nicole', 'chelsea', 'biteme', 'matthew', 'access', 'yankees', '987654321',
  'dallas', 'austin', 'thunder', 'taylor', 'matrix', 'mobilemail', 'mom', 'monitor',
  'monitoring', 'montana', 'moon', 'moscow', 'admin', 'root', 'toor', 'kali', 'ubuntu',
  'debian', 'alpine', 'oracle', 'postgres', 'mysql', 'test', 'guest', 'user', 'demo',
  'default', 'changeme', 'welcome', 'welcome1', 'P@ssw0rd', 'Password1', 'Password123',
  'Admin123', 'admin123', 'root123', 'secret', 'secret123', 'flag', 'ctf', 'suju',
  'sujuterm', 'hacker', 'cyber', 'security', 'infosec', 'pentest', 'qwerty123',
  'asdf1234', 'pass1234', 'password123', '1q2w3e4r', '1q2w3e4r5t', 'zaq12wsx',
  'letmein123', 'monkey123', 'dragon123', 'sunshine1', 'iloveyou1', 'chocolate',
  'cookie', 'coffee', 'diamond', 'silver', 'golden', 'phoenix', 'spartan', 'falcon',
  'eagle', 'tiger', 'wolf', 'bear', 'shark', 'cobra', 'viper', 'ninja', 'samurai',
  'warrior', 'knight', 'king', 'queen', 'prince', 'angel', 'devil', 'heaven', 'hell',
  'matrix123', 'cyberpunk', 'anon', 'anonymous', 'zero', 'zerocool', 'crashoverride',
  'acidburn', 'gibson', 'hacktheplanet', '1337', 'leet', 'pwned', 'owned', 'exploit',
  'payload', 'shell', 'bash', 'linux', 'unix', 'windows', 'apple', 'google', 'amazon',
  'microsoft', 'cisco', 'router', 'switch', 'firewall', 'vpn', 'ssh', 'ftp', 'http',
  'https', 'localhost', '127.0.0.1', 'passw0rd', 'p@ssword', 'adm1n', 'r00t',
  'india', 'india123', 'mumbai', 'delhi', 'bangalore', 'chennai', 'kolkata', 'jaipur',
  'bharat', 'namaste', 'shiva', 'krishna', 'arjun', 'rohit', 'rahul', 'aman', 'ankit',
  'priya', 'pooja', 'neha', 'sneha', 'riya', 'amit', 'sumit', 'vikas', 'raj', 'kumar',
  'sharma', 'verma', 'singh', 'patel', 'reddy', 'nair', 'iyer', 'khan', 'ali', 'ahmed',
  '2020', '2021', '2022', '2023', '2024', '2025', '2026', '1998', '1999', '2001',
  '010203', '102030', '11223344', '999999', '88888888', '789456123', '147258369',
  'asdf', 'qwer', 'zxcv', 'abc', 'abcd', 'abcde', 'abcdef', 'hello', 'hello123',
  'world', 'test123', 'dev', 'prod', 'staging', 'internal', 'private', 'public',
  'token', 'apikey', 'jwt', 'auth', 'login', 'signin', 'signup', 'verify', 'otp',
  'master123', 'super123', 'power', 'energy', 'light', 'dark', 'night', 'day',
  'blue', 'red', 'green', 'black', 'white', 'orange', 'yellow', 'purple',
  'open', 'sesame', 'opensesame', 'magic', 'wizard', 'witch', 'ghost', 'phantom',
  'specter', 'sniper', 'trooper', 'soldier', 'captain', 'general', 'major', 'colonel',
  'alpha', 'beta', 'gamma', 'delta', 'omega', 'sigma', 'theta', 'lambda', 'zeta',
  'foobar', 'foo', 'bar', 'baz', 'qux', 'lorem', 'ipsum', 'dolor', 'sit', 'amet',
  '1', '12', '123', '0', '00', '000', '0000', '9999', '4321', '54321',
  'pass1', 'pass2', 'test1', 'test2', 'admin1', 'admin2', 'user1', 'user2',
  'root1', 'root2', 'guest1', 'demo123', 'sample', 'example', 'changeme123',
  'qwerty1', 'qwerty12', '123456a', 'a123456', 'password1!', 'Admin@123', 'Root@123',
  'Welcome@123', 'India@123', 'Pass@123', 'Test@123', 'User@123', 'Cyber@123',
  'Suju@123', 'Term@123', 'Hacker@123', 'Secret@123', 'Spring2024', 'Summer2024',
  'Winter2024', 'Autumn2024', 'Spring2025', 'Summer2025', 'Winter2025', 'Spring2026',
  '',
];

export interface CrackHashResult {
  matched: boolean;
  algorithm: 'MD5' | 'SHA-1' | 'SHA-256' | 'SHA-512';
  targetHash: string;
  plaintext?: string;
  testedCount: number;
  customWordsCount: number;
  durationMs: number;
}

export async function crackHashWordlist(
  rawHash: string,
  customWords: string[] = [],
): Promise<CrackHashResult> {
  const hash = rawHash.trim().toLowerCase();
  if (!/^[a-f0-9]+$/.test(hash)) {
    throw new Error('Provide a valid hexadecimal MD5 (32), SHA-1 (40), SHA-256 (64), or SHA-512 (128) hash.');
  }

  let algorithm: CrackHashResult['algorithm'];
  if (hash.length === 32) algorithm = 'MD5';
  else if (hash.length === 40) algorithm = 'SHA-1';
  else if (hash.length === 64) algorithm = 'SHA-256';
  else if (hash.length === 128) algorithm = 'SHA-512';
  else {
    throw new Error(
      `Unsupported hex hash length (${hash.length} chars). Supported: MD5 (32), SHA-1 (40), SHA-256 (64), SHA-512 (128).`,
    );
  }

  const seen = new Set<string>();
  const candidates: string[] = [];

  for (const w of customWords) {
    const clean = w.replace(/\r$/, '');
    if (!seen.has(clean)) {
      seen.add(clean);
      candidates.push(clean);
    }
  }
  const customWordsCount = candidates.length;

  for (const w of COMMON_WEAK_PASSWORDS) {
    if (!seen.has(w)) {
      seen.add(w);
      candidates.push(w);
    }
  }

  const encoder = new TextEncoder();
  const started = performance.now();
  let testedCount = 0;

  const BATCH_SIZE = 48;
  for (let i = 0; i < candidates.length; i += BATCH_SIZE) {
    const batch = candidates.slice(i, i + BATCH_SIZE);
    if (algorithm === 'MD5') {
      for (const word of batch) {
        testedCount++;
        const digest = md5Bytes(encoder.encode(word));
        if (digest === hash) {
          return {
            matched: true,
            algorithm,
            targetHash: hash,
            plaintext: word,
            testedCount,
            customWordsCount,
            durationMs: Math.max(1, Math.round(performance.now() - started)),
          };
        }
      }
    } else {
      const digests = await Promise.all(
        batch.map(async (word) => ({
          word,
          digest: await subtleDigestHex(algorithm as 'SHA-1' | 'SHA-256' | 'SHA-512', encoder.encode(word)),
        })),
      );
      for (const item of digests) {
        testedCount++;
        if (item.digest === hash) {
          return {
            matched: true,
            algorithm,
            targetHash: hash,
            plaintext: item.word,
            testedCount,
            customWordsCount,
            durationMs: Math.max(1, Math.round(performance.now() - started)),
          };
        }
      }
    }
    // Yield frame between batches
    await new Promise((r) => setTimeout(r, 0));
  }

  return {
    matched: false,
    algorithm,
    targetHash: hash,
    testedCount,
    customWordsCount,
    durationMs: Math.max(1, Math.round(performance.now() - started)),
  };
}
