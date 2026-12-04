import dns from 'node:dns/promises';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import {
  classifyEdgeVsOrigin,
  extractRegistrableRootDomain,
  safeParseJsonResponse,
  type EdgeAttribution,
} from './dnsAndAttribution.ts';

export {
  classifyEdgeVsOrigin,
  extractRegistrableRootDomain,
  safeParseJsonResponse,
  type EdgeAttribution,
};

export const SSRF_PROTECTION_NOTICE =
  'SSRF Protection Active: Internal, loopback (127.0.0.0/8, localhost, ::1), RFC1918 private (10.x, 172.16-31.x, 192.168.x), CGNAT (100.64.0.0/10), IPv6 ULA/link-local/6to4/Teredo (fc00::/7, fe80::/10, 2002::/16, 2001::/32), and cloud metadata (169.254.169.254) targets are strictly blocked across both IPv4/IPv6 DNS records and HTTP redirects.';

export interface DnsResolverAdapter {
  resolve4: (hostname: string) => Promise<string[]>;
  resolve6: (hostname: string) => Promise<string[]>;
  lookup: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
}

const DEFAULT_DNS_RESOLVER: DnsResolverAdapter = {
  resolve4: (h) => dns.resolve4(h),
  resolve6: (h) => dns.resolve6(h),
  lookup: (h) => dns.lookup(h, { all: true }),
};

export interface SsrfValidationOptions {
  resolver?: DnsResolverAdapter;
  allowPrivateForLocalTest?: boolean;
}

export function expandIpv6ToHextets(rawIp: string): number[] | null {
  if (!rawIp) return null;
  let ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }
  if (!ip || !ip.includes(':')) return null;

  // Convert trailing embedded IPv4 (e.g. ::ffff:127.0.0.1 or 2002:7f00:1::127.0.0.1) to two 16-bit hextets
  const lastColon = ip.lastIndexOf(':');
  const tail = ip.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!net.isIPv4(tail)) return null;
    const octets = tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  let headParts: string[] = [];
  let tailParts: string[] = [];

  if (doubleColonParts.length === 2) {
    headParts = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    tailParts = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (headParts.length + tailParts.length);
    if (missing < 1) return null;
    const zeros = new Array<string>(missing).fill('0');
    const combined = [...headParts, ...zeros, ...tailParts];
    if (combined.length !== 8) return null;
    const nums = combined.map((seg) => (/^[0-9a-f]{1,4}$/.test(seg) ? parseInt(seg, 16) : NaN));
    return nums.some((n) => Number.isNaN(n)) ? null : nums;
  }

  const parts = ip.split(':');
  if (parts.length !== 8) return null;
  const nums = parts.map((seg) => (/^[0-9a-f]{1,4}$/.test(seg) ? parseInt(seg, 16) : NaN));
  return nums.some((n) => Number.isNaN(n)) ? null : nums;
}

export function isPrivateOrBlockedIpv4(ip: string): boolean {
  if (!net.isIPv4(ip)) return true;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

export function isPrivateOrBlockedIp(ip: string): boolean {
  if (!ip) return true;
  let cleanIp = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = cleanIp.indexOf('%');
  if (zoneIdx !== -1) {
    cleanIp = cleanIp.slice(0, zoneIdx);
  }

  if (net.isIPv4(cleanIp)) {
    return isPrivateOrBlockedIpv4(cleanIp);
  }

  const h = expandIpv6ToHextets(cleanIp);
  if (!h) return true;

  const isAllZeroPrefix6 =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;

  // :: (unspecified) and ::1 (loopback)
  if (isAllZeroPrefix6 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) {
    return true;
  }

  // IPv4-compatible IPv6 (::w.x.y.z)
  if (isAllZeroPrefix6 && (h[6] !== 0 || h[7] > 1)) {
    const v4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isPrivateOrBlockedIpv4(v4);
  }

  // IPv4-mapped IPv6 (::ffff:0:0/96)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    const v4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isPrivateOrBlockedIpv4(v4);
  }

  // fe80::/10 link-local
  if ((h[0] & 0xffc0) === 0xfe80) return true;

  // fc00::/7 unique local addresses (fc00::/8 & fd00::/8)
  if ((h[0] & 0xfe00) === 0xfc00) return true;

  // 2002::/16 6to4 tunneling (often encapsulates private IPv4 in h[1]:h[2])
  if (h[0] === 0x2002) return true;

  // 2001::/32 Teredo tunneling
  if (h[0] === 0x2001 && h[1] === 0x0000) return true;

  // ff00::/8 multicast
  if ((h[0] & 0xff00) === 0xff00) return true;

  return false;
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.home')
  ) {
    return true;
  }
  if (net.isIP(host) || host.includes(':')) {
    return isPrivateOrBlockedIp(host);
  }
  return false;
}

export function normalizeScanTargetHost(raw: string): string {
  const trimmed = raw.trim().replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split('#')[0];
  if (!trimmed) return '';
  if (trimmed.startsWith('[')) {
    const endBracket = trimmed.indexOf(']');
    if (endBracket > 1) {
      return trimmed.slice(1, endBracket).replace(/\.+$/, '').toLowerCase();
    }
  }
  if (net.isIP(trimmed)) {
    return trimmed.toLowerCase();
  }
  const withoutPort = trimmed.replace(/:\d+$/, '');
  return withoutPort.replace(/\.+$/, '').toLowerCase();
}

export const STRICT_DOMAIN_SYNTAX_REGEX =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function isValidPublicDomain(domain: string): boolean {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, '');
  if (clean.length < 3 || clean.length > 253) return false;
  if (isBlockedHostname(clean)) return false;
  return STRICT_DOMAIN_SYNTAX_REGEX.test(clean);
}

export function isValidHostSyntax(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!clean || clean.length > 253) return false;
  if (net.isIP(clean) !== 0) return true;
  if (clean === 'localhost') return true;
  return STRICT_DOMAIN_SYNTAX_REGEX.test(clean);
}

export type DualStackResolutionResult =
  | {
      ok: true;
      host: string;
      primaryIp: string;
      ipFamily: 'IPv4' | 'IPv6';
      ipv4: string[];
      ipv6: string[];
      allIps: string[];
    }
  | {
      ok: false;
      status: number;
      code: 'INVALID_DOMAIN' | 'DNS_FAILURE' | 'BLOCKED_PRIVATE_IP';
      error: string;
      securityNotice?: string;
    };

export async function resolveAndValidateDualStack(
  rawHost: string,
  options: SsrfValidationOptions = {},
): Promise<DualStackResolutionResult> {
  const host = normalizeScanTargetHost(rawHost);
  if (!isValidHostSyntax(host)) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_DOMAIN',
      error: `Invalid domain or IP address syntax: "${rawHost || '(empty)'}".`,
    };
  }

  if (!options.allowPrivateForLocalTest && isBlockedHostname(host)) {
    return {
      ok: false,
      status: 403,
      code: 'BLOCKED_PRIVATE_IP',
      error: `Blocked private, loopback, or restricted hostname/IP (${host}).`,
      securityNotice: SSRF_PROTECTION_NOTICE,
    };
  }

  if (net.isIP(host) !== 0) {
    if (!options.allowPrivateForLocalTest && isPrivateOrBlockedIp(host)) {
      return {
        ok: false,
        status: 403,
        code: 'BLOCKED_PRIVATE_IP',
        error: `Blocked private, loopback, or restricted IP address (${host}).`,
        securityNotice: SSRF_PROTECTION_NOTICE,
      };
    }
    const isV6 = net.isIPv6(host);
    return {
      ok: true,
      host,
      primaryIp: host,
      ipFamily: isV6 ? 'IPv6' : 'IPv4',
      ipv4: isV6 ? [] : [host],
      ipv6: isV6 ? [host] : [],
      allIps: [host],
    };
  }

  const resolver = options.resolver || DEFAULT_DNS_RESOLVER;
  const withTimeout = <T>(promise: Promise<T>): Promise<T | null> =>
    Promise.race([promise, new Promise<null>((resolve) => setTimeout(() => resolve(null), 4000))]);

  const [v4Res, v6Res, lookupRes] = await Promise.all([
    withTimeout(resolver.resolve4(host).catch(() => [] as string[])),
    withTimeout(resolver.resolve6(host).catch(() => [] as string[])),
    withTimeout(resolver.lookup(host).catch(() => [] as Array<{ address: string; family: number }>)),
  ]);

  const ipv4Set = new Set<string>();
  const ipv6Set = new Set<string>();

  for (const ip of v4Res || []) {
    if (net.isIPv4(ip)) ipv4Set.add(ip);
  }
  for (const ip of v6Res || []) {
    if (net.isIPv6(ip)) ipv6Set.add(ip.toLowerCase());
  }
  for (const entry of lookupRes || []) {
    if (net.isIPv4(entry.address)) ipv4Set.add(entry.address);
    else if (net.isIPv6(entry.address)) ipv6Set.add(entry.address.toLowerCase());
  }

  const ipv4 = [...ipv4Set];
  const ipv6 = [...ipv6Set];
  const allIps = [...ipv4, ...ipv6];

  if (allIps.length === 0) {
    return {
      ok: false,
      status: 400,
      code: 'DNS_FAILURE',
      error: `Could not resolve hostname "${host}" (DNS NXDOMAIN or no A/AAAA records).`,
    };
  }

  if (!options.allowPrivateForLocalTest) {
    const blockedIp = allIps.find((ip) => isPrivateOrBlockedIp(ip));
    if (blockedIp) {
      return {
        ok: false,
        status: 403,
        code: 'BLOCKED_PRIVATE_IP',
        error: `Resolved IP (${blockedIp}) for "${host}" belongs to a private, loopback, IPv6 tunnel/ULA, or cloud metadata network.`,
        securityNotice: SSRF_PROTECTION_NOTICE,
      };
    }
  }

  const primaryIp = ipv4[0] || ipv6[0];
  return {
    ok: true,
    host,
    primaryIp,
    ipFamily: net.isIPv6(primaryIp) ? 'IPv6' : 'IPv4',
    ipv4,
    ipv6,
    allIps,
  };
}

export async function validatePublicUrlForSsrf(
  parsed: URL,
  options: SsrfValidationOptions = {},
): Promise<
  | { ok: true; resolvedIps: string[]; primaryIp: string; ipFamily: 'IPv4' | 'IPv6' }
  | { ok: false; status: number; code: string; error: string; securityNotice?: string }
> {
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_PROTOCOL',
      error: 'Only http:// and https:// URLs are allowed.',
    };
  }

  const resolved = await resolveAndValidateDualStack(parsed.hostname, options);
  if (!resolved.ok) {
    return resolved;
  }

  return {
    ok: true,
    resolvedIps: resolved.allIps,
    primaryIp: resolved.primaryIp,
    ipFamily: resolved.ipFamily,
  };
}

export interface RedirectHopRecord {
  hop: number;
  url: string;
  status: number;
  statusText: string;
  location?: string;
  latencyMs: number;
  resolvedIp: string;
}

export interface TracedHttpResult {
  finalUrl: string;
  initialUrl: string;
  response: globalThis.Response;
  redirectChain: RedirectHopRecord[];
  latencyMs: number;
}

export async function fetchWithManualSsrfRedirects(
  rawUrl: string,
  options: {
    method?: 'GET' | 'HEAD';
    headers?: Record<string, string>;
    timeoutMs?: number;
    maxHops?: number;
    ssrfOptions?: SsrfValidationOptions;
  } = {},
): Promise<TracedHttpResult> {
  let normalized = rawUrl.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `https://${normalized}`;
  }
  let currentUrl: URL;
  try {
    currentUrl = new URL(normalized);
  } catch {
    throw Object.assign(new Error('Invalid URL format.'), { httpStatus: 400 });
  }

  const maxHops = options.maxHops ?? 5;
  const timeoutMs = options.timeoutMs ?? 8000;
  const started = performance.now();
  const redirectChain: RedirectHopRecord[] = [];
  let upstream: globalThis.Response | null = null;

  for (let hop = 1; hop <= maxHops + 1; hop++) {
    const hopCheck = await validatePublicUrlForSsrf(currentUrl, options.ssrfOptions);
    if (!hopCheck.ok) {
      const prefix = hop > 1 ? 'Redirect target blocked: ' : '';
      throw Object.assign(new Error(`${prefix}${hopCheck.error}`), {
        httpStatus: hopCheck.status,
        securityNotice: hopCheck.securityNotice,
        redirectChain,
      });
    }

    const hopStart = performance.now();
    const resp = await fetch(currentUrl.toString(), {
      method: options.method || 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'User-Agent': 'SuJuTerm-Audit/1.2',
        ...(options.headers || {}),
      },
    });
    const hopLatency = Math.max(1, Math.round(performance.now() - hopStart));
    const locationHeader = resp.headers.get('location') || undefined;

    redirectChain.push({
      hop,
      url: currentUrl.toString(),
      status: resp.status,
      statusText: resp.statusText,
      ...(locationHeader ? { location: locationHeader } : {}),
      latencyMs: hopLatency,
      resolvedIp: hopCheck.primaryIp,
    });

    upstream = resp;
    if (resp.status >= 300 && resp.status < 400 && locationHeader) {
      if (hop > maxHops) {
        throw Object.assign(new Error(`Exceeded maximum redirect limit (${maxHops} hops).`), {
          httpStatus: 502,
          redirectChain,
        });
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(locationHeader, currentUrl);
      } catch {
        throw Object.assign(new Error(`Invalid redirect location header: ${locationHeader}`), {
          httpStatus: 502,
          redirectChain,
        });
      }
      const nextCheck = await validatePublicUrlForSsrf(nextUrl, options.ssrfOptions);
      if (!nextCheck.ok) {
        throw Object.assign(new Error(`Redirect target blocked: ${nextCheck.error}`), {
          httpStatus: nextCheck.status,
          securityNotice: nextCheck.securityNotice,
          redirectChain,
        });
      }
      currentUrl = nextUrl;
      continue;
    }
    break;
  }

  if (!upstream) {
    throw Object.assign(new Error('No HTTP response received.'), { httpStatus: 502 });
  }

  return {
    initialUrl: redirectChain[0]?.url || currentUrl.toString(),
    finalUrl: currentUrl.toString(),
    response: upstream,
    redirectChain,
    latencyMs: Math.max(1, Math.round(performance.now() - started)),
  };
}

export interface HeaderHttpFallbackResult extends TracedHttpResult {
  fellBackToHttp: boolean;
  httpFallbackReason?: string;
}

export async function fetchHeadersWithHttpFallback(
  rawUrl: string,
  options: {
    timeoutMs?: number;
    maxHops?: number;
    headers?: Record<string, string>;
    ssrfOptions?: SsrfValidationOptions;
    fetchWithRedirects?: (
      targetUrl: string,
      opts?: {
        method?: 'GET' | 'HEAD';
        timeoutMs?: number;
        maxHops?: number;
        headers?: Record<string, string>;
        ssrfOptions?: SsrfValidationOptions;
      },
    ) => Promise<TracedHttpResult>;
  } = {},
): Promise<HeaderHttpFallbackResult> {
  const fetcher = options.fetchWithRedirects || fetchWithManualSsrfRedirects;
  const fetchOpts = {
    method: 'GET' as const,
    timeoutMs: options.timeoutMs ?? 7000,
    maxHops: options.maxHops ?? 4,
    headers: options.headers ?? { 'User-Agent': 'SuJuTerm-HeaderAudit/1.2' },
    ssrfOptions: options.ssrfOptions,
  };

  try {
    const res = await fetcher(rawUrl, fetchOpts);
    return { ...res, fellBackToHttp: false };
  } catch (err) {
    const e = err as Error & { httpStatus?: number; securityNotice?: string };
    // Never bypass SSRF or validation errors
    if (e.securityNotice || e.httpStatus === 403 || e.httpStatus === 400) {
      throw err;
    }

    let parsed: URL | null = null;
    try {
      parsed = new URL(rawUrl);
    } catch {
      parsed = null;
    }

    if (!parsed || parsed.protocol !== 'https:') {
      throw err;
    }

    const msgLower = (e?.message || '').toLowerCase();
    const isTransportOrTlsFailure =
      msgLower.includes('econnrefused') ||
      msgLower.includes('connection refused') ||
      msgLower.includes('fetch failed') ||
      msgLower.includes('econnreset') ||
      msgLower.includes('etimedout') ||
      msgLower.includes('timed out') ||
      msgLower.includes('timeout') ||
      msgLower.includes('ssl') ||
      msgLower.includes('tls') ||
      msgLower.includes('handshake') ||
      msgLower.includes('socket');

    if (!isTransportOrTlsFailure) {
      throw err;
    }

    const httpUrl = rawUrl.replace(/^https:\/\//i, 'http://');
    const httpRes = await fetcher(httpUrl, fetchOpts);
    return {
      ...httpRes,
      fellBackToHttp: true,
      httpFallbackReason: `HTTPS connection failed (${e.message}); fell back cleanly to HTTP (${httpUrl})`,
    };
  }
}

// ============================================================================
// 1. Full X.509 TLS Verification (SAN, Certificate Chain & Expiration)
// ============================================================================

export function matchSanPattern(hostname: string, sanEntry: string): boolean {
  const target = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const entry = sanEntry
    .trim()
    .toLowerCase()
    .replace(/^(?:dns|ip address):\s*/i, '')
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');

  if (!target || !entry) return false;

  if (net.isIP(target) || net.isIP(entry)) {
    return target === entry;
  }

  if (target === entry) return true;

  // RFC 6125 left-most single-label wildcard matching: *.example.com
  if (entry.startsWith('*.') && entry.indexOf('*', 2) === -1) {
    const suffix = entry.slice(2);
    if (!suffix.includes('.')) return false;
    const dotIdx = target.indexOf('.');
    if (dotIdx <= 0) return false;
    const firstLabel = target.slice(0, dotIdx);
    const rest = target.slice(dotIdx + 1);
    return Boolean(firstLabel) && rest === suffix;
  }

  return false;
}

export type TlsChainStatus = 'VALID' | 'SELF-SIGNED' | 'UNTRUSTED_ROOT' | 'EXPIRED';
export type TlsSanStatus = 'MATCHED' | 'SAN_MISMATCH' | 'MISSING_SAN';
export type TlsExpirationStatus = 'VALID' | 'EXPIRING_SOON' | 'EXPIRED' | 'UNKNOWN';

export function formatUtcDateIso(rawDate: string): string | null {
  if (!rawDate) return null;
  const ms = Date.parse(rawDate);
  if (Number.isNaN(ms)) return null;
  return `${new Date(ms).toISOString().slice(0, 10)} UTC`;
}

export function formatTlsExpirationDisplay(validTo: string, daysRemaining: number | null): string {
  const utcDate = formatUtcDateIso(validTo);
  const dateLabel = utcDate || validTo || 'Unknown date';
  if (daysRemaining === null) {
    return `Expires: ${dateLabel}`;
  }
  if (daysRemaining < 0) {
    return `EXPIRED: ${dateLabel} (${Math.abs(daysRemaining)} day${Math.abs(daysRemaining) === 1 ? '' : 's'} ago)`;
  }
  return `Expires: ${dateLabel} (${daysRemaining} day${daysRemaining === 1 ? '' : 's'} remaining${daysRemaining < 30 ? ' — EXPIRING SOON' : ''})`;
}

export interface EvaluatedTlsCertificate {
  subjectCN: string;
  issuerOrg: string;
  validFrom: string;
  validTo: string;
  validToUtc: string | null;
  daysRemaining: number | null;
  isExpired: boolean;
  isExpiringSoon: boolean;
  expirationStatus: TlsExpirationStatus;
  expirationDisplay: string;
  sans: string[];
  cnMatched: boolean;
  sanMatched: boolean;
  matchedSanEntry?: string;
  sanStatus: TlsSanStatus;
  sanMessage: string;
  chainStatus: TlsChainStatus;
  authorized: boolean;
  authorizationError: string | null;
  isSelfSigned: boolean;
  serialNumber?: string;
  fingerprint256?: string;
}

export function evaluateX509Certificate(params: {
  hostname: string;
  cert: tls.DetailedPeerCertificate | tls.PeerCertificate;
  socketAuthorized: boolean;
  socketAuthorizationError: string | null;
  nowMs?: number;
}): EvaluatedTlsCertificate {
  const { hostname, cert, socketAuthorized, socketAuthorizationError, nowMs = Date.now() } = params;

  const pickField = (val: unknown): string => {
    if (typeof val === 'string') return val;
    if (Array.isArray(val) && typeof val[0] === 'string') return val[0];
    return '';
  };

  const subjectCN = pickField(cert.subject?.CN) || 'N/A';
  const issuerOrg = pickField(cert.issuer?.O) || pickField(cert.issuer?.CN) || 'Unknown Issuer';
  const validFrom = cert.valid_from || '';
  const validTo = cert.valid_to || '';
  const validToUtc = formatUtcDateIso(validTo);

  let daysRemaining: number | null = null;
  if (validTo) {
    const expMs = Date.parse(validTo);
    if (!Number.isNaN(expMs)) {
      daysRemaining = Math.floor((expMs - nowMs) / (1000 * 60 * 60 * 24));
    }
  }

  const isExpired = daysRemaining !== null && daysRemaining < 0;
  const isExpiringSoon = daysRemaining !== null && daysRemaining >= 0 && daysRemaining < 30;
  const expirationDisplay = formatTlsExpirationDisplay(validTo, daysRemaining);
  const expirationStatus: TlsExpirationStatus =
    daysRemaining === null
      ? 'UNKNOWN'
      : isExpired
        ? 'EXPIRED'
        : isExpiringSoon
          ? 'EXPIRING_SOON'
          : 'VALID';

  const rawSans = typeof cert.subjectaltname === 'string' ? cert.subjectaltname : '';
  const sans = rawSans
    .split(',')
    .map((s) => s.trim().replace(/^(?:DNS|IP Address):\s*/i, ''))
    .filter(Boolean);

  const cnMatched = subjectCN !== 'N/A' && matchSanPattern(hostname, subjectCN);
  const matchedSanEntry = sans.find((s) => matchSanPattern(hostname, s));
  const sanMatched = Boolean(matchedSanEntry);

  // Also invoke Node's RFC 6125 checkServerIdentity for defense-in-depth verification
  let identityCheckErr: string | null = null;
  if (!net.isIP(hostname)) {
    const err = tls.checkServerIdentity(hostname, cert as tls.PeerCertificate);
    if (err) identityCheckErr = err.message;
  }

  let sanStatus: TlsSanStatus;
  let sanMessage: string;
  if (sans.length === 0) {
    sanStatus = 'MISSING_SAN';
    sanMessage = cnMatched
      ? 'SAN Missing (CN-Only Legacy Certificate — Rejected by Modern Browsers / RFC 6125)'
      : 'SAN Missing & Hostname Mismatch';
  } else if (!sanMatched || identityCheckErr) {
    sanStatus = 'SAN_MISMATCH';
    sanMessage = cnMatched
      ? `SAN Hostname Mismatch (CN "${subjectCN}" matches, but SAN entries [${sans.slice(0, 4).join(', ')}] do not match "${hostname}")`
      : `SAN Hostname Mismatch ("${hostname}" not covered by SAN [${sans.slice(0, 4).join(', ')}])`;
  } else {
    sanStatus = 'MATCHED';
    sanMessage = `SAN Match Verified (${matchedSanEntry})`;
  }

  const isSelfSigned =
    Boolean(cert.issuer && cert.subject) &&
    JSON.stringify(cert.issuer) === JSON.stringify(cert.subject);

  const errCode = socketAuthorizationError || '';
  let chainStatus: TlsChainStatus;
  if (isExpired || errCode === 'CERT_HAS_EXPIRED') {
    chainStatus = 'EXPIRED';
  } else if (
    isSelfSigned ||
    errCode === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
    errCode === 'SELF_SIGNED_CERT_IN_CHAIN'
  ) {
    chainStatus = 'SELF-SIGNED';
  } else if (!socketAuthorized && errCode !== 'ERR_TLS_CERT_ALTNAME_INVALID') {
    chainStatus = 'UNTRUSTED_ROOT';
  } else {
    chainStatus = 'VALID';
  }

  const effectiveAuthError =
    !sanMatched && !errCode
      ? 'ERR_TLS_CERT_ALTNAME_INVALID'
      : socketAuthorizationError || identityCheckErr || null;

  const authorized =
    Boolean(socketAuthorized) &&
    sanStatus === 'MATCHED' &&
    chainStatus === 'VALID' &&
    !isExpired;

  return {
    subjectCN,
    issuerOrg,
    validFrom,
    validTo,
    validToUtc,
    daysRemaining,
    isExpired,
    isExpiringSoon,
    expirationStatus,
    expirationDisplay,
    sans: sans.slice(0, 100),
    cnMatched,
    sanMatched,
    ...(matchedSanEntry ? { matchedSanEntry } : {}),
    sanStatus,
    sanMessage,
    chainStatus,
    authorized,
    authorizationError: authorized ? null : effectiveAuthError,
    isSelfSigned,
    serialNumber: cert.serialNumber,
    fingerprint256: cert.fingerprint256,
  };
}

export interface DirectTlsResult extends EvaluatedTlsCertificate {
  domain: string;
  port: number;
  resolvedIp: string;
  tlsProtocol: string;
  cipher?: string;
}

export function runSingleTlsHandshake(
  domain: string,
  resolvedIp: string,
  options: {
    port?: number;
    connectHost?: string;
    timeoutMs?: number;
    ca?: string | Buffer | Array<string | Buffer>;
  } = {},
): Promise<DirectTlsResult> {
  const port = options.port ?? 443;
  const connectHost = options.connectHost || resolvedIp || domain;
  const timeoutMs = options.timeoutMs ?? 8000;

  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = tls.connect({
      host: connectHost,
      port,
      ...(net.isIP(domain) ? {} : { servername: domain }),
      rejectUnauthorized: false,
      ...(options.ca ? { ca: options.ca } : {}),
    });

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };

    socket.setTimeout(timeoutMs);

    socket.once('timeout', () => {
      finishError(new Error(`TLS handshake to ${domain}:${port} timed out after ${timeoutMs}ms.`));
    });

    socket.once('error', (err) => {
      finishError(new Error(`TLS connection to ${domain}:${port} failed: ${err.message}`));
    });

    socket.once('secureConnect', () => {
      if (settled) return;
      try {
        const cert = socket.getPeerCertificate(true);
        if (!cert || Object.keys(cert).length === 0) {
          finishError(new Error(`No X.509 peer certificate presented by ${domain}:${port}.`));
          return;
        }

        const evaluated = evaluateX509Certificate({
          hostname: domain,
          cert,
          socketAuthorized: Boolean(socket.authorized),
          socketAuthorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        });

        const tlsProtocol = socket.getProtocol() || 'Unknown';
        const cipher = socket.getCipher()?.name;
        const remoteAddr = socket.remoteAddress || resolvedIp;

        settled = true;
        socket.end();
        socket.destroy();

        resolve({
          domain,
          port,
          resolvedIp: remoteAddr,
          tlsProtocol,
          cipher,
          ...evaluated,
        });
      } catch (err) {
        finishError(err instanceof Error ? err : new Error('Failed to parse TLS certificate.'));
      }
    });
  });
}

export async function performDirectTlsHandshake(
  domain: string,
  resolvedIp: string,
  options: { port?: number; ca?: string | Buffer | Array<string | Buffer> } = {},
): Promise<DirectTlsResult> {
  try {
    return await runSingleTlsHandshake(domain, resolvedIp, { ...options, timeoutMs: 8000 });
  } catch {
    return await runSingleTlsHandshake(domain, resolvedIp, { ...options, timeoutMs: 8000 });
  }
}

export async function classifyHttpOnlySslOutcome(params: {
  domain: string;
  resolvedIp: string;
  ipFamily?: 'IPv4' | 'IPv6';
  errorMessage: string;
  probePort?: (
    ip: string,
    port: number,
    timeoutMs?: number,
  ) => Promise<{ state: string }>;
}): Promise<
  | {
      notApplicable: true;
      sourceModule: 'ssl-check';
      timestampUtc: string;
      verificationStatus: 'NOT APPLICABLE / NO HTTPS';
      httpOnlyTarget: true;
      domain: string;
      port: number;
      resolvedIp: string;
      reason: string;
      tlsProtocol: string;
      authorized: false;
      sanStatus: 'NOT_APPLICABLE';
      sanMessage: string;
      chainStatus: 'NOT_APPLICABLE';
      expirationDisplay: string;
      sans: string[];
    }
  | { notApplicable: false }
> {
  const errLower = params.errorMessage.toLowerCase();
  const looksRefusedOrClosed =
    errLower.includes('econnrefused') ||
    errLower.includes('connection refused') ||
    errLower.includes('timed out');

  if (!looksRefusedOrClosed) {
    return { notApplicable: false };
  }

  const probe = params.probePort || ((ip, port, t) => probeTcpPortState(ip, port, t));
  try {
    const [p443, p80] = await Promise.all([
      errLower.includes('econnrefused') || errLower.includes('connection refused')
        ? Promise.resolve({ state: 'CLOSED' })
        : probe(params.resolvedIp, 443, 2200),
      probe(params.resolvedIp, 80, 2200),
    ]);
    if (p443.state === 'CLOSED' && p80.state === 'OPEN') {
      const msg = 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)';
      return {
        notApplicable: true,
        sourceModule: 'ssl-check',
        timestampUtc: new Date().toISOString(),
        verificationStatus: 'NOT APPLICABLE / NO HTTPS',
        httpOnlyTarget: true,
        domain: params.domain,
        port: 443,
        resolvedIp: params.resolvedIp,
        reason: msg,
        tlsProtocol: 'N/A (HTTP only — Port 443 CLOSED)',
        authorized: false,
        sanStatus: 'NOT_APPLICABLE',
        sanMessage: msg,
        chainStatus: 'NOT_APPLICABLE',
        expirationDisplay: 'NOT APPLICABLE (Port 443 CLOSED — HTTP only)',
        sans: [],
      };
    }
  } catch {
    // ignore probe errors and fall back to TLS error reporting
  }
  return { notApplicable: false };
}

// Edge attribution helper is imported & re-exported from ./dnsAndAttribution.ts

// ============================================================================
// 3. Strict HTTP 403 / 401 & Dir-Recon Exposure Classification
// ============================================================================

export interface DirReconClassification {
  ok: boolean;
  exposed: boolean;
  severity: 'CRITICAL' | 'HIGH' | 'LOW' | 'INFO';
  classification: string;
  preview?: string;
}

function isSoft404HtmlBody(trimmed: string, baseline404Text?: string): boolean {
  const looksLikeHtml = /<(?:!doctype|html|head|body|script|meta|div)\b/i.test(trimmed);
  if (!looksLikeHtml) return false;

  if (baseline404Text) {
    const normA = trimmed.replace(/\s+/g, ' ').slice(0, 1500);
    const normB = baseline404Text.trim().replace(/\s+/g, ' ').slice(0, 1500);
    if (normB.length >= 30) {
      if (normA === normB || normA.slice(0, 300) === normB.slice(0, 300)) {
        return true;
      }
      const titleA = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(normA)?.[1]?.trim().toLowerCase();
      const titleB = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(normB)?.[1]?.trim().toLowerCase();
      if (titleA && titleB && titleA === titleB && Math.abs(normA.length - normB.length) <= Math.max(150, normB.length * 0.25)) {
        return true;
      }
    }
  }

  const hasSpaShellMarkers =
    /id=["'](?:root|app|__next|__nuxt)["']|\/_next\/static\/|__NEXT_DATA__|\/assets\/index-[a-z0-9_-]+\.js|vite\/client|react-refresh|window\.__INITIAL_STATE__|you need to enable javascript/i.test(
      trimmed,
    );
  const hasSoft404Title =
    /<title[^>]*>\s*(?:404|not found|page not found|error 404)\b/i.test(trimmed) ||
    /<h1[^>]*>\s*(?:404|page not found|not found)\b/i.test(trimmed);

  return hasSpaShellMarkers || hasSoft404Title;
}

export function classifyDirReconResult(
  path: string,
  status: number,
  bodyText: string,
  location?: string,
  baseline404Text?: string,
): DirReconClassification {
  if (status === 403 || status === 401) {
    return {
      ok: false,
      exposed: false,
      severity: 'INFO',
      classification: `[ACCESS DENIED / PROTECTED - HTTP ${status}] (Informational)`,
    };
  }

  if (status >= 300 && status < 400) {
    return {
      ok: false,
      exposed: false,
      severity: 'INFO',
      classification: `[REDIRECT - HTTP ${status}${location ? ` -> ${location}` : ''}] (Informational)`,
    };
  }

  if (status === 200) {
    const trimmed = bodyText.trim();
    const looksLikeHtml = /<(?:!doctype|html|head|body)\b/i.test(trimmed);
    const soft404 = isSoft404HtmlBody(trimmed, baseline404Text);

    if (path === '/.git/HEAD') {
      const validGitHead = !looksLikeHtml && /^(?:ref:\s*refs\/|[0-9a-f]{40}\b)/i.test(trimmed);
      if (validGitHead) {
        return {
          ok: true,
          exposed: true,
          severity: 'CRITICAL',
          classification: '[EXPOSED GIT REPOSITORY - VERIFIED HTTP 200] (CRITICAL)',
          preview: trimmed.slice(0, 220).replace(/\s+/g, ' '),
        };
      }
      return {
        ok: false,
        exposed: false,
        severity: 'INFO',
        classification: '[SOFT-404 / SPA FALLBACK (INFORMATIONAL)]',
      };
    }

    if (path === '/.env') {
      const validEnv = !looksLikeHtml && /^[A-Z][A-Z0-9_]{1,40}\s*=\s*\S+/m.test(trimmed);
      if (validEnv) {
        return {
          ok: true,
          exposed: true,
          severity: 'CRITICAL',
          classification: '[EXPOSED ENV FILE - VERIFIED HTTP 200] (CRITICAL)',
          preview: '[Redacted secret lines detected — verify manually]',
        };
      }
      return {
        ok: false,
        exposed: false,
        severity: 'INFO',
        classification: '[SOFT-404 / SPA FALLBACK (INFORMATIONAL)]',
      };
    }

    if (soft404) {
      return {
        ok: false,
        exposed: false,
        severity: 'INFO',
        classification: '[SOFT-404 / SPA FALLBACK (INFORMATIONAL)]',
      };
    }

    if (path === '/admin') {
      return {
        ok: true,
        exposed: true,
        severity: 'LOW',
        classification: '[ADMIN PATH ACCESSIBLE - HTTP 200] (Verify Auth Enforcement)',
        preview: trimmed.slice(0, 220).replace(/\s+/g, ' '),
      };
    }

    if (path === '/api') {
      return {
        ok: true,
        exposed: false,
        severity: 'INFO',
        classification: '[ACCESSIBLE API ENDPOINT - HTTP 200] (Informational)',
        preview: trimmed.slice(0, 220).replace(/\s+/g, ' '),
      };
    }

    if (looksLikeHtml && (path === '/robots.txt' || path === '/sitemap.xml')) {
      return {
        ok: false,
        exposed: false,
        severity: 'INFO',
        classification: '[SOFT-404 / SPA FALLBACK (INFORMATIONAL)]',
      };
    }

    return {
      ok: true,
      exposed: false,
      severity: 'INFO',
      classification: '[PUBLIC METADATA - HTTP 200] (Informational)',
      preview: trimmed.slice(0, 220).replace(/\s+/g, ' '),
    };
  }

  if (status === 0) {
    return {
      ok: false,
      exposed: false,
      severity: 'INFO',
      classification: '[UNREACHABLE / TIMEOUT] (Informational)',
    };
  }

  return {
    ok: false,
    exposed: false,
    severity: 'INFO',
    classification: `[NOT EXPOSED - HTTP ${status}] (Informational)`,
  };
}

// ============================================================================
// 4. Hardened Port Scanner Engine (v2 + TLS SAN/Chain + Edge Attribution)
// ============================================================================

export type PortState = 'OPEN' | 'CLOSED' | 'FILTERED' | 'ERROR';
export type ConfidenceLevel =
  | 'HIGH - Verified Banner/TLS'
  | 'MEDIUM - HTTP Response'
  | 'LOW - Port Heuristic Only'
  | 'N/A';

export interface PortSpec {
  port: number;
  heuristic: string;
}

export const STANDARD_SCAN_PORTS: PortSpec[] = [
  { port: 21, heuristic: 'FTP (Port 21)' },
  { port: 22, heuristic: 'SSH (Port 22)' },
  { port: 25, heuristic: 'SMTP (Port 25)' },
  { port: 53, heuristic: 'DNS (Port 53)' },
  { port: 80, heuristic: 'HTTP (Port 80)' },
  { port: 110, heuristic: 'POP3 (Port 110)' },
  { port: 143, heuristic: 'IMAP (Port 143)' },
  { port: 443, heuristic: 'HTTPS (Port 443)' },
  { port: 445, heuristic: 'SMB (Port 445)' },
  { port: 3306, heuristic: 'MySQL (Port 3306)' },
  { port: 3389, heuristic: 'RDP (Port 3389)' },
  { port: 5432, heuristic: 'PostgreSQL (Port 5432)' },
  { port: 6379, heuristic: 'Redis (Port 6379)' },
  { port: 8080, heuristic: 'HTTP-Alt (Port 8080)' },
  { port: 8443, heuristic: 'HTTPS-Alt (Port 8443)' },
];

export const TOP_AUTO_RECON_PORTS: PortSpec[] = [
  { port: 22, heuristic: 'SSH (Port 22)' },
  { port: 80, heuristic: 'HTTP (Port 80)' },
  { port: 443, heuristic: 'HTTPS (Port 443)' },
  { port: 8080, heuristic: 'HTTP-Alt (Port 8080)' },
  { port: 8443, heuristic: 'HTTPS-Alt (Port 8443)' },
];

export type FindingSeverityTier = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type FindingVerificationStatus = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT VERIFIED';

export interface PortProbeOutcome {
  port: number;
  state: PortState;
  errorCode?: string;
  heuristicService: string;
  verifiedService: string;
  confidence: ConfidenceLevel;
  classification: string;
  severity?: FindingSeverityTier;
  findingStatus?: FindingVerificationStatus;
  evidence: string;
  banner?: string;
  httpStatus?: number;
  serverHeader?: string;
  edgeAttribution?: EdgeAttribution;
  tlsProtocol?: string;
  tlsVerified?: boolean;
  tlsSanStatus?: TlsSanStatus;
  tlsChainStatus?: TlsChainStatus;
  latencyMs: number;
}

export function classifyEdgePortHttpOutcome(params: {
  port: number;
  httpStatus?: number;
  edge?: EdgeAttribution;
  tlsCertAuthorized?: boolean;
  tlsSanStatus?: TlsSanStatus;
  tlsExpired?: boolean;
}): {
  classification: string;
  severity: FindingSeverityTier;
  findingStatus: FindingVerificationStatus;
} {
  const { port, httpStatus, edge, tlsCertAuthorized, tlsSanStatus, tlsExpired } = params;
  const hasTlsFault =
    tlsExpired === true ||
    tlsCertAuthorized === false ||
    (tlsSanStatus !== undefined && tlsSanStatus !== 'MATCHED');

  if (hasTlsFault) {
    return {
      classification: edge?.isEdge
        ? `Edge TLS Certificate Issue (${edge.provider} — SAN=${tlsSanStatus || 'UNKNOWN'})`
        : `TLS Certificate Issue (SAN=${tlsSanStatus || 'UNKNOWN'})`,
      severity: 'MEDIUM',
      findingStatus: 'CONFIRMED',
    };
  }

  if ((port === 8080 || port === 8443) && (httpStatus === 403 || httpStatus === 401)) {
    return {
      classification: edge?.isEdge
        ? `[INFORMATIONAL - Edge Port Returning HTTP ${httpStatus}] (${edge.provider})`
        : `[INFORMATIONAL - Protected Port Returning HTTP ${httpStatus}]`,
      severity: 'INFORMATIONAL',
      findingStatus: 'INFORMATIONAL',
    };
  }

  return {
    classification: edge?.isEdge
      ? `Exposed Edge Proxy Service (${edge.provider} — Informational)`
      : 'Exposed Network Service (Informational)',
    severity: 'INFORMATIONAL',
    findingStatus: 'INFORMATIONAL',
  };
}

export interface PortScanReport {
  host: string;
  originalHost: string;
  ipFamily: 'IPv4' | 'IPv6';
  ipv4Address: string | null;
  ipv6Address: string | null;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  scannedFamily: string;
  allResolvedIps: string[];
  securityNotice: string;
  summary: {
    resolvedIp: string;
    ipFamily: 'IPv4' | 'IPv6';
    ipv4Address: string | null;
    ipv6Address: string | null;
    scannedFamily: string;
    totalPortsScanned: number;
    openCount: number;
    closedCount: number;
    filteredCount: number;
    errorCount: number;
    scanDurationMs: number;
    verificationStatus: string;
    edgeAttribution: string;
    cdnEdgeProvider: string | null;
  };
  results: PortProbeOutcome[];
}

export function probeTcpPortState(
  resolvedIp: string,
  port: number,
  timeoutMs = 2500,
): Promise<{ state: PortState; errorCode?: string; latencyMs: number }> {
  return new Promise((resolve) => {
    const started = performance.now();
    const socket = new net.Socket();
    let settled = false;
    let hardTimer: ReturnType<typeof setTimeout> | null = null;

    const finish = (state: PortState, errorCode?: string) => {
      if (settled) return;
      settled = true;
      if (hardTimer) clearTimeout(hardTimer);
      socket.destroy();
      resolve({
        state,
        ...(errorCode ? { errorCode } : {}),
        latencyMs: Math.max(1, Math.round(performance.now() - started)),
      });
    };

    hardTimer = setTimeout(() => finish('FILTERED'), timeoutMs + 50);

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => finish('OPEN'));
    socket.once('timeout', () => finish('FILTERED'));
    socket.once('error', (err: NodeJS.ErrnoException) => {
      const code = err?.code || 'SOCKET_ERR';
      if (code === 'ECONNREFUSED') finish('CLOSED', code);
      else if (code === 'ETIMEDOUT') finish('FILTERED', code);
      else finish('ERROR', code);
    });

    socket.connect(port, resolvedIp);
  });
}

function readTcpBannerPinned(resolvedIp: string, port: number, timeoutMs = 1200): Promise<string | null> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    const finish = (banner: string | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(banner);
    };

    socket.setTimeout(timeoutMs);

    socket.on('data', (chunk: Buffer) => {
      const remaining = 256 - totalBytes;
      if (remaining > 0) {
        chunks.push(chunk.subarray(0, remaining));
        totalBytes += Math.min(chunk.length, remaining);
      }
      if (totalBytes >= 256 || chunk.includes(0x0a)) {
        const raw = Buffer.concat(chunks).toString('utf8');
        const cleaned = raw.replace(/[^\x20-\x7e]/g, ' ').replace(/\s+/g, ' ').trim();
        finish(cleaned || null);
      }
    });

    socket.once('timeout', () => {
      if (totalBytes > 0) {
        const raw = Buffer.concat(chunks).toString('utf8');
        const cleaned = raw.replace(/[^\x20-\x7e]/g, ' ').replace(/\s+/g, ' ').trim();
        finish(cleaned || null);
      } else {
        finish(null);
      }
    });

    socket.once('error', () => finish(null));
    socket.once('close', () => {
      if (!settled) {
        const raw = Buffer.concat(chunks).toString('utf8');
        const cleaned = raw.replace(/[^\x20-\x7e]/g, ' ').replace(/\s+/g, ' ').trim();
        finish(cleaned || null);
      }
    });

    socket.connect(port, resolvedIp);
  });
}

function parseRawHttpHeadBlock(rawHttp: string): {
  statusCode?: number;
  headers: Record<string, string>;
} {
  const headerBlock = rawHttp.split('\r\n\r\n')[0] || rawHttp;
  const lines = headerBlock.split(/\r?\n/);
  const statusMatch = lines[0]?.match(/^HTTP\/\d\.\d\s+(\d{3})/i);
  const headers: Record<string, string> = {};
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(':');
    if (idx > 0) {
      const k = lines[i].slice(0, idx).trim().toLowerCase();
      const v = lines[i].slice(idx + 1).trim();
      headers[k] = v;
    }
  }
  return {
    statusCode: statusMatch ? Number(statusMatch[1]) : undefined,
    headers,
  };
}

function probeHttpPinned(
  host: string,
  resolvedIp: string,
  port: number,
  timeoutMs = 2200,
): Promise<{ statusCode?: number; headers: Record<string, string> } | null> {
  return new Promise((resolve) => {
    const reqHostHeader = net.isIP(host)
      ? net.isIPv6(resolvedIp)
        ? `[${resolvedIp}]`
        : resolvedIp
      : host;

    const clientReq = http.request(
      {
        host: resolvedIp,
        port,
        method: 'HEAD',
        path: '/',
        timeout: timeoutMs,
        headers: {
          Host: reqHostHeader,
          'User-Agent': 'SuJuTerm-PortProbe/1.2',
          Connection: 'close',
        },
      },
      (resp) => {
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(resp.headers)) {
          if (typeof v === 'string') headers[k.toLowerCase()] = v;
          else if (Array.isArray(v)) headers[k.toLowerCase()] = v.join(', ');
        }
        resp.resume();
        resolve({ statusCode: resp.statusCode, headers });
      },
    );

    clientReq.once('timeout', () => {
      clientReq.destroy();
      resolve(null);
    });
    clientReq.once('error', () => {
      clientReq.destroy();
      resolve(null);
    });
    clientReq.end();
  });
}

function probeTlsAndHttpPinned(
  host: string,
  resolvedIp: string,
  port: number,
  timeoutMs = 2200,
  ca?: string | Buffer | Array<string | Buffer>,
): Promise<{
  tlsAvailable: boolean;
  tlsProtocol?: string;
  evaluatedCert?: EvaluatedTlsCertificate;
  httpStatus?: number;
  headers: Record<string, string>;
}> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (resObj: {
      tlsAvailable: boolean;
      tlsProtocol?: string;
      evaluatedCert?: EvaluatedTlsCertificate;
      httpStatus?: number;
      headers: Record<string, string>;
    }) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(resObj);
    };

    const socket = tls.connect({
      host: resolvedIp,
      port,
      ...(net.isIP(host) ? {} : { servername: host }),
      rejectUnauthorized: false,
      ...(ca ? { ca } : {}),
    });

    socket.setTimeout(timeoutMs);
    socket.once('timeout', () => finish({ tlsAvailable: false, headers: {} }));
    socket.once('error', () => finish({ tlsAvailable: false, headers: {} }));

    socket.once('secureConnect', () => {
      const tlsProtocol = socket.getProtocol() || undefined;
      const cert = socket.getPeerCertificate(true);
      const evaluatedCert =
        cert && Object.keys(cert).length > 0
          ? evaluateX509Certificate({
              hostname: host,
              cert,
              socketAuthorized: Boolean(socket.authorized),
              socketAuthorizationError: socket.authorizationError
                ? String(socket.authorizationError)
                : null,
            })
          : undefined;

      const hostHeader = net.isIP(host)
        ? net.isIPv6(resolvedIp)
          ? `[${resolvedIp}]`
          : resolvedIp
        : host;

      let rawHttp = '';
      const httpTimer = setTimeout(() => {
        finish({ tlsAvailable: true, tlsProtocol, evaluatedCert, headers: {} });
      }, 1500);

      socket.on('data', (chunk: Buffer) => {
        rawHttp += chunk.toString('utf8');
        if (rawHttp.includes('\r\n\r\n') || rawHttp.length >= 2048) {
          clearTimeout(httpTimer);
          const parsedHead = parseRawHttpHeadBlock(rawHttp);
          finish({
            tlsAvailable: true,
            tlsProtocol,
            evaluatedCert,
            httpStatus: parsedHead.statusCode,
            headers: parsedHead.headers,
          });
        }
      });

      socket.once('end', () => {
        clearTimeout(httpTimer);
        const parsedHead = parseRawHttpHeadBlock(rawHttp);
        finish({
          tlsAvailable: true,
          tlsProtocol,
          evaluatedCert,
          httpStatus: parsedHead.statusCode,
          headers: parsedHead.headers,
        });
      });

      socket.write(
        `HEAD / HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: SuJuTerm-PortProbe/1.2\r\nConnection: close\r\n\r\n`,
      );
    });
  });
}

function inferServiceFromBanner(banner: string, fallbackHeuristic: string): string {
  if (/^SSH-/i.test(banner)) return 'SSH (Banner Verified)';
  if (/^220[\s-].*(?:SMTP|ESMTP|Postfix|Exim|Sendmail)/i.test(banner)) return 'SMTP (Banner Verified)';
  if (/^220[\s-].*(?:FTP|vsftpd|ProFTPD|FileZilla|Pure-FTPd)/i.test(banner)) return 'FTP (Banner Verified)';
  if (/^220[\s-]/.test(banner)) return `${fallbackHeuristic.split(' ')[0]} / Mail or FTP Greeting`;
  if (/^\* OK/i.test(banner)) return 'IMAP (Banner Verified)';
  if (/^\+OK/i.test(banner)) return 'POP3 (Banner Verified)';
  if (/mysql|mariadb/i.test(banner)) return 'MySQL / MariaDB (Banner Verified)';
  if (/redis|-ERR|-DENIED/i.test(banner)) return 'Redis (Banner Verified)';
  if (/^HTTP\/\d\.\d/i.test(banner)) return 'HTTP (Banner Verified)';
  return 'TCP Service (Banner Captured)';
}

export async function executePortScan(params: {
  rawHost: string;
  ports?: PortSpec[];
  timeoutMs?: number;
  ssrfOptions?: SsrfValidationOptions;
  tlsCa?: string | Buffer | Array<string | Buffer>;
}): Promise<PortScanReport> {
  const host = normalizeScanTargetHost(params.rawHost);
  const resolved = await resolveAndValidateDualStack(host, params.ssrfOptions);
  if (!resolved.ok) {
    throw Object.assign(new Error(resolved.error), {
      httpStatus: resolved.status,
      code: resolved.code,
      securityNotice: resolved.securityNotice,
    });
  }

  const scanStartedAt = performance.now();
  const ports = params.ports || STANDARD_SCAN_PORTS;
  const timeoutMs = params.timeoutMs ?? 2500;
  const resolvedIp = resolved.primaryIp;
  const ipFamily = resolved.ipFamily;

  const checkRedirectNote = async (
    locationHeader: string | undefined,
    baseProto: 'http' | 'https',
    port: number,
  ): Promise<string | null> => {
    if (!locationHeader) return null;
    try {
      const baseOrigin = `${baseProto}://${net.isIPv6(resolvedIp) ? `[${resolvedIp}]` : host}:${port}`;
      const targetUrl = new URL(locationHeader, baseOrigin);
      const check = await validatePublicUrlForSsrf(targetUrl, params.ssrfOptions);
      if (!check.ok) {
        return `Blocked redirect to restricted target (${targetUrl.hostname})`;
      }
      return `Location: ${targetUrl.toString()}`;
    } catch {
      return null;
    }
  };

  const verifyOpenPortService = async (
    port: number,
    heuristic: string,
  ): Promise<Omit<PortProbeOutcome, 'port' | 'state' | 'latencyMs' | 'heuristicService'>> => {
    if (port === 443 || port === 8443) {
      const tlsInfo = await probeTlsAndHttpPinned(host, resolvedIp, port, timeoutMs, params.tlsCa);
      if (tlsInfo.tlsAvailable) {
        const edge =
          Object.keys(tlsInfo.headers).length > 0 ? classifyEdgeVsOrigin(tlsInfo.headers, host) : undefined;
        const redirectNote = await checkRedirectNote(tlsInfo.headers['location'], 'https', port);
        const parts: string[] = [`TLS=${tlsInfo.tlsProtocol || 'enabled'}`];

        if (tlsInfo.httpStatus) {
          parts.push(
            tlsInfo.httpStatus === 403 || tlsInfo.httpStatus === 401
              ? `[ACCESS DENIED / PROTECTED - HTTP ${tlsInfo.httpStatus}] (Informational)`
              : `HTTP ${tlsInfo.httpStatus}`,
          );
        }
        if (edge) parts.push(edge.label);
        if (tlsInfo.evaluatedCert) {
          parts.push(`SAN=${tlsInfo.evaluatedCert.sanStatus}`);
          parts.push(`Chain=${tlsInfo.evaluatedCert.chainStatus}`);
          parts.push(tlsInfo.evaluatedCert.expirationDisplay);
        }
        if (redirectNote) parts.push(redirectNote);

        const portOutcomeClass = classifyEdgePortHttpOutcome({
          port,
          httpStatus: tlsInfo.httpStatus,
          edge,
          tlsCertAuthorized: tlsInfo.evaluatedCert?.authorized,
          tlsSanStatus: tlsInfo.evaluatedCert?.sanStatus,
          tlsExpired: tlsInfo.evaluatedCert?.isExpired,
        });

        return {
          verifiedService: tlsInfo.httpStatus ? 'HTTPS / TLS' : 'TLS Service',
          confidence: 'HIGH - Verified Banner/TLS',
          classification: portOutcomeClass.classification,
          severity: portOutcomeClass.severity,
          findingStatus: portOutcomeClass.findingStatus,
          evidence: parts.join(' · '),
          tlsProtocol: tlsInfo.tlsProtocol,
          tlsVerified: tlsInfo.evaluatedCert?.authorized,
          tlsSanStatus: tlsInfo.evaluatedCert?.sanStatus,
          tlsChainStatus: tlsInfo.evaluatedCert?.chainStatus,
          httpStatus: tlsInfo.httpStatus,
          serverHeader: tlsInfo.headers['server'],
          edgeAttribution: edge,
        };
      }

      const httpFallback = await probeHttpPinned(host, resolvedIp, port, timeoutMs);
      if (httpFallback?.statusCode) {
        const edge = classifyEdgeVsOrigin(httpFallback.headers, host);
        const redirectNote = await checkRedirectNote(httpFallback.headers['location'], 'http', port);
        const parts = [
          httpFallback.statusCode === 403 || httpFallback.statusCode === 401
            ? `[ACCESS DENIED / PROTECTED - HTTP ${httpFallback.statusCode}] (No TLS · Informational)`
            : `HTTP ${httpFallback.statusCode} (No TLS)`,
          edge.label,
        ];
        if (redirectNote) parts.push(redirectNote);
        const portOutcomeClass = classifyEdgePortHttpOutcome({
          port,
          httpStatus: httpFallback.statusCode,
          edge,
        });
        return {
          verifiedService: 'HTTP (Plaintext on Alt-HTTPS Port)',
          confidence: 'MEDIUM - HTTP Response',
          classification: portOutcomeClass.classification,
          severity: portOutcomeClass.severity,
          findingStatus: portOutcomeClass.findingStatus,
          evidence: parts.join(' · '),
          httpStatus: httpFallback.statusCode,
          serverHeader: httpFallback.headers['server'],
          edgeAttribution: edge,
        };
      }
    }

    if (port === 80 || port === 8080) {
      const httpInfo = await probeHttpPinned(host, resolvedIp, port, timeoutMs);
      if (httpInfo?.statusCode) {
        const edge = classifyEdgeVsOrigin(httpInfo.headers, host);
        const redirectNote = await checkRedirectNote(httpInfo.headers['location'], 'http', port);
        const parts = [
          httpInfo.statusCode === 403 || httpInfo.statusCode === 401
            ? `[ACCESS DENIED / PROTECTED - HTTP ${httpInfo.statusCode}] (Informational)`
            : `HTTP ${httpInfo.statusCode}`,
          edge.label,
        ];
        if (redirectNote) parts.push(redirectNote);
        const portOutcomeClass = classifyEdgePortHttpOutcome({
          port,
          httpStatus: httpInfo.statusCode,
          edge,
        });
        return {
          verifiedService: 'HTTP',
          confidence: 'MEDIUM - HTTP Response',
          classification: portOutcomeClass.classification,
          severity: portOutcomeClass.severity,
          findingStatus: portOutcomeClass.findingStatus,
          evidence: parts.join(' · '),
          httpStatus: httpInfo.statusCode,
          serverHeader: httpInfo.headers['server'],
          edgeAttribution: edge,
        };
      }
    }

    const banner = await readTcpBannerPinned(resolvedIp, port, Math.min(1200, timeoutMs));
    if (banner) {
      return {
        verifiedService: inferServiceFromBanner(banner, heuristic),
        confidence: 'HIGH - Verified Banner/TLS',
        classification: 'Exposed Network Service (Informational)',
        severity: 'INFORMATIONAL',
        findingStatus: 'INFORMATIONAL',
        evidence: `TCP Banner: ${banner.slice(0, 180)}`,
        banner: banner.slice(0, 180),
      };
    }

    return {
      verifiedService: 'Unverified TCP Service (No Banner Returned)',
      confidence: 'LOW - Port Heuristic Only',
      classification: 'Exposed Network Service (Informational)',
      severity: 'INFORMATIONAL',
      findingStatus: 'INFORMATIONAL',
      evidence: `3-way TCP handshake succeeded; no unsolicited banner or HTTP response returned (port heuristic: ${heuristic}).`,
    };
  };

  const MAX_PORT_CONCURRENCY = 5;
  const results: PortProbeOutcome[] = new Array(ports.length);
  let cursor = 0;

  const worker = async () => {
    while (cursor < ports.length) {
      const idx = cursor++;
      const sp = ports[idx];
      const tcp = await probeTcpPortState(resolvedIp, sp.port, timeoutMs);

      if (tcp.state === 'OPEN') {
        const svc = await verifyOpenPortService(sp.port, sp.heuristic);
        results[idx] = {
          port: sp.port,
          state: 'OPEN',
          heuristicService: sp.heuristic,
          latencyMs: tcp.latencyMs,
          ...svc,
        };
      } else if (tcp.state === 'CLOSED') {
        results[idx] = {
          port: sp.port,
          state: 'CLOSED',
          errorCode: tcp.errorCode || 'ECONNREFUSED',
          heuristicService: sp.heuristic,
          verifiedService: 'Closed (RST Received)',
          confidence: 'N/A',
          classification: 'Closed Port',
          severity: 'INFORMATIONAL',
          findingStatus: 'INFORMATIONAL',
          evidence: `Explicit TCP RST (${tcp.errorCode || 'ECONNREFUSED'}) in ${tcp.latencyMs}ms.`,
          latencyMs: tcp.latencyMs,
        };
      } else if (tcp.state === 'FILTERED') {
        results[idx] = {
          port: sp.port,
          state: 'FILTERED',
          ...(tcp.errorCode ? { errorCode: tcp.errorCode } : {}),
          heuristicService: sp.heuristic,
          verifiedService: 'Filtered / Dropped (No Response)',
          confidence: 'N/A',
          classification: 'Filtered by Firewall / Packet Drop (Not Confirmed Closed)',
          severity: 'INFORMATIONAL',
          findingStatus: 'INFORMATIONAL',
          evidence: `Probe timed out after ${tcp.latencyMs}ms with no SYN-ACK or RST packet.`,
          latencyMs: tcp.latencyMs,
        };
      } else {
        results[idx] = {
          port: sp.port,
          state: 'ERROR',
          errorCode: tcp.errorCode || 'SOCKET_ERR',
          heuristicService: sp.heuristic,
          verifiedService: `Network Error (${tcp.errorCode || 'SOCKET_ERR'})`,
          confidence: 'N/A',
          classification: 'Network / Socket Error',
          severity: 'INFORMATIONAL',
          findingStatus: 'NOT VERIFIED',
          evidence: `TCP probe failed with OS error ${tcp.errorCode || 'SOCKET_ERR'} (${tcp.latencyMs}ms).`,
          latencyMs: tcp.latencyMs,
        };
      }
    }
  };

  await Promise.all(
    Array.from({ length: Math.min(MAX_PORT_CONCURRENCY, ports.length) }, () => worker()),
  );

  const scanDurationMs = Math.max(1, Math.round(performance.now() - scanStartedAt));
  const openCount = results.filter((r) => r.state === 'OPEN').length;
  const closedCount = results.filter((r) => r.state === 'CLOSED').length;
  const filteredCount = results.filter((r) => r.state === 'FILTERED').length;
  const errorCount = results.filter((r) => r.state === 'ERROR').length;

  const detectedEdge = results.find((r) => r.edgeAttribution?.isEdge)?.edgeAttribution;
  const anyDirectOrigin = results.find((r) => r.edgeAttribution && !r.edgeAttribution.isEdge)?.edgeAttribution;

  const edgeAttributionText = detectedEdge
    ? `${detectedEdge.label} — ${detectedEdge.summaryNote}`
    : anyDirectOrigin
      ? `${anyDirectOrigin.label} — ${anyDirectOrigin.summaryNote}`
      : 'No HTTP/HTTPS edge headers inspected (no open HTTP/HTTPS ports responded).';

  const ipv4Address = resolved.ipv4.length > 0 ? resolved.ipv4[0] : null;
  const ipv6Address = resolved.ipv6.length > 0 ? resolved.ipv6[0] : null;
  const scannedFamily =
    ipFamily === 'IPv4'
      ? ipv6Address
        ? 'IPv4 Only (IPv6 AAAA record resolved & SSRF-validated, sockets probed via IPv4)'
        : 'IPv4 Only (IPv6 AAAA record not available)'
      : ipv4Address
        ? 'IPv6 Only (IPv4 A record resolved & SSRF-validated, sockets probed via IPv6)'
        : 'IPv6 Only (IPv4 A record not available)';

  return {
    host: resolvedIp,
    originalHost: host,
    ipFamily,
    ipv4Address,
    ipv6Address,
    ipv4Addresses: resolved.ipv4,
    ipv6Addresses: resolved.ipv6,
    scannedFamily,
    allResolvedIps: resolved.allIps,
    securityNotice: `SSRF & DNS-Rebinding Guard Verified: A/AAAA records validated once before probing; socket, HTTP HEAD, and TLS probes pinned to ${resolvedIp} (${ipFamily}).`,
    summary: {
      resolvedIp,
      ipFamily,
      ipv4Address,
      ipv6Address,
      scannedFamily,
      totalPortsScanned: results.length,
      openCount,
      closedCount,
      filteredCount,
      errorCount,
      scanDurationMs,
      verificationStatus: 'Live TCP Socket + Service Probe Verified',
      edgeAttribution: edgeAttributionText,
      cdnEdgeProvider: detectedEdge ? detectedEdge.provider : null,
    },
    results,
  };
}

// ============================================================================
// 5. Resilient RDAP Bootstrap, Exponential Backoff & Structured Failure Reason
// ============================================================================

export function isReservedDocDomain(rawDomain: string): boolean {
  const clean = rawDomain.trim().replace(/\.+$/, '').toLowerCase();
  if (!clean) return false;
  const reservedExact = ['example.com', 'example.org', 'example.net', 'example.edu'];
  if (reservedExact.some((d) => clean === d || clean.endsWith(`.${d}`))) {
    return true;
  }
  return (
    clean === 'example' ||
    clean.endsWith('.example') ||
    clean === 'test' ||
    clean.endsWith('.test') ||
    clean === 'invalid' ||
    clean.endsWith('.invalid')
  );
}

let rdapBootstrapCache: { fetchedAt: number; tldMap: Map<string, string> } | null = null;

export function parseRdapPayload(domain: string, rdap: Record<string, unknown>): RdapParsedDetails {
  const events = Array.isArray(rdap.events)
    ? (rdap.events as Array<{ eventAction?: string; eventDate?: string }>)
    : [];
  const created = events.find((e) => e.eventAction === 'registration')?.eventDate;
  const updated = events.find((e) => e.eventAction === 'last changed')?.eventDate;
  const expires = events.find((e) => e.eventAction === 'expiration')?.eventDate;

  let registrar: string | undefined;
  let registrarIanaId: string | undefined;

  const entities = Array.isArray(rdap.entities)
    ? (rdap.entities as Array<{
        roles?: string[];
        vcardArray?: unknown[];
        publicIds?: Array<{ type?: string; identifier?: string }>;
      }>)
    : [];

  for (const ent of entities) {
    if (Array.isArray(ent.roles) && ent.roles.includes('registrar')) {
      if (Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
        for (const prop of ent.vcardArray[1] as unknown[]) {
          if (Array.isArray(prop) && prop[0] === 'fn' && typeof prop[3] === 'string') {
            registrar = prop[3];
            break;
          }
        }
      }
      if (Array.isArray(ent.publicIds)) {
        const iana = ent.publicIds.find((p) => p.type === 'IANA Registrar ID');
        if (iana?.identifier) registrarIanaId = iana.identifier;
      }
      if (registrar) break;
    }
  }

  const nameservers = Array.isArray(rdap.nameservers)
    ? (rdap.nameservers as Array<{ ldhName?: string }>)
        .map((n) => n.ldhName)
        .filter((n): n is string => Boolean(n))
        .slice(0, 8)
    : undefined;

  const secureDNS = rdap.secureDNS as { delegationSigned?: boolean } | undefined;
  const reservedDoc = isReservedDocDomain(domain);

  return {
    domain,
    handle: typeof rdap.handle === 'string' ? rdap.handle : undefined,
    registrar,
    registrarIanaId,
    created,
    updated,
    expires,
    status: Array.isArray(rdap.status) ? (rdap.status as string[]).slice(0, 6) : undefined,
    nameservers,
    dnssecSigned:
      typeof secureDNS?.delegationSigned === 'boolean' ? secureDNS.delegationSigned : undefined,
    port43: typeof rdap.port43 === 'string' ? rdap.port43 : undefined,
    isReservedDocumentation: reservedDoc,
    ...(reservedDoc
      ? {
          reservedNotice:
            'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761) — not a corporate production target.',
        }
      : {}),
  };
}

export type RdapFailureCode = 'TIMEOUT' | 'HTTP_ERROR' | 'UNSUPPORTED_TLD' | 'PROVIDER_FAILURE';

export interface RdapParsedDetails {
  domain: string;
  handle?: string;
  registrar?: string;
  registrarIanaId?: string;
  created?: string;
  updated?: string;
  expires?: string;
  status?: string[];
  nameservers?: string[];
  dnssecSigned?: boolean;
  port43?: string;
  isReservedDocumentation?: boolean;
  reservedNotice?: string;
}

export type RdapDiagnosticResult =
  | ({
      ok: true;
      source: string;
      requestedDomain?: string;
      attempts: number;
      timestampUtc: string;
    } & RdapParsedDetails)
  | {
      ok: false;
      domain: string;
      requestedDomain?: string;
      registrar: null;
      created: null;
      updated: null;
      expires: null;
      failureCode: RdapFailureCode;
      failureReason: string;
      httpStatus?: number;
      attempts: number;
      timestampUtc: string;
      error: string;
    };

export async function fetchRdapWithDiagnostics(
  rawDomain: string,
  options: {
    maxAttempts?: number;
    baseTimeoutMs?: number;
    retryDelayMs?: number;
    ssrfOptions?: SsrfValidationOptions;
    bootstrapTldMap?: Map<string, string> | null;
    fetchUrl?: (url: string, timeoutMs: number) => Promise<globalThis.Response>;
  } = {},
): Promise<RdapDiagnosticResult> {
  const requestedDomain = rawDomain.trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].replace(/\.+$/, '').toLowerCase();
  const domain = extractRegistrableRootDomain(requestedDomain);
  const labels = domain.split('.').filter(Boolean);
  const tld = labels.length >= 2 ? labels[labels.length - 1] : '';
  const maxAttempts = options.maxAttempts ?? 3;
  const baseTimeoutMs = options.baseTimeoutMs ?? 4500;
  const retryDelayMs = options.retryDelayMs ?? 350;

  if (!tld) {
    return {
      ok: false,
      domain,
      ...(requestedDomain !== domain ? { requestedDomain } : {}),
      registrar: null,
      created: null,
      updated: null,
      expires: null,
      failureCode: 'UNSUPPORTED_TLD',
      failureReason: 'UNSUPPORTED_TLD (Missing or invalid top-level domain)',
      attempts: 0,
      timestampUtc: new Date().toISOString(),
      error: 'RDAP failed: UNSUPPORTED_TLD',
    };
  }

  const doSafeFetch =
    options.fetchUrl ||
    (async (url: string, timeoutMs: number) => {
      const traced = await fetchWithManualSsrfRedirects(url, {
        method: 'GET',
        timeoutMs,
        maxHops: 4,
        ssrfOptions: options.ssrfOptions,
        headers: {
          Accept: 'application/rdap+json, application/json',
          'User-Agent': 'SuJuTerm-RDAP/1.0',
        },
      });
      return traced.response;
    });

  let tldMap: Map<string, string> | null = options.bootstrapTldMap !== undefined ? options.bootstrapTldMap : null;
  if (options.bootstrapTldMap === undefined) {
    const now = Date.now();
    if (!rdapBootstrapCache || now - rdapBootstrapCache.fetchedAt > 24 * 60 * 60 * 1000) {
      try {
        const bootRes = await doSafeFetch('https://data.iana.org/rdap/dns.json', 5000);
        const bootParsed = await safeParseJsonResponse<{ services?: Array<[string[], string[]]> }>(
          bootRes,
          'IANA RDAP bootstrap',
        );
        if (bootParsed.ok && bootParsed.data) {
          const map = new Map<string, string>();
          for (const [tlds, urls] of bootParsed.data.services || []) {
            const preferred = urls.find((u) => u.startsWith('https://')) || urls[0];
            if (!preferred) continue;
            const cleanBase = preferred.endsWith('/') ? preferred : `${preferred}/`;
            for (const t of tlds) {
              map.set(t.toLowerCase(), cleanBase);
            }
          }
          rdapBootstrapCache = { fetchedAt: now, tldMap: map };
        }
      } catch {
        // Keep previously cached map if available, else proceed to rdap.org fallback
      }
    }
    tldMap = rdapBootstrapCache?.tldMap || null;
  }

  const authoritativeBase = tldMap?.get(tld) || null;
  const tldKnownUnsupported = Boolean(tldMap && tldMap.size > 0 && !authoritativeBase);

  if (
    (isReservedDocDomain(requestedDomain) || isReservedDocDomain(domain)) &&
    (domain.endsWith('.test') || domain.endsWith('.invalid') || domain.endsWith('.example'))
  ) {
    return {
      ok: true,
      domain,
      ...(requestedDomain !== domain ? { requestedDomain } : {}),
      source: 'IANA Special-Use Registry (RFC 2606/6761)',
      status: ['iana-reserved-special-use'],
      isReservedDocumentation: true,
      reservedNotice:
        'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761) — not a corporate production target.',
      attempts: 1,
      timestampUtc: new Date().toISOString(),
    };
  }

  if (tldKnownUnsupported) {
    return {
      ok: false,
      domain,
      ...(requestedDomain !== domain ? { requestedDomain } : {}),
      registrar: null,
      created: null,
      updated: null,
      expires: null,
      failureCode: 'UNSUPPORTED_TLD',
      failureReason: `UNSUPPORTED_TLD (IANA RDAP bootstrap lists no server for .${tld})`,
      attempts: 0,
      timestampUtc: new Date().toISOString(),
      error: `RDAP lookup failed for ${domain}: UNSUPPORTED_TLD (.${tld})`,
    };
  }

  const candidates = [
    ...(authoritativeBase ? [`${authoritativeBase}domain/${encodeURIComponent(domain)}`] : []),
    `https://rdap.org/domain/${encodeURIComponent(domain)}`,
  ];

  let lastCode: RdapFailureCode = 'PROVIDER_FAILURE';
  let lastReason = 'PROVIDER_FAILURE (Upstream RDAP unreachable)';
  let lastStatus: number | undefined;
  let attemptsExecuted = 0;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    attemptsExecuted = attempt;
    const attemptTimeout = baseTimeoutMs + (attempt - 1) * 1500;

    for (const url of candidates) {
      try {
        const res = await doSafeFetch(url, attemptTimeout);
        const parsedRes = await safeParseJsonResponse<Record<string, unknown>>(res, `RDAP (${domain})`);
        if (parsedRes.ok && parsedRes.data) {
          const parsed = parseRdapPayload(domain, parsedRes.data);
          return {
            ok: true,
            source: authoritativeBase && url.startsWith(authoritativeBase) ? authoritativeBase : 'rdap.org (relay)',
            ...(requestedDomain !== domain ? { requestedDomain } : {}),
            attempts: attemptsExecuted,
            timestampUtc: new Date().toISOString(),
            ...parsed,
          };
        }
        lastStatus = res.status;
        lastCode = 'HTTP_ERROR';
        lastReason = parsedRes.isHtml
          ? `HTTP_ERROR ${res.status} (${parsedRes.error})`
          : res.status === 404 && labels.length > 2
            ? `HTTP_ERROR ${res.status} (RDAP record not found for ${domain})`
            : `HTTP_ERROR ${res.status}${parsedRes.error && !res.ok ? ` (${parsedRes.error})` : ''}`;
        if (res.status === 404) {
          continue;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const name = err instanceof Error ? err.name : '';
        if (name === 'TimeoutError' || name === 'AbortError' || /timeout|aborted|etimedout/i.test(msg)) {
          lastCode = 'TIMEOUT';
          lastReason = `TIMEOUT (Upstream RDAP exceeded ${attemptTimeout}ms)`;
        } else {
          lastCode = 'PROVIDER_FAILURE';
          lastReason = `PROVIDER_FAILURE (${msg.slice(0, 140)})`;
        }
      }
    }

    if (lastCode === 'HTTP_ERROR' && lastStatus === 404) {
      break;
    }

    if (attempt < maxAttempts && retryDelayMs > 0) {
      await new Promise((r) => setTimeout(r, retryDelayMs * attempt));
    }
  }

  return {
    ok: false,
    domain,
    ...(requestedDomain !== domain ? { requestedDomain } : {}),
    registrar: null,
    created: null,
    updated: null,
    expires: null,
    failureCode: lastCode,
    failureReason: lastReason,
    ...(lastStatus !== undefined ? { httpStatus: lastStatus } : {}),
    attempts: attemptsExecuted,
    timestampUtc: new Date().toISOString(),
    error: `RDAP lookup failed for ${domain}: ${lastReason}`,
  };
}
