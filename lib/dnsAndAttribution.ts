export interface GenericDnsRecord {
  type: string;
  name: string;
  ttl?: number;
  data: string;
}

export type DnssecValidationStatus =
  | 'SIGNED & VALIDATED'
  | 'SIGNED (UNVALIDATED)'
  | 'UNSIGNED'
  | 'BOGUS / VALIDATION FAILED'
  | 'NOT VERIFIED';

export interface DnssecValidationResult {
  status: DnssecValidationStatus;
  severity?: 'INFORMATIONAL' | 'LOW' | 'MEDIUM';
  advisoryNote?: string;
  adFlag: boolean;
  dsPresent: boolean;
  dnskeyPresent: boolean;
  rrsigPresent?: boolean;
  rdapDelegationSigned?: boolean;
  dsCount: number;
  dnskeyCount: number;
  rrsigCount?: number;
  dsSamples: string[];
  resolver: string;
  validationMethod: string;
  timestampUtc: string;
}

export function validateEvidenceTimestamp(ts: string, runStartMs: number): boolean {
  const ms = Date.parse(ts);
  if (Number.isNaN(ms)) return false;
  if (ms > Date.now() + 5000) return false;
  if (ms < runStartMs - 5000) return false;
  return true;
}

export interface EdgeAttribution {
  isEdge: boolean;
  provider: string;
  label: string;
  signals: string[];
  summaryNote: string;
}

export type IpAttributionTag = '[CDN / WAF Edge IP]' | '[Unattributed / Direct IP]';

export interface AttributedIpRecord {
  ip: string;
  family: 'IPv4' | 'IPv6';
  tag: IpAttributionTag;
  provider: string | null;
  matchedBy: string;
  formatted: string;
}

export interface InfrastructureAttributionSummary {
  ips: AttributedIpRecord[];
  cnames: Array<{ cname: string; provider: string | null; isEdge: boolean }>;
  nameservers: Array<{ ns: string; provider: string | null }>;
  cdnProvidersDetected: string[];
  hasEdgeAttribution: boolean;
  backendOriginDiscovered: boolean;
  originAttributionNote: string;
}

export function normalizeHostnameStr(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'res.in',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'org.br', 'net.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.hk', 'org.hk', 'co.nz', 'org.nz', 'govt.nz',
  'co.za', 'org.za', 'com.sg', 'org.sg',
  'com.mx', 'com.ar', 'com.tr', 'co.kr', 'or.kr',
  'com.tw', 'org.tw', 'co.id', 'co.th', 'com.my',
  'com.pk', 'com.bd', 'com.ng', 'com.eg', 'com.sa', 'com.ae', 'gov.us',
]);

export function extractRegistrableRootDomain(rawDomain: string): string {
  const clean = normalizeHostnameStr(
    rawDomain.trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0],
  );
  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) return clean;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.');
  }
  return labels.slice(-2).join('.');
}

export interface SafeJsonParseResult<T = unknown> {
  ok: boolean;
  status: number;
  data: T | null;
  error?: string;
  isHtml?: boolean;
}

export async function safeParseJsonResponse<T = unknown>(
  res: {
    ok: boolean;
    status: number;
    statusText?: string;
    headers: { get(name: string): string | null };
    text(): Promise<string>;
  },
  contextLabel = 'API response',
): Promise<SafeJsonParseResult<T>> {
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  let rawText = '';
  try {
    rawText = await res.text();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      status: res.status,
      data: null,
      error: `${contextLabel} failed to read response body (HTTP ${res.status}): ${msg}`,
    };
  }

  const trimmed = rawText.trim();
  const looksLikeHtml =
    contentType.includes('text/html') ||
    /^<!doctype\s+html/i.test(trimmed) ||
    /^<html[\s>]/i.test(trimmed) ||
    trimmed.startsWith('<');

  if (looksLikeHtml) {
    const statusLabel = res.statusText ? `HTTP ${res.status} ${res.statusText}` : `HTTP ${res.status}`;
    return {
      ok: false,
      status: res.status,
      data: null,
      isHtml: true,
      error: `${contextLabel} returned HTML instead of JSON (${statusLabel})`,
    };
  }

  if (!trimmed) {
    return {
      ok: false,
      status: res.status,
      data: null,
      error: `${contextLabel} returned an empty response body (HTTP ${res.status})`,
    };
  }

  const isJsonContentType =
    contentType.includes('application/json') ||
    contentType.includes('application/rdap+json') ||
    contentType.includes('application/dns-json') ||
    contentType.includes('+json');

  if (!isJsonContentType && !trimmed.startsWith('{') && !trimmed.startsWith('[')) {
    return {
      ok: false,
      status: res.status,
      data: null,
      error: `${contextLabel} returned non-JSON content-type "${contentType || 'unknown'}" (HTTP ${res.status}): ${trimmed.slice(0, 120)}`,
    };
  }

  try {
    const parsed = JSON.parse(trimmed) as T;
    return {
      ok: res.ok,
      status: res.status,
      data: parsed,
      ...(!res.ok && parsed && typeof parsed === 'object' && 'error' in (parsed as Record<string, unknown>)
        ? { error: String((parsed as Record<string, unknown>).error) }
        : !res.ok
          ? { error: `${contextLabel} failed (HTTP ${res.status})` }
          : {}),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      status: res.status,
      data: null,
      error: `${contextLabel} returned invalid JSON (HTTP ${res.status}): ${msg}`,
    };
  }
}

export function deduplicateDnsRecords<T extends GenericDnsRecord>(records: T[]): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  for (const rec of records) {
    const type = (rec.type || '').trim().toUpperCase();
    if (type === 'RRSIG') continue;

    const rawData = (rec.data || '').trim();
    if (type === 'A') {
      const match = rawData.match(ipv4Regex);
      if (!match) continue;
      const validOctets = match.slice(1, 5).every(octet => parseInt(octet, 10) <= 255);
      if (!validOctets) continue;
    }
    if (type === 'AAAA' && !rawData.includes(':')) {
      continue;
    }

    const name = normalizeHostnameStr(rec.name || '');
    const normData =
      type === 'TXT'
        ? rawData.replace(/\s+/g, ' ')
        : rawData.toLowerCase().replace(/\.+$/, '');
    const key = `${type}|${name}|${normData}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({
        ...rec,
        type,
        name: name || rec.name,
        data: type === 'TXT' ? rawData : rawData.replace(/\.+$/, ''),
      });
    }
  }
  return out;
}

export function deduplicateStringList(items: string[], caseSensitive = false): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const clean = item.trim().replace(/\.+$/, '');
    if (!clean) continue;
    const key = caseSensitive ? clean : clean.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(caseSensitive ? clean : clean.toLowerCase());
    }
  }
  return out;
}

export function deduplicateMxList(
  items: Array<{ exchange: string; priority: number }>,
): Array<{ exchange: string; priority: number }> {
  const seen = new Set<string>();
  const out: Array<{ exchange: string; priority: number }> = [];
  for (const item of items) {
    const exchange = normalizeHostnameStr(item.exchange || '');
    if (!exchange) continue;
    const key = `${item.priority}|${exchange}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ exchange, priority: item.priority });
    }
  }
  return out.sort((a, b) => a.priority - b.priority);
}

// ============================================================================
// Pure IPv4 / IPv6 CIDR Helpers (Zero Node builtins — browser & server safe)
// ============================================================================

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val * 256 + n) >>> 0;
  }
  return val;
}

function matchIpv4Cidr(ip: string, cidr: string): boolean {
  const [netStr, prefixStr] = cidr.split('/');
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(netStr);
  const prefix = Number(prefixStr);
  if (ipNum === null || netNum === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function expandIpv6Pure(rawIp: string): number[] | null {
  let ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (!ip.includes(':')) return null;
  const dbl = ip.split('::');
  if (dbl.length > 2) return null;
  let combined: string[];
  if (dbl.length === 2) {
    const head = dbl[0] ? dbl[0].split(':') : [];
    const tail = dbl[1] ? dbl[1].split(':') : [];
    const missing = 8 - (head.length + tail.length);
    if (missing < 1) return null;
    combined = [...head, ...new Array<string>(missing).fill('0'), ...tail];
  } else {
    combined = ip.split(':');
  }
  if (combined.length !== 8) return null;
  const nums = combined.map((s) => (/^[0-9a-f]{1,4}$/.test(s) ? parseInt(s, 16) : NaN));
  return nums.some((n) => Number.isNaN(n)) ? null : nums;
}

function matchIpv6Cidr(ip: string, cidr: string): boolean {
  const [netStr, prefixStr] = cidr.split('/');
  const ipHextets = expandIpv6Pure(ip);
  const netHextets = expandIpv6Pure(netStr);
  const prefix = Number(prefixStr);
  if (!ipHextets || !netHextets || Number.isNaN(prefix) || prefix < 0 || prefix > 128) {
    return false;
  }
  let remaining = prefix;
  for (let i = 0; i < 8 && remaining > 0; i++) {
    const bits = Math.min(16, remaining);
    const mask = (0xffff << (16 - bits)) & 0xffff;
    if ((ipHextets[i] & mask) !== (netHextets[i] & mask)) {
      return false;
    }
    remaining -= bits;
  }
  return true;
}

const CDN_IPV4_CIDRS: Array<{ provider: string; cidr: string }> = [
  // Cloudflare
  { provider: 'Cloudflare', cidr: '173.245.48.0/20' },
  { provider: 'Cloudflare', cidr: '103.21.244.0/22' },
  { provider: 'Cloudflare', cidr: '103.22.200.0/22' },
  { provider: 'Cloudflare', cidr: '103.31.4.0/22' },
  { provider: 'Cloudflare', cidr: '141.101.64.0/18' },
  { provider: 'Cloudflare', cidr: '108.162.192.0/18' },
  { provider: 'Cloudflare', cidr: '190.93.240.0/20' },
  { provider: 'Cloudflare', cidr: '188.114.96.0/20' },
  { provider: 'Cloudflare', cidr: '197.234.240.0/22' },
  { provider: 'Cloudflare', cidr: '198.41.128.0/17' },
  { provider: 'Cloudflare', cidr: '162.158.0.0/15' },
  { provider: 'Cloudflare', cidr: '104.16.0.0/13' },
  { provider: 'Cloudflare', cidr: '104.24.0.0/14' },
  { provider: 'Cloudflare', cidr: '172.64.0.0/13' },
  { provider: 'Cloudflare', cidr: '131.0.72.0/22' },
  // Render Edge
  { provider: 'Render Edge', cidr: '216.24.57.0/24' },
  // Fastly
  { provider: 'Fastly', cidr: '23.235.32.0/20' },
  { provider: 'Fastly', cidr: '43.249.72.0/22' },
  { provider: 'Fastly', cidr: '103.244.50.0/24' },
  { provider: 'Fastly', cidr: '103.245.222.0/23' },
  { provider: 'Fastly', cidr: '103.245.224.0/24' },
  { provider: 'Fastly', cidr: '104.156.80.0/20' },
  { provider: 'Fastly', cidr: '140.248.64.0/18' },
  { provider: 'Fastly', cidr: '140.248.128.0/17' },
  { provider: 'Fastly', cidr: '146.75.0.0/17' },
  { provider: 'Fastly', cidr: '151.101.0.0/16' },
  { provider: 'Fastly', cidr: '157.52.64.0/18' },
  { provider: 'Fastly', cidr: '167.82.0.0/17' },
  { provider: 'Fastly', cidr: '167.82.128.0/20' },
  { provider: 'Fastly', cidr: '167.82.160.0/20' },
  { provider: 'Fastly', cidr: '167.82.224.0/20' },
  { provider: 'Fastly', cidr: '172.111.64.0/18' },
  { provider: 'Fastly', cidr: '185.31.16.0/22' },
  { provider: 'Fastly', cidr: '199.27.72.0/21' },
  { provider: 'Fastly', cidr: '199.232.0.0/16' },
  // AWS CloudFront
  { provider: 'AWS CloudFront', cidr: '13.32.0.0/15' },
  { provider: 'AWS CloudFront', cidr: '13.35.0.0/16' },
  { provider: 'AWS CloudFront', cidr: '13.224.0.0/14' },
  { provider: 'AWS CloudFront', cidr: '18.64.0.0/14' },
  { provider: 'AWS CloudFront', cidr: '52.84.0.0/15' },
  { provider: 'AWS CloudFront', cidr: '54.182.0.0/16' },
  { provider: 'AWS CloudFront', cidr: '54.192.0.0/16' },
  { provider: 'AWS CloudFront', cidr: '54.230.0.0/16' },
  { provider: 'AWS CloudFront', cidr: '99.84.0.0/16' },
  { provider: 'AWS CloudFront', cidr: '108.138.0.0/15' },
  { provider: 'AWS CloudFront', cidr: '143.204.0.0/16' },
  { provider: 'AWS CloudFront', cidr: '205.251.192.0/19' },
  { provider: 'AWS CloudFront', cidr: '216.137.32.0/19' },
  // Akamai
  { provider: 'Akamai', cidr: '23.32.0.0/11' },
  { provider: 'Akamai', cidr: '23.192.0.0/11' },
  { provider: 'Akamai', cidr: '104.64.0.0/10' },
  { provider: 'Akamai', cidr: '184.24.0.0/13' },
  { provider: 'Akamai', cidr: '184.50.0.0/15' },
  { provider: 'Akamai', cidr: '184.84.0.0/14' },
  // Vercel Edge
  { provider: 'Vercel Edge', cidr: '76.76.21.0/24' },
];

const CDN_IPV6_CIDRS: Array<{ provider: string; cidr: string }> = [
  { provider: 'Cloudflare', cidr: '2400:cb00::/32' },
  { provider: 'Cloudflare', cidr: '2606:4700::/32' },
  { provider: 'Cloudflare', cidr: '2803:f800::/32' },
  { provider: 'Cloudflare', cidr: '2405:b500::/32' },
  { provider: 'Cloudflare', cidr: '2405:8100::/32' },
  { provider: 'Cloudflare', cidr: '2a06:98c0::/29' },
  { provider: 'Cloudflare', cidr: '2c0f:f248::/32' },
  { provider: 'Fastly', cidr: '2a04:4e40::/32' },
  { provider: 'Fastly', cidr: '2a04:4e42::/32' },
];

export function matchCdnHostPattern(hostOrCname: string): string | null {
  const clean = normalizeHostnameStr(hostOrCname);
  if (!clean) return null;
  if (/\.cloudflare\.com$|\.cdn\.cloudflare\.net$|\.cloudflare\.net$/i.test(clean)) return 'Cloudflare';
  if (/\.onrender\.com$|^onrender\.com$/i.test(clean)) return 'Render Edge';
  if (/\.cloudfront\.net$/i.test(clean)) return 'AWS CloudFront';
  if (/\.fastly\.net$|\.fastlylb\.net$|\.fastly-edge\.com$/i.test(clean)) return 'Fastly';
  if (/\.akamaiedge\.net$|\.akamai\.net$|\.edgekey\.net$|\.edgesuite\.net$|\.akamaitechnologies\.com$/i.test(clean)) return 'Akamai';
  if (/\.vercel-dns\.com$|\.vercel\.app$/i.test(clean)) return 'Vercel Edge';
  return null;
}

export function classifyEdgeVsOrigin(
  rawHeaders: Record<string, string | string[] | undefined>,
  hostnameHint?: string,
): EdgeAttribution {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    if (typeof v === 'string') headers[k.toLowerCase()] = v;
    else if (Array.isArray(v) && v.length > 0) headers[k.toLowerCase()] = v.join(', ');
  }

  const server = headers['server'] || '';
  const via = headers['via'] || '';
  const xServedBy = headers['x-served-by'] || '';
  const isRenderHeader = Boolean(headers['x-render-origin-server'] || headers['rndr-id']);
  const isRenderHost = Boolean(hostnameHint && /\.onrender\.com$/i.test(normalizeHostnameStr(hostnameHint)));
  const isCloudflareHeader = Boolean(headers['cf-ray'] || headers['cf-cache-status'] || /cloudflare/i.test(server));
  const signals: string[] = [];

  if (isCloudflareHeader && (isRenderHeader || isRenderHost)) {
    if (server) signals.push(`Server: ${server}`);
    if (headers['cf-ray']) signals.push(`CF-RAY: ${headers['cf-ray']}`);
    if (headers['x-render-origin-server']) signals.push(`X-Render-Origin-Server: ${headers['x-render-origin-server']}`);
    if (headers['rndr-id']) signals.push(`Rndr-Id: ${headers['rndr-id']}`);
    return {
      isEdge: true,
      provider: 'Cloudflare/Render Edge',
      label: '[CDN / WAF Edge Response: Cloudflare/Render Edge]',
      signals,
      summaryNote:
        'Detected Cloudflare + Render Edge proxy headers (CF-RAY / Render Edge). Observed HTTP/HTTPS ports and status codes reflect edge proxy infrastructure rather than direct backend origin server exposure.',
    };
  }

  if (isRenderHeader || (isRenderHost && !isCloudflareHeader)) {
    if (server) signals.push(`Server: ${server}`);
    if (headers['x-render-origin-server']) signals.push(`X-Render-Origin-Server: ${headers['x-render-origin-server']}`);
    if (headers['rndr-id']) signals.push(`Rndr-Id: ${headers['rndr-id']}`);
    return {
      isEdge: true,
      provider: 'Render Edge',
      label: '[CDN / WAF Edge Response: Render Edge]',
      signals,
      summaryNote:
        'Detected Render Edge routing headers. Observed HTTP/HTTPS ports and status codes reflect Render edge infrastructure rather than direct origin host exposure.',
    };
  }

  if (isCloudflareHeader) {
    if (server) signals.push(`Server: ${server}`);
    if (headers['cf-ray']) signals.push(`CF-RAY: ${headers['cf-ray']}`);
    if (headers['cf-cache-status']) signals.push(`CF-Cache-Status: ${headers['cf-cache-status']}`);
    return {
      isEdge: true,
      provider: 'Cloudflare',
      label: '[CDN / WAF Edge Response: Cloudflare]',
      signals,
      summaryNote:
        'Detected Cloudflare CDN/WAF edge headers (CF-RAY / Server: cloudflare). Observed HTTP/HTTPS ports (80/443/8080/8443) and status codes reflect the Cloudflare edge proxy rather than direct exposure of backend origin infrastructure.',
    };
  }

  if (headers['x-amz-cf-id'] || headers['x-amz-cf-pop'] || /cloudfront/i.test(via) || /cloudfront/i.test(server)) {
    if (server) signals.push(`Server: ${server}`);
    if (headers['x-amz-cf-id']) signals.push(`X-Amz-Cf-Id: ${headers['x-amz-cf-id']}`);
    if (headers['x-amz-cf-pop']) signals.push(`X-Amz-Cf-Pop: ${headers['x-amz-cf-pop']}`);
    if (via) signals.push(`Via: ${via}`);
    return {
      isEdge: true,
      provider: 'AWS CloudFront',
      label: '[CDN / WAF Edge Response: AWS CloudFront]',
      signals,
      summaryNote:
        'Detected AWS CloudFront CDN edge headers. Observed HTTP/HTTPS ports and status codes reflect the CloudFront edge proxy rather than direct exposure of backend origin infrastructure.',
    };
  }

  if (headers['x-fastly-request-id'] || headers['fastly-io-info'] || /^cache-/i.test(xServedBy)) {
    if (server) signals.push(`Server: ${server}`);
    if (xServedBy) signals.push(`X-Served-By: ${xServedBy}`);
    if (headers['x-fastly-request-id']) signals.push(`X-Fastly-Request-ID: ${headers['x-fastly-request-id']}`);
    if (via) signals.push(`Via: ${via}`);
    return {
      isEdge: true,
      provider: 'Fastly',
      label: '[CDN / WAF Edge Response: Fastly]',
      signals,
      summaryNote:
        'Detected Fastly CDN edge headers. Observed HTTP/HTTPS ports and status codes reflect the Fastly edge proxy rather than direct exposure of backend origin infrastructure.',
    };
  }

  if (
    headers['x-akamai-transformed'] ||
    headers['akamai-grn'] ||
    /akamai|akamaighost/i.test(server)
  ) {
    if (server) signals.push(`Server: ${server}`);
    if (headers['x-akamai-transformed']) signals.push('X-Akamai-Transformed');
    if (headers['akamai-grn']) signals.push(`Akamai-GRN: ${headers['akamai-grn']}`);
    return {
      isEdge: true,
      provider: 'Akamai',
      label: '[CDN / WAF Edge Response: Akamai]',
      signals,
      summaryNote:
        'Detected Akamai CDN/WAF edge headers. Observed HTTP/HTTPS ports and status codes reflect the Akamai edge proxy rather than direct exposure of backend origin infrastructure.',
    };
  }

  if (headers['x-vercel-id'] || /vercel/i.test(server)) {
    if (server) signals.push(`Server: ${server}`);
    if (headers['x-vercel-id']) signals.push(`X-Vercel-Id: ${headers['x-vercel-id']}`);
    return {
      isEdge: true,
      provider: 'Vercel Edge',
      label: '[CDN / WAF Edge Response: Vercel Edge]',
      signals,
      summaryNote:
        'Detected Vercel Edge headers. Observed HTTP/HTTPS ports and status codes reflect the Vercel edge network rather than direct backend origin exposure.',
    };
  }

  if (server) signals.push(`Server: ${server}`);
  if (via) signals.push(`Via: ${via}`);

  return {
    isEdge: false,
    provider: 'Origin',
    label: '[Direct Origin Server Response]',
    signals,
    summaryNote:
      'No CDN/WAF edge proxy signature detected in response headers; responses appear to come directly from the origin or upstream host.',
  };
}

export function attributeIpAddress(
  ip: string,
  context: { cnames?: string[]; nameservers?: string[]; httpEdgeProvider?: string | null; hostname?: string } = {},
): AttributedIpRecord {
  const cleanIp = ip.trim().toLowerCase();
  const isV6 = cleanIp.includes(':');
  const family: 'IPv4' | 'IPv6' = isV6 ? 'IPv6' : 'IPv4';

  if (!isV6) {
    for (const rule of CDN_IPV4_CIDRS) {
      if (matchIpv4Cidr(cleanIp, rule.cidr)) {
        return {
          ip: cleanIp,
          family,
          tag: '[CDN / WAF Edge IP]',
          provider: rule.provider,
          matchedBy: `IPv4 CIDR ${rule.cidr}`,
          formatted: `${cleanIp} [CDN / WAF Edge IP] (${rule.provider})`,
        };
      }
    }
  } else {
    for (const rule of CDN_IPV6_CIDRS) {
      if (matchIpv6Cidr(cleanIp, rule.cidr)) {
        return {
          ip: cleanIp,
          family,
          tag: '[CDN / WAF Edge IP]',
          provider: rule.provider,
          matchedBy: `IPv6 CIDR ${rule.cidr}`,
          formatted: `${cleanIp} [CDN / WAF Edge IP] (${rule.provider})`,
        };
      }
    }
  }

  for (const cname of context.cnames || []) {
    const prov = matchCdnHostPattern(cname);
    if (prov) {
      return {
        ip: cleanIp,
        family,
        tag: '[CDN / WAF Edge IP]',
        provider: prov,
        matchedBy: `CNAME ${cname}`,
        formatted: `${cleanIp} [CDN / WAF Edge IP] (${prov})`,
      };
    }
  }

  if (context.hostname) {
    const hostProv = matchCdnHostPattern(context.hostname);
    if (hostProv) {
      return {
        ip: cleanIp,
        family,
        tag: '[CDN / WAF Edge IP]',
        provider: context.httpEdgeProvider || hostProv,
        matchedBy: `Hostname ${context.hostname}`,
        formatted: `${cleanIp} [CDN / WAF Edge IP] (${context.httpEdgeProvider || hostProv})`,
      };
    }
  }

  if (context.httpEdgeProvider && context.httpEdgeProvider !== 'Origin') {
    return {
      ip: cleanIp,
      family,
      tag: '[CDN / WAF Edge IP]',
      provider: context.httpEdgeProvider,
      matchedBy: 'HTTP Edge Headers',
      formatted: `${cleanIp} [CDN / WAF Edge IP] (${context.httpEdgeProvider})`,
    };
  }

  return {
    ip: cleanIp,
    family,
    tag: '[Unattributed / Direct IP]',
    provider: null,
    matchedBy: 'No CDN/WAF CIDR or edge header matched',
    formatted: `${cleanIp} [Unattributed / Direct IP]`,
  };
}

export function attributeDnsInfrastructure(params: {
  hostname?: string;
  ipv4: string[];
  ipv6: string[];
  cnames?: string[];
  nameservers?: string[];
  httpEdgeAttribution?: EdgeAttribution | null;
}): InfrastructureAttributionSummary {
  const dedupV4 = deduplicateStringList(params.ipv4);
  const dedupV6 = deduplicateStringList(params.ipv6);
  const dedupCnames = deduplicateStringList(params.cnames || []);
  const dedupNs = deduplicateStringList(params.nameservers || []);
  const httpEdgeProvider = params.httpEdgeAttribution?.isEdge
    ? params.httpEdgeAttribution.provider
    : null;

  const ips = [...dedupV4, ...dedupV6].map((ip) =>
    attributeIpAddress(ip, {
      cnames: dedupCnames,
      nameservers: dedupNs,
      httpEdgeProvider,
      hostname: params.hostname,
    }),
  );

  const cnames = dedupCnames.map((cname) => {
    const provider = matchCdnHostPattern(cname);
    return { cname, provider, isEdge: Boolean(provider) };
  });

  const nameservers = dedupNs.map((ns) => ({
    ns,
    provider: matchCdnHostPattern(ns),
  }));

  const providers = new Set<string>();
  for (const r of ips) {
    if (r.provider) providers.add(r.provider);
  }
  for (const c of cnames) {
    if (c.provider) providers.add(c.provider);
  }
  if (httpEdgeProvider) providers.add(httpEdgeProvider);

  const cdnProvidersDetected = [...providers];
  const hasEdgeAttribution =
    ips.some((r) => r.tag === '[CDN / WAF Edge IP]') ||
    cnames.some((c) => c.isEdge) ||
    Boolean(httpEdgeProvider);

  const hasDirectUnattributedIp = ips.some((r) => r.tag === '[Unattributed / Direct IP]');
  const backendOriginDiscovered = !hasEdgeAttribution && hasDirectUnattributedIp;

  const originAttributionNote = hasEdgeAttribution
    ? `Origin IP not discovered from observed telemetry; edge/WAF filtering observed (Backend Origin IP NOT discovered: observed DNS/HTTP endpoints resolve to ${cdnProvidersDetected.join(' / ')} [CDN / WAF Edge IP] edge infrastructure).`
    : hasDirectUnattributedIp
      ? 'Observed IP(s) are [Unattributed / Direct IP] (no known CDN/WAF signature detected; Origin IP not discovered without active origin proof).'
      : 'Origin IP not discovered from observed telemetry (no A/AAAA IP addresses observed).';

  return {
    ips,
    cnames,
    nameservers,
    cdnProvidersDetected,
    hasEdgeAttribution,
    backendOriginDiscovered,
    originAttributionNote,
  };
}

// ============================================================================
// Genuine DoH DNSSEC Validation (`do=true` + AD flag + DS / DNSKEY + RDAP)
// ============================================================================

export interface DoHJsonPacket {
  Status?: number;
  AD?: boolean;
  Answer?: Array<{ name?: string; type?: number; TTL?: number; data?: string }>;
  Authority?: Array<{ name?: string; type?: number; TTL?: number; data?: string }>;
}

export function evaluateDnssecSignals(signals: {
  statusRcode?: number;
  adFlag: boolean;
  dsAnswers: Array<{ data?: string }>;
  dnskeyAnswers: Array<{ data?: string }>;
  rrsigAnswers?: Array<{ data?: string }>;
  rdapDelegationSigned?: boolean;
  querySucceeded: boolean;
  resolver: string;
  timestampUtc?: string;
}): DnssecValidationResult {
  const timestampUtc = signals.timestampUtc || new Date().toISOString();
  const dsCount = signals.dsAnswers.length;
  const dnskeyCount = signals.dnskeyAnswers.length;
  const rrsigCount = signals.rrsigAnswers?.length || 0;
  const dsPresent = dsCount > 0;
  const dnskeyPresent = dnskeyCount > 0;
  const rrsigPresent = rrsigCount > 0;
  const dsSamples = signals.dsAnswers
    .map((d) => (d.data || '').trim())
    .filter(Boolean)
    .slice(0, 3);

  const validationMethod = 'RFC 4035 AD-bit + DS/DNSKEY Query';
  const resolver = signals.resolver || 'cloudflare-dns.com / dns.google DoH';

  let status: DnssecValidationStatus;
  if (!signals.querySucceeded) {
    status = 'NOT VERIFIED';
  } else if (signals.statusRcode === 2) {
    status = 'BOGUS / VALIDATION FAILED';
  } else if (
    signals.adFlag &&
    (dsPresent || dnskeyPresent || rrsigPresent || signals.rdapDelegationSigned === true)
  ) {
    status = 'SIGNED & VALIDATED';
  } else if (signals.adFlag && signals.rdapDelegationSigned === undefined) {
    status = 'SIGNED & VALIDATED';
  } else if (
    dsPresent ||
    dnskeyPresent ||
    rrsigPresent ||
    signals.rdapDelegationSigned === true
  ) {
    status = 'SIGNED (UNVALIDATED)';
  } else if (signals.statusRcode === 0 || signals.querySucceeded) {
    status = 'UNSIGNED';
  } else {
    status = 'NOT VERIFIED';
  }

  const severity: 'INFORMATIONAL' | 'LOW' | 'MEDIUM' =
    status === 'BOGUS / VALIDATION FAILED' ? 'MEDIUM' : 'INFORMATIONAL';

  const advisoryNote =
    status === 'UNSIGNED'
      ? 'DNSSEC is UNSIGNED (INFORMATIONAL). DNSSEC signing may be managed upstream by the DNS/hosting provider or parent registry. Missing DNSSEC alone is NOT a confirmed DNS spoofing or cache poisoning vulnerability.'
      : status === 'BOGUS / VALIDATION FAILED'
        ? 'DNSSEC validation returned SERVFAIL (BOGUS / VALIDATION FAILED); verify DS/DNSKEY chain.'
        : status === 'SIGNED & VALIDATED'
          ? 'DNSSEC is cryptographically signed and validated (AD=1).'
          : status === 'SIGNED (UNVALIDATED)'
            ? 'DNSSEC records present, resolver AD-bit unconfirmed.'
            : 'DNSSEC validation status could not be verified due to resolver failure.';

  return {
    status,
    severity,
    advisoryNote,
    adFlag: signals.adFlag,
    dsPresent,
    dnskeyPresent,
    rrsigPresent,
    ...(signals.rdapDelegationSigned !== undefined
      ? { rdapDelegationSigned: signals.rdapDelegationSigned }
      : {}),
    dsCount,
    dnskeyCount,
    rrsigCount,
    dsSamples,
    resolver,
    validationMethod,
    timestampUtc,
  };
}

async function fetchDoHWithDnssec(domain: string, rrType: string): Promise<{
  ok: boolean;
  resolver: string;
  statusRcode?: number;
  packet: DoHJsonPacket | null;
}> {
  const endpoints = [
    {
      name: 'cloudflare-dns.com (DoH 1.1.1.1)',
      url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(rrType)}&do=true`,
    },
    {
      name: 'dns.google (DoH 8.8.8.8)',
      url: `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(rrType)}&do=true`,
    },
  ];

  for (const ep of endpoints) {
    try {
      const res = await fetch(ep.url, {
        signal: AbortSignal.timeout(4500),
        headers: { Accept: 'application/dns-json' },
      });
      const parsed = await safeParseJsonResponse<DoHJsonPacket>(res, `DoH (${ep.name})`);
      if (parsed.ok && parsed.data) {
        return { ok: true, resolver: ep.name, statusRcode: parsed.data.Status, packet: parsed.data };
      }
    } catch {
      // try fallback DoH resolver
    }
  }
  return { ok: false, resolver: 'unavailable', packet: null };
}

export async function validateDnssecDoH(
  rawDomain: string,
  rdapDelegationSigned?: boolean,
): Promise<DnssecValidationResult> {
  const domain = normalizeHostnameStr(rawDomain);
  const timestampUtc = new Date().toISOString();

  const [aRes, dsRes, dnskeyRes, rrsigRes] = await Promise.all([
    fetchDoHWithDnssec(domain, 'A'),
    fetchDoHWithDnssec(domain, 'DS'),
    fetchDoHWithDnssec(domain, 'DNSKEY'),
    fetchDoHWithDnssec(domain, 'RRSIG'),
  ]);

  const querySucceeded = aRes.ok || dsRes.ok || dnskeyRes.ok || rrsigRes.ok;
  const adFlag = Boolean(
    aRes.packet?.AD || dsRes.packet?.AD || dnskeyRes.packet?.AD || rrsigRes.packet?.AD,
  );
  const statusRcode = aRes.statusRcode ?? dsRes.statusRcode ?? dnskeyRes.statusRcode;

  const dsAnswers = (dsRes.packet?.Answer || []).filter((a) => !a.type || a.type === 43);
  const dnskeyAnswers = (dnskeyRes.packet?.Answer || []).filter((a) => !a.type || a.type === 48);
  const rrsigAnswers = (rrsigRes.packet?.Answer || []).filter((a) => !a.type || a.type === 46);

  const resolver =
    [dsRes.resolver, dnskeyRes.resolver, rrsigRes.resolver, aRes.resolver].find((r) => r !== 'unavailable') ||
    'cloudflare-dns.com / dns.google DoH';

  return evaluateDnssecSignals({
    statusRcode,
    adFlag,
    dsAnswers,
    dnskeyAnswers,
    rrsigAnswers,
    rdapDelegationSigned,
    querySucceeded,
    resolver,
    timestampUtc,
  });
}

export function verifyReportConsistency(
  rawTelemetry: Record<string, unknown>,
  reportText: string,
): { consistent: boolean; auditLog: string } {
  const issues: string[] = [];
  const textLower = reportText.toLowerCase();

  const ipAttr = rawTelemetry.ipAttribution as InfrastructureAttributionSummary | undefined;
  if (ipAttr && ipAttr.hasEdgeAttribution) {
    if ((textLower.includes('origin ip') || textLower.includes('backend ip')) && textLower.includes('discovered') && !textLower.includes('not discovered') && !textLower.includes('unverified')) {
      issues.push('AI report incorrectly claimed backend origin IP was discovered despite edge attribution.');
    }
  }

  const dnssec = rawTelemetry.dnssec as DnssecValidationResult | undefined;
  if (dnssec && dnssec.status === 'SIGNED & VALIDATED') {
    if (textLower.includes('enable dnssec') || textLower.includes('dnssec is missing')) {
      issues.push('AI report recommended enabling DNSSEC despite raw telemetry confirming SIGNED & VALIDATED status.');
    }
  }

  if (dnssec && dnssec.status === 'UNSIGNED') {
    if (
      (textLower.includes('dnssec') &&
        (textLower.includes('high risk') ||
          textLower.includes('medium risk') ||
          textLower.includes('high priority') ||
          textLower.includes('medium priority') ||
          textLower.includes('vulnerability'))) ||
      textLower.includes('dns spoofing') ||
      textLower.includes('cache poisoning')
    ) {
      issues.push('AI report classified UNSIGNED DNSSEC as High/Medium risk or speculative DNS spoofing vulnerability instead of INFORMATIONAL hardening guidance.');
    }
  }

  const headersData = rawTelemetry.headers as { missing?: string[] } | undefined;
  if (headersData?.missing && headersData.missing.length > 0) {
    if (/missing\s+(security\s+)?headers.*confirmed\s+vulnerability/i.test(reportText)) {
      issues.push('AI report labeled missing HTTP security headers alone as a confirmed vulnerability.');
    }
  }

  const portScan = rawTelemetry.portScan as {
    ports?: Array<{ port: number; state: string; evidence?: string }>;
  } | undefined;
  if (portScan && portScan.ports) {
    const port22 = portScan.ports.find((p) => p.port === 22);
    if (port22 && port22.state.toUpperCase() === 'FILTERED') {
      if (
        textLower.includes('ssh') &&
        (textLower.includes('harden') ||
          textLower.includes('vpn') ||
          textLower.includes('disable password') ||
          textLower.includes('vulnerability'))
      ) {
        issues.push('AI report made speculative SSH/VPN hardening recommendations based solely on filtered Port 22.');
      }
    }
    const edgePorts = portScan.ports.filter(
      (p) =>
        (p.port === 8080 || p.port === 8443) &&
        (p.state.toUpperCase() === 'FILTERED' ||
          p.state.toUpperCase() === 'CLOSED' ||
          (p.evidence && p.evidence.includes('403'))),
    );
    if (
      edgePorts.length > 0 &&
      (textLower.includes('port 8080') || textLower.includes('port 8443')) &&
      (textLower.includes('vulnerability') ||
        textLower.includes('misconfiguration') ||
        textLower.includes('medium risk') ||
        textLower.includes('high risk') ||
        textLower.includes('critical risk'))
    ) {
      issues.push('AI report classified CDN/edge port HTTP 403 response as a vulnerability or Medium/High/Critical risk.');
    }
  }

  const consistent = issues.length === 0;
  const auditLog = consistent
    ? '[EVIDENCE CONSISTENCY CHECK: PASSED]'
    : `[EVIDENCE CONSISTENCY CHECK: ADJUSTED] Issues corrected: ${issues.join(' | ')}`;

  return { consistent, auditLog };
}

export type RiskSeverityTier = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type FindingStatusTier = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT VERIFIED';
export type FindingConfidenceTier = 'HIGH' | 'MEDIUM' | 'LOW';

export interface StructuredSecurityFinding {
  finding: string;
  severity: RiskSeverityTier;
  status: FindingStatusTier;
  confidence: FindingConfidenceTier;
  source_module: string;
  timestamp_utc: string;
  evidence: string;
  raw_evidence: string;
  recommendation?: string;
}

export interface ModuleProvenanceInput {
  moduleName?: string;
  sourceModule: string;
  timestampUtc: string;
  verificationStatus: string;
  failureReason?: string;
  retriesAttempted?: number;
}

export interface SixModuleTelemetrySummary {
  verifiedCount: number;
  totalModules: 6;
  verifiedModules: string[];
  missingModules: Array<{
    key: string;
    name: string;
    status: string;
    failureReason: string;
    retriesAttempted: number;
  }>;
  summaryLine: string;
}

const SIX_MODULE_LABELS: Array<{ key: string; name: string }> = [
  { key: 'dig', name: 'DNS Resolution' },
  { key: 'subdomains', name: 'Subdomain / CT Enumeration' },
  { key: 'rdap', name: 'RDAP / Domain Registration' },
  { key: 'sslCheck', name: 'TLS / SSL Certificate Inspection' },
  { key: 'headers', name: 'HTTP Headers & Edge Audit' },
  { key: 'portScan', name: 'TCP Port & Banner Probe' },
];

export function summarizeSixModuleTelemetry(
  provenance: Record<string, ModuleProvenanceInput>,
): SixModuleTelemetrySummary {
  const verifiedModules: string[] = [];
  const missingModules: SixModuleTelemetrySummary['missingModules'] = [];

  for (const mod of SIX_MODULE_LABELS) {
    const entry = provenance[mod.key];
    const displayName = entry?.moduleName || mod.name;
    if (entry && entry.verificationStatus === 'VERIFIED') {
      verifiedModules.push(displayName);
    } else {
      const status = entry?.verificationStatus || 'NOT VERIFIED';
      const defaultReason = status.startsWith('NOT APPLICABLE')
        ? 'Port 443 CLOSED — target serves HTTP only'
        : 'PROVIDER_FAILURE (Module execution did not complete)';
      missingModules.push({
        key: mod.key,
        name: displayName,
        status,
        failureReason: entry?.failureReason || defaultReason,
        retriesAttempted: entry?.retriesAttempted ?? 0,
      });
    }
  }

  const verifiedCount = verifiedModules.length;
  const summaryLine =
    missingModules.length === 0
      ? `${verifiedCount}/6 verified — Verified Modules: [${verifiedModules.join(', ')}]`
      : `${verifiedCount}/6 verified — Verified Modules: [${verifiedModules.join(', ') || 'None'}] | Missing / Unverified: ${missingModules
          .map(
            (m) =>
              `${m.name}: ${m.status} (${m.failureReason}${m.retriesAttempted > 0 ? `; Retried: ${m.retriesAttempted}` : ''})`,
          )
          .join('; ')}`;

  return {
    verifiedCount,
    totalModules: 6,
    verifiedModules,
    missingModules,
    summaryLine,
  };
}

export function buildStructuredReconFindings(telemetry: {
  timestampUtc: string;
  dnssec?: DnssecValidationResult;
  ipAttribution?: InfrastructureAttributionSummary;
  whois?: {
    verificationStatus?: string;
    timestampUtc?: string;
    failureReason?: string;
    registrar?: string;
  };
  sslCheck?: {
    verificationStatus?: string;
    timestampUtc?: string;
    authorized?: boolean;
    sanStatus?: string;
    chainStatus?: string;
    expirationDisplay?: string;
    daysRemaining?: number | null;
    tlsProtocol?: string;
    error?: string;
  };
  headers?: {
    verificationStatus?: string;
    timestampUtc?: string;
    score?: number;
    maxScore?: number;
    missing?: string[];
    edgeAttribution?: EdgeAttribution;
    error?: string;
  };
  portScan?: {
    verificationStatus?: string;
    timestampUtc?: string;
    error?: string;
    ports?: Array<{
      port: number;
      state: string;
      verifiedService?: string;
      evidence?: string;
      httpStatus?: number;
      severity?: RiskSeverityTier;
      findingStatus?: FindingStatusTier;
      edgeAttribution?: EdgeAttribution;
    }>;
  };
  subdomains?: {
    verificationStatus?: string;
    timestampUtc?: string;
    ctLogEntriesFound?: number;
    dnsResolvedActiveHosts?: number;
    error?: string;
  };
}): StructuredSecurityFinding[] {
  const findings: StructuredSecurityFinding[] = [];
  const defaultTs = telemetry.timestampUtc;

  if (telemetry.ipAttribution) {
    const ipDesc = telemetry.ipAttribution.ips.map((i) => i.formatted).join(', ') || 'None';
    findings.push({
      finding: telemetry.ipAttribution.hasEdgeAttribution
        ? 'CDN / WAF Edge Infrastructure Attribution (Origin IP Not Discovered)'
        : 'Observed DNS IP Attribution',
      severity: 'INFORMATIONAL',
      status: 'INFORMATIONAL',
      confidence: 'HIGH',
      source_module: 'dig',
      timestamp_utc: telemetry.dnssec?.timestampUtc || defaultTs,
      evidence: telemetry.ipAttribution.originAttributionNote,
      raw_evidence: `IPs=${ipDesc}`,
    });
  }

  if (telemetry.dnssec) {
    const dsStatus = telemetry.dnssec.status;
    const isBogus = dsStatus === 'BOGUS / VALIDATION FAILED';
    findings.push({
      finding: `DNSSEC State: ${dsStatus}`,
      severity: isBogus ? 'MEDIUM' : 'INFORMATIONAL',
      status: isBogus ? 'CONFIRMED' : dsStatus === 'NOT VERIFIED' ? 'NOT VERIFIED' : 'INFORMATIONAL',
      confidence: dsStatus === 'NOT VERIFIED' ? 'LOW' : 'HIGH',
      source_module: 'dig',
      timestamp_utc: telemetry.dnssec.timestampUtc || defaultTs,
      evidence: `status=${dsStatus}, AD=${telemetry.dnssec.adFlag ? '1' : '0'}, DS=${telemetry.dnssec.dsCount}, DNSKEY=${telemetry.dnssec.dnskeyCount}`,
      raw_evidence: `resolver=${telemetry.dnssec.resolver}; status=${dsStatus}`,
      recommendation:
        dsStatus === 'UNSIGNED'
          ? '[INFORMATIONAL — Optional Hardening] DNSSEC signing may be managed upstream by the DNS/hosting provider or parent registry.'
          : undefined,
    });
  }

  if (telemetry.whois && telemetry.whois.verificationStatus !== 'VERIFIED') {
    findings.push({
      finding: 'RDAP / Domain Registration Lookup Failed',
      severity: 'INFORMATIONAL',
      status: 'NOT VERIFIED',
      confidence: 'LOW',
      source_module: 'whois/rdap',
      timestamp_utc: telemetry.whois.timestampUtc || defaultTs,
      evidence: telemetry.whois.failureReason || 'PROVIDER_FAILURE',
      raw_evidence: `Registrar=Unavailable (${telemetry.whois.failureReason || 'RDAP failed'})`,
    });
  }

  if (telemetry.sslCheck) {
    const ssl = telemetry.sslCheck;
    if (ssl.verificationStatus?.startsWith('NOT APPLICABLE')) {
      findings.push({
        finding: 'HTTPS / TLS Not Enabled (HTTP-Only Target)',
        severity: 'INFORMATIONAL',
        status: 'INFORMATIONAL',
        confidence: 'HIGH',
        source_module: 'ssl-check',
        timestamp_utc: ssl.timestampUtc || defaultTs,
        evidence: ssl.error || 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)',
        raw_evidence: 'port=443 CLOSED; target serves HTTP only',
        recommendation: '[INFORMATIONAL] Port 443 is closed and target serves HTTP only; enable TLS/HTTPS if encrypted transport is intended.',
      });
    } else if (ssl.verificationStatus !== 'VERIFIED') {
      findings.push({
        finding: 'TLS / SSL Certificate Inspection Failed',
        severity: 'INFORMATIONAL',
        status: 'NOT VERIFIED',
        confidence: 'LOW',
        source_module: 'ssl-check',
        timestamp_utc: ssl.timestampUtc || defaultTs,
        evidence: ssl.error || 'TLS handshake failed',
        raw_evidence: ssl.error || 'NOT VERIFIED',
      });
    } else {
      const hasFault =
        ssl.authorized === false ||
        (ssl.sanStatus !== undefined && ssl.sanStatus !== 'MATCHED') ||
        (typeof ssl.daysRemaining === 'number' && ssl.daysRemaining < 0);
      findings.push({
        finding: hasFault
          ? `TLS Certificate Verification Issue (SAN=${ssl.sanStatus}, Chain=${ssl.chainStatus})`
          : `TLS Certificate Valid (${ssl.tlsProtocol || 'TLS'})`,
        severity: hasFault ? 'MEDIUM' : 'INFORMATIONAL',
        status: hasFault ? 'CONFIRMED' : 'INFORMATIONAL',
        confidence: 'HIGH',
        source_module: 'ssl-check',
        timestamp_utc: ssl.timestampUtc || defaultTs,
        evidence: `SAN=${ssl.sanStatus || 'N/A'}, Chain=${ssl.chainStatus || 'N/A'}, ${ssl.expirationDisplay || ''}`,
        raw_evidence: `authorized=${String(ssl.authorized)}; sanStatus=${ssl.sanStatus}; chainStatus=${ssl.chainStatus}`,
      });
    }
  }

  if (telemetry.headers) {
    const hdr = telemetry.headers;
    if (hdr.verificationStatus !== 'VERIFIED') {
      findings.push({
        finding: 'HTTP Headers & Edge Audit Failed',
        severity: 'INFORMATIONAL',
        status: 'NOT VERIFIED',
        confidence: 'LOW',
        source_module: 'header-check',
        timestamp_utc: hdr.timestampUtc || defaultTs,
        evidence: hdr.error || 'HTTP probe failed',
        raw_evidence: hdr.error || 'NOT VERIFIED',
      });
    } else if (hdr.missing && hdr.missing.length > 0) {
      findings.push({
        finding: `HTTP Security Header Hardening Posture (${hdr.score ?? 0}/${hdr.maxScore ?? 100})`,
        severity: 'INFORMATIONAL',
        status: 'INFORMATIONAL',
        confidence: 'HIGH',
        source_module: 'header-check',
        timestamp_utc: hdr.timestampUtc || defaultTs,
        evidence: `Missing defense-in-depth headers: ${hdr.missing.join(', ')}`,
        raw_evidence: `score=${hdr.score ?? 0}/${hdr.maxScore ?? 100}; missing=[${hdr.missing.join(', ')}]`,
        recommendation: '[INFORMATIONAL] Missing security headers are defense-in-depth hardening observations only, not confirmed vulnerabilities.',
      });
    }
  }

  if (telemetry.portScan) {
    const ps = telemetry.portScan;
    if (ps.verificationStatus !== 'VERIFIED') {
      findings.push({
        finding: 'TCP Port & Banner Probe Failed',
        severity: 'INFORMATIONAL',
        status: 'NOT VERIFIED',
        confidence: 'LOW',
        source_module: 'port-scan',
        timestamp_utc: ps.timestampUtc || defaultTs,
        evidence: ps.error || 'Port scan failed',
        raw_evidence: ps.error || 'NOT VERIFIED',
      });
    } else if (ps.ports) {
      for (const p of ps.ports) {
        const stateUpper = p.state.toUpperCase();
        if (stateUpper === 'FILTERED') {
          findings.push({
            finding: `Port ${p.port}: FILTERED (No TCP response; perimeter firewall dropping packets)`,
            severity: 'INFORMATIONAL',
            status: 'INFORMATIONAL',
            confidence: 'HIGH',
            source_module: 'port-scan',
            timestamp_utc: ps.timestampUtc || defaultTs,
            evidence: p.evidence || 'No SYN-ACK or RST received within timeout',
            raw_evidence: `port=${p.port}; state=FILTERED`,
          });
        } else if (stateUpper === 'OPEN') {
          const isAlt403 =
            (p.port === 8080 || p.port === 8443) &&
            (p.httpStatus === 403 || p.httpStatus === 401 || Boolean(p.evidence?.includes('403')));
          findings.push({
            finding: isAlt403
              ? `Port ${p.port}: HTTP ${p.httpStatus || 403} Forbidden Behind Edge/Proxy`
              : `Port ${p.port}: OPEN (${p.verifiedService || 'TCP Service'})`,
            severity: isAlt403 ? 'INFORMATIONAL' : (p.severity || 'INFORMATIONAL'),
            status: isAlt403 ? 'INFORMATIONAL' : (p.findingStatus || 'INFORMATIONAL'),
            confidence: 'HIGH',
            source_module: 'port-scan',
            timestamp_utc: ps.timestampUtc || defaultTs,
            evidence: p.evidence || `port=${p.port}; state=OPEN`,
            raw_evidence: `port=${p.port}; state=OPEN; httpStatus=${p.httpStatus ?? 'N/A'}`,
          });
        }
      }
    }
  }

  return findings;
}

export function enforceEvidenceSeverityCeiling(
  reportText: string,
  rawTelemetry: Record<string, unknown>,
): string {
  let sanitized = reportText;
  sanitized = sanitized
    .replace(
      /completely inaccessible|protected from all direct access|hidden from direct access/gi,
      'Origin IP not discovered from observed telemetry; edge/WAF filtering observed.',
    )
    .replace(/dns spoofing|cache poisoning/gi, 'DNSSEC unsigned state (hardening observation)');

  const structuredFindings = Array.isArray(rawTelemetry.structuredFindings)
    ? (rawTelemetry.structuredFindings as StructuredSecurityFinding[])
    : [];
  const hasConfirmedRealVuln = structuredFindings.some(
    (f) =>
      f.status === 'CONFIRMED' &&
      (f.severity === 'CRITICAL' || f.severity === 'HIGH' || f.severity === 'MEDIUM'),
  );

  const hasEdge403 = sanitized.includes('8080') || sanitized.includes('8443') || sanitized.includes('403');
  const hasDnssecUnsigned =
    sanitized.includes('UNSIGNED') ||
    sanitized.includes('DNSSEC') ||
    /security headers|csp|hsts/i.test(sanitized);

  if (!hasConfirmedRealVuln && (hasEdge403 || hasDnssecUnsigned || structuredFindings.length > 0)) {
    sanitized = sanitized
      .replace(/Critical Risk|High Risk|Medium Risk|Critical Priority|High Priority|Medium Priority/gi, 'Informational / Hardening Guidance')
      .replace(/Confirmed Vulnerability|Severe Misconfiguration|Critical Vulnerability|High Vulnerability|Medium Vulnerability/gi, 'Informational Observation');
  }

  return sanitized;
}

export interface PhishGuardTargetEvaluation {
  inputStatus: 'VALID_URL' | 'TEXT_MESSAGE' | 'INVALID_INPUT';
  statusLabel: string;
  riskTierOverride?: string;
  reason?: string;
  extractedUrl: string | null;
  extractedDomain: string | null;
  rootDomain: string | null;
  isSubdomain: boolean;
}

function isStrictIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isStrictPublicDomainName(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/\.+$/, '');
  if (!clean || clean.length < 3 || clean.length > 253) return false;
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(clean)) {
    return false;
  }
  const labels = clean.split('.');
  const tld = labels[labels.length - 1];
  return /^(?:[a-z]{2,24}|xn--[a-z0-9]{2,})$/.test(tld);
}

export function evaluatePhishGuardTarget(rawTarget: string): PhishGuardTargetEvaluation {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return {
      inputStatus: 'INVALID_INPUT',
      statusLabel: 'INVALID INPUT',
      riskTierOverride: 'N/A (NOT SCANNED)',
      reason: 'Target URL or message is empty.',
      extractedUrl: null,
      extractedDomain: null,
      rootDomain: null,
      isSubdomain: false,
    };
  }

  const hasWhitespace = /\s/.test(trimmed);
  if (!hasWhitespace) {
    // Reject obvious bad scheme typos like htp://, ftp://, javascript:, or bare scheme "https://"
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
      return {
        inputStatus: 'INVALID_INPUT',
        statusLabel: 'INVALID INPUT',
        riskTierOverride: 'N/A (NOT SCANNED)',
        reason: `Unsupported or malformed URL scheme in "${trimmed}". Use http:// or https:// with a valid domain.`,
        extractedUrl: null,
        extractedDomain: null,
        rootDomain: null,
        isSubdomain: false,
      };
    }
    const candidateUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
      const parsed = new URL(candidateUrl);
      const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
      const isIp = isStrictIpv4(host);
      const isDom = !isIp && isStrictPublicDomainName(host);
      if (!isIp && !isDom) {
        return {
          inputStatus: 'INVALID_INPUT',
          statusLabel: 'INVALID INPUT',
          riskTierOverride: 'N/A (NOT SCANNED)',
          reason: `Malformed host or missing valid public TLD in "${trimmed}".`,
          extractedUrl: null,
          extractedDomain: null,
          rootDomain: null,
          isSubdomain: false,
        };
      }
      const rootDomain = isIp ? host : extractRegistrableRootDomain(host);
      return {
        inputStatus: 'VALID_URL',
        statusLabel: 'VALID',
        extractedUrl: candidateUrl,
        extractedDomain: host,
        rootDomain,
        isSubdomain: !isIp && host !== rootDomain,
      };
    } catch {
      return {
        inputStatus: 'INVALID_INPUT',
        statusLabel: 'INVALID INPUT',
        riskTierOverride: 'N/A (NOT SCANNED)',
        reason: `Malformed URL syntax: "${trimmed}".`,
        extractedUrl: null,
        extractedDomain: null,
        rootDomain: null,
        isSubdomain: false,
      };
    }
  }

  // Multi-word text message body (SMS / email phishing audit)
  const urlMatch =
    trimmed.match(/https?:\/\/[^\s]+/i) ||
    trimmed.match(/\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\.[a-z]{2,24}(?:\/[^\s]*)?/i);
  let extractedUrl: string | null = null;
  let extractedDomain: string | null = null;
  let rootDomain: string | null = null;
  let isSubdomain = false;

  if (urlMatch) {
    const candidate = urlMatch[0].replace(/[.,;!?)]$/, '');
    const withProto = /^https?:\/\//i.test(candidate) ? candidate : `https://${candidate}`;
    try {
      const parsed = new URL(withProto);
      const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
      if (isStrictIpv4(host) || isStrictPublicDomainName(host)) {
        extractedUrl = withProto;
        extractedDomain = host;
        rootDomain = isStrictIpv4(host) ? host : extractRegistrableRootDomain(host);
        isSubdomain = !isStrictIpv4(host) && host !== rootDomain;
      }
    } catch {
      // ignore invalid URL inside prose
    }
  }

  return {
    inputStatus: 'TEXT_MESSAGE',
    statusLabel: 'TEXT_MESSAGE',
    extractedUrl,
    extractedDomain,
    rootDomain,
    isSubdomain,
  };
}

export function formatPhishRdapDisplay(
  extractedDomain: string | null,
  rdapInfo: { domain?: string; registrar?: string; created?: string } | null,
): string {
  if (!rdapInfo) {
    return 'Not available / Non-domain input';
  }
  const rootDomain = rdapInfo.domain || (extractedDomain ? extractRegistrableRootDomain(extractedDomain) : 'unknown');
  const isSubdomain = Boolean(
    extractedDomain &&
      rootDomain &&
      normalizeHostnameStr(extractedDomain) !== normalizeHostnameStr(rootDomain),
  );
  if (isSubdomain) {
    return `Parent Root Domain (${rootDomain}) Registration: ${rdapInfo.created || 'Unknown'} — Note: Subdomain creation date is independent of parent domain age (Registrar: ${rdapInfo.registrar || 'Unknown'})`;
  }
  return `Registrar: ${rdapInfo.registrar || 'Unknown'} · Created: ${rdapInfo.created || 'Unknown'}`;
}

export interface CorsAssessmentResult {
  headerPresent: boolean;
  allowOrigin: string;
  allowCredentials: string;
  isWildcard: boolean;
  credentialsEnabled: boolean;
  isPermissive: boolean;
  assessment: string;
}

export function assessCorsHeaders(headers: Record<string, string>): CorsAssessmentResult {
  const allowOrigin = headers['access-control-allow-origin'] || null;
  const allowCredentials = headers['access-control-allow-credentials'] || null;
  const credsEnabled = String(allowCredentials || '').toLowerCase() === 'true';
  const isWildcard = allowOrigin === '*';

  let assessment =
    'No CORS response headers detected (Same-Origin Policy enforced by default; browser cross-origin reads are blocked unless explicitly permitted — NOT a CORS vulnerability).';

  if (allowOrigin) {
    if (isWildcard && !credsEnabled) {
      assessment =
        'Public wildcard CORS (ACAO: *, Credentials: false/omitted). Standard for public non-credentialed assets; not an automatic CORS vulnerability.';
    } else if (isWildcard && credsEnabled) {
      assessment =
        'Misconfigured CORS: Access-Control-Allow-Origin: * combined with Allow-Credentials: true (review origin handling; browsers block wildcard + credentials).';
    } else if (credsEnabled) {
      assessment = `Permissive / Credentialed CORS (ACAO: ${allowOrigin}, Allow-Credentials: true). Verify dynamic Origin reflection is not trusted without a strict allowlist.`;
    } else {
      assessment = `Scoped CORS policy (ACAO: ${allowOrigin}, Allow-Credentials: ${allowCredentials || 'omitted'}).`;
    }
  }

  return {
    headerPresent: Boolean(allowOrigin),
    allowOrigin: allowOrigin || 'none',
    allowCredentials: allowCredentials || 'none',
    isWildcard,
    credentialsEnabled: credsEnabled,
    isPermissive: Boolean(allowOrigin && credsEnabled),
    assessment,
  };
}




