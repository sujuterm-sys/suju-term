import {
  attributeDnsInfrastructure,
  buildStructuredReconFindings,
  deduplicateDnsRecords,
  extractRegistrableRootDomain,
  safeParseJsonResponse,
  summarizeSixModuleTelemetry,
  validateDnssecDoH,
  validateEvidenceTimestamp,
  verifyReportConsistency,
  enforceEvidenceSeverityCeiling,
  type DnssecValidationResult,
  type InfrastructureAttributionSummary,
  type ModuleProvenanceInput,
  type SixModuleTelemetrySummary,
  type StructuredSecurityFinding,
} from '../../lib/dnsAndAttribution.ts';

export type {
  DnssecValidationResult,
  InfrastructureAttributionSummary,
  ModuleProvenanceInput,
  SixModuleTelemetrySummary,
  StructuredSecurityFinding,
};
export {
  attributeDnsInfrastructure,
  buildStructuredReconFindings,
  extractRegistrableRootDomain,
  safeParseJsonResponse,
  summarizeSixModuleTelemetry,
  validateEvidenceTimestamp,
  verifyReportConsistency,
  enforceEvidenceSeverityCeiling,
};

export interface DnsRecordEntry {
  type: string;
  name: string;
  ttl: number;
  data: string;
}

export interface DigResult {
  sourceModule: 'dig';
  timestampUtc: string;
  verificationStatus: 'VERIFIED';
  domain: string;
  resolver: string;
  dnsStatus: string;
  statusByType: Record<string, string>;
  records: DnsRecordEntry[];
  queriedTypes: string[];
  dnssec: DnssecValidationResult;
  ipAttribution: InfrastructureAttributionSummary;
}

export interface WhoisRdapResult {
  ok?: boolean;
  domain: string;
  requestedDomain?: string;
  rdapDomain?: string;
  source: string;
  handle?: string;
  registrar?: string | null;
  registrarIanaId?: string;
  created?: string | null;
  updated?: string | null;
  expires?: string | null;
  status?: string[];
  nameservers?: string[];
  dnssecSigned?: boolean;
  port43?: string;
  isReservedDocumentation?: boolean;
  reservedNotice?: string;
  failureCode?: string;
  failureReason?: string;
  attempts?: number;
  timestampUtc?: string;
}

export interface SubdomainResult {
  domain: string;
  source: string;
  totalCertificates: number;
  ctEntriesFound: number;
  verifiedActiveHosts: number;
  dnsCheckedCount: number;
  activeSubdomains: string[];
  ctSubdomains: string[];
  activeDetails?: Array<{ host: string; recordTypes: string[]; resolvedIps: string[] }>;
  totalUnique: number;
  subdomains: string[];
}

export interface HeaderAuditResult {
  sourceModule?: string;
  timestampUtc?: string;
  verificationStatus?: string;
  url: string;
  status: number;
  redirectedTo: string | null;
  headers: Record<string, string>;
  cookieFlags?: {
    present: boolean;
    hasHttpOnly: boolean;
    hasSecure: boolean;
    hasSameSite: boolean;
  };
  present: string[];
  missing: string[];
  score: number;
  maxScore?: number;
  weights?: Record<string, { weight: number; awarded: number; present: boolean }>;
  scoringMethodology?: {
    scale: string;
    earnedScore: number;
    maxScore: number;
    breakdown: Array<{
      header: string;
      label: string;
      weight: number;
      awarded: number;
      present: boolean;
    }>;
    vulnerabilitySeparationNotice: string;
  };
  framingProtectedViaCsp?: boolean;
  hardeningRecommendations?: Array<{
    header: string;
    severity: 'INFORMATIONAL / HARDENING' | 'LOW' | 'INFO';
    message: string;
  }>;
  edgeAttribution?: {
    isEdge: boolean;
    provider: string;
    label: string;
    signals: string[];
    summaryNote: string;
  };
  fellBackToHttp?: boolean;
  httpFallbackReason?: string;
  detectedStack: string[];
}

export function normalizeTargetDomain(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/\.+$/, '')
    .toLowerCase();
}

export function isValidDomainSyntax(domain: string): boolean {
  if (domain.length < 3 || domain.length > 253) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
    domain,
  );
}

export function isReservedDocumentationDomain(domain: string): boolean {
  const clean = normalizeTargetDomain(domain);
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

const DNS_TYPE_NAMES: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  257: 'CAA',
};

const DNS_RCODE_NAMES: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

interface DoHJsonResponse {
  Status?: number;
  Answer?: Array<{ name?: string; type?: number; TTL?: number; data?: string }>;
}

async function fetchDoHRecord(
  domain: string,
  rrType: string,
): Promise<{ resolver: string; rcode: string; answers: DnsRecordEntry[] }> {
  const googleUrl = `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(rrType)}&do=true`;
  try {
    const res = await fetch(googleUrl, {
      signal: AbortSignal.timeout(5000),
      headers: { Accept: 'application/dns-json' },
    });
    const parsed = await safeParseJsonResponse<DoHJsonResponse>(res, 'DoH (dns.google)');
    if (parsed.ok && parsed.data) {
      const data = parsed.data;
      const rcode =
        typeof data.Status === 'number'
          ? DNS_RCODE_NAMES[data.Status] || `RCODE_${data.Status}`
          : 'NOERROR';
      const answers: DnsRecordEntry[] = (data.Answer || []).map((a) => ({
        type: (a.type && DNS_TYPE_NAMES[a.type]) || rrType,
        name: (a.name || domain).replace(/\.$/, ''),
        ttl: a.TTL ?? 0,
        data: a.data ?? '',
      }));
      return { resolver: 'dns.google (DoH)', rcode, answers };
    }
  } catch {
    // fallback to Cloudflare DoH
  }

  const cfUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(rrType)}&do=true`;
  const cfRes = await fetch(cfUrl, {
    signal: AbortSignal.timeout(5000),
    headers: { Accept: 'application/dns-json' },
  });
  const cfParsed = await safeParseJsonResponse<DoHJsonResponse>(cfRes, 'DoH (cloudflare-dns.com)');
  if (!cfParsed.ok || !cfParsed.data) {
    throw new Error(cfParsed.error || `DoH query failed (HTTP ${cfRes.status})`);
  }
  const cfData = cfParsed.data;
  const rcode =
    typeof cfData.Status === 'number'
      ? DNS_RCODE_NAMES[cfData.Status] || `RCODE_${cfData.Status}`
      : 'NOERROR';
  const cfAnswers: DnsRecordEntry[] = (cfData.Answer || []).map((a) => ({
    type: (a.type && DNS_TYPE_NAMES[a.type]) || rrType,
    name: (a.name || domain).replace(/\.$/, ''),
    ttl: a.TTL ?? 0,
    data: a.data ?? '',
  }));
  return { resolver: 'cloudflare-dns.com (DoH)', rcode, answers: cfAnswers };
}

export async function queryDnsDoH(
  rawDomain: string,
  explicitType?: string,
): Promise<DigResult> {
  const domain = normalizeTargetDomain(rawDomain);
  if (!isValidDomainSyntax(domain)) {
    throw new Error('Provide a valid public domain (e.g., dig example.com or dig example.com MX).');
  }

  const allowedTypes = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA'];
  const requested = explicitType ? explicitType.trim().toUpperCase() : '';
  const queriedTypes =
    requested && allowedTypes.includes(requested)
      ? [requested]
      : ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];

  const [results, dnssec] = await Promise.all([
    Promise.all(queriedTypes.map((t) => fetchDoHRecord(domain, t))),
    validateDnssecDoH(domain),
  ]);
  const resolver = results[0]?.resolver || 'dns.google (DoH)';
  const records = deduplicateDnsRecords(results.flatMap((r) => r.answers));

  const statusByType: Record<string, string> = {};
  results.forEach((r, idx) => {
    statusByType[queriedTypes[idx]] = r.rcode;
  });

  const uniqueStatuses = [...new Set(results.map((r) => r.rcode))];
  const dnsStatus =
    uniqueStatuses.includes('NXDOMAIN') && records.length === 0
      ? 'NXDOMAIN'
      : uniqueStatuses.includes('NOERROR')
        ? 'NOERROR'
        : uniqueStatuses[0] || 'UNKNOWN';

  const ipv4 = records.filter((r) => r.type === 'A').map((r) => r.data);
  const ipv6 = records.filter((r) => r.type === 'AAAA').map((r) => r.data);
  const cnames = records.filter((r) => r.type === 'CNAME').map((r) => r.data);
  const nameservers = records.filter((r) => r.type === 'NS').map((r) => r.data);

  const ipAttribution = attributeDnsInfrastructure({
    hostname: domain,
    ipv4,
    ipv6,
    cnames,
    nameservers,
  });

  return {
    sourceModule: 'dig',
    timestampUtc: new Date().toISOString(),
    verificationStatus: 'VERIFIED',
    domain,
    resolver,
    dnsStatus,
    statusByType,
    records,
    queriedTypes,
    dnssec,
    ipAttribution,
  };
}

function parseRdapJsonClient(domain: string, rdap: Record<string, unknown>): WhoisRdapResult {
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
    : undefined;

  const secureDNS = rdap.secureDNS as { delegationSigned?: boolean } | undefined;
  const reservedDoc = isReservedDocumentationDomain(domain);

  return {
    domain,
    source: 'rdap.org (browser)',
    handle: typeof rdap.handle === 'string' ? rdap.handle : undefined,
    registrar,
    registrarIanaId,
    created,
    updated,
    expires,
    status: Array.isArray(rdap.status) ? (rdap.status as string[]).slice(0, 6) : undefined,
    nameservers: nameservers?.slice(0, 8),
    dnssecSigned:
      typeof secureDNS?.delegationSigned === 'boolean' ? secureDNS.delegationSigned : undefined,
    port43: typeof rdap.port43 === 'string' ? rdap.port43 : undefined,
    isReservedDocumentation: reservedDoc,
    timestampUtc: new Date().toISOString(),
    ...(reservedDoc
      ? {
          reservedNotice:
            'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761) — not a corporate production target.',
        }
      : {}),
  };
}

export async function queryWhoisRdap(rawDomain: string): Promise<WhoisRdapResult> {
  const domain = normalizeTargetDomain(rawDomain);
  if (!isValidDomainSyntax(domain)) {
    throw new Error('Provide a valid public domain (e.g., whois example.com).');
  }
  const rdapDomain = extractRegistrableRootDomain(domain);

  try {
    const directRes = await fetch(`https://rdap.org/domain/${encodeURIComponent(rdapDomain)}`, {
      signal: AbortSignal.timeout(5000),
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    const parsedDirect = await safeParseJsonResponse<Record<string, unknown>>(
      directRes,
      `RDAP (${rdapDomain})`,
    );
    if (parsedDirect.ok && parsedDirect.data) {
      const parsed = parseRdapJsonClient(rdapDomain, parsedDirect.data);
      return {
        ...parsed,
        rdapDomain,
        ...(rdapDomain !== domain ? { requestedDomain: domain } : {}),
      };
    }
  } catch {
    // Many TLD RDAP servers lack CORS headers after rdap.org redirect; fall back to relay
  }

  const relayRes = await fetch('/api/tools/rdap', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain: rdapDomain }),
  });
  const parsedRelay = await safeParseJsonResponse<WhoisRdapResult & { error?: string }>(
    relayRes,
    'RDAP backend relay',
  );
  const relayJson = parsedRelay.data;
  if (!parsedRelay.ok || !relayJson || relayJson.ok === false) {
    const reason =
      relayJson?.failureReason ||
      relayJson?.error ||
      parsedRelay.error ||
      `HTTP_ERROR ${relayRes.status}`;
    const err = new Error(`Unavailable (RDAP failed: ${reason})`) as Error & {
      failureCode?: string;
      failureReason?: string;
      attempts?: number;
      timestampUtc?: string;
    };
    err.failureCode = relayJson?.failureCode || (parsedRelay.isHtml ? 'PROVIDER_FAILURE' : `HTTP_${relayRes.status}`);
    err.failureReason = reason;
    err.attempts = relayJson?.attempts ?? 0;
    err.timestampUtc = relayJson?.timestampUtc || new Date().toISOString();
    throw err;
  }
  const reservedDoc =
    typeof relayJson.isReservedDocumentation === 'boolean'
      ? relayJson.isReservedDocumentation
      : isReservedDocumentationDomain(rdapDomain);
  return {
    ...relayJson,
    rdapDomain,
    ...(rdapDomain !== domain ? { requestedDomain: domain } : {}),
    timestampUtc: relayJson.timestampUtc || new Date().toISOString(),
    source: reservedDoc && relayJson.status?.includes('iana-reserved-special-use')
      ? 'IANA Special-Use Registry (RFC 2606/6761)'
      : relayJson.source || 'rdap.org (relay)',
    isReservedDocumentation: reservedDoc,
    ...(reservedDoc && !relayJson.reservedNotice
      ? {
          reservedNotice:
            'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761) — not a corporate production target.',
        }
      : {}),
  };
}

export async function querySubdomainsCrtSh(rawDomain: string): Promise<SubdomainResult> {
  const domain = normalizeTargetDomain(rawDomain);
  if (!isValidDomainSyntax(domain)) {
    throw new Error('Provide a valid public domain (e.g., subdomains example.com).');
  }

  // Unified discovery via backend discoverVerifiedSubdomains(domain)
  // Guarantees identical deduplication and DNS-verified active host counts across `subdomains` and `auto-recon`
  const relayRes = await fetch('/api/tools/subdomains', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain }),
  });
  const parsed = await safeParseJsonResponse<SubdomainResult & { error?: string }>(
    relayRes,
    'Subdomain discovery API',
  );
  if (!parsed.ok || !parsed.data) {
    throw new Error(parsed.data?.error || parsed.error || `Subdomain discovery failed for ${domain}.`);
  }
  return parsed.data;
}

export async function queryHttpHeaders(rawUrl: string): Promise<HeaderAuditResult> {
  const res = await fetch('/api/tools/headers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: rawUrl.trim() }),
  });
  const parsed = await safeParseJsonResponse<Omit<HeaderAuditResult, 'detectedStack'> & { error?: string }>(
    res,
    'HTTP headers audit API',
  );
  if (!parsed.ok || !parsed.data) {
    throw new Error(parsed.data?.error || parsed.error || 'Header check failed.');
  }
  const data = parsed.data;

  const h = data.headers || {};
  const detectedStack: string[] = [];
  if (h['server']) detectedStack.push(`Server: ${h['server']}`);
  if (h['x-powered-by']) detectedStack.push(`X-Powered-By: ${h['x-powered-by']}`);
  if (h['x-aspnet-version']) detectedStack.push(`ASP.NET: ${h['x-aspnet-version']}`);
  if (h['x-generator']) detectedStack.push(`Generator: ${h['x-generator']}`);
  if (h['cf-ray']) detectedStack.push('CDN/WAF: Cloudflare (CF-Ray)');
  if (h['x-vercel-id']) detectedStack.push('Edge: Vercel');
  if (h['via']) detectedStack.push(`Proxy/Via: ${h['via']}`);

  return {
    ...data,
    detectedStack,
  };
}
