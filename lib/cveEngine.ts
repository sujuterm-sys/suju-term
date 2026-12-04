export interface OsvVulnerabilityRecord {
  id: string;
  summary: string;
  details?: string;
  published?: string;
  severity?: string;
  cvss: string;
  affectedRange: string;
  fixedVersion: string;
  advisoryUrl: string;
  isVulnerable: boolean;
  matchReason: string;
}

export interface ParsedPackageVersion {
  raw: string;
  upstream: number[];
  upstreamStr: string;
  prerelease: string | null;
  distroSuffix: string | null;
}

function isDistroRevisionSuffix(suffix: string): boolean {
  if (suffix.startsWith('+')) return true;
  const body = suffix.slice(1).split('+')[0];
  if (suffix.startsWith('~')) {
    return !/^[a-z]/i.test(body);
  }
  // Debian/Ubuntu/RPM style revisions: -2ubuntu1, -6+deb11u1, -1.el9, etc.
  return /^\d+(?:\.\d+)*(?:ubuntu|deb|bpo|build|fc|el|amzn|alpine|suse|mga|r\d)/i.test(body);
}

export function parseVersionSegments(rawVersion: string): ParsedPackageVersion {
  if (!rawVersion) {
    return { upstream: [0], upstreamStr: '0', prerelease: null, distroSuffix: null, raw: '' };
  }
  const trimmed = rawVersion.trim().replace(/^v(?=\d)/i, '');
  const sepIdx = trimmed.search(/[+~-]/);
  const clean = sepIdx === -1 ? trimmed : trimmed.slice(0, sepIdx);
  const fullSuffix = sepIdx === -1 ? null : trimmed.slice(sepIdx);

  let prerelease: string | null = null;
  let distroSuffix: string | null = null;

  if (fullSuffix) {
    if (isDistroRevisionSuffix(fullSuffix)) {
      distroSuffix = fullSuffix;
    } else {
      const plusIdx = fullSuffix.indexOf('+');
      const prePart = plusIdx === -1 ? fullSuffix.slice(1) : fullSuffix.slice(1, plusIdx);
      prerelease = prePart || null;
      distroSuffix = plusIdx === -1 ? null : fullSuffix.slice(plusIdx);
    }
  }

  const parts = clean.split('.').map((p) => {
    const num = parseInt(p.replace(/[^0-9]/g, ''), 10);
    return Number.isNaN(num) ? 0 : num;
  });
  return {
    upstream: parts.length > 0 ? parts : [0],
    upstreamStr: clean || '0',
    prerelease,
    distroSuffix,
    raw: trimmed,
  };
}

export function formatParsedVersionLabel(rawVersion?: string): string {
  if (!rawVersion || rawVersion === 'unspecified') return 'unspecified';
  const parsed = parseVersionSegments(rawVersion);
  const tags: string[] = [`Upstream SemVer: ${parsed.upstreamStr}`];
  if (parsed.prerelease) {
    tags.push(`Prerelease: -${parsed.prerelease}`);
  }
  if (parsed.distroSuffix) {
    tags.push(`Distro/Backport Suffix: ${parsed.distroSuffix}`);
  }
  return `${parsed.raw} (${tags.join(' | ')})`;
}

function tokenizePrerelease(pre: string): Array<number | string> {
  const tokens: Array<number | string> = [];
  for (const seg of pre.split('.')) {
    const subMatches = seg.match(/\d+|[a-zA-Z-]+/g) || [seg];
    for (const sub of subMatches) {
      if (/^\d+$/.test(sub)) {
        tokens.push(parseInt(sub, 10));
      } else {
        tokens.push(sub.toLowerCase());
      }
    }
  }
  return tokens;
}

export function compareVersions(v1: string, v2: string): number {
  const p1 = parseVersionSegments(v1);
  const p2 = parseVersionSegments(v2);
  const s1 = p1.upstream;
  const s2 = p2.upstream;
  const maxLen = Math.max(s1.length, s2.length);
  for (let i = 0; i < maxLen; i++) {
    const n1 = s1[i] ?? 0;
    const n2 = s2[i] ?? 0;
    if (n1 > n2) return 1;
    if (n1 < n2) return -1;
  }

  // SemVer 2.0: a normal version has higher precedence than a pre-release version (1.2.3-rc1 < 1.2.3)
  if (!p1.prerelease && !p2.prerelease) return 0;
  if (!p1.prerelease && p2.prerelease) return 1;
  if (p1.prerelease && !p2.prerelease) return -1;

  const t1 = tokenizePrerelease(p1.prerelease!);
  const t2 = tokenizePrerelease(p2.prerelease!);
  const maxPre = Math.max(t1.length, t2.length);
  for (let i = 0; i < maxPre; i++) {
    const a = t1[i];
    const b = t2[i];
    if (a === undefined && b !== undefined) return -1;
    if (a !== undefined && b === undefined) return 1;
    if (a === b) continue;
    if (typeof a === 'number' && typeof b === 'number') {
      return a > b ? 1 : -1;
    }
    if (typeof a === 'number' && typeof b === 'string') return -1;
    if (typeof a === 'string' && typeof b === 'number') return 1;
    return String(a) > String(b) ? 1 : -1;
  }
  return 0;
}

export function validateCveId(id: string): boolean {
  return (
    /^CVE-\d{4}-\d{4,}$/i.test(id) ||
    /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(id) ||
    /^OSV-\d{4}-\d+$/.test(id)
  );
}

export function evaluateOsvAdvisory(
  queriedVersion: string | undefined,
  vuln: {
    id?: string;
    aliases?: string[];
    summary?: string;
    details?: string;
    published?: string;
    severity?: Array<{ type?: string; score?: string }>;
    affected?: Array<{
      ranges?: Array<{
        type?: string;
        events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
      }>;
    }>;
  },
): OsvVulnerabilityRecord {
  const rawId = vuln.id || 'UNKNOWN';
  const cveAlias = Array.isArray(vuln.aliases)
    ? vuln.aliases.find((a) => /^CVE-\d{4}-\d{4,}$/i.test(a))
    : undefined;
  const displayId = /^CVE-\d{4}-\d{4,}$/i.test(rawId) ? rawId : cveAlias || rawId;
  const advisoryUrl = rawId !== 'UNKNOWN' ? `https://osv.dev/vulnerability/${encodeURIComponent(rawId)}` : 'UNKNOWN';
  const summary = (vuln.summary || vuln.details || 'No summary provided').slice(0, 180);
  const published = vuln.published;

  if (!validateCveId(displayId) && !validateCveId(rawId)) {
    return {
      id: rawId,
      summary,
      published,
      cvss: 'UNKNOWN',
      affectedRange: 'UNKNOWN',
      fixedVersion: 'UNKNOWN',
      advisoryUrl,
      isVulnerable: false,
      matchReason: `Rejected non-standard advisory ID: ${rawId}`,
    };
  }

  let cvss = 'UNKNOWN';
  if (Array.isArray(vuln.severity)) {
    const cvssObj = vuln.severity.find((s) => s.type?.includes('CVSS') || s.score);
    if (cvssObj?.score) {
      cvss = cvssObj.score;
    }
  }

  const normalizedQueryVer =
    queriedVersion && queriedVersion.trim() && queriedVersion.trim().toLowerCase() !== 'unspecified'
      ? queriedVersion.trim()
      : undefined;

  const affected = vuln.affected || [];
  if (affected.length === 0) {
    return {
      id: displayId,
      summary,
      published,
      cvss,
      affectedRange: 'UNKNOWN',
      fixedVersion: 'UNKNOWN',
      advisoryUrl,
      isVulnerable: true,
      matchReason: normalizedQueryVer
        ? 'Vulnerability matches package (no explicit version range constraints)'
        : 'Installed version not specified — advisory listed as active/unverified',
    };
  }

  let isVulnerable = false;
  let detectedFixed: string | undefined;
  let detectedRange = 'UNKNOWN';
  let matchReason = 'Version outside vulnerable range';
  const allRangeStrings: string[] = [];
  const allFixedVersions: string[] = [];

  for (const aff of affected) {
    const ranges = aff.ranges || [];
    for (const rng of ranges) {
      const events = rng.events || [];
      const intervals: Array<{ introduced?: string; fixed?: string; lastAffected?: string }> = [];
      let current: { introduced?: string; fixed?: string; lastAffected?: string } | null = null;

      for (const ev of events) {
        if (ev.introduced !== undefined) {
          if (current) intervals.push(current);
          current = { introduced: ev.introduced };
        }
        if (ev.fixed !== undefined) {
          if (!current) current = {};
          current.fixed = ev.fixed;
          intervals.push(current);
          current = null;
        } else if (ev.last_affected !== undefined) {
          if (!current) current = {};
          current.lastAffected = ev.last_affected;
          intervals.push(current);
          current = null;
        }
      }
      if (current) {
        intervals.push(current);
      }

      for (const iv of intervals) {
        const rangeStr = iv.fixed
          ? `[${iv.introduced || '0'}, ${iv.fixed})`
          : iv.lastAffected
            ? `[${iv.introduced || '0'}, ${iv.lastAffected}]`
            : `[${iv.introduced || '0'}, unpatched)`;
        allRangeStrings.push(rangeStr);
        if (iv.fixed) {
          allFixedVersions.push(iv.fixed);
          detectedFixed = iv.fixed;
        }

        if (!normalizedQueryVer) {
          continue;
        }

        const q = normalizedQueryVer;
        const meetsIntro =
          !iv.introduced || iv.introduced === '0' || compareVersions(q, iv.introduced) >= 0;
        const belowFixed = iv.fixed ? compareVersions(q, iv.fixed) < 0 : true;
        const withinLast = iv.lastAffected ? compareVersions(q, iv.lastAffected) <= 0 : true;

        if (meetsIntro && belowFixed && withinLast) {
          isVulnerable = true;
          detectedRange = rangeStr;
          if (iv.fixed) detectedFixed = iv.fixed;
          matchReason = `Version ${q} falls strictly within vulnerable range ${rangeStr}`;
          break;
        } else if (iv.fixed && compareVersions(q, iv.fixed) >= 0) {
          detectedRange = rangeStr;
          matchReason = `Version ${q} >= fixed version ${iv.fixed} (Patched / Not Affected)`;
        }
      }
      if (isVulnerable) break;
    }
    if (isVulnerable) break;
  }

  if (!normalizedQueryVer) {
    return {
      id: displayId,
      summary,
      published,
      cvss,
      affectedRange: allRangeStrings.join(' || ') || 'UNKNOWN',
      fixedVersion: allFixedVersions.join(', ') || detectedFixed || 'UNKNOWN',
      advisoryUrl,
      isVulnerable: true,
      matchReason: 'Installed version not specified — advisory listed as active/unverified (specify version to filter patched advisories)',
    };
  }

  if (!isVulnerable && allRangeStrings.length > 0 && detectedRange === 'UNKNOWN') {
    detectedRange = allRangeStrings.join(' || ');
  }

  return {
    id: displayId,
    summary,
    published,
    cvss,
    affectedRange: detectedRange,
    fixedVersion: detectedFixed || (allFixedVersions.length > 0 ? allFixedVersions.join(', ') : 'UNKNOWN'),
    advisoryUrl,
    isVulnerable,
    matchReason,
  };
}

export interface AuthoritativeOsvTelemetryPayload {
  query: string;
  packageName: string;
  version: string;
  parsedVersionLabel: string;
  activeCount: number;
  patchedCount: number;
  status: string;
  osvVerified?: boolean;
  osvError?: string;
  osvMatches: OsvVulnerabilityRecord[];
  patchedMatches: OsvVulnerabilityRecord[];
}

export function buildAuthoritativeOsvTelemetrySummary(data: AuthoritativeOsvTelemetryPayload): {
  title: string;
  subtitle: string;
  statusLine: string;
} {
  const statusLine =
    data.osvVerified === false || data.osvError
      ? `Status: OSV.DEV LOOKUP ERROR / UNVERIFIED (${data.osvError || data.status || 'Upstream query failed'})`
      : data.activeCount === 0
        ? 'Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)'
        : data.version === 'unspecified'
          ? `Status: ${data.activeCount} ADVISORY(IES) FOUND — VERSION NOT SPECIFIED (UNFILTERED)`
          : `Status: ${data.activeCount} ACTIVE UNPATCHED ADVISORY(IES) DETECTED`;

  return {
    title: `Authoritative OSV.dev CVE Telemetry · ${data.query}`,
    subtitle: `${data.packageName} · ${data.parsedVersionLabel} | Active Unpatched: ${data.activeCount} · Filtered Already-Patched: ${data.patchedCount}`,
    statusLine,
  };
}
