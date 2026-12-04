import { evaluatePhishGuardTarget } from './dnsAndAttribution.ts';

export type KaliSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export interface KaliFinding {
  title: string;
  severity: KaliSeverity;
  cwe?: string;
  status: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT VERIFIED';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  source: string;
  evidence: string;
  remediation: string;
}

export const KALI_MODE_BADGE = '[MODE: KALI-DETERMINISTIC · 0 AI QUOTA]';
export const KALI_ENGINE_BADGE = '[KALI-DETERMINISTIC ENGINE · 0 AI QUOTA]';

function formatKaliFindingsMarkdown(params: {
  headerTitle: string;
  target: string;
  summaryLine: string;
  findings: KaliFinding[];
  nextCommands: string[];
  extraSections?: string[];
  failoverReason?: string;
  emptyMessage?: string;
}): string {
  const counts: Record<KaliSeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };
  for (const f of params.findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  const failoverBanner = params.failoverReason
    ? `> **Auto-Failover Notice:** Upstream AI nodes unavailable (${params.failoverReason}). Generated instantaneously by **${KALI_ENGINE_BADGE}**.\n\n`
    : `> **Deterministic Mode:** **${KALI_MODE_BADGE}** — zero external AI tokens consumed.\n\n`;

  const findingsMd =
    params.findings.length === 0
      ? params.emptyMessage ||
        '- **[INFORMATIONAL]** No security vulnerabilities or anomalies flagged from observed evidence. (`Confidence: HIGH` · `Status: INFORMATIONAL`)\n'
      : params.findings
          .map(
            (f, idx) =>
              `### ${idx + 1}. [${f.severity}] ${f.title}\n` +
              (f.cwe ? `- **CWE Mapping:** \`${f.cwe}\`\n` : `- **CWE Mapping:** \`N/A (Valid Posture / No Weakness)\`\n`) +
              `- **Evidence:** \`${f.evidence}\`\n` +
              `- **Source:** \`${f.source}\`\n` +
              `- **Confidence:** \`${f.confidence}\` · **Status:** \`${f.status}\`\n` +
              `- **Remediation:** ${f.remediation}`,
          )
          .join('\n\n');

  const commandsMd =
    params.nextCommands.length > 0
      ? params.nextCommands.map((c) => `- \`${c}\``).join('\n')
      : '- `help`';

  const extras = params.extraSections && params.extraSections.length > 0
    ? `\n\n${params.extraSections.join('\n\n')}`
    : '';

  return (
    `## ${params.headerTitle}\n` +
    `**Target:** \`${params.target}\` · **Engine:** \`${KALI_ENGINE_BADGE}\`\n\n` +
    failoverBanner +
    `### Posture Summary\n` +
    `${params.summaryLine}\n\n` +
    `- **Severity Breakdown:** CRITICAL=${counts.CRITICAL} · HIGH=${counts.HIGH} · MEDIUM=${counts.MEDIUM} · LOW=${counts.LOW} · INFORMATIONAL=${counts.INFORMATIONAL}\n\n` +
    `### Observed Evidence, Deterministic Severity & CWE Mapping\n` +
    `${findingsMd}` +
    `${extras}\n\n` +
    `### Recommended Next Manual Commands\n` +
    `${commandsMd}`
  );
}

export function buildKaliAutoReconReport(
  reportObj: Record<string, any>,
  failoverReason?: string,
): string {
  const domain = String(reportObj.domain || 'unknown-target');
  const ts = String(reportObj.timestampUtc || new Date().toISOString());
  const modSummary = reportObj.moduleTelemetrySummary as
    | {
        summaryLine?: string;
        verifiedModules?: string[];
        missingModules?: Array<
          | string
          | {
              key?: string;
              name: string;
              status: string;
              failureReason: string;
              retriesAttempted?: number;
            }
        >;
      }
    | undefined;
  const structured = Array.isArray(reportObj.structuredFindings)
    ? (reportObj.structuredFindings as Array<Record<string, any>>)
    : [];
  const ipAttr = reportObj.ipAttribution as
    | { hasEdgeAttribution?: boolean; originAttributionNote?: string; ips?: Array<{ formatted?: string }> }
    | undefined;
  const dnssec = reportObj.dnssec as { status?: string; adFlag?: boolean; advisoryNote?: string } | undefined;
  const headers = reportObj.headers as { verificationStatus?: string; score?: number; maxScore?: number; missing?: string[] } | undefined;
  const ssl = reportObj.sslCheck as {
    verificationStatus?: string;
    reason?: string;
    tlsProtocol?: string;
    sanStatus?: string;
    chainStatus?: string;
    expirationDisplay?: string;
  } | undefined;
  const portScan = reportObj.portScan as {
    verificationStatus?: string;
    ports?: Array<{ port: number; state: string; httpStatus?: number; evidence?: string }>;
  } | undefined;
  const subs = reportObj.subdomains as {
    verificationStatus?: string;
    ctLogEntriesFound?: number;
    ctEntriesFound?: number;
    ctEntries?: number;
    dnsResolvedActiveHosts?: number;
    verifiedActiveHosts?: number;
    activeHosts?: number;
  } | undefined;
  const whois = reportObj.whois as {
    verificationStatus?: string;
    registrar?: string | null;
    created?: string | null;
    expires?: string | null;
    rdapDomain?: string;
    failureReason?: string;
  } | undefined;

  const findings: KaliFinding[] = [];

  for (const item of structured) {
    const rawSev = String(item.severity || 'INFORMATIONAL').toUpperCase();
    const rawStatus = String(item.status || 'INFORMATIONAL').toUpperCase();
    const rawEvidence = String(item.raw_evidence || item.evidence || 'Observed in telemetry');
    const srcMod = String(item.source_module || 'auto-recon');
    const isEdge403 =
      /8080|8443/.test(rawEvidence) && /403|401/.test(rawEvidence) && Boolean(ipAttr?.hasEdgeAttribution);
    const isDnssecUnsigned = srcMod === 'dig' && /UNSIGNED/i.test(rawEvidence);
    const isHeaderMissing = srcMod === 'header-check';
    const isFiltered = /FILTERED/i.test(rawEvidence) || /FILTERED/i.test(String(item.finding || ''));

    const lockedSeverity: KaliSeverity =
      isEdge403 || isDnssecUnsigned || isHeaderMissing || isFiltered
        ? 'INFORMATIONAL'
        : rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MEDIUM' || rawSev === 'LOW'
          ? (rawSev as KaliSeverity)
          : 'INFORMATIONAL';

    const cwe = isHeaderMissing
      ? 'CWE-693 (Protection Mechanism Failure)'
      : isDnssecUnsigned
        ? 'CWE-345 (Insufficient Verification of Data Authenticity - Hardening)'
        : isEdge403
          ? 'CWE-200 (Edge WAF/Proxy HTTP 403 Behavior)'
          : srcMod === 'ssl-check'
            ? 'CWE-295 (Improper Certificate Validation)'
            : 'CWE-200 (Attack Surface Reconnaissance Telemetry)';

    findings.push({
      title: String(item.finding || 'Observed Recon Telemetry'),
      severity: lockedSeverity,
      cwe,
      status:
        lockedSeverity === 'INFORMATIONAL'
          ? rawStatus === 'NOT VERIFIED'
            ? 'NOT VERIFIED'
            : 'INFORMATIONAL'
          : (rawStatus as KaliFinding['status']),
      confidence: (String(item.confidence || 'HIGH').toUpperCase() as KaliFinding['confidence']),
      source: `${srcMod}@${ts}`,
      evidence: rawEvidence,
      remediation: String(
        item.recommendation ||
          'Verify posture manually against intended architecture and apply defense-in-depth hardening.',
      ),
    });
  }

  if (headers?.verificationStatus === 'VERIFIED' && (headers.score ?? 100) < 100 && !findings.some((f) => f.source.startsWith('header-check'))) {
    findings.push({
      title: `HTTP Security Header Hardening Score: ${headers.score}/${headers.maxScore ?? 100}`,
      severity: 'INFORMATIONAL',
      cwe: 'CWE-693 (Protection Mechanism Failure)',
      status: 'INFORMATIONAL',
      confidence: 'HIGH',
      source: `header-check@${ts}`,
      evidence: `score=${headers.score}/${headers.maxScore ?? 100}; missing=${(headers.missing || []).join(', ') || 'none'}`,
      remediation: 'Add missing defense-in-depth HTTP headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) at edge or origin.',
    });
  }

  const confirmedMediumPlus = findings.filter(
    (f) => f.status === 'CONFIRMED' && (f.severity === 'MEDIUM' || f.severity === 'HIGH' || f.severity === 'CRITICAL'),
  );

  const summaryLine =
    confirmedMediumPlus.length === 0
      ? 'No confirmed vulnerabilities; overall risk assessment requires further testing.'
      : `Detected ${confirmedMediumPlus.length} confirmed medium/high/critical finding(s) across verified telemetry.`;

  const missingModulesFormatted =
    (modSummary?.missingModules || [])
      .map((m) =>
        typeof m === 'string'
          ? m
          : `${m.name}: ${m.status} (${m.failureReason}${m.retriesAttempted && m.retriesAttempted > 0 ? `; Retried: ${m.retriesAttempted}` : ''})`,
      )
      .join('; ') || 'None';

  const isHttpOnlyTls = Boolean(ssl?.verificationStatus?.startsWith('NOT APPLICABLE'));
  const tlsDisplay =
    ssl?.verificationStatus === 'VERIFIED'
      ? `${ssl.tlsProtocol} · SAN=${ssl.sanStatus} · Chain=${ssl.chainStatus} · ${ssl.expirationDisplay}`
      : isHttpOnlyTls
        ? `NOT APPLICABLE / NO HTTPS (${ssl?.reason || 'Port 443 CLOSED — target serves HTTP only'})`
        : ssl?.verificationStatus || 'Not Verified';

  const rdapDisplay =
    whois?.verificationStatus === 'VERIFIED'
      ? `Registrar=${whois.registrar || 'Observed'}${
          whois.rdapDomain && whois.rdapDomain !== domain ? ` · Root=${whois.rdapDomain}` : ''
        }${whois.created ? ` · Created=${whois.created}` : ''}${whois.expires ? ` · Expires=${whois.expires}` : ''}`
      : `${whois?.verificationStatus || 'NOT VERIFIED'} (${whois?.failureReason || 'Unavailable'})`;

  const ctEntriesCount = subs?.ctLogEntriesFound ?? subs?.ctEntriesFound ?? subs?.ctEntries ?? 0;
  const activeHostsCount = subs?.dnsResolvedActiveHosts ?? subs?.verifiedActiveHosts ?? subs?.activeHosts ?? 0;

  const extraSections: string[] = [
    `### 6-Module Telemetry Accounting\n` +
      `- **Accounting:** ${modSummary?.summaryLine || 'Cross-module telemetry collected'}\n` +
      `- **Verified Modules:** ${(modSummary?.verifiedModules || []).join(', ') || 'None'}\n` +
      `- **Missing / Unverified Modules:** ${missingModulesFormatted}\n` +
      `- **Edge vs. Origin Attribution:** ${ipAttr?.originAttributionNote || (ipAttr?.hasEdgeAttribution ? 'Origin IP not discovered from observed telemetry; edge/WAF filtering observed.' : 'Direct or unattributed host telemetry')}\n` +
      `- **DNSSEC Status:** ${dnssec?.status || 'Not Verified'}${dnssec?.advisoryNote ? ` (${dnssec.advisoryNote})` : ''}\n` +
      `- **TLS Posture:** ${tlsDisplay}\n` +
      `- **RDAP/WHOIS:** ${rdapDisplay}\n` +
      `- **Subdomains:** CT Entries=${ctEntriesCount} vs. DNS-Resolved Active=${activeHostsCount}\n` +
      `- **Port Scan:** ${(portScan?.ports || []).map((p) => `${p.port}:${p.state}${p.httpStatus ? `(HTTP ${p.httpStatus})` : ''}`).join(', ') || 'Not observed'}`,
  ];

  const webScheme = isHttpOnlyTls ? 'http' : 'https';

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Attack-Surface Report · ${domain}`,
    target: domain,
    summaryLine,
    findings,
    extraSections,
    nextCommands: [
      `headers ${webScheme}://${domain}`,
      `dir-recon ${webScheme}://${domain}`,
      `takeover-check ${domain}`,
      `ssl-check ${domain}`,
      `port-scan ${domain}`,
    ],
    failoverReason,
  });
}

export interface StaticSinkMatch {
  lineNumber: number;
  snippet: string;
  title: string;
  severity: KaliSeverity;
  cwe: string;
  remediation: string;
}

export function scanCodeStaticSinks(codeInput: string): StaticSinkMatch[] {
  const lines = codeInput.split(/\r?\n/);
  const rules: Array<{
    regex: RegExp;
    title: string;
    severity: KaliSeverity;
    cwe: string;
    remediation: string;
  }> = [
    {
      regex: /\b(?:eval|exec|new\s+Function)\s*\(/,
      title: 'Dynamic Code Execution Sink (eval / exec / Function)',
      severity: 'HIGH',
      cwe: 'CWE-94 (Improper Control of Generation of Code)',
      remediation: 'Eliminate eval()/exec()/new Function(); use strict JSON.parse(), ast.literal_eval(), or a safe static dispatch map.',
    },
    {
      regex: /\b(?:child_process\.exec|execSync|os\.system|os\.popen|subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|shell_exec|passthru)\b/,
      title: 'OS Command Execution Sink',
      severity: 'CRITICAL',
      cwe: 'CWE-78 (OS Command Injection)',
      remediation: 'Use execFile/spawn or subprocess.run([...], shell=False) with an explicit argument array; strictly allowlist parameters.',
    },
    {
      regex: /(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,120}(?:\$\{|\+\s*[a-zA-Z_$]|%s|\.format\(|f['"][^'"]*\{)/i,
      title: 'Potential SQL Injection via String Interpolation/Concatenation',
      severity: 'HIGH',
      cwe: 'CWE-89 (SQL Injection)',
      remediation: 'Use parameterized prepared statements ($1, ?) or ORM query bindings instead of string concatenation.',
    },
    {
      regex: /dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(/,
      title: 'DOM XSS Sink (Unsanitized HTML Injection)',
      severity: 'HIGH',
      cwe: 'CWE-79 (Cross-site Scripting)',
      remediation: 'Render text via safe framework bindings (textContent / React JSX) or sanitize with DOMPurify.',
    },
    {
      regex: /\b(?:pickle\.loads|yaml\.(?:load|unsafe_load)\s*\(|unserialize\s*\()/,
      title: 'Unsafe Deserialization Sink',
      severity: 'HIGH',
      cwe: 'CWE-502 (Deserialization of Untrusted Data)',
      remediation: 'Use JSON or yaml.safe_load() instead of unsafe object deserialization.',
    },
    {
      regex: /(?:password|secret|api_?key|token|private_?key)\s*[:=]\s*['"`][A-Za-z0-9_+/=-]{8,}['"`]/i,
      title: 'Potential Hardcoded Credential or API Secret',
      severity: 'HIGH',
      cwe: 'CWE-798 (Use of Hard-coded Credentials)',
      remediation: 'Move secrets into environment variables or a secret manager; rotate exposed credentials immediately.',
    },
    {
      regex: /\b(?:fetch|axios(?:\.(?:get|post|request))?|http\.get|https\.get|urllib\.request\.urlopen|requests\.(?:get|post))\s*\(\s*(?:req\.|request\.|ctx\.|params\.|query\.|body\.|url\b|targetUrl)/i,
      title: 'Potential Server-Side Request Forgery (SSRF) Sink',
      severity: 'HIGH',
      cwe: 'CWE-918 (Server-Side Request Forgery)',
      remediation: 'Validate URL scheme/host allowlist, block RFC1918/loopback/link-local/169.254.169.254, and re-check resolved IPs before socket connection.',
    },
    {
      regex: /\b(?:fs\.(?:readFile|readFileSync|createReadStream)|open|sendFile)\s*\([^)]*(?:req\.|params\.|query\.|userInput|filename)/i,
      title: 'Potential Path Traversal / Arbitrary File Read Sink',
      severity: 'HIGH',
      cwe: 'CWE-22 (Path Traversal)',
      remediation: 'Canonicalize path with path.resolve() and assert resolved.startsWith(BASE_DIR + path.sep) using strict basename allowlists.',
    },
    {
      regex: /\b(?:hashlib\.(?:md5|sha1)|md5|sha1)\s*\(|\bcreateHash\(['"](?:md5|sha1)['"]\)/i,
      title: 'Weak Cryptographic Hash Function (MD5/SHA-1)',
      severity: 'MEDIUM',
      cwe: 'CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)',
      remediation: 'Use Argon2id/bcrypt for passwords or SHA-256/SHA-3 for integrity checks.',
    },
    {
      regex: /\bMath\.random\s*\(/,
      title: 'Non-Cryptographic PRNG Usage (Math.random)',
      severity: 'MEDIUM',
      cwe: 'CWE-330 (Use of Insufficiently Random Values)',
      remediation: 'Use crypto.randomBytes() or crypto.getRandomValues() for tokens, nonces, or keys.',
    },
  ];

  const matches: StaticSinkMatch[] = [];
  lines.forEach((line, i) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#')) return;
    const lineNum = i + 1;
    for (const rule of rules) {
      if (rule.regex.test(line)) {
        matches.push({
          lineNumber: lineNum,
          snippet: trimmed.slice(0, 140),
          title: rule.title,
          severity: rule.severity,
          cwe: rule.cwe,
          remediation: rule.remediation,
        });
      }
    }
  });
  return matches;
}

export function buildKaliCodeVulnReport(
  codeInput: string,
  label: string,
  failoverReason?: string,
): string {
  const lines = codeInput.split(/\r?\n/);
  const matches = scanCodeStaticSinks(codeInput);

  const findings: KaliFinding[] = matches.map((m) => ({
    title: `${m.title} (Line ${m.lineNumber})`,
    severity: m.severity,
    cwe: m.cwe,
    status: 'POTENTIAL',
    confidence: 'HIGH',
    source: `kali-sast:${label}:Line ${m.lineNumber}`,
    evidence: `Line ${m.lineNumber}: ${m.snippet}`,
    remediation: m.remediation,
  }));

  const summaryLine =
    findings.length > 0
      ? `Evidence-First Static Audit flagged ${findings.length} concrete dangerous sink(s) across ${lines.length} line(s) with exact line attribution.`
      : `Status: CLEAN / NO SECURITY VULNERABILITIES DETECTED (INFORMATIONAL) — zero dangerous sinks (SQL concat, eval/exec, OS command injection, DOM XSS, hardcoded secrets, weak crypto, SSRF, path traversal) matched across ${lines.length} line(s).`;

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic SAST Audit · ${label}`,
    target: label,
    summaryLine,
    findings,
    emptyMessage:
      '- **Status: CLEAN / NO SECURITY VULNERABILITIES DETECTED (INFORMATIONAL)** (`Confidence: HIGH`)\n- Zero dangerous sinks or insecure patterns present in source; no hypothetical vulnerabilities invented.',
    nextCommands: [
      `secret-scan ${label.includes(' ') ? '<file>' : label}`,
      `pass-audit <sample_password>`,
      `bounty-report ${label.includes(' ') ? '<finding>' : label}`,
    ],
    failoverReason,
  });
}

export function buildKaliSqliReport(data: {
  url: string;
  parametersAudited: number;
  findings: Array<{
    parameter: string;
    vulnerable: boolean;
    dbms?: string;
    matchedSignature?: string;
    probeUsed: string;
    status: number;
  }>;
}): string {
  const mapped: KaliFinding[] = (data.findings || []).map((f) =>
    f.vulnerable
      ? {
          title: `SQL Error Signature Triggered on Parameter "${f.parameter}"`,
          severity: 'HIGH',
          cwe: 'CWE-89 (SQL Injection)',
          status: 'CONFIRMED',
          confidence: 'HIGH',
          source: 'sqli-audit',
          evidence: `param=${f.parameter}; probe=${f.probeUsed}; dbms=${f.dbms || 'Unknown'}; sig=${f.matchedSignature || 'SQL error'}; http=${f.status}`,
          remediation: 'Replace dynamic SQL string building with parameterized prepared statements ($1, ?) and strict input validation.',
        }
      : {
          title: `Parameter "${f.parameter}" Clean Against Error Probes`,
          severity: 'INFORMATIONAL',
          cwe: 'CWE-89 (SQL Injection - No Error Signature)',
          status: 'INFORMATIONAL',
          confidence: 'MEDIUM',
          source: 'sqli-audit',
          evidence: `param=${f.parameter}; probe=${f.probeUsed}; http=${f.status}`,
          remediation: 'Verify blind/time-based SQLi and enforce prepared statements server-side.',
        },
  );

  const vulnsCount = (data.findings || []).filter((f) => f.vulnerable).length;
  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic SQLi Audit · ${data.url}`,
    target: data.url,
    summaryLine:
      vulnsCount > 0
        ? `Confirmed ${vulnsCount} parameter(s) leaking raw DBMS error signatures under non-destructive probes.`
        : `Audited ${data.parametersAudited} query parameter(s); zero database error signatures observed.`,
    findings: mapped,
    nextCommands: [
      `curl-audit ${data.url}`,
      `headers ${data.url}`,
      `dir-recon ${data.url}`,
    ],
  });
}

export function buildKaliDirReconReport(data: {
  url: string;
  edgeAttribution?: { isEdge?: boolean; label?: string; summaryNote?: string };
  results: Array<{
    path: string;
    status: number;
    ok: boolean;
    exposed?: boolean;
    severity?: string;
    classification?: string;
    description: string;
  }>;
}): string {
  const mapped: KaliFinding[] = (data.results || [])
    .filter(
      (r) =>
        (r.exposed || r.ok || r.status === 401 || r.status === 403) &&
        !/SOFT-404|SPA FALLBACK/i.test(r.classification || ''),
    )
    .map((r) => {
      const isSensitivePath = /\.(env|git|sql|bak|htpasswd)|wp-config/i.test(r.path);
      let severity: KaliSeverity = 'INFORMATIONAL';
      let status: KaliFinding['status'] = 'INFORMATIONAL';
      if (r.exposed && isSensitivePath) {
        severity = 'CRITICAL';
        status = 'CONFIRMED';
      } else if (r.exposed) {
        severity =
          r.severity === 'CRITICAL'
            ? 'CRITICAL'
            : r.severity === 'HIGH'
              ? 'HIGH'
              : r.severity === 'LOW'
                ? 'LOW'
                : 'MEDIUM';
        status = 'CONFIRMED';
      }
      return {
        title: `${r.path} [HTTP ${r.status}]`,
        severity,
        cwe: severity === 'CRITICAL' ? 'CWE-538 (Insertion of Sensitive Information into Externally-Accessible File)' : 'CWE-200 (Exposure Assessment)',
        status,
        confidence: 'HIGH',
        source: 'dir-recon',
        evidence: `path=${r.path}; status=${r.status}; class=${r.classification || 'observed'}`,
        remediation:
          severity === 'INFORMATIONAL'
            ? 'Access denied or non-sensitive public metadata; verify intended caching/ACL behavior.'
            : 'Block public web access to sensitive dotfiles/backups immediately, remove secrets from webroot, and rotate exposed credentials.',
      };
    });

  const exposedCount = (data.results || []).filter(
    (r) => r.exposed && !/SOFT-404|SPA FALLBACK/i.test(r.classification || ''),
  ).length;
  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Exposure Recon · ${data.url}`,
    target: data.url,
    summaryLine:
      exposedCount > 0
        ? `Confirmed ${exposedCount} sensitive exposed web path(s) requiring immediate containment.`
        : `Probed ${data.results.length} public path(s) with 0 verified sensitive exposures.`,
    findings: mapped,
    nextCommands: [`headers ${data.url}`, `curl-audit ${data.url}`, `sqli-audit ${data.url}`],
  });
}

export function buildKaliJsReconReport(data: {
  target: string;
  scriptsScanned: number;
  apiEndpoints: string[];
  subdomains: string[];
  secretFindings: Array<{ type: string; severity: string; matchedSnippet: string; lineNumber: number; description: string }>;
}): string {
  const mapped: KaliFinding[] = (data.secretFindings || []).map((m) => ({
    title: `Exposed Hardcoded Credential in JS Bundle: ${m.type}`,
    severity: m.severity.toUpperCase() === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
    cwe: 'CWE-798 (Use of Hard-coded Credentials)',
    status: 'CONFIRMED',
    confidence: 'HIGH',
    source: 'js-recon',
    evidence: `type=${m.type}; snippet=${m.matchedSnippet}; line=${m.lineNumber}`,
    remediation: 'Revoke and rotate exposed API key/token immediately, and move secrets to server-side environment variables.',
  }));

  if (data.apiEndpoints.length > 0 || data.subdomains.length > 0) {
    mapped.push({
      title: `JavaScript Attack Surface Inventory (${data.apiEndpoints.length} endpoints, ${data.subdomains.length} subdomains)`,
      severity: 'INFORMATIONAL',
      cwe: 'CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)',
      status: 'INFORMATIONAL',
      confidence: 'HIGH',
      source: 'js-recon',
      evidence: `endpoints=${data.apiEndpoints.length}; subdomains=${data.subdomains.length}`,
      remediation: 'Audit discovered API routes for proper authentication and authorization controls.',
    });
  }

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic JS & API Endpoint Recon · ${data.target}`,
    target: data.target,
    summaryLine: `Scanned ${data.scriptsScanned} JS bundle(s). Discovered ${data.apiEndpoints.length} API endpoint(s), ${data.subdomains.length} subdomain(s), and ${data.secretFindings.length} hardcoded credential(s).`,
    findings: mapped,
    nextCommands: [`curl-audit ${data.target}`, `dir-recon ${data.target}`, `sqli-audit ${data.target}`],
  });
}

export function buildKaliTakeoverReport(data: {
  domain: string;
  totalSubdomainsChecked: number;
  findings: Array<{ subdomain: string; service: string; risk: string; advisory: string }>;
}): string {
  const mapped: KaliFinding[] = (data.findings || []).map((f) => ({
    title: `Dangling CNAME Candidate: ${f.subdomain} -> ${f.service}`,
    severity: f.risk.toUpperCase() === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
    cwe: 'CWE-350 (Reliance on Reverse DNS Resolution / Dangling CNAME)',
    status: 'POTENTIAL',
    confidence: 'HIGH',
    source: 'takeover-check',
    evidence: `subdomain=${f.subdomain}; service=${f.service}; fingerprint=${f.risk}`,
    remediation: f.advisory || 'Remove stale DNS CNAME record or reclaim the third-party cloud resource.',
  }));

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Takeover Audit · ${data.domain}`,
    target: data.domain,
    summaryLine:
      mapped.length > 0
        ? `Detected ${mapped.length} dangling CNAME takeover fingerprint(s) across ${data.totalSubdomainsChecked} subdomain(s).`
        : `Checked ${data.totalSubdomainsChecked} subdomain(s); no dangling third-party CNAME fingerprints detected.`,
    findings: mapped,
    nextCommands: [`subdomains ${data.domain}`, `dig ${data.domain}`, `auto-recon ${data.domain} --no-ai`],
  });
}

export function buildKaliHeaderReport(data: {
  url: string;
  status: number;
  score: number;
  maxScore?: number;
  missing: string[];
  edgeAttribution?: { isEdge?: boolean; label?: string; summaryNote?: string };
  cookieFlags?: { hasHttpOnly?: boolean; hasSecure?: boolean; hasSameSite?: boolean };
}, failoverReason?: string): string {
  const findings: KaliFinding[] = (data.missing || []).map((h) => ({
    title: `Missing Security Header: ${h}`,
    severity: 'INFORMATIONAL',
    cwe: /frame|xfo/i.test(h) ? 'CWE-1021 (Improper Restriction of Rendered UI Layers)' : 'CWE-693 (Protection Mechanism Failure)',
    status: 'INFORMATIONAL',
    confidence: 'HIGH',
    source: 'header-check',
    evidence: `url=${data.url}; status=${data.status}; missing=${h}`,
    remediation: `Configure ${h} cleanly in Nginx/Reverse-Proxy or Express Helmet middleware.`,
  }));

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Header Hardening · ${data.url}`,
    target: data.url,
    summaryLine: `HTTP ${data.status} · Weighted Header Hardening Score: ${data.score}/${data.maxScore ?? 100}. Missing headers represent defense-in-depth hardening guidance, not confirmed vulnerabilities.`,
    findings,
    nextCommands: [`curl-audit ${data.url}`, `dir-recon ${data.url}`, `ssl-check ${data.url.replace(/^https?:\/\//i, '').split('/')[0]}`],
    failoverReason,
  });
}

export function buildKaliSslReport(data: {
  host: string;
  notApplicable?: boolean;
  reason?: string;
  tlsProtocol?: string;
  authorized?: boolean;
  sanStatus?: string;
  chainStatus?: string;
  daysRemaining?: number;
  expirationDisplay?: string;
  notes?: string[];
}): string {
  if (data.notApplicable) {
    return formatKaliFindingsMarkdown({
      headerTitle: `Kali-Deterministic TLS Posture · ${data.host}`,
      target: data.host,
      summaryLine: data.reason || 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only).',
      findings: [
        {
          title: 'HTTPS / TLS Not Enabled (HTTP-Only Target)',
          severity: 'INFORMATIONAL',
          cwe: 'CWE-319 (Cleartext Transmission Observation)',
          status: 'INFORMATIONAL',
          confidence: 'HIGH',
          source: 'ssl-check',
          evidence: data.reason || 'port=443 CLOSED; port=80 OPEN',
          remediation: 'Port 443 is closed and the target serves HTTP only; enable HTTPS/TLS if encrypted transport is intended.',
        },
      ],
      nextCommands: [`headers http://${data.host}`, `port-scan ${data.host}`],
    });
  }

  const findings: KaliFinding[] = [];
  const isExpiredByDays = typeof data.daysRemaining === 'number' && data.daysRemaining < 0;
  const isExpiredByChain = Boolean(data.chainStatus && /\bEXPIRED\b/i.test(data.chainStatus));

  if (isExpiredByDays || isExpiredByChain) {
    findings.push({
      title: 'Expired TLS Certificate',
      severity: 'HIGH',
      cwe: 'CWE-295 (Improper Certificate Validation — Expired Certificate)',
      status: 'CONFIRMED',
      confidence: 'HIGH',
      source: 'ssl-check',
      evidence: `daysRemaining=${data.daysRemaining ?? 'unknown'}; chainStatus=${data.chainStatus || 'EXPIRED'}; exp=${data.expirationDisplay || 'unknown'}`,
      remediation: 'Renew and deploy a valid certificate immediately via ACME/Let’s Encrypt or managed edge TLS.',
    });
  } else if (typeof data.daysRemaining === 'number' && data.daysRemaining < 30) {
    findings.push({
      title: 'TLS Certificate Expiring Soon (EXPIRING_SOON)',
      severity: 'LOW',
      cwe: 'CWE-295 (Improper Certificate Validation — Certificate Expiring Soon)',
      status: 'CONFIRMED',
      confidence: 'HIGH',
      source: 'ssl-check',
      evidence: `daysRemaining=${data.daysRemaining}; exp=${data.expirationDisplay || 'unknown'}`,
      remediation: 'Renew the certificate before expiration and verify automated ACME/Certbot renewal.',
    });
  }
  if (data.sanStatus && /MISMATCH|MISSING/i.test(data.sanStatus)) {
    findings.push({
      title: 'TLS SAN Hostname Mismatch',
      severity: 'HIGH',
      cwe: 'CWE-297 (Improper Validation of Certificate with Host Mismatch)',
      status: 'CONFIRMED',
      confidence: 'HIGH',
      source: 'ssl-check',
      evidence: `host=${data.host}; sanStatus=${data.sanStatus}`,
      remediation: 'Re-issue certificate covering the exact hostname/wildcard in SubjectAltName (SAN).',
    });
  }
  if (data.chainStatus && /SELF|UNTRUSTED|INVALID/i.test(data.chainStatus)) {
    findings.push({
      title: `Untrusted / Self-Signed TLS Chain (${data.chainStatus})`,
      severity: 'MEDIUM',
      cwe: 'CWE-295 (Improper Certificate Validation)',
      status: 'CONFIRMED',
      confidence: 'HIGH',
      source: 'ssl-check',
      evidence: `chainStatus=${data.chainStatus}`,
      remediation: 'Install full intermediate CA chain from a publicly trusted Certificate Authority.',
    });
  }
  if (data.tlsProtocol && /\bTLSv1(?:\.[01])?(?![.\d])/i.test(data.tlsProtocol)) {
    findings.push({
      title: `Deprecated TLS Protocol Negotiated (${data.tlsProtocol})`,
      severity: 'MEDIUM',
      cwe: 'CWE-326 (Inadequate Encryption Strength)',
      status: 'CONFIRMED',
      confidence: 'HIGH',
      source: 'ssl-check',
      evidence: `host=${data.host}; protocol=${data.tlsProtocol}`,
      remediation: 'Disable TLSv1.0 and TLSv1.1 immediately; enforce TLSv1.2 and TLSv1.3 only.',
    });
  }
  if (findings.length === 0) {
    findings.push({
      title: `Valid TLS Posture (${data.tlsProtocol || 'TLS'})`,
      severity: 'INFORMATIONAL',
      cwe: undefined,
      status: 'INFORMATIONAL',
      confidence: 'HIGH',
      source: 'ssl-check',
      evidence: `protocol=${data.tlsProtocol || 'TLS'}; san=${data.sanStatus || 'MATCH'}; chain=${data.chainStatus || 'VALID'}`,
      remediation: 'Maintain TLS 1.2/1.3 only, enforce HSTS, and automate certificate renewal.',
    });
  }

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic TLS Posture · ${data.host}`,
    target: data.host,
    summaryLine: `Direct X.509 inspection completed (${data.tlsProtocol || 'TLS'}, SAN=${data.sanStatus || 'N/A'}, Chain=${data.chainStatus || 'N/A'}).`,
    findings,
    nextCommands: [`headers https://${data.host}`, `port-scan ${data.host}`],
  });
}

export function buildKaliPortScanReport(data: {
  originalHost: string;
  summary: {
    openCount: number;
    closedCount: number;
    filteredCount: number;
    cdnEdgeProvider?: string | null;
    edgeAttribution?: string;
  };
  results: Array<{
    port: number;
    state: string;
    verifiedService?: string;
    httpStatus?: number;
    evidence: string;
  }>;
}): string {
  const findings: KaliFinding[] = (data.results || [])
    .filter((r) => r.state === 'OPEN' || r.state === 'FILTERED')
    .map((r) => {
      const isEdgeHttp403 =
        (r.port === 8080 || r.port === 8443) && (r.httpStatus === 403 || r.httpStatus === 401);
      const isRiskyPlaintext =
        r.state === 'OPEN' && (r.port === 21 || r.port === 23) && !data.summary.cdnEdgeProvider;
      return {
        title: `Port ${r.port} [${r.state}]${r.verifiedService ? ` (${r.verifiedService})` : ''}`,
        severity: isRiskyPlaintext ? 'MEDIUM' : 'INFORMATIONAL',
        cwe: isRiskyPlaintext ? 'CWE-319 (Cleartext Transmission of Sensitive Information)' : 'CWE-200 (Service Surface)',
        status: isRiskyPlaintext ? 'POTENTIAL' : 'INFORMATIONAL',
        confidence: 'HIGH',
        source: 'port-scan',
        evidence: `port=${r.port}; state=${r.state}${r.httpStatus ? `; http=${r.httpStatus}` : ''}; ${r.evidence}`,
        remediation: isEdgeHttp403
          ? 'Edge proxy HTTP 403/401 on alternate web port — expected CDN/WAF behavior (Informational).'
          : r.state === 'FILTERED'
            ? 'Silent drop / firewall timeout observed; confirm firewall ACLs manually.'
            : isRiskyPlaintext
              ? 'Disable plaintext FTP/Telnet and migrate to SSH/SFTP with key authentication.'
              : 'Ensure exposed service is strictly required and hardened with minimal attack surface.',
      };
    });

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Port Posture · ${data.originalHost}`,
    target: data.originalHost,
    summaryLine: `Open=${data.summary.openCount}, Closed=${data.summary.closedCount}, Filtered=${data.summary.filteredCount}${data.summary.edgeAttribution ? ` (${data.summary.edgeAttribution})` : ''}.`,
    findings,
    nextCommands: [`headers https://${data.originalHost}`, `ssl-check ${data.originalHost}`, `dir-recon https://${data.originalHost}`],
  });
}

export function buildKaliPhishReport(
  input: string,
  localFlags: string[],
  failoverReason?: string,
  rdapSummary?: string,
): string {
  const targetEval = evaluatePhishGuardTarget(input);
  if (targetEval.inputStatus === 'INVALID_INPUT') {
    return (
      `## Kali-Deterministic Phish-Guard Analysis\n` +
      `**Target:** \`${input.slice(0, 80)}\` · **Engine:** \`${KALI_ENGINE_BADGE}\`\n\n` +
      `- **Status:** \`INVALID INPUT\`\n` +
      `- **Risk Tier:** \`N/A (NOT SCANNED)\`\n` +
      `- **Reason:** ${targetEval.reason || 'Malformed URL or missing valid public domain/TLD.'}\n\n` +
      `### Recommended Next Manual Commands\n` +
      `- \`phish-guard https://example.com\`\n` +
      `- \`whois <domain>\``
    );
  }

  const findings: KaliFinding[] =
    localFlags.length > 0
      ? localFlags.map((flag) => ({
          title: flag,
          severity: /IPv4 literal|userinfo|Punycode/i.test(flag) ? 'HIGH' : 'MEDIUM',
          cwe: 'CWE-451 (UI Misrepresentation of Critical Information)',
          status: 'POTENTIAL',
          confidence: 'HIGH',
          source: 'phish-guard-rules',
          evidence: input.slice(0, 140),
          remediation: 'Do NOT click or submit credentials; verify sender out-of-band and check domain WHOIS/RDAP age.',
        }))
      : [
          {
            title: 'No High-Risk Heuristic Phishing Signatures Matched (Not Guaranteed Safe)',
            severity: 'INFORMATIONAL',
            cwe: 'CWE-451 (Heuristic Check Clean)',
            status: 'INFORMATIONAL',
            confidence: 'MEDIUM',
            source: 'phish-guard-rules',
            evidence: `${input.slice(0, 120)}${rdapSummary ? ` | RDAP: ${rdapSummary}` : ''}`,
            remediation:
              'Zero syntax flags or an HTTP 200 status does NOT verify a site is safe. Always verify exact domain ownership, TLS certificate org, and SPF/DMARC alignment out-of-band.',
          },
        ];

  return formatKaliFindingsMarkdown({
    headerTitle: 'Kali-Deterministic Phish-Guard Analysis',
    target: input.slice(0, 80),
    summaryLine:
      localFlags.length > 0
        ? `Flagged ${localFlags.length} social-engineering / deceptive URL indicator(s).${rdapSummary ? ` ${rdapSummary}` : ''}`
        : `Zero deceptive Punycode/IP/shortener/urgency patterns matched locally (not a guarantee of safety).${rdapSummary ? ` ${rdapSummary}` : ''}`,
    findings,
    nextCommands: ['whois <domain>', 'dig <domain>', 'headers <url>'],
    failoverReason,
  });
}

export function buildKaliSecretScanReport(
  matches: Array<{ type: string; severity: string; lineNumber: number; description: string; matchedSnippet: string }>,
  label: string,
): string {
  const mapped: KaliFinding[] = matches.map((m) => ({
    title: `${m.type} Detected (Line ${m.lineNumber})`,
    severity: m.severity === 'CRITICAL' ? 'CRITICAL' : m.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
    cwe: 'CWE-798 (Use of Hard-coded Credentials)',
    status: 'CONFIRMED',
    confidence: 'HIGH',
    source: `secret-scan:${label}:L${m.lineNumber}`,
    evidence: `${m.description} (${m.matchedSnippet})`,
    remediation: 'Revoke/rotate credential immediately, purge from Git history, and load via server-side environment secrets.',
  }));

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Secret & Credential Scan · ${label}`,
    target: label,
    summaryLine:
      mapped.length > 0
        ? `Confirmed ${mapped.length} leaked key/credential pattern(s) in ${label}.`
        : `Zero hardcoded secret signatures matched in ${label}.`,
    findings: mapped,
    nextCommands: [`code-vuln ${label} --no-ai`, 'pass-audit <password>'],
  });
}

const KALI_CHEAT_SHEETS: Array<{
  id: string;
  keywords: RegExp;
  title: string;
  body: string;
}> = [
  {
    id: 'sqli',
    keywords: /\b(?:sqli|sql\s*injection|union\s+select|cwe-89)\b/i,
    title: 'SQL Injection (SQLi · CWE-89) — Defensive & Authorized QA Guide',
    body:
      `- **Root Cause:** Unsanitized user input concatenated directly into SQL queries.\n` +
      `- **Benign QA Detection Indicators:** Compare baseline response vs syntax-boundary probes (\`'\`, \`"\`) in authorized labs (` + '`sqli-audit <url>`' + `) checking for raw DBMS errors (MySQL, PostgreSQL, MSSQL, Oracle, SQLite).\n` +
      `- **Primary Defense:** Always use parameterized prepared statements (` + '`SELECT * FROM users WHERE id = $1`' + `) or ORM bindings; enforce least-privilege DB roles.\n` +
      `- **SuJu Term Workflow:** ` + '`sqli-audit <url_with_params>`' + ` → ` + '`code-vuln <file> --no-ai`' + ` → ` + '`bounty-report <finding> --no-ai`',
  },
  {
    id: 'xss',
    keywords: /\b(?:xss|cross[- ]site\s+script|dom\s+xss|cwe-79)\b/i,
    title: 'Cross-Site Scripting (XSS · CWE-79) — Anatomy & Mitigation',
    body:
      `- **Contexts:** Reflected, Stored, and DOM-based (\`innerHTML\`, \`dangerouslySetInnerHTML\`, \`document.write\`).\n` +
      `- **Benign Canary Check:** Trace non-executable canary tokens (e.g., \`SUJU_CANARY_99\`) to inspect whether angle brackets/quotes are HTML-escaped on output.\n` +
      `- **Primary Defense:** Use safe framework text bindings, context-aware output encoding, \`DOMPurify\`, \`HttpOnly\` cookies, and strict \`Content-Security-Policy\` (\`script-src 'self'\`).\n` +
      `- **SuJu Term Workflow:** ` + '`code-vuln <file> --no-ai`' + ` → ` + '`headers <url> --no-ai`',
  },
  {
    id: 'csrf',
    keywords: /\b(?:csrf|cross[- ]site\s+request\s+forgery|samesite|cwe-352)\b/i,
    title: 'Cross-Site Request Forgery (CSRF · CWE-352)',
    body:
      `- **Root Cause:** State-changing endpoints relying solely on ambient session cookies without anti-CSRF verification.\n` +
      `- **Primary Defense:** Synchronizer CSRF tokens per session/request, \`SameSite=Lax\` or \`SameSite=Strict\` session cookies, and \`Origin\`/\`Referer\` validation on POST/PUT/DELETE.\n` +
      `- **SuJu Term Workflow:** ` + '`headers <url> --no-ai`' + ` → ` + '`curl-audit <url>`',
  },
  {
    id: 'ssrf',
    keywords: /\b(?:ssrf|server[- ]side\s+request|169\.254\.169\.254|dns\s*rebinding|cwe-918)\b/i,
    title: 'Server-Side Request Forgery (SSRF · CWE-918)',
    body:
      `- **Risk:** Server fetches attacker-supplied URLs targeting internal services (\`127.0.0.1\`, RFC1918, \`::1\`, cloud metadata \`169.254.169.254\`).\n` +
      `- **Primary Defense (Active in SuJu Term):** Block all private/loopback/link-local IPv4 & IPv6 ranges, pin resolved IPs before socket connection (DNS rebinding protection), and re-validate every HTTP redirect target.\n` +
      `- **SuJu Term Workflow:** ` + '`curl-audit <url>`' + ` → ` + '`port-scan <host>`',
  },
  {
    id: 'lfi',
    keywords: /\b(?:lfi|rfi|path\s*traversal|directory\s*traversal|etc\/passwd|cwe-22)\b/i,
    title: 'Local File Inclusion / Path Traversal (LFI · CWE-22)',
    body:
      `- **Root Cause:** Unnormalized file paths (\`../\`) passed to filesystem reads or template loaders.\n` +
      `- **Primary Defense:** Resolve canonical \`path.resolve()\` and verify \`resolved.startsWith(SAFE_ROOT + path.sep)\`, map IDs via strict allowlists, and disable \`allow_url_include\`.\n` +
      `- **SuJu Term Workflow:** ` + '`dir-recon <url>`' + ` → ` + '`code-vuln <file> --no-ai`',
  },
  {
    id: 'rce',
    keywords: /\b(?:rce|remote\s*code|command\s*injection|os\s*command|cwe-78|cwe-94)\b/i,
    title: 'Command Injection & RCE (CWE-78 / CWE-94)',
    body:
      `- **Dangerous Sinks:** \`eval()\`, \`exec()\`, \`os.system()\`, \`subprocess.run(..., shell=True)\`, \`unserialize()\`, \`pickle.loads()\`, \`yaml.load()\`, SSTI.\n` +
      `- **Primary Defense:** Replace shell invocation with parameterized APIs (\`spawn(..., { shell: false })\`), avoid arbitrary deserialization, and enforce strict input allowlists.\n` +
      `- **SuJu Term Workflow:** ` + '`code-vuln <file> --no-ai`' + ` → ` + '`log-hunter <log> --no-ai`',
  },
  {
    id: 'jwt',
    keywords: /\b(?:jwt|json\s*web\s*token|alg\s*none|bearer)\b/i,
    title: 'JWT Security Checklist (CWE-347 / CWE-287)',
    body:
      `- **Audit Checks:** Inspect \`alg\` (reject \`none\` & asymmetric/HMAC confusion), validate \`exp\`/\`nbf\`/\`iss\`/\`aud\`, check sensitive PII in payload, and test weak signing secrets offline.\n` +
      `- **SuJu Term Workflow:** ` + '`jwt-decode <token>`' + ` → ` + '`hash-id <token>`',
  },
  {
    id: 'revshell',
    keywords: /\b(?:reverse\s*shell|bind\s*shell|netcat|nc\s+-e|pty|bash\s+-i|egress)\b/i,
    title: 'Reverse Shell Mechanics, Detection & Egress Defense (Blue-Team Reference)',
    body:
      `- **Concept:** An outbound interactive socket from a compromised host back to a listener bypasses inbound firewalls when egress filtering is missing.\n` +
      `- **Detection & IOCs:** Monitor unexpected \`/bin/sh\` or \`python -c\` child processes spawned by web servers (\`www-data\`, \`node\`, \`java\`), suspicious outbound TCP sessions on non-standard ports, and encoded socket commands in logs.\n` +
      `- **Defense:** Enforce strict outbound egress firewall policies, AppArmor/SELinux profiles, read-only container filesystems, and audit suspicious artifacts with ` + '`log-hunter`' + ` & ` + '`strings`' + `.`,
  },
  {
    id: 'workflows',
    keywords: /\b(?:workflow|recon|bug\s*bounty|kali|commands?|suju|cheat\s*sheet|help)\b/i,
    title: 'SuJu Term Kali-Style Offline Pentest Workflows (0 AI Quota)',
    body:
      `- **1. Full Attack-Surface Recon:** ` + '`auto-recon <domain> --no-ai`' + ` (6 verified modules + VFS Markdown report)\n` +
      `- **2. Web & API Audit:** ` + '`headers <url> --no-ai`' + ` → ` + '`dir-recon <url>`' + ` → ` + '`sqli-audit <url>`' + ` → ` + '`curl-audit <url>`' + `\n` +
      `- **3. DNS & Infra:** ` + '`dig <domain>`' + ` → ` + '`whois <domain>`' + ` → ` + '`subdomains <domain>`' + ` → ` + '`takeover-check <domain>`' + ` → ` + '`ssl-check <domain>`' + ` → ` + '`port-scan <host>`' + `\n` +
      `- **4. SAST & Forensics:** ` + '`secret-scan <file>`' + ` → ` + '`code-vuln <file> --no-ai`' + ` → ` + '`jwt-decode <tok>`' + ` → ` + '`hash-crack <hash>`' + ` → ` + '`exiftool`' + ` / ` + '`strings`' + `\n` +
      `- **Toggle Deterministic Mode:** ` + '`kali-mode on`' + ` / ` + '`kali-mode off`' + ` / ` + '`kali-mode status`',
  },
];

export function buildKaliCheatSheetResponse(
  query: string,
  failoverReason?: string,
): string {
  const q = query.trim();
  if (/who\s+(?:built|created|made)|किसने\s+बनाया|creator|developer|sumit\s+kumar/i.test(q)) {
    return (
      `I am Cyber-Mentor in **SuJu Term** — an open-source, browser-based cybersecurity, OSINT, and multi-language coding workstation developed by **Sumit Kumar** under **SuJu Company** (https://github.com).\n\n` +
      `*(Served offline by ${KALI_ENGINE_BADGE})*`
    );
  }

  const matched = KALI_CHEAT_SHEETS.filter((sheet) => sheet.keywords.test(q));
  const banner = failoverReason
    ? `> **Auto-Failover Active:** All 5 AI nodes unavailable (${failoverReason}). Serving local **[KALI-DETERMINISTIC ENGINE · 0 AI QUOTA]** Cybersecurity Reference.\n\n`
    : `> **Offline Reference Mode:** **${KALI_MODE_BADGE}**\n\n`;

  if (matched.length > 0) {
    return (
      banner +
      matched.map((m) => `### ${m.title}\n${m.body}`).join('\n\n')
    );
  }

  return (
    banner +
    `### Local Cybersecurity Cheat-Sheet & Payload Reference (\`${q.slice(0, 60)}\`)\n` +
    `Available offline reference topics (run e.g. \`ai sqli --no-ai\`, \`ai xss --no-ai\`, \`ai ssrf --no-ai\`, \`ai jwt --no-ai\`):\n\n` +
    KALI_CHEAT_SHEETS.map((s) => `- **${s.title}**`).join('\n') +
    `\n\n### Quick Offline Pentest Commands\n` +
    `- \`auto-recon <domain> --no-ai\`\n` +
    `- \`sqli-audit <url>\` · \`dir-recon <url>\` · \`takeover-check <domain>\`\n` +
    `- \`code-vuln <file> --no-ai\` · \`secret-scan <file>\` · \`pass-audit <pw> --no-ai\``
  );
}

export function buildKaliPassAuditFallback(
  audit: {
    maskedSummary: string;
    length: number;
    entropyBits: number;
    strengthLabel: string;
    severity?: 'HIGH' | 'MEDIUM' | 'INFORMATIONAL';
    offlineCrackTime: string;
    onlineCrackTime: string;
    crackTimeAssumption?: string;
    findings: string[];
  },
  failoverReason?: string,
): string {
  // Unified single source of truth: WEAK -> HIGH, MODERATE -> MEDIUM, STRONG -> INFORMATIONAL
  const normalizedTier = audit.strengthLabel === 'CRITICAL' ? 'WEAK' : audit.strengthLabel;
  const sev: KaliSeverity =
    audit.severity ||
    (normalizedTier === 'WEAK' ? 'HIGH' : normalizedTier === 'MODERATE' ? 'MEDIUM' : 'INFORMATIONAL');

  const assumptionText =
    audit.crackTimeAssumption ||
    'Estimated against fast unsalted MD5/SHA1 on an offline 8x RTX 4090 GPU rig (~100B guesses/sec); Argon2id/bcrypt slows attacks by orders of magnitude.';

  const findingList: KaliFinding[] = [
    {
      title: `Password Entropy Assessment: ${normalizedTier} (${audit.entropyBits} bits)`,
      severity: sev,
      cwe: sev === 'INFORMATIONAL' ? undefined : 'CWE-521 (Weak Password Requirements)',
      status: sev === 'INFORMATIONAL' ? 'INFORMATIONAL' : 'CONFIRMED',
      confidence: 'HIGH',
      source: 'pass-audit-local',
      evidence: `${audit.maskedSummary}; length=${audit.length}; entropy=${audit.entropyBits} bits; offlineGpu=${audit.offlineCrackTime}; assumption="${assumptionText}"; issues=${audit.findings.join('; ') || 'none'}`,
      remediation:
        'Use 4+ random Diceware words (16+ chars), enforce unique credentials via a password manager, hash server-side with Argon2id/bcrypt, and enable FIDO2/WebAuthn passkeys. No password is ever unbreakable.',
    },
  ];

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Auth Hardening · [${normalizedTier} / ${sev}]`,
    target: audit.maskedSummary,
    summaryLine: `Strength=${normalizedTier} (${sev}) · Shannon entropy=${audit.entropyBits} bits · Offline GPU estimate=${audit.offlineCrackTime} · Online rate-limited=${audit.onlineCrackTime}. ${assumptionText}`,
    findings: findingList,
    nextCommands: ['hash-gen <text>', 'jwt-decode <token>', 'ai jwt --no-ai'],
    failoverReason,
  });
}

function classifyLogIpFallback(ip: string): { isSyntheticTestNet: boolean; isPrivate: boolean; tag: string } {
  if (/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(ip)) {
    return { isSyntheticTestNet: true, isPrivate: false, tag: '[SYNTHETIC / DOCUMENTATION TEST-NET IP]' };
  }
  if (/^(?:10\.|192\.168\.|127\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(ip)) {
    return { isSyntheticTestNet: false, isPrivate: true, tag: '[INTERNAL / RFC1918 PRIVATE IP]' };
  }
  return { isSyntheticTestNet: false, isPrivate: false, tag: '[PUBLIC SOURCE IP]' };
}

export function buildKaliLogHunterFallback(
  summary: {
    lineCount: number;
    sshAuthFailures?: number;
    http4xxErrors?: number;
    http429RateLimits?: number;
    successfulEvents?: number;
    failedAuthCount: number;
    topIps: Array<[string, number]>;
    ipAnnotations?: Array<{ ip: string; count: number; category: string; tag: string }>;
    hasSyntheticTestNetIps?: boolean;
    timestamps?: string[];
    suspiciousPaths: string[];
  },
  label: string,
  failoverReason?: string,
): string {
  const sshFails = summary.sshAuthFailures ?? summary.failedAuthCount;
  const http4xx = summary.http4xxErrors ?? 0;
  const http429 = summary.http429RateLimits ?? 0;
  const successes = summary.successfulEvents ?? 0;
  const timestampsStr = summary.timestamps && summary.timestamps.length > 0 ? summary.timestamps.slice(0, 4).join(', ') : 'none parsed';

  const annotatedIps = summary.ipAnnotations
    ? summary.ipAnnotations.map((a) => `${a.ip}(${a.count}x ${a.tag})`)
    : summary.topIps.map(([ip, c]) => {
        const cls = classifyLogIpFallback(ip);
        return `${ip}(${c}x ${cls.tag})`;
      });
  const hasSyntheticTestNet =
    summary.hasSyntheticTestNetIps ??
    summary.topIps.some(([ip]) => classifyLogIpFallback(ip).isSyntheticTestNet);

  const firewallNote = hasSyntheticTestNet
    ? 'Note: RFC 5737 TEST-NET documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are synthetic sample addresses — do NOT apply production firewall blocks without confirming real telemetry.'
    : 'Review source IP ownership/ASN before applying temporary firewall or fail2ban rules.';

  const findings: KaliFinding[] = [];
  if (sshFails >= 5) {
    findings.push({
      title: `Elevated SSH / Authentication Failure Burst (${sshFails} events)`,
      severity: 'MEDIUM',
      cwe: 'CWE-307 (Improper Restriction of Excessive Authentication Attempts)',
      status: hasSyntheticTestNet ? 'POTENTIAL' : 'CONFIRMED',
      confidence: hasSyntheticTestNet ? 'MEDIUM' : 'HIGH',
      source: 'log-hunter',
      evidence: `sshAuthFailures=${sshFails}; timestamps=[${timestampsStr}]; topIps=${annotatedIps.join(', ') || 'none'}`,
      remediation: `Enable fail2ban / rate limiting on auth endpoints and enforce MFA / key-based SSH. ${firewallNote}`,
    });
  }
  if (http429 > 0) {
    findings.push({
      title: `HTTP 429 Rate-Limit Triggered (${http429} events)`,
      severity: 'INFORMATIONAL',
      cwe: undefined,
      status: 'INFORMATIONAL',
      confidence: 'HIGH',
      source: 'log-hunter',
      evidence: `http429RateLimits=${http429}; timestamps=[${timestampsStr}]; topIps=${annotatedIps.join(', ') || 'none'}`,
      remediation: `Rate limiting is actively throttling burst requests (controls working as intended). ${firewallNote}`,
    });
  }
  if (http4xx > 0 || summary.suspiciousPaths.length > 0) {
    findings.push({
      title: `HTTP 4xx / Sensitive Path Probing Observed (4xx=${http4xx}, paths=${summary.suspiciousPaths.length})`,
      severity: summary.suspiciousPaths.length > 0 ? 'MEDIUM' : 'INFORMATIONAL',
      cwe: 'CWE-200 (Active Enumeration Indicators)',
      status: summary.suspiciousPaths.length > 0 ? 'POTENTIAL' : 'INFORMATIONAL',
      confidence: summary.suspiciousPaths.length > 0 ? 'HIGH' : 'MEDIUM',
      source: 'log-hunter',
      evidence: `http4xx=${http4xx}; paths=${summary.suspiciousPaths.join(', ') || 'none'}; timestamps=[${timestampsStr}]`,
      remediation: `Verify probed paths return 404/403 with zero secret leakage, correlate with WAF telemetry. ${firewallNote}`,
    });
  }
  if (findings.length === 0) {
    findings.push({
      title: 'No Anomalies Detected — Log Stream Clean (INFORMATIONAL)',
      severity: 'INFORMATIONAL',
      cwe: undefined,
      status: 'INFORMATIONAL',
      confidence: 'HIGH',
      source: 'log-hunter',
      evidence: `lines=${summary.lineCount}; sshAuthFailures=${sshFails}; http4xx=${http4xx}; http429=${http429}; successfulEvents=${successes}; timestamps=[${timestampsStr}]`,
      remediation: 'No brute-force, rate-limit bursts, or sensitive path probes observed. Continue preserving immutable audit logs.',
    });
  }

  return formatKaliFindingsMarkdown({
    headerTitle: `Kali-Deterministic Log & IOC Audit · ${label}`,
    target: label,
    summaryLine: `Parsed ${summary.lineCount} line(s) · SSH/Auth Failures=${sshFails} · HTTP 4xx Errors=${http4xx} · HTTP 429 Rate-Limits=${http429} · Successful/Normal Events=${successes}${hasSyntheticTestNet ? ' · [SYNTHETIC / DOCUMENTATION TEST-NET IPs PRESENT]' : ''}.`,
    findings,
    nextCommands: ['dir-recon <url>', 'secret-scan <file>', 'ai rce --no-ai'],
    failoverReason,
  });
}

export function buildKaliHashIdFallback(
  idRes: {
    length: number;
    encoding: string;
    candidates: string[];
    jwtDecoded?: { header?: unknown; payloadPreview?: unknown } | null;
  },
  failoverReason?: string,
): string {
  const weak = idRes.candidates.some((c) => /MD5|SHA-1|NTLM/i.test(c));
  const jwtHeaderObj =
    idRes.jwtDecoded?.header && typeof idRes.jwtDecoded.header === 'object'
      ? (idRes.jwtDecoded.header as Record<string, unknown>)
      : null;
  const algNone = String(jwtHeaderObj?.alg || '').toLowerCase() === 'none';

  const findings: KaliFinding[] = [
    {
      title: `Format Classification: ${idRes.candidates.join(' / ')}`,
      severity: algNone ? 'CRITICAL' : weak ? 'MEDIUM' : 'INFORMATIONAL',
      cwe: algNone
        ? 'CWE-347 (Improper Verification of Cryptographic Signature)'
        : weak
          ? 'CWE-327 (Broken or Risky Cryptographic Algorithm)'
          : 'CWE-326 (Cryptographic Posture Review)',
      status: algNone ? 'CONFIRMED' : weak ? 'POTENTIAL' : 'INFORMATIONAL',
      confidence: 'HIGH',
      source: 'hash-id-local',
      evidence: `length=${idRes.length}; encoding=${idRes.encoding}; candidates=${idRes.candidates.join(', ')}${idRes.jwtDecoded ? `; jwtHeader=${JSON.stringify(idRes.jwtDecoded.header)}` : ''}`,
      remediation: algNone
        ? 'Reject alg=none tokens server-side and pin an explicit asymmetric or HMAC verification algorithm.'
        : weak
          ? 'Migrate passwords to Argon2id/bcrypt with per-user salts and integrity digests to SHA-256/SHA-3.'
          : 'Verify salt uniqueness, work factors, and explicit signature/expiry validation.',
    },
  ];

  return formatKaliFindingsMarkdown({
    headerTitle: 'Kali-Deterministic Hash & Token Classification',
    target: `${idRes.encoding} (${idRes.length} chars)`,
    summaryLine: `Matched candidates: ${idRes.candidates.join(', ')}.`,
    findings,
    nextCommands: ['jwt-decode <token>', 'hash-crack <hash>', 'pass-audit <password> --no-ai'],
    failoverReason,
  });
}

export function buildKaliCveFallback(
  query: string,
  osvMatches: Array<{
    id: string;
    summary: string;
    cvss?: string;
    affectedRange?: string;
    fixedVersion?: string;
    advisoryUrl?: string;
  }> = [],
  failoverReason?: string,
  meta?: {
    patchedCount?: number;
    parsedVersionLabel?: string;
    osvVerified?: boolean;
    osvError?: string;
  },
): string {
  const patchedCount = meta?.patchedCount ?? 0;
  const parsedVerInfo = meta?.parsedVersionLabel ? `Parsed Version=${meta.parsedVersionLabel}; ` : '';
  const osvFailed = meta?.osvVerified === false || Boolean(meta?.osvError);

  const findings: KaliFinding[] = osvFailed
    ? [
        {
          title: 'Status: OSV.DEV LOOKUP ERROR / UNVERIFIED',
          severity: 'INFORMATIONAL',
          cwe: 'CWE-1395 (Third-Party Component Audit)',
          status: 'INFORMATIONAL',
          confidence: 'MEDIUM',
          source: 'osv.dev-api',
          evidence: `${parsedVerInfo}query=${query}; error=${meta?.osvError || 'OSV.dev API unreachable or returned non-OK'}`,
          remediation:
            'OSV.dev telemetry could not be verified due to an upstream network or API error. Retry `cve-lookup` or inspect vendor security advisories directly.',
        },
      ]
    : osvMatches.length > 0
      ? osvMatches.map((m) => ({
          title: `Active Unpatched Advisory: ${m.id}`,
          severity: 'MEDIUM',
          cwe: 'CWE-1395 (Dependency on Vulnerable Third-Party Component)',
          status: 'POTENTIAL',
          confidence: 'HIGH',
          source: 'osv.dev-api',
          evidence: `${m.id} | CVSS=${m.cvss || 'UNKNOWN'} | Range=${m.affectedRange || 'UNKNOWN'} | Fixed=${m.fixedVersion || 'UNKNOWN'} | URL=${m.advisoryUrl || `https://osv.dev/vulnerability/${m.id}`} | ${m.summary}`,
          remediation:
            m.fixedVersion && m.fixedVersion !== 'UNKNOWN'
              ? `Upgrade dependency to >= ${m.fixedVersion} per official advisory (${m.advisoryUrl || `https://osv.dev/vulnerability/${m.id}`}).`
              : 'Confirm installed package version in lockfile and upgrade to the patched release documented by the vendor/OSV advisory.',
        }))
      : [
          {
            title: 'Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)',
            severity: 'INFORMATIONAL',
            cwe: 'CWE-1395 (Third-Party Component Audit)',
            status: 'INFORMATIONAL',
            confidence: 'HIGH',
            source: 'osv.dev-api',
            evidence: `${parsedVerInfo}query=${query}; Active Unpatched=0; Filtered Already-Patched=${patchedCount}`,
            remediation:
              patchedCount > 0
                ? `${patchedCount} historical advisory(ies) were deterministically filtered because queried version >= fixed version. Continue monitoring NVD/OSV for new disclosures.`
                : 'No active unpatched advisories matched in OSV.dev. Cross-check distro/vendor security trackers (Debian/Ubuntu/Alpine) for ecosystem-specific backports.',
          },
        ];

  return formatKaliFindingsMarkdown({
    headerTitle: `Authoritative OSV.dev CVE Telemetry & Kali Audit · ${query}`,
    target: query,
    summaryLine: osvFailed
      ? `Status: OSV.DEV LOOKUP ERROR / UNVERIFIED (${meta?.osvError || 'API unavailable'}) — ${parsedVerInfo}cannot confirm 0 CVEs without live OSV telemetry.`
      : osvMatches.length > 0
        ? `Retrieved ${osvMatches.length} active unpatched OSV.dev advisory(ies) (filtered already-patched=${patchedCount}) without consuming AI quota.`
        : `Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL) — ${parsedVerInfo}Active=0, Filtered Already-Patched=${patchedCount}.`,
    findings,
    nextCommands: ['code-vuln package.json --no-ai', 'headers <url> --no-ai'],
    failoverReason,
  });
}

export function buildKaliBountyReportFallback(
  findingInput: string,
  label: string,
  failoverReason?: string,
): string {
  const sastPreview = buildKaliCodeVulnReport(findingInput, label, failoverReason);
  const banner = failoverReason
    ? `> **Auto-Failover Notice:** Upstream AI nodes unavailable (${failoverReason}). Template structured by **${KALI_ENGINE_BADGE}**.\n\n`
    : `> **Deterministic Mode:** **${KALI_MODE_BADGE}** — zero external AI tokens consumed.\n\n`;

  return (
    `# Bug Bounty Vulnerability Report · ${label}\n` +
    banner +
    `## 1. Finding Title\n` +
    `Deterministic Security Assessment — ${label}\n\n` +
    `## 2. Affected Target\n` +
    `- Target / Artifact: \`${label}\` *(verify exact production endpoint/commit prior to submission)*\n\n` +
    `## 3. Severity & Verification Status\n` +
    `- **Status:** \`Needs Manual PoC Verification\` (never claim unverified CVSS impact)\n\n` +
    `## 4. Verified Technical Evidence & SAST Rules\n` +
    `${sastPreview}\n\n` +
    `## 5. Reproduction Steps (Template)\n` +
    `1. Target the affected parameter/endpoint in an authorized test environment.\n` +
    `2. Attach raw HTTP request/response or deterministic CLI output from SuJu Term (\`auto-recon\`, \`sqli-audit\`, \`dir-recon\`, \`code-vuln\`).\n` +
    `3. Confirm non-destructive impact without accessing real user data.\n\n` +
    `## 6. Remediation Summary\n` +
    `Apply parameterized inputs, strict server-side authorization checks, canonical path/URL validation, and defense-in-depth headers.`
  );
}

export function buildKaliAiVerifyFallback(
  label: string,
  targetPrompt: string,
  failoverReason?: string,
): string {
  const analysis = buildKaliCodeVulnReport(targetPrompt, label, failoverReason);
  return (
    `> **Verification Status:** Deterministic Rule Consensus Fallback (**${failoverReason ? KALI_ENGINE_BADGE : KALI_MODE_BADGE}**) — static rules evaluated offline with 0 AI calls.\n\n` +
    analysis
  );
}

export function buildGenericKaliFallback(params: {
  title: string;
  userPrompt: string;
  failoverReason?: string;
}): string {
  const prompt = params.userPrompt.trim();
  const titleLower = params.title.toLowerCase();

  if (titleLower.includes('code vulnerability') || titleLower.includes('sast') || titleLower.includes('fix')) {
    return buildKaliCodeVulnReport(prompt, 'target', params.failoverReason);
  }
  if (titleLower.includes('phish')) {
    return buildKaliPhishReport(prompt, [], params.failoverReason);
  }
  if (titleLower.includes('bounty')) {
    return buildKaliBountyReportFallback(prompt, 'finding summary', params.failoverReason);
  }
  if (titleLower.includes('recon') || titleLower.includes('attack-surface')) {
    try {
      const jsonMatch = prompt.match(/\{[\s\S]*\}$/);
      if (jsonMatch) {
        return buildKaliAutoReconReport(JSON.parse(jsonMatch[0]), params.failoverReason);
      }
    } catch {
      // fall through
    }
  }
  if (titleLower.includes('consensus')) {
    return buildKaliAiVerifyFallback('consensus-target', prompt, params.failoverReason);
  }
  return buildKaliCheatSheetResponse(prompt, params.failoverReason);
}

export async function runWithKaliFallback(params: {
  kaliMode?: boolean;
  noAi?: boolean;
  runAi: () => Promise<string>;
  buildFallback: (failoverReason?: string) => string;
}): Promise<{
  usedDeterministic: boolean;
  modeBadge: string;
  failoverReason?: string;
  text: string;
}> {
  if (params.kaliMode || params.noAi) {
    return {
      usedDeterministic: true,
      modeBadge: KALI_MODE_BADGE,
      text: params.buildFallback(),
    };
  }
  try {
    const aiText = await params.runAi();
    return {
      usedDeterministic: false,
      modeBadge: 'AI',
      text: aiText,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      usedDeterministic: true,
      modeBadge: KALI_ENGINE_BADGE,
      failoverReason: reason,
      text: params.buildFallback(reason),
    };
  }
}
