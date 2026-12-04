import { KALI_ENGINE_BADGE, KALI_MODE_BADGE, type StaticSinkMatch } from '../../lib/kaliDeterministicEngine.ts';
import type { OsvVulnerabilityRecord } from '../../lib/cveEngine.ts';
import type { SecretMatch } from './secretScanner.ts';
import type { VfsNode } from '../types/terminal.ts';
import { getNodeAtPath, listDirEntries, makeDirAtPath, writeFileAtPath } from './vfs.ts';

export type HuntSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type HuntFindingStatus = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL';

export interface HuntFinding {
  id: string;
  title: string;
  severity: HuntSeverity;
  cwe: string;
  evidence: string;
  sourceModule: string;
  timestamp: string;
  status: HuntFindingStatus;
}

export interface HuntNote {
  id: string;
  text: string;
  timestamp: string;
}

export interface HuntSession {
  target: string;
  startedAt: string;
  inScope: string[];
  outOfScope: string[];
  notes: HuntNote[];
  findings: HuntFinding[];
}

export type HuntFindingInput = Omit<HuntFinding, 'id' | 'timestamp'> & {
  timestamp?: string;
  targetScope?: string;
  explicitVaultScope?: boolean;
};

export interface HuntCaptureScopeOptions {
  target?: string;
  isLocalArtifact?: boolean;
  explicitVaultScope?: boolean;
}

export interface HuntRemediationPatch {
  summary: string;
  language: string;
  patchCode: string;
  verificationSteps: string[];
}

export const HUNT_VAULT_STORAGE_KEY = 'suju_term_hunt_vault_v1';

export const AUTHORIZED_HUNT_SCOPE_NOTICE =
  'AUTHORIZED SCOPE REMINDER: SuJu Term Hunt Vault is strictly for authorized security research, bug bounty programs with explicit written scope, and defensive remediation. Never perform unauthorized scanning or automated exploitation.';

export const PASSIVE_CAPTURE_MODULES = new Set([
  'auto-recon',
  'sqli-audit',
  'dir-recon',
  'takeover-check',
  'phish-guard',
  'ssl-check',
  'header-check',
  'curl-audit',
  'secret-scan',
  'code-vuln',
  'cve-lookup',
  'js-recon',
]);

export function normalizeHuntTarget(raw: string): string {
  const trimmed = (typeof raw === 'string' ? raw : '').trim();
  if (!trimmed) return '';
  const withoutProto = trimmed.replace(/^https?:\/\//i, '');
  const hostOrLabel = withoutProto.split('/')[0].split('?')[0].split('#')[0].trim();
  if (hostOrLabel.startsWith('[') && hostOrLabel.includes(']')) {
    return hostOrLabel.slice(1, hostOrLabel.indexOf(']')).replace(/\.+$/, '').toLowerCase();
  }
  const colonCount = hostOrLabel.match(/:/g)?.length || 0;
  const withoutPort = colonCount === 1 ? hostOrLabel.replace(/:\d+$/, '') : hostOrLabel;
  return withoutPort.replace(/\.+$/, '').toLowerCase() || trimmed.toLowerCase();
}

export function normalizeScopePattern(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  const withoutProto = trimmed.replace(/^https?:\/\//i, '');
  const hostOrLabel = withoutProto.split('/')[0].split('?')[0].split('#')[0].trim();
  if (hostOrLabel.startsWith('[') && hostOrLabel.includes(']')) {
    return hostOrLabel.slice(1, hostOrLabel.indexOf(']')).replace(/\.+$/, '').toLowerCase();
  }
  const colonCount = hostOrLabel.match(/:/g)?.length || 0;
  const withoutPort = colonCount === 1 ? hostOrLabel.replace(/:\d+$/, '') : hostOrLabel;
  return withoutPort.replace(/\.+$/, '').toLowerCase();
}

export function extractTargetHostForScope(rawInput: string): string {
  const firstToken = rawInput.trim().split(/\s+/)[0] || '';
  if (!firstToken) return '';
  return normalizeScopePattern(firstToken);
}

export function matchesScopePattern(rawHost: string, rawPattern: string): boolean {
  const host = extractTargetHostForScope(rawHost);
  const pattern = normalizeScopePattern(rawPattern);
  if (!host || !pattern) return false;
  if (pattern === '*') return true;
  if (pattern.startsWith('*.')) {
    const base = pattern.slice(2);
    if (!base) return false;
    return host === base || host.endsWith(`.${base}`);
  }
  return host === pattern;
}

export function normalizeHuntSession(raw: Partial<HuntSession> & { target: string }): HuntSession {
  const target = normalizeHuntTarget(raw.target);
  const rawIn = Array.isArray(raw.inScope)
    ? raw.inScope.map((p) => normalizeScopePattern(String(p))).filter(Boolean)
    : [];
  const inScope = rawIn.length > 0 ? [...new Set(rawIn)] : target ? [target] : [];
  const rawOut = Array.isArray(raw.outOfScope)
    ? raw.outOfScope.map((p) => normalizeScopePattern(String(p))).filter(Boolean)
    : [];
  const outOfScope = [...new Set(rawOut)];
  return {
    target,
    startedAt: typeof raw.startedAt === 'string' && raw.startedAt ? raw.startedAt : new Date().toISOString(),
    inScope,
    outOfScope,
    notes: Array.isArray(raw.notes) ? raw.notes : [],
    findings: Array.isArray(raw.findings) ? raw.findings : [],
  };
}

export function checkHuntScope(
  session: HuntSession,
  rawTarget: string,
): { allowed: boolean; host: string; reason?: string } {
  const host = extractTargetHostForScope(rawTarget);
  if (!host) {
    return { allowed: true, host: rawTarget.trim() };
  }
  const normalized = normalizeHuntSession(session);
  const excludedBy = normalized.outOfScope.find((pat) => matchesScopePattern(host, pat));
  if (excludedBy) {
    return {
      allowed: false,
      host,
      reason: `Matched out-of-scope exclusion "${excludedBy}".`,
    };
  }
  const allowedBy = normalized.inScope.find((pat) => matchesScopePattern(host, pat));
  if (!allowedBy) {
    return {
      allowed: false,
      host,
      reason: `Not matched by in-scope rules (${normalized.inScope.join(', ') || normalized.target}).`,
    };
  }
  return { allowed: true, host };
}

export function addHuntScopeRule(
  session: HuntSession,
  rawPattern: string,
): { session: HuntSession; pattern: string } {
  const normalized = normalizeHuntSession(session);
  const pattern = normalizeScopePattern(rawPattern);
  if (!pattern) return { session: normalized, pattern: '' };
  const nextIn = normalized.inScope.includes(pattern)
    ? normalized.inScope
    : [...normalized.inScope, pattern];
  const nextOut = normalized.outOfScope.filter((p) => p !== pattern);
  return {
    session: {
      ...normalized,
      inScope: nextIn,
      outOfScope: nextOut,
    },
    pattern,
  };
}

export function excludeHuntScopeRule(
  session: HuntSession,
  rawPattern: string,
): { session: HuntSession; pattern: string } {
  const normalized = normalizeHuntSession(session);
  const pattern = normalizeScopePattern(rawPattern);
  if (!pattern) return { session: normalized, pattern: '' };
  const nextOut = normalized.outOfScope.includes(pattern)
    ? normalized.outOfScope
    : [...normalized.outOfScope, pattern];
  return {
    session: {
      ...normalized,
      outOfScope: nextOut,
    },
    pattern,
  };
}

export function clearHuntScopeRules(session: HuntSession): HuntSession {
  const normalized = normalizeHuntSession(session);
  return {
    ...normalized,
    inScope: normalized.target ? [normalized.target] : [],
    outOfScope: [],
  };
}

export function sanitizeTargetForFilename(target: string): string {
  const normalized = normalizeHuntTarget(target) || 'target';
  return normalized.replace(/[^a-z0-9._-]+/gi, '_').replace(/^_+|_+$/g, '') || 'target';
}

export function getHuntReportFilename(target: string): string {
  return `hunt_report_${sanitizeTargetForFilename(target)}.md`;
}

export function loadHuntSession(): HuntSession | null {
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(HUNT_VAULT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<HuntSession>;
    if (!parsed || typeof parsed.target !== 'string' || !Array.isArray(parsed.findings) || !Array.isArray(parsed.notes)) {
      return null;
    }
    return normalizeHuntSession(parsed as HuntSession);
  } catch {
    return null;
  }
}

export function saveHuntSession(session: HuntSession | null): void {
  try {
    if (typeof localStorage === 'undefined') return;
    if (!session) {
      localStorage.removeItem(HUNT_VAULT_STORAGE_KEY);
    } else {
      localStorage.setItem(HUNT_VAULT_STORAGE_KEY, JSON.stringify(normalizeHuntSession(session)));
    }
  } catch {
    // Ignore storage quota errors
  }
}

export function syncHuntSessionToVfs(root: VfsNode, session: HuntSession | null): VfsNode {
  if (!session) return root;
  const normalized = normalizeHuntSession(session);
  const vaultDirRes = makeDirAtPath(root, '/vault');
  const nextRoot = vaultDirRes.ok ? vaultDirRes.root : root;
  const filePath = `/vault/hunt_${sanitizeTargetForFilename(normalized.target)}.json`;
  const writeRes = writeFileAtPath(nextRoot, filePath, JSON.stringify(normalized, null, 2));
  return writeRes.ok ? writeRes.root : nextRoot;
}

export function saveAndArchiveHuntSessionToVfs(
  root: VfsNode,
  session: HuntSession,
  opts?: { createTimestampedArchive?: boolean; timestampIso?: string },
): { root: VfsNode; vaultPath: string; archivePath?: string } {
  const normalized = normalizeHuntSession(session);
  const sanitized = sanitizeTargetForFilename(normalized.target);
  const vaultDirRes = makeDirAtPath(root, '/vault');
  let nextRoot = vaultDirRes.ok ? vaultDirRes.root : root;
  const vaultPath = `/vault/hunt_${sanitized}.json`;
  const writePrimary = writeFileAtPath(nextRoot, vaultPath, JSON.stringify(normalized, null, 2));
  if (writePrimary.ok) nextRoot = writePrimary.root;

  let archivePath: string | undefined;
  const hasData = normalized.findings.length > 0 || normalized.notes.length > 0;
  if (opts?.createTimestampedArchive && hasData) {
    const stamp = (opts.timestampIso || new Date().toISOString()).replace(/[:.]/g, '-');
    archivePath = `/vault/archive_${sanitized}_${stamp}.json`;
    const writeArchive = writeFileAtPath(nextRoot, archivePath, JSON.stringify(normalized, null, 2));
    if (writeArchive.ok) nextRoot = writeArchive.root;
  }

  return { root: nextRoot, vaultPath, archivePath };
}

export function loadHuntSessionFromVfs(root: VfsNode, rawTarget: string): HuntSession | null {
  const target = normalizeHuntTarget(rawTarget);
  if (!target) return null;
  const sanitized = sanitizeTargetForFilename(target);
  const primaryNode = getNodeAtPath(root, `/vault/hunt_${sanitized}.json`);
  if (primaryNode && primaryNode.type === 'file' && primaryNode.content) {
    try {
      const parsed = JSON.parse(primaryNode.content) as Partial<HuntSession>;
      if (parsed && typeof parsed.target === 'string' && Array.isArray(parsed.findings) && Array.isArray(parsed.notes)) {
        return normalizeHuntSession(parsed as HuntSession);
      }
    } catch {
      // ignore corrupted primary json and try archive fallback
    }
  }

  const vaultDir = getNodeAtPath(root, '/vault');
  if (vaultDir && vaultDir.type === 'dir') {
    const archivePrefix = `archive_${sanitized}_`;
    const archives = listDirEntries(vaultDir)
      .filter((n) => n.type === 'file' && n.name.startsWith(archivePrefix) && n.name.endsWith('.json'))
      .sort((a, b) => b.name.localeCompare(a.name));
    for (const node of archives) {
      if (!node.content) continue;
      try {
        const parsed = JSON.parse(node.content) as Partial<HuntSession>;
        if (parsed && typeof parsed.target === 'string' && Array.isArray(parsed.findings) && Array.isArray(parsed.notes)) {
          return normalizeHuntSession(parsed as HuntSession);
        }
      } catch {
        // continue to older archive
      }
    }
  }

  return null;
}

export interface SavedHuntProjectSummary {
  target: string;
  filename: string;
  path: string;
  startedAt: string;
  findingsCount: number;
  notesCount: number;
  inScope: string[];
  outOfScope: string[];
  updatedAt?: number;
}

export function listSavedHuntVaultProjects(root: VfsNode): SavedHuntProjectSummary[] {
  const vaultDir = getNodeAtPath(root, '/vault');
  if (!vaultDir || vaultDir.type !== 'dir') return [];
  const entries = listDirEntries(vaultDir).filter(
    (n) => n.type === 'file' && n.name.startsWith('hunt_') && n.name.endsWith('.json'),
  );
  const projects: SavedHuntProjectSummary[] = [];
  for (const entry of entries) {
    if (!entry.content) continue;
    try {
      const parsed = JSON.parse(entry.content) as Partial<HuntSession>;
      if (!parsed || typeof parsed.target !== 'string' || !Array.isArray(parsed.findings) || !Array.isArray(parsed.notes)) {
        continue;
      }
      const normalized = normalizeHuntSession(parsed as HuntSession);
      projects.push({
        target: normalized.target,
        filename: entry.name,
        path: `/vault/${entry.name}`,
        startedAt: normalized.startedAt,
        findingsCount: normalized.findings.length,
        notesCount: normalized.notes.length,
        inScope: normalized.inScope,
        outOfScope: normalized.outOfScope,
        updatedAt: entry.updatedAt,
      });
    } catch {
      // skip invalid vault json
    }
  }
  return projects.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
}

export function createHuntSession(rawTarget: string, startedAt?: string): HuntSession {
  const target = normalizeHuntTarget(rawTarget);
  return {
    target,
    startedAt: startedAt || new Date().toISOString(),
    inScope: target ? [target] : [],
    outOfScope: [],
    notes: [],
    findings: [],
  };
}

export function addNoteToHuntSession(
  session: HuntSession,
  rawText: string,
  timestamp?: string,
): { session: HuntSession; note: HuntNote } {
  const normalized = normalizeHuntSession(session);
  const cleanText = rawText.trim();
  const nextNum = normalized.notes.reduce((max, n) => {
    const m = /^NOTE-(\d+)$/i.exec(n.id);
    return m ? Math.max(max, Number(m[1])) : max;
  }, 0) + 1;
  const note: HuntNote = {
    id: `NOTE-${String(nextNum).padStart(3, '0')}`,
    text: cleanText,
    timestamp: timestamp || new Date().toISOString(),
  };
  return {
    session: {
      ...normalized,
      notes: [...normalized.notes, note],
    },
    note,
  };
}

function isStrictlyInformationalCandidate(f: HuntFindingInput): boolean {
  if (f.status === 'INFORMATIONAL' || f.severity === 'INFORMATIONAL') return true;
  const combined = `${f.title} ${f.evidence} ${f.cwe}`.toLowerCase();
  return (
    combined.includes('defense-in-depth') ||
    combined.includes('dnssec unsigned') ||
    combined.includes('soft-404') ||
    combined.includes('spa fallback') ||
    combined.includes('not applicable') ||
    combined.includes('filtered') ||
    combined.includes('edge waf/proxy http 403') ||
    (f.sourceModule === 'header-check' && combined.includes('missing'))
  );
}

export function computeFindingFingerprint(f: {
  sourceModule: string;
  title: string;
  evidence: string;
}): string {
  const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, ' ');
  return `${norm(f.sourceModule)}::${norm(f.title)}::${norm(f.evidence)}`;
}

const LOCAL_ARTIFACT_MODULES = new Set(['code-vuln', 'secret-scan', 'cve-lookup']);
const LOCAL_PROJECT_TARGETS = new Set(['local', 'localhost', 'workspace', 'project', 'vfs', 'repo']);

function stripPortFromHost(host: string): string {
  return host.replace(/:\d+$/, '').trim();
}

function extractTargetFromEvidence(evidence: string): string | null {
  const m = /(?:^|\|\s*)(?:URL|Origin|Host|Domain|Target|Query|Source)=([^|\n]+)/i.exec(evidence);
  if (!m) return null;
  return m[1].trim();
}

export function isHuntTargetMatch(
  sessionTarget: string,
  candidateTarget: string,
  opts?: { sourceModule?: string; isLocalArtifact?: boolean; explicitVaultScope?: boolean },
): boolean {
  const sessionNorm = stripPortFromHost(normalizeHuntTarget(sessionTarget));
  if (!sessionNorm) return false;
  if (opts?.explicitVaultScope) return true;

  const srcMod = (opts?.sourceModule || '').trim().toLowerCase();
  const isLocal = Boolean(opts?.isLocalArtifact || LOCAL_ARTIFACT_MODULES.has(srcMod));

  if (isLocal) {
    if (LOCAL_PROJECT_TARGETS.has(sessionNorm)) return true;
    const rawCand = (candidateTarget || '').trim();
    if (!rawCand || rawCand.toLowerCase() === 'inline snippet') return false;
    const candFirstToken = rawCand.split(/\s+/)[0];
    const candNorm = stripPortFromHost(normalizeHuntTarget(candFirstToken));
    if (candNorm === sessionNorm || rawCand.toLowerCase() === sessionNorm) return true;
    if (sessionNorm.length >= 3 && rawCand.toLowerCase().includes(sessionNorm)) return true;
    return false;
  }

  const candHost = stripPortFromHost(normalizeHuntTarget(candidateTarget || ''));
  if (!candHost) return false;
  return candHost === sessionNorm || candHost.endsWith(`.${sessionNorm}`);
}

export function appendFindingsToHuntSession(
  session: HuntSession,
  candidates: HuntFindingInput[],
  scopeOptions?: HuntCaptureScopeOptions,
): {
  session: HuntSession;
  added: HuntFinding[];
  skippedDuplicates: number;
  rejectedEmptyEvidence: number;
  rejectedCrossTarget: number;
} {
  const existingKeys = new Set(session.findings.map((f) => computeFindingFingerprint(f)));
  let nextNum = session.findings.reduce((max, f) => {
    const m = /^HUNT-(\d+)$/i.exec(f.id);
    return m ? Math.max(max, Number(m[1])) : max;
  }, 0);

  const added: HuntFinding[] = [];
  let skippedDuplicates = 0;
  let rejectedEmptyEvidence = 0;
  let rejectedCrossTarget = 0;

  for (const cand of candidates) {
    const evidenceClean = (cand.evidence || '').trim();
    const titleClean = (cand.title || '').trim();
    if (!evidenceClean || !titleClean) {
      rejectedEmptyEvidence += 1;
      continue;
    }

    const srcMod = (cand.sourceModule || '').trim().toLowerCase();
    const explicitScope = Boolean(cand.explicitVaultScope || scopeOptions?.explicitVaultScope);
    const hasExplicitTargetParam = Boolean(cand.targetScope || scopeOptions?.target !== undefined);
    const extractedTarget = extractTargetFromEvidence(evidenceClean);
    const candidateTarget = cand.targetScope ?? scopeOptions?.target ?? extractedTarget ?? '';

    const shouldVerifyScope =
      LOCAL_ARTIFACT_MODULES.has(srcMod) ||
      Boolean(scopeOptions?.isLocalArtifact) ||
      hasExplicitTargetParam ||
      Boolean(extractedTarget);

    if (shouldVerifyScope) {
      const isLocal = Boolean(scopeOptions?.isLocalArtifact || LOCAL_ARTIFACT_MODULES.has(srcMod));
      const targetOk = isHuntTargetMatch(session.target, candidateTarget, {
        sourceModule: srcMod,
        isLocalArtifact: scopeOptions?.isLocalArtifact,
        explicitVaultScope: explicitScope,
      });
      const scopeOk =
        explicitScope || isLocal
          ? targetOk
          : (targetOk &&
              !normalizeHuntSession(session).outOfScope.some((pat) =>
                matchesScopePattern(candidateTarget, pat),
              )) ||
            (Boolean(extractTargetHostForScope(candidateTarget)) &&
              checkHuntScope(session, candidateTarget).allowed);
      if (!scopeOk) {
        rejectedCrossTarget += 1;
        continue;
      }
    }

    const fp = computeFindingFingerprint({
      sourceModule: cand.sourceModule,
      title: titleClean,
      evidence: evidenceClean,
    });
    if (existingKeys.has(fp)) {
      skippedDuplicates += 1;
      continue;
    }
    existingKeys.add(fp);

    const informationalLock = isStrictlyInformationalCandidate(cand);
    const lockedSeverity: HuntSeverity = informationalLock ? 'INFORMATIONAL' : cand.severity;
    const lockedStatus: HuntFindingStatus = informationalLock ? 'INFORMATIONAL' : cand.status;

    nextNum += 1;
    added.push({
      id: `HUNT-${String(nextNum).padStart(3, '0')}`,
      title: titleClean,
      severity: lockedSeverity,
      cwe: (cand.cwe || '').trim() || 'N/A (Telemetry / Informational)',
      evidence: evidenceClean,
      sourceModule: cand.sourceModule.trim(),
      timestamp: cand.timestamp || new Date().toISOString(),
      status: lockedStatus,
    });
  }

  if (added.length === 0) {
    return { session, added, skippedDuplicates, rejectedEmptyEvidence, rejectedCrossTarget };
  }

  return {
    session: {
      ...session,
      findings: [...session.findings, ...added],
    },
    added,
    skippedDuplicates,
    rejectedEmptyEvidence,
    rejectedCrossTarget,
  };
}

export function selectFindingsForFix(
  session: HuntSession,
  rawIdArg?: string,
): { matched: HuntFinding[]; invalidId?: string } {
  const cleaned = (rawIdArg || '').trim();
  if (!cleaned) {
    return { matched: session.findings };
  }
  const normalizedTargetId = /^\d+$/.test(cleaned)
    ? `HUNT-${String(Number(cleaned)).padStart(3, '0')}`
    : cleaned.toUpperCase();
  const found = session.findings.filter((f) => f.id.toUpperCase() === normalizedTargetId);
  if (found.length === 0) {
    return { matched: [], invalidId: cleaned };
  }
  return { matched: found };
}

// === EVIDENCE-LOCKED EXTRACTORS FOR ALL 11 SCANNER/AUDIT MODULES ===

export function extractAutoReconHuntFindings(reportObj: {
  domain?: string;
  timestampUtc?: string;
  ipAttribution?: { hasEdgeAttribution?: boolean };
  structuredFindings?: Array<{
    finding?: string;
    severity?: string;
    status?: string;
    raw_evidence?: string;
    evidence?: string;
    source_module?: string;
  }>;
}): HuntFindingInput[] {
  const items = Array.isArray(reportObj.structuredFindings) ? reportObj.structuredFindings : [];
  const ts = reportObj.timestampUtc || new Date().toISOString();
  const out: HuntFindingInput[] = [];

  for (const item of items) {
    const title = String(item.finding || '').trim();
    const rawEvidence = String(item.raw_evidence || item.evidence || '').trim();
    const srcMod = String(item.source_module || 'auto-recon').trim();
    if (!title || !rawEvidence) continue;

    const rawSev = String(item.severity || 'INFORMATIONAL').toUpperCase();
    const rawStatus = String(item.status || 'INFORMATIONAL').toUpperCase();

    const isEdge403 =
      /8080|8443/.test(rawEvidence) && /403|401/.test(rawEvidence) && Boolean(reportObj.ipAttribution?.hasEdgeAttribution);
    const isDnssecUnsigned = srcMod === 'dig' && /unsigned/i.test(rawEvidence);
    const isHeaderMissing = srcMod === 'header-check';
    const isFiltered = /filtered/i.test(rawEvidence) || /filtered/i.test(title);
    const isInformational =
      isEdge403 || isDnssecUnsigned || isHeaderMissing || isFiltered || rawSev === 'INFORMATIONAL' || rawStatus === 'INFORMATIONAL';

    if (rawStatus === 'NOT VERIFIED') continue;

    const severity: HuntSeverity = isInformational
      ? 'INFORMATIONAL'
      : rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MEDIUM' || rawSev === 'LOW'
        ? (rawSev as HuntSeverity)
        : 'INFORMATIONAL';

    const status: HuntFindingStatus =
      severity === 'INFORMATIONAL'
        ? 'INFORMATIONAL'
        : rawStatus === 'CONFIRMED'
          ? 'CONFIRMED'
          : 'POTENTIAL';

    const cwe = isHeaderMissing
      ? 'CWE-693 (Protection Mechanism Failure)'
      : isDnssecUnsigned
        ? 'CWE-345 (DNSSEC Unsigned — Informational Hardening)'
        : isEdge403
          ? 'CWE-200 (Edge WAF/Proxy HTTP 403 Behavior)'
          : srcMod === 'ssl-check'
            ? 'CWE-295 (Improper Certificate Validation)'
            : srcMod === 'dig' && /dmarc/i.test(title)
              ? 'CWE-290 (Missing DMARC Email Authentication Policy)'
              : 'CWE-200 (Reconnaissance Telemetry)';

    out.push({
      title,
      severity,
      cwe,
      evidence: `[${srcMod}] ${rawEvidence}`,
      sourceModule: 'auto-recon',
      timestamp: ts,
      status,
    });
  }

  return out;
}

export function extractSqliAuditHuntFindings(data: {
  url: string;
  findings?: Array<{
    parameter: string;
    vulnerable: boolean;
    dbms?: string;
    matchedSignature?: string;
    probeUsed: string;
    status: number;
  }>;
}): HuntFindingInput[] {
  const vulns = (data.findings || []).filter((f) => f.vulnerable);
  return vulns.map((f) => ({
    title: `Confirmed SQL Injection Error Signature on parameter "${f.parameter}" (${f.dbms || 'DBMS Signature'})`,
    severity: 'HIGH',
    cwe: 'CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)',
    evidence: `URL=${data.url} | Param="${f.parameter}" | DBMS=${f.dbms || 'Unknown'} | Probe=${f.probeUsed} | HTTP=${f.status} | Signature=${f.matchedSignature || 'DBMS error signature observed'}`,
    sourceModule: 'sqli-audit',
    status: 'CONFIRMED',
  }));
}

export function extractDirReconHuntFindings(data: {
  url: string;
  results?: Array<{
    path: string;
    status: number;
    ok: boolean;
    exposed?: boolean;
    severity?: 'CRITICAL' | 'HIGH' | 'LOW' | 'INFO';
    classification?: string;
    description: string;
    preview?: string;
  }>;
}): HuntFindingInput[] {
  const exposed = (data.results || []).filter((r) => r.exposed);
  return exposed.map((r) => {
    const severity: HuntSeverity =
      r.severity === 'CRITICAL'
        ? 'CRITICAL'
        : r.severity === 'HIGH'
          ? 'HIGH'
          : r.severity === 'LOW'
            ? 'LOW'
            : 'INFORMATIONAL';
    const isVcsOrEnv = /\.env|\.git|config|backup|dump/i.test(r.path);
    return {
      title: `Exposed Sensitive Path: ${r.path} (HTTP ${r.status})`,
      severity,
      cwe: isVcsOrEnv
        ? 'CWE-538 (Insertion of Sensitive Information into Externally-Accessible File or Directory)'
        : 'CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)',
      evidence: `Origin=${data.url} | Path=${r.path} | HTTP=${r.status} | Classification=${r.classification || r.description}${r.preview ? ` | Preview=${r.preview.slice(0, 90)}` : ''}`,
      sourceModule: 'dir-recon',
      status: severity === 'INFORMATIONAL' ? 'INFORMATIONAL' : 'CONFIRMED',
    };
  });
}

export function extractTakeoverHuntFindings(data: {
  domain: string;
  findings?: Array<{
    subdomain: string;
    service: string;
    risk: string;
    advisory: string;
  }>;
}): HuntFindingInput[] {
  return (data.findings || []).map((f) => {
    const riskUpper = (f.risk || 'HIGH').toUpperCase();
    const severity: HuntSeverity =
      riskUpper === 'CRITICAL' ? 'CRITICAL' : riskUpper === 'MEDIUM' ? 'MEDIUM' : 'HIGH';
    return {
      title: `Dangling Subdomain Takeover Vector: ${f.subdomain} (${f.service})`,
      severity,
      cwe: 'CWE-284 (Improper Access Control / Dangling DNS CNAME)',
      evidence: `Domain=${data.domain} | Subdomain=${f.subdomain} | Provider=${f.service} | Risk=${f.risk} | ${f.advisory}`,
      sourceModule: 'takeover-check',
      status: 'POTENTIAL',
    };
  });
}

export function extractPhishGuardHuntFindings(
  phishTarget: string,
  localFlags: string[],
  rdapDisplay?: string,
  reachability?: { status?: number; redirectCount?: number; finalUrl?: string },
): HuntFindingInput[] {
  if (!localFlags || localFlags.length === 0) return [];
  const severity: HuntSeverity = localFlags.length >= 2 ? 'HIGH' : 'MEDIUM';
  const reachStr = reachability?.status
    ? `HTTP=${reachability.status}, Redirects=${reachability.redirectCount ?? 0}, FinalURL=${reachability.finalUrl || 'N/A'}`
    : 'URL/Text Heuristic Inspection';
  return [
    {
      title: `Phishing / Social Engineering Heuristic Indicators (${localFlags.length} signal(s))`,
      severity,
      cwe: 'CWE-451 (User Interface Misrepresentation of Critical Information)',
      evidence: `Target=${phishTarget.slice(0, 100)} | Flags=${localFlags.join('; ')} | ${reachStr}${rdapDisplay ? ` | ${rdapDisplay}` : ''}`,
      sourceModule: 'phish-guard',
      status: 'POTENTIAL',
    },
  ];
}

export function extractSslCheckHuntFindings(data: {
  domain: string;
  port?: number;
  notApplicable?: boolean;
  verificationStatus?: string;
  tlsProtocol?: string;
  sanStatus?: string;
  sanMessage?: string;
  chainStatus?: string;
  authorized?: boolean;
  authorizationError?: string | null;
  isExpired?: boolean;
  isExpiringSoon?: boolean;
  expirationDisplay?: string;
}): HuntFindingInput[] {
  if (data.notApplicable || data.verificationStatus?.startsWith('NOT APPLICABLE')) {
    return [];
  }
  const findings: HuntFindingInput[] = [];
  if (data.isExpired) {
    findings.push({
      title: `Expired TLS/SSL Certificate on ${data.domain}:${data.port || 443}`,
      severity: 'HIGH',
      cwe: 'CWE-295 (Improper Certificate Validation — Expired Certificate)',
      evidence: `Host=${data.domain}:${data.port || 443} | ${data.expirationDisplay || 'Certificate expired'}`,
      sourceModule: 'ssl-check',
      status: 'CONFIRMED',
    });
  } else if (data.isExpiringSoon) {
    findings.push({
      title: `TLS/SSL Certificate Expiring Soon on ${data.domain}:${data.port || 443}`,
      severity: 'LOW',
      cwe: 'CWE-295 (Improper Certificate Validation — Certificate Expiring Soon)',
      evidence: `Host=${data.domain}:${data.port || 443} | ${data.expirationDisplay || 'Expiring within 30 days'}`,
      sourceModule: 'ssl-check',
      status: 'CONFIRMED',
    });
  }

  if (data.sanStatus && data.sanStatus !== 'MATCHED' && data.sanStatus !== 'NOT_APPLICABLE') {
    findings.push({
      title: `TLS SAN Hostname Mismatch on ${data.domain}:${data.port || 443}`,
      severity: 'HIGH',
      cwe: 'CWE-297 (Improper Validation of Certificate with Host Mismatch)',
      evidence: `Host=${data.domain}:${data.port || 443} | SAN_Status=${data.sanStatus} | ${data.sanMessage || 'Hostname mismatch'}`,
      sourceModule: 'ssl-check',
      status: 'CONFIRMED',
    });
  }

  if (data.chainStatus && data.chainStatus !== 'VALID' && data.chainStatus !== 'NOT_APPLICABLE' && !data.isExpired) {
    findings.push({
      title: `Untrusted TLS Certificate Chain (${data.chainStatus}) on ${data.domain}`,
      severity: 'HIGH',
      cwe: 'CWE-295 (Improper Certificate Validation — Untrusted Chain)',
      evidence: `Host=${data.domain}:${data.port || 443} | Chain=${data.chainStatus} | Error=${data.authorizationError || 'Untrusted CA root or self-signed cert'}`,
      sourceModule: 'ssl-check',
      status: 'CONFIRMED',
    });
  }

  if (data.tlsProtocol && /\bTLSv1(?:\.[01])?(?![.\d])/i.test(data.tlsProtocol)) {
    findings.push({
      title: `Deprecated TLS Protocol Supported (${data.tlsProtocol}) on ${data.domain}`,
      severity: 'MEDIUM',
      cwe: 'CWE-326 (Inadequate Encryption Strength)',
      evidence: `Host=${data.domain}:${data.port || 443} | Negotiated=${data.tlsProtocol}`,
      sourceModule: 'ssl-check',
      status: 'CONFIRMED',
    });
  }

  return findings;
}

export function extractHeaderCheckHuntFindings(data: {
  url: string;
  status: number;
  score: number;
  maxScore?: number;
  missing?: string[];
  hardeningRecommendations?: Array<{ header: string; message: string }>;
  cookieFlags?: { hasHttpOnly: boolean; hasSecure: boolean; hasSameSite: boolean } | null;
}): HuntFindingInput[] {
  const missingHeaders =
    data.hardeningRecommendations && data.hardeningRecommendations.length > 0
      ? data.hardeningRecommendations.map((r) => r.header)
      : data.missing || [];
  const findings: HuntFindingInput[] = [];

  if (missingHeaders.length > 0) {
    findings.push({
      title: `Missing HTTP Security Hardening Headers (${missingHeaders.join(', ')})`,
      severity: 'INFORMATIONAL',
      cwe: 'CWE-693 (Protection Mechanism Failure — Defense-in-Depth Hardening)',
      evidence: `URL=${data.url} | HTTP=${data.status} | Score=${data.score}/${data.maxScore ?? 100} | Missing=${missingHeaders.join(', ')}`,
      sourceModule: 'header-check',
      status: 'INFORMATIONAL',
    });
  }

  if (data.cookieFlags) {
    const cookieEvidence = `URL=${data.url} | CookieFlags(HttpOnly=${data.cookieFlags.hasHttpOnly}, Secure=${data.cookieFlags.hasSecure}, SameSite=${data.cookieFlags.hasSameSite})`;
    if (!data.cookieFlags.hasSecure) {
      findings.push({
        title: 'Set-Cookie Missing Security Attribute: Secure',
        severity: 'LOW',
        cwe: 'CWE-614 (Sensitive Cookie in HTTPS Session Without Secure Attribute)',
        evidence: cookieEvidence,
        sourceModule: 'header-check',
        status: 'CONFIRMED',
      });
    }
    if (!data.cookieFlags.hasHttpOnly) {
      findings.push({
        title: 'Set-Cookie Missing Security Attribute: HttpOnly',
        severity: 'LOW',
        cwe: 'CWE-1004 (Sensitive Cookie Without HttpOnly Flag)',
        evidence: cookieEvidence,
        sourceModule: 'header-check',
        status: 'CONFIRMED',
      });
    }
    if (!data.cookieFlags.hasSameSite) {
      findings.push({
        title: 'Set-Cookie Missing Security Attribute: SameSite',
        severity: 'LOW',
        cwe: 'CWE-1275 (Sensitive Cookie with Improper SameSite Attribute)',
        evidence: cookieEvidence,
        sourceModule: 'header-check',
        status: 'CONFIRMED',
      });
    }
  }

  return findings;
}

export function extractCurlAuditHuntFindings(data: {
  url: string;
  status: number;
  cors: {
    headerPresent: boolean;
    allowOrigin: string;
    allowCredentials?: string;
    isWildcard?: boolean;
    credentialsEnabled?: boolean;
    isPermissive: boolean;
    assessment?: string;
  };
}): HuntFindingInput[] {
  if (!data.cors?.headerPresent || (!data.cors.isPermissive && !data.cors.credentialsEnabled)) {
    return [];
  }
  const severity: HuntSeverity = data.cors.credentialsEnabled ? 'HIGH' : 'MEDIUM';
  return [
    {
      title: `Permissive CORS Policy (${data.cors.allowOrigin || 'origin reflected'})`,
      severity,
      cwe: 'CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)',
      evidence: `URL=${data.url} | HTTP=${data.status} | ACAO=${data.cors.allowOrigin || 'none'} | ACAC=${data.cors.allowCredentials || 'none'} | ${data.cors.assessment || ''}`,
      sourceModule: 'curl-audit',
      status: 'POTENTIAL',
    },
  ];
}

export function extractSecretScanHuntFindings(matches: SecretMatch[], label: string): HuntFindingInput[] {
  return matches.map((m) => ({
    title: `Hardcoded ${m.type} at Line ${m.lineNumber} (${label})`,
    severity: m.severity,
    cwe: 'CWE-798 (Use of Hard-coded Credentials)',
    evidence: `Source=${label} | Line=${m.lineNumber} | Type=${m.type} | MaskedSnippet=${m.matchedSnippet}`,
    sourceModule: 'secret-scan',
    status: 'CONFIRMED',
  }));
}

export function extractJsReconHuntFindings(data: {
  target: string;
  scriptsScanned: number;
  apiEndpoints: string[];
  subdomains: string[];
  secretFindings: SecretMatch[];
}): HuntFindingInput[] {
  const findings: HuntFindingInput[] = [];
  for (const m of data.secretFindings) {
    findings.push({
      title: `Exposed Hardcoded Credential in JS Bundle (${m.type})`,
      severity: m.severity,
      cwe: 'CWE-798 (Use of Hard-coded Credentials)',
      evidence: `Target=${data.target} | Type=${m.type} | Line=${m.lineNumber} | Snippet=${m.matchedSnippet} | Desc=${m.description}`,
      sourceModule: 'js-recon',
      status: 'CONFIRMED',
    });
  }
  if (data.apiEndpoints.length > 0 || data.subdomains.length > 0) {
    findings.push({
      title: `JavaScript API Endpoint & Subdomain Inventory (${data.apiEndpoints.length} endpoints, ${data.subdomains.length} subdomains)`,
      severity: 'INFORMATIONAL',
      cwe: 'CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)',
      evidence: `Target=${data.target} | ScriptsScanned=${data.scriptsScanned} | Endpoints=${data.apiEndpoints.slice(0, 10).join(', ')} | Subdomains=${data.subdomains.join(', ')}`,
      sourceModule: 'js-recon',
      status: 'INFORMATIONAL',
    });
  }
  return findings;
}

export function extractCodeVulnHuntFindings(sinks: StaticSinkMatch[], label: string): HuntFindingInput[] {
  return sinks.map((s) => ({
    title: `${s.title} at Line ${s.lineNumber} (${label})`,
    severity: s.severity,
    cwe: s.cwe,
    evidence: `Source=${label} | Line=${s.lineNumber} | Snippet=${s.snippet}`,
    sourceModule: 'code-vuln',
    status: 'POTENTIAL',
  }));
}

export function extractCveLookupHuntFindings(
  query: string,
  activeMatches: OsvVulnerabilityRecord[],
): HuntFindingInput[] {
  return activeMatches.map((m) => {
    const scoreMatch = /\b(\d+(?:\.\d+)?)\b/.exec(m.cvss || '');
    const numericScore = scoreMatch && !m.cvss.startsWith('CVSS:') ? Number(scoreMatch[1]) : NaN;
    const severity: HuntSeverity =
      !Number.isNaN(numericScore) && numericScore >= 9.0
        ? 'CRITICAL'
        : !Number.isNaN(numericScore) && numericScore >= 7.0
          ? 'HIGH'
          : 'MEDIUM';
    return {
      title: `Active Unpatched Advisory ${m.id} (${query})`,
      severity,
      cwe: 'CWE-1395 (Dependency on Vulnerable Third-Party Component)',
      evidence: `Query=${query} | ID=${m.id} | CVSS=${m.cvss || 'UNKNOWN'} | Range=${m.affectedRange || 'UNKNOWN'} | Fixed=${m.fixedVersion || 'UNKNOWN'} | URL=${m.advisoryUrl}`,
      sourceModule: 'cve-lookup',
      status: 'CONFIRMED',
    };
  });
}

// === REMEDIATION CO-PILOT (DETERMINISTIC PRODUCTION PATCHES) ===

export function buildDeterministicRemediationPatch(finding: HuntFinding): HuntRemediationPatch {
  const combined = `${finding.cwe} ${finding.sourceModule} ${finding.title} ${finding.evidence}`.toLowerCase();

  if (finding.cwe.includes('CWE-89') || finding.sourceModule === 'sqli-audit' || combined.includes('sql injection')) {
    const paramMatch = /Param="([^"]+)"/i.exec(finding.evidence);
    const dbmsMatch = /DBMS=([^|]+)/i.exec(finding.evidence);
    const paramName = paramMatch ? paramMatch[1] : 'id';
    const rawDbms = (dbmsMatch ? dbmsMatch[1] : '').trim().toLowerCase();
    const quotedKey = JSON.stringify(paramName);
    const safeColumn = /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(paramName) ? paramName : 'target_column';

    let placeholder = '$1';
    let dbmsLabel = 'PostgreSQL ($1)';
    if (rawDbms.includes('mysql') || rawDbms.includes('mariadb') || rawDbms.includes('sqlite')) {
      placeholder = '?';
      dbmsLabel = rawDbms.includes('sqlite') ? 'SQLite (?)' : 'MySQL / MariaDB (?)';
    } else if (rawDbms.includes('mssql') || rawDbms.includes('sql server') || rawDbms.includes('tsql')) {
      placeholder = '@p1';
      dbmsLabel = 'Microsoft SQL Server (@p1)';
    } else if (rawDbms.includes('oracle') || rawDbms.includes('ora')) {
      placeholder = ':1';
      dbmsLabel = 'Oracle (:1)';
    }

    return {
      summary: `Replace string-concatenated SQL on parameter "${paramName}" with parameterized prepared statements (${dbmsLabel}) and strict Zod input validation.`,
      language: 'typescript',
      patchCode: `// BEFORE (Vulnerable - string concatenation):
// const rows = await db.query(\`SELECT * FROM items WHERE ${safeColumn} = '\${req.query[${quotedKey}]}'\`);

// AFTER (Secure - parameterized ${dbmsLabel} query + Zod validation):
import { z } from 'zod';

const inputSchema = z.object({
  [${quotedKey}]: z.string().trim().min(1).max(64).regex(/^[a-zA-Z0-9_-]+$/),
});

const parsed = inputSchema.safeParse(req.query);
if (!parsed.success) {
  return res.status(400).json({ error: 'Invalid query parameter.' });
}
const { rows } = await db.query(
  'SELECT id, name, category FROM items WHERE ${safeColumn} = ${placeholder}',
  [parsed.data[${quotedKey}]],
);`,
      verificationSteps: [
        `Re-run sqli-audit on the endpoint and confirm zero DBMS error signatures for "${paramName}".`,
        'Verify database user runs with least-privilege permissions (no DBA/DROP/FILE privileges).',
      ],
    };
  }

  if (finding.cwe.includes('CWE-693') || finding.sourceModule === 'header-check') {
    return {
      summary:
        'Deploy defense-in-depth HTTP security headers at your reverse proxy (Nginx/Apache) or application middleware (Express Helmet).',
      language: 'nginx',
      patchCode: `# === Nginx Virtual Host / Ingress Hardening ===
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; upgrade-insecure-requests" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
server_tokens off;

# === Express.js Equivalent (helmet v7+) ===
# import helmet from 'helmet';
# app.disable('x-powered-by');
# app.use(helmet({
#   contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"] } },
#   hsts: { maxAge: 63072000, includeSubDomains: true, preload: true },
# }));`,
      verificationSteps: [
        'Re-run `header-check <url>` in SuJu Term and confirm score improves toward 100/100.',
        'Test app routes in staging to ensure CSP directives do not block legitimate first-party scripts or fonts.',
      ],
    };
  }

  if (
    finding.cwe.includes('CWE-614') ||
    finding.cwe.includes('CWE-1004') ||
    finding.cwe.includes('CWE-1275') ||
    combined.includes('set-cookie')
  ) {
    return {
      summary: 'Enforce HttpOnly, Secure, and SameSite=Lax/Strict attributes on all session cookies.',
      language: 'typescript',
      patchCode: `// Express session / cookie hardening patch:
res.cookie('session_id', signedToken, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  path: '/',
  maxAge: 1000 * 60 * 60 * 8, // 8h
});`,
      verificationSteps: [
        'Inspect Set-Cookie response headers via `curl-audit <url>` and confirm HttpOnly; Secure; SameSite flags.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-798') || finding.sourceModule === 'secret-scan' || finding.sourceModule === 'js-recon') {
    return {
      summary:
        'Immediately revoke & rotate the exposed credential, migrate to environment variables or a secret manager, and purge from git history.',
      language: 'bash',
      patchCode: `# 1. Replace hardcoded secret in source code:
# - const API_KEY = "sk-...";
# + const API_KEY = process.env.SERVICE_API_KEY ?? '';
# + if (!API_KEY) throw new Error('Missing SERVICE_API_KEY env var');

# 2. Prevent future leaks in .gitignore:
echo -e ".env\n.env.local\n*.pem\n*.key" >> .gitignore

# 3. Rotate the exposed key at the provider dashboard, then purge git history:
git filter-repo --invert-paths --path .env`,
      verificationSteps: [
        'Confirm old credential is revoked at provider IAM/API console.',
        'Re-run `secret-scan <file>` to verify zero hardcoded secrets remain.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-538') || finding.sourceModule === 'dir-recon') {
    const pathMatch = /Path=([^|\s]+)/i.exec(finding.evidence) || /Exposed Sensitive Path:\s*(\S+)/i.exec(finding.title);
    const exposedPath = pathMatch ? pathMatch[1] : '/admin';
    const isDotfilePath = /\/\./.test(exposedPath) || /\.env|\.git/i.test(exposedPath);

    if (finding.cwe.includes('CWE-538') || isDotfilePath) {
      return {
        summary: 'Block external web server access to dotfiles (.env, .git), backup archives, and internal config artifacts.',
        language: 'nginx',
        patchCode: `# === Nginx: Deny dotfiles & sensitive metadata paths ===
location ~ /\\.(?!well-known) {
    deny all;
    return 404;
}

# === Apache (.htaccess / httpd.conf) ===
# <FilesMatch "^\\.(env|git|htaccess|htpasswd)">
#     Require all denied
# </FilesMatch>

# === Express.js static middleware ===
# app.use(express.static('public', { dotfiles: 'ignore', index: false }));`,
        verificationSteps: [
          'Re-run `dir-recon <url>` and confirm /.env and /.git/HEAD return HTTP 404 or 403.',
          'Rotate any credentials that were previously readable inside exposed .env or backup files.',
        ],
      };
    }

    const safeNginxPath = exposedPath.startsWith('/') ? exposedPath.replace(/[^a-zA-Z0-9/_.-]/g, '') : '/admin';
    return {
      summary: `Restrict public access to "${safeNginxPath}" using an explicit IP allowlist and authentication gate.`,
      language: 'nginx',
      patchCode: `# === Nginx: Explicit Path Access Control & IP Allowlist for ${safeNginxPath} ===
location ^~ ${safeNginxPath} {
    allow 10.0.0.0/8;        # Internal VPN / management network
    allow 192.168.1.0/24;    # Trusted office / bastion subnet
    deny all;                # Deny all untrusted public requests

    auth_request /_auth/verify;
    # Or disable endpoint publicly if unused:
    # return 403;
}`,
      verificationSteps: [
        `Re-run \`dir-recon <url>\` and confirm "${safeNginxPath}" returns HTTP 403 or 401 from untrusted public IPs.`,
      ],
    };
  }

  if (finding.cwe.includes('CWE-295') || finding.cwe.includes('CWE-297') || finding.cwe.includes('CWE-326') || finding.cwe.includes('CWE-298') || finding.sourceModule === 'ssl-check') {
    return {
      summary: 'Enforce TLS 1.2/1.3 with AEAD ciphers and renew/re-issue certificate including full intermediate chain and matching SANs.',
      language: 'nginx',
      patchCode: `# === Nginx Modern TLS 1.2 / 1.3 Hardening ===
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_stapling on;
ssl_stapling_verify on;

# Renew & include SANs via Certbot:
# certbot certonly --nginx -d example.com -d www.example.com --non-interactive --agree-tos`,
      verificationSteps: [
        'Re-run `ssl-check <domain>` and verify SAN=MATCHED, Chain=VALID, and TLSv1.3/TLSv1.2.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-1395') || finding.sourceModule === 'cve-lookup') {
    const fixedMatch = /Fixed=([^|\s]+)/i.exec(finding.evidence);
    const idMatch = /ID=([^|\s]+)/i.exec(finding.evidence);
    const queryMatch = /Query=([^|]+)/i.exec(finding.evidence);
    const pkg = queryMatch ? queryMatch[1].trim().split(/\s+/)[0] : '<package>';
    const pkgLower = pkg.toLowerCase();
    const advisoryId = idMatch ? idMatch[1] : 'advisory';
    const advisoryUpper = advisoryId.toUpperCase();
    const rawFixed = fixedMatch ? fixedMatch[1].trim() : 'UNKNOWN';
    const hasKnownFixed = Boolean(rawFixed && rawFixed.toUpperCase() !== 'UNKNOWN');
    const urlMatch = /URL=([^|\s]+)/i.exec(finding.evidence);
    const advisoryUrl = urlMatch ? urlMatch[1] : 'vendor security advisory';

    const osServerPkgs = new Set([
      'nginx', 'openssl', 'apache', 'httpd', 'openssh', 'postgresql', 'postgres',
      'mysql', 'mariadb', 'redis', 'curl', 'libcurl', 'sudo', 'glibc', 'zlib',
      'linux', 'haproxy', 'envoy', 'docker', 'containerd',
    ]);
    const pythonPkgs = new Set([
      'django', 'flask', 'fastapi', 'requests', 'urllib3', 'pydantic', 'pillow',
      'pyyaml', 'numpy', 'cryptography', 'jinja2', 'werkzeug', 'tornado',
      'aiohttp', 'sqlalchemy', 'celery', 'paramiko', 'boto3', 'scipy',
    ]);
    const npmPkgs = new Set([
      'express', 'lodash', 'axios', 'react', 'next', 'vite', 'webpack',
      'jsonwebtoken', 'minimist', 'semver', 'tar', 'ws', 'qs', 'body-parser',
      'cors', 'helmet', 'mongoose', 'sequelize', 'prisma', 'ejs', 'pug',
    ]);

    const isOsServer =
      osServerPkgs.has(pkgLower) ||
      /^(?:DEB|UBUNTU|DSA|USN|RHSA|ALSA|CVE-\d+-)/.test(advisoryUpper) && osServerPkgs.has(pkgLower);
    const isPython = pythonPkgs.has(pkgLower) || advisoryUpper.startsWith('PYSEC-');
    const isGo = advisoryUpper.startsWith('GO-');
    const isRust = advisoryUpper.startsWith('RUSTSEC-');
    const isNpm = npmPkgs.has(pkgLower);

    if (isOsServer) {
      const targetNote = hasKnownFixed ? `>= ${rawFixed}` : 'the vendor-verified patched distro release';
      return {
        summary: `Upgrade system/server package "${pkg}" to ${targetNote} to remediate ${advisoryId}.`,
        language: 'bash',
        patchCode: `# Advisory: ${advisoryId} (${advisoryUrl})
# Debian / Ubuntu (APT):
sudo apt-get update && apt-get policy ${pkg}
sudo apt-get install --only-upgrade ${pkg}${hasKnownFixed ? ` # Verify version >= ${rawFixed}` : ''}

# RHEL / Rocky / AlmaLinux (DNF):
# sudo dnf upgrade ${pkg} --advisory=${advisoryId}

# Alpine (APK):
# apk update && apk upgrade ${pkg}`,
        verificationSteps: [
          `Confirm installed "${pkg}" binary/package meets ${targetNote} (e.g. \`dpkg -l ${pkg}\` or \`${pkg} -v\`).`,
          `Re-run \`cve-lookup ${pkg} ${hasKnownFixed ? rawFixed : '<installed_version>'}\` to confirm Active Unpatched Advisories = 0.`,
        ],
      };
    }

    if (isPython) {
      const pipSpec = hasKnownFixed ? `${pkg}>=${rawFixed}` : pkg;
      return {
        summary: hasKnownFixed
          ? `Upgrade Python package "${pkg}" to >= ${rawFixed} to remediate ${advisoryId}.`
          : `Review ${advisoryId} (${advisoryUrl}) and pin a vendor-verified patched version of "${pkg}" in requirements.txt / pyproject.toml.`,
        language: 'bash',
        patchCode: hasKnownFixed
          ? `# Python (pip):
pip install --upgrade "${pipSpec}"
# Pin exact verified version in requirements.txt: ${pkg}==${rawFixed}`
          : `# Fixed version reported as UNKNOWN in OSV feed — verify upstream advisory before upgrading:
# Advisory: ${advisoryUrl}
pip index versions ${pkg}
# After verifying patched release <VER>:
# pip install "${pkg}==<VER>"`,
        verificationSteps: [
          `Confirm \`pip show ${pkg}\` and requirements.txt reflect ${hasKnownFixed ? `>= ${rawFixed}` : 'the vendor-verified patched version'}.`,
          `Re-run \`cve-lookup ${pkg} ${hasKnownFixed ? rawFixed : '<installed_version>'}\` to confirm Active Unpatched Advisories = 0.`,
        ],
      };
    }

    if (isGo) {
      return {
        summary: hasKnownFixed
          ? `Upgrade Go module "${pkg}" to >= ${rawFixed} to remediate ${advisoryId}.`
          : `Inspect Go vulnerability advisory ${advisoryId} (${advisoryUrl}) and pin a verified patched module version.`,
        language: 'bash',
        patchCode: hasKnownFixed
          ? `go get ${pkg}@v${rawFixed.replace(/^v/, '')} && go mod tidy && govulncheck ./...`
          : `# Verify patched release at ${advisoryUrl}, then pin explicit version (avoid blind @latest):
go list -m -versions ${pkg}
# go get ${pkg}@<verified_patched_tag> && go mod tidy`,
        verificationSteps: [
          `Run \`govulncheck ./...\` and confirm ${advisoryId} no longer triggers.`,
        ],
      };
    }

    if (isRust) {
      return {
        summary: hasKnownFixed
          ? `Upgrade Rust crate "${pkg}" to >= ${rawFixed} to remediate ${advisoryId}.`
          : `Inspect RustSec advisory ${advisoryId} (${advisoryUrl}) and pin a verified patched crate version in Cargo.toml.`,
        language: 'bash',
        patchCode: hasKnownFixed
          ? `cargo update -p ${pkg} --precise ${rawFixed} && cargo audit`
          : `# Review ${advisoryUrl} and pin verified crate version in Cargo.toml before running cargo update:
cargo audit`,
        verificationSteps: [
          `Confirm Cargo.lock pins "${pkg}" ${hasKnownFixed ? `>= ${rawFixed}` : 'at a patched version'} and \`cargo audit\` passes.`,
        ],
      };
    }

    if (isNpm) {
      return {
        summary: hasKnownFixed
          ? `Upgrade Node.js package "${pkg}" to >= ${rawFixed} to remediate ${advisoryId}.`
          : `Review ${advisoryId} (${advisoryUrl}) and pin a verified patched version of "${pkg}" (avoid deploying unpinned @latest).`,
        language: 'bash',
        patchCode: hasKnownFixed
          ? `npm install ${pkg}@${rawFixed} --save-exact && npm audit`
          : `# Fixed version is UNKNOWN — inspect advisory & release history before installing:
# Advisory: ${advisoryUrl}
npm view ${pkg} versions --json
# Once verified, pin explicitly:
# npm install ${pkg}@<verified_patched_version> --save-exact`,
        verificationSteps: [
          `Confirm package-lock.json pins "${pkg}" ${hasKnownFixed ? `>= ${rawFixed}` : 'to a verified patched version'}.`,
          `Re-run \`cve-lookup ${pkg} ${hasKnownFixed ? rawFixed : '<installed_version>'}\` to confirm Active Unpatched Advisories = 0.`,
        ],
      };
    }

    return {
      summary: hasKnownFixed
        ? `Upgrade "${pkg}" to pinned patched release >= ${rawFixed} to remediate ${advisoryId}.`
        : `Verify vendor security advisory ${advisoryId} (${advisoryUrl}) for "${pkg}" and upgrade to an explicitly pinned patched version (avoid unpinned @latest).`,
      language: 'bash',
      patchCode: hasKnownFixed
        ? `# Pin verified patched release >= ${rawFixed} in your ecosystem manifest:
# - Node.js (npm):     npm install ${pkg}@${rawFixed} --save-exact
# - Python (pip):      pip install "${pkg}==${rawFixed}"
# - Debian / Ubuntu:   sudo apt-get update && sudo apt-get install --only-upgrade ${pkg}`
        : `# Fixed version is UNKNOWN — inspect official advisory before upgrading (do not use blind @latest):
# Advisory: ${advisoryUrl}
# 1. Check vendor changelog / distro tracker for patched release of "${pkg}".
# 2. Pin the exact patched version in package-lock.json, requirements.txt, or OS package manifest.`,
      verificationSteps: [
        `Confirm dependency manifest pins "${pkg}" to ${hasKnownFixed ? `>= ${rawFixed}` : 'the vendor-verified patched version'}.`,
        `Re-run \`cve-lookup ${pkg} ${hasKnownFixed ? rawFixed : '<patched_version>'}\` to confirm Active Unpatched Advisories = 0.`,
      ],
    };
  }

  if (finding.cwe.includes('CWE-942') || finding.sourceModule === 'curl-audit') {
    return {
      summary: 'Restrict CORS Access-Control-Allow-Origin to an explicit trusted origin allowlist and avoid wildcard + credentials combinations.',
      language: 'typescript',
      patchCode: `// Express explicit CORS allowlist middleware:
const ALLOWED_ORIGINS = new Set([
  'https://app.example.com',
  'https://admin.example.com',
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
  }
  next();
});`,
      verificationSteps: [
        'Re-run `curl-audit <url>` and confirm untrusted Origin headers are not echoed in Access-Control-Allow-Origin.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-284') || finding.sourceModule === 'takeover-check') {
    return {
      summary: 'Remove dangling DNS CNAME records pointing to unclaimed third-party SaaS/cloud hosts or reclaim the target tenant resource.',
      language: 'bash',
      patchCode: `# 1. Audit & delete stale CNAME record at DNS provider / Terraform:
# - resource "aws_route53_record" "dangling_sub" { ... }

# 2. Verify DNS resolution after deprovisioning:
dig CNAME <subdomain> +short   # Should return NXDOMAIN / empty`,
      verificationSteps: [
        'Re-run `takeover-check <domain>` and verify 0 dangling CNAME takeover vectors remain.',
      ],
    };
  }

  if (
    finding.cwe.includes('CWE-94') ||
    combined.includes('dynamic code execution') ||
    combined.includes('eval(') ||
    combined.includes('new function(')
  ) {
    return {
      summary:
        'Eliminate dynamic code evaluation (eval / exec / new Function); replace with strict JSON parsing, ast.literal_eval(), or an explicit dispatch map.',
      language: 'typescript',
      patchCode: `// BEFORE (Vulnerable - arbitrary code evaluation):
// const result = eval(userExpression);
// const fn = new Function('ctx', userInput);

// AFTER (Secure - strict JSON parsing + explicit allowlisted dispatch map):
const payload = JSON.parse(rawInput) as { action?: string; value?: number };
const SAFE_ACTIONS: Record<string, (v: number) => number> = {
  double: (v) => v * 2,
  increment: (v) => v + 1,
};

const handler = payload.action ? SAFE_ACTIONS[payload.action] : undefined;
if (!handler) {
  throw new Error('Disallowed operation');
}
const result = handler(Number(payload.value) || 0);

// Python equivalent:
// import ast
// parsed = ast.literal_eval(raw_literal)  # Evaluates literals only, never arbitrary code`,
      verificationSteps: [
        'Re-run `code-vuln <file>` to confirm zero CWE-94 eval()/exec()/Function() sinks remain.',
      ],
    };
  }

  if (
    finding.cwe.includes('CWE-78') ||
    combined.includes('command injection') ||
    combined.includes('os.system') ||
    combined.includes('child_process.exec') ||
    combined.includes('execsync') ||
    combined.includes('shell_exec') ||
    combined.includes('shell=true')
  ) {
    return {
      summary: 'Eliminate shell interpolation by switching to argument-array process execution with shell: false and strict allowlisting.',
      language: 'python',
      patchCode: `# BEFORE (Vulnerable - shell command string concatenation):
# os.system("ls " + user_dir)

# AFTER (Secure - argument vector with shell=False + allowlist):
import os
import subprocess

safe_name = os.path.basename(user_dir)
if not safe_name.isalnum():
    raise ValueError("Invalid directory identifier")
subprocess.run(["ls", "--", safe_name], shell=False, check=True)`,
      verificationSteps: [
        'Re-run `code-vuln <file>` to verify zero CWE-78 sinks remain.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-79') || combined.includes('xss') || combined.includes('innerhtml')) {
    return {
      summary: 'Replace raw HTML DOM sinks with textContent/JSX auto-escaping or sanitize untrusted HTML with DOMPurify.',
      language: 'typescript',
      patchCode: `// BEFORE (Vulnerable DOM XSS):
// container.innerHTML = userInput;

// AFTER (Safe text binding or DOMPurify):
container.textContent = userInput;
// Or if rich HTML is strictly required:
// import DOMPurify from 'dompurify';
// container.innerHTML = DOMPurify.sanitize(userInput, { USE_PROFILES: { html: true } });`,
      verificationSteps: [
        'Re-run `code-vuln <file>` and test payloads like `<img src=x onerror=alert(1)>` render inertly as text.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-502') || combined.includes('deserialization')) {
    return {
      summary: 'Replace unsafe object deserialization (pickle.loads / yaml.load / unserialize) with strict JSON parsing or yaml.safe_load().',
      language: 'python',
      patchCode: `# BEFORE (Vulnerable - arbitrary object instantiation during deserialization):
# obj = pickle.loads(untrusted_bytes)
# cfg = yaml.load(untrusted_yaml, Loader=yaml.Loader)

# AFTER (Secure - safe data-only parser + schema validation):
import json
import yaml

obj = json.loads(untrusted_text)
cfg = yaml.safe_load(untrusted_yaml)  # Never use yaml.load() / yaml.unsafe_load()`,
      verificationSteps: [
        'Re-run `code-vuln <file>` to confirm zero CWE-502 deserialization sinks remain.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-918') || combined.includes('ssrf') || combined.includes('server-side request forgery')) {
    return {
      summary: 'Enforce strict HTTPS scheme + domain allowlists, block private/link-local/metadata IPs, and disable automatic cross-host redirects.',
      language: 'typescript',
      patchCode: `// Secure outbound URL validator against SSRF (CWE-918):
import { lookup } from 'node:dns/promises';
import net from 'node:net';

const ALLOWED_HOSTS = new Set(['api.example.com']);

function isPrivateOrMetadataIp(ip: string): boolean {
  return (
    ip === '127.0.0.1' || ip === '::1' ||
    ip.startsWith('10.') || ip.startsWith('192.168.') ||
    ip.startsWith('169.254.') || /^172\\.(1[6-9]|2\\d|3[01])\\./.test(ip)
  );
}

const parsed = new URL(userSuppliedUrl);
if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
  throw new Error('Blocked disallowed outbound target');
}
const { address } = await lookup(parsed.hostname);
if (net.isIP(address) && isPrivateOrMetadataIp(address)) {
  throw new Error('Blocked internal/metadata IP address');
}
const res = await fetch(parsed.toString(), { redirect: 'manual' });`,
      verificationSteps: [
        'Test http://169.254.169.254/latest/meta-data/ and http://127.0.0.1/ are rejected before making outbound requests.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-22') || combined.includes('path traversal')) {
    return {
      summary: 'Canonicalize user-supplied file paths with path.resolve() and verify strict containment inside an isolated base directory.',
      language: 'typescript',
      patchCode: `// Secure file access preventing directory traversal (CWE-22):
import fs from 'node:fs/promises';
import path from 'node:path';

const SAFE_BASE_DIR = path.resolve('/srv/app/uploads');
const safeName = path.basename(String(req.query.filename || ''));
const resolvedPath = path.resolve(SAFE_BASE_DIR, safeName);

if (!resolvedPath.startsWith(SAFE_BASE_DIR + path.sep)) {
  return res.status(403).json({ error: 'Invalid file path' });
}
const content = await fs.readFile(resolvedPath, 'utf8');`,
      verificationSteps: [
        'Confirm inputs containing `../`, `..\\`, or `%2e%2e%2f` return HTTP 403 and never escape `SAFE_BASE_DIR`.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-327') || combined.includes('weak cryptographic')) {
    return {
      summary: 'Migrate away from broken MD5/SHA-1 hashes to SHA-256/HMAC for integrity digests or Argon2id/bcrypt for password storage.',
      language: 'typescript',
      patchCode: `// Replace MD5/SHA-1 (CWE-327):
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';

// 1. Data integrity / token fingerprinting (use SHA-256 or HMAC-SHA256):
const digest = crypto.createHash('sha256').update(payload).digest('hex');

// 2. Password hashing (use Argon2id or bcrypt cost >= 12):
const passwordHash = await bcrypt.hash(plainPassword, 12);`,
      verificationSteps: [
        'Re-run `code-vuln <file>` to confirm zero `md5` or `sha1` calls remain.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-330') || combined.includes('math.random') || combined.includes('prng')) {
    return {
      summary: 'Replace predictable Math.random() calls with cryptographically secure randomness (crypto.randomBytes / crypto.getRandomValues).',
      language: 'typescript',
      patchCode: `// BEFORE (Vulnerable predictable PRNG):
// const token = Math.random().toString(36).slice(2);

// AFTER (CSPRNG - Node.js & Browser Web Crypto):
import crypto from 'node:crypto';

const token = crypto.randomBytes(32).toString('hex');
// Browser equivalent:
// const bytes = crypto.getRandomValues(new Uint8Array(32));`,
      verificationSteps: [
        'Re-run `code-vuln <file>` to verify zero `Math.random()` occurrences remain.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-451') || finding.sourceModule === 'phish-guard') {
    return {
      summary: 'Enforce anti-clickjacking headers (X-Frame-Options / frame-ancestors), strict redirect host allowlists, and domain-pinned verification.',
      language: 'nginx',
      patchCode: `# === Nginx: Prevent UI Redressing & Open-Redirect Phishing Abuse ===
add_header X-Frame-Options "DENY" always;
add_header Content-Security-Policy "frame-ancestors 'none'; form-action 'self'" always;

# Application rule: Never pass arbitrary external URLs to login redirects or userinfo (@) hosts:
# Validate returnUrl against allowlisted first-party origins before redirecting.`,
      verificationSteps: [
        'Verify untrusted redirect targets and iframe embeds are blocked by CSP `frame-ancestors` and server-side origin checks.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-200')) {
    return {
      summary: 'Minimize information disclosure by stripping server version banners, suppressing verbose errors, and gating sensitive routes.',
      language: 'nginx',
      patchCode: `# === Nginx & Express: Suppress Banner / Stack Disclosure (CWE-200) ===
server_tokens off;
proxy_hide_header X-Powered-By;

# Express production error handler (never expose raw stack traces to clients):
# app.disable('x-powered-by');
# app.use((err, _req, res, _next) => {
#   console.error(err);
#   res.status(500).json({ error: 'Internal server error' });
# });`,
      verificationSteps: [
        'Verify HTTP response headers omit version strings and error responses omit internal file paths or stack traces.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-290') || combined.includes('dmarc')) {
    return {
      summary: 'Publish an aligned SPF + DMARC policy TXT record in authoritative DNS to prevent domain spoofing.',
      language: 'dns',
      patchCode: `; Authoritative DNS Zone TXT Records
@       IN TXT "v=spf1 include:_spf.example.com -all"
_dmarc  IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; adkim=s; aspf=s"`,
      verificationSteps: [
        'Re-run `dig <domain> TXT` and verify `_dmarc` TXT record resolves publicly.',
      ],
    };
  }

  if (finding.cwe.includes('CWE-345') || combined.includes('dnssec')) {
    return {
      summary: 'Optional hardening: Enable DNSSEC zone signing and publish the DS record at the domain registrar.',
      language: 'dns',
      patchCode: `# Informational Hardening (Cloudflare / Route53 / Registrar DNS Panel):
# 1. Enable DNSSEC signing on authoritative DNS zone.
# 2. Copy generated DS record (Key Tag, Algorithm, Digest Type, Digest) to parent registrar.
# 3. Verify AD=1 & DS count > 0 via: dig <domain>`,
      verificationSteps: [
        'Run `dig <domain>` and verify DNSSEC Validation transitions to `SIGNED & VALIDATED`.',
      ],
    };
  }

  return {
    summary: `Apply least-privilege validation and defensive hardening for ${finding.title} grounded in the observed module telemetry.`,
    language: 'bash',
    patchCode: `# Evidence Reference: ${finding.evidence}
# Remediation Checklist:
# 1. Restrict external exposure / validate inputs against an explicit allowlist.
# 2. Apply vendor security patches and verify defense-in-depth controls.
# 3. Re-run \`${finding.sourceModule}\` to confirm remediation.`,
    verificationSteps: [
      `Re-run \`${finding.sourceModule}\` against the target and verify finding no longer reproduces.`,
    ],
  };
}

export function buildKaliHuntFixReport(
  session: HuntSession,
  targetFindings: HuntFinding[],
  failoverReason?: string,
): string {
  const modeLabel = failoverReason ? KALI_ENGINE_BADGE : KALI_MODE_BADGE;
  const failoverBanner = failoverReason
    ? `> **Auto-Failover Notice:** Upstream AI nodes unavailable (${failoverReason}). Remediation generated deterministically by **${KALI_ENGINE_BADGE}**.\n\n`
    : `> **Deterministic Co-Pilot Mode:** **${modeLabel}** — zero AI quota consumed.\n\n`;

  const patchesMd = targetFindings
    .map((f) => {
      const patch = buildDeterministicRemediationPatch(f);
      return (
        `### ${f.id} · [${f.severity}] ${f.title}\n` +
        `- **Status:** \`${f.status}\` · **CWE:** \`${f.cwe}\` · **Source:** \`${f.sourceModule}\`\n` +
        `- **Verified Evidence:** \`${f.evidence}\`\n` +
        `- **Fix Summary:** ${patch.summary}\n\n` +
        `\`\`\`${patch.language}\n${patch.patchCode}\n\`\`\`\n\n` +
        `**Post-Fix Verification:**\n` +
        patch.verificationSteps.map((v) => `- ${v}`).join('\n')
      );
    })
    .join('\n\n---\n\n');

  return (
    `## SuJu Term v1.7 Remediation Co-Pilot · ${session.target}\n` +
    `**Authorized Target:** \`${session.target}\` · **Findings Addressed:** \`${targetFindings.length}\`\n\n` +
    failoverBanner +
    `> ${AUTHORIZED_HUNT_SCOPE_NOTICE}\n\n` +
    patchesMd
  );
}

export function buildKaliHuntFullReport(
  session: HuntSession,
  failoverReason?: string,
): string {
  const counts: Record<HuntSeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };
  for (const f of session.findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  const actionableCount = counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW;
  const execSummary =
    actionableCount === 0
      ? `No confirmed or potential CRITICAL/HIGH/MEDIUM/LOW vulnerabilities are currently logged for \`${session.target}\` (${counts.INFORMATIONAL} informational hardening item(s) recorded).`
      : `Logged ${actionableCount} actionable finding(s) (CRITICAL=${counts.CRITICAL}, HIGH=${counts.HIGH}, MEDIUM=${counts.MEDIUM}, LOW=${counts.LOW}) plus ${counts.INFORMATIONAL} informational hardening item(s) for \`${session.target}\`.`;

  const findingsTable =
    session.findings.length === 0
      ? '_No verified findings captured yet in this hunt session._'
      : `| ID | Severity | Status | CWE | Source | Finding & Concrete Evidence |\n|---|---|---|---|---|---|\n` +
        session.findings
          .map(
            (f) =>
              `| ${f.id} | **${f.severity}** | ${f.status} | ${f.cwe} | ${f.sourceModule} | **${f.title.replace(/\|/g, '\\|')}** — \`${f.evidence.replace(/\|/g, '\\|').slice(0, 140)}\` (${f.timestamp}) |`,
          )
          .join('\n');

  const notesMd =
    session.notes.length === 0
      ? '_No manual researcher notes recorded._'
      : session.notes.map((n) => `- **${n.id}** (${n.timestamp}): ${n.text}`).join('\n');

  const fixSection =
    session.findings.length === 0
      ? '_No patches required; continue authorized reconnaissance and manual verification._'
      : session.findings
          .map((f) => {
            const p = buildDeterministicRemediationPatch(f);
            return (
              `#### ${f.id} — [${f.severity}] ${f.title}\n` +
              `- **Evidence:** \`${f.evidence}\`\n` +
              `- **Remediation:** ${p.summary}\n\n` +
              `\`\`\`${p.language}\n${p.patchCode}\n\`\`\`\n` +
              p.verificationSteps.map((s) => `- Verify: ${s}`).join('\n')
            );
          })
          .join('\n\n');

  return (
    `# Authorized Bug Bounty & Remediation Report: ${session.target}\n` +
    `**Session Started:** ${session.startedAt} · **Compiled:** ${new Date().toISOString()} · **Engine:** ${
      failoverReason ? KALI_ENGINE_BADGE : KALI_MODE_BADGE
    }\n\n` +
    `> ${AUTHORIZED_HUNT_SCOPE_NOTICE}\n\n` +
    `## 1. Executive Summary\n` +
    `${execSummary}\n\n` +
    `- **Severity Breakdown:** CRITICAL=${counts.CRITICAL} · HIGH=${counts.HIGH} · MEDIUM=${counts.MEDIUM} · LOW=${counts.LOW} · INFORMATIONAL=${counts.INFORMATIONAL}\n` +
    `- **Manual Researcher Notes:** ${session.notes.length}\n\n` +
    `## 2. Verified Findings & Evidence Ledger\n` +
    `${findingsTable}\n\n` +
    `## 3. Researcher Observations & PoC Notes\n` +
    `${notesMd}\n\n` +
    `## 4. Production Developer Fix Patches\n` +
    `${fixSection}\n\n` +
    `---\n` +
    `**Evidence-Lock Attestation:** All entries in this report originate exclusively from verified SuJu Term scanner telemetry and explicit operator notes. \`INFORMATIONAL\` hardening items remain strictly labeled as \`INFORMATIONAL\`.\n`
  );
}
