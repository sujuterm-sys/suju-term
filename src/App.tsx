import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  CornerDownLeft,
  Cpu,
  FileSearch,
  Heart,
  Lock,
  Play,
  Square,
  Terminal,
  Wrench,
  Zap,
} from 'lucide-react';
import { AiKeysModal } from './components/AiKeysModal.tsx';
import { ClassifiedEntryScreen } from './components/ClassifiedEntryScreen.tsx';
import { NanoEditor } from './components/NanoEditor.tsx';
import { SupportModal } from './components/SupportModal.tsx';
import { TerminalMarkdown } from './components/TerminalMarkdown.tsx';
import { vintageAudio } from './utils/vintageAudio.ts';
import {
  base64DecodeUtf8,
  base64EncodeUtf8,
  bytesToHex,
  crackHashWordlist,
  decodeJwtLocal,
  formatBase64OutputWithNotice,
  hashTextAll,
  hexDecodeUtf8,
} from './utils/cryptoTools.ts';
import {
  extractStringsFromBytes,
  inspectFileForensics,
  inspectFileStrings,
} from './utils/forensics.ts';
import {
  attributeDnsInfrastructure,
  buildStructuredReconFindings,
  isReservedDocumentationDomain,
  queryDnsDoH,
  queryHttpHeaders,
  querySubdomainsCrtSh,
  queryWhoisRdap,
  safeParseJsonResponse,
  summarizeSixModuleTelemetry,
  validateEvidenceTimestamp,
  verifyReportConsistency,
  enforceEvidenceSeverityCeiling,
} from './utils/osintClient.ts';
import {
  evaluatePhishGuardTarget,
  formatPhishRdapDisplay,
} from '../lib/dnsAndAttribution.ts';
import {
  buildAuthoritativeOsvTelemetrySummary,
  formatParsedVersionLabel,
  type OsvVulnerabilityRecord,
} from '../lib/cveEngine.ts';
import { AI_PROVIDERS, PROVIDER_BY_ID } from './config/providers.ts';
import {
  CACHED_BADGE_LABEL,
  ETHICAL_SYSTEM_DIRECTIVE,
  STANDARD_MAX_TOKENS,
  SYNTHESIS_MAX_TOKENS,
  checkAiVerifyCooldown,
  classifyConsensusOutcome,
  classifyTaskKind,
  extractCommandFlags,
  formatConsensusNodeSignalLabel,
  getMaxTokensCap,
  type AiTaskKind,
} from '../lib/aiRouterConfig.ts';
import {
  KALI_ENGINE_BADGE,
  KALI_MODE_BADGE,
  buildGenericKaliFallback,
  buildKaliAiVerifyFallback,
  buildKaliAutoReconReport,
  buildKaliBountyReportFallback,
  buildKaliCheatSheetResponse,
  buildKaliCodeVulnReport,
  buildKaliCveFallback,
  buildKaliDirReconReport,
  buildKaliJsReconReport,
  buildKaliHashIdFallback,
  buildKaliHeaderReport,
  buildKaliLogHunterFallback,
  buildKaliPassAuditFallback,
  buildKaliPhishReport,
  buildKaliPortScanReport,
  buildKaliSecretScanReport,
  buildKaliSqliReport,
  buildKaliSslReport,
  buildKaliTakeoverReport,
  scanCodeStaticSinks,
} from '../lib/kaliDeterministicEngine.ts';
import type {
  AiSettings,
  ProviderId,
  RoutingProfile,
  TerminalBlock,
  VfsNode,
} from './types/terminal.ts';
import {
  countActiveNodes,
  loadAiSettings,
  requestConsensusWithCache,
  saveAiSettings,
  streamAiResponse,
} from './utils/aiClient.ts';
import {
  detectLanguageFromFilename,
  LANGUAGE_CATALOG,
  resolveLanguageAlias,
  runBashScript,
  runCloudCompiler,
  runJavaScriptSandboxed,
  runPythonPyodide,
  type SupportedLanguage,
} from './utils/codeRunner.ts';
import {
  analyzeLogsLocal,
  analyzePasswordLocal,
  analyzePhishingLocal,
  identifyHashLocal,
} from './utils/localSecurity.ts';
import {
  SIMULATION_STARTER_FILES,
  formatDisplayCwd,
  getNodeAtPath,
  listDirEntries,
  loadVfs,
  makeDirAtPath,
  normalizePath,
  removeNodeAtPath,
  writeFileAtPath,
} from './utils/vfs.ts';
import { scanTextForSecrets } from './utils/secretScanner.ts';
import { getCurrentChallenge, submitCtfFlag } from './utils/ctfLab.ts';
import {
  AUTHORIZED_HUNT_SCOPE_NOTICE,
  HUNT_VAULT_STORAGE_KEY,
  type HuntCaptureScopeOptions,
  type HuntFindingInput,
  type HuntSession,
  addHuntScopeRule,
  addNoteToHuntSession,
  appendFindingsToHuntSession,
  buildKaliHuntFixReport,
  buildKaliHuntFullReport,
  checkHuntScope,
  clearHuntScopeRules,
  createHuntSession,
  excludeHuntScopeRule,
  extractAutoReconHuntFindings,
  extractCodeVulnHuntFindings,
  extractCurlAuditHuntFindings,
  extractCveLookupHuntFindings,
  extractDirReconHuntFindings,
  extractJsReconHuntFindings,
  extractHeaderCheckHuntFindings,
  extractPhishGuardHuntFindings,
  extractSecretScanHuntFindings,
  extractSqliAuditHuntFindings,
  extractSslCheckHuntFindings,
  extractTakeoverHuntFindings,
  getHuntReportFilename,
  listSavedHuntVaultProjects,
  loadHuntSession,
  loadHuntSessionFromVfs,
  normalizeHuntSession,
  normalizeHuntTarget,
  sanitizeTargetForFilename,
  saveAndArchiveHuntSessionToVfs,
  saveHuntSession,
  selectFindingsForFix,
  syncHuntSessionToVfs,
} from './utils/huntVault.ts';

const ALL_COMMANDS = [
  'help',
  'tools',
  'langs',
  'dig',
  'whois',
  'subdomains',
  'exiftool',
  'strings',
  'jwt-decode',
  'hash-crack',
  'base64',
  'hex',
  'url',
  'hash-gen',
  'headers',
  'gcc',
  'g++',
  'javac',
  'java',
  'python3',
  'python',
  'node',
  'bash',
  'sh',
  'go',
  'rustc',
  'php',
  'ruby',
  'ai',
  'ai-code',
  'ai-fix',
  'ai-gen',
  'ai-verify',
  'auto-recon',
  'bounty-report',
  'ai-build',
  'ai-keys',
  'ai-router',
  'kali-mode',
  'ai-recon',
  'phish-guard',
  'pass-audit',
  'code-vuln',
  'header-check',
  'payload-lab',
  'log-hunter',
  'hash-id',
  'cve-lookup',
  'cyber-mentor',
  'ls',
  'cd',
  'pwd',
  'cat',
  'nano',
  'run',
  'mkdir',
  'touch',
  'rm',
  'history',
  'whoami',
  'clear',
  'support',
  'donate',
  'ssl-check',
  'curl-audit',
  'secret-scan',
  'ctf-lab',
  'ctf-solve',
  'port-scan',
  'takeover-check',
  'dir-recon',
  'sqli-audit',
  'js-recon',
  'hunt',
];

const QUICK_BAR_COMMANDS: Array<{ label: string; cmd: string; autoRun: boolean }> = [
  { label: 'help', cmd: 'help', autoRun: true },
  { label: 'tools', cmd: 'tools', autoRun: true },
  { label: 'hunt', cmd: 'hunt ', autoRun: false },
  { label: 'hunt list', cmd: 'hunt list', autoRun: true },
  { label: 'langs', cmd: 'langs', autoRun: true },
  { label: 'auto-recon', cmd: 'auto-recon ', autoRun: false },
  { label: 'ls', cmd: 'ls', autoRun: true },
  { label: 'nano', cmd: 'nano', autoRun: true },
  { label: 'run', cmd: 'run', autoRun: true },
  { label: 'ai-code', cmd: 'ai-code ', autoRun: false },
  { label: 'ai-verify', cmd: 'ai-verify ', autoRun: false },
  { label: 'bounty-report', cmd: 'bounty-report ', autoRun: false },
  { label: 'ai-build', cmd: 'ai-build ', autoRun: false },
  { label: 'dig', cmd: 'dig ', autoRun: false },
  { label: 'whois', cmd: 'whois ', autoRun: false },
  { label: 'subdomains', cmd: 'subdomains ', autoRun: false },
  { label: 'exiftool', cmd: 'exiftool', autoRun: true },
  { label: 'strings', cmd: 'strings', autoRun: true },
  { label: 'jwt-decode', cmd: 'jwt-decode ', autoRun: false },
  { label: 'hash-crack', cmd: 'hash-crack ', autoRun: false },
  { label: 'headers', cmd: 'headers ', autoRun: false },
  { label: 'ai-keys', cmd: 'ai-keys', autoRun: true },
  { label: 'support', cmd: 'support', autoRun: true },
  { label: 'ai-recon', cmd: 'ai-recon ', autoRun: false },
  { label: 'clear', cmd: 'clear', autoRun: true },
  { label: 'cyber-mentor', cmd: 'cyber-mentor ', autoRun: false },
  { label: 'code-vuln', cmd: 'code-vuln ', autoRun: false },
];

function uid(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

function extractFirstCodeBlock(markdown: string): string | null {
  const closedMatch = markdown.match(/```(?:[a-zA-Z0-9_+-]*)[ \t]*\r?\n([\s\S]*?)```/);
  if (closedMatch) {
    return closedMatch[1].replace(/\r?\n$/, '');
  }
  const openMatch = markdown.match(/```(?:[a-zA-Z0-9_+-]*)[ \t]*\r?\n([\s\S]+)$/);
  if (openMatch) {
    return openMatch[1].replace(/\r?\n?`{1,2}$/, '').replace(/\r?\n$/, '');
  }
  return null;
}

export default function App() {
  const [vfs, setVfs] = useState<VfsNode>(() => loadVfs());
  const vfsRef = useRef<VfsNode>(vfs);
  useEffect(() => {
    vfsRef.current = vfs;
  }, [vfs]);

  const mutateVfs = useCallback(
    (
      op: (root: VfsNode) => { ok: boolean; root: VfsNode; error?: string },
    ): { ok: boolean; error?: string } => {
      const immediate = op(vfsRef.current);
      if (!immediate.ok) {
        return { ok: false, error: immediate.error };
      }
      vfsRef.current = immediate.root;
      setVfs((currVfs) => {
        const res = op(currVfs);
        if (res.ok) {
          vfsRef.current = res.root;
          return res.root;
        }
        return currVfs;
      });
      return { ok: true };
    },
    [],
  );

  const [cwd, setCwd] = useState<string>('/');
  const [aiSettings, setAiSettings] = useState<AiSettings>(() => loadAiSettings());
  const [serverNodes, setServerNodes] = useState<Partial<Record<ProviderId, boolean>>>({
    pollinations: true,
  });

  const [blocks, setBlocks] = useState<TerminalBlock[]>([]);
  const [input, setInput] = useState<string>('');
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const [activeStreamNode, setActiveStreamNode] = useState<ProviderId | null>(null);
  const [kaliMode, setKaliMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('suju_term_kali_mode_v1') === 'true';
    } catch {
      return false;
    }
  });

  const updateKaliMode = useCallback((next: boolean) => {
    setKaliMode(next);
    try {
      localStorage.setItem('suju_term_kali_mode_v1', next ? 'true' : 'false');
    } catch {
      // ignore storage errors
    }
  }, []);

  const [huntSession, setHuntSession] = useState<HuntSession | null>(() => loadHuntSession());
  const huntSessionRef = useRef<HuntSession | null>(huntSession);

  const persistHuntSession = useCallback((next: HuntSession | null) => {
    const normalizedNext = next ? normalizeHuntSession(next) : null;
    huntSessionRef.current = normalizedNext;
    setHuntSession(normalizedNext);
    saveHuntSession(normalizedNext);
    if (normalizedNext) {
      vfsRef.current = syncHuntSessionToVfs(vfsRef.current, normalizedNext);
      setVfs((currVfs) => {
        const synced = syncHuntSessionToVfs(currVfs, normalizedNext);
        vfsRef.current = synced;
        return synced;
      });
    }
  }, []);

  useEffect(() => {
    if (huntSession) {
      const synced = syncHuntSessionToVfs(vfsRef.current, huntSession);
      vfsRef.current = synced;
      setVfs(synced);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const [isUnlocked, setIsUnlocked] = useState<boolean>(false);
  const [showKeysModal, setShowKeysModal] = useState<boolean>(false);
  const [showSupportModal, setShowSupportModal] = useState<boolean>(false);
  const [isAutoSupportPrompt, setIsAutoSupportPrompt] = useState<boolean>(false);
  const [editorState, setEditorState] = useState<{
    filename: string;
    absPath: string;
    content: string;
  } | null>(null);

  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const pendingForensicModeRef = useRef<'exiftool' | 'strings'>('exiftool');
  const lastAiVerifyAtRef = useRef<number>(0);
  const aiVerifyInFlightRef = useRef<boolean>(false);

  useEffect(() => {
    if (isUnlocked) {
      requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
    }
  }, [isUnlocked]);

  useEffect(() => {
    fetch('/api/health')
      .then((r) => safeParseJsonResponse<{ serverNodes?: Partial<Record<ProviderId, boolean>> }>(r, 'Health API'))
      .then((parsed) => {
        if (parsed.ok && parsed.data?.serverNodes) {
          setServerNodes({ ...parsed.data.serverNodes, pollinations: true });
        }
      })
      .catch(() => {
        // ignore health check errors on boot
      });
  }, []);

  useEffect(() => {
    try {
      const FIRST_SEEN_KEY = 'suju_term_first_seen_v1';
      const SUPPORT_SHOWN_KEY = 'suju_term_support_shown_v1';
      const now = Date.now();
      const storedFirstSeen = localStorage.getItem(FIRST_SEEN_KEY);
      if (!storedFirstSeen) {
        localStorage.setItem(FIRST_SEEN_KEY, String(now));
      } else {
        const firstSeen = Number(storedFirstSeen);
        const FOUR_DAYS_MS = 4 * 24 * 60 * 60 * 1000;
        const alreadyShown = localStorage.getItem(SUPPORT_SHOWN_KEY);
        if (!alreadyShown && now - firstSeen >= FOUR_DAYS_MS) {
          const timer = setTimeout(() => {
            setIsAutoSupportPrompt(true);
            setShowSupportModal(true);
            localStorage.setItem(SUPPORT_SHOWN_KEY, 'true');
          }, 2000);
          return () => clearTimeout(timer);
        }
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  useEffect(() => {
    const el = scrollContainerRef.current;
    if (el) {
      el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
    }
  }, [blocks]);

  const activeNodeCount = useMemo(
    () => countActiveNodes(aiSettings, serverNodes),
    [aiSettings, serverNodes],
  );

  const routerBadgeLabel = useMemo(() => {
    if (isStreaming && activeStreamNode) {
      return `AI: ${PROVIDER_BY_ID[activeStreamNode].shortName} [Live]`;
    }
    if (aiSettings.mode === 'auto') {
      return `AI: Auto-Router [${activeNodeCount}/${AI_PROVIDERS.length} Free Nodes]`;
    }
    return `AI: ${PROVIDER_BY_ID[aiSettings.mode].shortName} [${activeNodeCount}/${AI_PROVIDERS.length}]`;
  }, [aiSettings.mode, activeNodeCount, isStreaming, activeStreamNode]);

  const compactRouterBadgeLabel = useMemo(() => {
    if (isStreaming && activeStreamNode) {
      return `${PROVIDER_BY_ID[activeStreamNode].shortName} [Live]`;
    }
    if (aiSettings.mode === 'auto') {
      return `AI: Auto [${activeNodeCount}/${AI_PROVIDERS.length}]`;
    }
    return `${PROVIDER_BY_ID[aiSettings.mode].shortName} [${activeNodeCount}/${AI_PROVIDERS.length}]`;
  }, [aiSettings.mode, activeNodeCount, isStreaming, activeStreamNode]);

  const appendBlock = useCallback((block: Omit<TerminalBlock, 'id' | 'timestamp'>) => {
    const id = uid();
    setBlocks((prev) => [
      ...prev,
      {
        ...block,
        id,
        timestamp: Date.now(),
      },
    ]);
    return id;
  }, []);

  const updateBlock = useCallback((id: string, updater: (prev: TerminalBlock) => TerminalBlock) => {
    setBlocks((prev) => prev.map((b) => (b.id === id ? updater(b) : b)));
  }, []);

  const captureIntoActiveHuntVault = useCallback(
    (candidates: HuntFindingInput[], scopeOptions?: HuntCaptureScopeOptions) => {
      const active = huntSessionRef.current;
      if (!active || candidates.length === 0) return;
      const res = appendFindingsToHuntSession(active, candidates, scopeOptions);
      if (res.rejectedCrossTarget > 0 && res.added.length === 0) {
        appendBlock({
          kind: 'text',
          tone: 'muted',
          content: `[VAULT] Skipped capture for "${scopeOptions?.target || 'scan target'}" — active hunt session is scoped to "${active.target}"${
            scopeOptions?.isLocalArtifact ? ' (re-run with --vault to attach local/package findings).' : '.'
          }`,
        });
        return;
      }
      if (res.added.length === 0) return;
      persistHuntSession(res.session);
      appendBlock({
        kind: 'text',
        tone: 'success',
        content: `[VAULT] Logged ${res.added.length} verified finding(s) to active hunt session (${res.session.target}).`,
      });
    },
    [persistHuntSession, appendBlock],
  );

  const checkActiveHuntScopeGuard = useCallback(
    (rawTarget: string): boolean => {
      const active = huntSessionRef.current;
      if (!active) return true;
      const check = checkHuntScope(active, rawTarget);
      if (check.allowed) return true;
      appendBlock({
        kind: 'text',
        tone: 'error',
        content: `[SCOPE GUARD BLOCKED] Target "${check.host}" is outside the authorized scope for active hunt (${active.target}). Run 'hunt scope' to check rules, 'hunt scope add <domain>' to allow, or 'hunt resume <domain>' to switch projects.`,
      });
      return false;
    },
    [appendBlock],
  );

  const runAiTask = useCallback(
    async (opts: {
      title: string;
      profile: RoutingProfile;
      taskKind?: AiTaskKind;
      maxTokens?: number;
      noCache?: boolean;
      noAi?: boolean;
      systemPrompt: string;
      userPrompt: string;
      deterministicFallback?: (failoverReason?: string) => string;
      sanitizeOutput?: (rawText: string) => string;
      onCompleteText?: (fullText: string, blockId: string) => void;
    }) => {
      const parsedFlag = extractCommandFlags(opts.userPrompt);
      const effectivePrompt =
        opts.noCache !== undefined || opts.noAi !== undefined
          ? opts.userPrompt
          : parsedFlag.cleaned || opts.userPrompt;
      const effectiveNoCache = opts.noCache ?? parsedFlag.noCache;
      const effectiveNoAi = Boolean(kaliMode || opts.noAi || parsedFlag.noAi);
      const effectiveTaskKind = opts.taskKind || 'audit';
      const effectiveMaxTokens = opts.maxTokens || getMaxTokensCap(effectiveTaskKind);

      if (effectiveNoAi) {
        const detText =
          opts.deterministicFallback?.() ??
          buildGenericKaliFallback({ title: opts.title, userPrompt: effectivePrompt });
        const blockId = appendBlock({
          kind: 'ai',
          title: opts.title,
          content: detText,
          isStreaming: false,
          providerBadge: KALI_MODE_BADGE,
          failoverNotes: ['Deterministic offline Kali analyzer active — 0 external AI tokens consumed.'],
        });
        opts.onCompleteText?.(detText, blockId);
        return;
      }

      abortControllerRef.current?.abort();
      const controller = new AbortController();
      abortControllerRef.current = controller;

      setIsStreaming(true);
      setActiveStreamNode(null);

      const blockId = appendBlock({
        kind: 'ai',
        title: opts.title,
        content: '',
        isStreaming: true,
        failoverNotes: [],
      });

      let accumulated = '';
      try {
        const meta = await streamAiResponse({
          prompt: effectivePrompt,
          systemPrompt: opts.systemPrompt,
          profile: opts.profile,
          taskKind: effectiveTaskKind,
          maxTokens: effectiveMaxTokens,
          noCache: effectiveNoCache,
          settings: aiSettings,
          signal: controller.signal,
          onNodeSelected: (provider) => {
            setActiveStreamNode(provider);
            updateBlock(blockId, (b) => ({
              ...b,
              providerBadge: `${PROVIDER_BY_ID[provider].shortName} · ${PROVIDER_BY_ID[provider].model}`,
            }));
          },
          onFailover: (from, to, reason) => {
            const note = `${from} unavailable (${reason.slice(0, 70)})${to ? ` -> switched to ${to}` : ''}`;
            updateBlock(blockId, (b) => ({
              ...b,
              failoverNotes: [...(b.failoverNotes || []), note],
            }));
          },
          onDelta: (chunk) => {
            accumulated += chunk;
            updateBlock(blockId, (b) => ({
              ...b,
              content: accumulated,
            }));
          },
        });

        const finalContent = opts.sanitizeOutput ? opts.sanitizeOutput(accumulated) : accumulated;
        updateBlock(blockId, (b) => ({
          ...b,
          content: finalContent,
          isStreaming: false,
          providerBadge: meta.cached
            ? `${PROVIDER_BY_ID[meta.provider]?.shortName || meta.provider} · ${meta.cacheBadge || CACHED_BADGE_LABEL}`
            : `${meta.failoverChain.length > 0 ? 'Backup: ' : ''}${PROVIDER_BY_ID[meta.provider].shortName}${
                meta.model ? ` (${meta.model})` : ''
              }${meta.failoverChain.length > 0 ? ' [Failover]' : ''}`,
        }));
        opts.onCompleteText?.(finalContent, blockId);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'AI request failed.';
        if (controller.signal.aborted) {
          updateBlock(blockId, (b) => ({
            ...b,
            isStreaming: false,
            content: accumulated ? `${accumulated}\n\n[Interrupted by user]` : '[Interrupted by user]',
          }));
        } else {
          const detText =
            opts.deterministicFallback?.(msg) ??
            buildGenericKaliFallback({
              title: opts.title,
              userPrompt: effectivePrompt,
              failoverReason: msg,
            });
          updateBlock(blockId, (b) => ({
            ...b,
            isStreaming: false,
            tone: undefined,
            providerBadge: KALI_ENGINE_BADGE,
            failoverNotes: [
              ...(b.failoverNotes || []),
              `All 5 AI nodes failed (${msg.slice(0, 75)}) -> failed over to ${KALI_ENGINE_BADGE}`,
            ],
            content: detText,
          }));
          opts.onCompleteText?.(detText, blockId);
        }
      } finally {
        setIsStreaming(false);
        setActiveStreamNode(null);
      }
    },
    [aiSettings, kaliMode, appendBlock, updateBlock],
  );

  const openNanoForFile = useCallback(
    (rawTarget?: string) => {
      const targetName = (rawTarget || '').trim() || 'custom_script.py';
      const absPath = normalizePath(cwd, targetName);
      const existing = getNodeAtPath(vfsRef.current, absPath);
      if (existing && existing.type === 'dir') {
        appendBlock({
          kind: 'text',
          tone: 'error',
          content: `nano: ${targetName} is a directory.`,
        });
        return;
      }
      const displayName = absPath.split('/').pop() || targetName;
      setEditorState({
        filename: displayName,
        absPath,
        content: existing?.content ?? '',
      });
    },
    [cwd, appendBlock],
  );


  const executeVfsScript = useCallback(
    async (
      rawTarget: string,
      overrideCode?: string,
      explicitLang?: SupportedLanguage,
    ): Promise<boolean> => {
      const target = rawTarget.trim();
      const absPath = normalizePath(cwd, target);
      const node = getNodeAtPath(vfsRef.current, absPath);
      let code = overrideCode ?? node?.content;
      let resolvedLang = explicitLang || detectLanguageFromFilename(target)?.id;
      let resolvedSourceName = absPath.split('/').pop() || target;

      // Support executing compiled VFS binary/class markers (e.g., `./port_check` or `java PacketSim`)
      if (code && code.startsWith('#!SUJU-BIN:')) {
        try {
          const meta = JSON.parse(code.slice('#!SUJU-BIN:'.length)) as {
            lang: SupportedLanguage;
            sourcePath: string;
          };
          const srcNode = getNodeAtPath(vfsRef.current, meta.sourcePath);
          if (!srcNode || srcNode.type !== 'file') {
            appendBlock({
              kind: 'text',
              tone: 'error',
              content: `exec: source file "${meta.sourcePath}" missing for binary "${target}". Recompile first.`,
            });
            return false;
          }
          code = srcNode.content || '';
          resolvedLang = meta.lang;
          resolvedSourceName = meta.sourcePath.split('/').pop() || resolvedSourceName;
        } catch {
          // fall through
        }
      }

      if (code === undefined || (node && node.type === 'dir')) {
        appendBlock({
          kind: 'text',
          tone: 'error',
          content: `run: cannot execute "${target}" — file not found in ${formatDisplayCwd(cwd)}.`,
        });
        return false;
      }

      if (!resolvedLang) {
        appendBlock({
          kind: 'text',
          tone: 'warning',
          content: `run: unsupported extension for "${target}". Supported: .c, .cpp, .java, .py, .js, .sh, .go, .rs, .php, .rb (run "langs" for details).`,
        });
        return false;
      }

      const langSpec = LANGUAGE_CATALOG.find((l) => l.id === resolvedLang);

      const outBlockId = appendBlock({
        kind: 'code-output',
        title: `Executing ${target} (${langSpec?.label || resolvedLang} · ${langSpec?.runtimeMode || 'Sandbox'})`,
        content: '',
        isStreaming: true,
      });

      const lines: string[] = [];
      const pushLine = (line: string, isErr = false) => {
        lines.push(isErr ? `[stderr] ${line}` : line);
        updateBlock(outBlockId, (b) => ({
          ...b,
          content: lines.join('\n'),
        }));
      };

      const vfsCtx = {
        cwdDisplay: formatDisplayCwd(cwd),
        listFiles: () => {
          const dirNode = getNodeAtPath(vfsRef.current, cwd);
          return (dirNode ? listDirEntries(dirNode) : []).map((e) =>
            e.type === 'dir' ? `${e.name}/` : e.name,
          );
        },
        readFile: (name: string) => {
          const fNode = getNodeAtPath(vfsRef.current, normalizePath(cwd, name));
          return fNode && fNode.type === 'file' ? fNode.content || '' : null;
        },
      };

      let res: { ok: boolean; durationMs: number };
      if (resolvedLang === 'python') {
        res = await runPythonPyodide(code, pushLine, (status) => pushLine(`[runtime] ${status}`));
      } else if (resolvedLang === 'javascript') {
        res = await runJavaScriptSandboxed(code, pushLine);
      } else if (resolvedLang === 'bash') {
        res = await runBashScript(code, vfsCtx, pushLine, (status) =>
          pushLine(`[runtime] ${status}`),
        );
      } else {
        res = await runCloudCompiler(resolvedLang, code, pushLine, (status) =>
          pushLine(`[runtime] ${status}`),
        );
      }

      updateBlock(outBlockId, (b) => ({
        ...b,
        isStreaming: false,
        tone: res.ok ? 'success' : 'error',
        content:
          lines.length > 0
            ? `${lines.join('\n')}\n\n[exit ${res.ok ? '0' : '1'} · ${res.durationMs}ms]`
            : `[No output produced · exit ${res.ok ? '0' : '1'} · ${res.durationMs}ms]`,
      }));
      return res.ok;
    },
    [cwd, appendBlock, updateBlock],
  );

  const compileToVfsArtifact = useCallback(
    async (
      compilerName: 'gcc' | 'g++' | 'rustc' | 'javac',
      lang: SupportedLanguage,
      sourceFile: string,
      outputArtifact: string,
    ): Promise<boolean> => {
      const absSrc = normalizePath(cwd, sourceFile);
      const srcNode = getNodeAtPath(vfsRef.current, absSrc);
      if (!srcNode || srcNode.type !== 'file') {
        appendBlock({
          kind: 'text',
          tone: 'error',
          content: `${compilerName}: ${sourceFile}: No such file in ${formatDisplayCwd(cwd)}`,
        });
        return false;
      }

      const outBlockId = appendBlock({
        kind: 'code-output',
        title: `${compilerName} ${sourceFile} -> ${outputArtifact}`,
        content: `Invoking ${compilerName} compiler...`,
        isStreaming: true,
      });

      const lines: string[] = [];
      const pushLine = (line: string, isErr = false) => {
        lines.push(isErr ? `[stderr] ${line}` : line);
        updateBlock(outBlockId, (b) => ({
          ...b,
          content: lines.join('\n'),
        }));
      };

      const res = await runCloudCompiler(lang, srcNode.content || '', pushLine);

      if (res.ok) {
        const absOut = normalizePath(cwd, outputArtifact);
        const marker = `#!SUJU-BIN:${JSON.stringify({
          lang,
          sourcePath: absSrc,
          compiledBy: compilerName,
          compiledAt: Date.now(),
        })}`;
        mutateVfs((currVfs) => writeFileAtPath(currVfs, absOut, marker));
      }

      const runHint =
        compilerName === 'javac'
          ? `java ${outputArtifact.replace(/\.class$/i, '')}`
          : `./${outputArtifact}`;

      updateBlock(outBlockId, (b) => ({
        ...b,
        isStreaming: false,
        tone: res.ok ? 'success' : 'error',
        content: res.ok
          ? `${lines.filter((l) => l.startsWith('[compiler')).join('\n') || `${compilerName}: build succeeded`}\n[output artifact] ${outputArtifact} created in ${formatDisplayCwd(cwd)}\n[next] Run "${runHint}" to execute.`
          : `${lines.join('\n')}\n\n[${compilerName} exited with status 1 · ${res.durationMs}ms]`,
      }));
      return res.ok;
    },
    [cwd, mutateVfs, appendBlock, updateBlock],
  );

  const executeCommand = useCallback(
    async (rawInput: string) => {
      const trimmed = rawInput.trim();
      if (!trimmed) return;

      setCmdHistory((prev) => [trimmed, ...prev.filter((c) => c !== trimmed)].slice(0, 60));
      setHistoryIdx(-1);

      appendBlock({
        kind: 'command',
        cwd: formatDisplayCwd(cwd),
        commandText: trimmed,
        content: trimmed,
      });

      // Handle simple `echo "..." > file` redirection
      const echoRedirect = trimmed.match(/^echo\s+([\s\S]+?)\s*>\s*([^\s]+)$/);
      if (echoRedirect) {
        const text = echoRedirect[1].replace(/^["']|["']$/g, '');
        const fileTarget = normalizePath(cwd, echoRedirect[2]);
        const res = mutateVfs((currVfs) => writeFileAtPath(currVfs, fileTarget, text + '\n'));
        if (res.ok) {
          appendBlock({ kind: 'text', tone: 'success', content: `Wrote ${echoRedirect[2]}` });
        } else {
          appendBlock({ kind: 'text', tone: 'error', content: res.error || 'Write failed.' });
        }
        return;
      }

      // Support chained compile && run (e.g., "gcc port_check.c -o port_check && ./port_check" or "javac PacketSim.java && java PacketSim")
      if (/^(gcc|g\+\+|javac|rustc)\b[\s\S]+\s&&\s/.test(trimmed)) {
        const segments = trimmed.split(/\s*&&\s*/).map((s) => s.trim()).filter(Boolean);
        for (const seg of segments) {
          // eslint-disable-next-line no-await-in-loop
          await executeCommand(seg);
        }
        return;
      }

      const firstSpace = trimmed.search(/\s/);
      const cmd = (firstSpace === -1 ? trimmed : trimmed.slice(0, firstSpace)).toLowerCase();
      const rest = firstSpace === -1 ? '' : trimmed.slice(firstSpace + 1).trim();

      // Handle direct `./binary` execution for compiled C, C++, and Rust artifacts in browser VFS mode
      if (cmd.startsWith('./') && cmd.length > 2) {
        const binName = cmd.slice(2);
        const absBin = normalizePath(cwd, binName);
        const binNode = getNodeAtPath(vfsRef.current, absBin);
        if (!binNode || binNode.type !== 'file') {
          appendBlock({
            kind: 'text',
            tone: 'error',
            content: `bash: ${cmd}: No such file in ${formatDisplayCwd(cwd)}`,
          });
          return;
        }
        await executeVfsScript(binName);
        return;
      }

      switch (cmd) {
        case 'clear': {
          setBlocks([]);
          return;
        }

        case 'help': {
          appendBlock({
            kind: 'table',
            title: '[REAL LIVE TOOLS] — Live OSINT, Forensics & Crypto',
            content: 'Zero-mock browser & live public API tools:',
            tableRows: [
              { label: 'dig <domain> [type]', value: 'Live DNS-over-HTTPS (A, AAAA, MX, NS, TXT)', tone: 'accent' },
              { label: 'whois <domain>', value: 'Live RDAP registrar, creation/expiry & nameservers', tone: 'accent' },
              { label: 'subdomains <domain>', value: 'Certificate Transparency (crt.sh) subdomain discovery', tone: 'accent' },
              { label: 'ssl-check <domain>', value: 'Direct live TLS/SSL handshake & X.509 certificate auditor', tone: 'accent' },
              { label: 'curl-audit <url>', value: 'Live HTTP endpoint probe, redirect hops, latency & CORS audit', tone: 'accent' },
              { label: 'secret-scan <file|txt>', value: 'Detect 20+ hardcoded API keys & credentials with exact lines', tone: 'accent' },
              { label: 'port-scan <host>', value: 'Nmap-style TCP port probe on 15 public service ports (SSRF-guarded)', tone: 'accent' },
              { label: 'takeover-check <domain>', value: 'Audits subdomains for dangling CNAME takeover vectors', tone: 'accent' },
              { label: 'dir-recon <url>', value: 'Probes public sensitive paths (/robots.txt, /.env, /.git/HEAD)', tone: 'accent' },
              { label: 'js-recon <url>', value: 'Passive JS bundle recon for API endpoints, subdomains & hardcoded secrets', tone: 'accent' },
              { label: 'sqli-audit <url>', value: 'Safe non-destructive SQL Injection & parameter error signature auditor', tone: 'accent' },
              { label: 'ctf-lab / ctf-solve', value: 'Interactive terminal CTF practice challenge with SUJU{...} flag', tone: 'accent' },
              { label: 'exiftool', value: 'Pick image/file to extract real EXIF, camera & GPS data', tone: 'accent' },
              { label: 'strings [file]', value: 'Pick binary/file (or VFS file) for ASCII/UTF-16 + IOCs', tone: 'accent' },
              { label: 'jwt-decode <token>', value: 'Offline JWT Header, Payload & expiration check', tone: 'accent' },
              { label: 'hash-crack <hash>', value: 'Real-time Web Crypto MD5/SHA dictionary cracker', tone: 'accent' },
              { label: 'base64 <enc|dec> <txt>', value: 'UTF-8 Base64 encode/decode (also: hex, url)', tone: 'accent' },
              { label: 'hash-gen <text>', value: 'Real MD5, SHA-1/256/384/512, Base64, Hex & URL hashes', tone: 'accent' },
              { label: 'headers <url>', value: 'Live HTTP security headers + tech audit + AI brief', tone: 'accent' },
            ],
          });
          appendBlock({
            kind: 'table',
            title: '[10 AI SECURITY ENGINES] — 5-AI Free Multi-Engine Router',
            content: 'Streamed via 5-AI router (Groq, OpenRouter, Cohere, Cloudflare, Pollinations) with automatic failover:',
            tableRows: [
              { label: 'ai <question> [--no-ai]', value: 'Zero-key-first Q&A (30m cache · offline cheat-sheet with --no-ai)', tone: 'accent' },
              { label: 'kali-mode [on|off|status]', value: 'Toggle pure offline Kali-Deterministic pentest engine (0 AI quota)', tone: 'accent' },
              { label: 'ai-recon <domain>', value: 'Live DNS/RDAP + AI/Kali OSINT & attack-surface report', tone: 'accent' },
              { label: 'phish-guard <url|txt>', value: 'URL/SMS/email phishing & social engineering audit', tone: 'accent' },
              { label: 'pass-audit <password>', value: 'Local entropy + crack-time + hardening guidance', tone: 'accent' },
              { label: 'code-vuln <code|file>', value: 'SAST vulnerability scan (SQLi/XSS/SSRF/LFI/secrets) + fix', tone: 'accent' },
              { label: 'payload-lab <vuln>', value: 'Safe educational canary markers & mitigations', tone: 'accent' },
              { label: 'log-hunter <log|file>', value: 'Log brute-force, probing & IOC threat analysis', tone: 'accent' },
              { label: 'cve-lookup <pkg ver>', value: 'OSV.dev + AI/Kali CVE lookup & patch advisory', tone: 'accent' },
              { label: 'cyber-mentor <query>', value: 'English/Hinglish cybersecurity tutor & CTF tasks', tone: 'accent' },
            ],
          });
          appendBlock({
            kind: 'table',
            title: '[CUSTOM CODING] — 10-Language Compiler, Nano & VFS',
            content: 'Persisted in LocalStorage; hybrid local WASM/Worker + cloud GCC/JDK/Go/Rust/PHP:',
            tableRows: [
              { label: 'langs', value: 'List all 10 supported programming languages & compilers', tone: 'accent' },
              { label: 'nano [file]', value: 'Mobile editor supporting .c .cpp .java .py .js .sh .go .rs .php .rb' },
              { label: 'run <file>', value: 'Universal auto-compile & run in browser (WASM/Cloud runtimes)' },
              { label: 'gcc / g++ / javac / java', value: 'Authentic Linux compile & run (plus ./binary, go run, rustc, php, ruby)' },
              { label: 'python3 / node / bash', value: 'Execute Python (Pyodide WASM), JS (Worker), or Bash script' },
              { label: 'ai-code <lang> <task>', value: 'Generate & save custom security tools in any language' },
              { label: 'ai-fix / ai-gen', value: 'Debug compiler errors or generate scripts into VFS' },
              { label: 'ls / cd / pwd / cat / rm', value: 'Navigate and manage virtual filesystem files' },
              { label: 'ai-keys / ai-router', value: 'Manage 5 free AI API keys or switch routing node' },
              { label: 'support / donate', value: 'Community support & UPI contribution modal', tone: 'accent' },
              { label: 'history / clear', value: 'Command history or reset terminal viewport' },
            ],
          });
          appendBlock({
            kind: 'table',
            title: '[v1.7 BUG BOUNTY VAULT & REMEDIATION CO-PILOT] — hunt Suite',
            content: 'Authorized security research passive finding vault + AI/Kali production patch generator:',
            tableRows: [
              { label: 'hunt start <target>', value: 'Initialize/restore authorized Bug Vault session with passive scanner capture', tone: 'accent' },
              { label: 'hunt resume <target>', value: 'Auto-save current project & resume saved vault from /vault/', tone: 'accent' },
              { label: 'hunt projects', value: 'List all saved target vaults in /vault/ with findings & notes counts', tone: 'accent' },
              { label: 'hunt scope [add|exclude|clear]', value: 'Manage authorized In-Scope & Out-of-Scope domain/wildcard rules', tone: 'accent' },
              { label: 'hunt note <text>', value: 'Record timestamped researcher observations / PoC notes in Vault', tone: 'accent' },
              { label: 'hunt list | status', value: 'Inspect captured findings (ID, Severity, CWE, Source, Evidence) & notes', tone: 'accent' },
              { label: 'hunt fix [id] [--no-ai]', value: 'Generate production code/Nginx/SQL/TLS remediation patches for findings', tone: 'accent' },
              { label: 'hunt report [--no-ai]', value: 'Compile executive & engineering markdown report to hunt_report_<target>.md', tone: 'accent' },
              { label: 'hunt clear', value: 'Save & archive snapshot to /vault and clear current active hunt session', tone: 'muted' },
            ],
          });
          return;
        }

        case 'langs': {
          appendBlock({
            kind: 'table',
            title: 'Supported Programming Languages & Compilers (10 Runtimes)',
            content: 'Edit with "nano <file>" and compile/run with native Linux commands or "run <file>":',
            tableRows: LANGUAGE_CATALOG.map((lang) => ({
              label: `${lang.label} (${lang.extensions.join(', ')})`,
              value: `${lang.runtimeMode} · ${lang.cliExample}`,
              tone: 'accent' as const,
            })),
          });
          return;
        }

        case 'tools': {
          appendBlock({
            kind: 'table',
            title: '[REAL LIVE TOOLS] (Client & Public API Security Modules)',
            content: 'Instant real data — no fake outputs:',
            tableRows: [
              { label: 'dig <domain>', value: 'DNS-over-HTTPS resolver (A/AAAA/MX/NS/TXT)', tone: 'accent' },
              { label: 'whois <domain>', value: 'Live RDAP registrar & registration timeline', tone: 'accent' },
              { label: 'subdomains <domain>', value: 'crt.sh Certificate Transparency subdomain enum', tone: 'accent' },
              { label: 'ssl-check <domain>', value: 'Direct live TLS/SSL handshake & X.509 cert auditor', tone: 'accent' },
              { label: 'curl-audit <url>', value: 'Live HTTP redirect chain, latency & CORS/header audit', tone: 'accent' },
              { label: 'secret-scan <file|txt>', value: 'Detect 20+ hardcoded API keys & credential leaks', tone: 'accent' },
              { label: 'port-scan <host>', value: 'Nmap-style TCP probe across 15 public ports (SSRF-guarded)', tone: 'accent' },
              { label: 'takeover-check <domain>', value: 'Dangling CNAME subdomain takeover auditor', tone: 'accent' },
              { label: 'dir-recon <url>', value: 'Public exposure path probe (/.env, /.git/HEAD, /robots.txt)', tone: 'accent' },
              { label: 'js-recon <url>', value: 'Passive JS bundle recon for API endpoints, subdomains & hardcoded secrets', tone: 'accent' },
              { label: 'sqli-audit <url>', value: 'Safe non-destructive SQLi error-signature audit across 5 DBMS', tone: 'accent' },
              { label: 'ctf-lab / ctf-solve', value: 'Interactive terminal CTF practice challenge', tone: 'accent' },
              { label: 'exiftool', value: 'Local JPEG/PNG/WebP EXIF, camera & GPS extractor', tone: 'accent' },
              { label: 'strings [file]', value: 'Binary ASCII/UTF-16LE string & IOC extractor', tone: 'accent' },
              { label: 'jwt-decode <token>', value: 'Offline JWT claims & exp/alg security inspector', tone: 'accent' },
              { label: 'hash-crack <hash>', value: 'Web Crypto wordlist attack (built-in + VFS .txt)', tone: 'accent' },
              { label: 'base64 / hash-gen', value: 'Base64/Hex/URL codecs & SHA-1/256/512/MD5', tone: 'accent' },
              { label: 'headers <url>', value: 'Live HTTP security headers + server tech + AI audit', tone: 'accent' },
            ],
          });
          appendBlock({
            kind: 'table',
            title: '[10 AI SECURITY ENGINES]',
            content: 'Run any tool below (or type natural language to ask cyber-mentor):',
            tableRows: [
              { label: '1. ai-recon <domain>', value: 'Live DNS/RDAP + OSINT & attack-surface report', tone: 'accent' },
              { label: '2. phish-guard <url|text>', value: 'URL, SMS, or email phishing & social engineering audit', tone: 'accent' },
              { label: '3. pass-audit <password>', value: 'Local Shannon entropy + crack-time + hardening advice', tone: 'accent' },
              { label: '4. code-vuln <code|file>', value: 'SAST vulnerability scan (SQLi/XSS/secrets) + patch', tone: 'accent' },
              { label: '5. header-check <url>', value: 'Live HTTP security header audit (CSP/HSTS/XFO)', tone: 'accent' },
              { label: '6. payload-lab <vuln>', value: 'Safe educational test markers & defensive mitigations', tone: 'accent' },
              { label: '7. log-hunter <log|file>', value: 'Parse logs for brute-force bursts, probes & IOCs', tone: 'accent' },
              { label: '8. hash-id <hash>', value: 'Identify MD5/SHA/bcrypt/Argon2/JWT & strength', tone: 'accent' },
              { label: '9. cve-lookup <pkg ver>', value: 'OSV.dev + AI CVE lookup, severity & remediation', tone: 'accent' },
              { label: '10. cyber-mentor <q>', value: 'English/Hinglish cybersecurity tutor & CTF challenges', tone: 'accent' },
            ],
          });
          appendBlock({
            kind: 'table',
            title: '[BUG BOUNTY VAULT & REMEDIATION CO-PILOT (v1.7)]',
            content: 'Passive finding capture across 11 scanners + evidence-locked remediation patches:',
            tableRows: [
              { label: 'hunt start <target>', value: 'Arm/restore Bug Vault for authorized bug bounty & defensive audit target', tone: 'accent' },
              { label: 'hunt resume <target>', value: 'Switch projects & restore saved target vault from /vault/', tone: 'accent' },
              { label: 'hunt projects', value: 'List all saved target vaults in /vault/', tone: 'accent' },
              { label: 'hunt scope [add|exclude|clear]', value: 'Configure strict In-Scope & Out-of-Scope domain/wildcard rules', tone: 'accent' },
              { label: 'hunt note <text>', value: 'Log timestamped researcher observation / PoC note', tone: 'accent' },
              { label: 'hunt list', value: 'Display deduplicated findings table & researcher notes', tone: 'accent' },
              { label: 'hunt fix [id] [--no-ai]', value: 'Generate developer-ready code/config patches from logged evidence', tone: 'accent' },
              { label: 'hunt report [--no-ai]', value: 'Export full report + patches to hunt_report_<target>.md in VFS', tone: 'accent' },
              { label: 'hunt clear', value: 'Save, archive, and clear active hunt session', tone: 'muted' },
            ],
          });
          return;
        }

        case 'ai-keys': {
          setShowKeysModal(true);
          return;
        }

        case 'support':
        case 'donate': {
          setIsAutoSupportPrompt(false);
          setShowSupportModal(true);
          appendBlock({
            kind: 'table',
            title: 'SuJu Term · Community Support & Contribution',
            content: 'Opening the Community Support & Contribution modal...',
            tableRows: [
              { label: 'Project', value: 'SuJu Term (100% Free & Open-Source Indian Cybersecurity Workstation)', tone: 'success' },
              { label: 'Beneficiary', value: 'SUMIT KUMAR' },
              { label: 'UPI ID', value: '6299214017-3@ibl', tone: 'accent' },
              { label: 'Action', value: 'Modal active — scan QR code or tap Pay via UPI app' },
            ],
          });
          return;
        }

        case 'ai-router': {
          if (!rest) {
            appendBlock({
              kind: 'table',
              title: 'AI Multi-Engine Router Status',
              content: `Current mode: ${aiSettings.mode} · Active free nodes: ${activeNodeCount}/${AI_PROVIDERS.length}`,
              tableRows: AI_PROVIDERS.map((p) => {
                const userKey = Boolean(aiSettings.keys[p.id]);
                const hasKey =
                  p.id === 'cloudflare'
                    ? Boolean(aiSettings.keys.cloudflare && aiSettings.cloudflareAccountId)
                    : userKey || Boolean(p.zeroKeyBuiltIn) || Boolean(serverNodes[p.id]);
                const statusLabel = p.zeroKeyBuiltIn
                  ? 'BUILT-IN / ZERO-KEY'
                  : userKey && (p.id !== 'cloudflare' || Boolean(aiSettings.cloudflareAccountId))
                    ? 'READY'
                    : serverNodes[p.id]
                      ? 'ENV READY'
                      : 'NO KEY';
                return {
                  label: p.id,
                  value: `${p.name} (${p.model}) — ${statusLabel}`,
                  tone: hasKey ? 'success' : 'muted',
                };
              }),
            });
            return;
          }
          const modeCandidate = rest.toLowerCase();
          if (modeCandidate !== 'auto' && !PROVIDER_BY_ID[modeCandidate as ProviderId]) {
            appendBlock({
              kind: 'text',
              tone: 'error',
              content: `Unknown router mode "${rest}". Use "auto" or one of: ${AI_PROVIDERS.map((p) => p.id).join(', ')}`,
            });
            return;
          }
          const updated: AiSettings = {
            ...aiSettings,
            mode: modeCandidate as AiSettings['mode'],
          };
          setAiSettings(updated);
          saveAiSettings(updated);
          appendBlock({
            kind: 'text',
            tone: 'success',
            content: `AI Router switched to: ${
              modeCandidate === 'auto'
                ? 'Auto-Router (Smart Task Routing + Failover)'
                : PROVIDER_BY_ID[modeCandidate as ProviderId].name
            }`,
          });
          return;
        }

        case 'kali-mode': {
          const arg = rest.trim().toLowerCase();
          if (!arg || arg === 'status') {
            appendBlock({
              kind: 'table',
              title: 'Kali-Deterministic Offline Engine Status',
              content: kaliMode
                ? `${KALI_MODE_BADGE} — Active across all scanner & AI commands.`
                : 'OFF — 5-AI Free Router active with automatic failover to [KALI-DETERMINISTIC ENGINE · 0 AI QUOTA].',
              tableRows: [
                {
                  label: 'Current State',
                  value: kaliMode ? KALI_MODE_BADGE : '5-AI Auto-Router (Failover Armed)',
                  tone: kaliMode ? 'warning' : 'success',
                },
                { label: 'Commands', value: 'kali-mode on | kali-mode off | kali-mode status', tone: 'info' },
                { label: 'Per-Command Bypass', value: 'Append --no-ai to any command (e.g. auto-recon example.com --no-ai)', tone: 'muted' },
              ],
            });
            return;
          }
          if (arg === 'on' || arg === 'enable' || arg === '1' || arg === 'true') {
            updateKaliMode(true);
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: `[✓] ${KALI_MODE_BADGE} enabled & persisted. All scans and Q&A now run 100% offline with zero AI API quota.`,
            });
            return;
          }
          if (arg === 'off' || arg === 'disable' || arg === '0' || arg === 'false') {
            updateKaliMode(false);
            appendBlock({
              kind: 'text',
              tone: 'success',
              content: `[✓] Kali-Deterministic forced mode disabled. 5-AI Multi-Engine Router restored (automatic zero-AI failover still armed on 429/failure).`,
            });
            return;
          }
          appendBlock({
            kind: 'text',
            tone: 'warning',
            content: 'Usage: kali-mode [on|off|status]',
          });
          return;
        }

        case 'hunt': {
          const huntArgs = rest.trim();
          const firstHuntSp = huntArgs.search(/\s/);
          const subCmd = (firstHuntSp === -1 ? huntArgs : huntArgs.slice(0, firstHuntSp)).toLowerCase();
          const subRest = firstHuntSp === -1 ? '' : huntArgs.slice(firstHuntSp + 1).trim();

          if (!subCmd || subCmd === 'help') {
            appendBlock({
              kind: 'table',
              title: 'SuJu Term v1.7 · Bug Bounty Vault & AI Remediation Co-Pilot',
              content: AUTHORIZED_HUNT_SCOPE_NOTICE,
              tableRows: [
                { label: 'hunt start <target>', value: 'Start or restore authorized Bug Vault session (arms passive capture & scope lock)', tone: 'accent' },
                { label: 'hunt resume <target>', value: 'Auto-save current project & resume saved target vault from /vault/', tone: 'accent' },
                { label: 'hunt projects', value: 'List all saved target vaults in /vault/ to inspect or resume', tone: 'accent' },
                { label: 'hunt scope', value: 'Show active In-Scope patterns and Out-of-Scope exclusions', tone: 'accent' },
                { label: 'hunt scope add <pattern>', value: 'Allow domain or wildcard (e.g., *.google.com)', tone: 'accent' },
                { label: 'hunt scope exclude <pattern>', value: 'Exclude domain/subdomain (e.g., youtube.com)', tone: 'accent' },
                { label: 'hunt scope clear', value: 'Reset custom scope rules back to [session.target]', tone: 'accent' },
                { label: 'hunt note <text>', value: 'Append manual researcher note / PoC observation with UTC timestamp', tone: 'accent' },
                { label: 'hunt list | hunt status', value: 'Display all captured findings (ID, Severity, CWE, Source, Evidence) & notes', tone: 'accent' },
                { label: 'hunt fix [id] [--no-ai]', value: 'Generate production code diffs, SQL, Nginx/Helmet & TLS patches', tone: 'accent' },
                { label: 'hunt report [--no-ai]', value: 'Compile executive & developer report to hunt_report_<target>.md in VFS', tone: 'accent' },
                { label: 'hunt clear', value: 'Save & archive snapshot to /vault and clear current active session', tone: 'muted' },
              ],
            });
            return;
          }

          const saveAndArchiveBeforeSwitch = (prevSession: HuntSession | null, nextTarget: string) => {
            if (!prevSession || prevSession.target === nextTarget) return;
            let savedInfo: { vaultPath: string; archivePath?: string } = {
              vaultPath: `/vault/hunt_${sanitizeTargetForFilename(prevSession.target)}.json`,
            };
            mutateVfs((currVfs) => {
              const res = saveAndArchiveHuntSessionToVfs(currVfs, prevSession, {
                createTimestampedArchive: true,
              });
              savedInfo = { vaultPath: res.vaultPath, archivePath: res.archivePath };
              return { ok: true, root: res.root };
            });
            appendBlock({
              kind: 'text',
              tone: 'info',
              content: savedInfo.archivePath
                ? `[VAULT] Auto-saved "${prevSession.target}" to ${savedInfo.vaultPath} & archived backup (${prevSession.findings.length} finding(s), ${prevSession.notes.length} note(s)) to ${savedInfo.archivePath}.`
                : `[VAULT] Auto-saved previous hunt session "${prevSession.target}" to ${savedInfo.vaultPath}.`,
            });
          };

          if (subCmd === 'projects') {
            const currentActive = huntSessionRef.current;
            const projects = listSavedHuntVaultProjects(vfsRef.current);
            if (projects.length === 0 && !currentActive) {
              appendBlock({
                kind: 'text',
                tone: 'info',
                content: 'No saved Hunt Vault projects found in /vault/. Run `hunt start <target>` to create one.',
              });
              return;
            }
            const mergedProjects = [...projects];
            if (currentActive && !mergedProjects.some((p) => p.target === currentActive.target)) {
              const normActive = normalizeHuntSession(currentActive);
              mergedProjects.unshift({
                target: normActive.target,
                filename: `hunt_${sanitizeTargetForFilename(normActive.target)}.json`,
                path: `/vault/hunt_${sanitizeTargetForFilename(normActive.target)}.json`,
                startedAt: normActive.startedAt,
                findingsCount: normActive.findings.length,
                notesCount: normActive.notes.length,
                inScope: normActive.inScope,
                outOfScope: normActive.outOfScope,
              });
            }
            appendBlock({
              kind: 'table',
              title: 'Saved Bug Bounty Vault Projects (/vault/)',
              content: `${mergedProjects.length} saved target project(s) · Use "hunt resume <target>" to switch without losing data`,
              tableRows: mergedProjects.map((p) => {
                const isActive = currentActive?.target === p.target;
                return {
                  label: `${p.target}${isActive ? ' [ACTIVE]' : ''}`,
                  value: `Findings: ${p.findingsCount} | Notes: ${p.notesCount} | In-Scope: ${p.inScope.join(', ') || p.target}${
                    p.outOfScope.length ? ` | Out-of-Scope: ${p.outOfScope.join(', ')}` : ''
                  } | File: ${p.path}`,
                  tone: isActive ? ('success' as const) : ('accent' as const),
                };
              }),
            });
            return;
          }

          if (subCmd === 'resume') {
            const cleanedTarget = normalizeHuntTarget(extractCommandFlags(subRest).cleaned);
            if (!cleanedTarget) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: 'Usage: hunt resume <target>  (run `hunt projects` to list saved vaults)',
              });
              return;
            }
            const prevActive = huntSessionRef.current;
            if (prevActive && prevActive.target === cleanedTarget) {
              const normalizedCurr = normalizeHuntSession(prevActive);
              persistHuntSession(normalizedCurr);
              appendBlock({
                kind: 'text',
                tone: 'success',
                content: `[VAULT RESTORED] Resumed project "${normalizedCurr.target}" with ${normalizedCurr.findings.length} existing finding(s) and ${normalizedCurr.notes.length} note(s).`,
              });
              return;
            }

            const existingSaved = loadHuntSessionFromVfs(vfsRef.current, cleanedTarget);
            if (!existingSaved) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: `No saved vault found for "${cleanedTarget}" in /vault/. Run \`hunt projects\` to list saved projects or \`hunt start ${cleanedTarget}\` to start fresh.`,
              });
              return;
            }

            saveAndArchiveBeforeSwitch(prevActive, cleanedTarget);
            persistHuntSession(existingSaved);
            appendBlock({
              kind: 'text',
              tone: 'success',
              content: `[VAULT RESTORED] Resumed project "${existingSaved.target}" with ${existingSaved.findings.length} existing finding(s) and ${existingSaved.notes.length} note(s).`,
            });
            appendBlock({
              kind: 'table',
              title: `Bug Bounty Vault Resumed · ${existingSaved.target}`,
              content: AUTHORIZED_HUNT_SCOPE_NOTICE,
              tableRows: [
                { label: 'Authorized Target', value: existingSaved.target, tone: 'accent' },
                { label: 'In-Scope Rules', value: existingSaved.inScope.join(', ') || existingSaved.target, tone: 'success' },
                {
                  label: 'Out-of-Scope Exclusions',
                  value: existingSaved.outOfScope.length ? existingSaved.outOfScope.join(', ') : '(none)',
                  tone: existingSaved.outOfScope.length ? 'warning' : 'muted',
                },
                { label: 'Restored Data', value: `${existingSaved.findings.length} finding(s), ${existingSaved.notes.length} note(s)`, tone: 'info' },
              ],
            });
            return;
          }

          if (subCmd === 'start') {
            const cleanedTarget = normalizeHuntTarget(extractCommandFlags(subRest).cleaned);
            if (!cleanedTarget) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: 'Usage: hunt start <authorized_domain_or_app>  (e.g., hunt start scanme.nmap.org)',
              });
              return;
            }
            const prevActive = huntSessionRef.current;
            if (prevActive && prevActive.target === cleanedTarget) {
              const normalizedCurr = normalizeHuntSession(prevActive);
              persistHuntSession(normalizedCurr);
              appendBlock({
                kind: 'text',
                tone: 'success',
                content: `[VAULT RESTORED] Resumed project "${normalizedCurr.target}" with ${normalizedCurr.findings.length} existing finding(s) and ${normalizedCurr.notes.length} note(s).`,
              });
              return;
            }

            saveAndArchiveBeforeSwitch(prevActive, cleanedTarget);

            const restoredSession = loadHuntSessionFromVfs(vfsRef.current, cleanedTarget);
            const nextSession = restoredSession || createHuntSession(cleanedTarget);
            persistHuntSession(nextSession);

            if (restoredSession) {
              appendBlock({
                kind: 'text',
                tone: 'success',
                content: `[VAULT RESTORED] Resumed project "${nextSession.target}" with ${nextSession.findings.length} existing finding(s) and ${nextSession.notes.length} note(s).`,
              });
            }

            appendBlock({
              kind: 'table',
              title: `Bug Bounty Vault Armed · ${nextSession.target}`,
              content: AUTHORIZED_HUNT_SCOPE_NOTICE,
              tableRows: [
                { label: 'Authorized Target', value: nextSession.target, tone: 'accent' },
                { label: 'In-Scope Rules', value: nextSession.inScope.join(', ') || nextSession.target, tone: 'success' },
                {
                  label: 'Out-of-Scope Exclusions',
                  value: nextSession.outOfScope.length ? nextSession.outOfScope.join(', ') : '(none)',
                  tone: nextSession.outOfScope.length ? 'warning' : 'muted',
                },
                { label: 'Session Started', value: nextSession.startedAt, tone: 'info' },
                {
                  label: 'Persistence',
                  value: `localStorage (${HUNT_VAULT_STORAGE_KEY}) + VFS (/vault/hunt_${sanitizeTargetForFilename(nextSession.target)}.json)`,
                  tone: 'success',
                },
                {
                  label: 'Passive Auto-Capture',
                  value:
                    'ARMED across auto-recon, sqli-audit, dir-recon, takeover-check, phish-guard, ssl-check, header-check, curl-audit, secret-scan, code-vuln, cve-lookup',
                  tone: 'success',
                },
              ],
            });
            return;
          }

          const active = huntSessionRef.current ? normalizeHuntSession(huntSessionRef.current) : null;

          if (subCmd === 'scope') {
            if (!active) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: 'No active hunt session. Start one first with: hunt start <target>',
              });
              return;
            }
            const scopeFirstSp = subRest.search(/\s/);
            const scopeAction = (scopeFirstSp === -1 ? subRest : subRest.slice(0, scopeFirstSp)).toLowerCase();
            const scopePatternArg = scopeFirstSp === -1 ? '' : subRest.slice(scopeFirstSp + 1).trim();

            if (!scopeAction || scopeAction === 'list' || scopeAction === 'status') {
              appendBlock({
                kind: 'table',
                title: `Authorized Scope Lock · ${active.target}`,
                content: 'Strict pre-scan enforcement across all network-touching scanners:',
                tableRows: [
                  { label: 'In-Scope', value: active.inScope.join(', ') || active.target, tone: 'success' },
                  {
                    label: 'Out-of-Scope',
                    value: active.outOfScope.length ? active.outOfScope.join(', ') : '(none)',
                    tone: active.outOfScope.length ? 'warning' : 'muted',
                  },
                  {
                    label: 'Commands',
                    value: 'hunt scope add <pattern> | hunt scope exclude <pattern> | hunt scope clear',
                    tone: 'info',
                  },
                ],
              });
              return;
            }

            if (scopeAction === 'add') {
              if (!scopePatternArg) {
                appendBlock({
                  kind: 'text',
                  tone: 'warning',
                  content: 'Usage: hunt scope add <domain_or_wildcard>  (e.g., hunt scope add *.google.com)',
                });
                return;
              }
              const { session: updated, pattern } = addHuntScopeRule(active, scopePatternArg);
              if (!pattern) {
                appendBlock({ kind: 'text', tone: 'warning', content: 'Provide a valid domain or wildcard pattern.' });
                return;
              }
              persistHuntSession(updated);
              appendBlock({
                kind: 'text',
                tone: 'success',
                content: `[SCOPE] Added "${pattern}" to In-Scope rules for "${updated.target}" (In-Scope: ${updated.inScope.join(', ')}).`,
              });
              return;
            }

            if (scopeAction === 'exclude' || scopeAction === 'remove' || scopeAction === 'block') {
              if (!scopePatternArg) {
                appendBlock({
                  kind: 'text',
                  tone: 'warning',
                  content: 'Usage: hunt scope exclude <domain_or_wildcard>  (e.g., hunt scope exclude youtube.com)',
                });
                return;
              }
              const { session: updated, pattern } = excludeHuntScopeRule(active, scopePatternArg);
              if (!pattern) {
                appendBlock({ kind: 'text', tone: 'warning', content: 'Provide a valid domain or wildcard pattern.' });
                return;
              }
              persistHuntSession(updated);
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: `[SCOPE] Added "${pattern}" to Out-of-Scope exclusions for "${updated.target}" (Out-of-Scope: ${updated.outOfScope.join(', ')}).`,
              });
              return;
            }

            if (scopeAction === 'clear' || scopeAction === 'reset') {
              const updated = clearHuntScopeRules(active);
              persistHuntSession(updated);
              appendBlock({
                kind: 'text',
                tone: 'info',
                content: `[SCOPE] Reset custom scope rules for "${updated.target}" back to [${updated.inScope.join(', ')}].`,
              });
              return;
            }

            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: `Unknown scope subcommand "${scopeAction}". Use: hunt scope | hunt scope add <pattern> | hunt scope exclude <pattern> | hunt scope clear`,
            });
            return;
          }

          if (subCmd === 'note') {
            if (!active) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: 'No active hunt session. Start one first with: hunt start <target>',
              });
              return;
            }
            if (!subRest) {
              appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: hunt note <observation_or_poc_note>' });
              return;
            }
            const { session: updatedSession, note } = addNoteToHuntSession(active, subRest);
            persistHuntSession(updatedSession);
            appendBlock({
              kind: 'text',
              tone: 'success',
              content: `[VAULT] Recorded ${note.id} (${note.timestamp}) in active hunt session (${updatedSession.target}).`,
            });
            return;
          }

          if (subCmd === 'list' || subCmd === 'status') {
            if (!active) {
              appendBlock({
                kind: 'text',
                tone: 'info',
                content: 'No active Bug Bounty Vault session. Run `hunt start <target>` to begin authorized tracking.',
              });
              return;
            }
            appendBlock({
              kind: 'table',
              title: `Bug Bounty Vault · ${active.target}`,
              content: `Started: ${active.startedAt} · Findings: ${active.findings.length} · Manual Notes: ${active.notes.length}`,
              tableRows:
                active.findings.length === 0
                  ? [
                      {
                        label: 'Findings',
                        value: '0 captured yet. Run scanners (auto-recon, header-check, ssl-check, sqli-audit, dir-recon, code-vuln, secret-scan, cve-lookup) to auto-capture.',
                        tone: 'muted' as const,
                      },
                    ]
                  : active.findings.map((f) => ({
                      label: `${f.id} [${f.severity} · ${f.status}]`,
                      value: `${f.title} | CWE: ${f.cwe} | Source: ${f.sourceModule} | Evidence: ${f.evidence}`,
                      tone:
                        f.severity === 'CRITICAL' || f.severity === 'HIGH'
                          ? ('error' as const)
                          : f.severity === 'MEDIUM'
                            ? ('warning' as const)
                            : f.severity === 'LOW'
                              ? ('accent' as const)
                              : ('info' as const),
                    })),
            });
            if (active.notes.length > 0) {
              appendBlock({
                kind: 'table',
                title: `Manual Researcher Notes · ${active.target}`,
                content: `${active.notes.length} note(s) logged`,
                tableRows: active.notes.map((n) => ({
                  label: `${n.id} (${n.timestamp.slice(0, 19)}Z)`,
                  value: n.text,
                  tone: 'accent' as const,
                })),
              });
            }
            return;
          }

          if (subCmd === 'fix') {
            if (!active) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: 'No active hunt session. Run `hunt start <target>` and log findings first.',
              });
              return;
            }
            if (active.findings.length === 0) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: `Bug Vault for "${active.target}" has 0 logged findings. Run scanner modules before invoking \`hunt fix\`.`,
              });
              return;
            }
            const { cleaned: fixIdArg, noCache: fixNoCache, noAi: fixNoAi } = extractCommandFlags(subRest);
            const selection = selectFindingsForFix(active, fixIdArg);
            if (selection.invalidId) {
              appendBlock({
                kind: 'text',
                tone: 'error',
                content: `Finding ID "${selection.invalidId}" not found in vault. Available IDs: ${active.findings.map((f) => f.id).join(', ')}`,
              });
              return;
            }
            const targetFindings = selection.matched;
            await runAiTask({
              title: `Remediation Co-Pilot · ${active.target} (${fixIdArg ? targetFindings[0].id : `${targetFindings.length} finding(s)`})`,
              profile: 'code',
              taskKind: 'code',
              maxTokens: SYNTHESIS_MAX_TOKENS,
              noCache: fixNoCache,
              noAi: fixNoAi,
              systemPrompt:
                'DEFENSIVE REMEDIATION CO-PILOT (STRICT EVIDENCE LOCK): Generate production-ready remediation patches (exact code diffs, parameterized SQL queries, Nginx/Apache/Express security header configs, TLS hardening blocks, or package upgrade commands) grounded STRICTLY in the provided verified findings. Cite each finding ID (HUNT-XXX), CWE, and exact evidence. Keep INFORMATIONAL items labeled INFORMATIONAL (never escalate to CRITICAL/HIGH). Refuse exploit payloads.',
              userPrompt: `Authorized Target: ${active.target}\nVerified Logged Findings:\n${JSON.stringify(targetFindings, null, 2)}`,
              deterministicFallback: (reason) => buildKaliHuntFixReport(active, targetFindings, reason),
            });
            return;
          }

          if (subCmd === 'report') {
            if (!active) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content: 'No active hunt session. Run `hunt start <target>` first.',
              });
              return;
            }
            const { noCache: repNoCache, noAi: repNoAi } = extractCommandFlags(subRest);
            const reportFilename = getHuntReportFilename(active.target);
            const reportAbsPath = normalizePath(cwd, reportFilename);

            await runAiTask({
              title: `Executive & Engineering Hunt Report · ${active.target}`,
              profile: 'reasoning',
              taskKind: 'synthesis',
              maxTokens: SYNTHESIS_MAX_TOKENS,
              noCache: repNoCache,
              noAi: repNoAi,
              systemPrompt:
                'Compile an Executive & Engineering Bug Bounty & Remediation Markdown Report grounded STRICTLY in the provided Vault findings and researcher notes. Include: 1) Executive Summary & Authorized Scope, 2) Verified Findings Table (ID, Severity, Status, CWE, Source, Concrete Evidence, Timestamp), 3) Researcher Notes, 4) Developer Fix Patches (code/config diffs). NEVER fabricate findings, endpoints, or CVEs; keep INFORMATIONAL items strictly labeled INFORMATIONAL.',
              userPrompt: `Authorized Hunt Session JSON:\n${JSON.stringify(active, null, 2)}`,
              deterministicFallback: (reason) => buildKaliHuntFullReport(active, reason),
              onCompleteText: (fullText) => {
                const compiledReport =
                  fullText.startsWith('# Authorized Bug Bounty')
                    ? fullText
                    : `# Authorized Bug Bounty & Remediation Report: ${active.target}\nGenerated by SuJu Term v1.7 · ${new Date().toISOString()}\n\n> ${AUTHORIZED_HUNT_SCOPE_NOTICE}\n\n${fullText}`;
                mutateVfs((currVfs) => writeFileAtPath(currVfs, reportAbsPath, compiledReport));
                appendBlock({
                  kind: 'text',
                  tone: 'success',
                  content: `[✓] Hunt report saved to VFS as "${reportFilename}" (run "cat ${reportFilename}").`,
                });
              },
            });
            return;
          }

          if (subCmd === 'clear') {
            if (!active) {
              appendBlock({ kind: 'text', tone: 'info', content: 'No active hunt session to clear.' });
              return;
            }
            const archivedTarget = active.target;
            const archivedFindings = active.findings.length;
            const archivedNotes = active.notes.length;
            mutateVfs((currVfs) => {
              const saved = saveAndArchiveHuntSessionToVfs(currVfs, active, {
                createTimestampedArchive: true,
              });
              return { ok: true, root: saved.root };
            });
            persistHuntSession(null);
            appendBlock({
              kind: 'text',
              tone: 'success',
              content: `[VAULT] Cleared active hunt session for "${archivedTarget}" (${archivedFindings} finding(s), ${archivedNotes} note(s) saved to /vault/hunt_${sanitizeTargetForFilename(archivedTarget)}.json).`,
            });
            return;
          }

          appendBlock({
            kind: 'text',
            tone: 'warning',
            content: `Unknown hunt subcommand "${subCmd}". Use: hunt start <target> | hunt resume <target> | hunt projects | hunt scope | hunt note <text> | hunt list | hunt fix [id] [--no-ai] | hunt report [--no-ai] | hunt clear`,
          });
          return;
        }

        case 'pwd': {
          appendBlock({ kind: 'text', tone: 'info', content: formatDisplayCwd(cwd) });
          return;
        }

        case 'ls': {
          const targetArg = rest && !rest.startsWith('-') ? rest : '.';
          const abs = normalizePath(cwd, targetArg);
          const node = getNodeAtPath(vfsRef.current, abs);
          if (!node) {
            appendBlock({ kind: 'text', tone: 'error', content: `ls: cannot access '${targetArg}': No such file or directory` });
            return;
          }
          if (node.type === 'file') {
            appendBlock({ kind: 'text', tone: 'info', content: node.name });
            return;
          }
          const entries = listDirEntries(node);
          if (entries.length === 0) {
            appendBlock({ kind: 'text', tone: 'muted', content: '(empty directory)' });
            return;
          }
          appendBlock({
            kind: 'table',
            title: `Directory ${formatDisplayCwd(abs)}`,
            content: `${entries.length} item(s)`,
            tableRows: entries.map((e) => {
              const lang = e.type === 'file' ? detectLanguageFromFilename(e.name) : null;
              const isCompiledBin =
                e.type === 'file' && (e.content || '').startsWith('#!SUJU-BIN:');
              const isSimExample =
                e.type === 'file' &&
                (SIMULATION_STARTER_FILES.has(e.name) || (e.content || '').includes('[EXAMPLE / SIMULATION]'));
              return {
                label: e.type === 'dir' ? `${e.name}/` : e.name,
                value:
                  e.type === 'dir'
                    ? 'dir'
                    : isCompiledBin
                      ? 'Compiled Binary / Class'
                      : `${(e.content || '').length} bytes · ${lang ? lang.label : 'Text'}${isSimExample ? ' · [EXAMPLE / SIMULATION]' : ''}`,
                tone: e.type === 'dir' || isCompiledBin ? 'accent' : isSimExample ? 'warning' : 'info',
              };
            }),
          });
          return;
        }

        case 'cd': {
          const target = rest || '~';
          const abs = normalizePath(cwd, target);
          const node = getNodeAtPath(vfsRef.current, abs);
          if (!node) {
            appendBlock({ kind: 'text', tone: 'error', content: `cd: ${target}: No such directory` });
            return;
          }
          if (node.type !== 'dir') {
            appendBlock({ kind: 'text', tone: 'error', content: `cd: ${target}: Not a directory` });
            return;
          }
          setCwd(abs);
          return;
        }

        case 'cat': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: cat <filename>' });
            return;
          }
          const abs = normalizePath(cwd, rest);
          const node = getNodeAtPath(vfsRef.current, abs);
          if (!node) {
            appendBlock({ kind: 'text', tone: 'error', content: `cat: ${rest}: No such file` });
            return;
          }
          if (node.type === 'dir') {
            appendBlock({ kind: 'text', tone: 'error', content: `cat: ${rest}: Is a directory` });
            return;
          }
          appendBlock({
            kind: 'code-output',
            title: rest,
            content: node.content || '(empty file)',
          });
          return;
        }

        case 'touch': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: touch <filename>' });
            return;
          }
          const abs = normalizePath(cwd, rest);
          if (getNodeAtPath(vfsRef.current, abs)) {
            appendBlock({ kind: 'text', tone: 'info', content: `Updated timestamp: ${rest}` });
            return;
          }
          const res = mutateVfs((currVfs) => writeFileAtPath(currVfs, abs, ''));
          if (res.ok) {
            appendBlock({ kind: 'text', tone: 'success', content: `Created empty file: ${rest}` });
          } else {
            appendBlock({ kind: 'text', tone: 'error', content: res.error || 'Failed to create file.' });
          }
          return;
        }

        case 'mkdir': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: mkdir <dirname>' });
            return;
          }
          const abs = normalizePath(cwd, rest);
          const res = mutateVfs((currVfs) => makeDirAtPath(currVfs, abs));
          if (res.ok) {
            appendBlock({ kind: 'text', tone: 'success', content: `Created directory: ${rest}` });
          } else {
            appendBlock({ kind: 'text', tone: 'error', content: res.error || 'mkdir failed.' });
          }
          return;
        }

        case 'rm': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: rm <file_or_dir>' });
            return;
          }
          const cleanTarget = rest.replace(/^-rf?\s+/, '').trim();
          const abs = normalizePath(cwd, cleanTarget);
          const res = mutateVfs((currVfs) => removeNodeAtPath(currVfs, abs));
          if (res.ok) {
            if (cwd === abs || cwd.startsWith(abs + '/')) {
              setCwd('/');
            }
            appendBlock({ kind: 'text', tone: 'success', content: `Removed: ${cleanTarget}` });
          } else {
            appendBlock({ kind: 'text', tone: 'error', content: res.error || 'rm failed.' });
          }
          return;
        }

        case 'nano': {
          openNanoForFile(rest);
          return;
        }

        case 'run': {
          if (!rest) {
            const currentDir = getNodeAtPath(vfsRef.current, cwd);
            const scripts = listDirEntries(currentDir || vfsRef.current).filter(
              (n) =>
                n.type === 'file' &&
                (Boolean(detectLanguageFromFilename(n.name)) ||
                  (n.content || '').startsWith('#!SUJU-BIN:')),
            );
            if (scripts.length === 0) {
              appendBlock({
                kind: 'text',
                tone: 'warning',
                content:
                  'Usage: run <filename>. Supports .c, .cpp, .java, .py, .js, .sh, .go, .rs, .php, .rb.',
              });
            } else {
              appendBlock({
                kind: 'table',
                title: 'Runnable Programs & Scripts in Current Directory',
                content: 'Usage: run <filename> (or use gcc, g++, javac, java, python3, node, bash, go, rustc, php, ruby)',
                tableRows: scripts.map((s) => {
                  const lang = detectLanguageFromFilename(s.name);
                  return {
                    label: s.name,
                    value: lang ? `${lang.label} (${lang.runtimeMode})` : 'Compiled Executable',
                    tone: 'accent',
                  };
                }),
              });
            }
            return;
          }
          await executeVfsScript(rest);
          return;
        }

        case 'gcc':
        case 'g++':
        case 'rustc': {
          if (!rest) {
            const ext = cmd === 'gcc' ? 'program.c' : cmd === 'g++' ? 'program.cpp' : 'program.rs';
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: `Usage: ${cmd} <${ext}> [-o <output_name>]  (then run "./<output_name>")`,
            });
            return;
          }
          const tokens = rest.split(/\s+/);
          const oIdx = tokens.indexOf('-o');
          let outName = 'a.out';
          let srcFile = '';
          if (oIdx !== -1 && tokens[oIdx + 1]) {
            outName = tokens[oIdx + 1];
            srcFile = tokens.find((t, i) => i !== oIdx && i !== oIdx + 1 && !t.startsWith('-')) || '';
          } else {
            srcFile = tokens.find((t) => !t.startsWith('-')) || '';
            if (cmd === 'rustc' && srcFile) {
              outName = srcFile.replace(/\.rs$/i, '') || 'a.out';
            }
          }
          if (!srcFile) {
            appendBlock({ kind: 'text', tone: 'error', content: `${cmd}: no input source file specified.` });
            return;
          }
          const lang: SupportedLanguage =
            cmd === 'gcc' ? 'c' : cmd === 'g++' ? 'cpp' : 'rust';
          await compileToVfsArtifact(cmd, lang, srcFile, outName);
          return;
        }

        case 'javac': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: javac <ClassName.java>  (then run "java ClassName")',
            });
            return;
          }
          const srcFile = rest.split(/\s+/)[0];
          const classFile = srcFile.replace(/\.java$/i, '') + '.class';
          await compileToVfsArtifact('javac', 'java', srcFile, classFile);
          return;
        }

        case 'java': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: java <ClassName | File.java>' });
            return;
          }
          const target = rest.split(/\s+/)[0];
          if (target.toLowerCase().endsWith('.java')) {
            await executeVfsScript(target, undefined, 'java');
            return;
          }
          const classArtifact = `${target}.class`;
          const classNode = getNodeAtPath(vfsRef.current, normalizePath(cwd, classArtifact));
          if (classNode && classNode.type === 'file') {
            await executeVfsScript(classArtifact);
            return;
          }
          const javaSource = `${target}.java`;
          if (getNodeAtPath(vfsRef.current, normalizePath(cwd, javaSource))) {
            await executeVfsScript(javaSource, undefined, 'java');
            return;
          }
          appendBlock({
            kind: 'text',
            tone: 'error',
            content: `Error: Could not find or load main class ${target}. Run "javac ${target}.java" first.`,
          });
          return;
        }

        case 'python3':
        case 'python': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: `Usage: ${cmd} <script.py>` });
            return;
          }
          await executeVfsScript(rest.split(/\s+/)[0], undefined, 'python');
          return;
        }

        case 'node': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: node <script.js>' });
            return;
          }
          await executeVfsScript(rest.split(/\s+/)[0], undefined, 'javascript');
          return;
        }

        case 'bash':
        case 'sh': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: `Usage: ${cmd} <script.sh>` });
            return;
          }
          await executeVfsScript(rest.split(/\s+/)[0], undefined, 'bash');
          return;
        }

        case 'go': {
          const goTokens = rest.split(/\s+/).filter(Boolean);
          const fileArg = goTokens[0] === 'run' ? goTokens[1] : goTokens[0];
          if (!fileArg) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: go run <file.go>' });
            return;
          }
          await executeVfsScript(fileArg, undefined, 'go');
          return;
        }

        case 'php': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: php <script.php>' });
            return;
          }
          await executeVfsScript(rest.split(/\s+/)[0], undefined, 'php');
          return;
        }

        case 'ruby': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ruby <script.rb>' });
            return;
          }
          await executeVfsScript(rest.split(/\s+/)[0], undefined, 'ruby');
          return;
        }

        case 'history': {
          if (cmdHistory.length === 0) {
            appendBlock({ kind: 'text', tone: 'muted', content: '(no command history yet)' });
            return;
          }
          appendBlock({
            kind: 'table',
            title: 'Command History',
            content: 'Tap any command chip in the terminal to reuse it.',
            tableRows: cmdHistory
              .slice(0, 15)
              .map((h, i) => ({ label: String(i + 1), value: h })),
          });
          return;
        }

        case 'whoami': {
          appendBlock({ kind: 'text', tone: 'info', content: 'root (authorized-auditor@suju-term)' });
          return;
        }

        // === REAL LIVE BROWSER & PUBLIC-API CYBERSECURITY TOOLS ===

        case 'dig': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: dig <domain> [A|AAAA|MX|NS|TXT|CNAME|SOA|CAA]  (e.g., dig example.com)',
            });
            return;
          }
          const [domainArg, typeArg] = rest.split(/\s+/);
          if (!checkActiveHuntScopeGuard(domainArg)) return;
          const statusId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Querying live DNS-over-HTTPS for ${domainArg}...`,
          });
          try {
            const result = await queryDnsDoH(domainArg, typeArg);
            const reserved = isReservedDocumentationDomain(result.domain);
            const isNxdomain = result.dnsStatus === 'NXDOMAIN';
            const dnssecTone = result.dnssec.status.startsWith('SIGNED & VALIDATED')
              ? ('success' as const)
              : result.dnssec.status.startsWith('SIGNED')
                ? ('info' as const)
                : ('warning' as const);
            updateBlock(statusId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live DNS & DNSSEC Lookup · ${result.domain}`,
              content: `Resolver: ${result.resolver} · DNS Status: ${result.dnsStatus} · Types: ${result.queriedTypes.join(', ')} · Deduplicated Records: ${result.records.length} · ${result.timestampUtc}`,
              tableRows: [
                {
                  label: 'DNS Status',
                  value: isNxdomain
                    ? 'NXDOMAIN (Non-Existent Domain in public DNS)'
                    : result.dnsStatus === 'NOERROR' && result.records.length === 0
                      ? 'NOERROR (Domain exists, 0 deduplicated records for queried RR type(s))'
                      : `${result.dnsStatus} (${result.records.length} deduplicated record(s))`,
                  tone: isNxdomain ? ('warning' as const) : ('success' as const),
                },
                {
                  label: 'DNSSEC Validation',
                  value: `${result.dnssec.status} (AD=${result.dnssec.adFlag ? '1' : '0'}, DS=${result.dnssec.dsCount}, DNSKEY=${result.dnssec.dnskeyCount} · ${result.dnssec.resolver})`,
                  tone: dnssecTone,
                },
                ...(result.ipAttribution.ips.length > 0
                  ? [
                      {
                        label: 'IP Attribution',
                        value: result.ipAttribution.ips.map((i) => i.formatted).join(' | '),
                        tone: result.ipAttribution.hasEdgeAttribution ? ('info' as const) : ('accent' as const),
                      },
                      {
                        label: 'Origin vs Edge Note',
                        value: result.ipAttribution.originAttributionNote,
                        tone: 'muted' as const,
                      },
                    ]
                  : []),
                ...(reserved
                  ? [
                      {
                        label: 'Classification',
                        value: 'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761)',
                        tone: 'info' as const,
                      },
                    ]
                  : []),
                ...(result.records.length > 0
                  ? result.records.map((rec) => ({
                      label: `${rec.type} · ${rec.name} (TTL ${rec.ttl}s)`,
                      value: rec.data,
                      tone: 'accent' as const,
                    }))
                  : [
                      {
                        label: isNxdomain ? 'NXDOMAIN' : 'NOERROR (EMPTY)',
                        value: isNxdomain
                          ? `Domain "${result.domain}" does not exist in public DNS.`
                          : `No ${result.queriedTypes.join('/')} DNS answers returned for "${result.domain}".`,
                        tone: 'warning' as const,
                      },
                    ]),
              ],
            }));
          } catch (err) {
            updateBlock(statusId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'DNS lookup failed.',
            }));
          }
          return;
        }

        case 'whois': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: whois <domain>  (e.g., whois example.com)',
            });
            return;
          }
          if (!checkActiveHuntScopeGuard(rest)) return;
          const statusId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Fetching live RDAP / WHOIS registration record for ${rest}...`,
          });
          try {
            const rdap = await queryWhoisRdap(rest);
            updateBlock(statusId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live WHOIS / RDAP · ${rdap.domain}`,
              content: `Source: ${rdap.source}${rdap.port43 ? ` · WHOIS: ${rdap.port43}` : ''}`,
              tableRows: [
                ...(rdap.isReservedDocumentation
                  ? [
                      {
                        label: '[IANA RESERVED]',
                        value:
                          rdap.reservedNotice ||
                          'IANA Reserved Documentation Domain (RFC 2606 / RFC 6761) — not a corporate production target.',
                        tone: 'info' as const,
                      },
                    ]
                  : []),
                { label: 'Registrar', value: rdap.registrar || 'Not disclosed by registry', tone: 'accent' },
                ...(rdap.registrarIanaId ? [{ label: 'IANA ID', value: rdap.registrarIanaId }] : []),
                ...(rdap.handle ? [{ label: 'Registry Handle', value: rdap.handle }] : []),
                { label: 'Created', value: rdap.created || 'Unavailable' },
                { label: 'Updated', value: rdap.updated || 'Unavailable' },
                { label: 'Expires', value: rdap.expires || 'Unavailable' },
                {
                  label: 'Nameservers',
                  value: rdap.nameservers?.length ? rdap.nameservers.join(', ') : 'None listed',
                  tone: 'info',
                },
                {
                  label: 'DNSSEC',
                  value:
                    rdap.dnssecSigned === undefined
                      ? 'Not Verified'
                      : rdap.dnssecSigned
                        ? 'Signed (Delegation Enabled)'
                        : 'Unsigned',
                  tone: rdap.dnssecSigned ? 'success' : rdap.dnssecSigned === false ? 'warning' : 'muted',
                },
                {
                  label: 'Domain Status',
                  value: rdap.status?.length ? rdap.status.join(' | ') : 'None listed',
                },
              ],
            }));
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Unavailable (RDAP failed: PROVIDER_FAILURE)';
            updateBlock(statusId, (b) => ({
              ...b,
              tone: 'error',
              content: msg.startsWith('Unavailable') ? msg : `Unavailable (RDAP failed: ${msg})`,
            }));
          }
          return;
        }

        case 'subdomains': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: subdomains <domain>  (e.g., subdomains github.com)',
            });
            return;
          }
          if (!checkActiveHuntScopeGuard(rest)) return;
          const statusId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Running unified Certificate Transparency + live DNS verification for *.${rest}...`,
          });
          try {
            const subRes = await querySubdomainsCrtSh(rest);
            const activeSet = new Set(subRes.activeSubdomains || []);
            const activeDetailMap = new Map(
              (subRes.activeDetails || []).map((d) => [d.host, d]),
            );
            const inactiveCtHosts = (subRes.ctSubdomains || subRes.subdomains || []).filter(
              (h) => !activeSet.has(h),
            );

            const hostRows: Array<{ label: string; value: string; tone?: 'accent' | 'success' | 'warning' | 'error' | 'info' | 'muted' }> = [
              {
                label: 'CT Log Entries Found',
                value: `${subRes.ctEntriesFound} deduplicated host(s) (from ${subRes.totalCertificates} cert record(s))`,
                tone: 'accent',
              },
              {
                label: 'DNS-Resolved Active Hosts',
                value: `${subRes.verifiedActiveHosts} verified live host(s) (checked ${subRes.dnsCheckedCount} CT host(s) via A/AAAA/CNAME)`,
                tone: subRes.verifiedActiveHosts > 0 ? 'success' : 'warning',
              },
            ];

            if ((subRes.activeSubdomains || []).length > 0) {
              for (const host of (subRes.activeSubdomains || []).slice(0, 50)) {
                const detail = activeDetailMap.get(host);
                hostRows.push({
                  label: `[ACTIVE DNS] ${detail?.recordTypes.join('/') || 'LIVE'}`,
                  value: detail?.resolvedIps?.length
                    ? `${host} -> ${detail.resolvedIps.slice(0, 2).join(', ')}`
                    : host,
                  tone: 'success',
                });
              }
            }

            if (inactiveCtHosts.length > 0) {
              for (const host of inactiveCtHosts.slice(0, 40)) {
                hostRows.push({
                  label: '[CT LOG ONLY]',
                  value: `${host} (no active DNS A/AAAA/CNAME or beyond verification cap)`,
                  tone: 'muted',
                });
              }
            }

            if ((subRes.ctSubdomains || subRes.subdomains || []).length === 0) {
              hostRows.push({
                label: 'NONE',
                value: 'No Certificate Transparency or passive DNS subdomains returned.',
                tone: 'muted',
              });
            }

            updateBlock(statusId, (b) => ({
              ...b,
              kind: 'table',
              title: `Verified Subdomain Discovery · ${subRes.domain}`,
              content: `Source: ${subRes.source} · CT Log Entries Found: ${subRes.ctEntriesFound} · DNS-Resolved Active Hosts: ${subRes.verifiedActiveHosts}`,
              tableRows: hostRows,
            }));

            const allCtHosts = subRes.ctSubdomains || subRes.subdomains || [];
            if (allCtHosts.length > 80) {
              const allText =
                `# Verified Active Hosts (${subRes.verifiedActiveHosts})\n` +
                (subRes.activeSubdomains || []).join('\n') +
                `\n\n# All CT Log Entries (${subRes.ctEntriesFound})\n` +
                allCtHosts.join('\n') +
                '\n';
              const outName = `subdomains_${subRes.domain.replace(/[^a-z0-9.-]/g, '_')}.txt`;
              mutateVfs((currVfs) => writeFileAtPath(currVfs, normalizePath(cwd, outName), allText));
              appendBlock({
                kind: 'text',
                tone: 'info',
                content: `Showing top verified & CT entries. Full list (${allCtHosts.length} hosts) saved to VFS: "${outName}" (run "cat ${outName}").`,
              });
            }
          } catch (err) {
            updateBlock(statusId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Subdomain discovery failed.',
            }));
          }
          return;
        }

        case 'exiftool': {
          pendingForensicModeRef.current = 'exiftool';
          if (fileInputRef.current) {
            fileInputRef.current.accept = 'image/*,*/*';
            fileInputRef.current.value = '';
            fileInputRef.current.click();
          }
          appendBlock({
            kind: 'text',
            tone: 'accent',
            content:
              'Opening device file picker for real binary EXIF / metadata extraction (runs 100% locally in browser). If your mobile browser blocked the auto-popup, tap the button below:',
            filePickerAction: 'exiftool',
          });
          return;
        }

        case 'strings': {
          if (rest) {
            const maybePath = normalizePath(cwd, rest);
            const vfsNode = getNodeAtPath(vfsRef.current, maybePath);
            if (vfsNode && vfsNode.type === 'file') {
              const bytes = new TextEncoder().encode(vfsNode.content || '');
              const bufCopy = new Uint8Array(bytes.byteLength);
              bufCopy.set(bytes);
              const digest = await crypto.subtle.digest('SHA-256', bufCopy.buffer);
              const report = extractStringsFromBytes(rest, bytes, bytesToHex(new Uint8Array(digest)), 4);
              appendBlock({
                kind: 'table',
                title: `Strings Extraction · VFS:${report.fileName}`,
                content: `Size: ${report.fileSizeBytes} bytes · ASCII: ${report.asciiCount} · UTF-16LE: ${report.utf16Count}`,
                tableRows: [
                  { label: 'SHA-256', value: report.sha256 },
                  ...report.interestingIocs.map((ioc) => ({
                    label: `IOC:${ioc.kind}`,
                    value: ioc.value,
                    tone: 'warning' as const,
                  })),
                ],
              });
              appendBlock({
                kind: 'code-output',
                title: `Printable Strings (${report.stringsPreview.length}${report.truncated ? '+' : ''})`,
                content: report.stringsPreview.join('\n') || '(no printable strings >= 4 chars)',
              });
              return;
            }
          }

          pendingForensicModeRef.current = 'strings';
          if (fileInputRef.current) {
            fileInputRef.current.accept = '*/*';
            fileInputRef.current.value = '';
            fileInputRef.current.click();
          }
          appendBlock({
            kind: 'text',
            tone: 'accent',
            content:
              'Opening device file picker for binary ASCII/UTF-16LE strings & IOC extraction (runs 100% locally in browser). If your mobile browser blocked the auto-popup, tap the button below:',
            filePickerAction: 'strings',
          });
          return;
        }

        case 'jwt-decode': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: jwt-decode <eyJ...token>',
            });
            return;
          }
          try {
            const decoded = decodeJwtLocal(rest);
            appendBlock({
              kind: 'table',
              title: 'Offline JWT Decoder & Security Audit',
              content: 'Decoded 100% locally in browser (token never leaves your device)',
              tableRows: [
                {
                  label: 'Algorithm',
                  value: decoded.algorithm,
                  tone: decoded.algorithm.toLowerCase() === 'none' ? 'error' : 'accent',
                },
                {
                  label: 'Signature',
                  value: decoded.signaturePresent
                    ? `Present (${decoded.signatureLengthBytes} bytes)`
                    : 'EMPTY / UNSIGNED',
                  tone: decoded.signaturePresent ? 'success' : 'error',
                },
                {
                  label: 'Status',
                  value: decoded.expirationStatus,
                  tone: decoded.expirationStatus.startsWith('EXPIRED')
                    ? 'error'
                    : decoded.expirationStatus.startsWith('VALID')
                      ? 'success'
                      : 'warning',
                },
                ...(decoded.issuedAt ? [{ label: 'Issued (iat)', value: decoded.issuedAt }] : []),
                ...(decoded.notBefore ? [{ label: 'Not Before (nbf)', value: decoded.notBefore }] : []),
                ...(decoded.expiresAt ? [{ label: 'Expires (exp)', value: decoded.expiresAt }] : []),
                ...decoded.securityNotes.map((note, idx) => ({
                  label: `AUDIT ${idx + 1}`,
                  value: note,
                  tone: note.startsWith('CRITICAL') ? ('error' as const) : ('warning' as const),
                })),
              ],
            });
            appendBlock({
              kind: 'code-output',
              title: 'JWT Header & Payload JSON',
              content: `// HEADER\n${JSON.stringify(decoded.header, null, 2)}\n\n// PAYLOAD\n${JSON.stringify(decoded.payload, null, 2)}`,
            });
          } catch (err) {
            appendBlock({
              kind: 'text',
              tone: 'error',
              content: err instanceof Error ? err.message : 'Failed to decode JWT.',
            });
          }
          return;
        }

        case 'hash-crack': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content:
                'Usage: hash-crack <md5|sha1|sha256|sha512_hex> [vfs_wordlist.txt]  (e.g., hash-crack 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8)',
            });
            return;
          }
          const [targetHash, customFile] = rest.split(/\s+/);
          const customWords: string[] = [];

          if (customFile) {
            const wlNode = getNodeAtPath(vfsRef.current, normalizePath(cwd, customFile));
            if (!wlNode || wlNode.type !== 'file') {
              appendBlock({
                kind: 'text',
                tone: 'error',
                content: `hash-crack: VFS wordlist "${customFile}" not found.`,
              });
              return;
            }
            customWords.push(...(wlNode.content || '').split(/\r?\n/));
          } else {
            // Automatically include any .txt / .lst files in current VFS directory as extra wordlist entries
            const dirNode = getNodeAtPath(vfsRef.current, cwd);
            for (const entry of dirNode ? listDirEntries(dirNode) : []) {
              if (entry.type === 'file' && /\.(txt|lst|dict|words)$/i.test(entry.name)) {
                customWords.push(...(entry.content || '').split(/\r?\n/));
              }
            }
          }

          const statusId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Running Web Crypto dictionary attack against ${targetHash.slice(0, 24)}...`,
          });

          try {
            const res = await crackHashWordlist(targetHash, customWords);
            updateBlock(statusId, (b) => ({
              ...b,
              kind: 'table',
              title: res.matched
                ? `HASH CRACKED (${res.algorithm})`
                : `Dictionary Exhausted (${res.algorithm})`,
              content: `Tested ${res.testedCount} candidates (${res.customWordsCount} from VFS wordlists) in ${res.durationMs}ms`,
              tableRows: [
                { label: 'Algorithm', value: res.algorithm },
                { label: 'Target Hash', value: res.targetHash },
                {
                  label: 'Result',
                  value: res.matched ? `MATCH FOUND -> "${res.plaintext}"` : 'Not found in built-in or VFS wordlists',
                  tone: res.matched ? 'success' : 'warning',
                },
                { label: 'Speed', value: `${Math.round((res.testedCount / res.durationMs) * 1000)} hashes/sec` },
              ],
            }));
          } catch (err) {
            updateBlock(statusId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Hash cracking failed.',
            }));
          }
          return;
        }

        case 'base64':
        case 'hex':
        case 'url': {
          const modeMatch = rest.match(/^(encode|decode|enc|dec)\s+([\s\S]+)$/i);
          if (!modeMatch) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: `Usage: ${cmd} <encode|decode> <text>  (e.g., ${cmd} encode hello world)`,
            });
            return;
          }
          const action = modeMatch[1].toLowerCase().startsWith('enc') ? 'encode' : 'decode';
          const payload = modeMatch[2];
          try {
            let output = '';
            if (cmd === 'base64') {
              const rawB64 = action === 'encode' ? base64EncodeUtf8(payload) : base64DecodeUtf8(payload);
              output = formatBase64OutputWithNotice(rawB64);
            } else if (cmd === 'hex') {
              output =
                action === 'encode'
                  ? bytesToHex(new TextEncoder().encode(payload))
                  : hexDecodeUtf8(payload);
            } else {
              output = action === 'encode' ? encodeURIComponent(payload) : decodeURIComponent(payload);
            }
            appendBlock({
              kind: 'code-output',
              title: `${cmd.toUpperCase()} ${action.toUpperCase()} Result`,
              content: output,
            });
          } catch (err) {
            appendBlock({
              kind: 'text',
              tone: 'error',
              content: err instanceof Error ? err.message : `${cmd} ${action} failed.`,
            });
          }
          return;
        }

        case 'hash-gen': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: hash-gen <text>  (computes MD5, SHA-1/256/384/512, Base64, Hex, URL via crypto.subtle)',
            });
            return;
          }
          const digests = await hashTextAll(rest);
          appendBlock({
            kind: 'table',
            title: 'Web Crypto Hash & Encoding Generator',
            content: `Input length: ${rest.length} chars`,
            tableRows: [
              { label: 'MD5', value: digests.md5, tone: 'accent' },
              { label: 'SHA-1', value: digests.sha1, tone: 'accent' },
              { label: 'SHA-256', value: digests.sha256, tone: 'success' },
              { label: 'SHA-384', value: digests.sha384 },
              { label: 'SHA-512', value: digests.sha512 },
              { label: 'Base64', value: digests.base64 },
              { label: 'Hex', value: digests.hex },
              { label: 'URL Encoded', value: digests.urlEncoded },
            ],
          });
          return;
        }

        // === 10 BUILT-IN AI SECURITY TOOLS ===

        case 'ai-recon': {
          const { cleaned: aiReconTarget, noCache: aiReconNoCache, noAi: aiReconNoAi } = extractCommandFlags(rest);
          if (!aiReconTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ai-recon <domain> [--no-ai]  (e.g., ai-recon example.com)' });
            return;
          }
          if (!checkActiveHuntScopeGuard(aiReconTarget)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Resolving live DNS & RDAP records for ${aiReconTarget}...`,
          });

          try {
            const res = await fetch('/api/tools/recon', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ domain: aiReconTarget }),
            });
            const parsedRecon = await safeParseJsonResponse<{
              error?: string;
              domain?: string;
              timestampUtc?: string;
              isReservedDocumentation?: boolean;
              dns?: {
                A: string[];
                AAAA: string[];
                CNAME?: string[];
                MX: Array<{ exchange: string; priority: number }>;
                NS: string[];
                TXT: string[];
                DMARC: string[];
              };
              dnssec?: {
                status: string;
                adFlag: boolean;
                dsCount: number;
                dnskeyCount: number;
              };
              ipAttribution?: {
                ips: Array<{ formatted: string }>;
                originAttributionNote: string;
                hasEdgeAttribution: boolean;
              };
              rdap?: { domain?: string; registrar?: string; created?: string; expires?: string; status?: string[] };
            }>(res, 'Recon API');

            if (!parsedRecon.ok || !parsedRecon.data) {
              updateBlock(noticeId, (b) => ({
                ...b,
                tone: 'error',
                content: parsedRecon.data?.error || parsedRecon.error || 'Recon failed.',
              }));
              return;
            }
            const data = parsedRecon.data;

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live DNS, DNSSEC & RDAP Snapshot: ${data.domain}`,
              content: `Deduplicated DNS & RDAP telemetry (${data.timestampUtc || new Date().toISOString()}):`,
              tableRows: [
                ...(data.isReservedDocumentation
                  ? [
                      {
                        label: '[IANA RESERVED]',
                        value: 'IANA Reserved Documentation Domain (RFC 2606 / RFC 6761)',
                        tone: 'info' as const,
                      },
                    ]
                  : []),
                {
                  label: 'IP Attribution',
                  value:
                    data.ipAttribution?.ips?.map((i) => i.formatted).join(' | ') ||
                    [...(data.dns?.A || []), ...(data.dns?.AAAA || [])].join(', ') ||
                    'None',
                  tone: data.ipAttribution?.hasEdgeAttribution ? 'info' : 'accent',
                },
                ...(data.ipAttribution?.originAttributionNote
                  ? [{ label: 'Origin Attribution', value: data.ipAttribution.originAttributionNote, tone: 'muted' as const }]
                  : []),
                { label: 'CNAME', value: data.dns?.CNAME?.join(', ') || 'None' },
                {
                  label: 'MX',
                  value:
                    data.dns?.MX.map((m) => `${m.exchange} (p=${m.priority})`).join(', ') || 'None',
                },
                { label: 'NS', value: data.dns?.NS.join(', ') || 'None' },
                {
                  label: 'DNSSEC Validation',
                  value: data.dnssec
                    ? `${data.dnssec.status} (AD=${data.dnssec.adFlag ? '1' : '0'}, DS=${data.dnssec.dsCount}, DNSKEY=${data.dnssec.dnskeyCount})`
                    : 'Not Verified',
                  tone: data.dnssec?.status.startsWith('SIGNED') ? 'success' : 'warning',
                },
                { label: 'DMARC', value: data.dns?.DMARC.join(' | ') || 'Missing _dmarc record', tone: data.dns?.DMARC.length ? 'success' : 'warning' },
                { label: 'TXT', value: data.dns?.TXT.slice(0, 4).join(' | ') || 'None' },
                ...(data.rdap?.created
                  ? [{ label: 'RDAP Created', value: data.rdap.created }]
                  : []),
              ],
            }));

            await runAiTask({
              title: `AI Recon Report · ${data.domain}`,
              profile: 'fast',
              taskKind: 'audit',
              maxTokens: STANDARD_MAX_TOKENS,
              noCache: aiReconNoCache,
              noAi: aiReconNoAi,
              systemPrompt:
                'STRICT EVIDENCE: Use ONLY provided DNS/DNSSEC/ipAttribution/RDAP JSON. Label CDN/WAF edge IPs per ipAttribution (never claim backend origin IP unless backendOriginDiscovered=true). Cite Evidence, Source, Confidence, Status per finding; assess SPF/DMARC/MX & DNSSEC accurately.',
              userPrompt: `Target Domain: ${data.domain}\nObserved Deduplicated DNS/DNSSEC/RDAP JSON:\n${JSON.stringify(data, null, 2)}`,
              deterministicFallback: (reason) =>
                buildKaliAutoReconReport(
                  {
                    domain: data.domain,
                    timestampUtc: data.timestampUtc,
                    ipAttribution: data.ipAttribution,
                    dnssec: data.dnssec,
                    whois: { verificationStatus: data.rdap?.created ? 'VERIFIED' : 'NOT VERIFIED' },
                    structuredFindings: [
                      ...(data.dnssec
                        ? [
                            {
                              finding: `DNSSEC ${data.dnssec.status}`,
                              severity: 'INFORMATIONAL',
                              status: 'INFORMATIONAL',
                              confidence: 'HIGH',
                              source_module: 'dig',
                              raw_evidence: `status=${data.dnssec.status}; DS=${data.dnssec.dsCount}`,
                              recommendation: 'Coordinate DNSSEC DS/DNSKEY signing with registrar/DNS provider if required.',
                            },
                          ]
                        : []),
                      ...(!data.dns?.DMARC?.length
                        ? [
                            {
                              finding: 'Missing _dmarc TXT policy record',
                              severity: 'LOW',
                              status: 'CONFIRMED',
                              confidence: 'HIGH',
                              source_module: 'dig',
                              raw_evidence: 'DMARC TXT lookup returned empty',
                              recommendation: 'Publish a _dmarc TXT policy record (e.g. v=DMARC1; p=quarantine) alongside SPF alignment.',
                            },
                          ]
                        : []),
                    ],
                  },
                  reason,
                ),
            });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Network error during recon.',
            }));
          }
          return;
        }

        case 'phish-guard': {
          const { cleaned: phishTarget, noCache: phishNoCache, noAi: phishNoAi } = extractCommandFlags(rest);
          if (!phishTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: phish-guard <url_or_suspicious_text> [--no-ai]' });
            return;
          }

          const localTargetEval = evaluatePhishGuardTarget(phishTarget);
          if (localTargetEval.inputStatus === 'INVALID_INPUT') {
            appendBlock({
              kind: 'table',
              title: `Phish-Guard Input Validation · ${phishTarget.slice(0, 50)}`,
              content: 'Target rejected before scanning due to malformed URL or missing valid public domain/TLD.',
              tableRows: [
                { label: 'Target Input', value: phishTarget, tone: 'warning' as const },
                { label: 'Status', value: 'INVALID INPUT', tone: 'error' as const },
                { label: 'Risk Tier', value: 'N/A (NOT SCANNED)', tone: 'muted' as const },
                { label: 'Validation Error', value: localTargetEval.reason || 'Malformed URL syntax.', tone: 'error' as const },
              ],
            });
            return;
          }

          if (!checkActiveHuntScopeGuard(localTargetEval.extractedDomain || phishTarget)) return;

          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Performing evidence-locked telemetry collection (RDAP age, redirect trace & heuristics) for "${phishTarget}"...`,
          });

          let telemetryData: any = null;
          try {
            const resp = await fetch('/api/tools/phish-guard', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ target: phishTarget }),
            });
            const parsed = await safeParseJsonResponse<any>(resp, 'Phish-guard telemetry API');
            if (parsed.ok && parsed.data) {
              telemetryData = parsed.data;
            }
          } catch {
            // fallback to local heuristics
          }

          const localFlags = analyzePhishingLocal(phishTarget);
          const rdapInfo = telemetryData?.rdap?.ok ? telemetryData.rdap : null;
          const reachability = telemetryData?.reachability;
          const rdapDisplay = telemetryData?.rdapSummary || formatPhishRdapDisplay(localTargetEval.extractedDomain, rdapInfo);

          updateBlock(noticeId, (b) => ({
            ...b,
            kind: 'table',
            title: `Evidence-Locked Phish-Guard Telemetry · ${phishTarget.slice(0, 50)}`,
            content: telemetryData?.antiHallucinationNotice || 'Telemetry collected successfully',
            tableRows: [
              { label: 'Target Input', value: phishTarget, tone: 'accent' as const },
              { label: 'Extracted Domain', value: telemetryData?.extractedDomain || localTargetEval.extractedDomain || 'None', tone: 'info' as const },
              {
                label: localTargetEval.isSubdomain ? 'Parent Root Domain RDAP' : 'RDAP Registration',
                value: rdapDisplay,
                tone: rdapInfo?.created ? 'success' : 'muted',
              },
              {
                label: 'Live HTTP Reachability',
                value: reachability
                  ? `Status: HTTP ${reachability.status} · Redirect Hops: ${reachability.redirectCount} · Final URL: ${reachability.finalUrl || 'N/A'}`
                  : 'Unchecked / Text message body',
                tone: reachability?.status === 200 ? 'success' : reachability ? 'warning' : 'muted',
              },
              {
                label: 'Heuristic Pattern Flags',
                value: localFlags.length > 0 ? localFlags.join(' · ') : 'No high-risk pattern flags matched',
                tone: localFlags.length > 0 ? 'warning' : 'success',
              },
              {
                label: '[ANTI-HALLUCINATION NOTICE]',
                value:
                  telemetryData?.antiHallucinationNotice ||
                  'No external threat intel APIs queried. HTTP 200 or zero syntax flags alone never proves a site is safe.',
                tone: 'muted',
              },
            ],
          }));

          captureIntoActiveHuntVault(
            extractPhishGuardHuntFindings(phishTarget, localFlags, rdapDisplay, reachability),
            { target: telemetryData?.extractedDomain || localTargetEval.extractedDomain || '' },
          );

          await runAiTask({
            title: `Phish-Guard Analysis & Verdict · ${phishTarget.slice(0, 40)}`,
            profile: 'fast',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: phishNoCache,
            noAi: phishNoAi,
            systemPrompt:
              'STRICT ANTI-HALLUCINATION & TRANSPARENCY RULE: Base your risk verdict strictly on the provided JSON telemetry (RDAP registration creation date/age, HTTP status code, redirect chain, and URL syntax heuristics). When auditing a subdomain, explicitly note that the parent root domain RDAP age does NOT prove the subdomain age. You MUST NEVER claim you checked VirusTotal/URLhaus/Safe Browsing, and MUST NEVER declare a site "safe" solely because it returns HTTP 200 or has zero URL syntax flags. Output [CRITICAL]/[HIGH]/[MEDIUM]/[INFORMATIONAL] risk level + evidence-backed justification + safe verification steps.',
            userPrompt: `Suspicious Target/Message:\n${phishTarget}\n\nObserved Evidence-Locked Telemetry JSON:\n${JSON.stringify({ telemetryData, localFlags, rdapDisplay }, null, 2)}`,
            deterministicFallback: (reason) => buildKaliPhishReport(phishTarget, localFlags, reason, rdapDisplay),
          });
          return;
        }

        case 'pass-audit': {
          const { cleaned: passTarget, noCache: passNoCache, noAi: passNoAi } = extractCommandFlags(rest);
          if (!passTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: pass-audit <password_string> [--no-ai]  (Calculates Shannon entropy, crack times & hardening advice)' });
            return;
          }
          const audit = analyzePasswordLocal(passTarget);
          const tierTone =
            audit.severity === 'HIGH' ? ('error' as const) : audit.severity === 'MEDIUM' ? ('warning' as const) : ('success' as const);

          appendBlock({
            kind: 'table',
            title: `Deterministic Password Entropy & Strength Audit · [${audit.strengthLabel} / ${audit.severity}]`,
            content: `Length: ${audit.length} chars · Shannon Entropy: ${audit.entropyBits} bits · Pool: ${audit.poolSize} chars`,
            tableRows: [
              {
                label: 'Strength Tier & Severity',
                value: `${audit.strengthLabel} (${audit.severity})`,
                tone: tierTone,
              },
              { label: 'Offline GPU Crack Time', value: audit.offlineCrackTime, tone: tierTone },
              { label: 'Online Rate-Limited Time', value: audit.onlineCrackTime },
              { label: 'Crack-Time Assumption', value: audit.crackTimeAssumption, tone: 'info' as const },
              {
                label: 'Character Diversity',
                value: `Lowercase: ${audit.hasLower ? 'YES' : 'NO'}, Uppercase: ${audit.hasUpper ? 'YES' : 'NO'}, Digit: ${audit.hasDigit ? 'YES' : 'NO'}, Symbol: ${audit.hasSymbol ? 'YES' : 'NO'}`,
                tone: audit.hasLower && audit.hasUpper && audit.hasDigit && audit.hasSymbol ? ('success' as const) : ('warning' as const),
              },
              {
                label: 'Weakness Findings',
                value: audit.findings.length > 0 ? audit.findings.join(' · ') : 'None detected against built-in dictionary/walk rules.',
                tone: audit.findings.length > 0 ? ('warning' as const) : ('success' as const),
              },
            ],
          });

          await runAiTask({
            title: `Password Security Hardening Brief · [${audit.strengthLabel} / ${audit.severity}]`,
            profile: 'fast',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: passNoCache,
            noAi: passNoAi,
            systemPrompt:
              `Give concise auth hardening guidance (Diceware passphrases, Argon2id/bcrypt, credential stuffing defense, passkeys). STRICT CONSISTENCY LOCK: Locked Strength Tier is "${audit.strengthLabel}" and Locked Severity is "${audit.severity}" (WEAK->HIGH, MODERATE->MEDIUM, STRONG->INFORMATIONAL). NEVER output [CRITICAL] when tier is STRONG or MODERATE. Always state the hardware/hash assumption (${audit.crackTimeAssumption}) and NEVER claim any password is "unbreakable". Never echo raw passwords.`,
            userPrompt: `Password Characteristics (Masked for privacy):\n${audit.maskedSummary}\nLocked Strength: ${audit.strengthLabel}\nLocked Severity: ${audit.severity}\nEntropy: ${audit.entropyBits} bits\nOffline crack estimate: ${audit.offlineCrackTime}\nAssumption: ${audit.crackTimeAssumption}\nIdentified weaknesses:\n${audit.findings.join('\n') || 'None'}`,
            sanitizeOutput: (rawText) => {
              let cleaned = rawText.replace(/\bunbreakable\b/gi, 'resistant under stated assumptions');
              if (audit.strengthLabel === 'STRONG' || audit.strengthLabel === 'MODERATE') {
                cleaned = cleaned.replace(/\[CRITICAL\]/gi, `[${audit.severity}]`);
              }
              return cleaned;
            },
            deterministicFallback: (reason) => buildKaliPassAuditFallback(audit, reason),
          });
          return;
        }

        case 'ai-verify': {
          const { cleaned: verifyInput, noCache: verifyNoCache, noAi: verifyNoAi } = extractCommandFlags(rest);
          if (!verifyInput) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: ai-verify <code_snippet_or_filename> [--fresh] [--no-ai]  (Queries configured AI nodes up to 5 in parallel; falls back to Kali-Deterministic offline engine)',
            });
            return;
          }

          const maybePath = normalizePath(cwd, verifyInput);
          const fileNode = !verifyInput.includes('\n') && !verifyInput.includes(' ') ? getNodeAtPath(vfsRef.current, maybePath) : null;
          const targetPrompt = fileNode && fileNode.type === 'file' ? fileNode.content || '' : verifyInput;
          const label = fileNode ? verifyInput : 'inline question/code';

          if (kaliMode || verifyNoAi) {
            appendBlock({
              kind: 'ai',
              title: `[KALI-DETERMINISTIC VERDICT] · ${label}`,
              content: buildKaliAiVerifyFallback(label, targetPrompt),
              providerBadge: KALI_MODE_BADGE,
            });
            return;
          }

          if (aiVerifyInFlightRef.current) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: '[RATE GUARD] ai-verify is already running — wait for the active consensus check to complete.',
            });
            return;
          }

          const cooldown = checkAiVerifyCooldown(lastAiVerifyAtRef.current, Date.now());
          if (!cooldown.allowed) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: `[RATE GUARD] ai-verify 10s cooldown active (${cooldown.remainingSec}s remaining) to prevent rapid double-triggers from burning 5 API calls at once.`,
            });
            return;
          }

          lastAiVerifyAtRef.current = Date.now();
          aiVerifyInFlightRef.current = true;

          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Querying configured AI nodes (up to 5) in parallel for consensus verification of "${label}"...`,
          });

          try {
            const cleanKeys: Partial<Record<ProviderId, string>> = {};
            for (const [k, v] of Object.entries(aiSettings.keys)) {
              if (!(k in PROVIDER_BY_ID)) continue;
              const trimmedVal = typeof v === 'string' ? v.trim() : '';
              if (trimmedVal) cleanKeys[k as ProviderId] = trimmedVal;
            }
            const data = await requestConsensusWithCache({
              prompt: `Audit target (${label}):\n\`\`\`\n${targetPrompt}\n\`\`\``,
              systemPrompt:
                'SuJu Multi-AI Consensus: Ground verdict ONLY in supplied snippet/question. State one tier ([CRITICAL],[HIGH],[MEDIUM],[LOW],[INFO]), separate false positives vs real risks, mark missing context Unverified, label Heuristic AI Assessment (Requires Manual Verification).',
              profile: 'reasoning',
              keys: cleanKeys,
              cloudflareAccountId: aiSettings.cloudflareAccountId,
              noCache: verifyNoCache,
            });

            if (!data.ok || !data.results) {
              updateBlock(noticeId, (b) => ({
                ...b,
                kind: 'ai',
                title: `[KALI-DETERMINISTIC CONSENSUS FAILOVER] · ${label}`,
                providerBadge: KALI_ENGINE_BADGE,
                content: buildKaliAiVerifyFallback(label, targetPrompt, data.error || 'Multi-AI consensus request failed'),
              }));
              return;
            }

            const okResults = data.results.filter((r) => r.ok);

            // Deterministic Agreement vs Contradiction detection across successful nodes
            const nodeSignals = okResults.map((r) => {
              const classified = classifyConsensusOutcome(r.text);
              return {
                provider: PROVIDER_BY_ID[r.provider]?.shortName || r.provider,
                risk: classified.risk,
                polarity: classified.polarity,
              };
            });
            const uniqueRisks = [...new Set(nodeSignals.map((s) => s.risk).filter((r) => r !== 'UNSPECIFIED'))];
            const uniquePolarities = [...new Set(nodeSignals.map((s) => s.polarity).filter((p) => p !== 'MIXED'))];
            const hasContradiction = uniqueRisks.length > 1 || uniquePolarities.length > 1;
            const consensusSummaryText =
              okResults.length <= 1
                ? 'Single active node responded — cross-model agreement not available (Heuristic AI Assessment; Requires Manual Verification).'
                : hasContradiction
                  ? `Contradiction / Divergence detected across ${okResults.length} nodes (${nodeSignals
                      .map((s) => `${s.provider}: ${formatConsensusNodeSignalLabel(s.risk, s.polarity)}`)
                      .join(' vs ')}) — manual PoC verification required.`
                  : `Aligned across ${okResults.length} nodes (${nodeSignals
                      .map((s) => `${s.provider}: ${s.risk}`)
                      .join(', ')}) — Heuristic AI Assessment (Requires Manual Verification).`;

            const rows = [
              {
                label: 'Agreement vs Contradiction',
                value: consensusSummaryText,
                tone: hasContradiction ? ('warning' as const) : ('info' as const),
              },
              ...data.results.map((r) => ({
                label: PROVIDER_BY_ID[r.provider]?.name || r.provider,
                value: r.text.length > 300 ? r.text.slice(0, 300) + '...' : r.text,
                tone: r.ok ? ('success' as const) : ('error' as const),
              })),
            ];

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Multi-AI Consensus (Heuristic AI Assessment — Requires Manual Verification) · ${label}${
                data.cached ? ` · ${data.cacheBadge || CACHED_BADGE_LABEL}` : ''
              }`,
              content: `${okResults.length}/${data.results!.length} AI node(s) responded${
                data.cached ? ` · ${data.cacheBadge || CACHED_BADGE_LABEL}` : ''
              }:`,
              tableRows: rows,
            }));

            if (okResults.length === 0) {
              appendBlock({
                kind: 'ai',
                title: `[KALI-DETERMINISTIC CONSENSUS FAILOVER] · ${label}`,
                providerBadge: KALI_ENGINE_BADGE,
                content: buildKaliAiVerifyFallback(
                  label,
                  targetPrompt,
                  '0/5 upstream AI nodes responded (rate-limited or unconfigured)',
                ),
              });
              return;
            }

            if (okResults.length === 1) {
              const single = okResults[0];
              const pDef = PROVIDER_BY_ID[single.provider];
              appendBlock({
                kind: 'ai',
                title: `[FINAL CONSENSUS VERDICT · HEURISTIC AI ASSESSMENT] · ${label}`,
                content: `> **Disclaimer:** Heuristic AI Assessment (Requires Manual Verification) — single-node output is not confirmed proof.\n\n${single.text}`,
                providerBadge: data.cached
                  ? `${pDef ? pDef.shortName : single.provider} · ${data.cacheBadge || CACHED_BADGE_LABEL}`
                  : pDef
                    ? `${pDef.shortName} · ${pDef.model}`
                    : single.provider,
              });
              return;
            }

            // Feed multi-node results + detected agreements/contradictions into reasoning engine
            const summaryPrompt = `Comparison: ${consensusSummaryText}\n\nNodes:\n${data.results
              .map((r) => `[${r.provider}|ok=${r.ok}] ${r.text}`)
              .join('\n\n')}\n\nSynthesize ONLY supported claims into [FINAL CONSENSUS VERDICT] listing Agreements, Contradictions, and "Heuristic AI Assessment (Requires Manual Verification)".`;

            await runAiTask({
              title: `[FINAL CONSENSUS VERDICT · HEURISTIC AI ASSESSMENT] · ${label}`,
              profile: 'reasoning',
              taskKind: 'synthesis',
              maxTokens: SYNTHESIS_MAX_TOKENS,
              noCache: verifyNoCache,
              systemPrompt:
                'Synthesize parallel node outputs into [FINAL CONSENSUS VERDICT]. State agreements & contradictions transparently, require deterministic proof for confirmed flaws, and mark "Verification Status: Heuristic AI Assessment (Requires Manual Verification)".',
              userPrompt: summaryPrompt,
              deterministicFallback: (reason) => buildKaliAiVerifyFallback(label, targetPrompt, reason),
            });
          } catch (err) {
            const errMsg = err instanceof Error ? err.message : 'Consensus engine network error.';
            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'ai',
              title: `[KALI-DETERMINISTIC CONSENSUS FAILOVER] · ${label}`,
              providerBadge: KALI_ENGINE_BADGE,
              content: buildKaliAiVerifyFallback(label, targetPrompt, errMsg),
            }));
          } finally {
            aiVerifyInFlightRef.current = false;
          }
          return;
        }

        case 'auto-recon': {
          const { cleaned: reconInput, noCache: reconNoCache, noAi: reconNoAi } = extractCommandFlags(rest);
          if (!reconInput) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: auto-recon <domain> [--fresh] [--no-ai]  (Chains dig + whois + subdomains + headers into AI/Kali attack surface report & saves VFS report)',
            });
            return;
          }
          const targetDomain = reconInput
            .replace(/^https?:\/\//i, '')
            .split('/')[0]
            .split(':')[0]
            .replace(/\.+$/, '')
            .toLowerCase();
          if (!checkActiveHuntScopeGuard(targetDomain)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Autonomous Recon Agent: Executing 6 cross-verified live modules (dig/DNSSEC + rdap + subdomains + header-check + ssl-check + top port-scan) for ${targetDomain}...`,
          });

          try {
            const runTimestampUtc = new Date().toISOString();
            const extractFailure = (err: unknown, fallbackLabel: string) => {
              const e = err as Error & {
                failureCode?: string;
                failureReason?: string;
                attempts?: number;
                timestampUtc?: string;
              };
              const reason = e?.failureReason || e?.message || fallbackLabel;
              return {
                ok: false as const,
                error: reason,
                failureCode: e?.failureCode || 'PROVIDER_FAILURE',
                failureReason: reason,
                attempts: e?.attempts ?? 0,
                timestampUtc: e?.timestampUtc || new Date().toISOString(),
              };
            };

            const [dnsWrap, whoisWrap, subWrap, headWrap, sslRes, portScanRes] = await Promise.all([
              queryDnsDoH(targetDomain)
                .then((data) => ({ ok: true as const, data }))
                .catch((err) => extractFailure(err, 'DNS DoH resolution failed')),
              queryWhoisRdap(targetDomain)
                .then((data) => ({ ok: true as const, data }))
                .catch((err) => extractFailure(err, 'RDAP registry lookup failed')),
              querySubdomainsCrtSh(targetDomain)
                .then((data) => ({ ok: true as const, data }))
                .catch((err) => extractFailure(err, 'Certificate Transparency / subdomain query failed')),
              queryHttpHeaders(`https://${targetDomain}`)
                .then((data) => ({ ok: true as const, data }))
                .catch((err) => extractFailure(err, 'HTTP header probe failed')),
              fetch('/api/tools/ssl', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: targetDomain }),
              })
                .then(async (r) => {
                  const parsed = await safeParseJsonResponse<{
                    sourceModule?: string;
                    timestampUtc?: string;
                    verificationStatus?: string;
                    notApplicable?: boolean;
                    httpOnlyTarget?: boolean;
                    reason?: string;
                    error?: string;
                    subjectCN?: string;
                    issuerOrg?: string;
                    tlsProtocol?: string;
                    sanStatus?: string;
                    sanMessage?: string;
                    chainStatus?: string;
                    authorized?: boolean;
                    expirationDisplay?: string;
                    validToUtc?: string | null;
                    daysRemaining?: number | null;
                    sans?: string[];
                  }>(r, 'SSL/TLS API');
                  const j = parsed.data;
                  return parsed.ok && j
                    ? { ok: true as const, ...j }
                    : {
                        ok: false as const,
                        error: j?.error || parsed.error || `TLS handshake failed (HTTP ${r.status})`,
                        timestampUtc: j?.timestampUtc || new Date().toISOString(),
                      };
                })
                .catch((err) => ({
                  ok: false as const,
                  error: err instanceof Error ? err.message : 'TLS handshake request failed',
                  timestampUtc: new Date().toISOString(),
                })),
              fetch('/api/tools/port-scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ host: targetDomain, mode: 'top' }),
              })
                .then(async (r) => {
                  const parsed = await safeParseJsonResponse<{
                    sourceModule?: string;
                    timestampUtc?: string;
                    verificationStatus?: string;
                    mode?: string;
                    error?: string;
                    ipv4Address?: string | null;
                    ipv6Address?: string | null;
                    scannedFamily?: string;
                    summary?: {
                      resolvedIp: string;
                      ipFamily: string;
                      openCount: number;
                      closedCount: number;
                      filteredCount: number;
                      errorCount: number;
                      edgeAttribution: string;
                      cdnEdgeProvider: string | null;
                    };
                    results?: Array<{
                      port: number;
                      state: string;
                      verifiedService: string;
                      confidence: string;
                      evidence: string;
                      httpStatus?: number;
                      severity?: 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
                      findingStatus?: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT VERIFIED';
                      edgeAttribution?: {
                        isEdge: boolean;
                        provider: string;
                        label: string;
                        signals: string[];
                        summaryNote: string;
                      };
                      tlsSanStatus?: string;
                      tlsChainStatus?: string;
                    }>;
                  }>(r, 'Port scan API');
                  const j = parsed.data;
                  return parsed.ok && j
                    ? { ok: true as const, ...j }
                    : {
                        ok: false as const,
                        error: j?.error || parsed.error || `Port scan failed (HTTP ${r.status})`,
                        timestampUtc: j?.timestampUtc || new Date().toISOString(),
                      };
                })
                .catch((err) => ({
                  ok: false as const,
                  error: err instanceof Error ? err.message : 'Port scan request failed',
                  timestampUtc: new Date().toISOString(),
                })),
            ]);

            const dnsRes = dnsWrap.ok ? dnsWrap.data : null;
            const whoisRes = whoisWrap.ok ? whoisWrap.data : null;
            const subRes = subWrap.ok ? subWrap.data : null;
            const headRes = headWrap.ok ? headWrap.data : null;

            const isReservedDoc =
              whoisRes?.isReservedDocumentation ?? isReservedDocumentationDomain(targetDomain);

            const ipv4List = dnsRes?.records.filter((r) => r.type === 'A').map((r) => r.data) || [];
            const ipv6List = dnsRes?.records.filter((r) => r.type === 'AAAA').map((r) => r.data) || [];
            const cnameList = dnsRes?.records.filter((r) => r.type === 'CNAME').map((r) => r.data) || [];
            const nsList = [
              ...(dnsRes?.records.filter((r) => r.type === 'NS').map((r) => r.data) || []),
              ...(whoisRes?.nameservers || []),
            ];

            const ipAttribution = attributeDnsInfrastructure({
              hostname: targetDomain,
              ipv4: ipv4List,
              ipv6: ipv6List,
              cnames: cnameList,
              nameservers: nsList,
              httpEdgeAttribution: headRes?.edgeAttribution || null,
            });

            // Reconcile live DoH DNSSEC (`do=true` + AD + DS/DNSKEY) with RDAP delegationSigned
            const effectiveDnssec = (() => {
              if (dnsRes?.dnssec) {
                const rdapSigned = whoisRes?.dnssecSigned;
                let status = dnsRes.dnssec.status;
                if (dnsRes.dnssec.adFlag && rdapSigned === true) {
                  status = 'SIGNED & VALIDATED';
                } else if (rdapSigned === true && status === 'UNSIGNED') {
                  status = 'SIGNED (UNVALIDATED)';
                }
                return {
                  ...dnsRes.dnssec,
                  ...(rdapSigned !== undefined ? { rdapDelegationSigned: rdapSigned } : {}),
                  status,
                };
              }
              if (whoisRes?.dnssecSigned === true) {
                return {
                  status: 'SIGNED (UNVALIDATED)' as const,
                  severity: 'INFORMATIONAL' as const,
                  advisoryNote: 'DNSSEC delegation signed in RDAP; DoH AD-bit unconfirmed.',
                  adFlag: false,
                  dsPresent: false,
                  dnskeyPresent: false,
                  rrsigPresent: false,
                  rdapDelegationSigned: true,
                  dsCount: 0,
                  dnskeyCount: 0,
                  rrsigCount: 0,
                  dsSamples: [] as string[],
                  resolver: 'rdap-only fallback',
                  validationMethod: 'RDAP Delegation Signed',
                  timestampUtc: runTimestampUtc,
                };
              }
              if (whoisRes?.dnssecSigned === false) {
                return {
                  status: 'UNSIGNED' as const,
                  severity: 'INFORMATIONAL' as const,
                  advisoryNote:
                    'DNSSEC is UNSIGNED (INFORMATIONAL). DNSSEC signing may be managed upstream by the DNS/hosting provider or parent registry. Missing DNSSEC alone is NOT a confirmed DNS spoofing or cache poisoning vulnerability.',
                  adFlag: false,
                  dsPresent: false,
                  dnskeyPresent: false,
                  rrsigPresent: false,
                  rdapDelegationSigned: false,
                  dsCount: 0,
                  dnskeyCount: 0,
                  rrsigCount: 0,
                  dsSamples: [] as string[],
                  resolver: 'rdap-only fallback',
                  validationMethod: 'RDAP Delegation Signed',
                  timestampUtc: runTimestampUtc,
                };
              }
              return {
                status: 'NOT VERIFIED' as const,
                severity: 'INFORMATIONAL' as const,
                advisoryNote: 'DNSSEC status could not be verified due to DNS/RDAP resolver failure.',
                adFlag: false,
                dsPresent: false,
                dnskeyPresent: false,
                rrsigPresent: false,
                dsCount: 0,
                dnskeyCount: 0,
                rrsigCount: 0,
                dsSamples: [] as string[],
                resolver: 'unavailable',
                validationMethod: 'RFC 4035 AD-bit + DS/DNSKEY Query',
                timestampUtc: runTimestampUtc,
              };
            })();

            const runStartMs = Date.parse(runTimestampUtc);
            const validateTs = (ts?: string) => (ts && validateEvidenceTimestamp(ts, runStartMs) ? ts : runTimestampUtc);
            const checkStatus = (exists: boolean, ts?: string) =>
              !exists ? 'NOT VERIFIED' : ts && validateEvidenceTimestamp(ts, runStartMs) ? 'VERIFIED' : 'INVALID / NOT VERIFIED';

            const provenance = {
              dig: dnsWrap.ok
                ? {
                    moduleName: 'DNS Resolution',
                    sourceModule: 'dig',
                    timestampUtc: validateTs(dnsWrap.data.timestampUtc),
                    verificationStatus: checkStatus(true, dnsWrap.data.timestampUtc),
                  }
                : {
                    moduleName: 'DNS Resolution',
                    sourceModule: 'dig',
                    timestampUtc: dnsWrap.timestampUtc,
                    verificationStatus: `FAILED (${dnsWrap.failureCode})`,
                    failureReason: dnsWrap.failureReason,
                    retriesAttempted: dnsWrap.attempts,
                  },
              rdap: whoisWrap.ok
                ? {
                    moduleName: 'RDAP / Domain Registration',
                    sourceModule: 'whois/rdap',
                    timestampUtc: validateTs(whoisWrap.data.timestampUtc),
                    verificationStatus: 'VERIFIED',
                  }
                : {
                    moduleName: 'RDAP / Domain Registration',
                    sourceModule: 'whois/rdap',
                    timestampUtc: whoisWrap.timestampUtc,
                    verificationStatus: `FAILED (${whoisWrap.failureCode})`,
                    failureReason: whoisWrap.failureReason,
                    retriesAttempted: whoisWrap.attempts,
                  },
              subdomains: subWrap.ok
                ? {
                    moduleName: 'Subdomain / CT Enumeration',
                    sourceModule: 'subdomains',
                    timestampUtc: runTimestampUtc,
                    verificationStatus: 'VERIFIED',
                  }
                : {
                    moduleName: 'Subdomain / CT Enumeration',
                    sourceModule: 'subdomains',
                    timestampUtc: subWrap.timestampUtc,
                    verificationStatus: `FAILED (${subWrap.failureCode})`,
                    failureReason: subWrap.failureReason,
                    retriesAttempted: subWrap.attempts,
                  },
              headers: headWrap.ok
                ? {
                    moduleName: 'HTTP Headers & Edge Audit',
                    sourceModule: 'header-check',
                    timestampUtc: validateTs(headWrap.data.timestampUtc),
                    verificationStatus: checkStatus(true, headWrap.data.timestampUtc),
                  }
                : {
                    moduleName: 'HTTP Headers & Edge Audit',
                    sourceModule: 'header-check',
                    timestampUtc: headWrap.timestampUtc,
                    verificationStatus: `FAILED (${headWrap.failureCode})`,
                    failureReason: headWrap.failureReason,
                    retriesAttempted: headWrap.attempts,
                  },
              sslCheck: (() => {
                const isSslHttpOnly = Boolean(
                  sslRes.ok && (sslRes.notApplicable || sslRes.verificationStatus?.startsWith('NOT APPLICABLE')),
                );
                if (isSslHttpOnly && sslRes.ok) {
                  return {
                    moduleName: 'TLS / SSL Certificate Inspection',
                    sourceModule: 'ssl-check',
                    timestampUtc: validateTs(sslRes.timestampUtc),
                    verificationStatus: 'NOT APPLICABLE / NO HTTPS',
                    failureReason: sslRes.reason || 'Port 443 CLOSED — target serves HTTP only',
                  };
                }
                return {
                  moduleName: 'TLS / SSL Certificate Inspection',
                  sourceModule: 'ssl-check',
                  timestampUtc: validateTs(sslRes.timestampUtc),
                  verificationStatus: sslRes.ok ? checkStatus(true, sslRes.timestampUtc) : 'FAILED (TLS_ERROR)',
                  ...(sslRes.ok ? {} : { failureReason: sslRes.error }),
                };
              })(),
              portScan: {
                moduleName: 'TCP Port & Banner Probe',
                sourceModule: 'port-scan',
                timestampUtc: validateTs(portScanRes.timestampUtc),
                verificationStatus: portScanRes.ok ? checkStatus(true, portScanRes.timestampUtc) : 'FAILED (SCAN_ERROR)',
                ...(portScanRes.ok ? {} : { failureReason: portScanRes.error }),
              },
            };

            const moduleSummary = summarizeSixModuleTelemetry(provenance);

            const whoisTelemetry = whoisWrap.ok
              ? {
                  sourceModule: 'whois/rdap',
                  timestampUtc: whoisWrap.data.timestampUtc || runTimestampUtc,
                  verificationStatus: 'VERIFIED',
                  rdapDomain: whoisWrap.data.rdapDomain || whoisWrap.data.domain,
                  registrar: whoisWrap.data.registrar || 'Not disclosed / Not Verified',
                  created: whoisWrap.data.created || null,
                  expires: whoisWrap.data.expires || null,
                  nameservers: whoisWrap.data.nameservers || [],
                  status: whoisWrap.data.status || [],
                  dnssecSigned:
                    whoisWrap.data.dnssecSigned === undefined ? 'Not Verified' : whoisWrap.data.dnssecSigned,
                  isReservedDocumentation: isReservedDoc,
                }
              : {
                  sourceModule: 'whois/rdap',
                  timestampUtc: whoisWrap.timestampUtc,
                  verificationStatus: `FAILED (${whoisWrap.failureCode})`,
                  failureCode: whoisWrap.failureCode,
                  failureReason: whoisWrap.failureReason,
                  attempts: whoisWrap.attempts,
                  registrar: `Unavailable (RDAP failed: ${whoisWrap.failureReason})`,
                  created: null,
                  expires: null,
                };

            const isSslNotApplicable = Boolean(
              sslRes.ok && (sslRes.notApplicable || sslRes.verificationStatus?.startsWith('NOT APPLICABLE')),
            );

            const sslTelemetry =
              sslRes.ok && isSslNotApplicable
                ? {
                    sourceModule: 'ssl-check',
                    timestampUtc: sslRes.timestampUtc || runTimestampUtc,
                    verificationStatus: 'NOT APPLICABLE / NO HTTPS',
                    notApplicable: true,
                    httpOnlyTarget: true,
                    reason: sslRes.reason || 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)',
                    error: sslRes.reason || 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)',
                    tlsProtocol: sslRes.tlsProtocol || 'N/A (HTTP only — Port 443 CLOSED)',
                    authorized: false,
                    sanStatus: 'NOT_APPLICABLE',
                    chainStatus: 'NOT_APPLICABLE',
                    expirationDisplay: sslRes.expirationDisplay || 'NOT APPLICABLE (Port 443 CLOSED — HTTP only)',
                  }
                : sslRes.ok
                  ? {
                      sourceModule: 'ssl-check',
                      timestampUtc: sslRes.timestampUtc || runTimestampUtc,
                      verificationStatus: 'VERIFIED',
                      subjectCN: sslRes.subjectCN,
                      issuerOrg: sslRes.issuerOrg,
                      tlsProtocol: sslRes.tlsProtocol,
                      sanStatus: sslRes.sanStatus,
                      sanMessage: sslRes.sanMessage,
                      chainStatus: sslRes.chainStatus,
                      authorized: sslRes.authorized,
                      expirationDisplay: sslRes.expirationDisplay,
                      validToUtc: sslRes.validToUtc,
                      daysRemaining: sslRes.daysRemaining,
                      sansCount: sslRes.sans?.length ?? 0,
                    }
                  : {
                      sourceModule: 'ssl-check',
                      timestampUtc: sslRes.timestampUtc || runTimestampUtc,
                      verificationStatus: 'FAILED (TLS_ERROR)',
                      error: sslRes.error,
                    };

            const portScanTelemetry = portScanRes.ok
              ? {
                  sourceModule: 'port-scan',
                  timestampUtc: portScanRes.timestampUtc || runTimestampUtc,
                  verificationStatus: 'VERIFIED',
                  mode: portScanRes.mode || 'top',
                  ipv4Address: portScanRes.ipv4Address,
                  ipv6Address: portScanRes.ipv6Address,
                  scannedFamily: portScanRes.scannedFamily,
                  summary: portScanRes.summary,
                  ports: (portScanRes.results || []).map((r) => ({
                    port: r.port,
                    state: r.state,
                    verifiedService: r.verifiedService,
                    confidence: r.confidence,
                    evidence: r.evidence,
                    httpStatus: r.httpStatus,
                    severity: r.severity,
                    findingStatus: r.findingStatus,
                    edgeAttribution: r.edgeAttribution,
                  })),
                }
              : {
                  sourceModule: 'port-scan',
                  timestampUtc: portScanRes.timestampUtc || runTimestampUtc,
                  verificationStatus: 'FAILED (SCAN_ERROR)',
                  error: portScanRes.error,
                };

            const headersTelemetry = headWrap.ok
              ? {
                  sourceModule: 'header-check',
                  timestampUtc: headWrap.data.timestampUtc || runTimestampUtc,
                  verificationStatus: 'VERIFIED',
                  url: headWrap.data.url,
                  fellBackToHttp: Boolean(headWrap.data.fellBackToHttp),
                  ...(headWrap.data.httpFallbackReason ? { httpFallbackReason: headWrap.data.httpFallbackReason } : {}),
                  status: headWrap.data.status,
                  edgeAttribution: headWrap.data.edgeAttribution,
                  score: headWrap.data.score,
                  maxScore: headWrap.data.maxScore ?? 100,
                  scoringMethodology: headWrap.data.scoringMethodology,
                  present: headWrap.data.present,
                  missing: headWrap.data.missing,
                  framingProtectedViaCsp: Boolean(headWrap.data.framingProtectedViaCsp),
                  hardeningRecommendations: headWrap.data.hardeningRecommendations || [],
                  stack: headWrap.data.detectedStack,
                }
              : {
                  sourceModule: 'header-check',
                  timestampUtc: headWrap.timestampUtc,
                  verificationStatus: `FAILED (${headWrap.failureCode})`,
                  error: headWrap.failureReason,
                };

            const subdomainsTelemetry = subWrap.ok
              ? {
                  sourceModule: 'subdomains',
                  timestampUtc: runTimestampUtc,
                  verificationStatus: 'VERIFIED',
                  source: subWrap.data.source,
                  ctLogEntriesFound: subWrap.data.ctEntriesFound,
                  dnsResolvedActiveHosts: subWrap.data.verifiedActiveHosts,
                  dnsCheckedCount: subWrap.data.dnsCheckedCount,
                  activeSubdomains: subWrap.data.activeSubdomains.slice(0, 30),
                  ctSubdomainsSample: subWrap.data.ctSubdomains.slice(0, 30),
                }
              : {
                  sourceModule: 'subdomains',
                  timestampUtc: subWrap.timestampUtc,
                  verificationStatus: `FAILED (${subWrap.failureCode})`,
                  error: subWrap.failureReason,
                  ctLogEntriesFound: 0,
                  dnsResolvedActiveHosts: 0,
                };

            const structuredFindings = buildStructuredReconFindings({
              timestampUtc: runTimestampUtc,
              dnssec: effectiveDnssec,
              ipAttribution,
              whois: {
                verificationStatus: whoisTelemetry.verificationStatus,
                timestampUtc: whoisTelemetry.timestampUtc,
                failureReason: !whoisWrap.ok ? whoisWrap.failureReason : undefined,
                registrar: whoisTelemetry.registrar,
              },
              sslCheck: sslTelemetry,
              headers: headersTelemetry,
              portScan: portScanTelemetry,
              subdomains: subdomainsTelemetry,
            });

            const reportObj = {
              domain: targetDomain,
              timestampUtc: runTimestampUtc,
              reservedDocumentationDomain: isReservedDoc,
              reservedNotice: isReservedDoc
                ? 'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761) — not a corporate production target.'
                : null,
              moduleProvenance: provenance,
              moduleTelemetrySummary: moduleSummary,
              structuredFindings,
              dns: dnsWrap.ok
                ? {
                    sourceModule: 'dig',
                    timestampUtc: dnsWrap.data.timestampUtc,
                    verificationStatus: 'VERIFIED',
                    status: dnsWrap.data.dnsStatus,
                    queriedTypes: dnsWrap.data.queriedTypes,
                    records: dnsWrap.data.records,
                  }
                : {
                    sourceModule: 'dig',
                    timestampUtc: dnsWrap.timestampUtc,
                    verificationStatus: `FAILED (${dnsWrap.failureCode})`,
                    error: dnsWrap.failureReason,
                    status: 'NOT VERIFIED',
                    queriedTypes: [],
                    records: [],
                  },
              dnssec: effectiveDnssec,
              ipAttribution,
              whois: whoisTelemetry,
              sslCheck: sslTelemetry,
              portScan: portScanTelemetry,
              subdomains: subdomainsTelemetry,
              headers: headersTelemetry,
            };

            const attributedIpDisplay =
              ipAttribution.ips.map((i) => i.formatted).join(' | ') || 'None';
            const headerBreakdownShort = headRes?.scoringMethodology?.breakdown
              ? headRes.scoringMethodology.breakdown
                  .map((item) => `${item.header}: ${item.awarded}/${item.weight}`)
                  .join(' · ')
              : '';

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Autonomous Cross-Module Recon Executed · ${targetDomain}`,
              content: `${moduleSummary.summaryLine} · ${runTimestampUtc}`,
              tableRows: [
                ...(isReservedDoc
                  ? [
                      {
                        label: '[IANA RESERVED]',
                        value: 'IANA Reserved Documentation Domain (RFC 2606 / RFC 6761)',
                        tone: 'info' as const,
                      },
                    ]
                  : []),
                {
                  label: 'Verified Modules',
                  value: `${moduleSummary.verifiedCount}/6: ${moduleSummary.verifiedModules.join(', ') || 'None'}`,
                  tone: moduleSummary.verifiedCount === 6 ? 'success' : 'info',
                },
                ...moduleSummary.missingModules.map((m) => ({
                  label: 'Missing / Unverified Module',
                  value: `${m.name} [${m.status}] — ${m.failureReason}${m.retriesAttempted > 0 ? ` (${m.retriesAttempted} attempt(s))` : ''}`,
                  tone: 'warning' as const,
                })),
                {
                  label: 'IPs & Edge Attribution',
                  value: attributedIpDisplay,
                  tone: ipAttribution.hasEdgeAttribution ? 'info' : 'accent',
                },
                {
                  label: 'Origin Attribution Note',
                  value: ipAttribution.originAttributionNote,
                  tone: 'muted',
                },
                {
                  label: 'DNS Status',
                  value: dnsWrap.ok
                    ? `${dnsWrap.data.dnsStatus} (${dnsWrap.data.records.length} deduplicated record(s))`
                    : `NOT VERIFIED (${dnsWrap.failureReason})`,
                  tone: dnsWrap.ok ? 'accent' : 'warning',
                },
                {
                  label: 'Registrar (RDAP)',
                  value: whoisWrap.ok
                    ? `${whoisWrap.data.registrar || 'Not disclosed by registry'}${
                        whoisWrap.data.rdapDomain && whoisWrap.data.rdapDomain !== targetDomain
                          ? ` (Root: ${whoisWrap.data.rdapDomain})`
                          : ''
                      }${whoisWrap.data.created ? ` · Created: ${whoisWrap.data.created}` : ''}${
                        whoisWrap.data.expires ? ` · Expires: ${whoisWrap.data.expires}` : ''
                      }`
                    : `Unavailable (RDAP failed: ${whoisWrap.failureReason})`,
                  tone: whoisWrap.ok ? 'accent' : 'warning',
                },
                {
                  label: 'DNSSEC Validation',
                  value: `${effectiveDnssec.status} (AD=${effectiveDnssec.adFlag ? '1' : '0'}, DS=${effectiveDnssec.dsCount}, DNSKEY=${effectiveDnssec.dnskeyCount})`,
                  tone: effectiveDnssec.status.startsWith('SIGNED & VALIDATED')
                    ? 'success'
                    : effectiveDnssec.status.startsWith('SIGNED')
                      ? 'info'
                      : 'warning',
                },
                {
                  label: 'TLS / SSL (ssl-check)',
                  value: isSslNotApplicable && sslRes.ok
                    ? sslRes.reason || 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)'
                    : sslRes.ok
                      ? `VERIFIED · ${sslRes.tlsProtocol} · SAN=${sslRes.sanStatus} · Chain=${sslRes.chainStatus} · ${sslRes.expirationDisplay}`
                      : `NOT VERIFIED (${sslRes.error})`,
                  tone: isSslNotApplicable
                    ? 'info'
                    : sslRes.ok
                      ? (sslRes.authorized ? 'success' : 'warning')
                      : 'warning',
                },
                {
                  label: 'Top Ports (port-scan)',
                  value: portScanRes.ok && portScanRes.summary
                    ? `VERIFIED · Open=${portScanRes.summary.openCount}, Closed=${portScanRes.summary.closedCount}, Filtered=${portScanRes.summary.filteredCount} · ${portScanRes.scannedFamily}`
                    : `NOT VERIFIED (${!portScanRes.ok ? portScanRes.error : 'No summary'})`,
                  tone: portScanRes.ok ? 'accent' : 'warning',
                },
                {
                  label: 'Certificate Transparency (CT) Log Entries',
                  value: subWrap.ok
                    ? `${subWrap.data.ctEntriesFound} deduplicated host(s)`
                    : `NOT VERIFIED (${subWrap.failureReason})`,
                  tone: subWrap.ok ? 'accent' : 'warning',
                },
                {
                  label: 'DNS-Resolved Active Hosts',
                  value: subWrap.ok
                    ? `${subWrap.data.verifiedActiveHosts} verified live (of ${subWrap.data.dnsCheckedCount} checked)`
                    : `NOT VERIFIED (${subWrap.failureReason})`,
                  tone: subWrap.ok && subWrap.data.verifiedActiveHosts > 0 ? 'success' : 'warning',
                },
                {
                  label: 'Header Hardening Score (0–100)',
                  value: headWrap.ok
                    ? `${headWrap.data.score}/${headWrap.data.maxScore ?? 100}${
                        headWrap.data.fellBackToHttp ? ` [HTTP Fallback: ${headWrap.data.url}]` : ''
                      }${headerBreakdownShort ? ` [${headerBreakdownShort}]` : ''}`
                    : `NOT VERIFIED (${headWrap.failureReason})`,
                  tone: headWrap.ok && headWrap.data.score >= 70 ? 'success' : 'warning',
                },
                {
                  label: 'Cross-Module Provenance',
                  value: Object.values(provenance)
                    .map((p) => `${p.sourceModule}:${p.verificationStatus}@${p.timestampUtc}`)
                    .join(' | '),
                  tone: 'muted',
                },
              ],
            }));

            const reportFilename = `recon_${targetDomain.replace(/[^a-z0-9.-]/g, '_')}.md`;

            captureIntoActiveHuntVault(extractAutoReconHuntFindings(reportObj), {
              target: targetDomain,
            });

            await runAiTask({
              title: `Autonomous Attack-Surface & Risk Assessment · ${targetDomain}`,
              profile: 'reasoning',
              taskKind: 'synthesis',
              maxTokens: SYNTHESIS_MAX_TOKENS,
              noCache: reconNoCache,
              noAi: reconNoAi,
              systemPrompt:
                'EVIDENCE SCHEMA: Use ONLY provided JSON (moduleTelemetrySummary, structuredFindings, 6 modules). Treat missingModules as NOT VERIFIED; never invent Registrar dates/IPs/ports/vulns. Each finding must include inline: Evidence, Source (module+timestampUtc), Confidence (HIGH|MEDIUM|LOW), Status (CONFIRMED|POTENTIAL|INFORMATIONAL|NOT VERIFIED). SEVERITY LOCKS: HTTP 403/401 on 8080/8443 behind CDN/WAF edge = [INFORMATIONAL]; DNSSEC UNSIGNED = [INFORMATIONAL] (note parent registry/provider, no spoofing claims); missing headers = [INFORMATIONAL]; keep FILTERED as FILTERED. Separate Confirmed vs Potential vs Informational; if 0 confirmed vulns state exact line: "No confirmed vulnerabilities; overall risk assessment requires further testing.". Respect ipAttribution.originAttributionNote (if hasEdgeAttribution state "Origin IP not discovered from observed telemetry; edge/WAF filtering observed."). Report CT entries vs active DNS hosts separately. Sections: (1) Executive Summary, (2) 6-Module Telemetry Provenance, (3) DNS/DNSSEC/Edge vs Origin, (4) TLS & Port Posture, (5) Header Score (0–100), (6) Subdomains, (7) Defensive Next Steps.',
              userPrompt: `Target Domain: ${targetDomain}\nVerified Cross-Module Recon Telemetry JSON:\n${JSON.stringify(reportObj, null, 2)}`,
              deterministicFallback: (reason) => buildKaliAutoReconReport(reportObj, reason),
              onCompleteText: (fullText) => {
                const confirmedVulnsCount = structuredFindings.filter(
                  (f) =>
                    f.status === 'CONFIRMED' &&
                    (f.severity === 'MEDIUM' || f.severity === 'HIGH' || f.severity === 'CRITICAL'),
                ).length;
                const sanitizedText = enforceEvidenceSeverityCeiling(fullText, reportObj);
                const consistency = verifyReportConsistency(reportObj, sanitizedText);
                const baselineRiskNote =
                  confirmedVulnsCount === 0
                    ? '\n\n### Overall Risk Assessment Summary\n"No confirmed vulnerabilities; overall risk assessment requires further testing."'
                    : '';
                const fullMarkdown = `# Autonomous Recon Report: ${targetDomain}\nGenerated: ${reportObj.timestampUtc}\nModules Verified: ${moduleSummary.summaryLine}\n\n${sanitizedText}${baselineRiskNote}\n\n---\n**Report Audit & Consistency Log:** ${consistency.auditLog} (Verified at ${reportObj.timestampUtc})`;
                const saved = mutateVfs((currVfs) =>
                  writeFileAtPath(currVfs, normalizePath(cwd, reportFilename), fullMarkdown),
                );
                if (saved.ok) {
                  appendBlock({
                    kind: 'text',
                    tone: 'success',
                    content: `[✓] Recon report saved to Virtual File System as "${reportFilename}" (run "cat ${reportFilename}").`,
                  });
                }
              },
            });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Autonomous recon failed.',
            }));
          }
          return;
        }

        case 'bounty-report': {
          const { cleaned: bountyInputRaw, noCache: bountyNoCache, noAi: bountyNoAi } = extractCommandFlags(rest);
          if (!bountyInputRaw) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: bounty-report <finding_description_or_filename> [--no-ai]  (Generates HackerOne/Bugcrowd report & saves bounty_report.md)',
            });
            return;
          }
          const maybePath = normalizePath(cwd, bountyInputRaw);
          const fileNode = !bountyInputRaw.includes('\n') && !bountyInputRaw.includes(' ') ? getNodeAtPath(vfsRef.current, maybePath) : null;
          const findingInput = fileNode && fileNode.type === 'file' ? fileNode.content || '' : bountyInputRaw;
          const label = fileNode ? bountyInputRaw : 'finding summary';

          await runAiTask({
            title: `Bug Bounty Report Generator · ${label}`,
            profile: 'reasoning',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: bountyNoCache,
            noAi: bountyNoAi,
            systemPrompt:
              'Write concise evidence-based HackerOne/Bugcrowd Markdown report (never fabricate responses/endpoints; mark missing proof "Not Verified / Needs PoC"). Include 9 sections: 1.Finding Title 2.Affected Target 3.Severity & CVSS 4.Verified Technical Evidence 5.Reproduction 6.Security Impact 7.False-Positive Notes 8.Remediation 9.Verification Status.',
            userPrompt: `Vulnerability Finding / Source (${label}):\n\`\`\`\n${findingInput}\n\`\`\``,
            deterministicFallback: (reason) => buildKaliBountyReportFallback(findingInput, label, reason),
            onCompleteText: (fullText) => {
              const reportFilename = 'bounty_report.md';
              const fullMarkdown = `# Bug Bounty Vulnerability Report\nGenerated by SuJu Term · ${new Date().toUTCString()}\n\n${fullText}`;
              const saved = mutateVfs((currVfs) =>
                writeFileAtPath(currVfs, normalizePath(cwd, reportFilename), fullMarkdown),
              );
              if (saved.ok) {
                appendBlock({
                  kind: 'text',
                  tone: 'success',
                  content: `[✓] Bug bounty report saved to VFS as "${reportFilename}" (run "cat ${reportFilename}").`,
                });
              }
            },
          });
          return;
        }

        case 'ai-build': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content: 'Usage: ai-build [<filename>] <instructions>  (e.g., ai-build scanner.py write port scanner, or ai-build Write a python script to check port 80)',
            });
            return;
          }
          const firstSp = rest.search(/\s/);
          const candidateFile = firstSp === -1 ? rest : rest.slice(0, firstSp).trim();
          const hasValidExt = !!detectLanguageFromFilename(candidateFile);

          let targetFile: string;
          let instructions: string;

          if (hasValidExt) {
            targetFile = candidateFile;
            instructions = firstSp === -1 ? 'defensive security script' : rest.slice(firstSp + 1).trim();
          } else {
            const lowerRest = rest.toLowerCase();
            if (lowerRest.includes('javascript') || lowerRest.includes(' node ') || lowerRest.endsWith(' js') || /\bjs\b/.test(lowerRest)) {
              targetFile = 'script.js';
            } else if (lowerRest.includes(' c++') || lowerRest.includes('cpp') || lowerRest.includes('g++')) {
              targetFile = 'main.cpp';
            } else if (lowerRest.includes(' c ') || lowerRest.startsWith('c ') || lowerRest.endsWith(' c')) {
              targetFile = 'main.c';
            } else if (lowerRest.includes('java')) {
              targetFile = 'Main.java';
            } else if (lowerRest.includes('bash') || lowerRest.includes('shell') || lowerRest.includes('sh script')) {
              targetFile = 'script.sh';
            } else if (lowerRest.includes('golang') || lowerRest.includes('go script') || lowerRest.includes('in go')) {
              targetFile = 'main.go';
            } else if (/\brust\b/.test(lowerRest) || lowerRest.includes('rs script')) {
              targetFile = 'main.rs';
            } else if (lowerRest.includes('php')) {
              targetFile = 'script.php';
            } else if (lowerRest.includes('ruby') || lowerRest.includes(' rb ')) {
              targetFile = 'script.rb';
            } else {
              targetFile = 'generated_script.py';
            }
            instructions = rest.trim();
          }

          const abs = normalizePath(cwd, targetFile);
          const detected = detectLanguageFromFilename(targetFile);
          if (!detected) {
            appendBlock({
              kind: 'text',
              tone: 'error',
              content: `ai-build: unsupported file extension for "${targetFile}". Use .py, .js, .c, .cpp, .java, .sh, .go, .rs, .php, .rb`,
            });
            return;
          }

          await runAiTask({
            title: `Direct-to-File AI Builder -> ${targetFile}`,
            profile: 'code',
            taskKind: 'code',
            maxTokens: STANDARD_MAX_TOKENS,
            systemPrompt: `Generate clean compilable ${detected.label} code. Output ONLY executable code in ONE fenced block; zero filler.`,
            userPrompt: `Filename: ${targetFile}\nInstructions: ${instructions}`,
            onCompleteText: (fullText, blockId) => {
              const code = extractFirstCodeBlock(fullText);
              if (code) {
                const res = mutateVfs((currVfs) => writeFileAtPath(currVfs, abs, code));
                if (res.ok) {
                  appendBlock({
                    kind: 'text',
                    tone: 'success',
                    content: `[✓] Built & saved "${targetFile}" (${code.length} bytes). Execute with: run ${targetFile}`,
                  });
                  updateBlock(blockId, (b) => ({
                    ...b,
                    generatedFile: { filename: targetFile },
                  }));
                }
              }
            },
          });
          return;
        }

        case 'code-vuln': {
          const hasVaultFlag = /(?:^|\s)--vault(?=\s|$)/i.test(rest);
          const restNoVault = rest.replace(/(?:^|\s)--vault(?=\s|$)/gi, ' ').trim();
          const { cleaned: vulnTargetRaw, noCache: vulnNoCache, noAi: vulnNoAi } = extractCommandFlags(restNoVault);
          if (!vulnTargetRaw) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: code-vuln <filename_or_inline_code> [--no-ai] [--vault]' });
            return;
          }
          const maybePath = normalizePath(cwd, vulnTargetRaw);
          const fileNode = !vulnTargetRaw.includes('\n') && !vulnTargetRaw.includes(' ') ? getNodeAtPath(vfsRef.current, maybePath) : null;
          const codeInput = fileNode && fileNode.type === 'file' ? fileNode.content || '' : vulnTargetRaw;
          const label = fileNode ? vulnTargetRaw : 'inline snippet';
          const staticSinks = scanCodeStaticSinks(codeInput);

          if (staticSinks.length === 0) {
            appendBlock({
              kind: 'ai',
              title: `Code Vulnerability Audit · ${label}`,
              providerBadge: kaliMode || vulnNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliCodeVulnReport(codeInput, label),
            });
            return;
          }

          const sinkSummary = staticSinks
            .map((s) => `- [${s.severity}] ${s.title} at Line ${s.lineNumber} (${s.cwe}): \`${s.snippet}\``)
            .join('\n');

          captureIntoActiveHuntVault(extractCodeVulnHuntFindings(staticSinks, label), {
            target: label,
            isLocalArtifact: true,
            explicitVaultScope: hasVaultFlag,
          });

          await runAiTask({
            title: `Code Vulnerability Audit · ${label}`,
            profile: 'code',
            taskKind: 'code',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: vulnNoCache,
            noAi: vulnNoAi,
            systemPrompt:
              'EVIDENCE-FIRST STATIC AUDIT RULE: Report a vulnerability ([CRITICAL]/[HIGH]/[MEDIUM]/[LOW]) ONLY when an actual dangerous sink exists in the source (SQL concatenation, eval/exec, os.system/subprocess shell=True, innerHTML/dangerouslySetInnerHTML, hardcoded secrets, weak crypto md5/sha1 for passwords, path traversal, SSRF, unsafe deserialization). Always cite the exact Line number (Line X) and verbatim snippet. NEVER invent hypothetical weaknesses (no generic input validation or division-by-zero warnings). Provide patched code in ONE fenced block.',
            userPrompt: `Audit target (${label}). Deterministic SAST pre-scan found:\n${sinkSummary}\n\nSource:\n\`\`\`\n${codeInput}\n\`\`\``,
            deterministicFallback: (reason) => buildKaliCodeVulnReport(codeInput, label, reason),
          });
          return;
        }

        case 'headers':
        case 'header-check': {
          const { cleaned: headerTarget, noCache: headerNoCache, noAi: headerNoAi } = extractCommandFlags(rest);
          if (!headerTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: `Usage: ${cmd} <url> [--no-ai]  (e.g., headers https://example.com)` });
            return;
          }
          if (!checkActiveHuntScopeGuard(headerTarget)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Inspecting live HTTP security & server headers for ${headerTarget}...`,
          });
          try {
            const data = await queryHttpHeaders(headerTarget);
            const recs = data.hardeningRecommendations || [];
            const weightBreakdown = data.scoringMethodology?.breakdown
              ? data.scoringMethodology.breakdown
                  .map((item) => `${item.label}: ${item.awarded}/${item.weight}`)
                  .join(' · ')
              : data.weights
                ? Object.entries(data.weights)
                    .map(([k, w]) => `${k}: ${w.awarded}/${w.weight}`)
                    .join(' · ')
                : '';

            const dedupPresent = [...new Set(data.present || [])];
            const dedupMissing = [...new Set(data.missing || [])];

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live HTTP Headers & Weighted Posture Audit · ${data.url}`,
              content: `HTTP ${data.status} · Header Hardening Score (0–100): ${data.score}/${data.maxScore ?? 100}${
                data.detectedStack.length ? ` · Stack: ${data.detectedStack.join(', ')}` : ''
              }${data.timestampUtc ? ` · ${data.timestampUtc}` : ''}`,
              tableRows: [
                ...(data.fellBackToHttp
                  ? [
                      {
                        label: '[HTTPS -> HTTP FALLBACK]',
                        value:
                          data.httpFallbackReason ||
                          `HTTPS unavailable on port 443; audited ${data.url} over HTTP.`,
                        tone: 'info' as const,
                      },
                    ]
                  : []),
                ...(weightBreakdown
                  ? [{ label: '[0–100 SCORING WEIGHTS]', value: weightBreakdown, tone: 'info' as const }]
                  : []),
                ...(data.scoringMethodology?.vulnerabilitySeparationNotice
                  ? [
                      {
                        label: '[METHODOLOGY NOTICE]',
                        value: data.scoringMethodology.vulnerabilitySeparationNotice,
                        tone: 'muted' as const,
                      },
                    ]
                  : []),
                ...(data.edgeAttribution
                  ? [
                      {
                        label: '[EDGE vs. ORIGIN]',
                        value: `${data.edgeAttribution.label} — ${data.edgeAttribution.summaryNote}`,
                        tone: data.edgeAttribution.isEdge ? ('info' as const) : ('muted' as const),
                      },
                    ]
                  : []),
                ...(data.headers['server']
                  ? [{ label: '[TECH] server', value: data.headers['server'], tone: 'accent' as const }]
                  : []),
                ...(data.headers['x-powered-by']
                  ? [{ label: '[TECH] x-powered-by', value: data.headers['x-powered-by'], tone: 'warning' as const }]
                  : []),
                ...(data.cookieFlags
                  ? [
                      {
                        label: '[COOKIE FLAGS]',
                        value: `HttpOnly=${data.cookieFlags.hasHttpOnly ? 'YES' : 'NO'}, Secure=${
                          data.cookieFlags.hasSecure ? 'YES' : 'NO'
                        }, SameSite=${data.cookieFlags.hasSameSite ? 'YES' : 'NO'}`,
                        tone:
                          data.cookieFlags.hasHttpOnly && data.cookieFlags.hasSecure
                            ? ('success' as const)
                            : ('warning' as const),
                      },
                    ]
                  : []),
                ...dedupPresent.map((h) => {
                  const baseKey = h.replace(/\s*\(.*\)$/, '');
                  return {
                    label: `[PASS] ${h}`,
                    value:
                      data.headers?.[baseKey] ||
                      (h.includes('frame-ancestors') ? 'Protected via CSP frame-ancestors directive' : 'Set'),
                    tone: 'success' as const,
                  };
                }),
                ...(recs.length > 0
                  ? recs.map((r) => ({
                      label: `[INFORMATIONAL / HARDENING] ${r.header}`,
                      value: r.message,
                      tone: 'info' as const,
                    }))
                  : dedupMissing.map((h) => ({
                      label: `[INFORMATIONAL / HARDENING] ${h}`,
                      value: 'Header absent — defense-in-depth hardening recommendation (not a confirmed vulnerability)',
                      tone: 'info' as const,
                    }))),
              ],
            }));

            const dedupTelemetry = {
              sourceModule: data.sourceModule || 'header-check',
              timestampUtc: data.timestampUtc || new Date().toISOString(),
              verificationStatus: data.verificationStatus || 'VERIFIED',
              url: data.url,
              status: data.status,
              edgeAttribution: data.edgeAttribution,
              weightedScore: `${data.score}/${data.maxScore ?? 100}`,
              scoringMethodology: data.scoringMethodology,
              weights: data.weights,
              framingProtectedViaCsp: Boolean(data.framingProtectedViaCsp),
              presentControls: dedupPresent,
              hardeningRecommendations: recs,
              cookieFlags: data.cookieFlags,
              detectedStack: data.detectedStack,
            };

            captureIntoActiveHuntVault(extractHeaderCheckHuntFindings(data), { target: data.url });

            await runAiTask({
              title: `AI Header Hardening Brief · ${data.url}`,
              profile: 'fast',
              taskKind: 'audit',
              maxTokens: STANDARD_MAX_TOKENS,
              noCache: headerNoCache,
              noAi: headerNoAi,
              systemPrompt:
                'STRICT EVIDENCE: Review ONLY provided header JSON. Missing headers generate ONLY [INFORMATIONAL / HARDENING] advice (never confirmed vulns). Keep scoringMethodology weights verbatim, no duplicates, concise Nginx/Helmet fixes.',
              userPrompt: `Verified Header Audit JSON:\n${JSON.stringify(dedupTelemetry, null, 2)}`,
              deterministicFallback: (reason) => buildKaliHeaderReport(data, reason),
            });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Header audit network failure.',
            }));
          }
          return;
        }

        case 'payload-lab': {
          const { cleaned: payloadTopic, noCache: payloadNoCache, noAi: payloadNoAi } = extractCommandFlags(rest);
          if (!payloadTopic) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: payload-lab <vuln_type> [--no-ai]  (e.g., payload-lab xss, sqli, ssrf)' });
            return;
          }
          await runAiTask({
            title: `Payload Lab (Educational & Defensive) · ${payloadTopic}`,
            profile: 'code',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: payloadNoCache,
            noAi: payloadNoAi,
            systemPrompt:
              'Educational Lab: Explain (1) parser boundary mechanics, (2) benign QA/CTF canary syntax ONLY (no exploits/reverse shells/WAF bypasses), (3) SIEM/WAF detection, (4) parameterized/encoded mitigation.',
            userPrompt: `Explain safe authorized QA/CTF testing concepts, benign detection markers, and defensive remediation for: ${payloadTopic}`,
            deterministicFallback: (reason) => buildKaliCheatSheetResponse(payloadTopic, reason),
          });
          return;
        }

        case 'log-hunter': {
          const { cleaned: logTargetRaw, noCache: logNoCache, noAi: logNoAi } = extractCommandFlags(rest);
          if (!logTargetRaw) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: log-hunter <log_snippet_or_filename> [--no-ai]  (try: log-hunter sample_auth.log)' });
            return;
          }
          const maybePath = normalizePath(cwd, logTargetRaw);
          const fileNode = !logTargetRaw.includes('\n') && !logTargetRaw.includes(' ') ? getNodeAtPath(vfsRef.current, maybePath) : null;
          const logText = fileNode && fileNode.type === 'file' ? fileNode.content || '' : logTargetRaw;
          const logLabel = fileNode ? logTargetRaw : 'Inline Snippet';
          const summary = analyzeLogsLocal(logText);

          appendBlock({
            kind: 'table',
            title: `Local Log Parser · ${logLabel}`,
            content: `Parsed ${summary.lineCount} line(s)${summary.hasSyntheticTestNetIps ? ' · [SYNTHETIC / DOCUMENTATION TEST-NET IPs DETECTED]' : ''}`,
            tableRows: [
              { label: 'SSH / Auth Failures', value: String(summary.sshAuthFailures), tone: summary.sshAuthFailures > 0 ? 'warning' : 'success' },
              { label: 'HTTP 4xx Client Errors (401/403/404)', value: String(summary.http4xxErrors), tone: summary.http4xxErrors > 0 ? 'warning' : 'info' },
              { label: 'HTTP 429 Rate-Limit Events', value: String(summary.http429RateLimits), tone: summary.http429RateLimits > 0 ? 'accent' : 'info' },
              { label: 'Successful Logins / Normal Events', value: String(summary.successfulEvents), tone: 'success' },
              {
                label: 'Top Source IPs (Annotated)',
                value: summary.ipAnnotations.map((a) => `${a.ip} (${a.count}x) ${a.tag}`).join(' | ') || 'None',
                tone: summary.hasSyntheticTestNetIps ? 'accent' : 'info',
              },
              {
                label: 'Observed Timestamps',
                value: summary.timestamps.slice(0, 4).join(', ') || 'None parsed',
              },
              {
                label: 'Probed Paths',
                value: summary.suspiciousPaths.join(', ') || 'None detected',
                tone: summary.suspiciousPaths.length ? 'warning' : 'info',
              },
            ],
          });

          await runAiTask({
            title: 'Log-Hunter Threat & IOC Analysis',
            profile: 'reasoning',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: logNoCache,
            noAi: logNoAi,
            systemPrompt:
              'Analyze logs with separated counters (SSH/Auth Failures, HTTP 4xx Errors, HTTP 429 Rate-Limits, Successful Events). Distinguish confirmed attacks from suspicious anomalies with observed timestamps and confidence levels. Tag RFC 5737 IPs (192.0.2.x, 198.51.100.x, 203.0.113.x) explicitly as [SYNTHETIC / DOCUMENTATION TEST-NET IP] and NEVER recommend production firewall blocks for synthetic/TEST-NET or RFC1918 IPs without context.',
            userPrompt: `Separated Telemetry:\n- SSH/Auth Failures: ${summary.sshAuthFailures}\n- HTTP 4xx Errors: ${summary.http4xxErrors}\n- HTTP 429 Rate-Limits: ${summary.http429RateLimits}\n- Successful/Normal Events: ${summary.successfulEvents}\n- Top IPs: ${summary.ipAnnotations.map((a) => `${a.ip} (${a.count}x ${a.tag})`).join(', ') || 'none'}\n- Timestamps: ${summary.timestamps.join(', ') || 'none'}\n\nLog data:\n${logText.slice(0, 12000)}`,
            deterministicFallback: (reason) => buildKaliLogHunterFallback(summary, logLabel, reason),
          });
          return;
        }

        case 'hash-id': {
          const { cleaned: hashTarget, noCache: hashNoCache, noAi: hashNoAi } = extractCommandFlags(rest);
          if (!hashTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: hash-id <hash_or_jwt_string> [--no-ai]' });
            return;
          }
          const idRes = identifyHashLocal(hashTarget);
          appendBlock({
            kind: 'table',
            title: 'Deterministic Hash / Token Classifier',
            content: `Length: ${idRes.length} chars · Encoding: ${idRes.encoding}`,
            tableRows: [
              { label: 'Likely Algorithm(s)', value: idRes.candidates.join(' / '), tone: 'accent' },
              ...(idRes.jwtDecoded
                ? [
                    { label: 'JWT Header', value: JSON.stringify(idRes.jwtDecoded.header) },
                    { label: 'JWT Claims', value: JSON.stringify(idRes.jwtDecoded.payloadPreview) },
                  ]
                : []),
            ],
          });

          await runAiTask({
            title: 'Cryptographic Strength & Migration Brief',
            profile: 'fast',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: hashNoCache,
            noAi: hashNoAi,
            systemPrompt:
              'Summarize cryptographic resistance and modern migration targets (Argon2id, bcrypt, SHA-256/HMAC, JWT verification best practices).',
            userPrompt: `Identified candidates: ${idRes.candidates.join(', ')}\nLength: ${idRes.length}\nEncoding: ${idRes.encoding}\n${
              idRes.jwtDecoded ? `JWT Header: ${JSON.stringify(idRes.jwtDecoded.header)}` : ''
            }`,
            deterministicFallback: (reason) => buildKaliHashIdFallback(idRes, reason),
          });
          return;
        }

        case 'cve-lookup': {
          const hasVaultFlag = /(?:^|\s)--vault(?=\s|$)/i.test(rest);
          const restNoVault = rest.replace(/(?:^|\s)--vault(?=\s|$)/gi, ' ').trim();
          const { cleaned: cveQuery, noCache: cveNoCache, noAi: cveNoAi } = extractCommandFlags(restNoVault);
          if (!cveQuery) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: cve-lookup <software_and_version> [--no-ai] [--vault]  (e.g., cve-lookup express 4.17.1)' });
            return;
          }

          const queryParts = cveQuery.split(/\s+/);
          const pkgName = queryParts[0] || cveQuery;
          const rawVer = queryParts[1] || 'unspecified';
          let parsedVersionLabel = formatParsedVersionLabel(rawVer);
          let activeMatches: OsvVulnerabilityRecord[] = [];
          let patchedMatches: OsvVulnerabilityRecord[] = [];
          let activeCount = 0;
          let patchedCount = 0;
          let osvVerified = false;
          let osvError: string | undefined;
          let osvStatus = 'OSV.DEV LOOKUP ERROR / UNVERIFIED (Query did not complete)';

          try {
            const osvRes = await fetch('/api/tools/cve', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ query: cveQuery }),
            });
            const osvParsed = await safeParseJsonResponse<{
              packageName?: string;
              version?: string;
              parsedVersionLabel?: string;
              activeCount?: number;
              patchedCount?: number;
              osvVerified?: boolean;
              osvError?: string;
              status?: string;
              error?: string;
              osvMatches?: OsvVulnerabilityRecord[];
              patchedMatches?: OsvVulnerabilityRecord[];
            }>(osvRes, 'CVE lookup API');
            if (osvParsed.ok && osvParsed.data) {
              const osvData = osvParsed.data;
              parsedVersionLabel = osvData.parsedVersionLabel || parsedVersionLabel;
              activeMatches = osvData.osvMatches || [];
              patchedMatches = osvData.patchedMatches || [];
              activeCount = osvData.activeCount ?? activeMatches.length;
              patchedCount = osvData.patchedCount ?? patchedMatches.length;
              osvVerified = osvData.osvVerified ?? true;
              osvError = osvData.osvError;
              osvStatus =
                osvData.status ||
                (!osvVerified
                  ? `OSV.DEV LOOKUP ERROR / UNVERIFIED (${osvError || 'Upstream OSV query failed'})`
                  : activeCount === 0
                    ? 'NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)'
                    : `${activeCount} ACTIVE UNPATCHED ADVISORY(IES) DETECTED`);
            } else {
              osvVerified = false;
              osvError = osvParsed.data?.error || osvParsed.error || `HTTP ${osvRes.status}`;
              osvStatus = `OSV.DEV LOOKUP ERROR / UNVERIFIED (${osvError})`;
            }
          } catch (err) {
            osvVerified = false;
            osvError = err instanceof Error ? err.message : 'Network error querying /api/tools/cve';
            osvStatus = `OSV.DEV LOOKUP ERROR / UNVERIFIED (${osvError})`;
          }

          const telemetrySummary = buildAuthoritativeOsvTelemetrySummary({
            query: cveQuery,
            packageName: pkgName,
            version: rawVer,
            parsedVersionLabel,
            activeCount,
            patchedCount,
            status: osvStatus,
            osvVerified,
            osvError,
            osvMatches: activeMatches,
            patchedMatches,
          });

          appendBlock({
            kind: 'table',
            title: telemetrySummary.title,
            content: telemetrySummary.subtitle,
            tableRows: [
              { label: 'Package & Parsed Version', value: `${pkgName} · ${parsedVersionLabel}`, tone: 'accent' as const },
              {
                label: 'Active vs. Patched Count',
                value: osvVerified
                  ? `Active Unpatched Advisories: ${activeCount} | Filtered Already-Patched Advisories: ${patchedCount}`
                  : `Unverified (OSV lookup error: ${osvError || 'unavailable'})`,
                tone: !osvVerified || activeCount > 0 ? ('warning' as const) : ('success' as const),
              },
              {
                label: 'Deterministic Status',
                value: telemetrySummary.statusLine,
                tone: !osvVerified || activeCount > 0 ? ('error' as const) : ('success' as const),
              },
              ...activeMatches.map((m) => ({
                label: `[ACTIVE] ${m.id} (CVSS: ${m.cvss || 'UNKNOWN'})`,
                value: `Range: ${m.affectedRange || 'UNKNOWN'} | Fixed: ${m.fixedVersion || 'UNKNOWN'} | URL: ${m.advisoryUrl} — ${m.summary}`,
                tone: 'warning' as const,
              })),
              ...patchedMatches.slice(0, 4).map((p) => ({
                label: `[PATCHED / NOT AFFECTED] ${p.id}`,
                value: `Fixed in: ${p.fixedVersion || 'UNKNOWN'} | Range: ${p.affectedRange || 'UNKNOWN'} | URL: ${p.advisoryUrl}`,
                tone: 'muted' as const,
              })),
            ],
          });

          captureIntoActiveHuntVault(extractCveLookupHuntFindings(cveQuery, activeMatches), {
            target: pkgName,
            isLocalArtifact: true,
            explicitVaultScope: hasVaultFlag,
          });

          const osvEvidencePrompt = !osvVerified
            ? `\n\nAuthoritative OSV.dev Telemetry Error: OSV.dev query failed or returned non-OK (${osvError || 'unknown error'}). Status is UNVERIFIED — DO NOT report that 0 CVEs exist.`
            : activeMatches.length > 0
              ? `\n\nAuthoritative OSV.dev Active Advisories (${activeCount} active, ${patchedCount} already-patched filtered):\n${activeMatches
                  .map(
                    (m) =>
                      `- ${m.id} | CVSS=${m.cvss || 'UNKNOWN'} | Range=${m.affectedRange || 'UNKNOWN'} | Fixed=${m.fixedVersion || 'UNKNOWN'} | URL=${m.advisoryUrl} | Summary=${m.summary}`,
                  )
                  .join('\n')}`
              : `\n\nAuthoritative OSV.dev Telemetry: Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL). Active=0, Filtered Already-Patched=${patchedCount}.`;

          await runAiTask({
            title: `CVE Advisory Brief · ${cveQuery}`,
            profile: 'reasoning',
            taskKind: 'audit',
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: cveNoCache,
            noAi: cveNoAi,
            systemPrompt: !osvVerified
              ? `STRICT ANTI-HALLUCINATION RULE: The OSV.dev CVE lookup FAILED (${osvError || 'API unavailable'}). Explicitly state "Status: OSV.DEV LOOKUP ERROR / UNVERIFIED" and advise retrying later or checking vendor security trackers manually. NEVER claim 0 CVEs exist and NEVER invent CVE IDs.`
              : activeCount === 0
                ? `STRICT ANTI-HALLUCINATION RULE: Authoritative OSV.dev telemetry found 0 ACTIVE UNPATCHED CVEs for "${cveQuery}" (and deterministically filtered ${patchedCount} already-patched historical advisory(ies)). Explicitly state "Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)" and DO NOT list already-patched historical CVEs as active vulnerabilities. Never invent CVE IDs, CVSS scores, or fixed versions.`
                : 'STRICT ANTI-HALLUCINATION RULE: Summarize ONLY the verified OSV.dev active advisories passed below (ID, CVSS, affected range, fixed version, and official OSV URL). If CVSS or fixed version is UNKNOWN, state UNKNOWN — NEVER guess or invent CVE IDs, CVSS scores, or fixed versions.',
            userPrompt: `Lookup verified CVEs and remediation for: ${cveQuery} (Parsed Version: ${parsedVersionLabel})${osvEvidencePrompt}`,
            deterministicFallback: (reason) =>
              buildKaliCveFallback(cveQuery, activeMatches, reason, {
                patchedCount,
                parsedVersionLabel,
                osvVerified,
                osvError,
              }),
          });
          return;
        }

        case 'ssl-check': {
          const { cleaned: sslRawTarget, noAi: sslNoAi } = extractCommandFlags(rest);
          if (!sslRawTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ssl-check <domain> [--no-ai]  (e.g., ssl-check example.com)' });
            return;
          }
          const domain = sslRawTarget
            .trim()
            .replace(/^https?:\/\//i, '')
            .split('/')[0]
            .split(':')[0]
            .replace(/\.+$/, '')
            .toLowerCase();
          if (!checkActiveHuntScopeGuard(domain)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Performing direct Node.js TLS handshake (${domain}:443)...`,
          });
          try {
            const resp = await fetch('/api/tools/ssl', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ domain }),
            });
            const parsedSsl = await safeParseJsonResponse<{
              domain: string;
              port: number;
              resolvedIp: string;
              notApplicable?: boolean;
              httpOnlyTarget?: boolean;
              verificationStatus?: string;
              reason?: string;
              subjectCN: string;
              issuerOrg: string;
              validFrom: string;
              validTo: string;
              validToUtc?: string | null;
              daysRemaining: number | null;
              isExpired: boolean;
              isExpiringSoon?: boolean;
              expirationStatus?: 'VALID' | 'EXPIRING_SOON' | 'EXPIRED' | 'UNKNOWN';
              expirationDisplay?: string;
              tlsProtocol: string;
              cipher?: string;
              sans: string[];
              sanStatus?: 'MATCHED' | 'SAN_MISMATCH' | 'MISSING_SAN' | 'NOT_APPLICABLE';
              sanMessage?: string;
              chainStatus?: 'VALID' | 'SELF-SIGNED' | 'UNTRUSTED_ROOT' | 'EXPIRED' | 'NOT_APPLICABLE';
              authorized: boolean;
              authorizationError: string | null;
              isSelfSigned: boolean;
              serialNumber?: string;
              fingerprint256?: string;
              error?: string;
            }>(resp, 'SSL/TLS check API');
            if (!parsedSsl.ok || !parsedSsl.data) {
              throw new Error(parsedSsl.data?.error || parsedSsl.error || 'Direct TLS handshake failed.');
            }
            const data = parsedSsl.data;

            if (data.notApplicable || data.verificationStatus?.startsWith('NOT APPLICABLE')) {
              const httpOnlyReason =
                data.reason || 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)';
              updateBlock(noticeId, (b) => ({
                ...b,
                kind: 'table',
                title: `TLS/SSL Inspection · ${data.domain || domain}:${data.port || 443}`,
                content: `${httpOnlyReason} · Host IP: ${data.resolvedIp}`,
                tableRows: [
                  { label: 'Verification Status', value: 'NOT APPLICABLE / NO HTTPS', tone: 'info' },
                  { label: 'Observation', value: httpOnlyReason, tone: 'info' },
                  { label: 'TLS Protocol Version', value: data.tlsProtocol || 'N/A (HTTP only — Port 443 CLOSED)', tone: 'muted' },
                  { label: 'Recommended Check', value: `headers http://${data.domain || domain}`, tone: 'accent' },
                ],
              }));
              appendBlock({
                kind: 'ai',
                title: `TLS/SSL CWE & Remediation Audit · ${data.domain || domain}`,
                providerBadge: kaliMode || sslNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
                content: buildKaliSslReport({
                  host: data.domain || domain,
                  notApplicable: true,
                  reason: httpOnlyReason,
                }),
              });
              return;
            }

            const expTone: 'success' | 'warning' | 'error' = data.isExpired
              ? 'error'
              : data.isExpiringSoon || (data.daysRemaining !== null && data.daysRemaining < 30)
                ? 'warning'
                : 'success';

            const sanTone: 'success' | 'error' =
              data.sanStatus === 'MATCHED' ? 'success' : 'error';
            const chainTone: 'success' | 'error' =
              data.chainStatus === 'VALID' ? 'success' : 'error';

            const parsedValidToMs = data.validTo ? Date.parse(data.validTo) : NaN;
            const fallbackUtc =
              data.validToUtc ||
              (!Number.isNaN(parsedValidToMs)
                ? `${new Date(parsedValidToMs).toISOString().slice(0, 10)} UTC`
                : data.validTo || 'Unavailable');
            const formattedExpiration =
              data.expirationDisplay ||
              (data.daysRemaining !== null
                ? data.daysRemaining < 0
                  ? `EXPIRED: ${fallbackUtc} (${Math.abs(data.daysRemaining)} day${Math.abs(data.daysRemaining) === 1 ? '' : 's'} ago)`
                  : `Expires: ${fallbackUtc} (${data.daysRemaining} day${data.daysRemaining === 1 ? '' : 's'} remaining${data.daysRemaining < 30 ? ' — EXPIRING SOON' : ''})`
                : `Expires: ${fallbackUtc}`);

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live TLS/SSL Handshake · ${data.domain}:${data.port}`,
              content: `Protocol: ${data.tlsProtocol}${data.cipher ? ` · Cipher: ${data.cipher}` : ''} · Host IP: ${data.resolvedIp}`,
              tableRows: [
                { label: 'Subject CN (Diagnostic)', value: data.subjectCN, tone: 'accent' },
                { label: 'Issuer Organization', value: data.issuerOrg, tone: 'info' },
                { label: 'Valid From', value: data.validFrom || 'Unavailable' },
                {
                  label: `Expiration (${data.expirationStatus || (data.isExpired ? 'EXPIRED' : 'VALID')})`,
                  value: formattedExpiration,
                  tone: expTone,
                },
                {
                  label: 'TLS Protocol Version',
                  value: data.tlsProtocol,
                  tone: data.tlsProtocol.includes('1.3') || data.tlsProtocol.includes('1.2') ? 'success' : 'warning',
                },
                {
                  label: 'SAN Verification (RFC 6125)',
                  value:
                    data.sanMessage ||
                    (data.sans?.length ? 'SAN Verified' : 'No SAN entries present'),
                  tone: sanTone,
                },
                {
                  label: 'Certificate Chain Status',
                  value: data.chainStatus || (data.authorized ? 'VALID' : 'UNTRUSTED_ROOT'),
                  tone: chainTone,
                },
                {
                  label: 'Overall TLS Trust',
                  value: data.authorized
                    ? 'AUTHORIZED (Valid CA Chain + SAN Hostname Match + Unexpired)'
                    : `UNTRUSTED (${data.authorizationError || data.sanMessage || 'Chain/SAN verification failed'})`,
                  tone: data.authorized ? 'success' : 'error',
                },
                {
                  label: `SANs (${data.sans?.length || 0})`,
                  value: data.sans?.length
                    ? data.sans.slice(0, 15).join(', ') + (data.sans.length > 15 ? ` (+${data.sans.length - 15} more)` : '')
                    : 'None listed',
                },
                ...(data.serialNumber ? [{ label: 'Serial Number', value: data.serialNumber }] : []),
                ...(data.fingerprint256 ? [{ label: 'SHA-256 Fingerprint', value: data.fingerprint256 }] : []),
              ],
            }));

            appendBlock({
              kind: 'ai',
              title: `TLS/SSL CWE & Remediation Audit · ${data.domain}`,
              providerBadge: kaliMode || sslNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliSslReport({
                host: data.domain,
                tlsProtocol: data.tlsProtocol,
                authorized: data.authorized,
                sanStatus: data.sanStatus,
                chainStatus: data.chainStatus,
                daysRemaining: data.daysRemaining ?? undefined,
                expirationDisplay: formattedExpiration,
              }),
            });

            captureIntoActiveHuntVault(extractSslCheckHuntFindings(data), { target: data.domain });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Direct TLS/SSL check failed.',
            }));
          }
          return;
        }

        case 'curl-audit': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: curl-audit <url>  (e.g., curl-audit https://example.com)' });
            return;
          }
          if (!checkActiveHuntScopeGuard(rest)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Tracing HTTP hops, round-trip latency & headers on ${rest}...`,
          });
          try {
            const resp = await fetch('/api/tools/curl', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ url: rest }),
            });
            const parsedCurl = await safeParseJsonResponse<{
              initialUrl?: string;
              url: string;
              status: number;
              statusText: string;
              latencyMs: number;
              redirectCount?: number;
              redirectChain?: Array<{
                hop: number;
                url: string;
                status: number;
                statusText: string;
                location?: string;
                latencyMs: number;
              }>;
              contentType: string;
              server: string;
              edgeAttribution?: {
                isEdge: boolean;
                provider: string;
                label: string;
                signals: string[];
                summaryNote: string;
              };
              accessControlNote?: string;
              cors: {
                headerPresent: boolean;
                allowOrigin: string;
                allowCredentials?: string;
                isWildcard?: boolean;
                credentialsEnabled?: boolean;
                isPermissive: boolean;
                assessment?: string;
              };
              headers: Record<string, string>;
              securityNotice?: string;
              error?: string;
            }>(resp, 'Curl audit API');
            if (!parsedCurl.ok || !parsedCurl.data) {
              throw new Error(
                parsedCurl.data?.securityNotice
                  ? `${parsedCurl.data.error}\n${parsedCurl.data.securityNotice}`
                  : parsedCurl.data?.error || parsedCurl.error || 'Curl audit request failed.',
              );
            }
            const data = parsedCurl.data;

            const hops = data.redirectChain || [];
            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live HTTP Trace & CORS Audit · ${data.url}`,
              content: `HTTP ${data.status} ${data.statusText} · Redirect Hops: ${data.redirectCount ?? 0} · Total Latency: ${data.latencyMs}ms · Type: ${data.contentType}`,
              tableRows: [
                ...(data.initialUrl && data.initialUrl !== data.url
                  ? [{ label: 'Initial URL', value: data.initialUrl }]
                  : []),
                { label: 'Final URL', value: data.url, tone: 'accent' },
                ...(data.edgeAttribution
                  ? [
                      {
                        label: 'Edge vs. Origin',
                        value: `${data.edgeAttribution.label} — ${data.edgeAttribution.summaryNote}`,
                        tone: data.edgeAttribution.isEdge ? ('info' as const) : ('muted' as const),
                      },
                    ]
                  : []),
                ...(data.accessControlNote
                  ? [{ label: 'Access Control Status', value: data.accessControlNote, tone: 'info' as const }]
                  : []),
                ...(hops.length > 0
                  ? hops.map((h) => ({
                      label: `Hop #${h.hop} [${h.status}] (${h.latencyMs}ms)`,
                      value: h.location ? `${h.url} -> ${h.location}` : h.url,
                      tone: h.status >= 300 && h.status < 400 ? ('info' as const) : ('success' as const),
                    }))
                  : []),
                { label: 'Server Header', value: data.server, tone: 'accent' },
                {
                  label: 'Access-Control-Allow-Origin',
                  value: data.cors.allowOrigin || 'none',
                  tone: data.cors.headerPresent ? ('info' as const) : ('muted' as const),
                },
                {
                  label: 'Access-Control-Allow-Credentials',
                  value: data.cors.allowCredentials || 'none',
                  tone: data.cors.credentialsEnabled ? ('warning' as const) : ('muted' as const),
                },
                {
                  label: 'CORS Assessment',
                  value:
                    data.cors.assessment ||
                    (data.cors.isPermissive
                      ? `Credentialed CORS (${data.cors.allowOrigin})`
                      : 'No CORS response headers detected (Same-Origin Policy enforced by default; browser cross-origin reads are blocked unless explicitly permitted — NOT a CORS vulnerability).'),
                  tone: data.cors.credentialsEnabled ? ('warning' as const) : ('success' as const),
                },
                { label: 'Round-Trip Latency', value: `${data.latencyMs} ms`, tone: data.latencyMs < 800 ? 'success' : 'warning' },
                ...Object.entries(data.headers || {}).map(([k, v]) => ({
                  label: `[Header] ${k}`,
                  value: v.length > 160 ? v.slice(0, 160) + '...' : v,
                })),
              ],
            }));

            captureIntoActiveHuntVault(extractCurlAuditHuntFindings(data), { target: data.url });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Curl audit failed.',
            }));
          }
          return;
        }

        case 'secret-scan': {
          const hasVaultFlag = /(?:^|\s)--vault(?=\s|$)/i.test(rest);
          const restNoVault = rest.replace(/(?:^|\s)--vault(?=\s|$)/gi, ' ').trim();
          const { cleaned: secretTargetRaw, noAi: secretNoAi } = extractCommandFlags(restNoVault);
          if (!secretTargetRaw) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: secret-scan <filename_or_text> [--no-ai] [--vault]  (e.g., secret-scan config.json)' });
            return;
          }
          const maybePath = normalizePath(cwd, secretTargetRaw);
          const fileNode = !secretTargetRaw.includes('\n') && !secretTargetRaw.includes(' ') ? getNodeAtPath(vfsRef.current, maybePath) : null;
          const targetContent = fileNode && fileNode.type === 'file' ? fileNode.content || '' : secretTargetRaw;
          const label = fileNode ? secretTargetRaw : 'inline snippet';

          const matches = scanTextForSecrets(targetContent);
          if (matches.length === 0) {
            appendBlock({
              kind: 'text',
              tone: 'success',
              content: `[✓] secret-scan (${label}): No hardcoded API keys, tokens, or credentials detected across ${targetContent.split(/\r?\n/).length} line(s).`,
            });
          } else {
            appendBlock({
              kind: 'table',
              title: `Hardcoded Secret & Credential Scan · ${label}`,
              content: `Detected ${matches.length} potential secret(s) / credential leak(s)`,
              tableRows: matches.map((m) => ({
                label: `Line ${m.lineNumber}: ${m.type} [${m.severity}]`,
                value: `${m.description} (Snippet: ${m.matchedSnippet})`,
                tone: m.severity === 'CRITICAL' ? 'error' : m.severity === 'HIGH' ? 'warning' : 'accent',
              })),
            });
          }
          if (kaliMode || secretNoAi || matches.length > 0) {
            appendBlock({
              kind: 'ai',
              title: `Secret-Scan CWE & Remediation Audit · ${label}`,
              providerBadge: kaliMode || secretNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliSecretScanReport(matches, label),
            });
          }
          captureIntoActiveHuntVault(extractSecretScanHuntFindings(matches, label), {
            target: label,
            isLocalArtifact: true,
            explicitVaultScope: hasVaultFlag,
          });
          return;
        }

        case 'ctf-lab': {
          const current = getCurrentChallenge();
          if (current.initialFile) {
            const absPath = normalizePath(cwd, current.initialFile.name);
            const existing = getNodeAtPath(vfsRef.current, absPath);
            if (!existing) {
              mutateVfs((currVfs) => writeFileAtPath(currVfs, absPath, current.initialFile!.content));
            }
          }

          appendBlock({
            kind: 'table',
            title: `Interactive Terminal CTF Lab · Challenge #${current.id}`,
            content: `${current.title} (${current.category} · ${current.difficulty})`,
            tableRows: [
              { label: 'Mission', value: current.description, tone: 'accent' as const },
              { label: 'Hint', value: current.hint, tone: 'info' as const },
              ...(current.initialFile
                ? [{ label: 'Loaded File in VFS', value: `${current.initialFile.name} (inspect with "cat ${current.initialFile.name}" or tools)`, tone: 'success' as const }]
                : []),
              { label: 'Submit Flag', value: 'Type: ctf-solve <flag>  (e.g., ctf-solve suju{...})', tone: 'warning' as const },
            ],
          });
          return;
        }

        case 'ctf-solve': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ctf-solve <flag>  (e.g., ctf-solve suju{b3s364_d3c0d3d_53cur3_fl4g})' });
            return;
          }
          const res = submitCtfFlag(rest);
          appendBlock({
            kind: 'text',
            tone: res.ok ? 'success' : 'error',
            content: res.message,
          });
          return;
        }

        case 'port-scan': {
          const { cleaned: portTargetRaw, noAi: portNoAi } = extractCommandFlags(rest);
          if (!portTargetRaw) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: port-scan <host> [--no-ai]  (e.g., port-scan example.com)' });
            return;
          }
          const rawTarget = portTargetRaw.trim().replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split('#')[0];
          const host = rawTarget.startsWith('[') && rawTarget.includes(']')
            ? rawTarget.slice(1, rawTarget.indexOf(']')).replace(/\.+$/, '').toLowerCase()
            : (rawTarget.match(/:/g)?.length || 0) > 1
              ? rawTarget.replace(/\.+$/, '').toLowerCase()
              : rawTarget.replace(/:\d+$/, '').replace(/\.+$/, '').toLowerCase();

          if (!checkActiveHuntScopeGuard(host)) return;

          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Resolving target once (SSRF & DNS-rebinding guard) & probing 15 TCP ports on ${host}...`,
          });
          try {
            const resp = await fetch('/api/tools/port-scan', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ host }),
            });
            const parsedPortScan = await safeParseJsonResponse<{
              host: string;
              originalHost: string;
              ipFamily?: 'IPv4' | 'IPv6';
              ipv4Address?: string | null;
              ipv6Address?: string | null;
              scannedFamily?: string;
              securityNotice?: string;
              summary?: {
                resolvedIp: string;
                ipFamily: 'IPv4' | 'IPv6';
                ipv4Address?: string | null;
                ipv6Address?: string | null;
                scannedFamily?: string;
                totalPortsScanned: number;
                openCount: number;
                closedCount: number;
                filteredCount: number;
                errorCount: number;
                scanDurationMs: number;
                verificationStatus: string;
                edgeAttribution?: string;
                cdnEdgeProvider?: string | null;
              };
              results: Array<{
                port: number;
                state: 'OPEN' | 'CLOSED' | 'FILTERED' | 'ERROR';
                errorCode?: string;
                heuristicService: string;
                verifiedService: string;
                confidence: string;
                classification: string;
                evidence: string;
                latencyMs: number;
              }>;
              error?: string;
            }>(resp, 'Port scan API');
            if (!parsedPortScan.ok || !parsedPortScan.data) {
              const errData = parsedPortScan.data;
              if ((resp.status === 403 || resp.status === 429) && errData?.securityNotice) {
                throw new Error(
                  `[${resp.status === 429 ? 'RATE LIMIT' : 'SSRF PROTECTION BLOCKED TARGET'}]\n${errData.error}\n${errData.securityNotice}`,
                );
              }
              throw new Error(
                errData?.securityNotice
                  ? `${errData.error}\n${errData.securityNotice}`
                  : errData?.error || parsedPortScan.error || 'Port scan failed.',
              );
            }
            const data = parsedPortScan.data;

            const results = data.results || [];
            const summary = data.summary || {
              resolvedIp: data.host,
              ipFamily: data.ipFamily || (data.host.includes(':') ? 'IPv6' : 'IPv4'),
              ipv4Address: data.ipv4Address,
              ipv6Address: data.ipv6Address,
              scannedFamily: data.scannedFamily,
              totalPortsScanned: results.length,
              openCount: results.filter((r) => r.state === 'OPEN').length,
              closedCount: results.filter((r) => r.state === 'CLOSED').length,
              filteredCount: results.filter((r) => r.state === 'FILTERED').length,
              errorCount: results.filter((r) => r.state === 'ERROR').length,
              scanDurationMs: 0,
              verificationStatus: 'Live TCP Socket + Service Probe Verified',
              edgeAttribution: undefined,
              cdnEdgeProvider: null,
            };

            const ipv4Display =
              data.ipv4Address !== undefined
                ? data.ipv4Address || 'Not Available'
                : summary.ipv4Address !== undefined
                  ? summary.ipv4Address || 'Not Available'
                  : summary.ipFamily === 'IPv4'
                    ? summary.resolvedIp
                    : 'Not Available';
            const ipv6Display =
              data.ipv6Address !== undefined
                ? data.ipv6Address || 'Not Available'
                : summary.ipv6Address !== undefined
                  ? summary.ipv6Address || 'Not Available'
                  : summary.ipFamily === 'IPv6'
                    ? summary.resolvedIp
                    : 'Not Available';
            const scannedFamilyDisplay =
              data.scannedFamily ||
              summary.scannedFamily ||
              (summary.ipFamily === 'IPv6'
                ? 'IPv6 Only (IPv4 A record not available)'
                : 'IPv4 Only (IPv6 AAAA record not available)');

            const toneForState = (st: 'OPEN' | 'CLOSED' | 'FILTERED' | 'ERROR') => {
              if (st === 'OPEN') return 'accent' as const;
              if (st === 'FILTERED') return 'warning' as const;
              if (st === 'ERROR') return 'error' as const;
              return 'muted' as const;
            };

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Live TCP Port & Service Verification · ${data.originalHost} (${summary.resolvedIp})`,
              content: `IPv4 Address: ${ipv4Display} · IPv6 Address: ${ipv6Display} · Scanned Family: ${scannedFamilyDisplay} · Duration: ${(summary.scanDurationMs / 1000).toFixed(2)}s`,
              tableRows: [
                {
                  label: 'IPv4 Address',
                  value: ipv4Display,
                  tone: ipv4Display !== 'Not Available' ? ('accent' as const) : ('muted' as const),
                },
                {
                  label: 'IPv6 Address',
                  value: ipv6Display,
                  tone: ipv6Display !== 'Not Available' ? ('accent' as const) : ('muted' as const),
                },
                {
                  label: 'Scanned Family',
                  value: scannedFamilyDisplay,
                  tone: 'info' as const,
                },
                ...(data.securityNotice
                  ? [{ label: 'SSRF & Rebinding Guard', value: data.securityNotice, tone: 'info' as const }]
                  : []),
                ...results.map((r) => ({
                  label: `Port ${r.port} [${r.state}${r.errorCode && r.state === 'ERROR' ? `:${r.errorCode}` : ''}]`,
                  value:
                    r.state === 'OPEN'
                      ? `${r.verifiedService} · ${r.classification} · Confidence: ${r.confidence} · Evidence: ${r.evidence}`
                      : `${r.classification} · Evidence: ${r.evidence}`,
                  tone: toneForState(r.state),
                })),
              ],
            }));

            appendBlock({
              kind: 'table',
              title: `Scan Summary · ${data.originalHost}`,
              content: `${summary.verificationStatus}`,
              tableRows: [
                {
                  label: 'IPv4 Address',
                  value: ipv4Display,
                  tone: ipv4Display !== 'Not Available' ? 'accent' : 'muted',
                },
                {
                  label: 'IPv6 Address',
                  value: ipv6Display,
                  tone: ipv6Display !== 'Not Available' ? 'accent' : 'muted',
                },
                {
                  label: 'Scanned Family',
                  value: scannedFamilyDisplay,
                  tone: 'info',
                },
                {
                  label: 'Probed Socket IP',
                  value: `${summary.resolvedIp} (${summary.ipFamily})`,
                  tone: 'accent',
                },
                ...(summary.edgeAttribution
                  ? [
                      {
                        label: 'Edge vs. Origin Attribution',
                        value: summary.edgeAttribution,
                        tone: summary.cdnEdgeProvider ? ('info' as const) : ('muted' as const),
                      },
                    ]
                  : []),
                { label: 'Total Ports Scanned', value: String(summary.totalPortsScanned) },
                {
                  label: 'Open Count',
                  value: `${summary.openCount} (${
                    summary.cdnEdgeProvider
                      ? `Edge Proxy / Exposed Service - Informational`
                      : `Exposed Network Service - Informational`
                  })`,
                  tone: summary.openCount > 0 ? 'accent' : 'muted',
                },
                { label: 'Closed Count', value: `${summary.closedCount} (Explicit TCP RST)` },
                {
                  label: 'Filtered Count',
                  value: `${summary.filteredCount} (Silent drop / 2500ms timeout — not confirmed closed)`,
                  tone: summary.filteredCount > 0 ? 'warning' : 'muted',
                },
                {
                  label: 'Error Count',
                  value: String(summary.errorCount),
                  tone: summary.errorCount > 0 ? 'error' : 'muted',
                },
                {
                  label: 'Total Scan Duration',
                  value: `${summary.scanDurationMs} ms (${(summary.scanDurationMs / 1000).toFixed(2)} s)`,
                },
                {
                  label: 'Verification Status',
                  value: summary.verificationStatus,
                  tone: 'success',
                },
              ],
            });

            appendBlock({
              kind: 'ai',
              title: `Port-Scan CWE & Attack-Surface Audit · ${data.originalHost}`,
              providerBadge: kaliMode || portNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliPortScanReport({
                originalHost: data.originalHost,
                summary: {
                  openCount: summary.openCount,
                  closedCount: summary.closedCount,
                  filteredCount: summary.filteredCount,
                  cdnEdgeProvider: summary.cdnEdgeProvider,
                  edgeAttribution: summary.edgeAttribution,
                },
                results: results.map((r) => {
                  const httpMatch = /HTTP\s+(\d{3})/i.exec(r.evidence || '');
                  return {
                    port: r.port,
                    state: r.state,
                    verifiedService: r.verifiedService,
                    httpStatus: httpMatch ? Number(httpMatch[1]) : undefined,
                    evidence: r.evidence,
                  };
                }),
              }),
            });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Port scan request failed.',
            }));
          }
          return;
        }

        case 'takeover-check': {
          const { cleaned: takeoverTarget, noAi: takeoverNoAi } = extractCommandFlags(rest);
          if (!takeoverTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: takeover-check <domain> [--no-ai]  (e.g., takeover-check example.com)' });
            return;
          }
          const domain = takeoverTarget.trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();
          if (!checkActiveHuntScopeGuard(domain)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Auditing subdomains & dangling CNAME fingerprints for ${domain}...`,
          });
          try {
            const resp = await fetch('/api/tools/takeover', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ domain }),
            });
            const parsedTakeover = await safeParseJsonResponse<{
              domain: string;
              totalSubdomainsChecked: number;
              findings: Array<{
                subdomain: string;
                service: string;
                risk: string;
                advisory: string;
              }>;
              error?: string;
            }>(resp, 'Takeover check API');
            if (!parsedTakeover.ok || !parsedTakeover.data) {
              throw new Error(parsedTakeover.data?.error || parsedTakeover.error || 'Takeover check failed.');
            }
            const data = parsedTakeover.data;

            const findings = data.findings || [];
            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Subdomain Takeover & Dangling DNS Auditor · ${data.domain}`,
              content: `Checked ${data.totalSubdomainsChecked} subdomain(s) · Found ${findings.length} potential vulnerability vector(s)`,
              tableRows: [
                { label: 'Target Domain', value: data.domain, tone: 'accent' as const },
                { label: 'Vulnerabilities Found', value: String(findings.length), tone: findings.length > 0 ? ('error' as const) : ('success' as const) },
                ...(findings.length === 0
                  ? [{ label: 'Status', value: 'No dangling CNAME fingerprints detected among checked subdomains.', tone: 'success' as const }]
                  : findings.map((f) => ({
                      label: `${f.subdomain} (${f.service}) [${f.risk}]`,
                      value: f.advisory,
                      tone: 'error' as const,
                    }))),
              ],
            }));

            appendBlock({
              kind: 'ai',
              title: `Takeover CWE & Remediation Audit · ${data.domain}`,
              providerBadge: kaliMode || takeoverNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliTakeoverReport(data),
            });

            captureIntoActiveHuntVault(extractTakeoverHuntFindings(data), { target: data.domain });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Takeover audit failed.',
            }));
          }
          return;
        }

        case 'js-recon': {
          const { cleaned: jsTarget, noAi: jsNoAi } = extractCommandFlags(rest);
          if (!jsTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: js-recon <url_or_domain> [--no-ai]  (e.g., js-recon https://example.com)' });
            return;
          }
          if (!checkActiveHuntScopeGuard(jsTarget)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Passive JavaScript & API endpoint recon on ${jsTarget}...`,
          });
          try {
            const resp = await fetch('/api/tools/js-recon', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ url: jsTarget }),
            });
            const parsedJs = await safeParseJsonResponse<{
              target: string;
              scriptsScanned: number;
              apiEndpoints: string[];
              subdomains: string[];
              secretFindings: Array<{
                type: string;
                severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
                matchedSnippet: string;
                lineNumber: number;
                description: string;
              }>;
              securityNotice?: string;
              error?: string;
            }>(resp, 'JS recon API');
            if (!parsedJs.ok || !parsedJs.data) {
              throw new Error(
                parsedJs.data?.securityNotice
                  ? `${parsedJs.data.error}\n${parsedJs.data.securityNotice}`
                  : parsedJs.data?.error || parsedJs.error || 'JS recon failed.',
              );
            }
            const data = parsedJs.data;

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Passive JS & API Endpoint Recon · ${data.target}`,
              content: `Scanned ${data.scriptsScanned} JS bundle(s) · API Endpoints: ${data.apiEndpoints.length} · Subdomains: ${data.subdomains.length} · Secret Leaks: ${data.secretFindings.length}`,
              tableRows: [
                { label: 'Target Origin', value: data.target, tone: 'accent' as const },
                { label: 'Scripts Scanned', value: `${data.scriptsScanned} bundle(s) evaluated safely`, tone: 'info' as const },
                {
                  label: 'Secret Leaks',
                  value: data.secretFindings.length > 0 ? `${data.secretFindings.length} hardcoded credential(s) detected` : 'None detected',
                  tone: data.secretFindings.length > 0 ? ('error' as const) : ('success' as const),
                },
                ...(data.secretFindings.length > 0
                  ? data.secretFindings.map((f, idx) => ({
                      label: `[SECRET #${idx + 1}] ${f.type}`,
                      value: `Line ${f.lineNumber} | Snippet: ${f.matchedSnippet} | ${f.description}`,
                      tone: 'error' as const,
                    }))
                  : []),
                {
                  label: 'Discovered API Endpoints',
                  value: data.apiEndpoints.length > 0 ? data.apiEndpoints.join(', ') : '(none found in scripts)',
                  tone: data.apiEndpoints.length > 0 ? ('warning' as const) : ('muted' as const),
                },
                {
                  label: 'Referenced Subdomains',
                  value: data.subdomains.length > 0 ? data.subdomains.join(', ') : '(none found)',
                  tone: data.subdomains.length > 0 ? ('info' as const) : ('muted' as const),
                },
              ],
            }));

            const effectiveNoAi = Boolean(kaliMode || jsNoAi);
            if (effectiveNoAi) {
              appendBlock({
                kind: 'ai',
                title: `JS-Recon Kali Deterministic Audit · ${data.target}`,
                providerBadge: KALI_MODE_BADGE,
                content: buildKaliJsReconReport(data),
              });
            } else {
              await runAiTask({
                title: `JS-Recon AI & CWE Audit · ${data.target}`,
                profile: 'fast',
                taskKind: 'audit',
                maxTokens: STANDARD_MAX_TOKENS,
                systemPrompt: ETHICAL_SYSTEM_DIRECTIVE,
                userPrompt: `Analyze this JavaScript recon output for ${data.target}:\n- Scripts scanned: ${data.scriptsScanned}\n- API endpoints: ${JSON.stringify(data.apiEndpoints)}\n- Subdomains: ${JSON.stringify(data.subdomains)}\n- Secret leaks: ${JSON.stringify(data.secretFindings)}\nProvide security analysis, API surface risks, and defensive recommendations.`,
                deterministicFallback: () => buildKaliJsReconReport(data),
              });
            }

            captureIntoActiveHuntVault(extractJsReconHuntFindings(data), { target: data.target });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'JS recon failed.',
            }));
          }
          return;
        }

        case 'dir-recon': {
          const { cleaned: dirTarget, noAi: dirNoAi } = extractCommandFlags(rest);
          if (!dirTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: dir-recon <url> [--no-ai]  (e.g., dir-recon https://example.com)' });
            return;
          }
          if (!checkActiveHuntScopeGuard(dirTarget)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Probing public web exposure paths & metadata on ${dirTarget}...`,
          });
          try {
            const resp = await fetch('/api/tools/dir-recon', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ url: dirTarget }),
            });
            const parsedDir = await safeParseJsonResponse<{
              url: string;
              edgeAttribution?: {
                isEdge: boolean;
                provider: string;
                label: string;
                signals: string[];
                summaryNote: string;
              };
              results: Array<{
                path: string;
                status: number;
                ok: boolean;
                exposed?: boolean;
                severity?: 'CRITICAL' | 'HIGH' | 'LOW' | 'INFO';
                classification?: string;
                description: string;
                preview?: string;
              }>;
              securityNotice?: string;
              error?: string;
            }>(resp, 'Dir recon API');
            if (!parsedDir.ok || !parsedDir.data) {
              throw new Error(
                parsedDir.data?.securityNotice
                  ? `${parsedDir.data.error}\n${parsedDir.data.securityNotice}`
                  : parsedDir.data?.error || parsedDir.error || 'Dir recon failed.',
              );
            }
            const data = parsedDir.data;

            const allResults = data.results || [];
            const activePaths = allResults.filter((r) => r.ok);
            const verifiedExposures = allResults.filter((r) => r.exposed);

            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `Web Exposure & Metadata Recon · ${data.url}`,
              content: `Probed ${allResults.length} path(s) · Accessible HTTP 200: ${activePaths.length} · Verified Sensitive Exposures: ${verifiedExposures.length}`,
              tableRows: [
                { label: 'Target Origin', value: data.url, tone: 'accent' as const },
                ...(data.edgeAttribution
                  ? [
                      {
                        label: 'Edge vs. Origin Attribution',
                        value: `${data.edgeAttribution.label} — ${data.edgeAttribution.summaryNote}`,
                        tone: data.edgeAttribution.isEdge ? ('info' as const) : ('muted' as const),
                      },
                    ]
                  : []),
                {
                  label: 'Verified Sensitive Exposures',
                  value: `${verifiedExposures.length} confirmed`,
                  tone: verifiedExposures.length > 0 ? ('error' as const) : ('success' as const),
                },
                ...allResults.map((r) => {
                  const rowTone: 'error' | 'warning' | 'info' | 'muted' =
                    r.exposed && r.severity === 'CRITICAL'
                      ? 'error'
                      : r.exposed
                        ? 'warning'
                        : r.status === 403 || r.status === 401 || r.ok
                          ? 'info'
                          : 'muted';
                  const statusLabel =
                    r.classification || `[HTTP ${r.status}]`;
                  return {
                    label: `${r.path} [HTTP ${r.status}]`,
                    value: `${statusLabel} · ${r.description}${r.preview ? `\nPreview: ${r.preview}` : ''}`,
                    tone: rowTone,
                  };
                }),
              ],
            }));

            appendBlock({
              kind: 'ai',
              title: `Dir-Recon CWE & Remediation Audit · ${data.url}`,
              providerBadge: kaliMode || dirNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliDirReconReport(data),
            });

            captureIntoActiveHuntVault(extractDirReconHuntFindings(data), { target: data.url });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'Dir recon failed.',
            }));
          }
          return;
        }

        case 'sqli-audit': {
          const { cleaned: sqliTarget, noAi: sqliNoAi } = extractCommandFlags(rest);
          if (!sqliTarget) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: sqli-audit <url_with_query_params> [--no-ai]  (e.g., sqli-audit http://testphp.vulnweb.com/listproducts.php?cat=1)' });
            return;
          }
          if (!checkActiveHuntScopeGuard(sqliTarget)) return;
          const noticeId = appendBlock({
            kind: 'text',
            tone: 'accent',
            content: `Performing safe non-destructive SQLi error-signature audit on ${sqliTarget}...`,
          });
          try {
            const resp = await fetch('/api/tools/sqli-audit', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ url: sqliTarget }),
            });
            const parsedSqli = await safeParseJsonResponse<{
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
              error?: string;
            }>(resp, 'SQLi audit API');
            if (!parsedSqli.ok || !parsedSqli.data) {
              throw new Error(parsedSqli.data?.error || parsedSqli.error || 'SQLi audit failed.');
            }
            const data = parsedSqli.data;

            const vulns = (data.findings || []).filter((f) => f.vulnerable);
            updateBlock(noticeId, (b) => ({
              ...b,
              kind: 'table',
              title: `SQL Injection & Parameter Vulnerability Auditor · ${data.url}`,
              content: `Audited ${data.parametersAudited} query parameter(s) · Confirmed ${vulns.length} DBMS error-signature vector(s)`,
              tableRows: [
                { label: 'Target URL', value: data.url, tone: 'accent' as const },
                { label: 'Vulnerabilities Found', value: `${vulns.length} confirmed SQLi error signature(s)`, tone: vulns.length > 0 ? ('error' as const) : ('success' as const) },
                ...(data.findings || []).map((f) => ({
                  label: `Param: "${f.parameter}" [${f.vulnerable ? 'CONFIRMED SQLi' : 'CLEAN'}]`,
                  value: f.vulnerable
                    ? `DBMS: ${f.dbms || 'Unknown'} (Probe: ${f.probeUsed})\nSignature: ${f.matchedSignature}\nFix: Use parameterized prepared statements ($1, ?)`
                    : `No database error signatures detected (HTTP ${f.status})`,
                  tone: f.vulnerable ? ('error' as const) : ('success' as const),
                })),
                {
                  label: 'Remediation',
                  value: 'Always use parameterized queries (Prepared Statements / ORM binding) and never concatenate user input directly into SQL strings.',
                  tone: 'info' as const,
                },
              ],
            }));

            appendBlock({
              kind: 'ai',
              title: `SQLi CWE-89 & Remediation Audit · ${data.url}`,
              providerBadge: kaliMode || sqliNoAi ? KALI_MODE_BADGE : KALI_ENGINE_BADGE,
              content: buildKaliSqliReport(data),
            });

            captureIntoActiveHuntVault(extractSqliAuditHuntFindings(data), { target: data.url });
          } catch (err) {
            updateBlock(noticeId, (b) => ({
              ...b,
              tone: 'error',
              content: err instanceof Error ? err.message : 'SQLi audit request failed.',
            }));
          }
          return;
        }

        case 'ai': {
          const { cleaned: aiQuery, noCache: aiNoCache, noAi: aiNoAi } = extractCommandFlags(rest);
          if (!aiQuery) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ai <question> [--fresh] [--no-ai]  (Zero-key priority Q&A with 30m cache & Kali offline cheat-sheet fallback)' });
            return;
          }
          await runAiTask({
            title: 'Cyber-Mentor (Zero-Key Priority)',
            profile: 'fast',
            taskKind: classifyTaskKind('ai', aiQuery),
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: aiNoCache,
            noAi: aiNoAi,
            systemPrompt:
              'Match user language (EN or Hinglish). Answer concisely with clear defensive explanations and a relevant SuJu Term command tip when useful.',
            userPrompt: aiQuery,
            deterministicFallback: (reason) => buildKaliCheatSheetResponse(aiQuery, reason),
          });
          return;
        }

        case 'cyber-mentor': {
          const { cleaned: mentorQuery, noCache: mentorNoCache, noAi: mentorNoAi } = extractCommandFlags(rest);
          if (!mentorQuery) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: cyber-mentor <question> [--fresh] [--no-ai]  (English or Hinglish supported)' });
            return;
          }
          await runAiTask({
            title: 'Cyber-Mentor',
            profile: 'reasoning',
            taskKind: classifyTaskKind('cyber-mentor', mentorQuery),
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: mentorNoCache,
            noAi: mentorNoAi,
            systemPrompt:
              'Match user language (EN or Hinglish). Explain cybersecurity clearly with defensive analogies and end with 1 short hands-on SuJu Term practice task.',
            userPrompt: mentorQuery,
            deterministicFallback: (reason) => buildKaliCheatSheetResponse(mentorQuery, reason),
          });
          return;
        }

        case 'ai-fix': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ai-fix <filename>' });
            return;
          }
          const abs = normalizePath(cwd, rest);
          const node = getNodeAtPath(vfsRef.current, abs);
          if (!node || node.type !== 'file') {
            appendBlock({ kind: 'text', tone: 'error', content: `ai-fix: file not found: ${rest}` });
            return;
          }
          const fileLang = detectLanguageFromFilename(rest);
          await runAiTask({
            title: `AI Fix & Security Patch · ${rest}${fileLang ? ` (${fileLang.shortTag})` : ''}`,
            profile: 'code',
            taskKind: 'code',
            maxTokens: STANDARD_MAX_TOKENS,
            systemPrompt: `Fix ${
              fileLang ? fileLang.label : 'source'
            } syntax, runtime & security flaws. Briefly list fixes, then output ONE complete compilable file in a fenced code block.`,
            userPrompt: `Filename: ${rest}\n\`\`\`\n${node.content || ''}\n\`\`\``,
            onCompleteText: (fullText, blockId) => {
              const patched = extractFirstCodeBlock(fullText);
              if (patched) {
                updateBlock(blockId, (b) => ({
                  ...b,
                  fixAction: { filename: abs, patchedCode: patched, applied: false },
                }));
              }
            },
          });
          return;
        }

        case 'ai-code': {
          if (!rest) {
            appendBlock({
              kind: 'text',
              tone: 'warning',
              content:
                'Usage: ai-code <lang> <task>  (e.g., ai-code c port scanner simulator | ai-code java password entropy checker). Languages: c, cpp, java, python, js, bash, go, rust, php, ruby',
            });
            return;
          }
          const firstSp = rest.search(/\s/);
          const rawLang = firstSp === -1 ? rest : rest.slice(0, firstSp);
          const taskDesc = firstSp === -1 ? 'defensive security utility demo' : rest.slice(firstSp + 1).trim();
          const langSpec = resolveLanguageAlias(rawLang);
          if (!langSpec) {
            appendBlock({
              kind: 'text',
              tone: 'error',
              content: `ai-code: unknown language "${rawLang}". Supported: c, cpp, java, python, js, bash, go, rust, php, ruby`,
            });
            return;
          }

          const slugWords = taskDesc
            .toLowerCase()
            .replace(/[^a-z0-9\s]/g, ' ')
            .trim()
            .split(/\s+/)
            .filter(Boolean)
            .slice(0, 3);

          let generatedFilename = '';
          if (langSpec.id === 'java') {
            const joinedPascal = slugWords
              .map((w) => w[0].toUpperCase() + w.slice(1))
              .join('')
              .replace(/^[0-9]+/, '');
            const pascal = joinedPascal
              ? joinedPascal[0].toUpperCase() + joinedPascal.slice(1)
              : 'SecurityTool';
            generatedFilename = `${pascal}.java`;
          } else {
            const snake = slugWords.join('_') || 'security_tool';
            generatedFilename = `${snake}${langSpec.defaultExtension}`;
          }

          const abs = normalizePath(cwd, generatedFilename);
          const runtimeGuide =
            langSpec.id === 'python'
              ? 'Python 3 (Pyodide WebAssembly stdlib only)'
              : langSpec.id === 'javascript'
                ? 'JavaScript (browser Worker sandbox, no npm/network imports, use console.log)'
                : langSpec.id === 'java'
                  ? `Java (OpenJDK 17 single-file source; name public class ${generatedFilename.replace(
                      /\.java$/,
                      '',
                    )} with public static void main)`
                  : `${langSpec.label} (standalone single-file program using standard library only, no raw external attacks)`;

          await runAiTask({
            title: `AI Code Studio (${langSpec.shortTag}) -> ${generatedFilename}`,
            profile: 'code',
            taskKind: 'code',
            maxTokens: STANDARD_MAX_TOKENS,
            systemPrompt: `Generate clean compilable defensive/utility ${runtimeGuide} code in ONE fenced code block. Refuse malware or exploits.`,
            userPrompt: `Language: ${langSpec.label}\nTask: ${taskDesc}\nTarget filename: ${generatedFilename}`,
            onCompleteText: (fullText, blockId) => {
              const code = extractFirstCodeBlock(fullText);
              if (code) {
                mutateVfs((currVfs) => writeFileAtPath(currVfs, abs, code));
                updateBlock(blockId, (b) => ({
                  ...b,
                  generatedFile: { filename: generatedFilename },
                }));
              }
            },
          });
          return;
        }

        case 'ai-gen': {
          if (!rest) {
            appendBlock({ kind: 'text', tone: 'warning', content: 'Usage: ai-gen <description> > <filename>' });
            return;
          }
          const redirMatch = rest.match(/^([\s\S]+?)\s*>\s*([^\s]+)$/);
          const description = redirMatch ? redirMatch[1].trim() : rest;
          const targetFile = redirMatch
            ? redirMatch[2].trim()
            : /\bjavascript\b|\bjs\b/i.test(description)
              ? 'generated_tool.js'
              : 'generated_tool.py';

          const abs = normalizePath(cwd, targetFile);
          const detected = detectLanguageFromFilename(targetFile);
          const langHint =
            detected?.id === 'javascript'
              ? 'JavaScript (browser Worker sandbox compatible, no external npm imports, use console.log)'
              : detected?.id === 'python'
                ? 'Python 3 (Pyodide WebAssembly compatible, stdlib only)'
                : detected
                  ? `${detected.label} (standalone single-file program using stdlib only)`
                  : 'Python 3 (stdlib only)';

          await runAiTask({
            title: `AI Script Generator -> ${targetFile}`,
            profile: 'code',
            taskKind: 'code',
            maxTokens: STANDARD_MAX_TOKENS,
            systemPrompt: `Generate clean defensive/utility ${langHint} script with brief comments in ONE fenced code block. Refuse malware/exploits.`,
            userPrompt: `Write a script for: ${description}\nTarget filename: ${targetFile}`,
            onCompleteText: (fullText, blockId) => {
              const code = extractFirstCodeBlock(fullText);
              if (code) {
                mutateVfs((currVfs) => writeFileAtPath(currVfs, abs, code));
                updateBlock(blockId, (b) => ({
                  ...b,
                  generatedFile: { filename: targetFile },
                }));
              }
            },
          });
          return;
        }

        default: {
          // Any unrecognized natural language input automatically routes to cyber-mentor
          const { cleaned: nlQuery, noCache: nlNoCache, noAi: nlNoAi } = extractCommandFlags(trimmed);
          await runAiTask({
            title: 'Cyber-Mentor (Auto-Routed)',
            profile: 'reasoning',
            taskKind: classifyTaskKind('default', nlQuery),
            maxTokens: STANDARD_MAX_TOKENS,
            noCache: nlNoCache,
            noAi: nlNoAi,
            systemPrompt:
              'Match user language (EN or Hinglish). Answer concisely, suggest a relevant SuJu Term command (ai-recon, header-check, code-vuln, pass-audit, nano, run) if useful, and add 1 practical defensive tip.',
            userPrompt: nlQuery,
            deterministicFallback: (reason) => buildKaliCheatSheetResponse(nlQuery, reason),
          });
        }
      }
    },
    [
      cwd,
      mutateVfs,
      aiSettings,
      serverNodes,
      activeNodeCount,
      kaliMode,
      updateKaliMode,
      persistHuntSession,
      captureIntoActiveHuntVault,
      cmdHistory,
      appendBlock,
      updateBlock,
      runAiTask,
      openNanoForFile,
      executeVfsScript,
      compileToVfsArtifact,
    ],
  );

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim() || isStreaming) return;
    vintageAudio.playKeyClick(true);
    const toRun = input;
    setInput('');
    void executeCommand(toRun);
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      vintageAudio.playKeyClick();
      if (cmdHistory.length === 0) return;
      const nextIdx = Math.min(historyIdx + 1, cmdHistory.length - 1);
      setHistoryIdx(nextIdx);
      setInput(cmdHistory[nextIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      vintageAudio.playKeyClick();
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setInput('');
      } else {
        const nextIdx = historyIdx - 1;
        setHistoryIdx(nextIdx);
        setInput(cmdHistory[nextIdx]);
      }
    } else if (e.key === 'Tab') {
      e.preventDefault();
      vintageAudio.playKeyClick();
      const val = input;
      const parts = val.split(' ');
      if (parts.length <= 1) {
        const match = ALL_COMMANDS.find((c) => c.startsWith(val.toLowerCase()));
        if (match) setInput(match + ' ');
      } else {
        const lastToken = parts[parts.length - 1];
        const dirNode = getNodeAtPath(vfsRef.current, cwd);
        const entries = dirNode ? listDirEntries(dirNode) : [];
        const fileMatch = entries.find((entry) => entry.name.startsWith(lastToken));
        if (fileMatch) {
          parts[parts.length - 1] = fileMatch.name;
          setInput(parts.join(' '));
        }
      }
    } else if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key !== 'Enter') {
      vintageAudio.playKeyClick(false);
    }
  };

  const handleQuickAction = (item: { label: string; cmd: string; autoRun: boolean }) => {
    if (isStreaming) return;
    vintageAudio.playKeyClick(item.autoRun);
    if (item.autoRun) {
      void executeCommand(item.cmd);
    } else {
      setInput(item.cmd);
      inputRef.current?.focus();
    }
  };

  const handleForensicFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const mode = pendingForensicModeRef.current;

    if (mode === 'exiftool') {
      const statusId = appendBlock({
        kind: 'text',
        tone: 'accent',
        content: `Parsing binary bytes & EXIF/GPS headers from "${file.name}" (${file.size} bytes)...`,
      });
      try {
        const report = await inspectFileForensics(file);
        updateBlock(statusId, (b) => ({
          ...b,
          kind: 'table',
          title: `ExifTool Binary Forensics · ${report.fileName}`,
          content: `${report.magicSignature} · ${report.fileSizeBytes} bytes`,
          tableRows: [
            { label: 'MIME Type', value: report.mimeType },
            { label: 'Last Modified', value: report.lastModified },
            ...(report.dimensions ? [{ label: 'Dimensions', value: report.dimensions, tone: 'accent' as const }] : []),
            { label: 'SHA-256', value: report.sha256, tone: 'success' as const },
            ...(report.gps
              ? [
                  {
                    label: 'GPS Coordinates',
                    value: `${report.gps.latitude}, ${report.gps.longitude}${
                      report.gps.altitudeMeters !== undefined ? ` (alt ${report.gps.altitudeMeters}m)` : ''
                    }`,
                    tone: 'warning' as const,
                  },
                  ...(report.gps.timestamp
                    ? [{ label: 'GPS Timestamp', value: report.gps.timestamp, tone: 'warning' as const }]
                    : []),
                ]
              : []),
            ...report.exifTags.map((t) => ({
              label: t.tag,
              value: t.value,
              tone: 'accent' as const,
            })),
            ...report.notes.map((n, i) => ({
              label: `NOTE ${i + 1}`,
              value: n,
              tone: 'muted' as const,
            })),
          ],
        }));
      } catch (err) {
        updateBlock(statusId, (b) => ({
          ...b,
          tone: 'error',
          content: err instanceof Error ? err.message : 'Failed to inspect file metadata.',
        }));
      }
      return;
    }

    // strings mode
    const statusId = appendBlock({
      kind: 'text',
      tone: 'accent',
      content: `Scanning binary bytes of "${file.name}" (${file.size} bytes) for ASCII & UTF-16LE strings...`,
    });
    try {
      const report = await inspectFileStrings(file, 4);
      updateBlock(statusId, (b) => ({
        ...b,
        kind: 'table',
        title: `Binary Strings & IOC Summary · ${report.fileName}`,
        content: `Size: ${report.fileSizeBytes} bytes · ASCII: ${report.asciiCount} · UTF-16LE: ${report.utf16Count}`,
        tableRows: [
          { label: 'SHA-256', value: report.sha256, tone: 'success' as const },
          ...(report.interestingIocs.length > 0
            ? report.interestingIocs.map((ioc) => ({
                label: `IOC:${ioc.kind}`,
                value: ioc.value,
                tone: 'warning' as const,
              }))
            : [{ label: 'IOCs', value: 'No URLs/IPs/emails detected in printable strings.', tone: 'muted' as const }]),
        ],
      }));
      appendBlock({
        kind: 'code-output',
        title: `Extracted Strings (${report.stringsPreview.length}${report.truncated ? ' / truncated' : ''})`,
        content: report.stringsPreview.join('\n') || '(no printable strings >= 4 characters found)',
      });
    } catch (err) {
      updateBlock(statusId, (b) => ({
        ...b,
        tone: 'error',
        content: err instanceof Error ? err.message : 'Failed to extract strings.',
      }));
    }
  };

  const handleStepHistory = (dir: 'up' | 'down') => {
    if (cmdHistory.length === 0) return;
    vintageAudio.playKeyClick();
    if (dir === 'up') {
      const nextIdx = Math.min(historyIdx + 1, cmdHistory.length - 1);
      setHistoryIdx(nextIdx);
      setInput(cmdHistory[nextIdx]);
    } else {
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setInput('');
      } else {
        const nextIdx = historyIdx - 1;
        setHistoryIdx(nextIdx);
        setInput(cmdHistory[nextIdx]);
      }
    }
    inputRef.current?.focus();
  };

  const handleSaveSnippetToVfs = (code: string, lang: string) => {
    const ext = lang.includes('py') ? 'py' : lang.includes('js') ? 'js' : 'txt';
    const name = `snippet_${Date.now().toString().slice(-4)}.${ext}`;
    const abs = normalizePath(cwd, name);
    const res = mutateVfs((currVfs) => writeFileAtPath(currVfs, abs, code));
    if (res.ok) {
      appendBlock({
        kind: 'text',
        tone: 'success',
        content: `Saved code snippet to ${name} (run "nano ${name}" or "run ${name}")`,
      });
    }
  };

  const handleApplyFix = (blockId: string, absPath: string, patchedCode: string) => {
    const res = mutateVfs((currVfs) => writeFileAtPath(currVfs, absPath, patchedCode));
    if (res.ok) {
      updateBlock(blockId, (b) => ({
        ...b,
        fixAction: b.fixAction ? { ...b.fixAction, applied: true } : undefined,
      }));
      appendBlock({
        kind: 'text',
        tone: 'success',
        content: `Patched ${absPath.split('/').pop()} successfully.`,
      });
    }
  };

  if (!isUnlocked) {
    return (
      <ClassifiedEntryScreen
        onEnterSystem={() => {
          setIsUnlocked(true);
        }}
      />
    );
  }

  return (
    <div className="relative h-dvh w-full flex flex-col bg-[#050807] text-[#98c3a8] font-mono overflow-hidden">
      {/* Hidden File Picker for local exiftool & strings binary forensics */}
      <input
        ref={fileInputRef}
        type="file"
        onChange={(e) => void handleForensicFileSelected(e)}
        className="hidden"
        aria-hidden="true"
      />
      {/* Subtle 1990s CRT Curved Vignette & Scanlines */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 crt-terminal-vignette z-30" />
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 crt-scanlines opacity-25 z-30" />

      {/* Top Retro Wireframe Status Bar */}
      <header className="relative z-10 shrink-0 py-1.5 px-2 sm:px-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1.5 sm:gap-2 border-b border-[#3b5246] bg-[#070c0a]">
        {/* Top Row: Brand Title & Kali-Deterministic Mode Indicator */}
        <div className="flex items-center justify-between sm:justify-start gap-2">
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-[#c8ead4] shrink-0" style={{ filter: 'drop-shadow(0 0 6px rgba(152, 195, 168, 0.5))' }} />
            <span
              className="text-base font-bold tracking-widest text-[#c8ead4] whitespace-nowrap shrink-0"
              style={{ textShadow: '0 0 8px rgba(152, 195, 168, 0.45)' }}
            >
              SUJU TERM
            </span>
          </div>
          {kaliMode && (
            <button
              type="button"
              onClick={() => {
                vintageAudio.playKeyClick();
                updateKaliMode(false);
              }}
              className="px-1.5 py-0.5 text-[10px] sm:text-xs font-semibold rounded-none border border-amber-500/60 bg-amber-950/30 text-amber-300 hover:border-amber-400 transition-colors cursor-pointer whitespace-nowrap"
              title="Kali-Deterministic Offline Engine Active — Click or run 'kali-mode off' to re-enable 5-AI Router"
            >
              {KALI_MODE_BADGE}
            </button>
          )}
          {huntSession && (
            <button
              type="button"
              onClick={() => {
                vintageAudio.playKeyClick();
                void executeCommand('hunt list');
              }}
              className="px-1.5 py-0.5 text-[10px] sm:text-xs font-semibold rounded-none border border-[#3b5246] bg-[#0b1611] text-[#a8d5ba] hover:border-[#a8d5ba] transition-colors cursor-pointer whitespace-nowrap tabular-nums"
              title={`Active Bug Vault: ${huntSession.target} (${huntSession.findings.length} finding(s)) — Click to run 'hunt list'`}
            >
              [VAULT: {huntSession.target} ({huntSession.findings.length})]
            </button>
          )}
        </div>

        {/* Second Row on Mobile / Right Side on Desktop: Action Buttons */}
        <div className="flex items-center gap-1.5 w-full sm:w-auto justify-between sm:justify-end">
          {/* 1. [LOCK] */}
          <button
            type="button"
            onClick={() => {
              vintageAudio.playKeyClick();
              abortControllerRef.current?.abort();
              setIsUnlocked(false);
            }}
            className="flex-1 sm:flex-none min-h-[30px] sm:min-h-[32px] px-2 py-1 text-[11px] sm:text-xs inline-flex items-center justify-center gap-1 rounded-none border border-[#5e3939] bg-[#100909] hover:border-[#9e6262] text-[#c78585] transition-colors cursor-pointer whitespace-nowrap"
            title="Lock terminal and return to Classified Dossier"
          >
            <Lock className="w-3 h-3 shrink-0" />
            <span className="sm:hidden">[LOCK]</span>
            <span className="hidden sm:inline">[LOCK / DOSSIER]</span>
          </button>

          {/* 2. AI: Auto [X/5] */}
          <button
            type="button"
            onClick={() => {
              vintageAudio.playKeyClick();
              setShowKeysModal(true);
            }}
            className="flex-1 sm:flex-none min-h-[30px] sm:min-h-[32px] px-2 py-1 sm:px-2.5 inline-flex items-center justify-center gap-1 rounded-none border border-[#3b5246] bg-[#050807] hover:border-[#a8d5ba] text-[11px] sm:text-xs text-[#b8e0c6] transition-colors cursor-pointer whitespace-nowrap"
            title="Manage 5 Free AI Providers & API Keys"
          >
            <Cpu className="w-3 h-3 sm:w-3.5 sm:h-3.5 text-[#a8d5ba] shrink-0" />
            <span className="sm:hidden tabular-nums">{compactRouterBadgeLabel}</span>
            <span className="hidden sm:inline tabular-nums">{routerBadgeLabel}</span>
          </button>

          {/* 3. [♥ SUPPORT] - single heart label */}
          <button
            type="button"
            onClick={() => {
              vintageAudio.playKeyClick();
              setIsAutoSupportPrompt(false);
              setShowSupportModal(true);
            }}
            className="flex-1 sm:flex-none min-h-[30px] sm:min-h-[32px] px-2 py-1 sm:px-2.5 inline-flex items-center justify-center rounded-none border border-[#8a4e60]/70 bg-[#140a10] hover:border-[#e8a2b5] text-[11px] sm:text-xs font-semibold text-[#e8a2b5] transition-colors cursor-pointer whitespace-nowrap shadow-sm"
            title="Community Support & Contribution (UPI)"
          >
            <span>[♥ SUPPORT]</span>
          </button>
        </div>
      </header>

      {/* Scrollable CRT Terminal Output Viewport */}
      <main
        ref={scrollContainerRef}
        onClick={(e) => {
          const target = e.target as HTMLElement;
          if (target.closest('button, a, pre, code')) return;
          if (!window.getSelection()?.toString()) {
            inputRef.current?.focus();
          }
        }}
        className="relative z-10 flex-1 min-h-0 overflow-y-auto terminal-scroll px-3 py-3 sm:px-5 sm:py-4 space-y-3 phosphor-text"
      >
        {blocks.length === 0 && (
          <div className="text-base text-[#b8e0c6] select-none phosphor-text" aria-label="Terminal ready">
            <span className="inline-block animate-cursor">█</span>
          </div>
        )}

        {blocks.map((block) => {
          if (block.kind === 'command') {
            return (
              <div key={block.id} className="flex items-start gap-2 pt-0.5">
                <div className="text-[13px] sm:text-sm break-all flex-1">
                  <span className="text-[#b8e0c6] font-semibold">
                    root@suju-term:{block.cwd || '~'}#{' '}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      vintageAudio.playKeyClick();
                      setInput(block.commandText || '');
                      inputRef.current?.focus();
                    }}
                    className="text-left text-[#c8ebd4] hover:text-white transition-colors cursor-pointer"
                    title="Tap to reuse command"
                  >
                    {block.commandText}
                  </button>
                </div>
              </div>
            );
          }

          if (block.kind === 'table') {
            return (
              <div
                key={block.id}
                className="rounded-none border border-[#3b5246] bg-[#070c0a] p-3 space-y-2"
              >
                {block.title && (
                  <div className="text-xs sm:text-sm font-bold text-[#b8e0c6]">{block.title}</div>
                )}
                {block.content && (
                  <div className="text-xs text-[#89ae97]">{block.content}</div>
                )}
                <div className="divide-y divide-[#25362d]">
                  {(block.tableRows || []).map((row, idx) => (
                    <div
                      key={idx}
                      className="py-1.5 flex flex-col sm:flex-row sm:items-baseline gap-0.5 sm:gap-4 text-xs sm:text-[13px]"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          if (row.label.endsWith('.py') || row.label.endsWith('.js')) {
                            vintageAudio.playKeyClick();
                            setInput(`run ${row.label}`);
                            inputRef.current?.focus();
                          }
                        }}
                        className={`text-left font-semibold shrink-0 sm:w-52 tabular-nums ${
                          row.tone === 'error'
                            ? 'text-[#c77979]'
                            : row.tone === 'warning'
                              ? 'text-[#c4ad6e]'
                              : row.tone === 'accent'
                                ? 'text-[#b8e0c6]'
                                : row.tone === 'success'
                                  ? 'text-[#a8d5ba]'
                                  : 'text-[#98c3a8]'
                        }`}
                      >
                        {row.label}
                      </button>
                      <span
                        className={`break-words ${
                          row.tone === 'error'
                            ? 'text-[#c77979]'
                            : row.tone === 'warning'
                              ? 'text-[#c4ad6e]'
                              : row.tone === 'muted'
                                ? 'text-[#6c8a78]'
                                : 'text-[#98c3a8]'
                        }`}
                      >
                        {row.value}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            );
          }

          if (block.kind === 'code-output') {
            return (
              <div
                key={block.id}
                className="rounded-none border border-[#3b5246] bg-[#040706] overflow-hidden"
              >
                {block.title && (
                  <div className="px-3 py-1.5 border-b border-[#3b5246] bg-[#090f0c] text-xs text-[#b8e0c6] flex items-center justify-between">
                    <span>{block.title}</span>
                    {block.isStreaming && <span className="text-[#c4ad6e]">running...</span>}
                  </div>
                )}
                <pre
                  className={`p-3 text-xs sm:text-[13px] leading-relaxed overflow-x-auto whitespace-pre-wrap ${
                    block.tone === 'error' ? 'text-[#c77979]' : 'text-[#a8d5ba]'
                  }`}
                >
                  {block.content || '...'}
                </pre>
              </div>
            );
          }

          if (block.kind === 'ai') {
            return (
              <div
                key={block.id}
                className="rounded-none border border-[#3b5246] bg-[#070c0a] p-3 sm:p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#293a31] pb-2">
                  <span className="text-xs sm:text-sm font-bold text-[#b8e0c6]">
                    {block.title || 'AI Analysis'}
                  </span>
                  {block.providerBadge && (
                    <span className="text-[11px] text-[#89ae97] tabular-nums">
                      Node: {block.providerBadge}
                    </span>
                  )}
                </div>

                {block.failoverNotes && block.failoverNotes.length > 0 && (
                  <div className="text-xs text-[#c4ad6e] space-y-0.5">
                    {block.failoverNotes.map((n, i) => (
                      <div key={i}>[failover] {n}</div>
                    ))}
                  </div>
                )}

                {block.tone === 'error' ? (
                  <div className="text-xs sm:text-sm text-[#c77979] whitespace-pre-wrap">
                    {block.content}
                  </div>
                ) : (
                  <>
                    <TerminalMarkdown text={block.content} onSaveCode={handleSaveSnippetToVfs} />
                    {block.isStreaming && (
                      <span className="inline-block text-sm text-[#b8e0c6] align-middle animate-cursor">
                        █
                      </span>
                    )}
                  </>
                )}

                {block.fixAction && !block.isStreaming && (
                  <div className="pt-2 flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={block.fixAction.applied}
                      onClick={() => {
                        vintageAudio.playKeyClick(true);
                        handleApplyFix(
                          block.id,
                          block.fixAction!.filename,
                          block.fixAction!.patchedCode,
                        );
                      }}
                      className="min-h-[40px] px-3 inline-flex items-center gap-1.5 rounded-none border border-[#a8d5ba] bg-[#16261d] text-[#b8e0c6] text-xs font-bold disabled:opacity-50 cursor-pointer"
                    >
                      <Wrench className="w-3.5 h-3.5" />
                      <span>
                        {block.fixAction.applied
                          ? 'Patch Applied'
                          : `Apply Patch to ${block.fixAction.filename.split('/').pop()}`}
                      </span>
                    </button>
                  </div>
                )}

                {block.generatedFile && !block.isStreaming && (
                  <div className="pt-2 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        vintageAudio.playKeyClick(true);
                        void executeVfsScript(block.generatedFile!.filename);
                      }}
                      className="min-h-[40px] px-3 inline-flex items-center gap-1.5 rounded-none border border-[#a8d5ba] bg-[#16261d] text-[#b8e0c6] text-xs font-bold cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5" />
                      <span>Run {block.generatedFile.filename}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        vintageAudio.playKeyClick();
                        openNanoForFile(block.generatedFile!.filename);
                      }}
                      className="min-h-[40px] px-3 inline-flex items-center gap-1.5 rounded-none border border-[#3b5246] bg-[#050807] text-[#a8d5ba] text-xs font-semibold cursor-pointer"
                    >
                      <span>Open in nano</span>
                    </button>
                  </div>
                )}
              </div>
            );
          }

          return (
            <div key={block.id} className="space-y-2">
              <div
                className={`text-[13px] sm:text-sm whitespace-pre-wrap break-words ${
                  block.tone === 'error'
                    ? 'text-[#c77979]'
                    : block.tone === 'warning'
                      ? 'text-[#c4ad6e]'
                      : block.tone === 'accent'
                        ? 'text-[#b8e0c6]'
                        : block.tone === 'muted'
                          ? 'text-[#7fa88a]'
                          : 'text-[#98c3a8]'
                }`}
              >
                {block.content}
              </div>
              {block.filePickerAction && (
                <div>
                  <button
                    type="button"
                    onClick={() => {
                      vintageAudio.playKeyClick(true);
                      pendingForensicModeRef.current = block.filePickerAction!;
                      if (fileInputRef.current) {
                        fileInputRef.current.accept =
                          block.filePickerAction === 'exiftool' ? 'image/*,*/*' : '*/*';
                        fileInputRef.current.value = '';
                        fileInputRef.current.click();
                      }
                    }}
                    className="min-h-[40px] px-3 inline-flex items-center gap-1.5 rounded-none border border-[#a8d5ba] bg-[#101c15] hover:bg-[#17281e] text-[#b8e0c6] text-xs font-bold cursor-pointer"
                  >
                    <FileSearch className="w-3.5 h-3.5" />
                    <span>
                      {block.filePickerAction === 'exiftool'
                        ? '[SELECT PHOTO / FILE FOR EXIFTOOL]'
                        : '[SELECT BINARY / FILE FOR STRINGS]'}
                    </span>
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </main>

      {/* Bottom Retro Wireframe Input Prompt & Quick-Action Dock */}
      <footer className="relative z-10 shrink-0 border-t border-[#3b5246] bg-[#070c0a]">
        {/* Horizontally Scrollable Mobile Quick-Action Bar */}
        <div className="flex items-center gap-1.5 px-2.5 py-1.5 border-b border-[#3b5246] overflow-x-auto no-scrollbar">
          {QUICK_BAR_COMMANDS.map((item) => (
            <button
              key={item.label}
              type="button"
              disabled={isStreaming}
              onClick={() => handleQuickAction(item)}
              className="min-h-[36px] px-2.5 rounded-none border border-[#3b5246] bg-[#050807] hover:border-[#a8d5ba] active:bg-[#16261d] text-xs font-medium text-[#b8e0c6] disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Active Prompt Input Row */}
        <form onSubmit={handleFormSubmit} className="flex items-center gap-1.5 px-2.5 py-1.5 sm:px-4">
          <span className="text-[11px] sm:text-sm font-semibold text-[#b8e0c6] shrink-0 select-none phosphor-text">
            root@suju-term:{formatDisplayCwd(cwd)}#
          </span>

          <div className="relative flex-1 min-w-0 flex items-center">
            {!input && !isStreaming && (
              <span
                aria-hidden="true"
                className="pointer-events-none absolute left-1.5 text-sm text-[#b8e0c6] animate-cursor phosphor-text select-none"
              >
                █
              </span>
            )}
            <input
              ref={inputRef}
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleInputKeyDown}
              placeholder={isStreaming ? 'STREAMING...' : ''}
              autoCapitalize="none"
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              aria-label="Terminal command input"
              className="w-full min-w-0 min-h-[44px] bg-transparent px-1.5 text-[16px] sm:text-sm text-[#b8e0c6] placeholder:text-[#6c8a78] focus:outline-none rounded-none phosphor-text caret-[#b8e0c6]"
            />
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => handleStepHistory('up')}
              disabled={cmdHistory.length === 0}
              className="min-h-[44px] min-w-[38px] flex items-center justify-center rounded-none border border-[#3b5246] bg-[#050807] text-[#a8d5ba] hover:border-[#a8d5ba] hover:text-[#b8e0c6] disabled:opacity-55 cursor-pointer"
              aria-label="Previous command"
              title="Previous command"
            >
              <ArrowUp className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => handleStepHistory('down')}
              disabled={historyIdx < 0}
              className="min-h-[44px] min-w-[38px] flex items-center justify-center rounded-none border border-[#3b5246] bg-[#050807] text-[#a8d5ba] hover:border-[#a8d5ba] hover:text-[#b8e0c6] disabled:opacity-55 cursor-pointer"
              aria-label="Next command"
              title="Next command"
            >
              <ArrowDown className="w-4 h-4" />
            </button>

            {isStreaming ? (
              <button
                type="button"
                onClick={() => {
                  vintageAudio.playKeyClick();
                  abortControllerRef.current?.abort();
                }}
                className="min-h-[44px] px-3 inline-flex items-center gap-1 rounded-none bg-[#170b0b] border border-[#8c5252] text-xs font-semibold text-[#c78585] cursor-pointer"
                aria-label="Stop streaming"
              >
                <Square className="w-3.5 h-3.5" />
                <span>STOP</span>
              </button>
            ) : (
              <button
                type="submit"
                disabled={!input.trim()}
                className="min-h-[44px] min-w-[44px] flex items-center justify-center rounded-none border border-[#3b5246] bg-[#0d1712] text-[#a8d5ba] hover:border-[#a8d5ba] hover:text-[#b8e0c6] disabled:opacity-60 transition-colors cursor-pointer"
                aria-label="Run command"
              >
                <CornerDownLeft className="w-4 h-4" />
              </button>
            )}
          </div>
        </form>
      </footer>

      {/* AI Keys & Router Modal */}
      {showKeysModal && (
        <AiKeysModal
          settings={aiSettings}
          serverNodes={serverNodes}
          onSave={(next) => {
            setAiSettings(next);
            saveAiSettings(next);
            appendBlock({
              kind: 'text',
              tone: 'success',
              content: `Updated AI Engine configuration (${countActiveNodes(next, serverNodes)}/${AI_PROVIDERS.length} free nodes active, mode: ${next.mode}).`,
            });
          }}
          onClose={() => setShowKeysModal(false)}
        />
      )}

      {/* Community Support & Contribution Modal */}
      {showSupportModal && (
        <SupportModal
          isAutoPrompt={isAutoSupportPrompt}
          onClose={() => {
            setShowSupportModal(false);
            setIsAutoSupportPrompt(false);
          }}
        />
      )}

      {/* Full-Screen Distraction-Free Mobile Nano Editor */}
      {editorState && (
        <NanoEditor
          initialFilename={editorState.filename}
          initialContent={editorState.content}
          onSave={(savedFilename, savedContent) => {
            const targetAbs = normalizePath(cwd, savedFilename);
            mutateVfs((currVfs) => writeFileAtPath(currVfs, targetAbs, savedContent));
          }}
          onSaveAndRun={(savedFilename, savedContent) => {
            const targetAbs = normalizePath(cwd, savedFilename);
            mutateVfs((currVfs) => writeFileAtPath(currVfs, targetAbs, savedContent));
            setEditorState(null);
            void executeVfsScript(savedFilename, savedContent);
          }}
          onClose={() => setEditorState(null)}
        />
      )}
    </div>
  );
}
