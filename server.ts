import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import dns from 'node:dns/promises';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import {
  SSRF_PROTECTION_NOTICE,
  STANDARD_SCAN_PORTS,
  TOP_AUTO_RECON_PORTS,
  classifyDirReconResult,
  classifyEdgeVsOrigin,
  classifyHttpOnlySslOutcome,
  executePortScan,
  fetchHeadersWithHttpFallback,
  fetchRdapWithDiagnostics,
  fetchWithManualSsrfRedirects,
  isValidPublicDomain,
  performDirectTlsHandshake,
  resolveAndValidateDualStack,
  validatePublicUrlForSsrf,
} from './lib/securityAudit.ts';
import {
  assessCorsHeaders,
  attributeDnsInfrastructure,
  deduplicateMxList,
  deduplicateStringList,
  evaluatePhishGuardTarget,
  formatPhishRdapDisplay,
  validateDnssecDoH,
} from './lib/dnsAndAttribution.ts';
import {
  evaluateOsvAdvisory,
  formatParsedVersionLabel,
  parseVersionSegments,
  type OsvVulnerabilityRecord,
} from './lib/cveEngine.ts';
import { scanTextForSecrets } from './src/utils/secretScanner.ts';
import {
  AI_CACHE_MAX_ENTRIES,
  AI_CACHE_TTL_MS,
  CACHED_BADGE_LABEL,
  ETHICAL_SYSTEM_DIRECTIVE,
  KEYED_PROVIDERS,
  PROFILE_ORDER,
  STANDARD_MAX_TOKENS,
  SYNTHESIS_MAX_TOKENS,
  TtlLruCache,
  formatFetchFailureDetail,
  formatHttpErrorDetail,
  getMaxTokensCap,
  getOpenAiEndpointConfig,
  normalizePromptForCacheKey,
  selectAutoProviderOrder,
  type AiTaskKind,
  type RouterProviderId,
  type RoutingProfile,
} from './lib/aiRouterConfig.ts';

type ProviderId = RouterProviderId;

const streamResponseCache = new TtlLruCache<{
  provider: ProviderId;
  model: string;
  text: string;
}>(AI_CACHE_TTL_MS, AI_CACHE_MAX_ENTRIES);

const consensusResponseCache = new TtlLruCache<{
  activeCount: number;
  totalAttempted: number;
  results: Array<{ provider: ProviderId; ok: boolean; text: string }>;
}>(AI_CACHE_TTL_MS, AI_CACHE_MAX_ENTRIES);

let serverRoundRobinCursor = 0;

function sha256CacheKey(parts: string[]): string {
  return createHash('sha256')
    .update(parts.map((p) => normalizePromptForCacheKey(p)).join('\n::\n'))
    .digest('hex');
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

function isReservedDocumentationDomain(domain: string): boolean {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, '');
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

// RDAP bootstrap, retries, and diagnostics are provided by fetchRdapWithDiagnostics in ./lib/securityAudit.ts

interface VerifiedSubdomainDiscoveryResult {
  domain: string;
  source: string;
  totalCertificates: number;
  ctEntriesFound: number;
  verifiedActiveHosts: number;
  dnsCheckedCount: number;
  activeSubdomains: string[];
  ctSubdomains: string[];
  activeDetails: Array<{ host: string; recordTypes: string[]; resolvedIps: string[] }>;
  totalUnique: number;
  subdomains: string[];
}

const STRICT_HOSTNAME_REGEX =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

async function probeHostDnsLive(
  host: string,
): Promise<{ active: boolean; recordTypes: string[]; resolvedIps: string[] }> {
  const withTimeout = <T>(p: Promise<T>): Promise<T | null> =>
    Promise.race([
      p,
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 2000)),
    ]);

  const [aRes, aaaaRes, cnameRes] = await Promise.all([
    withTimeout(dns.resolve4(host).catch(() => null)),
    withTimeout(dns.resolve6(host).catch(() => null)),
    withTimeout(dns.resolveCname(host).catch(() => null)),
  ]);

  const recordTypes: string[] = [];
  const resolvedIps: string[] = [];
  if (aRes && aRes.length > 0) {
    recordTypes.push('A');
    resolvedIps.push(...aRes.slice(0, 3));
  }
  if (aaaaRes && aaaaRes.length > 0) {
    recordTypes.push('AAAA');
    resolvedIps.push(...aaaaRes.slice(0, 2));
  }
  if (cnameRes && cnameRes.length > 0) {
    recordTypes.push('CNAME');
    resolvedIps.push(...cnameRes.slice(0, 2));
  }

  return {
    active: recordTypes.length > 0,
    recordTypes,
    resolvedIps,
  };
}

async function discoverVerifiedSubdomains(domain: string): Promise<VerifiedSubdomainDiscoveryResult> {
  const subSet = new Set<string>();
  let totalCertificates = 0;
  const sourcesUsed: string[] = [];
  let anyUpstreamSucceeded = false;

  const addHost = (rawHost: string) => {
    const host = rawHost.trim().toLowerCase().replace(/^\*\./, '').replace(/\.+$/, '');
    if (
      host &&
      host.length <= 253 &&
      (host === domain || host.endsWith(`.${domain}`)) &&
      STRICT_HOSTNAME_REGEX.test(host)
    ) {
      subSet.add(host);
    }
  };

  try {
    const crtRes = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
      signal: AbortSignal.timeout(6000),
      headers: { 'User-Agent': 'SuJuTerm-CTAudit/1.1', Accept: 'application/json' },
    });
    if (crtRes.ok) {
      anyUpstreamSucceeded = true;
      const rows = (await crtRes.json()) as Array<{ name_value?: string }>;
      totalCertificates = Array.isArray(rows) ? rows.length : 0;
      for (const row of Array.isArray(rows) ? rows : []) {
        const raw = typeof row?.name_value === 'string' ? row.name_value : '';
        for (const entry of raw.split(/\r?\n/)) {
          addHost(entry);
        }
      }
      if (subSet.size > 0) sourcesUsed.push('crt.sh');
    }
  } catch {
    // fall through to backup passive sources
  }

  if (subSet.size === 0) {
    await Promise.allSettled([
      (async () => {
        const r = await fetch(`https://api.subdomain.center/?domain=${encodeURIComponent(domain)}`, {
          signal: AbortSignal.timeout(5500),
          headers: { Accept: 'application/json' },
        });
        if (r.ok) {
          anyUpstreamSucceeded = true;
          const list = (await r.json()) as unknown;
          if (Array.isArray(list) && list.length > 0) {
            for (const item of list) {
              if (typeof item === 'string') addHost(item);
            }
            if (subSet.size > 0) sourcesUsed.push('subdomain.center');
          }
        }
      })(),
      (async () => {
        const r = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
          signal: AbortSignal.timeout(5500),
        });
        if (r.ok) {
          const text = await r.text();
          if (!/error|API count exceeded/i.test(text)) {
            anyUpstreamSucceeded = true;
            const before = subSet.size;
            for (const line of text.split(/\r?\n/)) {
              const host = line.split(',')[0];
              if (host) addHost(host);
            }
            if (subSet.size > before) sourcesUsed.push('hackertarget');
          }
        }
      })(),
      (async () => {
        const r = await fetch(
          `https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}&size=100`,
          { signal: AbortSignal.timeout(5500), headers: { Accept: 'application/json' } },
        );
        if (r.ok) {
          anyUpstreamSucceeded = true;
          const json = (await r.json()) as {
            results?: Array<{ page?: { domain?: string }; task?: { domain?: string } }>;
          };
          const before = subSet.size;
          for (const item of json.results || []) {
            if (item.page?.domain) addHost(item.page.domain);
            if (item.task?.domain) addHost(item.task.domain);
          }
          if (subSet.size > before) sourcesUsed.push('urlscan.io');
        }
      })(),
    ]);
  }

  if (subSet.size === 0 && !anyUpstreamSucceeded) {
    throw new Error(
      `Public CT and passive DNS APIs are temporarily unreachable or rate-limited for ${domain}.`,
    );
  }

  const ctSubdomains = [...subSet].sort((a, b) => {
    if (a === domain) return -1;
    if (b === domain) return 1;
    if (a === `www.${domain}`) return -1;
    if (b === `www.${domain}`) return 1;
    return a.localeCompare(b);
  });

  // Verify live DNS resolution (A/AAAA/CNAME) across deduplicated CT hosts (capped at 60 for low latency)
  const hostsToVerify = ctSubdomains.slice(0, 60);
  const activeDetails: Array<{ host: string; recordTypes: string[]; resolvedIps: string[] }> = [];
  const BATCH_SIZE = 12;
  for (let i = 0; i < hostsToVerify.length; i += BATCH_SIZE) {
    const batch = hostsToVerify.slice(i, i + BATCH_SIZE);
    const batchRes = await Promise.all(
      batch.map(async (host) => {
        const probe = await probeHostDnsLive(host);
        return { host, probe };
      }),
    );
    for (const item of batchRes) {
      if (item.probe.active) {
        activeDetails.push({
          host: item.host,
          recordTypes: item.probe.recordTypes,
          resolvedIps: item.probe.resolvedIps,
        });
      }
    }
  }

  const activeSubdomains = activeDetails.map((d) => d.host);

  return {
    domain,
    source: sourcesUsed.join(' + ') || 'crt.sh / passive DNS',
    totalCertificates,
    ctEntriesFound: ctSubdomains.length,
    verifiedActiveHosts: activeSubdomains.length,
    dnsCheckedCount: hostsToVerify.length,
    activeSubdomains,
    activeDetails,
    ctSubdomains: ctSubdomains.slice(0, 250),
    totalUnique: ctSubdomains.length,
    subdomains: ctSubdomains.slice(0, 250),
  };
}



interface ProviderStreamParams {
  provider: ProviderId;
  apiKey: string;
  cloudflareAccountId?: string;
  profile: RoutingProfile;
  systemPrompt: string;
  userPrompt: string;
  maxTokens?: number;
  onDelta: (text: string) => void;
  signal: AbortSignal;
}

async function fetchWithDetailedError(
  provider: string,
  url: string,
  init: RequestInit,
): Promise<globalThis.Response> {
  try {
    return await fetch(url, init);
  } catch (err) {
    throw new Error(formatFetchFailureDetail(provider, url, err));
  }
}

function extractOpenAiMessageText(json: unknown): string {
  if (!json || typeof json !== 'object') return '';
  const obj = json as Record<string, unknown>;

  if (Array.isArray(obj.choices) && obj.choices.length > 0) {
    const choice = obj.choices[0] as Record<string, unknown>;
    const delta = choice.delta as Record<string, unknown> | undefined;
    if (delta) {
      if (typeof delta.content === 'string' && delta.content.length > 0) {
        return delta.content;
      }
      if (Array.isArray(delta.content)) {
        const joined = delta.content
          .map((part) => (part && typeof part === 'object' && typeof (part as { text?: unknown }).text === 'string' ? (part as { text: string }).text : ''))
          .join('');
        if (joined) return joined;
      }
    }
    const message = choice.message as Record<string, unknown> | undefined;
    if (message) {
      if (typeof message.content === 'string' && message.content.length > 0) {
        return message.content;
      }
      if (Array.isArray(message.content)) {
        const joined = message.content
          .map((part) => (part && typeof part === 'object' && typeof (part as { text?: unknown }).text === 'string' ? (part as { text: string }).text : ''))
          .join('');
        if (joined) return joined;
      }
    }
    if (typeof choice.text === 'string' && choice.text.length > 0) {
      return choice.text;
    }
  }

  // Cloudflare / Cohere alternative JSON shapes
  const resultObj = obj.result as Record<string, unknown> | undefined;
  if (resultObj && typeof resultObj.response === 'string' && resultObj.response.length > 0) {
    return resultObj.response;
  }
  if (typeof obj.response === 'string' && obj.response.length > 0) {
    return obj.response;
  }
  if (typeof obj.text === 'string' && obj.text.length > 0) {
    return obj.text;
  }
  return '';
}

async function fetchOpenAiErrorDetail(res: globalThis.Response): Promise<string> {
  let detail = `HTTP ${res.status}`;
  try {
    const errBody = await res.text();
    if (errBody) {
      try {
        const parsed = JSON.parse(errBody) as { error?: { message?: string }; message?: string };
        detail = parsed?.error?.message || parsed?.message || errBody.slice(0, 160);
      } catch {
        detail = errBody.slice(0, 160);
      }
    }
  } catch {
    // ignore read failure
  }
  return detail;
}

async function fetchGroqActiveFallbackModel(
  apiKey: string,
  failedModel: string,
  signal: AbortSignal,
): Promise<string | null> {
  try {
    const res = await fetch('https://api.groq.com/openai/v1/models', {
      method: 'GET',
      signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
      headers: {
        Authorization: `Bearer ${apiKey}`,
      },
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      data?: Array<{ id?: string; active?: boolean }>;
    };
    const candidates = (Array.isArray(json?.data) ? json.data : []).filter(
      (m): m is { id: string; active?: boolean } =>
        typeof m?.id === 'string' &&
        m.id.trim().length > 0 &&
        m.active !== false &&
        m.id !== failedModel,
    );
    if (candidates.length === 0) return null;
    const chatModel = candidates.find(
      (m) => !/whisper|tts|guard|safeguard/i.test(m.id),
    );
    return (chatModel || candidates[0]).id;
  } catch {
    return null;
  }
}

async function runOpenAiNonStreaming(params: {
  provider: ProviderId;
  config: { url: string; model: string; extraHeaders?: Record<string, string> };
  apiKey: string;
  fullSystem: string;
  userPrompt: string;
  maxTokens: number;
  signal: AbortSignal;
}): Promise<string> {
  const { provider, config, apiKey, fullSystem, userPrompt, maxTokens, signal } = params;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(config.extraHeaders || {}),
  };
  if (apiKey.trim()) {
    headers.Authorization = `Bearer ${apiKey.trim()}`;
  }

  const res = await fetchWithDetailedError(provider, config.url, {
    method: 'POST',
    signal,
    headers,
    body: JSON.stringify({
      model: config.model,
      stream: false,
      max_tokens: maxTokens,
      messages: [
        { role: 'system', content: fullSystem },
        { role: 'user', content: userPrompt },
      ],
    }),
  });

  if (!res.ok) {
    const detail = await fetchOpenAiErrorDetail(res);
    const err = new Error(formatHttpErrorDetail(provider, res.status, res.statusText, detail)) as Error & {
      status?: number;
    };
    err.status = res.status;
    throw err;
  }

  const rawText = await res.text();
  if (!rawText.trim()) {
    throw new Error(`${provider}: Empty non-streaming response`);
  }

  try {
    const parsed = JSON.parse(rawText) as unknown;
    const text = extractOpenAiMessageText(parsed);
    if (!text) {
      throw new Error(`${provider}: Response JSON contained no text content`);
    }
    return text;
  } catch (err) {
    if (provider === 'pollinations' && !(err instanceof Error && err.message.includes('no text content'))) {
      return rawText.trim();
    }
    if (err instanceof SyntaxError) {
      throw new Error(`${provider}: Unexpected non-JSON response (${rawText.trim().slice(0, 80)})`);
    }
    throw err;
  }
}

async function executeOpenAiProvider(params: {
  provider: ProviderId;
  config: { url: string; model: string; extraHeaders?: Record<string, string> };
  apiKey: string;
  fullSystem: string;
  userPrompt: string;
  maxTokens: number;
  onDelta: (text: string) => void;
  signal: AbortSignal;
}): Promise<{ model: string }> {
  const { provider, config, apiKey, fullSystem, userPrompt, maxTokens, onDelta, signal } = params;
  let emittedChars = 0;

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(config.extraHeaders || {}),
    };
    if (apiKey.trim()) {
      headers.Authorization = `Bearer ${apiKey.trim()}`;
    }

    const res = await fetchWithDetailedError(provider, config.url, {
      method: 'POST',
      signal,
      headers,
      body: JSON.stringify({
        model: config.model,
        stream: true,
        max_tokens: maxTokens,
        messages: [
          { role: 'system', content: fullSystem },
          { role: 'user', content: userPrompt },
        ],
      }),
    });

    if (!res.ok) {
      const detail = await fetchOpenAiErrorDetail(res);
      const err = new Error(formatHttpErrorDetail(provider, res.status, res.statusText, detail)) as Error & {
        status?: number;
      };
      err.status = res.status;
      throw err;
    }

    const contentType = (res.headers.get('content-type') || '').toLowerCase();

    // Some providers/models return standard JSON instead of SSE even with stream: true
    if (contentType.includes('application/json')) {
      const json = (await res.json()) as unknown;
      const fullText = extractOpenAiMessageText(json);
      if (fullText) {
        onDelta(fullText);
        return { model: config.model };
      }
      throw new Error(`${provider}: JSON response contained no text`);
    }

    if (res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';

      const processLine = (rawLine: string): boolean => {
        const line = rawLine.trim();
        if (!line || !line.startsWith('data:')) return false;
        const payload = line.slice(5).trim();
        if (payload === '[DONE]') return true;
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(payload);
        } catch {
          return false;
        }
        const errMsg = (parsedJson as { error?: { message?: string }; message?: string })?.error?.message;
        if (errMsg && emittedChars === 0) {
          throw new Error(`${provider} stream error: ${errMsg.slice(0, 160)}`);
        }
        const delta = extractOpenAiMessageText(parsedJson);
        if (delta) {
          emittedChars += delta.length;
          onDelta(delta);
        }
        return false;
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          buffer += decoder.decode();
          break;
        }
        buffer += decoder.decode(value, { stream: true });

        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() || '';

        for (const rawLine of lines) {
          if (processLine(rawLine)) {
            if (emittedChars > 0) return { model: config.model };
            break;
          }
        }
      }

      if (buffer.trim()) {
        processLine(buffer);
      }

      if (emittedChars > 0) {
        return { model: config.model };
      }
    }
  } catch (err) {
    const status = (err as { status?: number })?.status;
    if (
      signal.aborted ||
      emittedChars > 0 ||
      (provider === 'groq' && status === 404)
    ) {
      throw err;
    }
    // Fall through to standard non-streaming retry (`stream: false`)
  }

  const fallbackText = await runOpenAiNonStreaming({
    provider,
    config,
    apiKey,
    fullSystem,
    userPrompt,
    maxTokens,
    signal,
  });
  onDelta(fallbackText);
  return { model: config.model };
}

async function streamFromProvider(params: ProviderStreamParams): Promise<{ model: string }> {
  const { provider, apiKey, cloudflareAccountId, profile, systemPrompt, userPrompt, onDelta, signal } = params;
  const maxTokens = Math.min(Math.max(128, params.maxTokens || STANDARD_MAX_TOKENS), SYNTHESIS_MAX_TOKENS);
  const fullSystem = `${ETHICAL_SYSTEM_DIRECTIVE}\n${systemPrompt}`.trim();

  let activeConfig = getOpenAiEndpointConfig(provider, profile, cloudflareAccountId, process.env.APP_URL);
  let groqFallbackAttempted = false;

  while (true) {
    try {
      return await executeOpenAiProvider({
        provider,
        config: activeConfig,
        apiKey,
        fullSystem,
        userPrompt,
        maxTokens,
        onDelta,
        signal,
      });
    } catch (err) {
      const status = (err as { status?: number })?.status;
      if (
        provider === 'groq' &&
        status === 404 &&
        !groqFallbackAttempted &&
        !signal.aborted
      ) {
        groqFallbackAttempted = true;
        const nextModel = await fetchGroqActiveFallbackModel(
          apiKey,
          activeConfig.model,
          signal,
        );
        if (nextModel) {
          activeConfig = { ...activeConfig, model: nextModel };
          continue;
        }
      }
      throw err;
    }
  }
}

function writeSseEvent(res: Response, event: string, data: unknown) {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function resolveProviderCandidates(
  orderedIds: ProviderId[],
  userKeys: Record<string, unknown>,
  cloudflareAccountId: string,
): Array<{ provider: ProviderId; apiKey: string }> {
  const candidates: Array<{ provider: ProviderId; apiKey: string }> = [];
  for (const id of orderedIds) {
    const rawUserKey = typeof userKeys[id] === 'string' ? (userKeys[id] as string).trim() : '';
    if (id === 'cloudflare') {
      if (rawUserKey && cloudflareAccountId) {
        candidates.push({ provider: 'cloudflare', apiKey: rawUserKey });
      }
      continue;
    }
    if (id === 'pollinations') {
      candidates.push({ provider: 'pollinations', apiKey: rawUserKey });
      continue;
    }
    if (rawUserKey) {
      candidates.push({ provider: id, apiKey: rawUserKey });
    }
  }
  return candidates;
}

async function createServer() {
  const app = express();
  const distDir = path.resolve(__dirname, 'dist');
  const hasDistDir = fs.existsSync(distDir);

  // Serve robots.txt cleanly before any API middleware
  app.get('/robots.txt', (_req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.send('User-agent: *\nAllow: /\nDisallow: /api/\n');
  });

  // Ensure static assets (/assets/*, .js, .css, .svg, .png) have Cache-Control before API routes
  app.use((req: Request, res: Response, next) => {
    const reqPath = req.path || '';
    if (
      !reqPath.startsWith('/api/') &&
      (reqPath.startsWith('/assets/') ||
        /\.(?:js|mjs|css|svg|png|jpg|jpeg|webp|ico|woff2?)$/i.test(reqPath))
    ) {
      res.setHeader('Cache-Control', 'public, max-age=31536000');
    }
    next();
  });

  // Serve production static bundles cleanly BEFORE API routes/middleware
  if (IS_PROD && hasDistDir) {
    app.use(
      '/assets',
      express.static(path.join(distDir, 'assets'), {
        maxAge: '365d',
        setHeaders: (res) => {
          res.setHeader('Cache-Control', 'public, max-age=31536000');
        },
      }),
    );
    app.use(
      express.static(distDir, {
        index: false,
        setHeaders: (res, filePath) => {
          if (/\.(?:js|mjs|css|svg|png|jpg|jpeg|webp|ico|woff2?)$/i.test(filePath)) {
            res.setHeader('Cache-Control', 'public, max-age=31536000');
          }
        },
      }),
    );
  }

  app.use(express.json({ limit: '512kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      serverNodes: {
        pollinations: true,
      },
    });
  });

  app.post('/api/ai/consensus', async (req: Request, res: Response) => {
    const body = req.body || {};
    const prompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
    const systemPrompt = typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
    const noCache = Boolean(body.noCache);
    const profile: RoutingProfile =
      body.profile === 'fast' || body.profile === 'code' || body.profile === 'reasoning'
        ? body.profile
        : 'reasoning';
    const userKeys =
      body.keys && typeof body.keys === 'object' ? (body.keys as Record<string, unknown>) : {};
    const cloudflareAccountId =
      typeof body.cloudflareAccountId === 'string' ? body.cloudflareAccountId.trim() : '';

    if (!prompt || prompt.length > 32000) {
      res.status(400).json({ error: 'Prompt must be between 1 and 32,000 characters.' });
      return;
    }

    const activeCandidates = resolveProviderCandidates(
      [...PROFILE_ORDER[profile]],
      userKeys,
      cloudflareAccountId,
    );

    if (activeCandidates.length === 0) {
      res.status(400).json({
        error: 'No active AI providers available for consensus verification. Configure keys via "ai-keys".',
      });
      return;
    }

    const consensusCacheKey = sha256CacheKey([
      'consensus',
      profile,
      activeCandidates.map((c) => c.provider).sort().join(','),
      systemPrompt,
      prompt,
    ]);

    if (!noCache) {
      const cached = consensusResponseCache.get(consensusCacheKey);
      if (cached) {
        res.json({
          ok: true,
          cached: true,
          cacheBadge: CACHED_BADGE_LABEL,
          ...cached,
        });
        return;
      }
    }

    // Full 5-Node Consensus: query all configured/ready nodes (up to 5) in parallel
    const maxTokens = getMaxTokensCap('synthesis');
    const selected = activeCandidates;
    const promises = selected.map(async (cand) => {
      let textAcc = '';
      try {
        await streamFromProvider({
          provider: cand.provider,
          apiKey: cand.apiKey,
          cloudflareAccountId,
          profile,
          maxTokens,
          systemPrompt:
            systemPrompt ||
            'Provide a concise security consensus verdict grounded ONLY in supplied input. Mark missing context Unverified (Heuristic AI Assessment).',
          userPrompt: prompt,
          onDelta: (chunk) => {
            textAcc += chunk;
          },
          signal: AbortSignal.timeout(25000),
        });
        const trimmed = textAcc.trim();
        if (!trimmed) {
          return {
            provider: cand.provider,
            ok: false,
            text: `${cand.provider}: Node returned an empty response.`,
          };
        }
        return { provider: cand.provider, ok: true, text: trimmed };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const cleanMsg = /402|rate limit|every 45 seconds/i.test(msg)
          ? `Free rate-limit reached (${msg})`
          : msg;
        return {
          provider: cand.provider,
          ok: false,
          text: `Node failed: ${cleanMsg}`,
        };
      }
    });

    const results = await Promise.all(promises);
    const payload = {
      activeCount: results.filter((r) => r.ok).length,
      totalAttempted: results.length,
      results,
    };
    if (payload.activeCount > 0) {
      consensusResponseCache.set(consensusCacheKey, payload);
    }
    res.json({
      ok: true,
      ...payload,
    });
  });

  app.post('/api/ai/stream', async (req: Request, res: Response) => {
    const body = req.body || {};
    const prompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
    const systemPrompt = typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
    const noCache = Boolean(body.noCache);
    const taskKind: AiTaskKind =
      body.taskKind === 'qa' ||
      body.taskKind === 'audit' ||
      body.taskKind === 'code' ||
      body.taskKind === 'synthesis'
        ? body.taskKind
        : 'audit';
    const maxTokens = Math.min(
      Math.max(128, Number(body.maxTokens) || getMaxTokensCap(taskKind)),
      SYNTHESIS_MAX_TOKENS,
    );
    const profile: RoutingProfile =
      body.profile === 'fast' || body.profile === 'code' || body.profile === 'reasoning'
        ? body.profile
        : 'reasoning';
    const preferredProvider =
      typeof body.preferredProvider === 'string' ? body.preferredProvider : 'auto';
    const userKeys =
      body.keys && typeof body.keys === 'object' ? (body.keys as Record<string, unknown>) : {};
    const cloudflareAccountId =
      typeof body.cloudflareAccountId === 'string' ? body.cloudflareAccountId.trim() : '';

    if (!prompt || prompt.length > 32000) {
      res.status(400).json({ error: 'Prompt must be between 1 and 32,000 characters.' });
      return;
    }

    const baseOrder = [...PROFILE_ORDER[profile]];
    let orderedIds: ProviderId[];
    if (preferredProvider !== 'auto' && baseOrder.includes(preferredProvider as ProviderId)) {
      orderedIds = [
        preferredProvider as ProviderId,
        ...baseOrder.filter((id) => id !== preferredProvider),
      ];
    } else {
      const configuredKeyed = KEYED_PROVIDERS.filter((id) => {
        const key = typeof userKeys[id] === 'string' ? (userKeys[id] as string).trim() : '';
        if (id === 'cloudflare') return Boolean(key && cloudflareAccountId);
        return Boolean(key);
      });
      const plan = selectAutoProviderOrder({
        profile,
        taskKind,
        roundRobinCursor: serverRoundRobinCursor,
        configuredKeyedProviders: configuredKeyed,
      });
      orderedIds = plan.order;
      serverRoundRobinCursor = plan.nextCursor;
    }

    const candidates = resolveProviderCandidates(
      orderedIds,
      userKeys,
      cloudflareAccountId,
    );

    if (candidates.length === 0) {
      res.status(400).json({
        error:
          'No AI provider credentials are active. Run "ai-keys" to configure an AI provider.',
      });
      return;
    }

    const streamCacheKey = sha256CacheKey([
      'stream',
      profile,
      taskKind,
      preferredProvider,
      String(maxTokens),
      systemPrompt,
      prompt,
    ]);

    if (!noCache) {
      const cached = streamResponseCache.get(streamCacheKey);
      if (cached) {
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache, no-transform');
        res.setHeader('Connection', 'keep-alive');
        res.flushHeaders();
        writeSseEvent(res, 'node', {
          provider: cached.provider,
          attempt: 1,
          totalCandidates: 1,
          cacheHit: true,
        });
        writeSseEvent(res, 'delta', { text: cached.text });
        writeSseEvent(res, 'done', {
          provider: cached.provider,
          model: cached.model,
          cacheHit: true,
          cacheBadge: CACHED_BADGE_LABEL,
          failoverChain: [],
        });
        res.end();
        return;
      }
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    // Listen on `res` close (NOT `req` close, which fires as soon as POST body is read in Node 20+)
    const controller = new AbortController();
    res.on('close', () => {
      if (!res.writableEnded) {
        controller.abort();
      }
    });

    const failoverChain: string[] = [];
    let succeeded = false;

    for (let i = 0; i < candidates.length; i++) {
      const candidate = candidates[i];
      if (controller.signal.aborted) break;

      const timeout = AbortSignal.timeout(30000);
      const combinedSignal = AbortSignal.any([controller.signal, timeout]);
      let emittedText = false;
      let accumulatedText = '';

      try {
        writeSseEvent(res, 'node', {
          provider: candidate.provider,
          attempt: i + 1,
          totalCandidates: candidates.length,
        });

        const result = await streamFromProvider({
          provider: candidate.provider,
          apiKey: candidate.apiKey,
          cloudflareAccountId,
          profile,
          maxTokens,
          systemPrompt,
          userPrompt: prompt,
          signal: combinedSignal,
          onDelta: (delta) => {
            emittedText = true;
            accumulatedText += delta;
            writeSseEvent(res, 'delta', { text: delta });
          },
        });

        if (accumulatedText.trim()) {
          streamResponseCache.set(streamCacheKey, {
            provider: candidate.provider,
            model: result.model,
            text: accumulatedText,
          });
        }

        writeSseEvent(res, 'done', {
          provider: candidate.provider,
          model: result.model,
          failoverChain,
        });
        succeeded = true;
        break;
      } catch (err) {
        if (controller.signal.aborted) break;
        const reason = err instanceof Error ? err.message : 'Upstream provider failure';
        if (emittedText) {
          writeSseEvent(res, 'done', {
            provider: candidate.provider,
            model: '',
            failoverChain: [...failoverChain, `${candidate.provider} stream truncated cleanly`],
          });
          succeeded = true;
          break;
        }
        const nextCandidate = candidates[i + 1];
        const note = `${candidate.provider} failed (${reason.slice(0, 80)})${
          nextCandidate ? ` -> failing over to ${nextCandidate.provider}` : ''
        }`;
        failoverChain.push(note);
        writeSseEvent(res, 'failover', {
          from: candidate.provider,
          to: nextCandidate?.provider || null,
          reason,
        });
      }
    }

    if (!succeeded && !controller.signal.aborted) {
      writeSseEvent(res, 'error', {
        error: `All configured AI nodes failed. Details: ${failoverChain.join(' | ')}`,
      });
    }

    res.end();
  });

  app.post('/api/tools/recon', async (req: Request, res: Response) => {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const domain = rawDomain.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();

    if (!isValidPublicDomain(domain)) {
      res.status(400).json({ error: 'Provide a valid public domain name (e.g. example.com).' });
      return;
    }

    const resolveSafe = async <T>(fn: () => Promise<T>): Promise<T | []> => {
      try {
        return await Promise.race([
          fn(),
          new Promise<[]>((resolve) => setTimeout(() => resolve([]), 3500)),
        ]);
      } catch {
        return [];
      }
    };

    const [aRecords, aaaaRecords, cnameRecords, mxRecords, txtRecords, nsRecords] = await Promise.all([
      resolveSafe(() => dns.resolve4(domain)),
      resolveSafe(() => dns.resolve6(domain)),
      resolveSafe(() => dns.resolveCname(domain)),
      resolveSafe(() => dns.resolveMx(domain)),
      resolveSafe(() => dns.resolveTxt(domain)),
      resolveSafe(() => dns.resolveNs(domain)),
    ]);

    const dmarcTxt = await resolveSafe(() => dns.resolveTxt(`_dmarc.${domain}`));

    const rdapResult = await fetchRdapWithDiagnostics(domain);

    const dedupA = deduplicateStringList(aRecords);
    const dedupAAAA = deduplicateStringList(aaaaRecords);
    const dedupCname = deduplicateStringList(cnameRecords);
    const dedupMx = deduplicateMxList(mxRecords);
    const dedupNs = deduplicateStringList(nsRecords);
    const dedupTxt = deduplicateStringList(txtRecords.map((parts) => parts.join('')), true).slice(0, 12);
    const dedupDmarc = deduplicateStringList(dmarcTxt.map((parts) => parts.join('')), true);

    const dnssec = await validateDnssecDoH(domain, rdapResult.ok ? rdapResult.dnssecSigned : undefined);
    const ipAttribution = attributeDnsInfrastructure({
      hostname: domain,
      ipv4: dedupA,
      ipv6: dedupAAAA,
      cnames: dedupCname,
      nameservers: dedupNs,
    });

    const reservedDoc = isReservedDocumentationDomain(domain);
    const timestampUtc = new Date().toISOString();

    res.json({
      sourceModule: 'recon',
      timestampUtc,
      verificationStatus: 'VERIFIED',
      domain,
      isReservedDocumentation: reservedDoc,
      ...(reservedDoc
        ? {
            reservedNotice:
              'IANA Reserved Documentation / Special-Use Domain (RFC 2606 / RFC 6761) — not a corporate production target.',
          }
        : {}),
      dns: {
        A: dedupA,
        AAAA: dedupAAAA,
        CNAME: dedupCname,
        MX: dedupMx,
        NS: dedupNs,
        TXT: dedupTxt,
        DMARC: dedupDmarc,
      },
      dnssec,
      ipAttribution,
      rdap: rdapResult,
    });
  });

  app.post('/api/tools/rdap', async (req: Request, res: Response) => {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const domain = rawDomain.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();

    if (!isValidPublicDomain(domain)) {
      res.status(400).json({ error: 'Provide a valid public domain name (e.g. example.com).' });
      return;
    }

    const result = await fetchRdapWithDiagnostics(domain);
    if (result.ok) {
      res.json(result);
      return;
    }

    res.status(result.httpStatus === 404 ? 404 : 502).json(result);
  });

  app.post('/api/tools/subdomains', async (req: Request, res: Response) => {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const domain = rawDomain
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .split(':')[0]
      .replace(/\.+$/, '')
      .toLowerCase();

    if (!isValidPublicDomain(domain)) {
      res.status(400).json({ error: 'Provide a valid public domain name (e.g. example.com).' });
      return;
    }

    try {
      const discovery = await discoverVerifiedSubdomains(domain);
      res.json(discovery);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : `Subdomain discovery failed for ${domain}.`,
      });
    }
  });

  app.post('/api/tools/ssl', async (req: Request, res: Response) => {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const domain = rawDomain
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .split(':')[0]
      .replace(/\.+$/, '')
      .toLowerCase();

    if (!isValidPublicDomain(domain)) {
      res.status(400).json({ error: 'Provide a valid public domain name (e.g. example.com).' });
      return;
    }

    const resolved = await resolveAndValidateDualStack(domain);
    if (!resolved.ok) {
      res.status(resolved.status).json({
        error: resolved.error,
        ...(resolved.securityNotice ? { securityNotice: resolved.securityNotice } : {}),
      });
      return;
    }

    try {
      const tlsReport = await performDirectTlsHandshake(domain, resolved.primaryIp);
      res.json({
        sourceModule: 'ssl-check',
        timestampUtc: new Date().toISOString(),
        verificationStatus: 'VERIFIED',
        ...tlsReport,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : `Direct TLS handshake to ${domain}:443 failed.`;
      const httpOnlyOutcome = await classifyHttpOnlySslOutcome({
        domain,
        resolvedIp: resolved.primaryIp,
        ipFamily: resolved.ipFamily,
        errorMessage: errMsg,
      });
      if (httpOnlyOutcome.notApplicable) {
        res.json(httpOnlyOutcome);
        return;
      }
      res.status(502).json({
        sourceModule: 'ssl-check',
        timestampUtc: new Date().toISOString(),
        verificationStatus: 'NOT VERIFIED',
        error: errMsg,
      });
    }
  });

  app.post('/api/tools/curl', async (req: Request, res: Response) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Target URL is required.' });
      return;
    }

    try {
      const traced = await fetchWithManualSsrfRedirects(rawUrl, {
        method: 'GET',
        timeoutMs: 8000,
        maxHops: 5,
        headers: { 'User-Agent': 'SuJuTerm-CurlAudit/1.2' },
      });

      const upstream = traced.response;
      const headers: Record<string, string> = {};
      upstream.headers.forEach((val, key) => {
        headers[key.toLowerCase()] = val;
      });

      const edgeHostname = (() => {
        try {
          return new URL(traced.finalUrl).hostname;
        } catch {
          return undefined;
        }
      })();
      const edgeAttribution = classifyEdgeVsOrigin(headers, edgeHostname);
      const accessControlNote =
        upstream.status === 403 || upstream.status === 401
          ? `[ACCESS DENIED / PROTECTED - HTTP ${upstream.status}] (Informational) — Resource access blocked by origin or WAF/edge policy.`
          : undefined;

      const corsResult = assessCorsHeaders(headers);

      res.json({
        initialUrl: traced.initialUrl,
        url: traced.finalUrl,
        status: upstream.status,
        statusText: upstream.statusText,
        latencyMs: traced.latencyMs,
        redirectCount: Math.max(0, traced.redirectChain.length - 1),
        redirectChain: traced.redirectChain,
        contentType: headers['content-type'] || 'unknown',
        server: headers['server'] || 'hidden/unknown',
        edgeAttribution,
        ...(accessControlNote ? { accessControlNote } : {}),
        cors: corsResult,
        headers,
      });
    } catch (err) {
      const e = err as Error & {
        httpStatus?: number;
        securityNotice?: string;
        redirectChain?: unknown[];
      };
      const status = typeof e.httpStatus === 'number' ? e.httpStatus : 502;
      res.status(status).json({
        error: e instanceof Error ? e.message : 'HTTP request failed.',
        ...(e.securityNotice ? { securityNotice: e.securityNotice } : {}),
        ...(e.redirectChain ? { redirectChain: e.redirectChain } : {}),
      });
    }
  });

  app.post('/api/tools/headers', async (req: Request, res: Response) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Target URL is required.' });
      return;
    }

    try {
      const traced = await fetchHeadersWithHttpFallback(rawUrl, {
        timeoutMs: 7000,
        maxHops: 4,
        headers: { 'User-Agent': 'SuJuTerm-HeaderAudit/1.2' },
      });

      const upstream = traced.response;
      const firstRedirect = traced.redirectChain[0]?.location || null;
      const headers: Record<string, string> = {};
      upstream.headers.forEach((val, key) => {
        headers[key.toLowerCase()] = val;
      });

      const edgeHostname = (() => {
        try {
          return new URL(traced.finalUrl).hostname;
        } catch {
          return undefined;
        }
      })();
      const edgeAttribution = classifyEdgeVsOrigin(headers, edgeHostname);
      const rawSetCookie = upstream.headers.get('set-cookie');
      const cookieFlags = rawSetCookie
        ? {
            present: true,
            hasHttpOnly: /httponly/i.test(rawSetCookie),
            hasSecure: /;\s*secure\b/i.test(rawSetCookie),
            hasSameSite: /samesite=/i.test(rawSetCookie),
          }
        : undefined;

      const cspValue = headers['content-security-policy'] || '';
      const hasCspFrameAncestors = /\bframe-ancestors\b/i.test(cspValue);
      const hasXfo = Boolean(headers['x-frame-options']);

      const weightedChecks: Array<{
        key: string;
        label: string;
        weight: number;
        present: boolean;
        severityIfMissing: 'INFORMATIONAL / HARDENING';
        recommendation: string;
      }> = [
        {
          key: 'content-security-policy',
          label: 'Content-Security-Policy (CSP)',
          weight: 25,
          present: Boolean(cspValue),
          severityIfMissing: 'INFORMATIONAL / HARDENING',
          recommendation:
            'Hardening Recommendation [INFORMATIONAL / HARDENING]: Define a Content-Security-Policy to restrict script/object sources and reduce XSS blast radius.',
        },
        {
          key: 'strict-transport-security',
          label: 'Strict-Transport-Security (HSTS)',
          weight: 20,
          present: Boolean(headers['strict-transport-security']),
          severityIfMissing: 'INFORMATIONAL / HARDENING',
          recommendation:
            'Hardening Recommendation [INFORMATIONAL / HARDENING]: Enable Strict-Transport-Security (max-age>=31536000; includeSubDomains) to enforce HTTPS.',
        },
        {
          key: 'x-content-type-options',
          label: 'X-Content-Type-Options',
          weight: 15,
          present: Boolean(headers['x-content-type-options']),
          severityIfMissing: 'INFORMATIONAL / HARDENING',
          recommendation:
            'Hardening Recommendation [INFORMATIONAL / HARDENING]: Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.',
        },
        {
          key: 'x-frame-options',
          label:
            !hasXfo && hasCspFrameAncestors
              ? 'X-Frame-Options / frame-ancestors (covered via CSP frame-ancestors)'
              : 'X-Frame-Options / frame-ancestors',
          weight: 15,
          present: hasXfo || hasCspFrameAncestors,
          severityIfMissing: 'INFORMATIONAL / HARDENING',
          recommendation:
            'Hardening Recommendation [INFORMATIONAL / HARDENING]: Add X-Frame-Options (DENY/SAMEORIGIN) or CSP frame-ancestors to protect against clickjacking.',
        },
        {
          key: 'referrer-policy',
          label: 'Referrer-Policy',
          weight: 15,
          present: Boolean(headers['referrer-policy']),
          severityIfMissing: 'INFORMATIONAL / HARDENING',
          recommendation:
            'Hardening Recommendation [INFORMATIONAL / HARDENING]: Set Referrer-Policy (e.g. strict-origin-when-cross-origin) to limit referrer leakage.',
        },
        {
          key: 'permissions-policy',
          label: 'Permissions-Policy',
          weight: 10,
          present: Boolean(headers['permissions-policy']),
          severityIfMissing: 'INFORMATIONAL / HARDENING',
          recommendation:
            'Hardening Recommendation [INFORMATIONAL / HARDENING]: Set Permissions-Policy to disable unneeded browser hardware/feature APIs.',
        },
      ];

      const presentSet = new Set<string>();
      const missingSet = new Set<string>();
      const weights: Record<string, { weight: number; awarded: number; present: boolean }> = {};
      const breakdown: Array<{
        header: string;
        label: string;
        weight: number;
        awarded: number;
        present: boolean;
      }> = [];
      const hardeningRecommendations: Array<{
        header: string;
        severity: 'INFORMATIONAL / HARDENING';
        message: string;
      }> = [];
      let totalScore = 0;

      for (const item of weightedChecks) {
        const awarded = item.present ? item.weight : 0;
        totalScore += awarded;
        weights[item.key] = { weight: item.weight, awarded, present: item.present };
        breakdown.push({
          header: item.key,
          label: item.label,
          weight: item.weight,
          awarded,
          present: item.present,
        });
        if (item.present) {
          presentSet.add(
            item.key === 'x-frame-options' && !hasXfo && hasCspFrameAncestors
              ? 'x-frame-options (covered via CSP frame-ancestors)'
              : item.key,
          );
        } else {
          missingSet.add(item.key);
          hardeningRecommendations.push({
            header: item.key,
            severity: item.severityIfMissing,
            message: item.recommendation,
          });
        }
      }

      res.json({
        sourceModule: 'header-check',
        timestampUtc: new Date().toISOString(),
        verificationStatus: 'VERIFIED',
        url: traced.finalUrl,
        status: upstream.status,
        redirectedTo: firstRedirect,
        ...(traced.fellBackToHttp
          ? {
              fellBackToHttp: true,
              httpFallbackReason: traced.httpFallbackReason,
            }
          : {}),
        edgeAttribution,
        headers,
        cookieFlags,
        present: [...presentSet],
        missing: [...missingSet],
        score: totalScore,
        maxScore: 100,
        weights,
        scoringMethodology: {
          scale: '0–100 Weighted Security Header Hardening Score',
          earnedScore: totalScore,
          maxScore: 100,
          breakdown,
          vulnerabilitySeparationNotice:
            'Header Hardening Score (0–100) measures defense-in-depth HTTP header posture only. Missing headers alone generate [INFORMATIONAL / HARDENING] recommendations and NEVER constitute confirmed exploitable vulnerabilities.',
        },
        framingProtectedViaCsp: !hasXfo && hasCspFrameAncestors,
        hardeningRecommendations,
      });
    } catch (err) {
      const e = err as Error & { httpStatus?: number; securityNotice?: string };
      res.status(typeof e.httpStatus === 'number' ? e.httpStatus : 502).json({
        error: e instanceof Error ? e.message : 'Failed to fetch target HTTP headers.',
        ...(e.securityNotice ? { securityNotice: e.securityNotice } : {}),
      });
    }
  });

  app.post('/api/tools/cve', async (req: Request, res: Response) => {
    const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
    if (!query || query.length > 160) {
      res.status(400).json({ error: 'Provide a software/package name and version.' });
      return;
    }

    const parts = query.split(/\s+/);
    const pkg = parts[0];
    const version = parts[1] && /^[0-9][0-9a-zA-Z._+~-]*$/.test(parts[1]) ? parts[1] : undefined;

    const osvMatches: OsvVulnerabilityRecord[] = [];
    const patchedMatches: OsvVulnerabilityRecord[] = [];
    let osvVerified = false;
    let osvError: string | undefined;

    if (pkg && /^[a-zA-Z0-9._:/@-]{2,80}$/.test(pkg)) {
      try {
        const osvRes = await fetch('https://api.osv.dev/v1/query', {
          method: 'POST',
          signal: AbortSignal.timeout(4500),
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            package: { name: pkg },
            ...(version ? { version } : {}),
          }),
        });
        if (osvRes.ok) {
          osvVerified = true;
          const data = (await osvRes.json()) as {
            vulns?: Array<{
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
            }>;
          };

          const rawVulns = data.vulns || [];
          for (const v of rawVulns) {
            const evaluated = evaluateOsvAdvisory(version, v);
            if (evaluated.isVulnerable) {
              osvMatches.push(evaluated);
            } else {
              patchedMatches.push(evaluated);
            }
          }
        } else {
          osvError = `OSV.dev API returned HTTP ${osvRes.status}${osvRes.statusText ? ` ${osvRes.statusText}` : ''}`;
        }
      } catch (err) {
        osvError = err instanceof Error ? err.message : 'OSV.dev network lookup failed';
      }
    } else {
      osvError = 'Invalid package identifier for OSV.dev lookup';
    }

    const parsedVersion = version ? parseVersionSegments(version) : null;
    const parsedVersionLabel = formatParsedVersionLabel(version);
    const activeCount = osvMatches.length;
    const patchedCount = patchedMatches.length;
    const status = !osvVerified
      ? `OSV.DEV LOOKUP ERROR / UNVERIFIED (${osvError || 'API unavailable'})`
      : activeCount === 0
        ? 'NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)'
        : !version
          ? `${activeCount} ADVISORY(IES) FOUND — VERSION NOT SPECIFIED (UNFILTERED)`
          : `${activeCount} ACTIVE UNPATCHED ADVISORY(IES) DETECTED`;

    res.json({
      query,
      packageName: pkg,
      version: version || 'unspecified',
      parsedVersion,
      parsedVersionLabel,
      activeCount,
      patchedCount,
      osvVerified,
      ...(osvError ? { osvError } : {}),
      status,
      totalAdvisoriesFound: activeCount + patchedCount,
      osvMatches: osvMatches.slice(0, 8),
      patchedMatches: patchedMatches.slice(0, 8),
    });
  });

  const portScanRateMap = new Map<string, number[]>();
  const PORT_SCAN_WINDOW_MS = 60_000;
  const PORT_SCAN_MAX_PER_WINDOW = 8;
  let activePortScanJobs = 0;
  const MAX_CONCURRENT_PORT_SCANS = 6;

  app.post('/api/tools/port-scan', async (req: Request, res: Response) => {
    const clientIp =
      (typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0].trim()
        : '') ||
      req.ip ||
      req.socket.remoteAddress ||
      'unknown';

    const nowMs = Date.now();
    const recentHits = (portScanRateMap.get(clientIp) || []).filter(
      (ts) => nowMs - ts < PORT_SCAN_WINDOW_MS,
    );
    if (recentHits.length >= PORT_SCAN_MAX_PER_WINDOW) {
      res.setHeader('Retry-After', '60');
      res.status(429).json({
        error: `Rate limit exceeded: max ${PORT_SCAN_MAX_PER_WINDOW} port scans per minute per client IP.`,
        securityNotice: SSRF_PROTECTION_NOTICE,
      });
      return;
    }

    if (activePortScanJobs >= MAX_CONCURRENT_PORT_SCANS) {
      res.status(429).json({
        error: 'Port scanner concurrency limit reached. Retry in a few seconds.',
      });
      return;
    }

    const rawHost = typeof req.body?.host === 'string' ? req.body.host.trim() : '';
    if (!rawHost) {
      res.status(400).json({ error: 'Provide a valid public hostname or IP address.' });
      return;
    }

    const preCheck = await resolveAndValidateDualStack(rawHost);
    if (!preCheck.ok) {
      res.status(preCheck.status).json({
        error: preCheck.error,
        ...(preCheck.securityNotice ? { securityNotice: preCheck.securityNotice } : {}),
      });
      return;
    }

    recentHits.push(nowMs);
    portScanRateMap.set(clientIp, recentHits);
    activePortScanJobs += 1;

    const scanMode = req.body?.mode === 'top' ? 'top' : 'full';
    const targetPorts = scanMode === 'top' ? TOP_AUTO_RECON_PORTS : STANDARD_SCAN_PORTS;

    try {
      const scanReport = await executePortScan({ rawHost, ports: targetPorts });
      res.json({
        sourceModule: 'port-scan',
        timestampUtc: new Date().toISOString(),
        verificationStatus: 'VERIFIED',
        mode: scanMode,
        ...scanReport,
      });
    } catch (err) {
      const e = err as Error & { httpStatus?: number; securityNotice?: string };
      res.status(typeof e.httpStatus === 'number' ? e.httpStatus : 502).json({
        sourceModule: 'port-scan',
        timestampUtc: new Date().toISOString(),
        verificationStatus: 'NOT VERIFIED',
        error: e instanceof Error ? e.message : 'Port scan failed.',
        ...(e.securityNotice ? { securityNotice: e.securityNotice } : {}),
      });
    } finally {
      activePortScanJobs = Math.max(0, activePortScanJobs - 1);
    }
  });

  const handleTakeoverCheck = async (req: Request, res: Response) => {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const domain = rawDomain.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();
    if (!domain || domain.length > 253) {
      res.status(400).json({ error: 'Provide a valid domain name.' });
      return;
    }

    try {
      const crtRes = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
        signal: AbortSignal.timeout(6000),
        headers: { 'User-Agent': 'SuJuTerm-TakeoverAuditor/1.0', Accept: 'application/json' },
      });

      const subSet = new Set<string>([domain, `www.${domain}`]);
      if (crtRes.ok) {
        const rows = (await crtRes.json()) as Array<{ name_value?: string }>;
        for (const row of Array.isArray(rows) ? rows : []) {
          const raw = typeof row?.name_value === 'string' ? row.name_value : '';
          for (const entry of raw.split(/\r?\n/)) {
            const host = entry.trim().toLowerCase().replace(/^\*\./, '');
            if (host && (host === domain || host.endsWith(`.${domain}`))) {
              subSet.add(host);
            }
          }
        }
      }

      const subdomains = [...subSet].slice(0, 35);
      const findings: Array<{
        subdomain: string;
        service: string;
        risk: string;
        advisory: string;
        cnameChain: string[];
        vulnerable: boolean;
        provider: string | null;
        evidence: string;
        status: 'NOT_VULNERABLE' | 'POTENTIAL_TAKEOVER';
      }> = [];

      const takeoverSignatures = [
        { provider: 'GitHub Pages', cnameMatch: /github\.io$/i },
        { provider: 'AWS S3', cnameMatch: /s3\.amazonaws\.com|s3-website[.-]/i },
        { provider: 'Heroku', cnameMatch: /herokuapp\.com|herokudns\.com/i },
        { provider: 'Netlify', cnameMatch: /netlify\.app|netlify\.com/i },
        { provider: 'Vercel', cnameMatch: /vercel\.app|vercel\.com/i },
        { provider: 'Azure App Service', cnameMatch: /azurewebsites\.net|cloudapp\.net/i },
        { provider: 'Shopify', cnameMatch: /myshopify\.com/i },
        { provider: 'Fastly', cnameMatch: /fastly\.net|fastly.domains/i },
        { provider: 'Ghost', cnameMatch: /ghost\.io/i },
      ];

      for (const sub of subdomains) {
        try {
          const dohRes = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(sub)}&type=CNAME`, {
            headers: { Accept: 'application/dns-json' },
            signal: AbortSignal.timeout(2000),
          });
          if (dohRes.ok) {
            const dohData = (await dohRes.json()) as { Answer?: Array<{ data?: string }> };
            const answers = dohData.Answer || [];
            const cnameChain: string[] = [];
            for (const ans of answers) {
              const target = (ans.data || '').replace(/\.$/, '');
              if (target) cnameChain.push(target);
              for (const sig of takeoverSignatures) {
                if (sig.cnameMatch.test(target)) {
                  findings.push({
                    subdomain: sub,
                    service: sig.provider,
                    risk: 'HIGH',
                    cnameChain,
                    vulnerable: true,
                    provider: sig.provider,
                    evidence: `CNAME points to "${target}" (${sig.provider})`,
                    status: 'POTENTIAL_TAKEOVER',
                    advisory: `Subdomain CNAME points to "${target}" (${sig.provider}). If unclaimed or expired on the hosting provider, an attacker can claim it to execute subdomain takeover.`,
                  });
                }
              }
            }
          }
        } catch {
          // ignore DNS timeout on single sub
        }
      }

      res.json({
        domain,
        totalSubdomainsChecked: subdomains.length,
        vulnerable: findings.length > 0,
        status: findings.length > 0 ? 'POTENTIAL_TAKEOVER' : 'NOT_VULNERABLE',
        findings,
      });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Subdomain takeover check failed.',
      });
    }
  };

  app.post('/api/tools/takeover-check', handleTakeoverCheck);
  app.post('/api/tools/takeover', handleTakeoverCheck);
  app.post('/api/takeover-check', handleTakeoverCheck);
  app.post('/api/takeover', handleTakeoverCheck);

  app.post('/api/tools/phish-guard', async (req: Request, res: Response) => {
    const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const targetEval = evaluatePhishGuardTarget(rawTarget);

    if (targetEval.inputStatus === 'INVALID_INPUT') {
      res.status(400).json({
        error: targetEval.reason || 'Malformed URL or invalid domain.',
        inputStatus: 'INVALID_INPUT',
        statusLabel: 'INVALID INPUT',
        riskTier: 'N/A (NOT SCANNED)',
        target: rawTarget,
      });
      return;
    }

    const { extractedUrl, extractedDomain, rootDomain, isSubdomain } = targetEval;

    let rdapResult = null;
    if (extractedDomain) {
      try {
        rdapResult = await fetchRdapWithDiagnostics(extractedDomain, { maxAttempts: 2, baseTimeoutMs: 3000 });
      } catch {
        // rdap optional
      }
    }

    const rdapSummary = rdapResult?.ok
      ? formatPhishRdapDisplay(extractedDomain, rdapResult)
      : 'Not available / Non-domain input';

    let reachability = null;
    if (extractedUrl) {
      try {
        const parsedUrl = new URL(extractedUrl);
        const ssrf = await validatePublicUrlForSsrf(parsedUrl);
        if (ssrf.ok) {
          const traced = await fetchWithManualSsrfRedirects(extractedUrl, { timeoutMs: 5000, maxHops: 3 });
          reachability = {
            status: traced.response.status,
            finalUrl: traced.finalUrl,
            redirectCount: Math.max(0, traced.redirectChain.length - 1),
          };
        }
      } catch (err) {
        reachability = {
          status: 0,
          error: err instanceof Error ? err.message : 'Unreachable',
        };
      }
    }

    res.json({
      target: rawTarget,
      inputStatus: targetEval.inputStatus,
      statusLabel: targetEval.statusLabel,
      extractedUrl,
      extractedDomain,
      rootDomain,
      isSubdomain,
      rdap: rdapResult,
      rdapSummary,
      reachability,
      antiHallucinationNotice:
        'Strict telemetry-based verification: Checked live RDAP registration age, HTTP redirect chain, TLS posture, and URL syntax heuristics only. No external threat intel APIs (VirusTotal, URLhaus, Safe Browsing) were queried. HTTP 200 or zero syntax flags alone never proves a site is safe.',
    });
  });

  app.post('/api/tools/dir-recon', async (req: Request, res: Response) => {
    let rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Target URL is required.' });
      return;
    }
    if (!/^https?:\/\//i.test(rawUrl)) {
      rawUrl = `https://${rawUrl}`;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      res.status(400).json({ error: 'Invalid URL format.' });
      return;
    }

    const ssrfCheck = await validatePublicUrlForSsrf(parsed);
    if (!ssrfCheck.ok) {
      res.status(ssrfCheck.status).json({
        error: ssrfCheck.error,
        ...(ssrfCheck.securityNotice ? { securityNotice: ssrfCheck.securityNotice } : {}),
      });
      return;
    }

    const pathsToProbe = [
      { path: '/robots.txt', desc: 'Search engine crawler directives & public paths' },
      { path: '/.well-known/security.txt', desc: 'Vulnerability disclosure policy & security contact' },
      { path: '/sitemap.xml', desc: 'Public sitemap XML index' },
      { path: '/api', desc: 'API root endpoint probe' },
      { path: '/admin', desc: 'Administrative portal path probe' },
      { path: '/.git/HEAD', desc: 'Git HEAD metadata exposure check (content-verified)' },
      { path: '/.env', desc: 'Environment configuration file exposure check (content-verified)' },
    ];

    const origin = `${parsed.protocol}//${parsed.host}`;
    let detectedEdge: ReturnType<typeof classifyEdgeVsOrigin> | null = null;

    // Baseline soft-404 probe against a guaranteed nonexistent route to catch SPA index.html catch-alls
    let baseline404Text: string | undefined;
    try {
      const canaryResp = await fetch(`${origin}/__suju_soft404_canary_${Date.now().toString(36)}__`, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(3000),
        headers: { 'User-Agent': 'SuJuTerm-DirRecon/1.2' },
      });
      if (canaryResp.status === 200) {
        baseline404Text = (await canaryResp.text()).slice(0, 4096);
      }
    } catch {
      // Optional soft-404 baseline probe
    }

    const results = await Promise.all(
      pathsToProbe.map(async (p) => {
        const targetUrl = `${origin}${p.path}`;
        try {
          const resp = await fetch(targetUrl, {
            method: 'GET',
            redirect: 'manual',
            signal: AbortSignal.timeout(4000),
            headers: { 'User-Agent': 'SuJuTerm-DirRecon/1.2' },
          });

          const hdrs: Record<string, string> = {};
          resp.headers.forEach((v, k) => {
            hdrs[k.toLowerCase()] = v;
          });
          if (!detectedEdge) {
            detectedEdge = classifyEdgeVsOrigin(hdrs);
          }

          const locationHeader = resp.headers.get('location') || undefined;
          const bodyText = resp.status === 200 ? (await resp.text()).slice(0, 4096) : '';
          const classified = classifyDirReconResult(p.path, resp.status, bodyText, locationHeader, baseline404Text);

          return {
            path: p.path,
            status: resp.status,
            ok: classified.ok,
            exposed: classified.exposed,
            severity: classified.severity,
            classification: classified.classification,
            description: p.desc,
            ...(classified.preview ? { preview: classified.preview } : {}),
          };
        } catch {
          const classified = classifyDirReconResult(p.path, 0, '');
          return {
            path: p.path,
            status: 0,
            ok: false,
            exposed: false,
            severity: classified.severity,
            classification: classified.classification,
            description: p.desc,
          };
        }
      }),
    );

    const allHttpZero = results.every((r) => r.status === 0);
    const edgeAttribution = allHttpZero
      ? {
          isEdge: false,
          provider: 'Unreachable / None',
          label: '[UNREACHABLE / NO HTTP RESPONSE]',
          signals: [],
          summaryNote: 'Target did not respond within timeout; origin vs. edge attribution cannot be determined.',
        }
      : detectedEdge || classifyEdgeVsOrigin({});

    res.json({
      url: origin,
      edgeAttribution,
      results,
    });
  });

  app.post('/api/tools/js-recon', async (req: Request, res: Response) => {
    let rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Target URL or domain is required.' });
      return;
    }
    if (!/^https?:\/\//i.test(rawUrl)) {
      rawUrl = `https://${rawUrl}`;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      res.status(400).json({ error: 'Invalid URL format.' });
      return;
    }

    const ssrfCheck = await validatePublicUrlForSsrf(parsed);
    if (!ssrfCheck.ok) {
      res.status(ssrfCheck.status).json({
        error: ssrfCheck.error,
        ...(ssrfCheck.securityNotice ? { securityNotice: ssrfCheck.securityNotice } : {}),
      });
      return;
    }

    const origin = `${parsed.protocol}//${parsed.host}`;
    const targetDomain = parsed.hostname.toLowerCase();

    let landingHtml = '';
    try {
      const resp = await fetchWithManualSsrfRedirects(origin, {
        method: 'GET',
        timeoutMs: 6000,
        maxHops: 3,
        headers: { 'User-Agent': 'SuJuTerm-JsRecon/1.0' },
      });
      landingHtml = (await resp.response.text()).slice(0, 1024 * 1024);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Failed to fetch target landing page for JS recon.',
        securityNotice: SSRF_PROTECTION_NOTICE,
      });
      return;
    }

    const scriptSrcs: string[] = [];
    const scriptRegex = /<script[^>]+src=["']([^"' >]+)["']/gi;
    let match: RegExpExecArray | null;
    while ((match = scriptRegex.exec(landingHtml)) !== null && scriptSrcs.length < 8) {
      const src = match[1].trim();
      if (!src || src.startsWith('data:') || src.startsWith('blob:')) continue;
      try {
        const resolvedScriptUrl = new URL(src, origin).toString();
        scriptSrcs.push(resolvedScriptUrl);
      } catch {
        // invalid URL
      }
    }

    const uniqueScriptSrcs = [...new Set(scriptSrcs)];
    let scriptsScanned = 0;
    const combinedJsTextChunks: string[] = [];
    const foundSubdomainsSet = new Set<string>();

    for (const sUrl of uniqueScriptSrcs) {
      let scriptParsed: URL;
      try {
        scriptParsed = new URL(sUrl);
      } catch {
        continue;
      }
      const scriptSsrf = await validatePublicUrlForSsrf(scriptParsed);
      if (!scriptSsrf.ok) continue;

      try {
        const sResp = await fetchWithManualSsrfRedirects(sUrl, {
          method: 'GET',
          timeoutMs: 8000,
          maxHops: 2,
          headers: { 'User-Agent': 'SuJuTerm-JsRecon/1.0' },
        });
        const jsText = (await sResp.response.text()).slice(0, 500 * 1024);
        scriptsScanned += 1;
        combinedJsTextChunks.push(jsText);
      } catch {
        // skip failed bundle
      }
    }

    const fullJsBody = combinedJsTextChunks.join('\n');

    const apiRouteRegex = /\/(api|v[1-9]|graphql|auth|oauth|admin|internal|webhook)[a-zA-Z0-9_\/.-]*/gi;
    const rawPaths = fullJsBody.match(apiRouteRegex) || [];
    const ignoredExtensions = /\.(png|svg|css|woff|woff2|ico|jpg|jpeg|gif|wasm|map|webp|mp4|mp3)$/i;
    const uniqueApiEndpoints = [
      ...new Set(
        rawPaths
          .map((p) => p.replace(/['"`\)]+$/, '').trim())
          .filter((p) => p.length > 1 && !ignoredExtensions.test(p)),
      ),
    ].sort();

    const escapedTargetDomain = targetDomain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const subdomainRegex = new RegExp(`https?://([a-zA-Z0-9_-]+\\.)+${escapedTargetDomain}(?::\\d+)?(?:/[a-zA-Z0-9_./?-]*)?`, 'gi');
    const matchedSubdomainUrls = fullJsBody.match(subdomainRegex) || [];
    for (const u of matchedSubdomainUrls) {
      try {
        const uParsed = new URL(u);
        const host = uParsed.hostname.toLowerCase();
        if (host.endsWith(targetDomain)) {
          foundSubdomainsSet.add(host);
        }
      } catch {
        // ignore
      }
    }

    const genericHostRegex = new RegExp(`\\b([a-zA-Z0-9_-]+\\.)+${escapedTargetDomain}\\b`, 'gi');
    const genericMatches = fullJsBody.match(genericHostRegex) || [];
    for (const h of genericMatches) {
      const cleanHost = h.toLowerCase();
      if (cleanHost.endsWith(targetDomain) && cleanHost !== targetDomain) {
        foundSubdomainsSet.add(cleanHost);
      }
    }

    const uniqueSubdomains = [...foundSubdomainsSet].sort();
    const rawSecretFindings = scanTextForSecrets(fullJsBody);
    const secretFindings = rawSecretFindings.filter((f) => f.type !== 'Generic API Key / Secret Assignment');

    res.json({
      target: origin,
      scriptsScanned,
      apiEndpoints: uniqueApiEndpoints,
      subdomains: uniqueSubdomains,
      secretFindings,
      timestamp: new Date().toISOString(),
    });
  });

  app.post('/api/tools/sqli-audit', async (req: Request, res: Response) => {
    let rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Target URL with query parameters is required (e.g. sqli-audit http://example.com/page.php?id=1).' });
      return;
    }
    if (!/^https?:\/\//i.test(rawUrl)) {
      rawUrl = `https://${rawUrl}`;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      res.status(400).json({ error: 'Invalid URL format.' });
      return;
    }

    const ssrfCheck = await validatePublicUrlForSsrf(parsed);
    if (!ssrfCheck.ok) {
      res.status(ssrfCheck.status).json({
        error: ssrfCheck.error,
        ...(ssrfCheck.securityNotice ? { securityNotice: ssrfCheck.securityNotice } : {}),
      });
      return;
    }

    const paramNames = [...parsed.searchParams.keys()];
    if (paramNames.length === 0) {
      res.status(400).json({ error: 'URL must contain query parameters to audit (e.g. ?id=1&cat=2).' });
      return;
    }

    const dbErrorSignatures = [
      { dbms: 'MySQL', regex: /SQL syntax.*MySQL|mysql_fetch|Warning.*mysql_|mysqli_query|MySqlClient/i },
      { dbms: 'PostgreSQL', regex: /PostgreSQL.*query failed|pg_query|unterminated quoted string|PostgreSQL ERROR/i },
      { dbms: 'Microsoft SQL Server', regex: /Unclosed quotation mark|ODBC SQL Server Driver|Microsoft OLE DB Provider for SQL Server|SqlException/i },
      { dbms: 'Oracle', regex: /ORA-01756|ORA-00933|Oracle error|quoted string not properly terminated/i },
      { dbms: 'SQLite', regex: /SQLite3::SQLException|unrecognized token|sqlite_query|SQLite/i },
    ];

    const findings: Array<{
      parameter: string;
      vulnerable: boolean;
      dbms?: string;
      matchedSignature?: string;
      probeUsed: string;
      status: number;
    }> = [];

    const benignProbes = ["'", '"', "1'", "1)"];

    for (const param of paramNames) {
      const origVal = parsed.searchParams.get(param) || '1';
      let paramVuln = false;
      let matchedDbms: string | undefined;
      let matchedSig: string | undefined;
      let usedProbe = '';
      let lastStatus = 200;

      for (const probe of benignProbes) {
        const testUrl = new URL(parsed.toString());
        testUrl.searchParams.set(param, origVal + probe);

        try {
          const traced = await fetchWithManualSsrfRedirects(testUrl.toString(), {
            method: 'GET',
            timeoutMs: 4000,
            maxHops: 3,
            headers: { 'User-Agent': 'SuJuTerm-SqliAuditor/1.2' },
          });
          lastStatus = traced.response.status;
          const bodyText = await traced.response.text();

          for (const sig of dbErrorSignatures) {
            if (sig.regex.test(bodyText)) {
              paramVuln = true;
              matchedDbms = sig.dbms;
              matchedSig = bodyText.match(sig.regex)?.[0] || 'Database error signature';
              usedProbe = probe;
              break;
            }
          }
          if (paramVuln) break;
        } catch {
          // ignore network timeout or blocked redirect on single probe
        }
      }

      findings.push({
        parameter: param,
        vulnerable: paramVuln,
        dbms: matchedDbms,
        matchedSignature: matchedSig,
        probeUsed: usedProbe || "'",
        status: lastStatus,
      });
    }

    res.json({
      url: parsed.toString(),
      parametersAudited: paramNames.length,
      findings,
    });
  });

  app.post('/api/tools/compile', async (req: Request, res: Response) => {
    const rawLang = typeof req.body?.language === 'string' ? req.body.language.trim().toLowerCase() : '';
    const sourceCode = typeof req.body?.code === 'string' ? req.body.code : '';
    const stdinText = typeof req.body?.stdin === 'string' ? req.body.stdin : '';

    if (!sourceCode || sourceCode.length > 65536) {
      res.status(400).json({ error: 'Source code must be between 1 and 65,536 characters.' });
      return;
    }

    const JUDGE0_LANGS: Record<
      string,
      { id: number; label: string; wandbox?: string; pistonLang?: string; pistonVer?: string }
    > = {
      c: { id: 103, label: 'GCC 14.1.0 (C)', wandbox: 'gcc-head-c', pistonLang: 'c', pistonVer: '10.2.0' },
      cpp: { id: 105, label: 'GCC 14.1.0 (C++)', wandbox: 'gcc-head', pistonLang: 'c++', pistonVer: '10.2.0' },
      java: { id: 91, label: 'OpenJDK 17 (Java)', wandbox: 'openjdk-jdk-22+36', pistonLang: 'java', pistonVer: '15.0.2' },
      go: { id: 107, label: 'Go 1.23.5', wandbox: 'go-1.27.4', pistonLang: 'go', pistonVer: '1.16.2' },
      rust: { id: 108, label: 'Rust 1.85.0', wandbox: 'rust-1.100.0', pistonLang: 'rust', pistonVer: '1.68.2' },
      php: { id: 98, label: 'PHP 8.3.11', wandbox: 'php-8.3.12', pistonLang: 'php', pistonVer: '8.2.3' },
      ruby: { id: 72, label: 'Ruby 2.7.0', wandbox: 'ruby-4.0.2', pistonLang: 'ruby', pistonVer: '3.0.1' },
      bash: { id: 46, label: 'GNU Bash 5.0', wandbox: 'bash', pistonLang: 'bash', pistonVer: '5.2.0' },
      python: { id: 100, label: 'Python 3.12.5', pistonLang: 'python', pistonVer: '3.10.0' },
      javascript: { id: 102, label: 'Node.js 22.08', pistonLang: 'javascript', pistonVer: '18.15.0' },
    };

    const langSpec = JUDGE0_LANGS[rawLang];
    if (!langSpec) {
      res.status(400).json({
        error: `Unsupported language "${rawLang}". Supported: ${Object.keys(JUDGE0_LANGS).join(', ')}`,
      });
      return;
    }

    // For single-file Java runners (Main.java / prog.java), adapt non-Main public class transparently
    let preparedCode = sourceCode;
    if (rawLang === 'java' && !/\bpublic\s+class\s+Main\b/.test(sourceCode)) {
      const pubMatch = sourceCode.match(/\bpublic\s+class\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
      if (pubMatch) {
        const clsName = pubMatch[1];
        preparedCode =
          sourceCode.replace(new RegExp(`\\bpublic\\s+class\\s+${clsName}\\b`), `class ${clsName}`) +
          `\n\npublic class Main { public static void main(String[] args) throws Exception { ${clsName}.main(args); } }\n`;
      } else {
        const anyClassMatch = sourceCode.match(/\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
        if (anyClassMatch && anyClassMatch[1] !== 'Main') {
          preparedCode =
            sourceCode +
            `\n\npublic class Main { public static void main(String[] args) throws Exception { ${anyClassMatch[1]}.main(args); } }\n`;
        }
      }
    }

    const started = performance.now();

    // 1. Optional custom Piston URL if configured via environment variable
    const customPistonUrl = (process.env.PISTON_URL || '').trim();
    if (customPistonUrl && langSpec.pistonLang) {
      try {
        const pRes = await fetch(customPistonUrl, {
          method: 'POST',
          signal: AbortSignal.timeout(12000),
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            language: langSpec.pistonLang,
            version: langSpec.pistonVer || '*',
            files: [{ content: preparedCode }],
            stdin: stdinText,
          }),
        });
        if (pRes.ok) {
          const pj = (await pRes.json()) as {
            compile?: { stdout?: string; stderr?: string; code?: number };
            run?: { stdout?: string; stderr?: string; code?: number };
          };
          const compileErr = pj.compile?.stderr || '';
          const runOut = pj.run?.stdout || '';
          const runErr = pj.run?.stderr || '';
          const exitCode = pj.compile?.code && pj.compile.code !== 0 ? pj.compile.code : pj.run?.code ?? 0;
          res.json({
            ok: exitCode === 0,
            engine: 'Piston Custom',
            compilerLabel: langSpec.label,
            stdout: runOut,
            stderr: runErr,
            compileOutput: compileErr,
            exitCode,
            durationMs: Math.round(performance.now() - started),
          });
          return;
        }
      } catch {
        // fall through to Judge0 CE
      }
    }

    // 2. Primary cloud compiler: Judge0 CE (base64_encoded=true&wait=true)
    try {
      const b64Encode = (s: string) => Buffer.from(s, 'utf8').toString('base64');
      const b64Decode = (s?: string | null) => (s ? Buffer.from(s, 'base64').toString('utf8') : '');

      const jRes = await fetch('https://ce.judge0.com/submissions?base64_encoded=true&wait=true', {
        method: 'POST',
        signal: AbortSignal.timeout(15000),
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          source_code: b64Encode(preparedCode),
          language_id: langSpec.id,
          ...(stdinText ? { stdin: b64Encode(stdinText) } : {}),
        }),
      });

      if (jRes.ok) {
        const jData = (await jRes.json()) as {
          stdout?: string | null;
          stderr?: string | null;
          compile_output?: string | null;
          message?: string | null;
          status?: { id?: number; description?: string };
        };
        const stdout = b64Decode(jData.stdout);
        const stderr = b64Decode(jData.stderr) || b64Decode(jData.message);
        const compileOutput = b64Decode(jData.compile_output);
        const statusId = jData.status?.id ?? 0;
        const ok = statusId === 3;
        res.json({
          ok,
          engine: 'Judge0 Cloud Sandbox',
          compilerLabel: langSpec.label,
          statusText: jData.status?.description || (ok ? 'Accepted' : 'Failed'),
          stdout,
          stderr,
          compileOutput,
          exitCode: ok ? 0 : 1,
          durationMs: Math.round(performance.now() - started),
        });
        return;
      }
    } catch {
      // fall through to Wandbox
    }

    // 3. Secondary fallback: Wandbox API
    if (langSpec.wandbox) {
      try {
        const wRes = await fetch('https://wandbox.org/api/compile.json', {
          method: 'POST',
          signal: AbortSignal.timeout(15000),
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            compiler: langSpec.wandbox,
            code: preparedCode,
            ...(stdinText ? { stdin: stdinText } : {}),
          }),
        });
        if (wRes.ok) {
          const wData = (await wRes.json()) as {
            status?: string;
            program_output?: string;
            program_error?: string;
            compiler_output?: string;
            compiler_error?: string;
          };
          const exitCode = Number(wData.status ?? 1);
          res.json({
            ok: exitCode === 0,
            engine: 'Wandbox Cloud Compiler',
            compilerLabel: langSpec.label,
            stdout: wData.program_output || '',
            stderr: wData.program_error || '',
            compileOutput: [wData.compiler_output, wData.compiler_error].filter(Boolean).join('\n'),
            exitCode: Number.isNaN(exitCode) ? 1 : exitCode,
            durationMs: Math.round(performance.now() - started),
          });
          return;
        }
      } catch {
        // exhausted fallbacks
      }
    }

    res.status(502).json({
      error: `Cloud compiler service temporarily unreachable for ${langSpec.label}. Try again shortly.`,
    });
  });

  app.all('/api/*', (req: Request, res: Response) => {
    res.status(404).json({
      error: `Unknown API endpoint: ${req.method} ${req.originalUrl}`,
    });
  });

  app.use('/api/*', (err: unknown, _req: Request, res: Response, _next: express.NextFunction) => {
    const e = err as Error & { status?: number; httpStatus?: number };
    const status = typeof e?.httpStatus === 'number' ? e.httpStatus : typeof e?.status === 'number' ? e.status : 500;
    res.status(status).json({
      error: e instanceof Error ? e.message : 'Internal API server error.',
    });
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (hasDistDir) {
    app.get('*', (req: Request, res: Response) => {
      const reqPath = req.path || '';
      if (
        reqPath.startsWith('/api/') ||
        reqPath.startsWith('/assets/') ||
        /\.(?:js|mjs|css|svg|png|jpg|jpeg|webp|ico|woff2?|map)$/i.test(reqPath)
      ) {
        res.status(404).end();
        return;
      }
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SuJu Term server listening on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
