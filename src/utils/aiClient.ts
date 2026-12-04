import { AI_PROVIDERS, PROVIDER_BY_ID } from '../config/providers.ts';
import type { AiSettings, ProviderId, RoutingProfile } from '../types/terminal.ts';
import {
  AI_CACHE_MAX_ENTRIES,
  AI_CACHE_TTL_MS,
  CACHED_BADGE_LABEL,
  TtlLruCache,
  getMaxTokensCap,
  normalizePromptForCacheKey,
  type AiTaskKind,
} from '../../lib/aiRouterConfig.ts';

const AI_SETTINGS_STORAGE_KEY = 'suju_term_ai_keys_v1';

const clientStreamCache = new TtlLruCache<{
  provider: ProviderId;
  model: string;
  text: string;
}>(AI_CACHE_TTL_MS, AI_CACHE_MAX_ENTRIES);

const clientConsensusCache = new TtlLruCache<{
  activeCount: number;
  totalAttempted: number;
  results: Array<{ provider: ProviderId; ok: boolean; text: string }>;
}>(AI_CACHE_TTL_MS, AI_CACHE_MAX_ENTRIES);

async function computeClientSha256(parts: string[]): Promise<string> {
  const payload = parts.map((p) => normalizePromptForCacheKey(p)).join('\n::\n');
  try {
    if (typeof globalThis.crypto?.subtle?.digest === 'function') {
      const encoded = new TextEncoder().encode(payload);
      const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
  } catch {
    // fallback below
  }
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < payload.length; i++) {
    const ch = payload.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193);
    h2 = Math.imul(h2 ^ ch, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16)}_${(h2 >>> 0).toString(16)}_${payload.length}`;
}

export function loadAiSettings(): AiSettings {
  try {
    const raw = localStorage.getItem(AI_SETTINGS_STORAGE_KEY);
    if (!raw) {
      return { mode: 'auto', keys: {}, cloudflareAccountId: '' };
    }
    const parsed = JSON.parse(raw) as Partial<AiSettings>;
    const rawMode = parsed.mode;
    const validMode =
      rawMode === 'auto' || (rawMode && rawMode in PROVIDER_BY_ID) ? rawMode : 'auto';
    const cleanedKeys: Partial<Record<ProviderId, string>> = {};
    if (parsed.keys && typeof parsed.keys === 'object') {
      for (const [k, v] of Object.entries(parsed.keys)) {
        if (k in PROVIDER_BY_ID && typeof v === 'string' && v.trim()) {
          cleanedKeys[k as ProviderId] = v;
        }
      }
    }
    return {
      mode: validMode,
      keys: cleanedKeys,
      cloudflareAccountId: parsed.cloudflareAccountId || '',
    };
  } catch {
    return { mode: 'auto', keys: {}, cloudflareAccountId: '' };
  }
}

export function saveAiSettings(settings: AiSettings): void {
  try {
    localStorage.setItem(AI_SETTINGS_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // ignore storage limits
  }
}

export function countActiveNodes(
  settings: AiSettings,
  serverNodes: Partial<Record<ProviderId, boolean>> = { pollinations: true },
): number {
  let count = 0;
  for (const p of AI_PROVIDERS) {
    const userKey = (settings.keys[p.id] || '').trim();
    if (p.id === 'cloudflare') {
      if (userKey && settings.cloudflareAccountId.trim()) count++;
    } else if (userKey || p.zeroKeyBuiltIn || serverNodes[p.id]) {
      count++;
    }
  }
  return count;
}

export interface StreamAiOptions {
  prompt: string;
  systemPrompt: string;
  profile: RoutingProfile;
  taskKind?: AiTaskKind;
  maxTokens?: number;
  noCache?: boolean;
  settings: AiSettings;
  onNodeSelected?: (provider: ProviderId) => void;
  onFailover?: (from: string, to: string | null, reason: string) => void;
  onDelta: (chunk: string) => void;
  signal?: AbortSignal;
}

export async function streamAiResponse(opts: StreamAiOptions): Promise<{
  provider: ProviderId;
  model: string;
  failoverChain: string[];
  cached?: boolean;
  cacheBadge?: string;
}> {
  const sanitizedKeys: Partial<Record<ProviderId, string>> = {};
  for (const [key, value] of Object.entries(opts.settings.keys)) {
    if (!(key in PROVIDER_BY_ID)) continue;
    const trimmed = typeof value === 'string' ? value.trim() : '';
    if (trimmed) {
      sanitizedKeys[key as ProviderId] = trimmed;
    }
  }

  const taskKind: AiTaskKind = opts.taskKind || 'audit';
  const maxTokens = opts.maxTokens || getMaxTokensCap(taskKind);
  const cacheKey = await computeClientSha256([
    'stream',
    opts.settings.mode,
    taskKind,
    opts.profile,
    String(maxTokens),
    opts.systemPrompt,
    opts.prompt,
  ]);

  if (!opts.noCache) {
    const cached = clientStreamCache.get(cacheKey);
    if (cached) {
      opts.onNodeSelected?.(cached.provider);
      opts.onDelta(cached.text);
      return {
        provider: cached.provider,
        model: cached.model,
        failoverChain: [],
        cached: true,
        cacheBadge: CACHED_BADGE_LABEL,
      };
    }
  }

  const res = await fetch('/api/ai/stream', {
    method: 'POST',
    signal: opts.signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      prompt: opts.prompt,
      systemPrompt: opts.systemPrompt,
      profile: opts.profile,
      taskKind,
      maxTokens,
      noCache: Boolean(opts.noCache),
      preferredProvider: opts.settings.mode,
      keys: sanitizedKeys,
      cloudflareAccountId: opts.settings.cloudflareAccountId,
    }),
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = (await res.json()) as { error?: string };
      if (err.error) message = err.error;
    } catch {
      // ignore
    }
    throw new Error(message);
  }

  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  if (contentType.includes('application/json')) {
    const json = (await res.json()) as {
      provider?: ProviderId;
      model?: string;
      text?: string;
      failoverChain?: string[];
      cached?: boolean;
      cacheBadge?: string;
      error?: string;
    };
    if (json.error) throw new Error(json.error);
    if (json.provider) opts.onNodeSelected?.(json.provider);
    if (json.text) opts.onDelta(json.text);
    const provider = json.provider || 'groq';
    const model = json.model || '';
    if (json.text && json.text.trim()) {
      clientStreamCache.set(cacheKey, { provider, model, text: json.text });
    }
    return {
      provider,
      model,
      failoverChain: json.failoverChain || [],
      cached: Boolean(json.cached),
      cacheBadge: json.cacheBadge,
    };
  }

  if (!res.body) {
    throw new Error('Streaming response body unavailable.');
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  const streamState: {
    finalMeta: {
      provider: ProviderId;
      model: string;
      failoverChain: string[];
      cached?: boolean;
      cacheBadge?: string;
    } | null;
  } = { finalMeta: null };
  let lastProvider: ProviderId | null = null;
  let emittedAnyDelta = false;
  let fullTextAcc = '';
  const seenFailovers: string[] = [];

  const handleFrame = (frame: string) => {
    let eventName = 'message';
    const dataLines: string[] = [];
    for (const line of frame.split(/\r?\n/)) {
      if (line.startsWith('event:')) eventName = line.slice(6).trim();
      else if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
    }
    const dataLine = dataLines.join('\n').trim();
    if (!dataLine) return;

    const data = JSON.parse(dataLine) as Record<string, unknown>;
    if (eventName === 'node' && typeof data.provider === 'string') {
      lastProvider = data.provider as ProviderId;
      opts.onNodeSelected?.(lastProvider);
    } else if (eventName === 'delta' && typeof data.text === 'string') {
      emittedAnyDelta = true;
      fullTextAcc += data.text;
      opts.onDelta(data.text);
    } else if (eventName === 'failover') {
      const from = String(data.from || '');
      const to = data.to ? String(data.to) : null;
      const reason = String(data.reason || 'error');
      seenFailovers.push(`${from} -> ${to || 'none'}`);
      opts.onFailover?.(from, to, reason);
    } else if (eventName === 'error') {
      throw new Error(String(data.error || 'AI streaming failed'));
    } else if (eventName === 'done') {
      streamState.finalMeta = {
        provider: data.provider as ProviderId,
        model: String(data.model || ''),
        failoverChain: Array.isArray(data.failoverChain)
          ? data.failoverChain.map(String)
          : seenFailovers,
        cached: Boolean(data.cacheHit),
        cacheBadge: typeof data.cacheBadge === 'string' ? data.cacheBadge : undefined,
      };
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      buffer += decoder.decode();
      break;
    }
    buffer += decoder.decode(value, { stream: true });

    const frames = buffer.split(/\r?\n\r?\n/);
    buffer = frames.pop() || '';

    for (const frame of frames) {
      if (frame.trim()) handleFrame(frame);
    }
  }

  // Flush any trailing SSE frame left in buffer when stream ends
  if (buffer.trim()) {
    for (const frame of buffer.split(/\r?\n\r?\n/)) {
      if (frame.trim()) handleFrame(frame);
    }
  }

  if (streamState.finalMeta) {
    if (fullTextAcc.trim()) {
      clientStreamCache.set(cacheKey, {
        provider: streamState.finalMeta.provider,
        model: streamState.finalMeta.model,
        text: fullTextAcc,
      });
    }
    return streamState.finalMeta;
  }

  if (emittedAnyDelta && lastProvider) {
    if (fullTextAcc.trim()) {
      clientStreamCache.set(cacheKey, {
        provider: lastProvider,
        model: '',
        text: fullTextAcc,
      });
    }
    return {
      provider: lastProvider,
      model: '',
      failoverChain: seenFailovers,
    };
  }

  throw new Error('AI stream closed before completion.');
}

export async function requestConsensusWithCache(opts: {
  prompt: string;
  systemPrompt: string;
  profile: RoutingProfile;
  keys: Partial<Record<ProviderId, string>>;
  cloudflareAccountId: string;
  noCache?: boolean;
}): Promise<{
  ok: boolean;
  error?: string;
  cached?: boolean;
  cacheBadge?: string;
  activeCount?: number;
  totalAttempted?: number;
  results?: Array<{ provider: ProviderId; ok: boolean; text: string }>;
}> {
  const configuredIds = [
    ...Object.keys(opts.keys).filter((k) => k in PROVIDER_BY_ID),
    'pollinations',
  ]
    .sort()
    .join(',');

  const cacheKey = await computeClientSha256([
    'consensus',
    opts.profile,
    configuredIds,
    opts.systemPrompt,
    opts.prompt,
  ]);

  if (!opts.noCache) {
    const hit = clientConsensusCache.get(cacheKey);
    if (hit) {
      return {
        ok: true,
        cached: true,
        cacheBadge: CACHED_BADGE_LABEL,
        ...hit,
      };
    }
  }

  const resp = await fetch('/api/ai/consensus', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      prompt: opts.prompt,
      systemPrompt: opts.systemPrompt,
      profile: opts.profile,
      keys: opts.keys,
      cloudflareAccountId: opts.cloudflareAccountId,
      noCache: Boolean(opts.noCache),
    }),
  });

  const data = (await resp.json()) as {
    error?: string;
    cached?: boolean;
    cacheBadge?: string;
    activeCount?: number;
    totalAttempted?: number;
    results?: Array<{ provider: ProviderId; ok: boolean; text: string }>;
  };

  if (!resp.ok || !data.results) {
    return {
      ok: false,
      error: data.error || 'Multi-AI consensus request failed.',
    };
  }

  const okCount = data.results.filter((r) => r.ok).length;
  if (okCount > 0) {
    clientConsensusCache.set(cacheKey, {
      activeCount: okCount,
      totalAttempted: data.results.length,
      results: data.results,
    });
  }

  return {
    ok: true,
    cached: Boolean(data.cached),
    cacheBadge: data.cacheBadge,
    activeCount: okCount,
    totalAttempted: data.results.length,
    results: data.results,
  };
}
