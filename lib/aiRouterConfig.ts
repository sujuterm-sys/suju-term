export type RouterProviderId =
  | 'groq'
  | 'openrouter'
  | 'cohere'
  | 'cloudflare'
  | 'pollinations';

export type RoutingProfile = 'fast' | 'code' | 'reasoning';

export const PROFILE_ORDER: Record<RoutingProfile, RouterProviderId[]> = {
  fast: [
    'groq',
    'cloudflare',
    'openrouter',
    'cohere',
    'pollinations',
  ],
  code: [
    'groq',
    'openrouter',
    'cohere',
    'cloudflare',
    'pollinations',
  ],
  reasoning: [
    'groq',
    'openrouter',
    'cohere',
    'cloudflare',
    'pollinations',
  ],
};

export interface OpenAiEndpointConfig {
  url: string;
  model: string;
  extraHeaders?: Record<string, string>;
}

export function getOpenAiEndpointConfig(
  provider: RouterProviderId,
  _profile: RoutingProfile,
  cloudflareAccountId?: string,
  appUrl?: string,
): OpenAiEndpointConfig {
  switch (provider) {
    case 'groq':
      return {
        url: 'https://api.groq.com/openai/v1/chat/completions',
        model: 'openai/gpt-oss-120b',
      };
    case 'openrouter':
      return {
        url: 'https://openrouter.ai/api/v1/chat/completions',
        model: 'openrouter/free',
        extraHeaders: {
          'HTTP-Referer': appUrl || 'https://sujuterm.local',
          'X-Title': 'SuJu Term',
        },
      };
    case 'cohere':
      return {
        url: 'https://api.cohere.ai/compatibility/v1/chat/completions',
        model: 'command-a-03-2025',
      };
    case 'cloudflare': {
      const accountId = (cloudflareAccountId || '').trim();
      if (!/^[a-zA-Z0-9_-]{8,64}$/.test(accountId)) {
        throw new Error('Cloudflare Account ID missing or invalid');
      }
      return {
        url: `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai/v1/chat/completions`,
        model: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
      };
    }
    case 'pollinations':
      return {
        url: 'https://text.pollinations.ai/openai',
        model: 'openai',
      };
  }
}

export function formatFetchFailureDetail(
  provider: string,
  url: string,
  err: unknown,
): string {
  const e = err as Error & {
    cause?: { code?: string; message?: string; errno?: number };
    name?: string;
  };
  if (e?.name === 'TimeoutError' || e?.name === 'AbortError') {
    return `${provider} request timed out (${url})`;
  }
  const causeCode = e?.cause?.code;
  const causeMessage = e?.cause?.message;
  if (causeCode || causeMessage) {
    return `${provider} network failure (${url}): ${[causeCode, causeMessage].filter(Boolean).join(' - ')}`;
  }
  const baseMsg = e instanceof Error ? e.message : String(err);
  return `${provider} network failure (${url}): ${baseMsg}`;
}

export function formatHttpErrorDetail(
  provider: string,
  status: number,
  statusText: string,
  detail: string,
): string {
  const label = statusText ? `HTTP ${status} ${statusText}` : `HTTP ${status}`;
  return `${provider} (${label}): ${detail.slice(0, 200)}`;
}

export type AiTaskKind = 'qa' | 'audit' | 'code' | 'synthesis';

export const KEYED_PROVIDERS: readonly RouterProviderId[] = [
  'groq',
  'openrouter',
  'cohere',
  'cloudflare',
];

export const AI_CACHE_TTL_MS = 30 * 60 * 1000;
export const AI_CACHE_MAX_ENTRIES = 200;
export const AI_VERIFY_COOLDOWN_MS = 10_000;
export const STANDARD_MAX_TOKENS = 2048;
export const SYNTHESIS_MAX_TOKENS = 2500;
export const CACHED_BADGE_LABEL = '[CACHED · 0 QUOTA USED]';

export function getMaxTokensCap(taskKind?: AiTaskKind): number {
  return taskKind === 'synthesis' ? SYNTHESIS_MAX_TOKENS : STANDARD_MAX_TOKENS;
}

export function classifyTaskKind(commandOrContext: string, prompt = ''): AiTaskKind {
  const cmd = commandOrContext.trim().toLowerCase();
  if (cmd === 'auto-recon' || cmd === 'ai-verify') return 'synthesis';
  if (cmd === 'code-vuln' || cmd === 'ai-fix' || cmd === 'ai-code' || cmd === 'ai-gen' || cmd === 'ai-build') {
    return 'code';
  }
  if (
    cmd === 'ai-recon' ||
    cmd === 'phish-guard' ||
    cmd === 'pass-audit' ||
    cmd === 'headers' ||
    cmd === 'header-check' ||
    cmd === 'payload-lab' ||
    cmd === 'log-hunter' ||
    cmd === 'hash-id' ||
    cmd === 'cve-lookup' ||
    cmd === 'bounty-report'
  ) {
    return 'audit';
  }
  const trimmed = prompt.trim();
  if (
    trimmed.length > 600 ||
    /```/.test(trimmed) ||
    /\b(?:audit|vulnerability|recon|exploit|cve-\d+|patch this code|review this code)\b/i.test(trimmed)
  ) {
    return 'audit';
  }
  return 'qa';
}

export function selectAutoProviderOrder(params: {
  profile: RoutingProfile;
  taskKind?: AiTaskKind;
  roundRobinCursor: number;
  configuredKeyedProviders?: RouterProviderId[];
}): { order: RouterProviderId[]; nextCursor: number; rotatedKeyed: RouterProviderId[] } {
  const baseKeyed = PROFILE_ORDER[params.profile].filter((id) => id !== 'pollinations');
  const configuredSet = params.configuredKeyedProviders
    ? new Set(params.configuredKeyedProviders.filter((id) => id !== 'pollinations'))
    : null;
  const availableKeyed = configuredSet ? baseKeyed.filter((id) => configuredSet.has(id)) : baseKeyed;

  let rotatedKeyed: RouterProviderId[] = [];
  if (availableKeyed.length > 0) {
    const offset =
      ((params.roundRobinCursor % availableKeyed.length) + availableKeyed.length) %
      availableKeyed.length;
    rotatedKeyed = [...availableKeyed.slice(offset), ...availableKeyed.slice(0, offset)];
  }

  if (params.taskKind === 'qa') {
    return {
      order: ['pollinations', ...rotatedKeyed],
      nextCursor: params.roundRobinCursor,
      rotatedKeyed,
    };
  }

  return {
    order: [...rotatedKeyed, 'pollinations'],
    nextCursor: availableKeyed.length > 0 ? params.roundRobinCursor + 1 : params.roundRobinCursor,
    rotatedKeyed,
  };
}

export function normalizePromptForCacheKey(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/\s+/g, ' ').trim();
}

export function extractCommandFlags(raw: string): {
  cleaned: string;
  noCache: boolean;
  noAi: boolean;
} {
  let noCache = false;
  let noAi = false;
  const cleaned = raw
    .replace(/(?:^|\s)(--fresh|--no-cache)(?=\s|$)/gi, () => {
      noCache = true;
      return ' ';
    })
    .replace(/(?:^|\s)(--no-ai)(?=\s|$)/gi, () => {
      noAi = true;
      return ' ';
    })
    .replace(/\s+/g, ' ')
    .trim();
  return { cleaned, noCache, noAi };
}

export function extractNoCacheFlag(raw: string): { cleaned: string; noCache: boolean } {
  const { cleaned, noCache } = extractCommandFlags(raw);
  return { cleaned, noCache };
}

export class TtlLruCache<T> {
  private readonly store = new Map<string, { value: T; expiresAt: number }>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;

  constructor(ttlMs = AI_CACHE_TTL_MS, maxEntries = AI_CACHE_MAX_ENTRIES) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
  }

  get(key: string, now = Date.now()): T | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (now >= entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value;
  }

  set(key: string, value: T, now = Date.now()): void {
    if (this.store.has(key)) {
      this.store.delete(key);
    }
    this.store.set(key, { value, expiresAt: now + this.ttlMs });
    while (this.store.size > this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey === undefined) break;
      this.store.delete(oldestKey);
    }
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}

export function checkAiVerifyCooldown(
  lastRunMs: number,
  nowMs: number,
  cooldownMs = AI_VERIFY_COOLDOWN_MS,
): { allowed: boolean; remainingSec: number } {
  if (!lastRunMs || nowMs < lastRunMs) {
    return { allowed: true, remainingSec: 0 };
  }
  const elapsed = nowMs - lastRunMs;
  if (elapsed >= cooldownMs) {
    return { allowed: true, remainingSec: 0 };
  }
  return {
    allowed: false,
    remainingSec: Math.max(1, Math.ceil((cooldownMs - elapsed) / 1000)),
  };
}

export const ETHICAL_SYSTEM_DIRECTIVE = `Cyber-Mentor in "SuJu Term" (authorized ethical hacking, OSINT & coding workstation).
IDENTITY: NEVER claim to be built by OpenAI, ChatGPT, Anthropic, Google, or Meta.
- EN origin: "I am Cyber-Mentor in **SuJu Term** — open-source cybersecurity, OSINT & multi-language coding workstation developed by **Sumit Kumar** under **SuJu Company** (https://github.com)."
- HI/Hinglish origin: "मैं Cyber-Mentor हूँ (**SuJu Term** AI असिस्टेंट), जिसे **SuJu Company** के अंतर्गत **Sumit Kumar** ने विकसित किया है (https://github.com)।"
RULES: Authorized defense/education only. Refuse malware/reverse shells/real exploits; pivot to defense. Payload labs: syntax anatomy & benign markers only. Crisp mobile Markdown with [CRITICAL]/[HIGH]/[MEDIUM]/[LOW]/[INFO].`;

export type ConsensusPolarity = 'VULNERABLE' | 'INFO/SAFE_OR_FP' | 'MIXED';

export function formatConsensusNodeSignalLabel(
  risk: string,
  polarity: ConsensusPolarity,
): string {
  const cleanRisk = (risk || 'UNSPECIFIED').toUpperCase();
  if (polarity === 'INFO/SAFE_OR_FP') {
    if (cleanRisk === 'INFO' || cleanRisk === 'UNSPECIFIED') {
      return 'INFO/SAFE_OR_FP';
    }
    return `${cleanRisk}/SAFE_OR_FP`;
  }
  if (cleanRisk === 'UNSPECIFIED') {
    return polarity;
  }
  return `${cleanRisk}/${polarity}`;
}

export function classifyConsensusOutcome(txt: string): {
  risk: string;
  polarity: ConsensusPolarity;
} {
  const bracketed = txt.match(/\[(CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)\]/i);
  const inline = txt.match(/\b(CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)\b/i);
  const rawRisk = bracketed?.[1] || inline?.[1];
  const risk = rawRisk ? rawRisk.toUpperCase().replace('INFORMATIONAL', 'INFO') : 'UNSPECIFIED';

  const isExplicitInfo = /\[(INFO|INFORMATIONAL)\]/i.test(txt) || risk === 'INFO';
  const hasSafeOrNoVuln =
    /\b(?:no\s+(?:identified|confirmed|known|detected|actual|active|specific)?\s*vulnerabilit(?:y|ies)|not\s+vulnerable|non-vulnerable|false\s+positive|no\s+confirmed\s+risk|not\s+exploitable|informational\s+only|benign\s+(?:query|input))\b/i.test(
      txt,
    );

  const strippedNegations = txt
    .replace(
      /\b(?:no|not|without|zero|never)\s+(?:identified|confirmed|known|detected|actual|active|specific)?\s*(?:vulnerabilit(?:y|ies)|vulnerable|exploitable|confirmed\s+risk|true\s+positive)/gi,
      ' ',
    )
    .replace(/\bfalse\s+positive\b/gi, ' ');

  const hasConfirmedTp =
    /\b(?:true\s+positive|confirmed\s+risk|confirmed\s+vulnerability|is\s+vulnerable|are\s+vulnerable|actively\s+exploitable|exploitable\s+flaw)\b/i.test(
      strippedNegations,
    );
  const hasLooseVuln = /\bvulnerable\b/i.test(strippedNegations);

  let polarity: ConsensusPolarity;
  if ((isExplicitInfo || hasSafeOrNoVuln) && !hasConfirmedTp) {
    polarity = 'INFO/SAFE_OR_FP';
  } else if (hasSafeOrNoVuln && hasConfirmedTp) {
    polarity = 'MIXED';
  } else if (hasConfirmedTp || (hasLooseVuln && !isExplicitInfo && !hasSafeOrNoVuln)) {
    polarity = 'VULNERABLE';
  } else {
    polarity = 'MIXED';
  }

  return { risk, polarity };
}
