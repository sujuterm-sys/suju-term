import type { ProviderDefinition, ProviderId, RoutingProfile } from '../types/terminal.ts';

export const AI_PROVIDERS: ProviderDefinition[] = [
  {
    id: 'groq',
    name: 'Groq Cloud',
    shortName: 'Groq',
    model: 'openai/gpt-oss-120b',
    specialty: 'Primary Default Engine · Ultra-Fast Inference',
    endpointLabel: 'api.groq.com/openai/v1',
    keyPlaceholder: 'gsk_...',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter Free',
    shortName: 'OpenRouter',
    model: 'openrouter/free',
    specialty: 'Automatic Multi-Model Backup',
    endpointLabel: 'openrouter.ai/api/v1',
    keyPlaceholder: 'sk-or-v1-...',
  },
  {
    id: 'cohere',
    name: 'Cohere',
    shortName: 'Cohere',
    model: 'command-a-03-2025',
    specialty: 'Structured Threat & CVE Reports',
    endpointLabel: 'api.cohere.ai/compatibility/v1',
    keyPlaceholder: 'Cohere API key...',
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare Workers AI',
    shortName: 'CF AI',
    model: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
    specialty: 'Edge Low-Latency Fallback',
    endpointLabel: 'api.cloudflare.com/client/v4',
    keyPlaceholder: 'Cloudflare API Token...',
    requiresAccountId: true,
  },
  {
    id: 'pollinations',
    name: 'Pollinations Zero-Key AI',
    shortName: 'Pollinations',
    model: 'openai',
    specialty: 'Built-In Always-Free Zero-Config Fallback',
    endpointLabel: 'text.pollinations.ai/openai',
    keyPlaceholder: 'No API key required (optional override)',
    zeroKeyBuiltIn: true,
  },
];

export const PROVIDER_BY_ID: Record<ProviderId, ProviderDefinition> = AI_PROVIDERS.reduce(
  (acc, item) => {
    acc[item.id] = item;
    return acc;
  },
  {} as Record<ProviderId, ProviderDefinition>,
);

export const PROFILE_PRIORITY: Record<RoutingProfile, ProviderId[]> = {
  fast: ['groq', 'cloudflare', 'openrouter', 'cohere', 'pollinations'],
  code: ['groq', 'openrouter', 'cohere', 'cloudflare', 'pollinations'],
  reasoning: ['groq', 'openrouter', 'cohere', 'cloudflare', 'pollinations'],
};
