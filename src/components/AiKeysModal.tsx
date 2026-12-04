import React, { useState } from 'react';
import { Eye, EyeOff, KeyRound, RotateCcw, Save, ShieldCheck, X } from 'lucide-react';
import { AI_PROVIDERS } from '../config/providers.ts';
import type { AiSettings, ProviderId, RouterMode } from '../types/terminal.ts';

interface AiKeysModalProps {
  settings: AiSettings;
  serverNodes?: Partial<Record<ProviderId, boolean>>;
  onSave: (next: AiSettings) => void;
  onClose: () => void;
}

export const AiKeysModal: React.FC<AiKeysModalProps> = ({
  settings,
  serverNodes = { pollinations: true },
  onSave,
  onClose,
}) => {
  const [draft, setDraft] = useState<AiSettings>(() => ({
    mode: settings.mode,
    keys: { ...settings.keys },
    cloudflareAccountId: settings.cloudflareAccountId || '',
  }));
  const [visibleKeys, setVisibleKeys] = useState<Record<string, boolean>>({});

  const toggleReveal = (id: string) => {
    setVisibleKeys((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const updateKey = (id: ProviderId, value: string) => {
    setDraft((prev) => ({
      ...prev,
      keys: {
        ...prev.keys,
        [id]: value,
      },
    }));
  };

  const handleReset = () => {
    setDraft({
      mode: 'auto',
      keys: {},
      cloudflareAccountId: '',
    });
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedKeys: Partial<Record<ProviderId, string>> = {};
    for (const p of AI_PROVIDERS) {
      const val = (draft.keys[p.id] || '').trim();
      if (val) cleanedKeys[p.id] = val;
    }
    onSave({
      mode: draft.mode,
      keys: cleanedKeys,
      cloudflareAccountId: draft.cloudflareAccountId.trim(),
    });
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/85 p-0 sm:p-4 font-mono"
      role="dialog"
      aria-modal="true"
      aria-label="AI Engine and API Key Manager"
    >
      <form
        onSubmit={handleSave}
        className="w-full sm:max-w-2xl max-h-[92dvh] flex flex-col bg-[#050807] border border-[#26352d] rounded-none overflow-hidden"
      >
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#26352d] bg-[#080d0b]">
          <div className="flex items-center gap-2.5 min-w-0">
            <KeyRound className="w-4 h-4 text-[#88b393] shrink-0" />
            <div className="min-w-0">
              <h2 className="text-sm sm:text-base font-bold text-[#a8c9b0] truncate tracking-wide">
                5-AI FREE MULTI-ENGINE ROUTER &amp; KEYS
              </h2>
              <p className="text-xs text-[#647a6b] truncate">
                LocalStorage persistence · Built-in Pollinations zero-key fallback
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] min-w-[44px] flex items-center justify-center border border-[#26352d] bg-[#050807] text-[#7fa88a] hover:text-[#b7d4be] hover:bg-[#0d1511] transition-colors cursor-pointer"
            aria-label="Close modal"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto terminal-scroll p-4 space-y-4">
          <div className="border border-[#26352d] bg-[#070b09] p-3 space-y-2">
            <label
              htmlFor="router-mode-select"
              className="block text-xs font-semibold text-[#9ebda6] tracking-wide"
            >
              ROUTING STRATEGY
            </label>
            <select
              id="router-mode-select"
              value={draft.mode}
              onChange={(e) => setDraft((prev) => ({ ...prev, mode: e.target.value as RouterMode }))}
              className="w-full min-h-[44px] bg-[#050807] border border-[#26352d] px-3 text-sm text-[#a8c9b0] focus:outline-none focus:border-[#7fa88a] rounded-none"
            >
              <option value="auto">
                Auto-Router (Smart 5-AI Task Routing + Automatic Failover)
              </option>
              {AI_PROVIDERS.map((p) => (
                <option key={p.id} value={p.id}>
                  Prefer {p.name} ({p.model}) — Failover Enabled
                </option>
              ))}
            </select>
            <div className="flex items-center gap-2 text-xs text-[#6c8574]">
              <ShieldCheck className="w-4 h-4 text-[#7fa88a] shrink-0" />
              <span>
                05. Pollinations Zero-Key AI works built-in with zero config. Add free keys below to prioritize Groq Cloud, OpenRouter Free, Cohere, and Cloudflare Workers AI.
              </span>
            </div>
          </div>

          <div className="space-y-2.5">
            {AI_PROVIDERS.map((provider, idx) => {
              const currentVal = draft.keys[provider.id] || '';
              const isRevealed = Boolean(visibleKeys[provider.id]);
              const hasEnvNode = Boolean(serverNodes[provider.id]);
              const isConfigured =
                provider.id === 'cloudflare'
                  ? Boolean(currentVal.trim() && draft.cloudflareAccountId.trim())
                  : Boolean(currentVal.trim()) || Boolean(provider.zeroKeyBuiltIn) || hasEnvNode;

              return (
                <div
                  key={provider.id}
                  className="border border-[#26352d] bg-[#070b09] p-3 space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-xs text-[#647a6b] tabular-nums">
                          {String(idx + 1).padStart(2, '0')}.
                        </span>
                        <span className="text-sm font-semibold text-[#b3d1ba]">
                          {provider.name}
                        </span>
                        <span className="text-xs text-[#7fa88a] truncate">{provider.model}</span>
                      </div>
                      <p className="text-xs text-[#647a6b] mt-0.5">
                        {provider.specialty} · {provider.endpointLabel}
                      </p>
                    </div>
                    <span
                      className={`text-xs font-medium shrink-0 ${
                        isConfigured ? 'text-[#96bf9f]' : 'text-[#5b7062]'
                      }`}
                    >
                      {provider.zeroKeyBuiltIn
                        ? '[BUILT-IN / ZERO-KEY]'
                        : currentVal.trim() && (provider.id !== 'cloudflare' || draft.cloudflareAccountId.trim())
                          ? '[READY]'
                          : hasEnvNode
                            ? '[ENV READY]'
                            : '[UNSET]'}
                    </span>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <input
                      type={isRevealed ? 'text' : 'password'}
                      value={currentVal}
                      onChange={(e) => updateKey(provider.id, e.target.value)}
                      placeholder={provider.keyPlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                      className="flex-1 min-w-0 min-h-[44px] bg-[#050807] border border-[#26352d] px-3 text-sm text-[#99bfa3] placeholder:text-[#44594c] focus:outline-none focus:border-[#7fa88a] rounded-none"
                    />
                    <button
                      type="button"
                      onClick={() => toggleReveal(provider.id)}
                      className="min-h-[44px] min-w-[44px] flex items-center justify-center border border-[#26352d] bg-[#050807] text-[#647a6b] hover:text-[#a8c9b0] transition-colors cursor-pointer"
                      aria-label={isRevealed ? 'Hide API key' : 'Show API key'}
                    >
                      {isRevealed ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>

                  {provider.requiresAccountId && (
                    <input
                      type="text"
                      value={draft.cloudflareAccountId}
                      onChange={(e) =>
                        setDraft((prev) => ({ ...prev, cloudflareAccountId: e.target.value }))
                      }
                      placeholder="Cloudflare Account ID (32-char hex)"
                      autoComplete="off"
                      spellCheck={false}
                      className="w-full min-h-[44px] bg-[#050807] border border-[#26352d] px-3 text-sm text-[#99bfa3] placeholder:text-[#44594c] focus:outline-none focus:border-[#7fa88a] rounded-none"
                    />
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 px-4 py-3 border-t border-[#26352d] bg-[#080d0b]">
          <button
            type="button"
            onClick={handleReset}
            className="min-h-[44px] px-3 inline-flex items-center gap-1.5 border border-[#26352d] text-xs font-medium text-[#7c9484] hover:text-[#a86464] hover:border-[#6e3b3b] transition-colors cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-4 h-4" />
            <span>CLEAR KEYS</span>
          </button>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="min-h-[44px] px-4 border border-[#26352d] text-xs font-medium text-[#88b393] hover:bg-[#0d1511] transition-colors cursor-pointer whitespace-nowrap"
            >
              CANCEL
            </button>
            <button
              type="submit"
              className="min-h-[44px] px-4 inline-flex items-center gap-1.5 border border-[#7fa88a] bg-[#142019] text-[#c2dec9] text-xs font-bold hover:bg-[#1c2d23] transition-colors cursor-pointer whitespace-nowrap"
            >
              <Save className="w-4 h-4" />
              <span>SAVE KEYS</span>
            </button>
          </div>
        </div>
      </form>
    </div>
  );
};
