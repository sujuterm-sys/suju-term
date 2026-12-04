import React, { useEffect, useRef, useState } from 'react';
import { LockOpen, ShieldAlert, Volume2, VolumeX } from 'lucide-react';
import { vintageAudio } from '../utils/vintageAudio.ts';

interface ClassifiedEntryScreenProps {
  onEnterSystem: () => void;
}

interface TrackingTearSlice {
  topPct: number;
  heightPct: number;
  shiftX: number;
  skewX: number;
}

interface GlitchBurstState {
  active: boolean;
  verticalRollY: number;
  globalSkewX: number;
  brightnessDip: number;
  signalPct: number;
  slices: TrackingTearSlice[];
}

const WARNING_MESSAGE =
  'WARNING: You are entering an unrestricted mobile cyber-workstation. No laptop. No trace. Full control.';

const BOOT_SEQUENCE: Array<{ delayMs: number; line: string; accent?: boolean }> = [
  { delayMs: 0, line: '> SEAL BROKEN. INITIATING CLASSIFIED COLD BOOT...' },
  { delayMs: 260, line: '> DECRYPTING BLUEPRINT DOSSIER [ARCHIVE_ID: 1998-SUJU]... OK' },
  { delayMs: 560, line: '> LOADING 5-AI FREE ROUTER & SANDBOX RUNTIME... OK' },
  { delayMs: 880, line: '> MOUNTING ROOT SHELL (root@suju-term:~#)... READY', accent: true },
];

const INITIAL_GLITCH_STATE: GlitchBurstState = {
  active: false,
  verticalRollY: 0,
  globalSkewX: 0,
  brightnessDip: 1,
  signalPct: 14,
  slices: [],
};

export const ClassifiedEntryScreen: React.FC<ClassifiedEntryScreenProps> = ({
  onEnterSystem,
}) => {
  const [typedCount, setTypedCount] = useState<number>(0);
  const [isBooting, setIsBooting] = useState<boolean>(false);
  const [bootLines, setBootLines] = useState<Array<{ line: string; accent?: boolean }>>([]);
  const [glitch, setGlitch] = useState<GlitchBurstState>(INITIAL_GLITCH_STATE);

  // Audio state: starts armed, activates on first user tap/keypress unless muted
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() => vintageAudio.isEnabled());
  const [audioActive, setAudioActive] = useState<boolean>(false);
  const userMutedRef = useRef<boolean>(!vintageAudio.isEnabled());
  const soundEnabledRef = useRef<boolean>(vintageAudio.isEnabled());

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
    vintageAudio.setEnabled(soundEnabled);
  }, [soundEnabled]);

  useEffect(() => {
    return () => {
      vintageAudio.stopAmbient();
    };
  }, []);

  // Auto-start ambient signal on mount and resume on first user interaction anywhere
  useEffect(() => {
    const started = vintageAudio.startAmbient();
    if (started) setAudioActive(true);

    const unlockAudio = () => {
      if (userMutedRef.current || !soundEnabledRef.current) return;
      vintageAudio.resumeContext();
      const res = vintageAudio.startAmbient();
      if (res) {
        setAudioActive(true);
      }
    };

    const events = ['touchstart', 'pointerdown', 'click', 'keydown'] as const;
    for (const ev of events) {
      document.addEventListener(ev, unlockAudio, { passive: true });
    }

    return () => {
      for (const ev of events) {
        document.removeEventListener(ev, unlockAudio);
      }
    };
  }, []);

  // Slow teletype typing with soft mechanical relay clicks
  useEffect(() => {
    if (isBooting) return;
    if (typedCount >= WARNING_MESSAGE.length) return;

    const timer = window.setTimeout(() => {
      setTypedCount((c) => {
        const next = Math.min(WARNING_MESSAGE.length, c + 1);
        const ch = WARNING_MESSAGE[c];
        if (soundEnabledRef.current && ch && ch !== ' ') {
          vintageAudio.playRelayTick();
        }
        return next;
      });
    }, 32);

    return () => window.clearTimeout(timer);
  }, [typedCount, isBooting]);

  // Weak-signal CRT horizontal tracking tears, vertical hold jitter, and synced audio static every 2-4s
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReducedMotion || isBooting) {
      setGlitch(INITIAL_GLITCH_STATE);
      return;
    }

    let scheduleTimer = 0;
    let frameTimers: number[] = [];
    let cancelled = false;

    const clearFrames = () => {
      for (const id of frameTimers) window.clearTimeout(id);
      frameTimers = [];
    };

    const makeSlices = (): TrackingTearSlice[] => {
      const count = 3 + Math.floor(Math.random() * 2);
      return Array.from({ length: count }, () => ({
        topPct: Math.round(6 + Math.random() * 82),
        heightPct: Math.round(3 + Math.random() * 9),
        shiftX: Math.round((Math.random() > 0.5 ? 1 : -1) * (8 + Math.random() * 22)),
        skewX: Math.round((Math.random() - 0.5) * 14),
      }));
    };

    const triggerGlitchBurst = () => {
      if (cancelled) return;

      const burstDuration = 210 + Math.floor(Math.random() * 140);
      if (soundEnabledRef.current) {
        vintageAudio.playSignalStaticBurst(burstDuration);
      }

      // Frame 1: abrupt horizontal tear + vertical hold slip
      setGlitch({
        active: true,
        verticalRollY: (Math.random() > 0.5 ? 1 : -1) * (4 + Math.round(Math.random() * 6)),
        globalSkewX: (Math.random() > 0.5 ? 1 : -1) * 1.4,
        brightnessDip: 0.78,
        signalPct: 6 + Math.floor(Math.random() * 6),
        slices: makeSlices(),
      });

      // Frame 2: re-jitter mid-burst
      const f2 = window.setTimeout(() => {
        if (cancelled) return;
        setGlitch({
          active: true,
          verticalRollY: (Math.random() > 0.5 ? -1 : 1) * 3,
          globalSkewX: (Math.random() > 0.5 ? -1 : 1) * 0.9,
          brightnessDip: 0.88,
          signalPct: 9 + Math.floor(Math.random() * 5),
          slices: makeSlices(),
        });
      }, Math.round(burstDuration * 0.45));

      // Frame 3: snap back to unstable baseline
      const f3 = window.setTimeout(() => {
        if (cancelled) return;
        setGlitch(INITIAL_GLITCH_STATE);
      }, burstDuration);

      frameTimers.push(f2, f3);

      // Schedule next glitch between 2.0s and 4.0s
      const nextDelay = 2000 + Math.floor(Math.random() * 2000);
      scheduleTimer = window.setTimeout(triggerGlitchBurst, nextDelay);
    };

    // Initial glitch shortly after mount so user immediately feels the weak signal
    scheduleTimer = window.setTimeout(triggerGlitchBurst, 1500);

    return () => {
      cancelled = true;
      window.clearTimeout(scheduleTimer);
      clearFrames();
    };
  }, [isBooting]);

  const handleToggleSound = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (soundEnabled) {
      userMutedRef.current = true;
      setSoundEnabled(false);
      setAudioActive(false);
      vintageAudio.setEnabled(false);
    } else {
      userMutedRef.current = false;
      setSoundEnabled(true);
      vintageAudio.setEnabled(true);
      const started = vintageAudio.startAmbient();
      setAudioActive(started);
      if (started) vintageAudio.playRelayTick();
    }
  };

  const handleBreakSeal = () => {
    if (isBooting) return;
    setIsBooting(true);
    setGlitch(INITIAL_GLITCH_STATE);
    setBootLines([]);

    // Synchronously resume Web Audio context within user click gesture
    vintageAudio.resumeContext();

    if (soundEnabledRef.current) {
      vintageAudio.stopAmbient();
      vintageAudio.playBreakSealSequence();
    }

    for (const step of BOOT_SEQUENCE) {
      window.setTimeout(() => {
        setBootLines((prev) => [...prev, { line: step.line, accent: step.accent }]);
        if (soundEnabledRef.current && step.delayMs > 0) {
          vintageAudio.playRelayTick();
        }
      }, step.delayMs);
    }

    // Wait 650ms before unmounting Entry Screen so vault latch & door sound finish cleanly
    window.setTimeout(() => {
      vintageAudio.stopAmbient();
      onEnterSystem();
    }, 650);
  };

  const typedText = WARNING_MESSAGE.slice(0, typedCount);

  return (
    <div className="relative h-dvh w-full bg-[#070a08] flex items-center justify-center p-2.5 sm:p-6 overflow-hidden select-none animate-crt-flicker">
      {/* Rough layered paper shadow beneath torn silhouette */}
      <div
        className="relative w-full max-w-2xl h-full max-h-[760px] flex drop-shadow-[0_26px_48px_rgba(0,0,0,0.96)] transition-transform duration-75"
        style={{
          transform: glitch.active
            ? `translate3d(0, ${glitch.verticalRollY}px, 0) skewX(${glitch.globalSkewX}deg)`
            : 'translate3d(0, 0, 0)',
          filter: glitch.active ? `brightness(${glitch.brightnessDip})` : undefined,
        }}
      >
        {/* Backing burnt/rough paper fiber offset layer */}
        <div
          aria-hidden="true"
          className="absolute inset-0 translate-x-[2px] translate-y-[3px] torn-dossier-sheet bg-[#0a0f0c] opacity-95"
        />

        {/* Torn 1990s dusty dark parchment / phosphor dossier paper */}
        <div
          className="relative w-full h-full torn-dossier-sheet blueprint-paper flex flex-col justify-between p-5 sm:p-9 overflow-hidden border border-[#26362c]/80"
          style={
            glitch.active
              ? {
                  textShadow:
                    '-2px 0 rgba(110, 50, 50, 0.78), 2px 0 rgba(143, 181, 156, 0.72)',
                }
              : undefined
          }
        >
          {/* Paper fold creases */}
          <div aria-hidden="true" className="pointer-events-none absolute inset-0 blueprint-creases" />

          {/* Moving continuous analog CRT static snow / grain */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute -inset-6 vintage-grain animate-crt-snow opacity-60"
          />

          {/* Slow rolling dark CRT refresh / hum bar */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 top-0 h-24 animate-crt-refresh-bar bg-gradient-to-b from-transparent via-black/40 to-transparent z-20"
          />

          {/* Horizontal tracking tear bands during weak-signal glitch bursts */}
          {glitch.active &&
            glitch.slices.map((slice, idx) => (
              <div
                key={idx}
                aria-hidden="true"
                className="pointer-events-none absolute inset-x-0 z-30 border-y border-[#8fb59c]/25 bg-[#121915]/55 backdrop-brightness-125"
                style={{
                  top: `${slice.topPct}%`,
                  height: `${slice.heightPct}%`,
                  transform: `translateX(${slice.shiftX}px) skewX(${slice.skewX}deg)`,
                }}
              />
            ))}

          {/* Rough fiber edge charring + erratic flickering vignette */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 animate-vignette-flicker shadow-[inset_0_0_84px_rgba(4,7,5,0.96),inset_0_0_26px_rgba(24,30,24,0.45)] z-20"
          />

          {/* Vintage CRT scanlines */}
          <div aria-hidden="true" className="pointer-events-none absolute inset-0 crt-scanlines opacity-65 z-20" />

          {/* Faint faded blueprint drafting crosshairs */}
          <svg
            aria-hidden="true"
            className="pointer-events-none absolute top-4 left-4 w-5 h-5 text-[#8fb59c]/20"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.2"
          >
            <path d="M12 2v20M2 12h20" />
            <circle cx="12" cy="12" r="5" />
          </svg>
          <svg
            aria-hidden="true"
            className="pointer-events-none absolute bottom-4 right-4 w-5 h-5 text-[#8fb59c]/20"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.2"
          >
            <path d="M12 2v20M2 12h20" />
            <circle cx="12" cy="12" r="5" />
          </svg>

          {/* Top Vintage Classified Stamps, Weak-Signal Indicator & Sound Toggle */}
          <div className="relative z-10 space-y-2 pt-1">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <div className="-rotate-3 border-2 border-[#6e3232] px-2.5 py-1 text-[10px] sm:text-xs font-bold tracking-[0.16em] text-[#8f4848] bg-[#140b0b]/55">
                  [TOP SECRET // EYES ONLY]
                </div>
                <div className="rotate-1 border border-[#26362c] px-2 py-1 text-[10px] sm:text-xs tracking-[0.14em] text-[#8fb59c] bg-[#0b100d]/80 tabular-nums">
                  ARCHIVE_ID: 1998-SUJU
                </div>
              </div>

              <button
                type="button"
                onClick={handleToggleSound}
                className="min-h-[38px] px-2.5 inline-flex items-center gap-1.5 border border-[#26362c] bg-[#0c120e]/90 hover:bg-[#121c16] hover:border-[#8fb59c]/50 text-[10px] sm:text-xs tracking-[0.12em] text-[#8fb59c] transition-colors cursor-pointer whitespace-nowrap shrink-0"
                title="Toggle 1990s synthesized mainframe audio"
              >
                {soundEnabled ? (
                  <Volume2 className="w-3.5 h-3.5 text-[#b8d8c3] shrink-0" />
                ) : (
                  <VolumeX className="w-3.5 h-3.5 text-[#5f7d69] shrink-0" />
                )}
                <span>
                  [SOUND: {soundEnabled ? (audioActive ? 'ON' : 'ON · TAP') : 'OFF'}]
                </span>
              </button>
            </div>

            {/* Flickering Weak-Signal Carrier Status */}
            <div
              className={`inline-flex items-center gap-2 text-[10px] sm:text-[11px] tracking-[0.14em] tabular-nums transition-opacity duration-75 ${
                glitch.active ? 'text-[#8f4848] opacity-80' : 'text-[#8fb59c] opacity-95'
              }`}
            >
              <span>[SIGNAL: {String(glitch.signalPct).padStart(2, '0')}% // UNSTABLE CARRIER]</span>
            </div>
          </div>

          {/* Center Minimalist Eerie Dossier Body */}
          <div className="relative z-10 my-auto py-5 space-y-6">
            {/* Glitching Emblem / Header */}
            <div className="space-y-2.5">
              <div className="flex items-center gap-2 text-[11px] tracking-[0.22em] text-[#73967f]">
                <span className="inline-block w-8 h-px bg-[#26362c]" />
                <span>BLUEPRINT SEC-09 // 1998</span>
              </div>
              <h1 className="text-xl sm:text-3xl font-bold tracking-[0.1em] text-[#b8d8c3] animate-dossier-glitch leading-tight">
                SUJU TERM // CLASSIFIED SYSTEM
              </h1>
              {/* Subtle redacted ink marks */}
              <div className="flex items-center gap-2 pt-0.5" aria-hidden="true">
                <span className="h-2.5 w-20 bg-[#080c0a] border border-[#26362c]" />
                <span className="text-[10px] tracking-[0.2em] text-[#6e8f79]">
                  CLEARANCE: OMEGA
                </span>
                <span className="h-2.5 w-14 bg-[#080c0a] border border-[#26362c]" />
              </div>
            </div>

            {!isBooting ? (
              <>
                {/* Slow Teletype Warning */}
                <div className="min-h-[96px] sm:min-h-[84px] border-y border-[#26362c] bg-[#0b110d]/80 px-3.5 py-3.5">
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert className="w-4 h-4 text-[#854242] shrink-0 mt-1" />
                    <p
                      aria-label={WARNING_MESSAGE}
                      className="text-xs sm:text-sm leading-relaxed text-[#8fb59c] tracking-wide"
                    >
                      <span>{typedText}</span>
                      <span
                        aria-hidden="true"
                        className="inline-block w-2 h-4 ml-1 bg-[#b8d8c3] align-middle animate-cursor"
                      />
                    </p>
                  </div>
                </div>

                {/* Dramatic Tactile Military / Torn-Tab Entry Switch */}
                <div className="pt-2">
                  <button
                    type="button"
                    onClick={handleBreakSeal}
                    className="group relative w-full min-h-[56px] px-5 py-3.5 flex items-center justify-center gap-3 border-2 border-[#26362c] hover:border-[#8fb59c]/60 bg-[#0e1410] hover:bg-[#141d17] active:translate-y-[1px] text-[#b8d8c3] font-bold text-xs sm:text-sm tracking-[0.15em] transition-all cursor-pointer shadow-[inset_0_1px_0_rgba(143,181,156,0.12),0_8px_20px_rgba(0,0,0,0.65)]"
                  >
                    <span aria-hidden="true" className="absolute top-1.5 left-1.5 w-1.5 h-1.5 rounded-full bg-[#364d3e]" />
                    <span aria-hidden="true" className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-[#364d3e]" />
                    <span aria-hidden="true" className="absolute bottom-1.5 left-1.5 w-1.5 h-1.5 rounded-full bg-[#364d3e]" />
                    <span aria-hidden="true" className="absolute bottom-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-[#364d3e]" />

                    <LockOpen className="w-4 h-4 text-[#8fb59c] group-hover:text-[#b8d8c3] group-hover:scale-110 transition-all shrink-0" />
                    <span>BREAK SEAL &amp; INITIALIZE TERMINAL</span>
                  </button>
                </div>
              </>
            ) : (
              /* 1.2s Dramatic 1990s BIOS / Mainframe Cold Boot Sequence */
              <div
                aria-live="polite"
                className="min-h-[168px] border border-[#26362c] bg-[#080c09]/95 p-4 space-y-2 text-xs sm:text-[13px]"
              >
                <div className="text-[#b8d8c3] font-bold tracking-[0.15em] pb-1 border-b border-[#26362c]">
                  BIOS // SUJU MAINFRAME BOOTLOADER
                </div>
                {bootLines.map((item, idx) => (
                  <div
                    key={idx}
                    className={
                      item.accent
                        ? 'text-[#b8d8c3] font-bold tracking-wide'
                        : 'text-[#8fb59c] tracking-wide'
                    }
                  >
                    {item.line}
                  </div>
                ))}
                <span className="inline-block w-2 h-4 bg-[#b8d8c3] animate-cursor" />
              </div>
            )}
          </div>

          {/* Bottom Vintage Security Monitoring Stamp */}
          <div className="relative z-10 flex items-center justify-between gap-2 pb-1 text-[10px] sm:text-xs tracking-[0.14em]">
            <span className="border border-[#6e3232]/85 px-2 py-0.5 text-[#8c4646] bg-[#140b0b]/55">
              UNAUTHORIZED ACCESS MONITORED
            </span>
            <span className="text-[#5f7d69] tabular-nums hidden sm:inline">
              REV 04 // NODE-00
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
