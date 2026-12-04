/**
 * Pure Web Audio API 1990s Vintage Mainframe & CRT Sound Synthesizer
 * Zero external audio files required.
 */

class VintageAudioEngine {
  private ctx: AudioContext | null = null;
  private masterGain: GainNode | null = null;
  private humOsc1: OscillatorNode | null = null;
  private humOsc2: OscillatorNode | null = null;
  private crackleSource: AudioBufferSourceNode | null = null;
  private humActive = false;
  private enabled = true;

  public isEnabled(): boolean {
    return this.enabled;
  }

  public setEnabled(val: boolean): void {
    this.enabled = val;
    if (!val) {
      this.stopAmbient();
    }
  }

  public resumeContext(): AudioContext | null {
    if (!this.enabled || typeof window === 'undefined') return null;
    const ctx = this.ensureContext();
    if (ctx && ctx.state === 'suspended') {
      void ctx.resume();
    }
    return ctx;
  }

  private ensureContext(): AudioContext | null {
    if (!this.enabled || typeof window === 'undefined') return null;
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) return null;

    if (!this.ctx) {
      this.ctx = new AudioCtx();
      this.masterGain = this.ctx.createGain();
      this.masterGain.gain.value = 0.7;
      this.masterGain.connect(this.ctx.destination);
    }
    if (this.ctx.state === 'suspended') {
      void this.ctx.resume();
    }
    return this.ctx;
  }

  public startAmbient(): boolean {
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return false;
    if (ctx.state === 'suspended') {
      void ctx.resume();
    }
    if (this.humActive) return true;

    const now = ctx.currentTime;

    const humGain = ctx.createGain();
    humGain.gain.setValueAtTime(0.0001, now);
    humGain.gain.linearRampToValueAtTime(0.12, now + 0.4);

    const osc60 = ctx.createOscillator();
    osc60.type = 'sine';
    osc60.frequency.setValueAtTime(60, now);

    const osc120 = ctx.createOscillator();
    osc120.type = 'triangle';
    osc120.frequency.setValueAtTime(120, now);

    const harmGain = ctx.createGain();
    harmGain.gain.value = 0.3;

    osc60.connect(humGain);
    osc120.connect(harmGain);
    harmGain.connect(humGain);
    humGain.connect(this.masterGain);

    osc60.start(now);
    osc120.start(now);

    const bufferSize = ctx.sampleRate * 2;
    const noiseBuffer = ctx.createBuffer(1, bufferSize, ctx.sampleRate);
    const data = noiseBuffer.getChannelData(0);
    for (let i = 0; i < bufferSize; i++) {
      const r = Math.random();
      data[i] = r > 0.996 ? (Math.random() * 2 - 1) * 0.55 : (Math.random() * 2 - 1) * 0.035;
    }

    const noiseSrc = ctx.createBufferSource();
    noiseSrc.buffer = noiseBuffer;
    noiseSrc.loop = true;

    const bandpass = ctx.createBiquadFilter();
    bandpass.type = 'bandpass';
    bandpass.frequency.setValueAtTime(1900, now);
    bandpass.Q.setValueAtTime(0.9, now);

    const staticGain = ctx.createGain();
    staticGain.gain.setValueAtTime(0.0001, now);
    staticGain.gain.linearRampToValueAtTime(0.08, now + 0.4);

    noiseSrc.connect(bandpass);
    bandpass.connect(staticGain);
    staticGain.connect(this.masterGain);
    noiseSrc.start(now);

    this.humOsc1 = osc60;
    this.humOsc2 = osc120;
    this.crackleSource = noiseSrc;
    this.humActive = true;
    return true;
  }

  public stopAmbient(): void {
    this.humActive = false;
    try {
      this.humOsc1?.stop();
      this.humOsc2?.stop();
      this.crackleSource?.stop();
    } catch {
      // ignore if already stopped
    }
    this.humOsc1 = null;
    this.humOsc2 = null;
    this.crackleSource = null;
  }

  public playRelayTick(): void {
    if (!this.enabled) return;
    const ctx = this.ctx;
    if (!ctx || ctx.state !== 'running' || !this.masterGain) return;

    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    osc.type = 'square';
    osc.frequency.setValueAtTime(920 + Math.random() * 180, now);
    osc.frequency.exponentialRampToValueAtTime(180, now + 0.014);

    const filter = ctx.createBiquadFilter();
    filter.type = 'bandpass';
    filter.frequency.setValueAtTime(1400, now);
    filter.Q.setValueAtTime(1.8, now);

    const gain = ctx.createGain();
    gain.gain.setValueAtTime(0.032, now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.018);

    osc.connect(filter);
    filter.connect(gain);
    gain.connect(this.masterGain);

    osc.start(now);
    osc.stop(now + 0.02);
  }

  public playKeyClick(isEnter = false): void {
    if (!this.enabled) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;

    const now = ctx.currentTime;

    // Tactile 1990s mechanical switch click (short filtered impulse)
    const dur = isEnter ? 0.028 : 0.015;
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(isEnter ? 620 : 1150 + Math.random() * 180, now);
    osc.frequency.exponentialRampToValueAtTime(isEnter ? 140 : 240, now + dur);

    const filter = ctx.createBiquadFilter();
    filter.type = 'bandpass';
    filter.frequency.setValueAtTime(isEnter ? 900 : 1850, now);
    filter.Q.setValueAtTime(1.4, now);

    const gain = ctx.createGain();
    gain.gain.setValueAtTime(isEnter ? 0.055 : 0.028, now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + dur);

    osc.connect(filter);
    filter.connect(gain);
    gain.connect(this.masterGain);

    osc.start(now);
    osc.stop(now + dur + 0.004);
  }

  public playBreakSealSequence(): void {
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;
    if (ctx.state === 'suspended') {
      void ctx.resume();
    }

    const now = ctx.currentTime;

    // Dedicated vault master gain boosted to 0.35 as requested
    const vaultGain = ctx.createGain();
    vaultGain.gain.setValueAtTime(0.35, now);
    vaultGain.connect(this.masterGain);

    // 1. Heavy Metallic Vault Latch / Mechanism Clack (3 rapid succession mechanical clanks)
    for (let i = 0; i < 3; i++) {
      const t = now + i * 0.07;
      const osc = ctx.createOscillator();
      osc.type = 'square';
      osc.frequency.setValueAtTime(340 - i * 50, t);
      osc.frequency.exponentialRampToValueAtTime(70, t + 0.05);

      const filt = ctx.createBiquadFilter();
      filt.type = 'bandpass';
      filt.frequency.setValueAtTime(1400, t);
      filt.Q.setValueAtTime(3.0, t);

      const g = ctx.createGain();
      g.gain.setValueAtTime(0.35, t);
      g.gain.exponentialRampToValueAtTime(0.0001, t + 0.055);

      osc.connect(filt);
      filt.connect(g);
      g.connect(vaultGain);
      osc.start(t);
      osc.stop(t + 0.06);
    }

    // 2. Deep Hydraulic / Steel Door Creak (Low sawtooth sweep through moving lowpass filter)
    const saw = ctx.createOscillator();
    saw.type = 'sawtooth';
    saw.frequency.setValueAtTime(50, now + 0.1);
    saw.frequency.exponentialRampToValueAtTime(120, now + 0.65);

    const sawFilt = ctx.createBiquadFilter();
    sawFilt.type = 'lowpass';
    sawFilt.frequency.setValueAtTime(160, now + 0.1);
    sawFilt.frequency.linearRampToValueAtTime(580, now + 0.65);

    const sawGain = ctx.createGain();
    sawGain.gain.setValueAtTime(0.0001, now + 0.1);
    sawGain.gain.linearRampToValueAtTime(0.35, now + 0.25);
    sawGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.75);

    saw.connect(sawFilt);
    sawFilt.connect(sawGain);
    sawGain.connect(vaultGain);
    saw.start(now + 0.1);
    saw.stop(now + 0.8);

    // 3. Heavy Hydraulic Air Release / Steam
    const steamLen = Math.floor(ctx.sampleRate * 0.5);
    const steamBuf = ctx.createBuffer(1, steamLen, ctx.sampleRate);
    const steamData = steamBuf.getChannelData(0);
    for (let i = 0; i < steamLen; i++) {
      steamData[i] = (Math.random() * 2 - 1) * (1 - i / steamLen);
    }
    const steamSrc = ctx.createBufferSource();
    steamSrc.buffer = steamBuf;

    const steamFilt = ctx.createBiquadFilter();
    steamFilt.type = 'bandpass';
    steamFilt.frequency.setValueAtTime(800, now + 0.15);
    steamFilt.frequency.linearRampToValueAtTime(2600, now + 0.6);
    steamFilt.Q.setValueAtTime(1.2, now + 0.15);

    const steamGain = ctx.createGain();
    steamGain.gain.setValueAtTime(0.0001, now + 0.15);
    steamGain.gain.linearRampToValueAtTime(0.28, now + 0.28);
    steamGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.68);

    steamSrc.connect(steamFilt);
    steamFilt.connect(steamGain);
    steamGain.connect(vaultGain);
    steamSrc.start(now + 0.15);

    // 4. Mainframe Power-Up Chime & High-Voltage CRT Energize
    const chimeOsc = ctx.createOscillator();
    chimeOsc.type = 'sine';
    chimeOsc.frequency.setValueAtTime(440, now + 0.3);
    chimeOsc.frequency.exponentialRampToValueAtTime(1760, now + 0.8);

    const chimeGain = ctx.createGain();
    chimeGain.gain.setValueAtTime(0.0001, now + 0.3);
    chimeGain.gain.linearRampToValueAtTime(0.22, now + 0.45);
    chimeGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.95);

    chimeOsc.connect(chimeGain);
    chimeGain.connect(vaultGain);
    chimeOsc.start(now + 0.3);
    chimeOsc.stop(now + 1.0);
  }

  public playSignalStaticBurst(durationMs = 220): void {
    if (!this.enabled) return;
    const ctx = this.ctx;
    if (!ctx || ctx.state !== 'running' || !this.masterGain) return;

    const now = ctx.currentTime;
    const durSec = Math.max(0.1, Math.min(0.45, durationMs / 1000));
    const sampleCount = Math.floor(ctx.sampleRate * durSec);
    const buffer = ctx.createBuffer(1, sampleCount, ctx.sampleRate);
    const data = buffer.getChannelData(0);

    for (let i = 0; i < sampleCount; i++) {
      const progress = i / sampleCount;
      const flutter = Math.sin(progress * Math.PI * 7) > -0.45 ? 1 : 0.25;
      const spike = Math.random() > 0.985 ? 1.8 : 1;
      data[i] = (Math.random() * 2 - 1) * flutter * spike;
    }

    const src = ctx.createBufferSource();
    src.buffer = buffer;

    const bandpass = ctx.createBiquadFilter();
    bandpass.type = 'bandpass';
    bandpass.frequency.setValueAtTime(1600 + Math.random() * 1400, now);
    bandpass.Q.setValueAtTime(0.7, now);

    const gain = ctx.createGain();
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(0.048, now + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.001, now + durSec);

    src.connect(bandpass);
    bandpass.connect(gain);
    gain.connect(this.masterGain);
    src.start(now);
  }

  public dispose(): void {
    this.stopAmbient();
    if (this.ctx) {
      void this.ctx.close();
      this.ctx = null;
      this.masterGain = null;
    }
  }
}

export const vintageAudio = new VintageAudioEngine();
