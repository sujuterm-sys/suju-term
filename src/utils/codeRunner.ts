import { safeParseJsonResponse } from '../../lib/dnsAndAttribution.ts';

export type SupportedLanguage =
  | 'c'
  | 'cpp'
  | 'java'
  | 'python'
  | 'javascript'
  | 'bash'
  | 'go'
  | 'rust'
  | 'php'
  | 'ruby';

export interface LanguageSpec {
  id: SupportedLanguage;
  label: string;
  shortTag: string;
  extensions: string[];
  defaultExtension: string;
  runtimeMode: string;
  cliExample: string;
}

export const LANGUAGE_CATALOG: LanguageSpec[] = [
  {
    id: 'c',
    label: 'C (GCC 14)',
    shortTag: 'C',
    extensions: ['.c'],
    defaultExtension: '.c',
    runtimeMode: 'Cloud Compiler (GCC)',
    cliExample: 'gcc port_check.c -o port_check && ./port_check | run port_check.c',
  },
  {
    id: 'cpp',
    label: 'C++ (GCC 14)',
    shortTag: 'C++',
    extensions: ['.cpp', '.cc', '.cxx'],
    defaultExtension: '.cpp',
    runtimeMode: 'Cloud Compiler (G++)',
    cliExample: 'g++ app.cpp -o app && ./app | run app.cpp',
  },
  {
    id: 'java',
    label: 'Java (OpenJDK 17)',
    shortTag: 'JAVA',
    extensions: ['.java'],
    defaultExtension: '.java',
    runtimeMode: 'Cloud Compiler (javac/java)',
    cliExample: 'javac PacketSim.java && java PacketSim | run PacketSim.java',
  },
  {
    id: 'python',
    label: 'Python 3',
    shortTag: 'PYTHON',
    extensions: ['.py'],
    defaultExtension: '.py',
    runtimeMode: 'Local Pyodide WASM',
    cliExample: 'python3 hash_audit.py | run hash_audit.py',
  },
  {
    id: 'javascript',
    label: 'JavaScript',
    shortTag: 'JS',
    extensions: ['.js', '.mjs'],
    defaultExtension: '.js',
    runtimeMode: 'Local Sandboxed Worker',
    cliExample: 'node header_audit.js | run header_audit.js',
  },
  {
    id: 'bash',
    label: 'Bash Shell',
    shortTag: 'BASH',
    extensions: ['.sh'],
    defaultExtension: '.sh',
    runtimeMode: 'Local Shell + GNU Bash Cloud',
    cliExample: 'bash recon.sh | run recon.sh',
  },
  {
    id: 'go',
    label: 'Go 1.23',
    shortTag: 'GO',
    extensions: ['.go'],
    defaultExtension: '.go',
    runtimeMode: 'Cloud Compiler (Go)',
    cliExample: 'go run script.go | run script.go',
  },
  {
    id: 'rust',
    label: 'Rust 1.85',
    shortTag: 'RUST',
    extensions: ['.rs'],
    defaultExtension: '.rs',
    runtimeMode: 'Cloud Compiler (rustc)',
    cliExample: 'rustc app.rs -o app && ./app | run app.rs',
  },
  {
    id: 'php',
    label: 'PHP 8.3',
    shortTag: 'PHP',
    extensions: ['.php'],
    defaultExtension: '.php',
    runtimeMode: 'Cloud Runtime (PHP)',
    cliExample: 'php script.php | run script.php',
  },
  {
    id: 'ruby',
    label: 'Ruby',
    shortTag: 'RUBY',
    extensions: ['.rb'],
    defaultExtension: '.rb',
    runtimeMode: 'Cloud Runtime (Ruby)',
    cliExample: 'ruby script.rb | run script.rb',
  },
];

export function detectLanguageFromFilename(filename: string): LanguageSpec | null {
  const lower = filename.trim().toLowerCase();
  for (const spec of LANGUAGE_CATALOG) {
    if (spec.extensions.some((ext) => lower.endsWith(ext))) {
      return spec;
    }
  }
  return null;
}

export function resolveLanguageAlias(raw: string): LanguageSpec | null {
  const norm = raw.trim().toLowerCase();
  const aliasMap: Record<string, SupportedLanguage> = {
    c: 'c',
    cpp: 'cpp',
    'c++': 'cpp',
    cc: 'cpp',
    java: 'java',
    py: 'python',
    python: 'python',
    python3: 'python',
    js: 'javascript',
    javascript: 'javascript',
    node: 'javascript',
    nodejs: 'javascript',
    sh: 'bash',
    bash: 'bash',
    shell: 'bash',
    go: 'go',
    golang: 'go',
    rs: 'rust',
    rust: 'rust',
    php: 'php',
    rb: 'ruby',
    ruby: 'ruby',
  };
  const id = aliasMap[norm];
  return id ? LANGUAGE_CATALOG.find((l) => l.id === id) || null : null;
}

interface PyodideInstance {
  runPythonAsync: (code: string) => Promise<unknown>;
  setStdout: (opts: { batched: (line: string) => void }) => void;
  setStderr: (opts: { batched: (line: string) => void }) => void;
}

declare global {
  interface Window {
    loadPyodide?: (config?: { indexURL?: string }) => Promise<PyodideInstance>;
  }
}

let pyodideInstance: PyodideInstance | null = null;
let pyodideLoadingPromise: Promise<PyodideInstance> | null = null;

const PYODIDE_CDN = 'https://cdn.jsdelivr.net/pyodide/v0.27.2/full/';

async function ensurePyodide(onStatus?: (msg: string) => void): Promise<PyodideInstance> {
  if (pyodideInstance) return pyodideInstance;
  if (pyodideLoadingPromise) return pyodideLoadingPromise;

  pyodideLoadingPromise = (async () => {
    if (!window.loadPyodide) {
      onStatus?.('Loading Pyodide WebAssembly Python runtime (first run only)...');
      await new Promise<void>((resolve, reject) => {
        const script = document.createElement('script');
        script.src = `${PYODIDE_CDN}pyodide.js`;
        script.async = true;
        script.onload = () => resolve();
        script.onerror = () => reject(new Error('Failed to load Pyodide script from CDN.'));
        document.head.appendChild(script);
      });
    }

    if (!window.loadPyodide) {
      throw new Error('Pyodide loader unavailable.');
    }

    onStatus?.('Initializing Python interpreter in WebAssembly sandbox...');
    const instance = await window.loadPyodide({ indexURL: PYODIDE_CDN });
    pyodideInstance = instance;
    return instance;
  })();

  try {
    return await pyodideLoadingPromise;
  } catch (err) {
    pyodideLoadingPromise = null;
    throw err;
  }
}

export async function runPythonPyodide(
  code: string,
  onOutput: (line: string, isError?: boolean) => void,
  onStatus?: (msg: string) => void,
): Promise<{ ok: boolean; durationMs: number }> {
  const start = performance.now();
  const py = await ensurePyodide(onStatus);

  py.setStdout({
    batched: (text: string) => onOutput(text, false),
  });
  py.setStderr({
    batched: (text: string) => onOutput(text, true),
  });

  try {
    const result = await py.runPythonAsync(code);
    if (result !== undefined && result !== null) {
      onOutput(String(result), false);
    }
    return { ok: true, durationMs: Math.round(performance.now() - start) };
  } catch (err) {
    onOutput(err instanceof Error ? err.message : String(err), true);
    return { ok: false, durationMs: Math.round(performance.now() - start) };
  }
}

export async function runJavaScriptSandboxed(
  code: string,
  onOutput: (line: string, isError?: boolean) => void,
): Promise<{ ok: boolean; durationMs: number }> {
  const start = performance.now();

  const workerSource = `
    "use strict";
    const formatArg = (arg) => {
      if (typeof arg === 'string') return arg;
      try { return JSON.stringify(arg, null, 2); } catch { return String(arg); }
    };
    const sendLog = (isError, args) => {
      self.postMessage({ type: 'out', isError, text: args.map(formatArg).join(' ') });
    };
    const console = {
      log: (...args) => sendLog(false, args),
      info: (...args) => sendLog(false, args),
      warn: (...args) => sendLog(false, ['[WARN]', ...args]),
      error: (...args) => sendLog(true, args),
    };
    const fetch = () => { throw new Error('Network fetch() disabled inside local JS sandbox'); };
    const XMLHttpRequest = function() { throw new Error('XMLHttpRequest disabled inside local JS sandbox'); };
    const WebSocket = function() { throw new Error('WebSocket disabled inside local JS sandbox'); };
    const importScripts = () => { throw new Error('importScripts disabled inside local JS sandbox'); };

    self.onmessage = async (e) => {
      try {
        const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
        const fn = new AsyncFunction('console', 'fetch', 'XMLHttpRequest', 'WebSocket', 'importScripts', e.data.code);
        await fn(console, fetch, XMLHttpRequest, WebSocket, importScripts);
        self.postMessage({ type: 'done', ok: true });
      } catch (err) {
        self.postMessage({ type: 'out', isError: true, text: err && err.stack ? err.stack : String(err) });
        self.postMessage({ type: 'done', ok: false });
      }
    };
  `;

  const blob = new Blob([workerSource], { type: 'application/javascript' });
  const workerUrl = URL.createObjectURL(blob);
  const worker = new Worker(workerUrl);

  return await new Promise((resolve) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate();
      URL.revokeObjectURL(workerUrl);
      resolve({ ok, durationMs: Math.round(performance.now() - start) });
    };

    const timer = window.setTimeout(() => {
      onOutput('[Timeout] Execution halted after 5000ms limit.', true);
      finish(false);
    }, 5000);

    worker.onmessage = (e) => {
      const msg = e.data as { type: string; isError?: boolean; text?: string; ok?: boolean };
      if (msg.type === 'out' && typeof msg.text === 'string') {
        onOutput(msg.text, Boolean(msg.isError));
      } else if (msg.type === 'done') {
        finish(Boolean(msg.ok));
      }
    };

    worker.onerror = (err) => {
      onOutput(err.message || 'Sandbox worker error', true);
      finish(false);
    };

    worker.postMessage({ code });
  });
}

export interface BashVfsContext {
  cwdDisplay: string;
  listFiles: () => string[];
  readFile: (name: string) => string | null;
}

function stripQuotedSegments(line: string): string {
  let out = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < line.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ' ';
    } else {
      out += ch;
    }
  }
  return out;
}

function splitUnquotedSegments(input: string, separator: '|' | ';' | '&&'): string[] {
  const parts: string[] = [];
  let buf = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      buf += ch;
      if (ch === '\\' && quote === '"' && i + 1 < input.length) {
        i++;
        buf += input[i];
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      buf += ch;
      continue;
    }
    if (separator === '&&' && ch === '&' && input[i + 1] === '&') {
      parts.push(buf.trim());
      buf = '';
      i++;
      continue;
    }
    if (separator.length === 1 && ch === separator) {
      if (separator === '|' && input[i + 1] === '|') {
        buf += ch;
        continue;
      }
      parts.push(buf.trim());
      buf = '';
      continue;
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  return parts;
}

function tokenizeBashArgs(cmd: string): string[] {
  const args: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  let hasToken = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cmd.length) {
        i++;
        cur += cmd[i];
        continue;
      }
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        args.push(cur);
        cur = '';
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) args.push(cur);
  return args;
}

export async function runBashScript(
  code: string,
  vfsCtx: BashVfsContext,
  onOutput: (line: string, isError?: boolean) => void,
  onStatus?: (msg: string) => void,
): Promise<{ ok: boolean; durationMs: number }> {
  const start = performance.now();
  const lines = code.split(/\r?\n/);
  const vfsFiles = vfsCtx.listFiles();

  const referencesVfs = lines.some((raw) => {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) return false;
    if (vfsFiles.some((f) => f && trimmed.includes(f))) return true;
    const unquoted = stripQuotedSegments(trimmed);
    return /\b(?:cat|grep|head|tail|wc|sort|uniq)\b/.test(unquoted);
  });

  // Only delegate to remote GNU Bash when script uses advanced control-flow/external tools AND does not target local VFS
  const needsRealBash =
    !referencesVfs &&
    lines.some((raw) => {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) return false;
      const unquoted = stripQuotedSegments(trimmed);
      return (
        /^(if|for|while|until|case|function)\b/.test(unquoted) ||
        /\$\(\(/.test(unquoted) ||
        /\b(?:awk|sed|python3?|perl|node|gcc|curl|wget)\b/.test(unquoted)
      );
    });

  if (needsRealBash) {
    return await runCloudCompiler('bash', code, onOutput, onStatus);
  }

  const vars: Record<string, string> = {
    USER: 'root',
    HOME: '/root',
    PWD: vfsCtx.cwdDisplay,
    SHELL: '/bin/bash',
  };

  const expandText = (raw: string): string => {
    let out = raw;
    out = out.replace(/\$\(whoami\)/g, 'root');
    out = out.replace(/\$\(pwd\)/g, vfsCtx.cwdDisplay);
    out = out.replace(/\$\(date\)/g, new Date().toUTCString());
    out = out.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, k) => vars[k] ?? '');
    out = out.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, k) => vars[k] ?? '');
    return out;
  };

  const runLocalStage = async (
    stageRaw: string,
    stdinText: string | null,
  ): Promise<{ handled: boolean; ok: boolean; stdout: string; stderr: string }> => {
    const trimmed = stageRaw.trim();
    if (!trimmed) return { handled: true, ok: true, stdout: '', stderr: '' };

    const assignMatch = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (assignMatch && !/\s/.test(assignMatch[1])) {
      const rawVal = assignMatch[2].trim();
      const unquotedVal =
        (rawVal.startsWith('"') && rawVal.endsWith('"')) || (rawVal.startsWith("'") && rawVal.endsWith("'"))
          ? rawVal.slice(1, -1)
          : rawVal;
      vars[assignMatch[1]] = rawVal.startsWith("'") ? unquotedVal : expandText(unquotedVal);
      return { handled: true, ok: true, stdout: '', stderr: '' };
    }

    const tokens = tokenizeBashArgs(trimmed).map((t, idx) => (idx === 0 ? t : expandText(t)));
    const cmd = tokens[0] || '';
    const args = tokens.slice(1);

    if (cmd === 'ls') {
      return { handled: true, ok: true, stdout: vfsCtx.listFiles().join('  ') || '(empty)', stderr: '' };
    }
    if (cmd === 'pwd') {
      return { handled: true, ok: true, stdout: vfsCtx.cwdDisplay, stderr: '' };
    }
    if (cmd === 'whoami') {
      return { handled: true, ok: true, stdout: 'root', stderr: '' };
    }
    if (cmd === 'date') {
      return { handled: true, ok: true, stdout: new Date().toUTCString(), stderr: '' };
    }
    if (cmd === 'uname') {
      return {
        handled: true,
        ok: true,
        stdout: 'Linux suju-term 5.15.0-kali-mobile aarch64 GNU/Linux',
        stderr: '',
      };
    }
    if (cmd === 'echo') {
      return { handled: true, ok: true, stdout: args.join(' '), stderr: '' };
    }
    if (cmd === 'printf') {
      const body = args.join(' ').replace(/\\n/g, '\n');
      return { handled: true, ok: true, stdout: body, stderr: '' };
    }
    if (cmd === 'sleep') {
      const sec = Math.min(2, Math.max(0, Number(args[0]) || 0));
      if (sec > 0) await new Promise((r) => setTimeout(r, sec * 1000));
      return { handled: true, ok: true, stdout: '', stderr: '' };
    }
    if (cmd === 'cat') {
      if (args.length === 0) {
        return { handled: true, ok: true, stdout: stdinText ?? '', stderr: '' };
      }
      const chunks: string[] = [];
      for (const file of args) {
        const content = vfsCtx.readFile(file);
        if (content === null) {
          return { handled: true, ok: false, stdout: '', stderr: `cat: ${file}: No such file in VFS` };
        }
        chunks.push(content);
      }
      return { handled: true, ok: true, stdout: chunks.join('\n'), stderr: '' };
    }
    if (cmd === 'grep') {
      let ignoreCase = false;
      let invert = false;
      let countOnly = false;
      let lineNumbers = false;
      let extended = false;
      const positional: string[] = [];
      for (const a of args) {
        if (a.startsWith('-') && a.length > 1) {
          if (a.includes('i')) ignoreCase = true;
          if (a.includes('v')) invert = true;
          if (a.includes('c')) countOnly = true;
          if (a.includes('n')) lineNumbers = true;
          if (a.includes('E')) extended = true;
        } else {
          positional.push(a);
        }
      }
      const pattern = positional[0];
      if (!pattern) {
        return { handled: true, ok: false, stdout: '', stderr: 'grep: missing pattern' };
      }
      let sourceText = stdinText;
      if (positional[1]) {
        const content = vfsCtx.readFile(positional[1]);
        if (content === null) {
          return { handled: true, ok: false, stdout: '', stderr: `grep: ${positional[1]}: No such file in VFS` };
        }
        sourceText = content;
      }
      const sourceLines = (sourceText || '').split(/\r?\n/);
      let regex: RegExp | null = null;
      try {
        const escaped = extended ? pattern : pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        regex = new RegExp(escaped, ignoreCase ? 'i' : '');
      } catch {
        regex = null;
      }
      const matched: string[] = [];
      sourceLines.forEach((l, idx) => {
        const hit = regex
          ? regex.test(l)
          : ignoreCase
            ? l.toLowerCase().includes(pattern.toLowerCase())
            : l.includes(pattern);
        if (invert ? !hit : hit) {
          matched.push(lineNumbers ? `${idx + 1}:${l}` : l);
        }
      });
      return {
        handled: true,
        ok: true,
        stdout: countOnly ? String(matched.length) : matched.join('\n'),
        stderr: '',
      };
    }
    if (cmd === 'head' || cmd === 'tail') {
      let count = 10;
      const positional: string[] = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '-n' && args[i + 1]) {
          count = Math.max(0, parseInt(args[i + 1], 10) || 10);
          i++;
        } else if (/^-\d+$/.test(args[i])) {
          count = Math.max(0, parseInt(args[i].slice(1), 10) || 10);
        } else {
          positional.push(args[i]);
        }
      }
      let sourceText = stdinText;
      if (positional[0]) {
        const content = vfsCtx.readFile(positional[0]);
        if (content === null) {
          return { handled: true, ok: false, stdout: '', stderr: `${cmd}: ${positional[0]}: No such file in VFS` };
        }
        sourceText = content;
      }
      const allLines = (sourceText || '').split(/\r?\n/);
      const sliced = cmd === 'head' ? allLines.slice(0, count) : allLines.slice(-count);
      return { handled: true, ok: true, stdout: sliced.join('\n'), stderr: '' };
    }
    if (cmd === 'wc') {
      const flags = args.filter((a) => a.startsWith('-')).join('');
      const fileArg = args.find((a) => !a.startsWith('-'));
      let sourceText = stdinText;
      if (fileArg) {
        const content = vfsCtx.readFile(fileArg);
        if (content === null) {
          return { handled: true, ok: false, stdout: '', stderr: `wc: ${fileArg}: No such file in VFS` };
        }
        sourceText = content;
      }
      const txt = sourceText || '';
      const lineCnt = txt ? txt.split(/\r?\n/).length : 0;
      const wordCnt = txt.trim() ? txt.trim().split(/\s+/).length : 0;
      const byteCnt = txt.length;
      if (flags.includes('l') && !flags.includes('w') && !flags.includes('c')) {
        return { handled: true, ok: true, stdout: String(lineCnt), stderr: '' };
      }
      return { handled: true, ok: true, stdout: `${lineCnt} ${wordCnt} ${byteCnt}${fileArg ? ` ${fileArg}` : ''}`, stderr: '' };
    }
    if (cmd === 'sort' || cmd === 'uniq') {
      const flags = args.filter((a) => a.startsWith('-')).join('');
      const fileArg = args.find((a) => !a.startsWith('-'));
      let sourceText = stdinText;
      if (fileArg) {
        const content = vfsCtx.readFile(fileArg);
        if (content === null) {
          return { handled: true, ok: false, stdout: '', stderr: `${cmd}: ${fileArg}: No such file in VFS` };
        }
        sourceText = content;
      }
      let outLines = (sourceText || '').split(/\r?\n/).filter((l) => l.length > 0);
      if (cmd === 'sort') {
        outLines = [...outLines].sort((a, b) => (flags.includes('r') ? b.localeCompare(a) : a.localeCompare(b)));
        if (flags.includes('u')) outLines = [...new Set(outLines)];
      } else {
        const deduped: string[] = [];
        for (const l of outLines) {
          if (deduped.length === 0 || deduped[deduped.length - 1] !== l) deduped.push(l);
        }
        outLines = deduped;
      }
      return { handled: true, ok: true, stdout: outLines.join('\n'), stderr: '' };
    }

    return { handled: false, ok: false, stdout: '', stderr: `Unsupported local Bash command: ${cmd}` };
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const semiCommands = splitUnquotedSegments(trimmed, ';');
    for (const semiCmd of semiCommands) {
      const andCommands = splitUnquotedSegments(semiCmd, '&&');
      for (const andCmd of andCommands) {
        const pipeStages = splitUnquotedSegments(andCmd, '|');
        let pipeData: string | null = null;
        let chainOk = true;

        for (const stage of pipeStages) {
          const res = await runLocalStage(stage, pipeData);
          if (!res.handled) {
            if (referencesVfs) {
              onOutput(res.stderr || `Local VFS bash runner could not execute: ${stage}`, true);
              return { ok: false, durationMs: Math.round(performance.now() - start) };
            }
            return await runCloudCompiler('bash', code, onOutput, onStatus);
          }
          if (res.stderr) {
            onOutput(res.stderr, true);
          }
          if (!res.ok) {
            chainOk = false;
            pipeData = '';
            break;
          }
          pipeData = res.stdout;
        }

        if (chainOk && pipeData) {
          onOutput(pipeData, false);
        }
        if (!chainOk) break;
      }
    }
  }

  return { ok: true, durationMs: Math.round(performance.now() - start) };
}

export interface CloudCompileResponse {
  ok: boolean;
  engine?: string;
  compilerLabel?: string;
  statusText?: string;
  stdout?: string;
  stderr?: string;
  compileOutput?: string;
  exitCode?: number;
  durationMs?: number;
  error?: string;
}

export async function runCloudCompiler(
  language: SupportedLanguage,
  code: string,
  onOutput: (line: string, isError?: boolean) => void,
  onStatus?: (msg: string) => void,
): Promise<{ ok: boolean; durationMs: number; compileOnlyOutput?: string }> {
  const start = performance.now();
  const spec = LANGUAGE_CATALOG.find((l) => l.id === language);
  onStatus?.(`Compiling & executing via ${spec?.label || language} sandbox...`);

  const res = await fetch('/api/tools/compile', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ language, code }),
  });

  const parsed = await safeParseJsonResponse<CloudCompileResponse>(res, 'Cloud compiler API');
  if (!parsed.ok || !parsed.data) {
    onOutput(parsed.data?.error || parsed.error || `Compiler service error (${res.status})`, true);
    return { ok: false, durationMs: Math.round(performance.now() - start) };
  }
  const data = parsed.data;

  if (data.engine || data.compilerLabel) {
    onOutput(`[compiler] ${data.compilerLabel || language} via ${data.engine || 'Cloud'}`, false);
  }
  if (data.compileOutput && data.compileOutput.trim()) {
    onOutput(`[compiler output]\n${data.compileOutput.trimEnd()}`, !data.ok);
  }
  if (data.stdout && data.stdout.length > 0) {
    onOutput(data.stdout.replace(/\n$/, ''), false);
  }
  if (data.stderr && data.stderr.trim()) {
    onOutput(data.stderr.replace(/\n$/, ''), true);
  }

  return {
    ok: Boolean(data.ok),
    durationMs: data.durationMs || Math.round(performance.now() - start),
    compileOnlyOutput: data.compileOutput,
  };
}
