export interface CtfChallenge {
  id: number;
  title: string;
  category: 'Crypto' | 'Forensics' | 'Web' | 'Reverse Engineering';
  difficulty: 'Easy' | 'Medium' | 'Hard';
  description: string;
  hint: string;
  flag: string;
  initialFile?: { name: string; content: string };
}

const CTF_CHALLENGES: CtfChallenge[] = [
  {
    id: 1,
    title: 'Base64 Transmission Anomaly',
    category: 'Crypto',
    difficulty: 'Easy',
    description:
      'A telemetry stream captured from an edge server contains a base64-encoded authentication header. Decode the string to recover the secret access flag.',
    hint: 'Use the "base64 decode <string>" terminal command.',
    flag: 'suju{b3s364_d3c0d3d_53cur3_fl4g}',
    initialFile: {
      name: 'telemetry.txt',
      content: 'Authorization Bearer c3VqdXtiM3MzNjRfZDNjMGQzZF81M2N1cjNfZmw0Z30=',
    },
  },
  {
    id: 2,
    title: 'Secret Leak in Staging Config',
    category: 'Forensics',
    difficulty: 'Medium',
    description:
      'An unindexed staging configuration file was left in the virtual file system. Inspect the file strings or use secret-scan to extract the hardcoded database credential flag.',
    hint: 'List files with "ls", read with "cat config.json", or run "secret-scan config.json".',
    flag: 'suju{53cr3t_5c4n_m15510n_5ucc355}',
    initialFile: {
      name: 'config.json',
      content: '{\n  "env": "staging",\n  "db_url": "postgres://admin:suju{53cr3t_5c4n_m15510n_5ucc355}@db.internal:5432/prod"\n}',
    },
  },
  {
    id: 3,
    title: 'Encrypted Log Cipher',
    category: 'Crypto',
    difficulty: 'Medium',
    description:
      'A security incident response log contains a ROT13-obfuscated emergency override flag. Decrypt the log message to find the flag.',
    hint: 'ROT13 shifts each letter by 13 positions (e.g., f -> s).',
    flag: 'suju{r0t13_5h1f7_4lw4y5_w0rk5}',
    initialFile: {
      name: 'incident.log',
      content: '[WARN] Override token engaged: fhwh{e0g13_5u1s7_4yj4l5_j0ex5}',
    },
  },
];

const CTF_PROGRESS_KEY = 'suju_term_ctf_progress_v1';

export interface CtfProgress {
  currentChallengeId: number;
  solvedIds: number[];
}

export function loadCtfProgress(): CtfProgress {
  try {
    const raw = localStorage.getItem(CTF_PROGRESS_KEY);
    if (!raw) return { currentChallengeId: 1, solvedIds: [] };
    return JSON.parse(raw) as CtfProgress;
  } catch {
    return { currentChallengeId: 1, solvedIds: [] };
  }
}

export function saveCtfProgress(progress: CtfProgress): void {
  try {
    localStorage.setItem(CTF_PROGRESS_KEY, JSON.stringify(progress));
  } catch {
    // ignore
  }
}

export function getCurrentChallenge(): CtfChallenge {
  const prog = loadCtfProgress();
  const found = CTF_CHALLENGES.find((c) => c.id === prog.currentChallengeId);
  return found || CTF_CHALLENGES[0];
}

export function getChallengeById(id: number): CtfChallenge | undefined {
  return CTF_CHALLENGES.find((c) => c.id === id);
}

export function submitCtfFlag(inputFlag: string): { ok: boolean; message: string; nextChallenge?: CtfChallenge } {
  const prog = loadCtfProgress();
  const current = getCurrentChallenge();

  if (prog.solvedIds.includes(current.id)) {
    // Advance to next if available
    const next = CTF_CHALLENGES.find((c) => c.id === current.id + 1);
    if (next) {
      prog.currentChallengeId = next.id;
      saveCtfProgress(prog);
      return { ok: true, message: `Challenge #${current.id} already solved. Advanced to Challenge #${next.id}: ${next.title}`, nextChallenge: next };
    }
    return { ok: true, message: 'All current CTF challenges have been successfully conquered!' };
  }

  const cleanInput = inputFlag.trim();
  if (cleanInput === current.flag) {
    prog.solvedIds.push(current.id);
    const next = CTF_CHALLENGES.find((c) => c.id === current.id + 1);
    if (next) {
      prog.currentChallengeId = next.id;
    }
    saveCtfProgress(prog);
    return {
      ok: true,
      message: `[SUCCESS] Flag verified for Challenge #${current.id} (${current.title})!\nFlag: ${current.flag}`,
      nextChallenge: next,
    };
  }

  return {
    ok: false,
    message: `[INCORRECT FLAG] "${cleanInput}" is not valid for Challenge #${current.id}. Try again or use "hint".`,
  };
}
