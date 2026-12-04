export type PasswordStrengthTier = 'WEAK' | 'MODERATE' | 'STRONG';
export type PasswordSeverityTier = 'HIGH' | 'MEDIUM' | 'INFORMATIONAL';

export const PASSWORD_CRACK_ASSUMPTION =
  'Estimated against fast unsalted MD5/SHA1 on an offline 8x RTX 4090 GPU rig (~100B guesses/sec); Argon2id/bcrypt slows attacks by orders of magnitude.';

const COMMON_PASSWORD_DICT = new Set([
  'password',
  'passw0rd',
  'p@ssword',
  'p@ssw0rd',
  'admin',
  'administrator',
  'root',
  'toor',
  'qwerty',
  'qwertyuiop',
  'asdf',
  'asdfgh',
  'zxcv',
  'zxcvbn',
  'qazwsx',
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  '654321',
  'letmein',
  'welcome',
  'iloveyou',
  'monkey',
  'dragon',
  'baseball',
  'football',
  'sunshine',
  'princess',
  'master',
  'shadow',
  'superman',
  'trustno1',
  'changeme',
  'default',
  'guest',
  'test',
  'secret',
  'hunter2',
  'login',
  'pass123',
  'welcome1',
  'admin123',
]);

const DICTIONARY_AND_WALK_PATTERNS = [
  'qwerty',
  'asdfgh',
  'zxcvbn',
  'qazwsx',
  '1qaz2wsx',
  'zaq12wsx',
  'password',
  'admin',
  'letmein',
  'welcome',
  'changeme',
  'iloveyou',
  'monkey',
  'dragon',
  'football',
  'baseball',
  'sunshine',
  'princess',
  '0123',
  '1234',
  '2345',
  '3456',
  '4567',
  '5678',
  '6789',
  '9876',
  '8765',
  '7654',
  'abcd',
  'bcde',
  'cdef',
  'dcba',
];

function normalizeLeetspeak(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/!/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/@/g, 'a')
    .replace(/5/g, 's')
    .replace(/\$/g, 's')
    .replace(/7/g, 't');
}

export interface PasswordAuditLocal {
  length: number;
  poolSize: number;
  entropyBits: number;
  strengthLabel: PasswordStrengthTier;
  severity: PasswordSeverityTier;
  offlineCrackTime: string;
  onlineCrackTime: string;
  crackTimeAssumption: string;
  hasLower: boolean;
  hasUpper: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  hasCommonOrWalkPattern: boolean;
  findings: string[];
  maskedSummary: string;
}

function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds > 1e20) {
    return 'Centuries+ (under ~100B/s MD5/SHA1 GPU baseline; never treat any credential as unbreakable)';
  }
  if (seconds < 1) return 'Instant (< 1 second)';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 86400 * 365) return `${Math.round(seconds / 86400)} days`;
  const years = seconds / (86400 * 365);
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1e6) return `${(years / 1000).toFixed(1)}K years`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
  return `${(years / 1e9).toFixed(1)}B+ years`;
}

export function analyzePasswordLocal(password: string): PasswordAuditLocal {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 33;
  if (poolSize === 0) poolSize = 1;

  const uniqueChars = new Set(password).size;
  const rawEntropy = password.length * Math.log2(poolSize);
  const repetitionPenalty =
    password.length > 0 ? Math.min(1, (uniqueChars / password.length) * 1.15) : 1;
  const entropyBits = Math.round(rawEntropy * repetitionPenalty * 10) / 10;

  const lower = password.toLowerCase();
  const leet = normalizeLeetspeak(password);
  const strippedTrailing = lower.replace(/[0-9!@#$%^&*._-]+$/g, '');
  const strippedLeet = leet.replace(/[0-9!@#$%^&*._-]+$/g, '');

  const isExactCommonPassword =
    COMMON_PASSWORD_DICT.has(lower) ||
    COMMON_PASSWORD_DICT.has(leet) ||
    (strippedTrailing.length >= 4 && COMMON_PASSWORD_DICT.has(strippedTrailing)) ||
    (strippedLeet.length >= 4 && COMMON_PASSWORD_DICT.has(strippedLeet));

  const matchedWalkOrDict = DICTIONARY_AND_WALK_PATTERNS.some(
    (pat) => lower.includes(pat) || leet.includes(pat),
  );
  const hasRepeatedChars = /(.)\1{2,}/.test(password);
  const hasCommonOrWalkPattern = isExactCommonPassword || matchedWalkOrDict || hasRepeatedChars;

  const findings: string[] = [];
  if (password.length < 12) findings.push('Length under 12 characters increases brute-force risk.');
  if (!hasUpper || !hasLower) findings.push('Missing mixed uppercase/lowercase character classes.');
  if (!hasDigit) findings.push('No numeric characters included.');
  if (!hasSymbol) findings.push('No special symbols included.');
  if (hasRepeatedChars) findings.push('Contains repeated consecutive characters (e.g., aaa, 111).');
  if (isExactCommonPassword || matchedWalkOrDict) {
    findings.push('Matches known common password, dictionary base, or keyboard walk pattern (capped below STRONG).');
  }
  if (/(19|20)\d{2}$/.test(password)) {
    findings.push('Ends with a predictable 4-digit year suffix.');
  }

  // Note: 1e11 guesses/sec (~100B guesses/sec) models fast unsalted MD5/SHA1 on an offline 8x RTX 4090 GPU rig
  const guesses = Math.pow(2, Math.max(1, entropyBits - 1));
  const offlineCrackTime = isExactCommonPassword
    ? 'Instant (< 1 second via dictionary/rule attack)'
    : formatDuration(guesses / 1e11);
  const onlineCrackTime = isExactCommonPassword
    ? 'Minutes to hours (vulnerable to credential stuffing/spraying)'
    : formatDuration(guesses / 100);

  let strengthLabel: PasswordStrengthTier;
  if (isExactCommonPassword || password.length < 8 || entropyBits < 45) {
    strengthLabel = 'WEAK';
  } else if (hasCommonOrWalkPattern || password.length < 12 || entropyBits < 65) {
    strengthLabel = 'MODERATE';
  } else {
    strengthLabel = 'STRONG';
  }

  const severity: PasswordSeverityTier =
    strengthLabel === 'WEAK' ? 'HIGH' : strengthLabel === 'MODERATE' ? 'MEDIUM' : 'INFORMATIONAL';

  const maskedSummary = [
    `length=${password.length}`,
    `uniqueChars=${uniqueChars}`,
    `classes=[${[
      hasLower && 'lower',
      hasUpper && 'upper',
      hasDigit && 'digit',
      hasSymbol && 'symbol',
    ]
      .filter(Boolean)
      .join(',')}]`,
    `entropyBits=${entropyBits}`,
    `strength=${strengthLabel}`,
    `severity=${severity}`,
    `offlineGpuEstimate=${offlineCrackTime}`,
    `issues=${findings.length ? findings.join(' | ') : 'none'}`,
  ].join('; ');

  return {
    length: password.length,
    poolSize,
    entropyBits,
    strengthLabel,
    severity,
    offlineCrackTime,
    onlineCrackTime,
    crackTimeAssumption: PASSWORD_CRACK_ASSUMPTION,
    hasLower,
    hasUpper,
    hasDigit,
    hasSymbol,
    hasCommonOrWalkPattern,
    findings,
    maskedSummary,
  };
}

export interface HashIdentificationLocal {
  candidates: string[];
  length: number;
  encoding: string;
  jwtDecoded?: { header: unknown; payloadPreview: unknown };
}

export function identifyHashLocal(input: string): HashIdentificationLocal {
  const hash = input.trim();
  const candidates: string[] = [];

  if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(hash)) {
    candidates.push('JSON Web Token (JWT)');
    let jwtDecoded: { header: unknown; payloadPreview: unknown } | undefined;
    try {
      const [h, p] = hash.split('.');
      const decodeB64Url = (str: string) => {
        const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
        return JSON.parse(atob(padded));
      };
      jwtDecoded = {
        header: decodeB64Url(h),
        payloadPreview: decodeB64Url(p),
      };
    } catch {
      // ignore malformed base64url
    }
    return { candidates, length: hash.length, encoding: 'Base64URL (3-part)', jwtDecoded };
  }

  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(hash)) {
    candidates.push('bcrypt (Blowfish crypt)');
  } else if (/^\$argon2(id|i|d)\$/.test(hash)) {
    candidates.push('Argon2 password hash');
  } else if (/^\$6\$/.test(hash)) {
    candidates.push('SHA-512 Crypt (Unix shadow $6$)');
  } else if (/^\$5\$/.test(hash)) {
    candidates.push('SHA-256 Crypt (Unix shadow $5$)');
  } else if (/^\$1\$/.test(hash)) {
    candidates.push('MD5 Crypt (Unix legacy $1$)');
  } else if (/^[a-fA-F0-9]+$/.test(hash)) {
    switch (hash.length) {
      case 32:
        candidates.push('MD5 (128-bit)', 'NTLM', 'MD4');
        break;
      case 40:
        candidates.push('SHA-1 (160-bit)', 'RIPEMD-160');
        break;
      case 56:
        candidates.push('SHA-224', 'SHA3-224');
        break;
      case 64:
        candidates.push('SHA-256 (256-bit)', 'SHA3-256', 'BLAKE2s');
        break;
      case 96:
        candidates.push('SHA-384 (384-bit)');
        break;
      case 128:
        candidates.push('SHA-512 (512-bit)', 'SHA3-512', 'Whirlpool');
        break;
      default:
        candidates.push(`Hex-encoded digest (${hash.length * 4}-bit)`);
    }
    return { candidates, length: hash.length, encoding: 'Hexadecimal' };
  } else if (/^[A-Za-z0-9+/]+={0,2}$/.test(hash) && hash.length % 4 === 0) {
    candidates.push('Base64 encoded payload or binary digest');
    return { candidates, length: hash.length, encoding: 'Base64' };
  }

  if (candidates.length === 0) {
    candidates.push('Unknown / Custom salted or proprietary token format');
  }

  return { candidates, length: hash.length, encoding: 'ASCII / Modular Crypt' };
}

export function analyzePhishingLocal(input: string): string[] {
  const flags: string[] = [];
  const lower = input.toLowerCase();

  if (/xn--[a-z0-9-]+/i.test(input)) {
    flags.push('Punycode IDN domain detected (possible homoglyph lookalike).');
  }
  if (/https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/.test(input)) {
    flags.push('Raw IPv4 literal URL instead of domain name.');
  }
  if (/https?:\/\/[^/\s]+@/.test(input)) {
    flags.push('Contains "@" credential-userinfo trick in URL authority.');
  }
  if (/\.(zip|mov|xyz|top|tk|ml|ga|cf|gq|click|support)\b/i.test(lower)) {
    flags.push('Uses high-abuse or deceptive top-level domain.');
  }
  if (/(urgent|verify now|suspended|unauthorized login|otp|24 hours|click immediately|kyc)/i.test(lower)) {
    flags.push('High-urgency or account-suspension social engineering phrasing.');
  }
  if (/(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy)/i.test(lower)) {
    flags.push('URL shortener obscures final destination.');
  }
  return flags;
}

export interface LogIpAnnotation {
  ip: string;
  count: number;
  category: 'SYNTHETIC_TEST_NET' | 'PRIVATE_INTERNAL' | 'PUBLIC';
  tag: string;
}

export function classifyLogIp(ip: string): {
  category: LogIpAnnotation['category'];
  tag: string;
} {
  if (/^192\.0\.2\.\d{1,3}$/.test(ip)) {
    return { category: 'SYNTHETIC_TEST_NET', tag: '[SYNTHETIC / DOCUMENTATION TEST-NET-1 IP (RFC 5737)]' };
  }
  if (/^198\.51\.100\.\d{1,3}$/.test(ip)) {
    return { category: 'SYNTHETIC_TEST_NET', tag: '[SYNTHETIC / DOCUMENTATION TEST-NET-2 IP (RFC 5737)]' };
  }
  if (/^203\.0\.113\.\d{1,3}$/.test(ip)) {
    return { category: 'SYNTHETIC_TEST_NET', tag: '[SYNTHETIC / DOCUMENTATION TEST-NET-3 IP (RFC 5737)]' };
  }
  if (
    /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip) ||
    /^192\.168\.\d{1,3}\.\d{1,3}$/.test(ip) ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip) ||
    /^172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(ip)
  ) {
    return { category: 'PRIVATE_INTERNAL', tag: '[INTERNAL / RFC1918 PRIVATE IP]' };
  }
  return { category: 'PUBLIC', tag: '[PUBLIC SOURCE IP]' };
}

export interface LogHunterLocalSummary {
  lineCount: number;
  sshAuthFailures: number;
  http4xxErrors: number;
  http429RateLimits: number;
  successfulEvents: number;
  failedAuthCount: number;
  topIps: Array<[string, number]>;
  ipAnnotations: LogIpAnnotation[];
  hasSyntheticTestNetIps: boolean;
  timestamps: string[];
  suspiciousPaths: string[];
}

function isValidIpv4Address(ip: string): boolean {
  const octets = ip.split('.');
  if (octets.length !== 4) return false;
  return octets.every((oct) => {
    if (!/^\d{1,3}$/.test(oct)) return false;
    if (oct.length > 1 && oct.startsWith('0')) return false;
    const num = Number(oct);
    return num >= 0 && num <= 255;
  });
}

export function analyzeLogsLocal(logText: string): LogHunterLocalSummary {
  const lines = logText.split('\n').filter((l) => l.trim().length > 0);
  const ipCounts = new Map<string, number>();
  let sshAuthFailures = 0;
  let http4xxErrors = 0;
  let http429RateLimits = 0;
  let successfulEvents = 0;
  const pathSet = new Set<string>();
  const timestampSet = new Set<string>();

  for (const line of lines) {
    const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    let ipMatch: RegExpExecArray | null;
    while ((ipMatch = ipRegex.exec(line)) !== null) {
      const ip = ipMatch[0];
      const prevChar = ipMatch.index > 0 ? line[ipMatch.index - 1] : '';
      const nextChar = line[ipMatch.index + ip.length] || '';
      if (prevChar === '/' || /[vV.]/.test(prevChar) || nextChar === '.') {
        continue;
      }
      if (isValidIpv4Address(ip)) {
        ipCounts.set(ip, (ipCounts.get(ip) || 0) + 1);
      }
    }

    const tsMatch =
      line.match(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/) ||
      line.match(/\[(\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}[^\]]*)\]/) ||
      line.match(/^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/);
    if (tsMatch) {
      timestampSet.add(tsMatch[1] || tsMatch[0]);
    }

    const isSshFail =
      /failed password|authentication failure|invalid user|failed publickey|connection closed by authenticating user|sshd.*(?:failed|invalid)/i.test(
        line,
      );
    const isHttp429 = /(?:"\s+429(?:\s|$)|\s429(?:\s|$)|too many requests|rate limit exceeded)/i.test(line);
    const isHttp4xx =
      /(?:"\s+(?:400|401|403|404|405|406|408|409|410|413|414|415|422)\b|\s(?:400|401|403|404|405|406|408|409|410|413|414|415|422)(?:\s|$))/i.test(
        line,
      );
    const isSuccess =
      /accepted (?:password|publickey)|session opened for user|(?:"\s+(?:200|201|204|301|302|304)\b)/i.test(
        line,
      );

    if (isSshFail) {
      sshAuthFailures++;
    }
    if (isHttp429) {
      http429RateLimits++;
    }
    if (isHttp4xx) {
      http4xxErrors++;
    }
    if (isSuccess && !isSshFail && !isHttp429 && !isHttp4xx) {
      successfulEvents++;
    }

    const probeMatch = line.match(/"(?:GET|POST|HEAD|PUT|DELETE|PATCH)\s+([^\s"]+)/i);
    if (probeMatch && /(\.env|wp-login|wp-admin|phpmyadmin|\.git|etc\/passwd|admin|login)/i.test(probeMatch[1])) {
      pathSet.add(probeMatch[1]);
    }
  }

  const topIps = [...ipCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const ipAnnotations: LogIpAnnotation[] = topIps.map(([ip, count]) => {
    const info = classifyLogIp(ip);
    return { ip, count, category: info.category, tag: info.tag };
  });
  const hasSyntheticTestNetIps = ipAnnotations.some((a) => a.category === 'SYNTHETIC_TEST_NET');

  return {
    lineCount: lines.length,
    sshAuthFailures,
    http4xxErrors,
    http429RateLimits,
    successfulEvents,
    failedAuthCount: sshAuthFailures + http4xxErrors + http429RateLimits,
    topIps,
    ipAnnotations,
    hasSyntheticTestNetIps,
    timestamps: [...timestampSet].slice(0, 8),
    suspiciousPaths: [...pathSet].slice(0, 8),
  };
}
