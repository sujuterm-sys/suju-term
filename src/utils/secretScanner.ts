export interface SecretMatch {
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  matchedSnippet: string;
  lineNumber: number;
  description: string;
}

const SECRET_PATTERNS: Array<{
  name: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  regex: RegExp;
  description: string;
}> = [
  {
    name: 'AWS Access Key ID',
    severity: 'HIGH',
    regex: /\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/g,
    description: 'AWS IAM Access Key ID detected (CWE-798)',
  },
  {
    name: 'AWS Secret Access Key',
    severity: 'CRITICAL',
    regex: /(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    description: 'AWS Secret Access Key detected (CWE-798)',
  },
  {
    name: 'Google API / Gemini Key',
    severity: 'CRITICAL',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    description: 'Google Cloud / Gemini API Key (CWE-798)',
  },
  {
    name: 'GitHub Personal Access Token (PAT)',
    severity: 'CRITICAL',
    regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    description: 'GitHub Personal Access Token (CWE-798)',
  },
  {
    name: 'OpenAI API Key',
    severity: 'CRITICAL',
    regex: /\bsk-[A-Za-z0-9\-_]{20,}\b/g,
    description: 'OpenAI API Secret Key (CWE-798)',
  },
  {
    name: 'Groq API Key',
    severity: 'CRITICAL',
    regex: /\bgsk_[A-Za-z0-9]{40,}\b/g,
    description: 'Groq API Key (CWE-798)',
  },
  {
    name: 'Slack Bot / User Token',
    severity: 'HIGH',
    regex: /\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/g,
    description: 'Slack API Token (CWE-798)',
  },
  {
    name: 'Stripe Secret Key',
    severity: 'CRITICAL',
    regex: /\b(rk|pk)_(live|test)_[0-9a-zA-Z]{24,99}\b/g,
    description: 'Stripe API Payment Key (CWE-798)',
  },
  {
    name: 'JSON Web Token (JWT)',
    severity: 'MEDIUM',
    regex: /\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/g,
    description: 'Hardcoded JWT Bearer Token (CWE-798)',
  },
  {
    name: 'Private RSA / SSH Key Block',
    severity: 'CRITICAL',
    regex: /-----BEGIN (?:RSA|EC|OPENSSH|PRIVATE) KEY-----/g,
    description: 'Asymmetric Private Key block (CWE-798)',
  },
  {
    name: 'Generic API Key / Secret Assignment',
    severity: 'HIGH',
    regex: /\b(?:[A-Za-z0-9_]*?(?:api_?key|secret(?:_?key)?|token|password|passwd|auth_?key|access_?key|private_?key|client_?secret|bearer)[A-Za-z0-9_]*)\s*[:=]\s*(?:['"]([^'"\r\n]{8,})['"]|([^\s'"`#\r\n]{8,}))/gi,
    description: 'Generic hardcoded credential assignment (CWE-798)',
  },
];

export function scanTextForSecrets(text: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    for (const pattern of SECRET_PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.regex.exec(line)) !== null) {
        const rawSnippet = (match[1] || match[2] || match[0]).trim();
        if (
          pattern.name === 'Generic API Key / Secret Assignment' &&
          /^(?:process\.env\.|\$\{|<[^>]+>|undefined|null|true|false|changeme|example|placeholder|your[_-])/i.test(
            rawSnippet,
          )
        ) {
          if (match.index === pattern.regex.lastIndex) {
            pattern.regex.lastIndex++;
          }
          continue;
        }
        const masked =
          rawSnippet.length > 8
            ? `${rawSnippet.slice(0, 4)}...${rawSnippet.slice(-4)}`
            : '********';

        matches.push({
          type: pattern.name,
          severity: pattern.severity,
          matchedSnippet: masked,
          lineNumber: lineNum,
          description: pattern.description,
        });

        if (match.index === pattern.regex.lastIndex) {
          pattern.regex.lastIndex++;
        }
      }
    }
  }

  return matches;
}
