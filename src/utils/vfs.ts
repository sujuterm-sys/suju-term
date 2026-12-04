import type { VfsNode } from '../types/terminal.ts';

const VFS_STORAGE_KEY = 'suju_term_vfs_v1';
const VFS_MIGRATION_V2_KEY = 'suju_term_vfs_templates_v2';
const VFS_MIGRATION_V3_KEY = 'suju_term_vfs_sim_badges_v3';

export const SIMULATION_STARTER_FILES = new Set([
  'header_audit.js',
  'hash_audit.py',
  'port_check.c',
  'port_scanner_sim.py',
  'recon.sh',
  'sample_auth.log',
]);

const PORT_CHECK_C = `/*
 * [EXAMPLE / SIMULATION] Educational Template — Uses hardcoded sample data (NOT a live network probe)
 * SuJu Term — Defensive Port Exposure & Risk Matrix Analyzer (C)
 * Compile: gcc port_check.c -o port_check
 * Run:     ./port_check   (or: run port_check.c)
 */
#include <stdio.h>

typedef struct {
    int port;
    const char *service;
    const char *state;
    const char *severity;
    const char *remediation;
} PortAudit;

int main(void) {
    PortAudit checks[] = {
        {21,   "FTP",    "OPEN",     "HIGH",     "Disable cleartext FTP; migrate to SFTP"},
        {22,   "SSH",    "OPEN",     "LOW",      "Enforce Ed25519 keys + fail2ban"},
        {80,   "HTTP",   "OPEN",     "MEDIUM",   "Redirect 301 to HTTPS + enable HSTS"},
        {443,  "HTTPS",  "OPEN",     "INFO",     "TLS 1.3 active; verify CSP header"},
        {3306, "MySQL",  "FILTERED", "GOOD",     "Restricted to private subnet"},
        {6379, "Redis",  "OPEN",     "CRITICAL", "Bind 127.0.0.1 and set requirepass"}
    };

    int count = (int)(sizeof(checks) / sizeof(checks[0]));
    int criticals = 0;

    printf("[SuJu C-Audit] Evaluating %d host service bindings...\\n", count);
    printf("PORT   SERVICE  STATE     RISK      REMEDIATION\\n");
    printf("---------------------------------------------------------------------\\n");
    for (int i = 0; i < count; i++) {
        printf("%-6d %-8s %-9s %-9s %s\\n",
               checks[i].port, checks[i].service, checks[i].state,
               checks[i].severity, checks[i].remediation);
        if (checks[i].port == 6379) criticals++;
    }
    printf("---------------------------------------------------------------------\\n");
    printf("Audit complete. Critical exposures flagged: %d\\n", criticals);
    return 0;
}
`;

const PACKET_SIM_JAVA = `/**
 * SuJu Term — Defensive Packet Header & Anomaly Simulator (Java)
 * Compile: javac PacketSim.java
 * Run:     java PacketSim   (or: run PacketSim.java)
 */
public class PacketSim {
    static class Frame {
        String srcIp;
        int dstPort;
        String flags;
        int ttl;

        Frame(String srcIp, int dstPort, String flags, int ttl) {
            this.srcIp = srcIp;
            this.dstPort = dstPort;
            this.flags = flags;
            this.ttl = ttl;
        }
    }

    public static void main(String[] args) {
        Frame[] frames = {
            new Frame("192.0.2.15", 443, "SYN", 64),
            new Frame("198.51.100.42", 22, "SYN", 52),
            new Frame("198.51.100.42", 23, "FIN+PSH+URG", 48),
            new Frame("203.0.113.77", 80, "NULL", 60)
        };

        System.out.println("[SuJu PacketSim] Analyzing simulated TCP/IP telemetry...");
        System.out.println("SRC_IP           DST_PORT  FLAGS         TTL  VERDICT");
        System.out.println("---------------------------------------------------------------");

        int anomalies = 0;
        for (Frame f : frames) {
            boolean suspicious = f.flags.contains("FIN+PSH+URG") || f.flags.equals("NULL");
            if (suspicious) anomalies++;
            String verdict = suspicious ? "[WARN] Scan signature (Xmas/Null)" : "[OK] Normal handshake";
            System.out.printf("%-16s %-9d %-13s %-4d %s%n",
                    f.srcIp, f.dstPort, f.flags, f.ttl, verdict);
        }
        System.out.println("---------------------------------------------------------------");
        System.out.println("Anomalies detected: " + anomalies);
    }
}
`;

const HASH_AUDIT_PY = `#!/usr/bin/env python3
"""
[EXAMPLE / SIMULATION] Educational Template — Uses hardcoded sample hashes (NOT a live scan)
SuJu Term — Defensive Hash Format & Password Policy Auditor (Python)
Run: python3 hash_audit.py   (or: run hash_audit.py)
"""
import hashlib
import math

SAMPLE_IDENTIFIERS = [
    ("legacy_md5", hashlib.md5(b"admin123").hexdigest()),
    ("sha256_token", hashlib.sha256(b"suju-term-1998").hexdigest()),
    ("bcrypt_cost12", "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"),
    ("argon2id", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$9q+hashvalue"),
]

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) / len(s) for ch in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())

print("[SuJu Hash Audit] Inspecting credential storage algorithms...")
print("-" * 72)
for label, val in SAMPLE_IDENTIFIERS:
    status = "WEAK (Unsalted fast digest)" if len(val) == 32 else (
        "STRONG (Adaptive KDF)" if val.startswith(("$2b$", "$argon2")) else "MODERATE (Needs KDF for passwords)"
    )
    print(f"{label:<16} len={len(val):<3} H={shannon_entropy(val):.2f}b/ch -> {status}")
print("-" * 72)
print("Recommendation: Always use Argon2id or bcrypt (cost >= 12) for passwords.")
`;

const RECON_SH = `#!/bin/bash
# [EXAMPLE / SIMULATION] Educational Template — Sample checklist script (NOT a live network scan)
# SuJu Term — Defensive Recon Checklist & VFS Audit Script
# Run: bash recon.sh   (or: run recon.sh)

TARGET="example.com"
echo "[SuJu Recon.sh] Initializing defensive workstation audit..."
echo "Operator : $(whoami)"
echo "Workdir  : $(pwd)"
echo "Target   : $TARGET"
echo "------------------------------------------------"
echo "[1/3] Workspace scripts & logs:"
ls
echo "------------------------------------------------"
echo "[2/3] Recommended live SuJu commands for $TARGET:"
echo "  -> dig $TARGET"
echo "  -> whois $TARGET"
echo "  -> subdomains $TARGET"
echo "  -> headers https://$TARGET"
echo "------------------------------------------------"
echo "[3/3] Checklist complete. Ready for authorized audit."
`;

const PORT_SCANNER_SIM_PY = `#!/usr/bin/env python3
"""
[EXAMPLE / SIMULATION] Educational Simulator — Uses hardcoded port table (NOT a live TCP scan)
SuJu Term — Educational Port State & Service Audit Simulator
Strictly for authorized lab simulation and defensive port exposure study.
"""

SIMULATED_TARGET = "lab-node.internal.test"

SIMULATED_PORT_TABLE = {
    22:   ("SSH",   "OPEN",     "OpenSSH 8.9p1",       "LOW: Enforce key-only auth & fail2ban"),
    80:   ("HTTP",  "OPEN",     "nginx 1.24.0",        "MEDIUM: Redirect HTTP -> HTTPS (HSTS)"),
    443:  ("HTTPS", "OPEN",     "nginx 1.24.0 + TLS1.3","INFO: Verify CSP & HSTS headers"),
    3306: ("MySQL", "FILTERED", "MySQL 8.0",           "GOOD: Bound to private subnet only"),
    6379: ("Redis", "OPEN",     "Redis 7.0 (no auth)", "CRITICAL: Bind 127.0.0.1 & requirepass"),
    8080: ("Proxy", "CLOSED",   "None",                "INFO: No listener active"),
}

def run_simulation(host: str):
    print(f"[SuJu Lab] Starting simulated TCP service audit for: {host}")
    print("-" * 68)
    print(f"{'PORT':<8} {'SVC':<8} {'STATE':<10} {'BANNER':<22} {'DEFENSIVE NOTE'}")
    print("-" * 68)
    open_count = 0
    critical = []
    for port in sorted(SIMULATED_PORT_TABLE):
        svc, state, banner, note = SIMULATED_TARGET_INFO = SIMULATED_PORT_TABLE[port]
        if state == "OPEN":
            open_count += 1
        if "CRITICAL" in note:
            critical.append((port, svc, note))
        print(f"{port:<8} {svc:<8} {state:<10} {banner:<22} {note}")
    print("-" * 68)
    print(f"Summary: {open_count} open simulated ports | {len(critical)} critical exposure(s)")
    for port, svc, note in critical:
        print(f"  [!] Action required on {port}/{svc}: {note}")

if __name__ == "__main__":
    run_simulation(SIMULATED_TARGET)
`;

const HEADER_AUDIT_JS = `/**
 * [EXAMPLE / SIMULATION] Educational Template — Evaluates sample headers (NOT a live HTTP request)
 * SuJu Term — Defensive HTTP Security Header Audit Script
 * Evaluates a sample response header map against OWASP Secure Headers guidelines.
 */

const sampleResponseHeaders = {
  "content-type": "text/html; charset=utf-8",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "server": "Express"
};

const REQUIRED_POLICY = [
  { key: "content-security-policy", weight: 25, fix: "default-src 'self'; object-src 'none'" },
  { key: "strict-transport-security", weight: 20, fix: "max-age=63072000; includeSubDomains; preload" },
  { key: "x-frame-options", weight: 15, fix: "DENY" },
  { key: "x-content-type-options", weight: 15, fix: "nosniff" },
  { key: "referrer-policy", weight: 15, fix: "strict-origin-when-cross-origin" },
  { key: "permissions-policy", weight: 10, fix: "geolocation=(), microphone=(), camera=()" }
];

let score = 0;
console.log("[SuJu Header Audit] Evaluating sample HTTP headers...");
console.log("--------------------------------------------------");

for (const rule of REQUIRED_POLICY) {
  const value = sampleResponseHeaders[rule.key];
  if (value) {
    score += rule.weight;
    console.log("[PASS] " + rule.key + ": " + value);
  } else {
    console.log("[MISS] " + rule.key + " -> Recommended: " + rule.fix);
  }
}

if (sampleResponseHeaders["server"] || sampleResponseHeaders["x-powered-by"]) {
  console.log("[WARN] Information disclosure header present ('server' / 'x-powered-by'). Suppress in prod.");
}

console.log("--------------------------------------------------");
console.log("Final Security Header Score: " + score + "/100");
`;

const SAMPLE_AUTH_LOG = `# [EXAMPLE / SIMULATION] Synthetic sample auth/HTTP log using RFC 5737 TEST-NET IPs (NOT a live server capture)
2026-11-30T02:14:01Z sshd[4821]: Failed password for invalid user admin from 198.51.100.42 port 51322 ssh2
2026-11-30T02:14:03Z sshd[4821]: Failed password for invalid user admin from 198.51.100.42 port 51324 ssh2
2026-11-30T02:14:05Z sshd[4821]: Failed password for root from 198.51.100.42 port 51329 ssh2
2026-11-30T02:14:07Z sshd[4821]: Failed password for root from 198.51.100.42 port 51335 ssh2
2026-11-30T02:14:19Z nginx: 203.0.113.77 "GET /.env HTTP/1.1" 404 153 "-" "python-requests/2.31.0"
2026-11-30T02:14:21Z nginx: 203.0.113.77 "GET /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"
2026-11-30T02:14:22Z nginx: 203.0.113.77 "POST /api/login HTTP/1.1" 429 89 "-" "Mozilla/5.0"
2026-11-30T02:15:00Z sshd[4902]: Accepted publickey for deploy from 192.0.2.15 port 44108 ssh2`;

function createDefaultTemplates(now: number): Record<string, VfsNode> {
  return {
    'port_check.c': {
      name: 'port_check.c',
      type: 'file',
      content: PORT_CHECK_C,
      updatedAt: now,
    },
    'PacketSim.java': {
      name: 'PacketSim.java',
      type: 'file',
      content: PACKET_SIM_JAVA,
      updatedAt: now,
    },
    'hash_audit.py': {
      name: 'hash_audit.py',
      type: 'file',
      content: HASH_AUDIT_PY,
      updatedAt: now,
    },
    'recon.sh': {
      name: 'recon.sh',
      type: 'file',
      content: RECON_SH,
      updatedAt: now,
    },
    'port_scanner_sim.py': {
      name: 'port_scanner_sim.py',
      type: 'file',
      content: PORT_SCANNER_SIM_PY,
      updatedAt: now,
    },
    'header_audit.js': {
      name: 'header_audit.js',
      type: 'file',
      content: HEADER_AUDIT_JS,
      updatedAt: now,
    },
    'sample_auth.log': {
      name: 'sample_auth.log',
      type: 'file',
      content: SAMPLE_AUTH_LOG,
      updatedAt: now,
    },
  };
}

function createDefaultRoot(): VfsNode {
  const now = Date.now();
  return {
    name: 'root',
    type: 'dir',
    updatedAt: now,
    children: createDefaultTemplates(now),
  };
}

export function loadVfs(): VfsNode {
  try {
    const raw = localStorage.getItem(VFS_STORAGE_KEY);
    if (!raw) {
      const initial = createDefaultRoot();
      saveVfs(initial);
      localStorage.setItem(VFS_MIGRATION_V2_KEY, '1');
      return initial;
    }
    const parsed = JSON.parse(raw) as VfsNode;
    if (!parsed || parsed.type !== 'dir' || !parsed.children) {
      const initial = createDefaultRoot();
      saveVfs(initial);
      localStorage.setItem(VFS_MIGRATION_V2_KEY, '1');
      return initial;
    }
    if (!localStorage.getItem(VFS_MIGRATION_V2_KEY)) {
      const defaults = createDefaultTemplates(Date.now());
      for (const [name, node] of Object.entries(defaults)) {
        if (!parsed.children[name]) {
          parsed.children[name] = node;
        }
      }
      saveVfs(parsed);
      localStorage.setItem(VFS_MIGRATION_V2_KEY, '1');
    }
    if (!localStorage.getItem(VFS_MIGRATION_V3_KEY)) {
      const defaults = createDefaultTemplates(Date.now());
      for (const name of SIMULATION_STARTER_FILES) {
        const existing = parsed.children[name];
        if (!existing || (existing.type === 'file' && !(existing.content || '').includes('[EXAMPLE / SIMULATION]'))) {
          parsed.children[name] = defaults[name];
        }
      }
      saveVfs(parsed);
      localStorage.setItem(VFS_MIGRATION_V3_KEY, '1');
    }
    return parsed;
  } catch {
    return createDefaultRoot();
  }
}

export function saveVfs(root: VfsNode): void {
  try {
    localStorage.setItem(VFS_STORAGE_KEY, JSON.stringify(root));
  } catch {
    // Ignore storage quota errors cleanly
  }
}

export function normalizePath(cwd: string, target: string): string {
  const trimmed = target.trim();
  const base =
    trimmed.startsWith('~') || trimmed.startsWith('/')
      ? trimmed.replace(/^~\/?/, '/').replace(/^\/+/, '/')
      : `${cwd === '/' ? '' : cwd}/${trimmed}`;

  const parts = base.split('/').filter(Boolean);
  const stack: string[] = [];
  for (const part of parts) {
    if (part === '.') continue;
    if (part === '..') {
      stack.pop();
    } else {
      stack.push(part);
    }
  }
  return '/' + stack.join('/');
}

export function formatDisplayCwd(cwd: string): string {
  return cwd === '/' ? '~' : `~${cwd}`;
}

export function getNodeAtPath(root: VfsNode, absPath: string): VfsNode | null {
  if (absPath === '/' || absPath === '') return root;
  const parts = absPath.split('/').filter(Boolean);
  let curr: VfsNode = root;
  for (const part of parts) {
    if (curr.type !== 'dir' || !curr.children || !curr.children[part]) {
      return null;
    }
    curr = curr.children[part];
  }
  return curr;
}

export function cloneVfs(node: VfsNode): VfsNode {
  return JSON.parse(JSON.stringify(node)) as VfsNode;
}

export function writeFileAtPath(
  root: VfsNode,
  absPath: string,
  content: string,
): { ok: boolean; root: VfsNode; error?: string } {
  const parts = absPath.split('/').filter(Boolean);
  if (parts.length === 0) {
    return { ok: false, root, error: 'Invalid filename.' };
  }
  const fileName = parts[parts.length - 1];
  const dirParts = parts.slice(0, -1);

  const next = cloneVfs(root);
  let curr = next;
  for (const dir of dirParts) {
    if (!curr.children) curr.children = {};
    if (!curr.children[dir]) {
      return { ok: false, root, error: `Directory not found: /${dirParts.join('/')}` };
    }
    if (curr.children[dir].type !== 'dir') {
      return { ok: false, root, error: `Not a directory: ${dir}` };
    }
    curr = curr.children[dir];
  }

  if (!curr.children) curr.children = {};
  const existing = curr.children[fileName];
  if (existing && existing.type === 'dir') {
    return { ok: false, root, error: `Cannot overwrite directory: ${fileName}` };
  }

  curr.children[fileName] = {
    name: fileName,
    type: 'file',
    content,
    updatedAt: Date.now(),
  };

  saveVfs(next);
  return { ok: true, root: next };
}

export function makeDirAtPath(
  root: VfsNode,
  absPath: string,
): { ok: boolean; root: VfsNode; error?: string } {
  const parts = absPath.split('/').filter(Boolean);
  if (parts.length === 0) {
    return { ok: false, root, error: 'Provide a directory name.' };
  }
  const dirName = parts[parts.length - 1];
  const parentParts = parts.slice(0, -1);

  const next = cloneVfs(root);
  let curr = next;
  for (const dir of parentParts) {
    if (!curr.children || !curr.children[dir] || curr.children[dir].type !== 'dir') {
      return { ok: false, root, error: `Parent directory does not exist.` };
    }
    curr = curr.children[dir];
  }

  if (!curr.children) curr.children = {};
  if (curr.children[dirName]) {
    return { ok: false, root, error: `Already exists: ${dirName}` };
  }

  curr.children[dirName] = {
    name: dirName,
    type: 'dir',
    updatedAt: Date.now(),
    children: {},
  };

  saveVfs(next);
  return { ok: true, root: next };
}

export function removeNodeAtPath(
  root: VfsNode,
  absPath: string,
): { ok: boolean; root: VfsNode; error?: string } {
  const parts = absPath.split('/').filter(Boolean);
  if (parts.length === 0) {
    return { ok: false, root, error: 'Cannot remove root directory ~.' };
  }
  const targetName = parts[parts.length - 1];
  const parentParts = parts.slice(0, -1);

  const next = cloneVfs(root);
  let curr = next;
  for (const dir of parentParts) {
    if (!curr.children || !curr.children[dir] || curr.children[dir].type !== 'dir') {
      return { ok: false, root, error: `Path not found.` };
    }
    curr = curr.children[dir];
  }

  if (!curr.children || !curr.children[targetName]) {
    return { ok: false, root, error: `No such file or directory: ${targetName}` };
  }

  delete curr.children[targetName];
  saveVfs(next);
  return { ok: true, root: next };
}

export function listDirEntries(node: VfsNode): VfsNode[] {
  if (node.type !== 'dir' || !node.children) return [];
  return Object.values(node.children).sort((a, b) => {
    if (a.type !== b.type) return a.type === 'dir' ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
}
