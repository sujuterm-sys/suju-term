# SuJu Term — Mobile-First Ethical Hacking & Cybersecurity AI Workstation

**SuJu Term** is an open-source, browser-based ethical hacking, OSINT reconnaissance, digital forensics, and multi-language coding workstation developed by **Sumit Kumar** under **SuJu Company** (`https://github.com`), styled after a 1998 classified CRT terminal.

---

## Key Capabilities

- **5-AI Free Multi-Engine Router & Full-Node Consensus (`ai-verify`, `ai-router`, `ai-keys`)**
  - Automatic profile-aware routing (`fast`, `code`, `reasoning`) with SSE streaming and deterministic failover across all 5 nodes:
    1. **Groq Cloud** (`openai/gpt-oss-120b`)
    2. **OpenRouter Free** (`openrouter/free`)
    3. **Cohere** (`command-a-03-2025`)
    4. **Cloudflare Workers AI** (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`)
    5. **Pollinations Zero-Key AI** (`openai` — `[BUILT-IN / ZERO-KEY]`)
  - **`ai-verify`**: Queries all configured/ready nodes (up to 5) in parallel for consensus verification, surfacing agreements, contradictions, and exact per-node error diagnostics.

- **OSINT, Network & Defensive Security Modules (70+ Terminal Commands)**
  - **`auto-recon <domain>`**: Orchestrates 6 cross-verified live modules (`dig`/DoH + DNSSEC, `whois`/RDAP with IANA bootstrap + exponential backoff diagnostics, `subdomains` CT/DNS verification, `header-check` 0–100 weighted scoring, `ssl-check` X.509 SAN/chain/expiry inspection, and `port-scan` top ports) with explicit 6-module accounting and evidence-locked risk synthesis.
  - **`port-scan <host>`**: Dual-stack (`A`/`AAAA`) resolution display, SSRF/DNS-rebinding pinned probing, `OPEN` / `CLOSED` / `FILTERED` / `ERROR` classification, banner & TLS handshake verification, and Edge vs. Origin attribution (`HTTP 403` on ports `8080`/`8443` behind CDN/WAF edge locked to `INFORMATIONAL`).
  - **`ssl-check <domain>`**: Direct X.509 certificate verification checking RFC 6125 wildcard/exact SANs, trust chain status (`VALID`, `SELF-SIGNED`, `UNTRUSTED_ROOT`, `EXPIRED`), and exact UTC expiration date.
  - **`whois <domain>`**: IANA RDAP bootstrap resolution with structured non-hallucinated failure diagnostics (`TIMEOUT`, `HTTP_ERROR`, `UNSUPPORTED_TLD`, `PROVIDER_FAILURE`).
  - **`headers <url>`**, **`curl-audit <url>`**, **`dir-recon <url>`**, **`sqli-audit <url>`**, **`takeover-check <domain>`**, **`cve-lookup <pkg>`**, **`secret-scan`**, **`ctf-lab`**.

- **Client-Side Digital Forensics & Local Security**
  - Browser-local **`exiftool`**, **`strings`**, **`jwt-decode`**, **`hash-crack`**, **`hash-gen`**, **`base64` / `hex` / `url`**, **`pass-audit`**, **`phish-guard`**, and **`log-hunter`**.

- **Virtual File System (VFS), `nano` Editor & 10-Language Execution**
  - Persistent LocalStorage VFS (`ls`, `cd`, `pwd`, `cat`, `mkdir`, `rm`, `nano`), WebAssembly Python (`Pyodide`), sandboxed JavaScript, Bash, and cloud compilation for C, C++, Java, Go, Rust, PHP, and Ruby.

---

## Security & SSRF Protections

All server-side probes (`/api/tools/port-scan`, `/api/tools/ssl`, `/api/tools/curl`, `/api/tools/headers`, `/api/tools/dir-recon`, `/api/tools/sqli-audit`, `/api/tools/rdap`) enforce:
- Loopback, RFC 1918 IPv4, link-local / cloud metadata (`169.254.169.254`), and IPv6 ULA/link-local/6to4/Teredo/IPv4-mapped blocking.
- Single-resolution IP pinning (DNS rebinding guard) before socket or TLS connections.
- Manual HTTP redirect inspection blocking SSRF hops before any secondary request is issued.

---

## Development & Verification

```bash
# Install dependencies
npm install

# Start development server (Express + Vite middleware on port 3000)
npm run dev

# Run TypeScript type check
npm run lint

# Run automated scanner, TLS, SSRF, RDAP, risk engine & router regression suite
npm test

# Build production frontend bundle
npm run build
```
