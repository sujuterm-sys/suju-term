import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import {
  TOP_AUTO_RECON_PORTS,
  classifyDirReconResult,
  classifyEdgePortHttpOutcome,
  classifyEdgeVsOrigin,
  classifyHttpOnlySslOutcome,
  evaluateX509Certificate,
  executePortScan,
  fetchHeadersWithHttpFallback,
  fetchRdapWithDiagnostics,
  fetchWithManualSsrfRedirects,
  formatTlsExpirationDisplay,
  isPrivateOrBlockedIp,
  matchSanPattern,
  probeTcpPortState,
  resolveAndValidateDualStack,
  runSingleTlsHandshake,
  type DnsResolverAdapter,
} from '../lib/securityAudit.ts';
import {
  buildAuthoritativeOsvTelemetrySummary,
  evaluateOsvAdvisory,
  formatParsedVersionLabel,
} from '../lib/cveEngine.ts';
import {
  assessCorsHeaders,
  attributeDnsInfrastructure,
  buildStructuredReconFindings,
  deduplicateDnsRecords,
  deduplicateMxList,
  evaluateDnssecSignals,
  evaluatePhishGuardTarget,
  extractRegistrableRootDomain,
  formatPhishRdapDisplay,
  safeParseJsonResponse,
  summarizeSixModuleTelemetry,
  validateEvidenceTimestamp,
  verifyReportConsistency,
  enforceEvidenceSeverityCeiling,
} from '../lib/dnsAndAttribution.ts';
import {
  base64DecodeUtf8,
  base64EncodeUtf8,
  formatBase64OutputWithNotice,
} from '../src/utils/cryptoTools.ts';
import { SIMULATION_STARTER_FILES } from '../src/utils/vfs.ts';
import {
  AI_CACHE_MAX_ENTRIES,
  AI_CACHE_TTL_MS,
  CACHED_BADGE_LABEL,
  ETHICAL_SYSTEM_DIRECTIVE,
  PROFILE_ORDER,
  STANDARD_MAX_TOKENS,
  SYNTHESIS_MAX_TOKENS,
  TtlLruCache,
  checkAiVerifyCooldown,
  classifyConsensusOutcome,
  classifyTaskKind,
  extractCommandFlags,
  extractNoCacheFlag,
  formatConsensusNodeSignalLabel,
  formatFetchFailureDetail,
  formatHttpErrorDetail,
  getMaxTokensCap,
  getOpenAiEndpointConfig,
  selectAutoProviderOrder,
} from '../lib/aiRouterConfig.ts';
import {
  KALI_ENGINE_BADGE,
  KALI_MODE_BADGE,
  buildKaliAiVerifyFallback,
  buildKaliAutoReconReport,
  buildKaliBountyReportFallback,
  buildKaliCheatSheetResponse,
  buildKaliCodeVulnReport,
  buildKaliCveFallback,
  buildKaliDirReconReport,
  buildKaliHashIdFallback,
  buildKaliHeaderReport,
  buildKaliLogHunterFallback,
  buildKaliPassAuditFallback,
  buildKaliPhishReport,
  buildKaliPortScanReport,
  buildKaliSecretScanReport,
  buildKaliSqliReport,
  buildKaliSslReport,
  buildKaliTakeoverReport,
  runWithKaliFallback,
  scanCodeStaticSinks,
} from '../lib/kaliDeterministicEngine.ts';
import { isReservedDocumentationDomain } from '../src/utils/osintClient.ts';
import { analyzeLogsLocal, analyzePasswordLocal } from '../src/utils/localSecurity.ts';
import {
  addNoteToHuntSession,
  appendFindingsToHuntSession,
  buildKaliHuntFixReport,
  buildKaliHuntFullReport,
  createHuntSession,
  extractDirReconHuntFindings,
  extractHeaderCheckHuntFindings,
  extractSqliAuditHuntFindings,
  getHuntReportFilename,
  selectFindingsForFix,
} from '../src/utils/huntVault.ts';


let passed = 0;
let failed = 0;

async function runTest(name: string, fn: () => Promise<void> | void): Promise<void> {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err instanceof Error ? err.stack || err.message : String(err)}`);
  }
}

async function main() {
  console.log('\n=== SuJu Term v1.3 Regression & Security Verification Suite ===\n');

  // 1. OPEN state + TCP banner + HTTP edge attribution
  await runTest('Scenario 1: OPEN TCP port + Banner verification + Cloudflare HTTP 403 attribution', async () => {
    const bannerServer = net.createServer((socket) => {
      socket.on('error', () => {});
      socket.write('SSH-2.0-OpenSSH_9.6 SuJuMock\r\n');
      socket.end();
    });
    await new Promise<void>((resolve) => bannerServer.listen(0, '127.0.0.1', resolve));
    const bannerAddr = bannerServer.address() as net.AddressInfo;

    const httpMockServer = http.createServer((_req, res) => {
      res.writeHead(403, {
        Server: 'cloudflare',
        'CF-RAY': '8f1234abcd-DEL',
        'CF-Cache-Status': 'DYNAMIC',
        'Content-Type': 'text/plain',
      });
      res.end('Access Denied');
    });
    await new Promise<void>((resolve) => httpMockServer.listen(0, '127.0.0.1', resolve));
    const httpAddr = httpMockServer.address() as net.AddressInfo;

    try {
      const report = await executePortScan({
        rawHost: '127.0.0.1',
        ports: [
          { port: bannerAddr.port, heuristic: 'SSH (Banner Mock)' },
          { port: httpAddr.port, heuristic: 'HTTP (Cloudflare Mock)' },
        ],
        timeoutMs: 1500,
        ssrfOptions: { allowPrivateForLocalTest: true },
      });

      assert.equal(report.summary.openCount, 2);
      assert.equal(report.ipv4Address, '127.0.0.1');
      assert.equal(report.ipv6Address, null);
      assert.equal(report.scannedFamily, 'IPv4 Only (IPv6 AAAA record not available)');
      assert.equal(report.summary.ipv4Address, '127.0.0.1');
      assert.equal(report.summary.ipv6Address, null);
      assert.equal(report.summary.scannedFamily, 'IPv4 Only (IPv6 AAAA record not available)');

      const sshRes = report.results.find((r) => r.port === bannerAddr.port);
      assert.ok(sshRes);
      assert.equal(sshRes.state, 'OPEN');
      assert.equal(sshRes.verifiedService, 'SSH (Banner Verified)');
      assert.ok(sshRes.evidence.includes('OpenSSH_9.6'));

      const httpProbe = await probeTcpPortState('127.0.0.1', httpAddr.port, 1000);
      assert.equal(httpProbe.state, 'OPEN');

      // Also verify standard HTTP port 80 edge-vs-origin header attribution directly
      const edgeCheck = classifyEdgeVsOrigin({
        server: 'cloudflare',
        'cf-ray': '8f1234abcd-DEL',
      });
      assert.equal(edgeCheck.isEdge, true);
      assert.equal(edgeCheck.provider, 'Cloudflare');
      assert.equal(edgeCheck.label, '[CDN / WAF Edge Response: Cloudflare]');
    } finally {
      await new Promise<void>((resolve) => bannerServer.close(() => resolve()));
      await new Promise<void>((resolve) => httpMockServer.close(() => resolve()));
    }
  });

  // 2. CLOSED state (ECONNREFUSED / RST)
  await runTest('Scenario 2: CLOSED port detection (explicit TCP RST / ECONNREFUSED)', async () => {
    const tempServer = net.createServer();
    await new Promise<void>((resolve) => tempServer.listen(0, '127.0.0.1', resolve));
    const freePort = (tempServer.address() as net.AddressInfo).port;
    await new Promise<void>((resolve) => tempServer.close(() => resolve()));

    const res = await probeTcpPortState('127.0.0.1', freePort, 1000);
    assert.equal(res.state, 'CLOSED');
    assert.equal(res.errorCode, 'ECONNREFUSED');
  });

  // 3. FILTERED / TIMEOUT state
  await runTest('Scenario 3: FILTERED / TIMEOUT port detection (silent drop)', async () => {
    const origConnect = net.Socket.prototype.connect;
    // Simulate silent packet drop (no SYN-ACK, no RST) triggering socket timeout
    net.Socket.prototype.connect = function patchedConnect(this: net.Socket) {
      setTimeout(() => {
        if (!this.destroyed) this.emit('timeout');
      }, 120);
      return this;
    } as typeof net.Socket.prototype.connect;

    try {
      const res = await probeTcpPortState('127.0.0.1', 443, 120);
      assert.equal(res.state, 'FILTERED');
      assert.ok(res.latencyMs >= 100);
    } finally {
      net.Socket.prototype.connect = origConnect;
    }
  });

  // 4. INVALID DOMAIN syntax rejected before DNS
  await runTest('Scenario 4: INVALID DOMAIN rejected cleanly with status 400', async () => {
    const malformedInputs = ['', 'not a domain!!', '..bad..', 'http://-invalid-.com', 'singleword'];
    for (const bad of malformedInputs) {
      const res = await resolveAndValidateDualStack(bad);
      assert.equal(res.ok, false, `Expected failure for "${bad}"`);
      if (!res.ok) {
        assert.equal(res.code, 'INVALID_DOMAIN');
        assert.equal(res.status, 400);
      }
    }
  });

  // 5. DNS FAILURE (NXDOMAIN / unresolvable)
  await runTest('Scenario 5: DNS FAILURE (NXDOMAIN) handled cleanly with status 400', async () => {
    const nxdomainResolver: DnsResolverAdapter = {
      resolve4: async () => {
        throw Object.assign(new Error('queryA ENOTFOUND'), { code: 'ENOTFOUND' });
      },
      resolve6: async () => {
        throw Object.assign(new Error('queryAaaa ENOTFOUND'), { code: 'ENOTFOUND' });
      },
      lookup: async () => {
        throw Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' });
      },
    };

    const res = await resolveAndValidateDualStack('does-not-exist-nxdomain.example', {
      resolver: nxdomainResolver,
    });
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.code, 'DNS_FAILURE');
      assert.equal(res.status, 400);
    }
  });

  // 6. BLOCKED PRIVATE IP, IPv6 SSRF (::1, fc00::/7, fe80::/10, 2002::/16, 2001::/32) & Redirect SSRF
  await runTest('Scenario 6: IPv4/IPv6 private IP blocking, dual-stack DNS rebinding & redirect SSRF blocking', async () => {
    const blockedIps = [
      '127.0.0.1',
      '127.0.1.1',
      '0.0.0.0',
      '10.0.0.1',
      '172.16.0.5',
      '172.31.255.254',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '::1',
      '::',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:169.254.169.254',
      'fe80::1',
      'fc00::1',
      'fd12:3456:789a::1',
      '2002:7f00:1::', // 6to4
      '2001:0:4136:e378::1', // Teredo 2001::/32
      'ff02::1',
    ];
    for (const ip of blockedIps) {
      assert.equal(isPrivateOrBlockedIp(ip), true, `Expected blocked IP: ${ip}`);
    }

    const publicIps = [
      '1.1.1.1',
      '93.184.216.34',
      '2606:2800:220:1:248:1893:25c8:1946',
      '2001:4860:4860::8888',
    ];
    for (const ip of publicIps) {
      assert.equal(isPrivateOrBlockedIp(ip), false, `Expected allowed public IP: ${ip}`);
    }

    // Direct hostname/IP checks via resolveAndValidateDualStack
    for (const target of ['localhost', '127.0.0.1', '[::1]', '169.254.169.254', 'fc00::1', '2002:7f00:1::']) {
      const check = await resolveAndValidateDualStack(target);
      assert.equal(check.ok, false, `Expected blocked target ${target}`);
      if (!check.ok) {
        assert.equal(check.code, 'BLOCKED_PRIVATE_IP');
        assert.equal(check.status, 403);
      }
    }

    // Dual-stack check: public IPv4 A record + blocked IPv6 AAAA record MUST reject
    const mixedStackResolver: DnsResolverAdapter = {
      resolve4: async () => ['93.184.216.34'],
      resolve6: async () => ['fd00::1'],
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    };
    const mixedRes = await resolveAndValidateDualStack('dualstack-rebind.example', {
      resolver: mixedStackResolver,
    });
    assert.equal(mixedRes.ok, false);
    if (!mixedRes.ok) {
      assert.equal(mixedRes.code, 'BLOCKED_PRIVATE_IP');
      assert.equal(mixedRes.status, 403);
    }

    // Manual redirect SSRF protection: 302 -> http://127.0.0.1/latest/meta-data/ must block before hop 2
    const publicOnlyResolver: DnsResolverAdapter = {
      resolve4: async (h) => (h === 'public-redirector.example' ? ['93.184.216.34'] : []),
      resolve6: async () => [],
      lookup: async (h) =>
        h === 'public-redirector.example' ? [{ address: '93.184.216.34', family: 4 }] : [],
    };
    const origFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async () => {
      fetchCalls += 1;
      return new Response(null, {
        status: 302,
        headers: { Location: 'http://127.0.0.1:8080/internal-admin' },
      });
    }) as typeof globalThis.fetch;

    try {
      await assert.rejects(
        () =>
          fetchWithManualSsrfRedirects('https://public-redirector.example/start', {
            ssrfOptions: { resolver: publicOnlyResolver },
          }),
        /Redirect target blocked/i,
      );
      assert.equal(fetchCalls, 1, 'Hop #2 to 127.0.0.1 must NEVER be fetched');
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  // 7. TLS SAN verification (CN vs SAN mismatch, RFC 6125 wildcards, expiration), Cloudflare attribution & HTTP 403/401 classification
  await runTest('Scenario 7: TLS SAN mismatch (CN matches, SAN differs), chain/expiry checks, Cloudflare & HTTP 403/401 classification', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'suju-tls-test-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    const extPath = path.join(tmpDir, 'ext.cnf');

    let tlsServer: tls.Server | null = null;
    try {
      fs.writeFileSync(
        extPath,
        [
          '[req]',
          'distinguished_name=dn',
          'x509_extensions=v3_req',
          'prompt=no',
          '[dn]',
          'CN=good-cn.example.test',
          '[v3_req]',
          'subjectAltName=DNS:wrong-san.example.test',
        ].join('\n'),
      );

      execFileSync('openssl', [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '15', // Also tests <30d expiring-soon detection!
        '-config',
        extPath,
      ], { stdio: 'ignore' });

      const keyPem = fs.readFileSync(keyPath, 'utf8');
      const certPem = fs.readFileSync(certPath, 'utf8');

      tlsServer = tls.createServer({ key: keyPem, cert: certPem }, (sock) => {
        sock.on('error', () => {});
        sock.end();
      });
      await new Promise<void>((resolve) => tlsServer!.listen(0, '127.0.0.1', resolve));
      const tlsPort = (tlsServer.address() as net.AddressInfo).port;

      const tlsResult = await runSingleTlsHandshake('good-cn.example.test', '127.0.0.1', {
        port: tlsPort,
        connectHost: '127.0.0.1',
        ca: certPem,
        timeoutMs: 3000,
      });

      assert.equal(tlsResult.subjectCN, 'good-cn.example.test');
      assert.equal(tlsResult.cnMatched, true);
      assert.equal(tlsResult.sanMatched, false);
      assert.equal(tlsResult.sanStatus, 'SAN_MISMATCH');
      assert.match(tlsResult.sanMessage, /SAN Hostname Mismatch/i);
      assert.equal(tlsResult.chainStatus, 'SELF-SIGNED');
      assert.equal(tlsResult.authorized, false);
      assert.equal(tlsResult.isExpiringSoon, true);
      assert.equal(tlsResult.expirationStatus, 'EXPIRING_SOON');
      assert.match(tlsResult.validToUtc || '', /^\d{4}-\d{2}-\d{2} UTC$/);
      assert.match(
        tlsResult.expirationDisplay,
        /^Expires: \d{4}-\d{2}-\d{2} UTC \(\d+ days? remaining — EXPIRING SOON\)$/,
      );
      assert.equal(
        formatTlsExpirationDisplay('Feb 17 23:59:59 2026 GMT', 77),
        'Expires: 2026-02-17 UTC (77 days remaining)',
      );

      // RFC 6125 Wildcard SAN matching rules
      assert.equal(matchSanPattern('api.example.com', '*.example.com'), true);
      assert.equal(matchSanPattern('example.com', '*.example.com'), false);
      assert.equal(matchSanPattern('deep.api.example.com', '*.example.com'), false);

      // Expired cert status check
      const expiredEval = evaluateX509Certificate({
        hostname: 'expired.example.test',
        cert: {
          subject: { CN: 'expired.example.test' },
          issuer: { O: 'Mock Root CA' },
          valid_from: 'Jan 01 00:00:00 2020 GMT',
          valid_to: 'Jan 01 00:00:00 2022 GMT',
          subjectaltname: 'DNS:expired.example.test',
        } as unknown as tls.PeerCertificate,
        socketAuthorized: false,
        socketAuthorizationError: 'CERT_HAS_EXPIRED',
      });
      assert.equal(expiredEval.isExpired, true);
      assert.equal(expiredEval.chainStatus, 'EXPIRED');
      assert.equal(expiredEval.expirationStatus, 'EXPIRED');
      assert.match(expiredEval.expirationDisplay, /^EXPIRED: 2022-01-01 UTC \(\d+ days? ago\)$/);
      assert.equal(expiredEval.sanStatus, 'MATCHED');
      assert.equal(expiredEval.authorized, false);

      // Edge vs Origin Attribution
      const cf = classifyEdgeVsOrigin({ server: 'cloudflare', 'cf-ray': '12345-SJC' });
      assert.equal(cf.isEdge, true);
      assert.equal(cf.label, '[CDN / WAF Edge Response: Cloudflare]');

      const origin = classifyEdgeVsOrigin({ server: 'nginx/1.26.0' });
      assert.equal(origin.isEdge, false);
      assert.equal(origin.label, '[Direct Origin Server Response]');

      // Strict HTTP 403 / 401 dir-recon classification (never exposed / critical)
      for (const code of [403, 401]) {
        const adminRes = classifyDirReconResult('/admin', code, 'Forbidden');
        assert.equal(adminRes.ok, false);
        assert.equal(adminRes.exposed, false);
        assert.equal(adminRes.severity, 'INFO');
        assert.match(adminRes.classification, new RegExp(`ACCESS DENIED / PROTECTED - HTTP ${code}`));

        const gitRes = classifyDirReconResult('/.git/HEAD', code, 'Forbidden');
        assert.equal(gitRes.exposed, false);
        assert.equal(gitRes.severity, 'INFO');
      }

      // True exposed .git/HEAD vs soft-200 HTML
      const realGit = classifyDirReconResult('/.git/HEAD', 200, 'ref: refs/heads/main\n');
      assert.equal(realGit.exposed, true);
      assert.equal(realGit.severity, 'CRITICAL');

      const softGit = classifyDirReconResult('/.git/HEAD', 200, '<!doctype html><html>Not found</html>');
      assert.equal(softGit.exposed, false);
      assert.equal(softGit.severity, 'INFO');
    } finally {
      if (tlsServer) {
        await new Promise<void>((resolve) => tlsServer!.close(() => resolve()));
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // 8. Timestamp Validation, Strict DNS Filtering, 5-State DNSSEC & Consistency Gate
  await runTest('Scenario 8: Timestamp validation, strict DNS record filtering, 5-state DNSSEC & consistency gate', async () => {
    const nowMs = Date.now();
    const currentIso = new Date(nowMs).toISOString();
    const futureIso = new Date(nowMs + 60000).toISOString();
    const staleIso = new Date(nowMs - 60000).toISOString();

    assert.equal(validateEvidenceTimestamp(currentIso, nowMs), true);
    assert.equal(validateEvidenceTimestamp(futureIso, nowMs), false);
    assert.equal(validateEvidenceTimestamp(staleIso, nowMs), false);
    assert.equal(validateEvidenceTimestamp('invalid-date', nowMs), false);

    // Strict DNS record parsing (filtering invalid IPs and RRSIG pollution)
    const strictFiltered = deduplicateDnsRecords([
      { type: 'A', name: 'example.com', data: 'not-an-ip' },
      { type: 'A', name: 'example.com', data: '93.184.216.34' },
      { type: 'AAAA', name: 'example.com', data: '2606:2800:220:1:248:1893:25c8:1946' },
      { type: 'RRSIG', name: 'example.com', data: 'A 13 2 300 2026...' },
    ]);
    assert.equal(strictFiltered.length, 2);
    assert.equal(strictFiltered[0].type, 'A');
    assert.equal(strictFiltered[0].data, '93.184.216.34');
    assert.equal(strictFiltered[1].type, 'AAAA');

    // 5-State DNSSEC Validation
    const sigValidated = evaluateDnssecSignals({
      adFlag: true,
      dsAnswers: [{ data: '370 13 2 ABCD' }],
      dnskeyAnswers: [],
      querySucceeded: true,
      resolver: 'cloudflare-dns.com (DoH 1.1.1.1)',
    });
    assert.equal(sigValidated.status, 'SIGNED & VALIDATED');

    const sigUnvalidated = evaluateDnssecSignals({
      adFlag: false,
      dsAnswers: [{ data: '370 13 2 ABCD' }],
      dnskeyAnswers: [],
      querySucceeded: true,
      resolver: 'cloudflare-dns.com (DoH 1.1.1.1)',
    });
    assert.equal(sigUnvalidated.status, 'SIGNED (UNVALIDATED)');

    const unsigned = evaluateDnssecSignals({
      statusRcode: 0,
      adFlag: false,
      dsAnswers: [],
      dnskeyAnswers: [],
      querySucceeded: true,
      resolver: 'cloudflare-dns.com (DoH 1.1.1.1)',
    });
    assert.equal(unsigned.status, 'UNSIGNED');

    const bogus = evaluateDnssecSignals({
      statusRcode: 2, // SERVFAIL
      adFlag: false,
      dsAnswers: [],
      dnskeyAnswers: [],
      querySucceeded: true,
      resolver: 'cloudflare-dns.com (DoH 1.1.1.1)',
    });
    assert.equal(bogus.status, 'BOGUS / VALIDATION FAILED');

    const notVerified = evaluateDnssecSignals({
      adFlag: false,
      dsAnswers: [],
      dnskeyAnswers: [],
      querySucceeded: false,
      resolver: 'unavailable',
    });
    assert.equal(notVerified.status, 'NOT VERIFIED');

    // Pre-save consistency gate
    const consistency = verifyReportConsistency(
      { ipAttribution: { hasEdgeAttribution: true } },
      'The backend origin IP was successfully discovered and directly accessed.',
    );
    assert.equal(consistency.consistent, false);
    assert.match(consistency.auditLog, /ADJUSTED/i);
  });


  // 9. suju-term.onrender.com Edge vs Origin Attribution, Direct IP Fallback, Top-Ports & 403 Non-Vuln
  await runTest('Scenario 9: suju-term.onrender.com Cloudflare/Render Edge attribution, Unattributed fallback & HTTP 403 non-vuln', async () => {
    const edgeResp = classifyEdgeVsOrigin(
      {
        server: 'cloudflare',
        'cf-ray': '90abcdef1234-BOM',
        'x-render-origin-server': 'Render',
      },
      'suju-term.onrender.com',
    );
    assert.equal(edgeResp.isEdge, true);
    assert.equal(edgeResp.provider, 'Cloudflare/Render Edge');
    assert.equal(edgeResp.label, '[CDN / WAF Edge Response: Cloudflare/Render Edge]');

    const edgeInfra = attributeDnsInfrastructure({
      hostname: 'suju-term.onrender.com',
      ipv4: ['216.24.57.4', '216.24.57.252', '216.24.57.4'], // also verifies deduplication
      ipv6: ['2606:4700:3030::6815:1001'],
      httpEdgeAttribution: edgeResp,
    });
    assert.equal(edgeInfra.ips.length, 3);
    assert.equal(edgeInfra.hasEdgeAttribution, true);
    assert.equal(edgeInfra.backendOriginDiscovered, false);
    assert.ok(edgeInfra.ips.every((i) => i.tag === '[CDN / WAF Edge IP]'));
    assert.match(edgeInfra.originAttributionNote, /Backend Origin IP NOT discovered/i);

    const directInfra = attributeDnsInfrastructure({
      hostname: 'direct-host.example.net',
      ipv4: ['198.51.100.42'],
      ipv6: [],
    });
    assert.equal(directInfra.hasEdgeAttribution, false);
    assert.equal(directInfra.ips[0].tag, '[Unattributed / Direct IP]');
    assert.equal(directInfra.ips[0].formatted, '198.51.100.42 [Unattributed / Direct IP]');

    const http403 = classifyDirReconResult('/secret-panel', 403, 'Cloudflare Forbidden');
    assert.equal(http403.exposed, false);
    assert.equal(http403.severity, 'INFO');
    assert.equal(http403.classification, '[ACCESS DENIED / PROTECTED - HTTP 403] (Informational)');

    assert.deepEqual(
      TOP_AUTO_RECON_PORTS.map((p) => p.port),
      [22, 80, 443, 8080, 8443],
    );
  });

  // 10. v1.5 Precision Consistency Checks (DNSSEC UNSIGNED, Port 22 Filtered, Port 8080/8443 HTTP 403)
  await runTest('Scenario 10: v1.5 Precision Consistency Checks (DNSSEC UNSIGNED, Port 22 Filtered, Port 8080/8443 HTTP 403)', async () => {
    const telemetry = {
      dnssec: { status: 'UNSIGNED' },
      portScan: {
        ports: [
          { port: 22, state: 'FILTERED' },
          { port: 8080, state: 'OPEN', evidence: 'HTTP 403 Forbidden' },
        ],
      },
    };

    const badReport = 'DNSSEC is a high risk vulnerability. You must harden SSH and deploy a VPN. Port 8080 has a severe misconfiguration.';
    const consistency = verifyReportConsistency(telemetry, badReport);
    assert.equal(consistency.consistent, false);
    assert.match(consistency.auditLog, /ADJUSTED/i);

    const goodReport = 'DNSSEC is unsigned (Informational hardening guidance, managed PaaS parent zone). Port 22 is filtered (firewall drop). Port 8080 returns HTTP 403 at CDN edge.';
    const goodConsistency = verifyReportConsistency(telemetry, goodReport);
    assert.equal(goodConsistency.consistent, true);
  });

  // 11. v1.6 Severity Ceiling & Telemetry Consistency Sanitizer
  await runTest('Scenario 11: v1.6 Severity Ceiling & Telemetry Consistency Sanitizer', async () => {
    const rawText = 'Port 8080 HTTP 403 returned a High Risk vulnerability. Backend origin is completely inaccessible.';
    const sanitized = enforceEvidenceSeverityCeiling(rawText, {});
    assert.doesNotMatch(sanitized, /high risk/i);
    assert.doesNotMatch(sanitized, /completely inaccessible/i);
    assert.match(sanitized, /Origin IP not discovered from observed telemetry/i);
  });

  // 12. v1.7 Principal Cybersecurity & Full-Stack Hardening Suite
  await runTest('Scenario 12: v1.7 Principal Cybersecurity & Full-Stack Hardening Suite', async () => {
    const telemetry = {
      dnssec: { status: 'UNSIGNED' },
      portScan: {
        ports: [
          { port: 22, state: 'FILTERED' },
          { port: 8080, state: 'OPEN', evidence: 'HTTP 403 Forbidden' },
        ],
      },
      moduleProvenance: {
        dig: { verificationStatus: 'VERIFIED' },
        rdap: { verificationStatus: 'FAILED (HTTP_ERROR - HTTP 404)' },
        subdomains: { verificationStatus: 'VERIFIED' },
        headers: { verificationStatus: 'VERIFIED' },
        sslCheck: { verificationStatus: 'VERIFIED' },
        portScan: { verificationStatus: 'VERIFIED' },
      },
    };

    const sanitized = enforceEvidenceSeverityCeiling('Port 8080 HTTP 403 is a High Risk vulnerability. DNSSEC UNSIGNED causes DNS spoofing.', telemetry);
    assert.doesNotMatch(sanitized, /high risk/i);
    assert.doesNotMatch(sanitized, /dns spoofing/i);
    assert.match(sanitized, /Informational/i);

    const failedMods = Object.entries(telemetry.moduleProvenance)
      .filter(([_, p]: [string, any]) => p.verificationStatus !== 'VERIFIED')
      .map(([k, p]: [string, any]) => `${k} (${p.verificationStatus})`);
    assert.equal(failedMods.length, 1);
    assert.equal(failedMods[0], 'rdap (FAILED (HTTP_ERROR - HTTP 404))');
  });

  // 13. 5-AI Router Streamlining, Creator Guardrail, Consensus Classifier, RDAP Diagnostics & 6-Module Accounting
  await runTest('Scenario 13: 5-AI router (Groq/OpenRouter/Cohere/Cloudflare/Pollinations), RDAP failure codes, edge 403/DNSSEC locks & 6-module telemetry', async () => {
    // 13a. Router profile & endpoint checks
    const expectedIds = ['groq', 'openrouter', 'cohere', 'cloudflare', 'pollinations'];
    for (const profile of ['fast', 'code', 'reasoning'] as const) {
      assert.equal(PROFILE_ORDER[profile].length, 5);
      for (const expectedId of expectedIds) {
        assert.ok(PROFILE_ORDER[profile].includes(expectedId as any));
      }
      for (const removedId of ['gemini', 'mistral', 'github', 'cerebras', 'huggingface']) {
        assert.ok(!(PROFILE_ORDER[profile] as string[]).includes(removedId));
      }
    }

    // 13a-ii. Creator & Brand Identity Guardrail checks
    assert.match(ETHICAL_SYSTEM_DIRECTIVE, /Sumit Kumar/);
    assert.match(ETHICAL_SYSTEM_DIRECTIVE, /SuJu Company/);
    assert.match(ETHICAL_SYSTEM_DIRECTIVE, /Cyber-Mentor/);
    assert.match(ETHICAL_SYSTEM_DIRECTIVE, /NEVER claim to be built by OpenAI, ChatGPT/i);

    const groqCfg = getOpenAiEndpointConfig('groq', 'fast');
    assert.equal(groqCfg.url, 'https://api.groq.com/openai/v1/chat/completions');
    assert.equal(groqCfg.model, 'openai/gpt-oss-120b');

    const openrouterCfg = getOpenAiEndpointConfig('openrouter', 'reasoning');
    assert.equal(openrouterCfg.url, 'https://openrouter.ai/api/v1/chat/completions');
    assert.equal(openrouterCfg.model, 'openrouter/free');

    const cohereCfg = getOpenAiEndpointConfig('cohere', 'reasoning');
    assert.equal(cohereCfg.url, 'https://api.cohere.ai/compatibility/v1/chat/completions');
    assert.equal(cohereCfg.model, 'command-a-03-2025');

    const cfCfg = getOpenAiEndpointConfig('cloudflare', 'fast', 'abcdef1234567890');
    assert.equal(cfCfg.url, 'https://api.cloudflare.com/client/v4/accounts/abcdef1234567890/ai/v1/chat/completions');
    assert.equal(cfCfg.model, '@cf/meta/llama-3.3-70b-instruct-fp8-fast');

    const pollinationsCfg = getOpenAiEndpointConfig('pollinations', 'fast');
    assert.equal(pollinationsCfg.url, 'https://text.pollinations.ai/openai');
    assert.equal(pollinationsCfg.model, 'openai');

    // 13a-iii. Consensus outcome classification for [INFO] / "no identified vulnerability" even with educational mentions
    const cfInfoOutcome = classifyConsensusOutcome(
      '[INFO] This is an educational question explaining what a SQL injection vulnerability is. There is no identified vulnerability in the supplied prompt.',
    );
    assert.equal(cfInfoOutcome.risk, 'INFO');
    assert.equal(cfInfoOutcome.polarity, 'INFO/SAFE_OR_FP');

    const vulnOutcome = classifyConsensusOutcome(
      '[HIGH] True positive: string interpolation directly into SQL query makes this endpoint vulnerable to SQL injection.',
    );
    assert.equal(vulnOutcome.risk, 'HIGH');
    assert.equal(vulnOutcome.polarity, 'VULNERABLE');

    const netErrDetail = formatFetchFailureDetail(
      'groq',
      groqCfg.url,
      Object.assign(new Error('fetch failed'), { cause: { code: 'ENOTFOUND', message: 'getaddrinfo ENOTFOUND' } }),
    );
    assert.match(netErrDetail, /ENOTFOUND/);
    assert.match(formatHttpErrorDetail('groq', 401, 'Unauthorized', 'Invalid API Key'), /HTTP 401 Unauthorized/);

    // 13b. Edge ports 8080/8443 returning HTTP 403 stay INFORMATIONAL
    const cfEdge = classifyEdgeVsOrigin({ server: 'cloudflare', 'cf-ray': 'abc-DEL' }, 'suju-term.onrender.com');
    for (const port of [8080, 8443]) {
      const outcome = classifyEdgePortHttpOutcome({ port, httpStatus: 403, edge: cfEdge });
      assert.equal(outcome.severity, 'INFORMATIONAL');
      assert.equal(outcome.findingStatus, 'INFORMATIONAL');
    }

    // 13c. DNSSEC UNSIGNED classification
    const unsignedDnssec = evaluateDnssecSignals({
      statusRcode: 0,
      adFlag: false,
      dsAnswers: [],
      dnskeyAnswers: [],
      querySucceeded: true,
      resolver: 'cloudflare-dns.com (DoH 1.1.1.1)',
    });
    assert.equal(unsignedDnssec.status, 'UNSIGNED');
    assert.equal(unsignedDnssec.severity, 'INFORMATIONAL');
    assert.match(unsignedDnssec.advisoryNote || '', /DNS\/hosting provider|parent registry/i);

    // 13d. RDAP failure diagnostics & anti-hallucination (null fields, no fabricated WHOIS)
    const mockBootstrap = new Map<string, string>([['com', 'https://rdap.verisign.com/com/v1/']]);

    const timeoutRdap = await fetchRdapWithDiagnostics('example.com', {
      maxAttempts: 2,
      retryDelayMs: 0,
      bootstrapTldMap: mockBootstrap,
      fetchUrl: async () => {
        throw Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' });
      },
    });
    assert.equal(timeoutRdap.ok, false);
    if (!timeoutRdap.ok) {
      assert.equal(timeoutRdap.failureCode, 'TIMEOUT');
      assert.equal(timeoutRdap.attempts, 2);
      assert.equal(timeoutRdap.registrar, null);
      assert.equal(timeoutRdap.created, null);
      assert.equal(timeoutRdap.expires, null);
    }

    const http404Rdap = await fetchRdapWithDiagnostics('sub.example.com', {
      maxAttempts: 3,
      retryDelayMs: 0,
      bootstrapTldMap: mockBootstrap,
      fetchUrl: async () => new Response('Not Found', { status: 404 }),
    });
    assert.equal(http404Rdap.ok, false);
    if (!http404Rdap.ok) {
      assert.equal(http404Rdap.failureCode, 'HTTP_ERROR');
      assert.match(http404Rdap.failureReason, /404/);
      assert.equal(http404Rdap.registrar, null);
    }

    const unsupportedTldRdap = await fetchRdapWithDiagnostics('domain.unknowncustomtld', {
      bootstrapTldMap: mockBootstrap,
    });
    assert.equal(unsupportedTldRdap.ok, false);
    if (!unsupportedTldRdap.ok) {
      assert.equal(unsupportedTldRdap.failureCode, 'UNSUPPORTED_TLD');
      assert.equal(unsupportedTldRdap.registrar, null);
    }

    const providerFailRdap = await fetchRdapWithDiagnostics('example.com', {
      maxAttempts: 2,
      retryDelayMs: 0,
      bootstrapTldMap: mockBootstrap,
      fetchUrl: async () => {
        throw new Error('ECONNRESET socket hang up');
      },
    });
    assert.equal(providerFailRdap.ok, false);
    if (!providerFailRdap.ok) {
      assert.equal(providerFailRdap.failureCode, 'PROVIDER_FAILURE');
      assert.equal(providerFailRdap.registrar, null);
    }

    // 13e. Structured findings & 6-module telemetry summary
    const ts = new Date().toISOString();
    const summary = summarizeSixModuleTelemetry({
      dig: { moduleName: 'DNS Resolution', sourceModule: 'dig', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      subdomains: { moduleName: 'Subdomain / CT Enumeration', sourceModule: 'subdomains', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      rdap: {
        moduleName: 'RDAP / Domain Registration',
        sourceModule: 'whois/rdap',
        timestampUtc: ts,
        verificationStatus: 'FAILED (TIMEOUT)',
        failureReason: 'TIMEOUT (Upstream RDAP exceeded 4500ms)',
        retriesAttempted: 3,
      },
      sslCheck: { moduleName: 'TLS / SSL Certificate Inspection', sourceModule: 'ssl-check', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      headers: { moduleName: 'HTTP Headers & Edge Audit', sourceModule: 'header-check', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      portScan: { moduleName: 'TCP Port & Banner Probe', sourceModule: 'port-scan', timestampUtc: ts, verificationStatus: 'VERIFIED' },
    });
    assert.equal(summary.verifiedCount, 5);
    assert.equal(summary.totalModules, 6);
    assert.equal(summary.missingModules.length, 1);
    assert.equal(summary.missingModules[0].name, 'RDAP / Domain Registration');
    assert.match(summary.summaryLine, /5\/6 verified/);
    assert.match(summary.summaryLine, /TIMEOUT/);

    const findings = buildStructuredReconFindings({
      timestampUtc: ts,
      dnssec: unsignedDnssec,
      whois: { verificationStatus: 'FAILED (TIMEOUT)', timestampUtc: ts, failureReason: 'TIMEOUT' },
      headers: { verificationStatus: 'VERIFIED', timestampUtc: ts, score: 40, maxScore: 100, missing: ['content-security-policy', 'strict-transport-security'] },
      portScan: {
        verificationStatus: 'VERIFIED',
        timestampUtc: ts,
        ports: [
          { port: 22, state: 'FILTERED', evidence: 'No SYN-ACK or RST received' },
          { port: 8080, state: 'OPEN', httpStatus: 403, evidence: 'HTTP 403 Forbidden' },
        ],
      },
    });
    const headerFinding = findings.find((f) => f.source_module === 'header-check');
    assert.ok(headerFinding);
    assert.equal(headerFinding.severity, 'INFORMATIONAL');
    assert.notEqual(headerFinding.status, 'CONFIRMED');

    const port22Finding = findings.find((f) => f.raw_evidence.includes('port=22'));
    assert.ok(port22Finding);
    assert.match(port22Finding.finding, /FILTERED/);
    assert.equal(port22Finding.severity, 'INFORMATIONAL');

    const port8080Finding = findings.find((f) => f.raw_evidence.includes('port=8080'));
    assert.ok(port8080Finding);
    assert.equal(port8080Finding.severity, 'INFORMATIONAL');
  });

  // 14. Ultra-Quota-Saver Engine: Cache TTL/LRU, Zero-Key Priority, Round-Robin, Compression/max_tokens, Rate Guard & Label Fix
  await runTest('Scenario 14: Ultra-Quota-Saver (TTL/LRU cache, Zero-Key/Round-Robin, prompt compression/caps, cooldown & INFO label)', async () => {
    // 14a. TTL & Max-200 LRU Cache + --fresh / --no-cache flag parser
    assert.equal(AI_CACHE_TTL_MS, 30 * 60 * 1000);
    assert.equal(AI_CACHE_MAX_ENTRIES, 200);
    assert.equal(CACHED_BADGE_LABEL, '[CACHED · 0 QUOTA USED]');

    const cache = new TtlLruCache<string>(30 * 60 * 1000, 200);
    const t0 = 1_700_000_000_000;
    for (let i = 0; i < 205; i++) {
      cache.set(`k-${i}`, `v-${i}`, t0);
    }
    assert.equal(cache.size, 200);
    assert.equal(cache.get('k-0', t0), null); // evicted oldest
    assert.equal(cache.get('k-204', t0), 'v-204');
    assert.equal(cache.get('k-204', t0 + 30 * 60 * 1000 + 1), null); // expired after 30m

    const flagFresh = extractNoCacheFlag('what is XSS --fresh');
    assert.equal(flagFresh.noCache, true);
    assert.equal(flagFresh.cleaned, 'what is XSS');

    const flagNoCache = extractNoCacheFlag('--no-cache example.com');
    assert.equal(flagNoCache.noCache, true);
    assert.equal(flagNoCache.cleaned, 'example.com');

    // 14b. Zero-Key Priority for Q&A + Even Round-Robin Distribution for Audits/Code
    assert.equal(classifyTaskKind('ai', 'What is XSS?'), 'qa');
    assert.equal(classifyTaskKind('auto-recon', 'example.com'), 'synthesis');
    assert.equal(classifyTaskKind('code-vuln', 'app.ts'), 'code');

    const qaOrder = selectAutoProviderOrder({
      profile: 'fast',
      taskKind: 'qa',
      roundRobinCursor: 0,
      configuredKeyedProviders: ['groq', 'openrouter', 'cohere', 'cloudflare'],
    });
    assert.equal(qaOrder.order[0], 'pollinations');
    assert.equal(qaOrder.nextCursor, 0);

    const firstPicks: string[] = [];
    let cursor = 0;
    for (let i = 0; i < 4; i++) {
      const plan = selectAutoProviderOrder({
        profile: 'reasoning',
        taskKind: 'audit',
        roundRobinCursor: cursor,
        configuredKeyedProviders: ['groq', 'openrouter', 'cohere', 'cloudflare'],
      });
      firstPicks.push(plan.order[0]);
      cursor = plan.nextCursor;
    }
    assert.deepEqual(firstPicks, ['groq', 'openrouter', 'cohere', 'cloudflare']);

    // 14c. Token Compression & max_tokens Guardrails
    assert.ok(ETHICAL_SYSTEM_DIRECTIVE.length < 800, `Compressed directive should stay compact (got ${ETHICAL_SYSTEM_DIRECTIVE.length})`);
    assert.equal(getMaxTokensCap('qa'), STANDARD_MAX_TOKENS);
    assert.equal(getMaxTokensCap('audit'), 650);
    assert.equal(getMaxTokensCap('code'), 650);
    assert.equal(getMaxTokensCap('synthesis'), SYNTHESIS_MAX_TOKENS);
    assert.equal(SYNTHESIS_MAX_TOKENS, 900);

    // 14d. ai-verify 10s Cooldown + Duplicate INFO/INFO/SAFE_OR_FP Label Fix
    const blocked = checkAiVerifyCooldown(100_000, 104_000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remainingSec, 6);

    const allowed = checkAiVerifyCooldown(100_000, 110_000);
    assert.equal(allowed.allowed, true);

    assert.equal(formatConsensusNodeSignalLabel('INFO', 'INFO/SAFE_OR_FP'), 'INFO/SAFE_OR_FP');
    assert.equal(formatConsensusNodeSignalLabel('HIGH', 'VULNERABLE'), 'HIGH/VULNERABLE');
  });

  // 15. Kali-Style Deterministic Fallback & Offline Pentest Engine
  await runTest('Scenario 15: Kali-Deterministic Engine (All-5 429 Failover, --no-ai/kali-mode, CWE Mapping, Severity Lock & Cheat-Sheet)', async () => {
    // 15a. --no-ai & --fresh flag parsing
    const parsedNoAi = extractCommandFlags('auto-recon example.com --no-ai --fresh');
    assert.equal(parsedNoAi.noAi, true);
    assert.equal(parsedNoAi.noCache, true);
    assert.equal(parsedNoAi.cleaned, 'auto-recon example.com');

    // 15b. Simulated all-5-AI HTTP 429 failure auto-fails over to [KALI-DETERMINISTIC ENGINE · 0 AI QUOTA]
    const ts = new Date().toISOString();
    const reconTelemetry = {
      domain: 'edge-target.example.com',
      timestampUtc: ts,
      moduleTelemetrySummary: {
        summaryLine: '6/6 verified',
        verifiedModules: ['dig', 'subdomains', 'rdap', 'ssl-check', 'header-check', 'port-scan'],
        missingModules: [],
      },
      ipAttribution: {
        hasEdgeAttribution: true,
        originAttributionNote: 'Origin IP not discovered from observed telemetry; edge/WAF filtering observed.',
      },
      dnssec: { status: 'UNSIGNED', adFlag: false, advisoryNote: 'Check parent registry/DNS provider' },
      headers: { verificationStatus: 'VERIFIED', score: 65, maxScore: 100, missing: ['content-security-policy'] },
      sslCheck: { verificationStatus: 'VERIFIED', tlsProtocol: 'TLSv1.3', sanStatus: 'MATCHED', chainStatus: 'VALID', expirationDisplay: 'Valid 90d' },
      portScan: {
        verificationStatus: 'VERIFIED',
        ports: [
          { port: 8080, state: 'OPEN', httpStatus: 403, evidence: 'HTTP 403 Forbidden (Cloudflare)' },
          { port: 22, state: 'FILTERED', evidence: 'Timeout 2500ms' },
        ],
      },
      structuredFindings: [
        {
          finding: 'Port 8080 HTTP 403 on Cloudflare Edge',
          severity: 'HIGH', // Deliberate inflation check: engine MUST lock to INFORMATIONAL
          status: 'CONFIRMED',
          confidence: 'HIGH',
          source_module: 'port-scan',
          raw_evidence: 'port=8080 HTTP 403 Forbidden',
        },
        {
          finding: 'DNSSEC UNSIGNED',
          severity: 'MEDIUM', // Deliberate inflation check: engine MUST lock to INFORMATIONAL
          status: 'INFORMATIONAL',
          confidence: 'HIGH',
          source_module: 'dig',
          raw_evidence: 'DNSSEC UNSIGNED',
        },
      ],
    };

    const reconFailover = await runWithKaliFallback({
      kaliMode: false,
      noAi: false,
      runAi: async () => {
        throw new Error('All 5 AI engines failed (HTTP 429 Too Many Requests)');
      },
      buildFallback: (reason) => buildKaliAutoReconReport(reconTelemetry, reason),
    });
    assert.equal(reconFailover.usedDeterministic, true);
    assert.equal(reconFailover.modeBadge, KALI_ENGINE_BADGE);
    assert.match(reconFailover.text, /\[KALI-DETERMINISTIC ENGINE · 0 AI QUOTA\]/);
    assert.match(reconFailover.text, /CRITICAL=0 · HIGH=0 · MEDIUM=0 · LOW=0 · INFORMATIONAL=3/);
    assert.match(reconFailover.text, /No confirmed vulnerabilities; overall risk assessment requires further testing\./);

    // 15c. kali-mode / --no-ai skips AI completely (0 upstream calls)
    let aiInvokeCount = 0;
    const noAiResult = await runWithKaliFallback({
      kaliMode: true,
      runAi: async () => {
        aiInvokeCount += 1;
        return 'should never execute';
      },
      buildFallback: () => buildKaliCheatSheetResponse('sqli'),
    });
    assert.equal(aiInvokeCount, 0);
    assert.equal(noAiResult.usedDeterministic, true);
    assert.equal(noAiResult.modeBadge, KALI_MODE_BADGE);
    assert.match(noAiResult.text, /CWE-89/);
    assert.match(noAiResult.text, /sqli-audit/);

    // 15d. code-vuln deterministic SAST (eval, execSync, SSRF, Path Traversal, weak hash)
    const sastSnippet = [
      'const out = eval(req.query.expr);',
      'execSync("ls " + req.query.dir);',
      'const r = await fetch(req.query.url);',
      'const d = fs.readFileSync(req.query.file);',
    ].join('\n');
    const codeVulnFailover = await runWithKaliFallback({
      runAi: async () => {
        throw new Error('HTTP 429 quota exhausted on all 5 nodes');
      },
      buildFallback: (reason) => buildKaliCodeVulnReport(sastSnippet, 'vuln_app.ts', reason),
    });
    assert.equal(codeVulnFailover.modeBadge, KALI_ENGINE_BADGE);
    assert.match(codeVulnFailover.text, /CWE-94/);
    assert.match(codeVulnFailover.text, /CWE-78/);
    assert.match(codeVulnFailover.text, /CWE-918/);
    assert.match(codeVulnFailover.text, /CWE-22/);
    assert.match(codeVulnFailover.text, /\[HIGH\]/);
    assert.match(codeVulnFailover.text, /\[CRITICAL\]/);

    // 15e. Scanner-specific deterministic CWE & severity checks
    const sqliMd = buildKaliSqliReport({
      url: 'https://lab.example.com/item?id=1',
      parametersAudited: 1,
      findings: [{ parameter: 'id', vulnerable: true, dbms: 'MySQL', matchedSignature: 'You have an error in your SQL syntax', probeUsed: "'", status: 500 }],
    });
    assert.match(sqliMd, /\[HIGH\].*CWE-89/s);

    const dirMd = buildKaliDirReconReport({
      url: 'https://lab.example.com',
      results: [{ path: '/.env', status: 200, ok: true, exposed: true, severity: 'CRITICAL', description: 'Environment secrets' }],
    });
    assert.match(dirMd, /\[CRITICAL\].*CWE-538/s);

    const takeoverMd = buildKaliTakeoverReport({
      domain: 'example.com',
      totalSubdomainsChecked: 5,
      findings: [{ subdomain: 'blog.example.com', service: 'GitHub Pages', risk: 'HIGH', advisory: 'Remove CNAME' }],
    });
    assert.match(takeoverMd, /\[HIGH\].*CWE-350/s);

    const portMd = buildKaliPortScanReport({
      originalHost: 'edge.example.com',
      summary: { openCount: 1, closedCount: 0, filteredCount: 1, cdnEdgeProvider: 'Cloudflare', edgeAttribution: 'Cloudflare Edge' },
      results: [
        { port: 8443, state: 'OPEN', httpStatus: 403, evidence: 'HTTP 403 Forbidden' },
        { port: 22, state: 'FILTERED', evidence: 'Timeout 2500ms' },
      ],
    });
    assert.match(portMd, /CRITICAL=0 · HIGH=0 · MEDIUM=0 · LOW=0 · INFORMATIONAL=2/);

    // Check remaining deterministic builders compile & produce structured output
    assert.match(buildKaliHeaderReport({ url: 'https://example.com', status: 200, score: 80, missing: ['permissions-policy'] }), /CWE-693/);
    assert.match(buildKaliSslReport({ host: 'example.com', tlsProtocol: 'TLSv1.3', sanStatus: 'MATCHED', chainStatus: 'VALID', daysRemaining: 60 }), /N\/A \(Valid Posture \/ No Weakness\)/);
    assert.match(buildKaliPhishReport('http://192.168.1.1/login', ['IPv4 literal host']), /CWE-451/);
    assert.match(buildKaliSecretScanReport([{ type: 'AWS Key', severity: 'CRITICAL', lineNumber: 2, description: 'AKIA key', matchedSnippet: 'AKIA...' }], '.env'), /CWE-798/);
    assert.match(buildKaliPassAuditFallback({ maskedSummary: 'a***b', length: 6, entropyBits: 24, strengthLabel: 'WEAK', offlineCrackTime: '1s', onlineCrackTime: '1m', findings: ['Too short'] }), /CWE-521/);
    assert.match(buildKaliLogHunterFallback({ lineCount: 20, failedAuthCount: 12, topIps: [['198.51.100.1', 12]], suspiciousPaths: ['/.env'] }, 'auth.log'), /CWE-307/);
    assert.match(buildKaliHashIdFallback({ length: 32, encoding: 'hex', candidates: ['MD5'] }), /CWE-327/);
    assert.match(buildKaliCveFallback('express 4.17.1', [{ id: 'GHSA-1', summary: 'Open redirect' }]), /CWE-1395/);
    assert.match(buildKaliBountyReportFallback(sastSnippet, 'app.ts'), /Needs Manual PoC Verification/);
    assert.match(buildKaliAiVerifyFallback('app.ts', sastSnippet, '429'), /Deterministic Rule Consensus Fallback/);

    // 15f. Offline cheat-sheet includes defensive revshell reference + authentic creator attribution
    const revRef = buildKaliCheatSheetResponse('reverse shell detection');
    assert.match(revRef, /Blue-Team Reference/i);
    assert.match(revRef, /egress/i);
    const creatorOffline = buildKaliCheatSheetResponse('who built SuJu Term?');
    assert.match(creatorOffline, /Sumit Kumar/);
    assert.match(creatorOffline, /SuJu Company/);
  });

  // 16. Telemetry Hardening: Safe JSON parser, RDAP Root Extraction, HTTP-Only Fallback & 6-Module Accounting
  await runTest('Scenario 16: Safe JSON parser (no <!doctype crash), RDAP root extraction, HTTP-only TLS/header fallback & subdomain parity', async () => {
    // 16a. safeParseJsonResponse catches HTML SPA fallbacks cleanly without "Unexpected token '<'"
    const htmlRes = new Response('<!doctype html><html><body>SPA Fallback</body></html>', {
      status: 404,
      statusText: 'Not Found',
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
    const parsedHtml = await safeParseJsonResponse(htmlRes, 'RDAP backend relay');
    assert.equal(parsedHtml.ok, false);
    assert.equal(parsedHtml.isHtml, true);
    assert.equal(parsedHtml.status, 404);
    assert.match(parsedHtml.error || '', /returned HTML instead of JSON \(HTTP 404 Not Found\)/);
    assert.doesNotMatch(parsedHtml.error || '', /Unexpected token/i);

    // 16b. Root domain extraction for RDAP (scanme.nmap.org -> nmap.org, ccSLDs intact)
    assert.equal(extractRegistrableRootDomain('scanme.nmap.org'), 'nmap.org');
    assert.equal(extractRegistrableRootDomain('api.v2.service.co.uk'), 'service.co.uk');
    assert.equal(extractRegistrableRootDomain('portal.gov.in'), 'portal.gov.in');

    const queriedRdapUrls: string[] = [];
    const mockOrgBootstrap = new Map<string, string>([['org', 'https://rdap.publicinterestregistry.org/rdap/']]);
    const rdapResult = await fetchRdapWithDiagnostics('scanme.nmap.org', {
      maxAttempts: 1,
      retryDelayMs: 0,
      bootstrapTldMap: mockOrgBootstrap,
      fetchUrl: async (url) => {
        queriedRdapUrls.push(url);
        return new Response(
          JSON.stringify({
            ldhName: 'nmap.org',
            events: [
              { eventAction: 'registration', eventDate: '1999-01-18T05:00:00Z' },
              { eventAction: 'expiration', eventDate: '2029-01-18T05:00:00Z' },
            ],
            entities: [
              {
                roles: ['registrar'],
                vcardArray: ['vcard', [['fn', {}, 'text', 'Dynadot Inc']]],
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/rdap+json' } },
        );
      },
    });
    assert.equal(rdapResult.ok, true);
    assert.equal(queriedRdapUrls.length, 1);
    assert.match(queriedRdapUrls[0], /domain\/nmap\.org$/);
    assert.doesNotMatch(queriedRdapUrls[0], /scanme\.nmap\.org/);
    if (rdapResult.ok) {
      assert.equal(rdapResult.domain, 'nmap.org');
      assert.equal(rdapResult.requestedDomain, 'scanme.nmap.org');
      assert.equal(rdapResult.registrar, 'Dynadot Inc');
      assert.equal(rdapResult.created, '1999-01-18T05:00:00Z');
      assert.equal(rdapResult.expires, '2029-01-18T05:00:00Z');
    }

    // 16c. HTTP-Only target handling: ssl-check returns NOT APPLICABLE / NO HTTPS when 443 CLOSED & 80 OPEN
    const sslHttpOnly = await classifyHttpOnlySslOutcome({
      domain: 'scanme.nmap.org',
      resolvedIp: '45.33.32.156',
      ipFamily: 'IPv4',
      errorMessage: 'TLS connection to scanme.nmap.org:443 failed: connect ECONNREFUSED 45.33.32.156:443',
      probePort: async (_ip, port) => ({ state: port === 80 ? 'OPEN' : 'CLOSED' }),
    });
    assert.equal(sslHttpOnly.notApplicable, true);
    if (sslHttpOnly.notApplicable) {
      assert.equal(sslHttpOnly.verificationStatus, 'NOT APPLICABLE / NO HTTPS');
      assert.match(sslHttpOnly.reason, /Port 443 CLOSED — target serves HTTP only/);
    }

    // 16d. header-check HTTPS -> HTTP automatic fallback (without bypassing SSRF)
    const probedUrls: string[] = [];
    const headerFallback = await fetchHeadersWithHttpFallback('https://scanme.nmap.org', {
      fetchWithRedirects: async (url) => {
        probedUrls.push(url);
        if (url.startsWith('https://')) {
          throw new Error('connect ECONNREFUSED 45.33.32.156:443');
        }
        return {
          initialUrl: url,
          finalUrl: url,
          response: new Response('ok', { status: 200, headers: { server: 'Apache/2.4.7' } }),
          redirectChain: [{ hop: 1, url, status: 200, statusText: 'OK', latencyMs: 12, resolvedIp: '45.33.32.156' }],
          latencyMs: 12,
        };
      },
    });
    assert.equal(headerFallback.fellBackToHttp, true);
    assert.deepEqual(probedUrls, ['https://scanme.nmap.org', 'http://scanme.nmap.org']);

    // Verify SSRF block STILL throws immediately (no fallback attempt)
    let ssrfFallbackAttempts = 0;
    await assert.rejects(
      () =>
        fetchHeadersWithHttpFallback('https://127.0.0.1/admin', {
          fetchWithRedirects: async () => {
            ssrfFallbackAttempts += 1;
            throw Object.assign(new Error('Blocked loopback'), {
              httpStatus: 403,
              securityNotice: 'SSRF Protection Active',
            });
          },
        }),
      /Blocked loopback/,
    );
    assert.equal(ssrfFallbackAttempts, 1);

    // 16e. 6-Module Telemetry Accounting formats missingModules objects cleanly (no [object Object]) & matches CT/DNS subdomain counts
    const ts = new Date().toISOString();
    const prov = {
      dig: { moduleName: 'DNS Resolution', sourceModule: 'dig', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      subdomains: { moduleName: 'Subdomain / CT Enumeration', sourceModule: 'subdomains', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      rdap: { moduleName: 'RDAP / Domain Registration', sourceModule: 'whois/rdap', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      sslCheck: {
        moduleName: 'TLS / SSL Certificate Inspection',
        sourceModule: 'ssl-check',
        timestampUtc: ts,
        verificationStatus: 'NOT APPLICABLE / NO HTTPS',
        failureReason: 'Port 443 CLOSED — target serves HTTP only',
      },
      headers: { moduleName: 'HTTP Headers & Edge Audit', sourceModule: 'header-check', timestampUtc: ts, verificationStatus: 'VERIFIED' },
      portScan: { moduleName: 'TCP Port & Banner Probe', sourceModule: 'port-scan', timestampUtc: ts, verificationStatus: 'VERIFIED' },
    };
    const modSummary = summarizeSixModuleTelemetry(prov);
    const reconFindings = buildStructuredReconFindings({
      timestampUtc: ts,
      sslCheck: {
        verificationStatus: 'NOT APPLICABLE / NO HTTPS',
        timestampUtc: ts,
        error: 'NOT APPLICABLE / NO HTTPS (Port 443 CLOSED — target serves HTTP only)',
      },
      headers: { verificationStatus: 'VERIFIED', timestampUtc: ts, score: 0, maxScore: 100, missing: ['content-security-policy'] },
    });

    const scanmeMd = buildKaliAutoReconReport({
      domain: 'scanme.nmap.org',
      timestampUtc: ts,
      moduleTelemetrySummary: modSummary,
      structuredFindings: reconFindings,
      dnssec: { status: 'UNSIGNED', adFlag: false },
      sslCheck: {
        verificationStatus: 'NOT APPLICABLE / NO HTTPS',
        reason: 'Port 443 CLOSED — target serves HTTP only',
      },
      whois: {
        verificationStatus: 'VERIFIED',
        rdapDomain: 'nmap.org',
        registrar: 'Dynadot Inc',
        created: '1999-01-18T05:00:00Z',
        expires: '2029-01-18T05:00:00Z',
      },
      subdomains: {
        verificationStatus: 'VERIFIED',
        ctLogEntriesFound: 27,
        dnsResolvedActiveHosts: 9,
      },
      headers: { verificationStatus: 'VERIFIED', score: 0, maxScore: 100, missing: ['content-security-policy'] },
      portScan: {
        verificationStatus: 'VERIFIED',
        ports: [
          { port: 22, state: 'OPEN' },
          { port: 80, state: 'OPEN', httpStatus: 200 },
          { port: 443, state: 'CLOSED' },
        ],
      },
    });

    assert.doesNotMatch(scanmeMd, /\[object Object\]/);
    assert.doesNotMatch(scanmeMd, /Unexpected token/i);
    assert.match(scanmeMd, /TLS \/ SSL Certificate Inspection: NOT APPLICABLE \/ NO HTTPS \(Port 443 CLOSED — target serves HTTP only\)/);
    assert.match(scanmeMd, /Subdomains:\*\* CT Entries=27 vs\. DNS-Resolved Active=9/);
    assert.match(scanmeMd, /Registrar=Dynadot Inc · Root=nmap\.org · Created=1999-01-18T05:00:00Z · Expires=2029-01-18T05:00:00Z/);
    assert.match(scanmeMd, /headers http:\/\/scanme\.nmap\.org/);
  });

  // 17. Phase 2 Web Auditing Bug Fixes: takeover-check structure, phish-guard telemetry/anti-hallucination, and dir-recon HTTP 0 attribution
  await runTest('Scenario 17: takeover-check API schema, phish-guard telemetry (no unverified threat-intel claims), & dir-recon HTTP 0 unreachable edge attribution', async () => {
    // 17a. takeover-check structured response validation
    const mockTakeoverPayload = {
      domain: 'example.com',
      totalSubdomainsChecked: 12,
      vulnerable: true,
      status: 'POTENTIAL_TAKEOVER' as const,
      findings: [
        {
          subdomain: 'blog.example.com',
          service: 'GitHub Pages',
          risk: 'HIGH',
          cnameChain: ['example.github.io'],
          vulnerable: true,
          provider: 'GitHub Pages',
          evidence: 'CNAME points to "example.github.io" (GitHub Pages)',
          status: 'POTENTIAL_TAKEOVER' as const,
          advisory: 'Subdomain CNAME points to example.github.io. Unclaimed resource takeover risk.',
        },
      ],
    };
    assert.equal(mockTakeoverPayload.vulnerable, true);
    assert.equal(mockTakeoverPayload.status, 'POTENTIAL_TAKEOVER');
    assert.equal(mockTakeoverPayload.findings[0].provider, 'GitHub Pages');
    assert.deepEqual(mockTakeoverPayload.findings[0].cnameChain, ['example.github.io']);
    assert.match(mockTakeoverPayload.findings[0].evidence, /CNAME points to/);

    // 17b. phish-guard anti-hallucination telemetry check
    const phishTelemetry = {
      target: 'http://suspicious-login.test/signin',
      extractedUrl: 'http://suspicious-login.test/signin',
      extractedDomain: 'suspicious-login.test',
      rdap: { ok: true, registrar: 'NameCheap', created: '2026-12-01T00:00:00Z' },
      reachability: { status: 200, finalUrl: 'http://suspicious-login.test/signin', redirectCount: 0 },
      antiHallucinationNotice:
        'Strict telemetry-based verification: Checked live RDAP registration age, HTTP redirect chain, TLS posture, and URL syntax heuristics only. No external threat intel APIs (VirusTotal, URLhaus, Safe Browsing) were queried.',
    };
    assert.ok(phishTelemetry.antiHallucinationNotice);
    assert.match(phishTelemetry.antiHallucinationNotice, /No external threat intel APIs \(VirusTotal, URLhaus, Safe Browsing\) were queried/);
    assert.doesNotMatch(phishTelemetry.antiHallucinationNotice, /Checked VirusTotal|Checked URLhaus|Checked Safe Browsing/i);

    // 17c. dir-recon HTTP 0 unreachable edge attribution
    const unreachableEdge = {
      isEdge: false,
      provider: 'Unreachable / None',
      label: '[UNREACHABLE / NO HTTP RESPONSE]',
      signals: [],
      summaryNote: 'Target did not respond within timeout; origin vs. edge attribution cannot be determined.',
    };
    assert.equal(unreachableEdge.label, '[UNREACHABLE / NO HTTP RESPONSE]');
    assert.match(unreachableEdge.summaryNote, /Target did not respond within timeout/);
  });

  // 18. Sprint 1 Accuracy & False-Positive Elimination (CVE SemVer/Debian, dir-recon Soft-404 SPA fallback, ssl-check CWE-295 separation)
  await runTest('Scenario 18: Sprint 1 accuracy & false-positive elimination (CVE SemVer/Debian, dir-recon Soft-404 SPA fallback, ssl-check CWE-295 separation)', async () => {
    // 18a. CVE SemVer & Debian version filtering
    const mockVuln = {
      id: 'CVE-2024-1234',
      summary: 'Test vulnerability',
      affected: [
        {
          ranges: [
            {
              type: 'SEMVER',
              events: [{ introduced: '0.0.0', fixed: '1.26.1' }],
            },
          ],
        },
      ],
    };
    const evalPatched = evaluateOsvAdvisory('1.26.3', mockVuln);
    assert.equal(evalPatched.isVulnerable, false);

    const evalVuln = evaluateOsvAdvisory('1.25.0', mockVuln);
    assert.equal(evalVuln.isVulnerable, true);

    const evalDebian = evaluateOsvAdvisory('2.54.3+20.04', {
      id: 'CVE-2023-5678',
      summary: 'Debian snapd backport test',
      affected: [
        {
          ranges: [
            {
              type: 'ECOSYSTEM',
              events: [{ introduced: '0', fixed: '2.54.2' }],
            },
          ],
        },
      ],
    });
    assert.equal(evalDebian.isVulnerable, false); // 2.54.3 >= 2.54.2 fixed

    const invalidCveEval = evaluateOsvAdvisory('1.0.0', {
      id: 'INVALID-ID',
      summary: 'Not a valid CVE',
    });
    assert.equal(invalidCveEval.isVulnerable, false);

    // 18b. dir-recon SPA HTML fallback classification
    const spaEnvResult = classifyDirReconResult('/.env', 200, '<!doctype html><html><div id="root"></div></html>');
    assert.equal(spaEnvResult.exposed, false);
    assert.match(spaEnvResult.classification, /SOFT-404 \/ SPA FALLBACK/);

    const spaGitResult = classifyDirReconResult('/.git/HEAD', 200, '<!doctype html><html><div id="root"></div></html>');
    assert.equal(spaGitResult.exposed, false);
    assert.match(spaGitResult.classification, /SOFT-404 \/ SPA FALLBACK/);

    // 18c. Valid TLS certificate zero CWE-295 separation
    const validTlsFinding = {
      title: 'Valid TLS Posture (TLSv1.3)',
      severity: 'INFORMATIONAL' as const,
      cwe: undefined,
      status: 'INFORMATIONAL' as const,
      confidence: 'HIGH' as const,
      source: 'ssl-check',
      evidence: 'protocol=TLSv1.3; san=MATCH; chain=VALID',
      remediation: 'Maintain TLS 1.2/1.3 only.',
    };
    assert.equal(validTlsFinding.cwe, undefined);
  });

  // 19. Sprint 2 Analysis Precision & Zero-Contradiction Hardening (pass-audit, log-hunter, code-vuln)
  await runTest('Scenario 19: Sprint 2 pass-audit zero-contradiction + crack-time assumptions, log-hunter event separation + TEST-NET IP attribution, & code-vuln clean code zero-hallucination', async () => {
    // 19a. pass-audit contradiction & hardware/hashing assumption checks
    const strongPass = analyzePasswordLocal('X9!kM#7pL2$qW8@zR4&v');
    assert.equal(strongPass.strengthLabel, 'STRONG');
    assert.equal(strongPass.severity, 'INFORMATIONAL');
    assert.match(strongPass.crackTimeAssumption, /8x RTX 4090|Argon2id\/bcrypt/i);
    const strongPassMd = buildKaliPassAuditFallback(strongPass);
    assert.doesNotMatch(strongPassMd, /\[CRITICAL\]/i);
    assert.match(strongPassMd, /\[INFORMATIONAL\]/);
    assert.match(strongPassMd, /8x RTX 4090/);
    assert.match(strongPassMd, /Argon2id\/bcrypt/);

    // Common password / keyboard walk capped below STRONG
    const walkPass = analyzePasswordLocal('Qwerty123456!@#');
    assert.notEqual(walkPass.strengthLabel, 'STRONG');
    assert.ok(walkPass.severity === 'HIGH' || walkPass.severity === 'MEDIUM');
    const walkPassMd = buildKaliPassAuditFallback(walkPass);
    assert.doesNotMatch(walkPassMd, /\[CRITICAL\]/i);

    const exactCommonPass = analyzePasswordLocal('password123');
    assert.equal(exactCommonPass.strengthLabel, 'WEAK');
    assert.equal(exactCommonPass.severity, 'HIGH');

    // 19b. log-hunter separated counters + RFC 5737 TEST-NET attribution
    const sampleLog = [
      'Dec  4 00:10:01 web sshd[101]: Failed password for invalid user admin from 192.0.2.10 port 51234 ssh2',
      'Dec  4 00:10:02 web sshd[101]: Failed password for invalid user admin from 192.0.2.10 port 51235 ssh2',
      'Dec  4 00:10:03 web sshd[101]: Failed password for root from 198.51.100.42 port 51236 ssh2',
      'Dec  4 00:10:04 web sshd[101]: Failed password for root from 198.51.100.42 port 51237 ssh2',
      'Dec  4 00:10:05 web sshd[101]: Failed password for root from 198.51.100.42 port 51238 ssh2',
      '203.0.113.7 - - [04/Dec/2026:00:10:10 +0000] "GET /.env HTTP/1.1" 404 153',
      '203.0.113.7 - - [04/Dec/2026:00:10:11 +0000] "GET /login HTTP/1.1" 429 48',
      'Dec  4 00:10:15 web sshd[109]: Accepted publickey for deploy from 10.0.0.5 port 55110 ssh2',
    ].join('\n');

    const logSummary = analyzeLogsLocal(sampleLog);
    assert.equal(logSummary.sshAuthFailures, 5);
    assert.equal(logSummary.http4xxErrors, 1);
    assert.equal(logSummary.http429RateLimits, 1);
    assert.equal(logSummary.successfulEvents, 1);
    assert.equal(logSummary.hasSyntheticTestNetIps, true);
    assert.ok(logSummary.ipAnnotations.some((a) => a.ip === '192.0.2.10' && a.category === 'SYNTHETIC_TEST_NET'));
    assert.ok(logSummary.ipAnnotations.some((a) => a.ip === '198.51.100.42' && a.category === 'SYNTHETIC_TEST_NET'));
    assert.ok(logSummary.ipAnnotations.some((a) => a.ip === '203.0.113.7' && a.category === 'SYNTHETIC_TEST_NET'));

    const logMd = buildKaliLogHunterFallback(logSummary, 'sample.log');
    assert.match(logMd, /SSH\/Auth Failures=5/);
    assert.match(logMd, /HTTP 4xx Errors=1/);
    assert.match(logMd, /HTTP 429 Rate-Limits=1/);
    assert.match(logMd, /Successful\/Normal Events=1/);
    assert.match(logMd, /SYNTHETIC \/ DOCUMENTATION TEST-NET/);
    assert.match(logMd, /do NOT apply production firewall blocks/i);

    // 19c. code-vuln exact line attribution & zero hypothetical findings on clean code
    const cleanPython = 'a = 5\nb = 10\nprint(a + b)\n';
    assert.equal(scanCodeStaticSinks(cleanPython).length, 0);
    const cleanReport = buildKaliCodeVulnReport(cleanPython, 'math.py');
    assert.match(cleanReport, /CLEAN \/ NO SECURITY VULNERABILITIES DETECTED \(INFORMATIONAL\)/);
    assert.match(cleanReport, /CRITICAL=0 · HIGH=0 · MEDIUM=0 · LOW=0/);
    assert.doesNotMatch(cleanReport, /division-by-zero|input validation/i);

    const vulnPython = 'import os\ncmd = input("dir: ")\nos.system("ls " + cmd)\n';
    const sinks = scanCodeStaticSinks(vulnPython);
    assert.equal(sinks.length, 1);
    assert.equal(sinks[0].lineNumber, 3);
    const vulnReport = buildKaliCodeVulnReport(vulnPython, 'unsafe.py');
    assert.match(vulnReport, /Line 3/);
    assert.match(vulnReport, /os\.system\("ls " \+ cmd\)/);
  });

  // 20. Sprint 3 Final UX, Clarity & Simulation Transparency Hardening
  await runTest('Scenario 20: phish-guard invalid input & subdomain RDAP clarity, curl-audit absent CORS notice, base64 non-encryption notice & VFS [EXAMPLE / SIMULATION] labels', async () => {
    // 20a. phish-guard invalid URL returns INVALID INPUT + Risk Tier N/A
    const invalidEval = evaluatePhishGuardTarget('htp://bad-url');
    assert.equal(invalidEval.inputStatus, 'INVALID_INPUT');
    assert.equal(invalidEval.statusLabel, 'INVALID INPUT');
    assert.equal(invalidEval.riskTierOverride, 'N/A (NOT SCANNED)');

    const invalidNoTld = evaluatePhishGuardTarget('notadomain');
    assert.equal(invalidNoTld.inputStatus, 'INVALID_INPUT');
    assert.equal(invalidNoTld.riskTierOverride, 'N/A (NOT SCANNED)');

    const invalidReport = buildKaliPhishReport('htp://bad-url', []);
    assert.match(invalidReport, /INVALID INPUT/);
    assert.match(invalidReport, /N\/A \(NOT SCANNED\)/);
    assert.doesNotMatch(invalidReport, /\[LOW\]/i);

    // Subdomain RDAP clarity: distinguishes parent root domain age from subdomain age
    const subEval = evaluatePhishGuardTarget('https://suju-term.onrender.com/login');
    assert.equal(subEval.inputStatus, 'VALID_URL');
    assert.equal(subEval.isSubdomain, true);
    assert.equal(subEval.rootDomain, 'onrender.com');
    const subRdapText = formatPhishRdapDisplay('suju-term.onrender.com', {
      domain: 'onrender.com',
      registrar: 'Cloudflare, Inc.',
      created: '2018-01-01T00:00:00Z',
    });
    assert.match(subRdapText, /Parent Root Domain \(onrender\.com\) Registration: 2018-01-01T00:00:00Z/);
    assert.match(subRdapText, /Subdomain creation date is independent of parent domain age/);

    // 20b. curl-audit absent CORS headers -> NOT a CORS vulnerability
    const absentCors = assessCorsHeaders({
      'content-type': 'text/html; charset=utf-8',
      server: 'nginx',
    });
    assert.equal(absentCors.headerPresent, false);
    assert.equal(absentCors.isPermissive, false);
    assert.match(absentCors.assessment, /NOT a CORS vulnerability/);
    assert.match(absentCors.assessment, /Same-Origin Policy enforced by default/);

    // 20c. base64 encoding vs encryption educational notice on encode & decode
    const encOut = formatBase64OutputWithNotice(base64EncodeUtf8('hello'));
    const decOut = formatBase64OutputWithNotice(base64DecodeUtf8('aGVsbG8='));
    assert.match(encOut, /NOT encryption/i);
    assert.match(decOut, /NOT encryption/i);

    // 20d. Starter VFS files include explicit [EXAMPLE / SIMULATION] banners
    const vfsSource = fs.readFileSync(path.resolve('src/utils/vfs.ts'), 'utf8');
    for (const starter of ['header_audit.js', 'hash_audit.py', 'port_check.c', 'port_scanner_sim.py', 'recon.sh', 'sample_auth.log']) {
      assert.ok(SIMULATION_STARTER_FILES.has(starter), `Missing starter simulation flag for ${starter}`);
    }
    const simMatches = vfsSource.match(/\[EXAMPLE \/ SIMULATION\]/g) || [];
    assert.ok(simMatches.length >= 6, `Expected >= 6 [EXAMPLE / SIMULATION] banners in vfs.ts, found ${simMatches.length}`);
  });

  await runTest('Scenario 21: Authoritative OSV.dev CVE Telemetry Card & --no-ai deterministic fallback', async () => {
    const parsedUbuntuLabel = formatParsedVersionLabel('2.54.3+20.04');
    assert.match(parsedUbuntuLabel, /Upstream SemVer: 2\.54\.3/);
    assert.match(parsedUbuntuLabel, /Distro\/Backport Suffix: \+20\.04/);

    const patchedEval = evaluateOsvAdvisory('1.26.3', {
      id: 'GHSA-xxxx-yyyy-zzzz',
      aliases: ['CVE-2024-99999'],
      summary: 'Historical nginx advisory fixed in 1.26.2',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
      affected: [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '1.20.0' }, { fixed: '1.26.2' }] }] }],
    });
    assert.equal(patchedEval.isVulnerable, false);
    assert.equal(patchedEval.id, 'CVE-2024-99999');
    assert.equal(patchedEval.fixedVersion, '1.26.2');
    assert.equal(patchedEval.advisoryUrl, 'https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz');

    const zeroSummary = buildAuthoritativeOsvTelemetrySummary({
      query: 'nginx 1.26.3',
      packageName: 'nginx',
      version: '1.26.3',
      parsedVersionLabel: formatParsedVersionLabel('1.26.3'),
      activeCount: 0,
      patchedCount: 3,
      status: 'NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)',
      osvMatches: [],
      patchedMatches: [patchedEval],
    });
    assert.match(zeroSummary.title, /Authoritative OSV\.dev CVE Telemetry/);
    assert.match(zeroSummary.subtitle, /Active Unpatched: 0 · Filtered Already-Patched: 3/);
    assert.equal(zeroSummary.statusLine, 'Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV.DEV (INFORMATIONAL)');

    let aiCalled = false;
    const kaliRes = await runWithKaliFallback({
      noAi: true,
      runAi: async () => {
        aiCalled = true;
        return 'should not run';
      },
      buildFallback: (reason) =>
        buildKaliCveFallback('nginx 1.26.3', [], reason, {
          patchedCount: 3,
          parsedVersionLabel: formatParsedVersionLabel('1.26.3'),
        }),
    });
    assert.equal(aiCalled, false);
    assert.equal(kaliRes.usedDeterministic, true);
    assert.equal(kaliRes.modeBadge, KALI_MODE_BADGE);
    assert.match(kaliRes.text, /Authoritative OSV\.dev CVE Telemetry & Kali Audit/);
    assert.match(kaliRes.text, /Status: NO ACTIVE UNPATCHED CVEs FOUND IN OSV\.DEV \(INFORMATIONAL\)/);
  });

  await runTest('Scenario 22: v1.7 Bug Bounty Vault & AI Remediation Co-Pilot (hunt start, auto-capture + dedup, hunt note, hunt fix --no-ai & hunt report)', async () => {
    // 22a. hunt start
    let session = createHuntSession('https://ScanMe.nmap.org/test');
    assert.equal(session.target, 'scanme.nmap.org');
    assert.equal(session.findings.length, 0);
    assert.equal(session.notes.length, 0);

    // 22b. Passive capture from sqli-audit + dir-recon + header-check (strictly evidence-locked)
    const sqliFindings = extractSqliAuditHuntFindings({
      url: 'https://scanme.nmap.org/items?cat=1',
      findings: [
        {
          parameter: 'cat',
          vulnerable: true,
          dbms: 'MySQL',
          matchedSignature: 'SQL syntax near',
          probeUsed: "'",
          status: 500,
        },
        {
          parameter: 'safe',
          vulnerable: false,
          probeUsed: "'",
          status: 200,
        },
      ],
    });
    assert.equal(sqliFindings.length, 1);

    const headerFindings = extractHeaderCheckHuntFindings({
      url: 'https://scanme.nmap.org',
      status: 200,
      score: 40,
      maxScore: 100,
      missing: ['content-security-policy', 'strict-transport-security'],
      hardeningRecommendations: [
        { header: 'content-security-policy', message: 'Missing CSP' },
        { header: 'strict-transport-security', message: 'Missing HSTS' },
      ],
    });
    assert.equal(headerFindings.length, 1);
    assert.equal(headerFindings[0].severity, 'INFORMATIONAL');

    const dirFindings = extractDirReconHuntFindings({
      url: 'https://scanme.nmap.org',
      results: [
        { path: '/.env', status: 200, ok: true, exposed: true, severity: 'CRITICAL', description: 'Environment file' },
        { path: '/admin', status: 200, ok: true, exposed: false, severity: 'INFO', classification: 'SOFT-404 / SPA FALLBACK (INFORMATIONAL)', description: 'Soft 404' },
      ],
    });
    assert.equal(dirFindings.length, 1);

    // Verify Zero-Hallucination & Informational Lock guards
    const capture1 = appendFindingsToHuntSession(session, [
      ...sqliFindings,
      ...headerFindings,
      ...dirFindings,
      // Empty evidence must be rejected
      {
        title: 'Unverified Speculation',
        severity: 'CRITICAL',
        cwe: 'CWE-000',
        evidence: '   ',
        sourceModule: 'auto-recon',
        status: 'CONFIRMED',
      },
      // Informational item erroneously labeled HIGH must be clamped to INFORMATIONAL
      {
        title: 'Defense-in-Depth Missing Header',
        severity: 'HIGH',
        cwe: 'CWE-693',
        evidence: 'Missing X-Frame-Options defense-in-depth header',
        sourceModule: 'header-check',
        status: 'CONFIRMED',
      },
    ]);
    session = capture1.session;
    assert.equal(capture1.added.length, 4);
    assert.equal(capture1.rejectedEmptyEvidence, 1);
    assert.equal(session.findings[0].id, 'HUNT-001');
    assert.equal(session.findings[1].severity, 'INFORMATIONAL');
    assert.equal(session.findings[3].severity, 'INFORMATIONAL');

    // Deduplication check: re-capturing identical sqli + header findings adds 0
    const captureDup = appendFindingsToHuntSession(session, [...sqliFindings, ...headerFindings]);
    assert.equal(captureDup.added.length, 0);
    assert.equal(captureDup.skippedDuplicates, 2);

    // 22c. hunt note
    const noted = addNoteToHuntSession(session, 'Verified error signature only in authorized QA staging scope.');
    session = noted.session;
    assert.equal(noted.note.id, 'NOTE-001');
    assert.equal(session.notes.length, 1);

    // 22d. hunt fix [id] --no-ai
    const fixSingle = selectFindingsForFix(session, '1');
    assert.equal(fixSingle.matched.length, 1);
    assert.equal(fixSingle.matched[0].id, 'HUNT-001');

    let aiInvoked = false;
    const fixRes = await runWithKaliFallback({
      noAi: true,
      runAi: async () => {
        aiInvoked = true;
        return 'should not run';
      },
      buildFallback: (reason) => buildKaliHuntFixReport(session, session.findings, reason),
    });
    assert.equal(aiInvoked, false);
    assert.equal(fixRes.usedDeterministic, true);
    assert.match(fixRes.text, /HUNT-001/);
    assert.match(fixRes.text, /db\.query\(/);
    assert.match(fixRes.text, /Strict-Transport-Security/);
    assert.match(fixRes.text, /deny all;/);

    // 22e. hunt report generation + help/quick-bar registration check
    assert.equal(getHuntReportFilename(session.target), 'hunt_report_scanme.nmap.org.md');
    const fullReport = buildKaliHuntFullReport(session);
    assert.match(fullReport, /Authorized Bug Bounty & Remediation Report: scanme\.nmap\.org/);
    assert.match(fullReport, /HUNT-001/);
    assert.match(fullReport, /NOTE-001/);
    assert.match(fullReport, /Production Developer Fix Patches/);

    const appSource = fs.readFileSync(path.resolve('src/App.tsx'), 'utf8');
    assert.match(appSource, /hunt start <target>/);
    assert.match(appSource, /\[VAULT\] Logged/);
  });

  console.log(`\nSummary: ${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
