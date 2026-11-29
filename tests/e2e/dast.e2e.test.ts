// tier: A — a DAST run must be verified end-to-end, NOT behind an `if (scannersRun…)`
// guard that lets the suite pass without ever scanning anything. This exercises the BUILT CLI
// (node dist/cli.js) driving the real ZAP executor (src/core/exec.ts → src/dast/zap-runner.ts)
// over HTTP against a live, local throwaway vuln-app, and asserts unconditionally that the scan
// ran and produced a finding.
//
// No Java ZAP daemon exists in this tier, so a stand-in daemon speaks the same REST contract the
// real daemon does. It is NOT a canned fixture: its report handler actively probes the live
// target (GET /search?q=<marker>) and only emits the reflected-XSS alert when the marker comes
// back unescaped — so a green test proves the session genuinely reached the local app over the
// network. Real ZAP vulnerability analysis is deferred to the compose integration tier
// (secscan-design §11); this verifies the DAST execution wiring + live local-target reachability.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AddressInfo } from 'node:net';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CLI = join(ROOT, 'dist', 'cli.js');

interface ReportJson {
  profile: string;
  counts: Record<string, number>;
  findings: { scanner: string; ruleId: string; severity: string; location?: { url?: string } }[];
  scannersRun: string[];
  scannersSkipped: { scanner: string; reason: string }[];
}

let work: string;
let vulnApp: Server;
let zapStub: Server;
let vulnPort: number;
let zapPort: number;

function listen(server: Server): Promise<number> {
  return new Promise((res) => server.listen(0, '127.0.0.1', () => res((server.address() as AddressInfo).port)));
}

function close(server: Server | undefined): Promise<void> {
  return new Promise((res) => (server ? server.close(() => res()) : res()));
}

/**
 * A throwaway intentionally-vulnerable target: GET /search?q=… reflects `q` into the HTML body
 * WITHOUT escaping (reflected XSS), mirroring e2e-targets/vuln-app's /search route. Plain node so
 * it boots without vendored dependencies.
 */
function startVulnApp(): Server {
  return createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname === '/search') {
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html><body><h1>Results for ${q}</h1></body></html>`); // unescaped == vulnerable
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body><a href="/search?q=hello">search</a></body></html>');
  });
}

/**
 * A stand-in ZAP daemon speaking the REST subset src/dast/zap-runner.ts drives. Its jsonreport
 * handler is the crux: it actively fetches the scanned target with a unique marker and only
 * reports the High reflected-XSS alert if that marker reflects unescaped — so the alert cannot
 * exist unless the live local target was genuinely reached.
 */
function startZapStub(): Server {
  let target = '';
  // An XSS payload, not a plain token: a correctly-escaping app would emit `&lt;script&gt;`,
  // so a literal match proves the target echoed it back unsanitised.
  const XSS_MARKER = '<script>zapProbe7f3a()</script>';
  return createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const path = url.pathname;
    const send = (obj: unknown): void => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(typeof obj === 'string' ? obj : JSON.stringify(obj));
    };
    if (path === '/JSON/context/action/newContext/') return send({ contextId: '1' });
    if (path.startsWith('/JSON/context/action/')) return send({ Result: 'OK' });
    if (path === '/JSON/spider/action/scan/' || path === '/JSON/ascan/action/scan/') {
      target = url.searchParams.get('url') ?? target;
      return send({ scan: '0' });
    }
    if (path === '/JSON/spider/view/status/' || path === '/JSON/ascan/view/status/') return send({ status: '100' });
    if (path === '/OTHER/core/other/jsonreport/') {
      // Actively probe the live target with a marker; reflect-unescaped == vulnerable.
      const probeUrl = `${target.replace(/\/+$/, '')}/search?q=${encodeURIComponent(XSS_MARKER)}`;
      const body = await (await fetch(probeUrl)).text();
      const alerts = body.includes(XSS_MARKER)
        ? [
            {
              pluginid: '40012',
              alert: 'Cross Site Scripting (Reflected)',
              name: 'Cross Site Scripting (Reflected)',
              riskcode: '3',
              desc: 'Reflected XSS: the q parameter is echoed into the response unescaped.',
              instances: [{ uri: probeUrl, method: 'GET', evidence: XSS_MARKER }],
            },
          ]
        : [];
      return send(JSON.stringify({ site: [{ '@name': target, alerts }] }));
    }
    res.writeHead(404);
    res.end('{}');
  });
}

// IMPORTANT: use async spawn, never spawnSync. The vuln-app and ZAP stub run as HTTP servers in
// THIS vitest process; spawnSync would block the event loop so those servers could never answer
// the CLI's requests, and the CLI's first fetch would hang until undici's 300s headersTimeout.
// Async spawn keeps the loop free so the in-process servers service the live scan.
function runCli(args: string[], env: Record<string, string> = {}): Promise<{ status: number; stdout: string; stderr: string }> {
  return new Promise((res, rej) => {
    const child = spawn('node', [CLI, ...args], { cwd: ROOT, env: { ...process.env, ...env } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('error', rej);
    child.on('close', (code) => res({ status: code ?? -1, stdout, stderr }));
  });
}

beforeAll(async () => {
  execFileSync('npm', ['run', 'build'], { cwd: ROOT, stdio: 'ignore' });
  work = mkdtempSync(join(tmpdir(), 'secscan-dast-e2e-'));
  vulnApp = startVulnApp();
  zapStub = startZapStub();
  vulnPort = await listen(vulnApp);
  zapPort = await listen(zapStub);
}, 120_000);

afterAll(async () => {
  await close(vulnApp);
  await close(zapStub);
  if (work && existsSync(work)) rmSync(work, { recursive: true, force: true });
});

describe('secscan DAST e2e (built binary drives ZAP against a live local target)', () => {
  it('runs the zap scanner against the local vuln-app and reports the reflected-XSS finding', async () => {
    const out = join(work, 'out');
    const state = join(work, 'state');
    const target = `http://127.0.0.1:${vulnPort}`;
    const dastScanners =
      `      zap: { enabled: true }\n      nuclei: { enabled: false }\n` +
      `      npm_audit: { enabled: false }\n      semgrep: { enabled: false }\n` +
      `      gitleaks: { enabled: false }\n      trivy_fs: { enabled: false }\n` +
      `      zizmor: { enabled: false }\n      checkov: { enabled: false }\n` +
      `      trivy_config: { enabled: false }\n      terraformer: { enabled: false }\n` +
      `      prowler: { enabled: false }\n      strix: { enabled: false }\n      hexstrike: { enabled: false }\n`;
    const cfg = join(work, 'dast.yaml');
    writeFileSync(
      cfg,
      `version: 1\nprofiles:\n  default:\n    target:\n      urls:\n        - ${target}\n` +
        `    allowlist:\n      hosts: ['127.0.0.1:${vulnPort}']\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown, sarif]\n` +
        // notify is disabled: with the default-enabled github_issue channel and no token, a run
        // with new findings would queue the event and exit 2 —
        // this test asserts DAST scan semantics, not notification.
        `    state_dir: ${state}\n    notify:\n      github_issue: { enabled: false }\n    scanners:\n${dastScanners}`,
      'utf8',
    );

    const r = await runCli(['run', '-c', cfg], { ZAP_API_URL: `http://127.0.0.1:${zapPort}` });

    // New findings present -> exit 1 (never 0 "clean", never 2 "error"): the scan actually ran.
    expect(r.status).toBe(1);

    const report = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;

    // Unconditional (no `if` guard): zap must have run and must NOT be in the skipped list.
    expect(report.scannersRun).toContain('zap');
    expect(report.scannersSkipped.map((s) => s.scanner)).not.toContain('zap');

    // The reflected-XSS alert exists only because the stub daemon reached the live local target.
    const zapFindings = report.findings.filter((f) => f.scanner === 'zap');
    expect(zapFindings.length).toBeGreaterThan(0);
    const xss = zapFindings.find((f) => f.ruleId === '40012');
    expect(xss).toBeDefined();
    expect(xss!.severity).toBe('high');
    expect(xss!.location?.url).toContain(`127.0.0.1:${vulnPort}`);
  });
});
