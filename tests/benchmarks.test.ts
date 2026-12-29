/**
 * Cross-tool integration, real-CLI comparison, and schema-contract benchmark tests
 * across JS/TS, Python, Go, MCP, Container/IaC, and Clean SaaS projects.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { formatPrettyReport, runScan } from '../src/index.ts';
import type { CliOptions, Finding, ScanReport } from '../src/types.ts';

vi.mock('../src/adapters/bin-cache', () => ({
  resolveCachedBinary: vi.fn(() => Promise.resolve(null)),
}));

const origFetch = globalThis.fetch;
beforeEach(() => {
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ results: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })) as typeof fetch;
});
afterEach(() => {
  globalThis.fetch = origFetch;
});

const execFileAsync = promisify(execFile);

const FIXTURES_DIR = path.resolve('tests/fixtures');
const tempPaths: string[] = [];
const originalPath = process.env.PATH ?? '';

function makeScanOptions(targetDir: string, overrides: Partial<CliOptions> = {}): CliOptions {
  return {
    command: 'scan',
    targetDir,
    scope: 'full',
    failOn: 'high',
    format: 'json',
    strict: false,
    exec: false,
    allowNpx: false,
    ossOnly: false,
    auditPack: false,
    auditPackDir: '.berrycheck',
    aiReview: false,
    quiet: true,
    ...overrides,
  };
}

function createBinDirWithShims(shims: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-shims-'));
  tempPaths.push(dir);
  for (const [name, script] of Object.entries(shims)) {
    const file = path.join(dir, name);
    fs.writeFileSync(file, `#!/usr/bin/env node\n${script}\n`, 'utf8');
    fs.chmodSync(file, 0o755);
  }
  return dir;
}

afterEach(() => {
  process.env.PATH = originalPath;
  while (tempPaths.length > 0) {
    const p = tempPaths.pop()!;
    fs.rmSync(p, { recursive: true, force: true });
  }
});

describe('JS/TS Fullstack Billing/Auth/DB/AI fixture vs live ai-shipcheck', () => {
  it('captures ai-shipcheck findings plus Auth, Billing, AI, and Ops without app.ts false positive', async () => {
    const targetDir = path.join(FIXTURES_DIR, 'ts-billing-fullstack');
    const aiShipcheckBin = path.resolve('node_modules/.bin/ai-shipcheck');
    const aiRes = await execFileAsync(aiShipcheckBin, ['.', '--format', 'json'], {
      cwd: targetDir,
      timeout: 30000,
    }).catch((err: { stdout?: string }) => ({ stdout: err.stdout ?? '' }));
    const rawShipcheck = JSON.parse(aiRes.stdout) as { findings?: Array<{ ruleId?: string }> };
    const shipcheckRuleIds = (rawShipcheck.findings ?? []).map((f) => `ai-shipcheck:${f.ruleId}`);

    const report = await runScan(makeScanOptions(targetDir));

    // Superset check: ai-shipcheck ran and its key DB finding made it into berry-check
    const aiAdapter = report.adapters.find((a) => a.id === 'ai-shipcheck');
    expect(aiAdapter?.ran).toBe(true);
    expect(shipcheckRuleIds).toContain('ai-shipcheck:database/unbounded-mutation');
    expect(report.findings.some((f) => f.ruleId === 'ai-shipcheck:database/unbounded-mutation')).toBe(true);

    // Split-file billing bug fix: routes/billing.ts verifies signatures, so src/app.ts must NOT be flagged
    const unsignedBilling = report.findings.filter((f) => f.ruleId === 'berry:billing-unsigned-webhook');
    expect(unsignedBilling.some((f) => f.path === 'src/app.ts')).toBe(false);
    // Genuine unsigned webhook in src/webhooks/legacy.ts IS flagged
    expect(unsignedBilling.some((f) => f.path === 'src/webhooks/legacy.ts')).toBe(true);

    // Native Auth, AI Cost, and Operations depth over ai-shipcheck alone
    expect(report.findings.some((f) => f.ruleId === 'berry:auth-cors-wildcard-credentials')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'berry:auth-weak-jwt-secret')).toBe(true);
    expect(report.categories.find((c) => c.category === 'AI Cost & Agent Safety')?.status).toBe('findings');
    expect(report.categories.find((c) => c.category === 'Operations & Distribution')?.status).toBe('findings');
    expect(report.verdict).toBe('NO-GO');
    expect(report.exitCode).toBe(1);
  }, 30000);
});

describe('Clean Service fixture strict gate verification', () => {
  it('passes --strict with GO verdict and keeps runtimeReminders non-blocking', async () => {
    const targetDir = path.join(FIXTURES_DIR, 'clean-service');
    const binDir = createBinDirWithShims({
      gitleaks: `
        const idx = process.argv.indexOf('--report-path');
        const outPath = idx >= 0 ? process.argv[idx + 1] : null;
        if (outPath) require('node:fs').writeFileSync(outPath, '[]');
        process.exit(0);
      `,
      opengrep: `
        console.log(JSON.stringify({ results: [] }));
        process.exit(0);
      `,
      eslint: `
        console.log(JSON.stringify([]));
        process.exit(0);
      `,
      cspell: `
        console.log(JSON.stringify({ files: [] }));
        process.exit(0);
      `,
      knip: `
        console.log(JSON.stringify({ dependencies: [] }));
        process.exit(0);
      `,
      mypy: `
        console.log(JSON.stringify([]));
        process.exit(0);
      `,
      deptry: `
        console.log(JSON.stringify([]));
        process.exit(0);
      `,
      syft: `
        console.log(JSON.stringify({ components: [] }));
        process.exit(0);
      `,
      'osv-scanner': `
        console.log(JSON.stringify({ results: [] }));
        process.exit(0);
      `,
    });
    process.env.PATH = `${binDir}${path.delimiter}${originalPath}`;

    const report = await runScan(
      makeScanOptions(targetDir, {
        strict: true,
      })
    );

    expect(report.verdict).toBe('GO');
    expect(report.exitCode).toBe(0);
    expect(report.findings).toHaveLength(0);
    expect(report.unverifiedChecks).toHaveLength(0);
    expect(report.runtimeReminders.length).toBeGreaterThanOrEqual(2);
    expect(report.categories.find((c) => c.category === 'Billing & Revenue Integrity')?.status).toBe('clean');
    expect(report.categories.find((c) => c.category === 'AI Cost & Agent Safety')?.status).toBe('clean');
  });
});

describe('Python + MCP + AI real-subprocess schema-contract benchmark', () => {
  it('parses real-format outputs from ruff, pip-audit, mcp-scan (servers[].issues), and pytest', async () => {
    const targetDir = path.join(FIXTURES_DIR, 'python-mcp-ai');
    const binDir = createBinDirWithShims({
      ruff: `
        if (process.argv.includes('--version')) { console.log('ruff 0.9.0'); process.exit(0); }
        console.log(JSON.stringify([
          {
            code: 'S602',
            message: 'subprocess call with shell=True identified, security issue',
            filename: ${JSON.stringify(path.join(targetDir, 'app.py'))},
            location: { row: 25, column: 20 },
            end_location: { row: 25, column: 64 }
          }
        ]));
        process.exit(1);
      `,
      'pip-audit': `
        if (process.argv.includes('--version')) { console.log('pip-audit 2.7.3'); process.exit(0); }
        console.log(JSON.stringify([
          {
            name: 'fastapi',
            version: '0.109.0',
            vulns: [{ id: 'PYSEC-2024-38', fix_versions: ['0.109.1'], description: 'ReDoS in python-multipart' }]
          }
        ]));
        process.exit(1);
      `,
      'mcp-scan': `
        if (process.argv.includes('--version')) { console.log('mcp-scan 0.5.0'); process.exit(0); }
        console.log(JSON.stringify({
          servers: [
            {
              name: 'filesystem-server',
              issues: [
                {
                  id: 'MCP-SEC-019',
                  severity: 'CRITICAL',
                  title: 'Overly broad filesystem root scope',
                  description: 'Server mounts filesystem root /.',
                  remediation: 'Restrict allowed directory.'
                }
              ]
            }
          ]
        }));
        process.exit(1);
      `,
      pytest: `
        if (process.argv.includes('--version')) { console.log('pytest 8.3.0'); process.exit(0); }
        console.log('1 failed in 0.04s');
        process.exit(1);
      `,
    });

    process.env.PATH = `${binDir}${path.delimiter}${originalPath}`;
    const report = await runScan(makeScanOptions(targetDir, { exec: true }));

    expect(report.capabilities.languages).toContain('python');
    expect(report.adapters.find((a) => a.id === 'ruff')?.ran).toBe(true);
    expect(report.adapters.find((a) => a.id === 'pip-audit')?.ran).toBe(true);
    expect(report.adapters.find((a) => a.id === 'mcp-scan')?.ran).toBe(true);
    expect(report.adapters.find((a) => a.id === 'pytest')?.ran).toBe(true);

    expect(report.findings.some((f) => f.ruleId === 'ruff:S602' && f.category === 'Security & Secrets')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'pip-audit:PYSEC-2024-38')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'mcp-scan:MCP-SEC-019' && f.category === 'MCP & Tool Boundaries')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'pytest:failure' && f.category === 'Reliability & Tests')).toBe(true);
    expect(report.categories.find((c) => c.category === 'MCP & Tool Boundaries')?.status).toBe('findings');
  });
});

describe('Go + IaC + Multi-SAST deduplication schema-contract benchmark', () => {
  it('parses govulncheck NDJSON, gosec cwe.ID + opengrep dedup, and Trivy Misconfigurations', async () => {
    const targetDir = path.join(FIXTURES_DIR, 'go-service-iac');
    const binDir = createBinDirWithShims({
      govulncheck: `
        console.log(JSON.stringify({ osv: { id: 'GO-2024-2687', summary: 'HTTP/2 CONTINUATION flood', aliases: ['CVE-2023-45288'] } }));
        console.log(JSON.stringify({ finding: { osv: 'GO-2024-2687', trace: [{ module: 'golang.org/x/net', position: { filename: 'main.go', line: 22 } }] } }));
      `,
      gosec: `
        console.log(JSON.stringify({
          Issues: [
            {
              severity: 'HIGH',
              confidence: 'HIGH',
              cwe: { ID: '78' },
              rule_id: 'G204',
              details: 'Subprocess launched with variable',
              file: ${JSON.stringify(path.join(targetDir, 'main.go'))},
              line: '18',
              code: 'exec.Command("sh", "-c", arg)'
            }
          ]
        }));
      `,
      opengrep: `
        console.log(JSON.stringify({
          results: [
            {
              check_id: 'go.lang.security.audit.dangerous-exec-command',
              path: 'main.go',
              start: { line: 18 },
              end: { line: 18 },
              extra: { severity: 'ERROR', message: 'Dangerous exec command', metadata: { cwe: ['CWE-78: OS Command Injection'] } }
            }
          ]
        }));
      `,
      trivy: `
        console.log(JSON.stringify({
          Results: [
            {
              Target: 'Dockerfile',
              Misconfigurations: [
                {
                  AVDID: 'AVD-DS-0002',
                  Title: 'Image user should not be root',
                  Message: 'Specify at least 1 USER command in Dockerfile',
                  Resolution: 'Add USER nonroot to Dockerfile',
                  Severity: 'HIGH',
                  Status: 'FAIL',
                  CauseMetadata: { StartLine: 1 }
                }
              ]
            }
          ]
        }));
      `,
    });

    process.env.PATH = `${binDir}${path.delimiter}${originalPath}`;
    const report = await runScan(makeScanOptions(targetDir));

    expect(report.capabilities.languages).toContain('go');
    expect(report.findings.some((f) => f.ruleId === 'govulncheck:CVE-2023-45288' && f.path === 'main.go')).toBe(true);

    // gosec (cwe.ID = 78) and opengrep (CWE-78) at main.go:18 should merge into one finding
    const execFinding = report.findings.find((f) => f.path === 'main.go' && f.line === 18);
    expect(execFinding).toBeDefined();
    expect(execFinding?.detectedBy).toContain('gosec');
    expect(execFinding?.detectedBy).toContain('opengrep');
    expect(report.summary.deduplicatedCount).toBeGreaterThanOrEqual(1);

    // Trivy Dockerfile misconfiguration maps to Operations & Distribution
    const trivyIac = report.findings.find((f) => f.ruleId === 'trivy:AVD-DS-0002');
    expect(trivyIac?.category).toBe('Operations & Distribution');
    expect(trivyIac?.path).toBe('Dockerfile');
  });
});

describe('Ignored build paths filtering & dual-schema Bearer + pretty overflow summary', () => {
  it('filters gitleaks/bearer findings inside dist/ and parses Bearer findings[] + pnpm-audit', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-ignore-test-'));
    tempPaths.push(tmpRepo);
    fs.mkdirSync(path.join(tmpRepo, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpRepo, 'dist/assets'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, 'package.json'),
      JSON.stringify({ name: 'ignore-test', dependencies: { express: '^4.19.0', jsonwebtoken: '^9.0.0' } }),
      'utf8'
    );
    fs.writeFileSync(path.join(tmpRepo, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n', 'utf8');
    fs.writeFileSync(path.join(tmpRepo, 'src/server.ts'), 'export const user = { email: "a@b.com" };\n', 'utf8');
    fs.writeFileSync(path.join(tmpRepo, 'dist/assets/bundle.js'), 'const key = "AIzaFakeDistSecret";\n', 'utf8');

    const binDir = createBinDirWithShims({
      gitleaks: `
        const idx = process.argv.indexOf('--report-path');
        const outPath = idx >= 0 ? process.argv[idx + 1] : null;
        const findings = [
          { RuleID: 'gcp-api-key', Description: 'GCP API Key', File: 'dist/assets/bundle.js', StartLine: 1, Secret: 'AIzaFakeDistSecret' },
          { RuleID: 'generic-api-key', Description: 'Generic API Key', File: 'src/server.ts', StartLine: 1, Secret: 'sk_live_fake1234' }
        ];
        if (outPath) require('node:fs').writeFileSync(outPath, JSON.stringify(findings));
        process.exit(1);
      `,
      bearer: `
        console.log(JSON.stringify({
          findings: [
            { id: 'js_pii_leak', title: 'PII exposed', severity: 'HIGH', cwe_ids: ['CWE-359'], location: { file: 'src/server.ts', line: 1 } },
            { id: 'js_dist_noise', title: 'Dist noise', severity: 'LOW', location: { file: 'dist/assets/bundle.js', line: 1 } }
          ]
        }));
      `,
      pnpm: `
        console.log(JSON.stringify({
          advisories: {
            '1001': { id: 1001, module_name: 'lodash', severity: 'high', title: 'Prototype Pollution', cves: ['CVE-2021-23337'] }
          }
        }));
      `,
    });

    process.env.PATH = `${binDir}${path.delimiter}${originalPath}`;
    const report = await runScan(makeScanOptions(tmpRepo));

    expect(report.findings.some((f) => f.path.startsWith('dist/'))).toBe(false);
    expect(report.findings.some((f) => f.ruleId === 'gitleaks:generic-api-key' && f.path === 'src/server.ts')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'bearer:js_pii_leak')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'pnpm-audit:vulnerability')).toBe(true);
  });

  it('includes severity breakdown in pretty overflow summary when >15 findings exist', () => {
    const findings: Finding[] = Array.from({ length: 18 }, (_, i) => ({
      id: `F-${i}`,
      ruleId: `test:rule-${i}`,
      title: `Finding ${i}`,
      description: 'desc',
      category: 'Security & Secrets',
      severity: i < 15 ? 'critical' : i < 17 ? 'high' : 'medium',
      confidence: 0.95,
      path: `src/f${i}.ts`,
      line: i + 1,
      findingClass: `test-${i}`,
      dedupKey: `src/f${i}.ts:0:test-${i}`,
      detectedBy: ['berry-check'],
      remediation: 'fix',
    }));

    const report: ScanReport = {
      tool: 'berry-check',
      version: '0.1.3',
      timestamp: new Date().toISOString(),
      durationMs: 10,
      targetDir: '/tmp/demo',
      scope: 'full',
      failOn: 'high',
      strict: false,
      licensePolicy: 'local-byo',
      verdict: 'NO-GO',
      exitCode: 1,
      capabilities: {
        isGitRepo: false,
        languages: ['typescript'],
        frameworks: [],
        packageManagers: ['npm'],
        activeSurfaces: { billing: [], aiLlm: [], mcp: [], authDb: [], publicWeb: [], cliPackage: [] },
        filesScanned: 18,
      },
      categories: [{ category: 'Security & Secrets', score: null, status: 'findings', findingsCount: 18, blockingCount: 17 }],
      adapters: [],
      summary: {
        totalFindings: 18,
        bySeverity: { critical: 15, high: 2, medium: 1, low: 0, warning: 0 },
        blockingCount: 17,
        warningCount: 1,
        unverifiedCount: 0,
        runtimeRemindersCount: 0,
        deduplicatedCount: 0,
      },
      findings,
      unverifiedChecks: [],
      runtimeReminders: [],
    };

    const pretty = formatPrettyReport(report);
    expect(pretty).toContain('… and 3 more finding(s) (2 high, 1 medium)');
  });
});
