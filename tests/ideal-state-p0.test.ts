import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { scanOsvNative } from '../src/adapters/osv-native.ts';
import { buildCapabilityGraph } from '../src/context.ts';
import { DEFAULT_CONFIG } from '../src/config.ts';
import { evaluateGate } from '../src/gate.ts';
import { analyzeAgentSecurity } from '../src/analyzers/agentSecurity.ts';
import { analyzeBillingSurface } from '../src/analyzers/billing.ts';
import { analyzeAiLlmSurface } from '../src/analyzers/aiLlm.ts';
import { analyzeAuthSurface } from '../src/analyzers/auth.ts';
import { analyzeMcpSurface } from '../src/analyzers/mcp.ts';
import { TIER2_EXTRA_ADAPTERS } from '../src/adapters/tier2Extras.ts';
import { runExternalAdapters } from '../src/adapters/registry.ts';
import { formatAgentReport } from '../src/reporters.ts';
import { generateOverview, formatOverviewText, formatOverviewJson, formatOverviewAgent } from '../src/overview';
import type { CliOptions, Finding, ScanReport } from '../src/types.ts';

vi.mock('../src/adapters/bin-cache', () => ({
  resolveCachedBinary: vi.fn(() => Promise.resolve(null)),
}));

const tmpDirs: string[] = [];
afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

function makeProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-p0-'));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

function makeOpts(targetDir: string, overrides: Partial<CliOptions> = {}): CliOptions {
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
    offline: true,
    noDownload: true,
    ...overrides,
  };
}

describe('P0 ideal-state regressions', () => {
  it('osv-native queries crates.io (not Cargo) for Cargo.lock dependencies', async () => {
    const dir = makeProject({
      'Cargo.toml': '[package]\nname = "demo"\nversion = "0.1.0"\n',
      'Cargo.lock': '[[package]]\nname = "serde"\nversion = "1.0.219"\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    let capturedBody: { queries: Array<{ package: { ecosystem: string; name: string }; version: string }> } | undefined;
    const res = await scanOsvNative(graph, {
      fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
        capturedBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ results: [{}] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }) as typeof fetch,
    });
    expect(res.status).toBe('ok');
    expect(capturedBody?.queries[0]?.package.ecosystem).toBe('crates.io');
  });

  it('kubeconform ignores non-K8s YAML under deploy/ and accepts real manifests', async () => {
    const dir = makeProject({
      'deploy/config.example.yaml': '# App config\nport: 3000\nlog_level: info\n',
      'deploy/service.yaml': 'apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const kube = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'kubeconform')!;
    expect(kube.isApplicable(graph)).toBe(true);

    const appConfigOnlyDir = makeProject({
      'deploy/config.example.yaml': '# App config\nport: 3000\nlog_level: info\n',
    });
    const configGraph = await buildCapabilityGraph(appConfigOnlyDir, 'full', DEFAULT_CONFIG);
    expect(kube.isApplicable(configGraph)).toBe(false);
  });

  it('gate marks inactive domain categories as n/a instead of clean', async () => {
    const dir = makeProject({
      'src/main.rs': 'fn main() { println!("hi"); }\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const gate = evaluateGate([], [], 'high', false, graph, [
      {
        id: 'ai-shipcheck',
        name: 'ai-shipcheck',
        binary: 'ai-shipcheck',
        license: 'MIT',
        licenseTier: 'permissive',
        available: true,
        executionClass: 'static-read',
        importance: 'recommended',
        applicable: true,
        ran: true,
        assessedCategories: ['Auth & Access Control', 'Database & Data Safety', 'AI Cost & Agent Safety'],
      },
    ]);
    const statusOf = (cat: string) => gate.categories.find((c) => c.category === cat)?.status;
    expect(statusOf('Billing & Revenue Integrity')).toBe('n/a');
    expect(statusOf('AI Cost & Agent Safety')).toBe('n/a');
    expect(statusOf('MCP & Tool Boundaries')).toBe('n/a');
    expect(statusOf('Auth & Access Control')).toBe('n/a');
    expect(statusOf('Database & Data Safety')).toBe('n/a');
  });

  it('gate marks C/C++ categories not assessed (never false clean) when clang-tidy/cppcheck absent', async () => {
    const dir = makeProject({
      'main.c': '#include <stdio.h>\nint main(){return 0;}\n',
      'CMakeLists.txt': 'cmake_minimum_required(VERSION 3.10)\nproject(demo C)\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const gate = evaluateGate([], [], 'high', false, graph, []);
    const statusOf = (cat: string) => gate.categories.find((c) => c.category === cat)?.status;
    // C/C++ detected but no clang-tidy/cppcheck ran -> not assessed, never clean.
    expect(statusOf('Security & Secrets')).toBe('not assessed');
    expect(statusOf('Reliability & Tests')).toBe('not assessed');
  });

  it('agentSecurity does not run SSRF regex fallback on AST-parsed JS/TS files', async () => {
    const dir = makeProject({
      'scripts/monitor.mjs': [
        "const urls = { web: 'http://127.0.0.1:3000/api/health', public: 'https://example.com/health' };",
        'for (const [name, url] of Object.entries(urls)) {',
        '  await fetch(url);',
        '}',
      ].join('\n'),
      'server.ts': [
        'export async function voiceAlive() {',
        '  const tts = process.env.TTS_API_URL?.trim();',
        '  if (!tts) return false;',
        '  await fetch(`${new URL(tts).origin}/health`);',
        '  return true;',
        '}',
      ].join('\n'),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = analyzeAgentSecurity(graph);
    expect(res.findings.filter((f) => f.ruleId === 'berry:net-ssrf-unguarded')).toHaveLength(0);
  });

  it('tsc skips cleanly with UNV-TSC-NO-NODE-MODULES when node_modules is missing', async () => {
    const dir = makeProject({
      'package.json': JSON.stringify({ name: 'next-app', dependencies: { next: '15.3.2' } }),
      'tsconfig.json': JSON.stringify({ compilerOptions: { strict: true } }),
      'app/route.ts': 'import { NextResponse } from "next/server"; export const GET = () => NextResponse.json({});\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeOpts(dir, { adapters: ['tsc'] }));
    const tscStatus = res.statuses.find((s) => s.id === 'tsc');
    // If tsc is available on PATH, it must emit UNV-TSC-NO-NODE-MODULES instead of TS2307 blockers.
    if (tscStatus?.available) {
      expect(tscStatus.ran).toBe(false);
      expect(res.findings.filter((f) => f.ruleId === 'tsc:TS2307')).toHaveLength(0);
      expect(res.unverifiedChecks.some((u) => u.id === 'UNV-TSC-NO-NODE-MODULES')).toBe(true);
    }
  });

  it('keep-going.mjs recognizes trailing [DONE] headings', () => {
    const out = execFileSync(process.execPath, ['scripts/keep-going.mjs', '--no-battery'], {
      cwd: process.cwd(),
      encoding: 'utf8',
    });
    expect(out).not.toContain('Top pending item: Phase 1: Noise Reduction, License Compliance & Hygiene [DONE]');
  });

  it('formatAgentReport emits topActions, filesToTouch, nextCommands and caps warnings', () => {
    const makeFinding = (i: number, severity: Finding['severity']): Finding => ({
      id: `F-${i}`,
      ruleId: severity === 'high' ? 'ruff:S602' : 'ruff:B001',
      title: `Finding ${i}`,
      description: `Detail ${i}`,
      category: 'Security & Secrets',
      severity,
      confidence: 0.9,
      path: severity === 'high' ? 'src/app.py' : `src/mod_${i}.py`,
      line: i + 1,
      findingClass: severity === 'high' ? 'python-s602' : 'python-b001',
      dedupKey: `k-${i}`,
      detectedBy: ['ruff'],
      remediation: 'Fix it',
    });
    const report: ScanReport = {
      tool: 'berry-check',
      version: '0.3.0',
      timestamp: new Date().toISOString(),
      durationMs: 10,
      targetDir: '/tmp/repo',
      scope: 'full',
      failOn: 'high',
      strict: false,
      licensePolicy: 'local-byo',
      verdict: 'NO-GO',
      exitCode: 1,
      capabilities: {
        isGitRepo: true,
        languages: ['python'],
        frameworks: [],
        packageManagers: [],
        activeSurfaces: { billing: [], aiLlm: [], mcp: [], authDb: [], publicWeb: [], cliPackage: [] },
        filesScanned: 40,
      },
      categories: [],
      adapters: [],
      summary: {
        totalFindings: 32,
        bySeverity: { critical: 0, high: 2, medium: 30, low: 0, warning: 0 },
        blockingCount: 2,
        warningCount: 30,
        unverifiedCount: 1,
        runtimeRemindersCount: 0,
        deduplicatedCount: 0,
      },
      findings: [makeFinding(0, 'high'), makeFinding(1, 'high'), ...Array.from({ length: 30 }, (_, i) => makeFinding(i + 2, 'medium'))],
      unverifiedChecks: [{
        id: 'UNV-MISSING-SHELLCHECK',
        check: 'ShellCheck',
        category: 'Security & Secrets',
        reason: 'missing',
        howToVerify: 'brew install shellcheck',
        source: 'adapter:shellcheck',
      }],
      runtimeReminders: [],
    };
    const parsed = JSON.parse(formatAgentReport(report)) as {
      topActions: Array<{ ruleId: string; blocking: boolean; count: number }>;
      filesToTouch: string[];
      nextCommands: string[];
      issues: unknown[];
      omittedIssuesCount: number;
    };
    expect(parsed.topActions[0]).toMatchObject({ ruleId: 'ruff:S602', blocking: true, count: 2 });
    expect(parsed.filesToTouch).toEqual(['src/app.py']);
    expect(parsed.nextCommands).toEqual(['brew install shellcheck']);
    expect(parsed.issues).toHaveLength(27);
    expect(parsed.omittedIssuesCount).toBe(5);
  });

  // --- Enterprise recall regression tests (gaps closed in Phase 1) ---

  it('billing detects idempotency gap on generic webhook handler (no stripe-specific patterns)', async () => {
    const dir = makeProject({
      'src/webhooks.ts': [
        'export async function handleWebhook(req: any) {',
        '  const event = req.body;',
        '  await stripe.charges.create({ amount: event.amount, currency: "usd" });',
        '  return { status: "charged" };',
        '}',
      ].join('\n'),
      'package.json': JSON.stringify({ dependencies: { stripe: '^14.0.0' } }),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = analyzeBillingSurface(graph);
    const idempotency = res.find((f) => f.ruleId === 'berry:billing-missing-idempotency');
    expect(idempotency).toBeDefined();
    expect(idempotency?.severity).toBe('high');
  });

  it('ai detects unbounded agent loop in LLM module without tool_call patterns', async () => {
    const dir = makeProject({
      'src/agent.ts': [
        'import { genai } from "@google/genai";',
        'export async function askAI(prompt: string) {',
        '  return genai.generateContent({ prompt });',
        '}',
        'export async function agentLoop() {',
        '  while (true) { await doWork(); }',
        '}',
      ].join('\n'),
      'package.json': JSON.stringify({ dependencies: { '@google/genai': '^2.0.0' } }),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = analyzeAiLlmSurface(graph);
    const loop = res.find((f) => f.ruleId === 'berry:ai-unbounded-agent-loop');
    expect(loop).toBeDefined();
    expect(loop?.category).toBe('AI Cost & Agent Safety');
  });

  it('auth detects JWT secret direct assignment (export const JWT_SECRET = "...")', async () => {
    const dir = makeProject({
      'src/auth.ts': ['export const JWT_SECRET = "hardcoded-jwt-secret";'].join('\n'),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = analyzeAuthSurface(graph);
    const jwt = res.findings.find((f) => f.ruleId === 'berry:auth-weak-jwt-secret');
    expect(jwt).toBeDefined();
    expect(jwt?.severity).toBe('critical');
  });

  it('auth detects CORS wildcard origin + credentials on object assignment', async () => {
    const dir = makeProject({
      'src/auth.ts': ['export const cors = { origin: "*", credentials: true };'].join('\n'),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = analyzeAuthSurface(graph);
    const cors = res.findings.find((f) => f.ruleId === 'berry:auth-cors-wildcard-credentials');
    expect(cors).toBeDefined();
    expect(cors?.severity).toBe('high');
  });

  it('mcp detects stdio stdout pollution from console.log in StdioServerTransport', async () => {
    const dir = makeProject({
      'src/mcp.ts': [
        'console.log("starting mcp server");',
        'export const server = await StdioServerTransport();',
      ].join('\n'),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = analyzeMcpSurface(graph);
    const pollution = res.find((f) => f.ruleId === 'berry:mcp-stdio-stdout-pollution');
    expect(pollution).toBeDefined();
    expect(pollution?.severity).toBe('high');
  });

  it('surfaces activate on code patterns without dependencies (MCP via StdioServerTransport, auth via JWT_SECRET)', async () => {
    const dir = makeProject({
      'src/mcp.ts': ['export const server = await StdioServerTransport();'].join('\n'),
      'src/auth.ts': ['export const JWT_SECRET = "secret";'].join('\n'),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    expect(graph.surfaces.mcp.active).toBe(true);
    expect(graph.surfaces.authDb.active).toBe(true);
  });

  it('overview produces business, development and marketing sections', async () => {
    const dir = makeProject({
      'package.json': JSON.stringify({
        name: 'demo-app',
        version: '1.0.0',
        license: 'MIT',
        bin: { 'demo-app': './cli.js' },
        scripts: { build: 'tsc' },
        dependencies: { stripe: '^14.0.0' },
      }),
      'README.md': '# Demo\n',
      'src/app.ts': 'export const x = 1;\n',
    });
    const report = await generateOverview({
      command: 'overview',
      targetDir: dir,
      scope: 'full',
      failOn: 'high',
      format: 'pretty',
      strict: false,
      exec: false,
      allowNpx: false,
      ossOnly: false,
      auditPack: false,
      auditPackDir: '.berrycheck',
      aiReview: false,
      quiet: true,
      offline: true,
      noDownload: true,
    });

    // Business section
    expect(report.business.summary).toBeDefined();
    expect(Array.isArray(report.business.surfaces)).toBe(true);
    expect(Array.isArray(report.business.monetization)).toBe(true);
    expect(['low', 'medium', 'high']).toContain(report.business.revenueExposure);

    // Development section
    expect(Array.isArray(report.development.languages)).toBe(true);
    expect(typeof report.development.ci.hasCI).toBe('boolean');
    expect(typeof report.development.codeQuality.tsconfig).toBe('boolean');

    // Marketing section
    expect(['developer-tool', 'end-user-app', 'infrastructure', 'library', 'unknown']).toContain(report.marketing.positioning);
    expect(typeof report.marketing.cliPackage).toBe('boolean');
    expect(typeof report.marketing.readme).toBe('boolean');

    // Overall
    expect(typeof report.overall.oneLiner).toBe('string');
    expect(Array.isArray(report.overall.strengths)).toBe(true);
    expect(Array.isArray(report.overall.recommendations)).toBe(true);

    // Formats render without throwing
    expect(typeof formatOverviewText(report)).toBe('string');
    expect(typeof formatOverviewJson(report)).toBe('string');
    expect(typeof formatOverviewAgent(report)).toBe('string');
  });
});
