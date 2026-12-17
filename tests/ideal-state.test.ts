/**
 * End-to-end unit tests for BerryCheck ideal-state features:
 * - Accurate version matching package.json
 * - Native Auth & Access Control rules
 * - Multi-language stack applicability (Go, Python, MCP)
 * - Runtime reminders separation (--strict GO passability)
 * - Pretty & JSON reporting formatting and lockfile CVE compaction
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import {
  BERRYCHECK_VERSION,
  formatJsonReport,
  formatPrettyReport,
} from '../src/index.ts';
import { buildCapabilityGraph } from '../src/context.ts';
import { runNativeAnalyzers } from '../src/analyzers/index.ts';
import { runExternalAdapters } from '../src/adapters/registry.ts';
import { evaluateGate } from '../src/gate.ts';
import { DEFAULT_CONFIG } from '../src/config.ts';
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

const tmpDirs: string[] = [];

function makeTempProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-test-'));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

function makeOptions(targetDir: string, overrides: Partial<CliOptions> = {}): CliOptions {
  return {
    command: 'scan',
    targetDir,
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
    ...overrides,
  };
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('version and packaging integrity', () => {
  it('BERRYCHECK_VERSION matches package.json version', () => {
    const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8')) as {
      version: string;
    };
    expect(BERRYCHECK_VERSION).toBe(pkg.version);
  });
});

describe('native Auth & Access Control rules', () => {
  it('detects weak JWT fallback secret, wildcard CORS + credentials, and disabled TLS', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({
        name: 'auth-test',
        dependencies: { express: '^4.19.0', jsonwebtoken: '^9.0.0', cors: '^2.8.5' },
      }),
      'src/server.ts': [
        'import express from "express";',
        'import cors from "cors";',
        'const app = express();',
        'const secret = process.env.JWT_SECRET || "dev-secret";',
        'app.use(cors({ origin: "*", credentials: true }));',
        'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
      ].join('\n'),
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    expect(graph.surfaces.authDb.active).toBe(true);

    const res = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');
    const ruleIds = res.findings.map((f) => f.ruleId);

    expect(ruleIds).toContain('berry:auth-weak-jwt-secret');
    expect(ruleIds).toContain('berry:auth-cors-wildcard-credentials');
    expect(ruleIds).toContain('berry:auth-tls-disabled');
    expect(res.assessedCategories).toContain('Auth & Access Control');
  });
});

describe('multi-language stack routing (Go, Python, MCP)', () => {
  it('selects Go adapters (govulncheck, gosec) only when Go files exist', async () => {
    const dir = makeTempProject({
      'go.mod': 'module example.com/app\n\ngo 1.22\n',
      'main.go': 'package main\nfunc main() {}\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    expect(graph.languages).toContain('go');
    expect(graph.packageManagers).toContain('go');

    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeOptions(dir));
    const govuln = res.statuses.find((s) => s.id === 'govulncheck');
    const gosec = res.statuses.find((s) => s.id === 'gosec');
    const aiShipcheck = res.statuses.find((s) => s.id === 'ai-shipcheck');
    const ruff = res.statuses.find((s) => s.id === 'ruff');

    expect(govuln?.applicable).toBe(true);
    expect(gosec?.applicable).toBe(true);
    expect(aiShipcheck?.applicable).toBe(false);
    expect(ruff?.applicable).toBe(false);
  });

  it('selects Python adapters (ruff, pip-audit) and MCP adapter (mcp-scan) when present', async () => {
    const dir = makeTempProject({
      'requirements.txt': 'fastapi==0.115.0\nmcp==1.0.0\n',
      '.mcp.json': JSON.stringify({ mcpServers: {} }),
      'app.py': 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("demo")\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    expect(graph.languages).toContain('python');
    expect(graph.surfaces.mcp.active).toBe(true);

    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeOptions(dir));
    expect(res.statuses.find((s) => s.id === 'ruff')?.applicable).toBe(true);
    expect(res.statuses.find((s) => s.id === 'pip-audit')?.applicable).toBe(true);
    expect(res.statuses.find((s) => s.id === 'mcp-scan')?.applicable).toBe(true);
    expect(res.statuses.find((s) => s.id === 'govulncheck')?.applicable).toBe(false);
  });

  it('does not trigger garak unverified check on AI repos without .hitlog.jsonl', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({
        name: 'ai-app',
        dependencies: { '@google/genai': '^1.0.0' },
      }),
      'src/ai.ts': 'import { GoogleGenAI } from "@google/genai";\nexport const ai = new GoogleGenAI({});\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeOptions(dir));

    expect(res.unverifiedChecks.some((u) => u.source === 'adapter:garak')).toBe(false);
  });
});

describe('runtime reminders vs blocking unverifiedChecks', () => {
  it('allows clean AI/Billing/DB repos to achieve GO even under --strict', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({
        name: 'clean-saas',
        dependencies: { stripe: '^16.0.0', '@google/genai': '^1.0.0' },
      }),
      'src/app.ts': 'export const ok = true;\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const native = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');

    expect(native.findings).toHaveLength(0);
    expect(native.unverifiedChecks).toHaveLength(0);
    expect(native.runtimeReminders.length).toBeGreaterThan(0);

    const gate = evaluateGate(native.findings, native.unverifiedChecks, 'high', true, graph, [], {
      nativeAssessedCategories: native.assessedCategories,
    });
    expect(gate.verdict).toBe('GO');
    expect(gate.exitCode).toBe(0);
  });
});

describe('reporting clarity & compaction', () => {
  it('compacts noisy lockfile CVEs in pretty output while preserving all in JSON', () => {
    const findings: Finding[] = Array.from({ length: 8 }, (_, idx) => ({
      id: `NPM-AUDIT-pkg-${idx}`,
      ruleId: 'npm-audit:vulnerability',
      title: `Vulnerable dependency: pkg-${idx} (high)`,
      description: `Advisory for pkg-${idx}`,
      category: 'Security & Secrets',
      severity: 'high',
      confidence: 0.9,
      path: 'package-lock.json',
      line: 1,
      findingClass: `npm-vuln:pkg-${idx}`,
      dedupKey: `package-lock.json:0:npm-vuln:pkg-${idx}`,
      detectedBy: ['npm-audit'],
      remediation: `Upgrade pkg-${idx}`,
    }));

    const report: ScanReport = {
      tool: 'berry-check',
      version: BERRYCHECK_VERSION,
      timestamp: new Date().toISOString(),
      durationMs: 120,
      targetDir: '/tmp/demo',
      scope: 'full',
      failOn: 'high',
      strict: false,
      licensePolicy: 'local-byo',
      verdict: 'NO-GO',
      exitCode: 1,
      capabilities: {
        isGitRepo: true,
        languages: ['typescript'],
        frameworks: [],
        packageManagers: ['npm'],
        activeSurfaces: {
          billing: [],
          aiLlm: [],
          mcp: [],
          authDb: [],
          publicWeb: [],
          cliPackage: [],
        },
        filesScanned: 10,
      },
      categories: [
        { category: 'Security & Secrets', score: null, status: 'findings', findingsCount: 8, blockingCount: 8 },
        { category: 'Auth & Access Control', score: null, status: 'not assessed', findingsCount: 0, blockingCount: 0 },
        { category: 'Reliability & Tests', score: null, status: 'clean', findingsCount: 0, blockingCount: 0 },
      ],
      adapters: [],
      summary: {
        totalFindings: 8,
        bySeverity: { critical: 0, high: 8, medium: 0, low: 0, warning: 0 },
        blockingCount: 8,
        warningCount: 0,
        unverifiedCount: 0,
        runtimeRemindersCount: 1,
        deduplicatedCount: 0,
      },
      findings,
      unverifiedChecks: [],
      runtimeReminders: [
        {
          id: 'REM-1',
          check: 'Live Check',
          category: 'Billing & Revenue Integrity',
          reason: 'Static cannot verify.',
          howToVerify: 'stripe trigger checkout.session.completed',
          source: 'surface:billing',
        },
      ],
    };

    const pretty = formatPrettyReport(report);
    expect(pretty).toContain('not assessed');
    expect(pretty).toContain('Runtime Reminders (Non-blocking');
    expect(pretty).toContain('… and 4 more finding(s)');

    const json = JSON.parse(formatJsonReport(report)) as ScanReport;
    expect(json.findings).toHaveLength(8);
  });
});
