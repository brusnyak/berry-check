/**
 * Neighbour ShipCheck comparison (TDD: failing test first).
 *
 * Runs berry-check via `runScan` directly on the real neighbouring ShipCheck
 * repo (/Users/yegor/Developer/ShipCheck) and compares berry-check's
 * ai-shipcheck attributions against the real `ai-shipcheck` binary output on
 * the same tree.
 *
 * Reliability invariants (asserted):
 *   1. Precision == 1.0 — every berry finding attributed to ai-shipcheck is
 *      traceable to real ai-shipcheck JSON output (zero fabrication).
 *   2. Recall >= 0.8 — real ai-shipcheck findings are represented in berry.
 *   3. Known findings from both tools appear in each other's output.
 *   4. No-false-attribution — every tool in any `detectedBy` actually ran.
 *
 * Skips (does not fail) when the ai-shipcheck binary is unavailable, so CI
 * stays green on machines without it.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { runScan } from '../src/index.ts';
import type { CliOptions, Finding } from '../src/types.ts';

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
const SHIPCHECK_DIR = '/Users/yegor/Developer/ShipCheck';
const TOOL_TIMEOUT_MS = 120000;
const RECALL_THRESHOLD = 0.8;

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

async function runRealTool(bin: string, args: string[], cwd: string) {
  const started = Date.now();
  try {
    const res = await execFileAsync(bin, args, { cwd, timeout: TOOL_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024 });
    return { installed: true, stdout: res.stdout, stderr: res.stderr, exitCode: 0, ms: Date.now() - started };
  } catch (err: any) {
    return {
      installed: true,
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
      exitCode: err.code ?? 1,
      ms: Date.now() - started,
    };
  }
}

function resolveAiShipcheck(): string | null {
  // Prefer berry-check's own installed copy (works offline); fall back to PATH.
  const candidates = [
    path.resolve('node_modules', '.bin', 'ai-shipcheck'),
    'ai-shipcheck',
  ];
  for (const c of candidates) {
    try {
      if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
    } catch {
      // ignore
    }
  }
  return null;
}

function lineBucket(line: number): number {
  return Math.floor(Math.max(1, line) / 3);
}

function normPath(rootDir: string, p: string): string {
  return path
    .relative(rootDir, path.resolve(rootDir, p))
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
}

interface RealFinding {
  ruleId?: string;
  path: string;
  line: number;
}

function matchesReal(berry: Finding, reals: RealFinding[]): boolean {
  const bRule = berry.ruleId ? berry.ruleId.split(':').slice(1).join(':') : '';
  const bBucket = lineBucket(berry.line);
  return reals.some((r) => {
    if (r.ruleId && bRule && r.ruleId === bRule) return true;
    return r.path === berry.path && lineBucket(r.line) === bBucket;
  });
}

function precisionOf(berrys: Finding[], reals: RealFinding[], toolId: string) {
  const attributed = berrys.filter((b) => b.detectedBy?.includes(toolId));
  const phantoms = attributed.filter((b) => !matchesReal(b, reals));
  return { p: attributed.length ? (attributed.length - phantoms.length) / attributed.length : 1, n: attributed.length, phantoms };
}

function recallOf(berrys: Finding[], reals: RealFinding[], toolId: string) {
  const missed = reals.filter((r) => !berrys.some((b) => b.detectedBy?.includes(toolId) && matchesReal(b, [r])));
  return { r: reals.length ? (reals.length - missed.length) / reals.length : 1, n: reals.length, missed };
}

describe.skipIf(!fs.existsSync(SHIPCHECK_DIR))('neighbour ShipCheck vs real ai-shipcheck reliability', () => {
  it('ai-shipcheck attributions are precise & high-recall on real ShipCheck tree', async () => {
    const bin = resolveAiShipcheck();
    if (!bin) {
      console.log('  ai-shipcheck not installed — ShipCheck comparison skipped');
      return;
    }

    const raw = await runRealTool(bin, ['.', '--format', 'json'], SHIPCHECK_DIR);
    expect(raw.installed).toBe(true);

    let reals: RealFinding[] = [];
    try {
      const parsed = JSON.parse(raw.stdout || '{}') as {
        findings?: Array<{
          ruleId?: string;
          file?: string;
          path?: string;
          line?: number;
          evidence?: Array<{ file?: string; line?: number }>;
        }>;
      };
      reals = (parsed.findings ?? []).map((f) => {
        const firstEv = f.evidence?.[0];
        return {
          ruleId: f.ruleId,
          path: normPath(SHIPCHECK_DIR, firstEv?.file ?? f.file ?? f.path ?? '.'),
          line: firstEv?.line ?? f.line ?? 1,
        };
      });
    } catch {
      // Malformed/non-JSON output: treat as zero real findings, recall vacuous.
      reals = [];
      console.log(`  ai-shipcheck output not parseable as JSON (${raw.stdout.length} bytes); recall vacuous`);
    }

    const report = await runScan(makeScanOptions(SHIPCHECK_DIR));

    const metrics = {
      precision: precisionOf(report.findings, reals, 'ai-shipcheck'),
      recall: recallOf(report.findings, reals, 'ai-shipcheck'),
    };

    console.log(
      `ShipCheck ai-shipcheck: real=${reals.length} berryAttr=${metrics.precision.n} ` +
      `precision=${(metrics.precision.p * 100).toFixed(0)}% recall=${(metrics.recall.r * 100).toFixed(0)}% ` +
      `(missed=${metrics.recall.missed.length})`
    );

    // Core reliability invariant: zero fabricated / misattributed ai-shipcheck findings.
    expect(metrics.precision.p).toBe(1);
    expect(metrics.precision.phantoms).toHaveLength(0);
    // berry-check should not drop real ai-shipcheck findings.
    expect(metrics.recall.r).toBeGreaterThanOrEqual(RECALL_THRESHOLD);

    // Known findings from both tools must appear in each other's output.
    const unbounded = report.findings.find((f) => f.ruleId === 'ai-shipcheck:database/unbounded-mutation');
    expect(unbounded).toBeDefined();
    expect(unbounded?.path).toMatch(/prismaStore\.ts$/);
    expect(reals.some((r) => r.ruleId === 'database/unbounded-mutation' && r.path.endsWith('backend/src/db/prismaStore.ts'))).toBe(true);

    const publicSecret = report.findings.find((f) => f.ruleId === 'ai-shipcheck:security/public-env-secret');
    expect(publicSecret).toBeDefined();
    expect(publicSecret?.path).toMatch(/staticCorpus\.ts$/);
    expect(reals.some((r) => r.ruleId === 'security/public-env-secret' && r.path.endsWith('eval/staticCorpus.ts'))).toBe(true);

    const unsafeExec = report.findings.find((f) => f.ruleId === 'ai-shipcheck:security/unsafe-shell-exec');
    expect(unsafeExec).toBeDefined();
    expect(unsafeExec?.path).toMatch(/adapters\.ts$/);
    expect(reals.some((r) => r.ruleId === 'security/unsafe-shell-exec' && r.path.endsWith('shared/sarif/adapters.ts'))).toBe(true);
  }, TOOL_TIMEOUT_MS);

  it('no-false-attribution invariant on ShipCheck tree', async () => {
    const report = await runScan(makeScanOptions(SHIPCHECK_DIR));

    const ran = new Set(report.adapters.filter((a) => a.ran).map((a) => a.id));
    const offenders: string[] = [];
    for (const f of report.findings) {
      for (const t of f.detectedBy ?? []) {
        if (t === 'berry-check') continue;
        if (!ran.has(t)) offenders.push(`${f.ruleId} <- ${t}`);
      }
    }
    console.log(`ShipCheck no-false-attribution: offenders=${offenders.length} ${offenders.join(', ')}`);
    expect(offenders).toHaveLength(0);
  });
});
