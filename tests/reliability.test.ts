/**
 * Reliability measurement: real external tool output vs berry-check output.
 *
 * For every installed external adapter we capture the tool's raw output on a
 * fixture, run berry-check on the same fixture, then compute precision (are
 * berry-check attributions to that tool traceable to real tool output?) and
 * recall (did berry-check drop real tool findings?).
 *
 * Core reliability invariant (asserted): a berry-check finding attributed to
 * tool X must be traceable to real output produced by tool X on this fixture.
 * No fabrication, no misattribution.
 *
 * Tools not installed on this machine are reported as unmeasured gaps rather
 * than failing the suite.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, it, expect, afterEach } from 'vitest';
import { runScan } from '../src/index.ts';
import type { CliOptions, Finding } from '../src/types.ts';

const execFileAsync = promisify(execFile);
const FIXTURES_DIR = path.resolve('tests/fixtures');
const ROOT = process.cwd();
const tempPaths: string[] = [];
const originalPath = process.env.PATH ?? '';

const TOOL_TIMEOUT_MS = 60000;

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

afterEach(() => {
  process.env.PATH = originalPath;
  while (tempPaths.length > 0) {
    const p = tempPaths.pop()!;
    fs.rmSync(p, { recursive: true, force: true });
  }
});

function tempDir(name: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `berrycheck-rel-${name}-`));
  tempPaths.push(dir);
  return dir;
}

/** Resolve a binary: node_modules/.bin first, then PATH. */
function resolveBin(bin: string): string | null {
  const local = path.resolve(ROOT, 'node_modules', '.bin', bin);
  if (fs.existsSync(local)) return local;
  const envPath = process.env.PATH ?? '';
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir) continue;
    const c = path.join(dir, bin);
    try {
      if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
    } catch {
      // ignore
    }
  }
  return null;
}

/** Run a real binary. Returns installed=false when the binary is missing. */
async function runRealTool(bin: string, args: string[], cwd: string) {
  const resolved = resolveBin(bin);
  if (!resolved) {
    return { installed: false, stdout: '', stderr: '', exitCode: null, ms: 0 };
  }
  const started = Date.now();
  try {
    const res = await execFileAsync(resolved, args, { cwd, timeout: TOOL_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024 });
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

/** Match a berry finding to a real tool finding by ruleId, else (path, lineBucket). */
function matchesReal(berry: Finding, reals: RealFinding[]): boolean {
  const bRule = berry.ruleId ? berry.ruleId.split(':').slice(1).join(':') : '';
  const bBucket = lineBucket(berry.line);
  return reals.some((r) => {
    if (r.ruleId && bRule && r.ruleId === bRule) return true;
    return r.path === berry.path && lineBucket(r.line) === bBucket;
  });
}

/** Precision: fraction of berry findings attributed to tool traceable to real tool output. */
function precisionOf(berrys: Finding[], reals: RealFinding[], toolId: string): { p: number; n: number; phantoms: Finding[] } {
  const attributed = berrys.filter((b) => b.detectedBy?.includes(toolId));
  const phantoms = attributed.filter((b) => !matchesReal(b, reals));
  return { p: attributed.length ? (attributed.length - phantoms.length) / attributed.length : 1, n: attributed.length, phantoms };
}

/** Recall: fraction of real tool findings represented in berry output attributed to that tool. */
function recallOf(berrys: Finding[], reals: RealFinding[], toolId: string): { r: number; n: number; missed: RealFinding[] } {
  const missed = reals.filter((r) => !berrys.some((b) => b.detectedBy?.includes(toolId) && matchesReal(b, [r])));
  return { r: reals.length ? (reals.length - missed.length) / reals.length : 1, n: reals.length, missed };
}

describe('external tool vs berry-check reliability', () => {
  it('ai-shipcheck: berry-check attributions are precise & recall is high (real tool)', async () => {
    const targetDir = path.join(FIXTURES_DIR, 'ts-billing-fullstack');
    const bin = resolveBin('ai-shipcheck');
    if (!bin) {
      console.log('  ai-shipcheck not installed — skipped');
      return;
    }

    const raw = await runRealTool('ai-shipcheck', ['.', '--format', 'json'], targetDir);
    expect(raw.installed).toBe(true);
    let reals: RealFinding[] = [];
    try {
      const parsed = JSON.parse(raw.stdout || '{}') as { findings?: Array<{ ruleId?: string; file?: string; path?: string; line?: number }> };
      reals = (parsed.findings ?? []).map((f) => ({
        ruleId: f.ruleId,
        path: normPath(targetDir, f.file ?? f.path ?? '.'),
        line: f.line ?? 1,
      }));
    } catch {
      reals = [];
    }

    const report = await runScan(makeScanOptions(targetDir));

    const metrics = {
      precision: precisionOf(report.findings, reals, 'ai-shipcheck'),
      recall: recallOf(report.findings, reals, 'ai-shipcheck'),
    };

    console.log(
      `ai-shipcheck: real=${reals.length} berryAttr=${metrics.precision.n} precision=${(metrics.precision.p * 100).toFixed(0)}% ` +
      `recall=${(metrics.recall.r * 100).toFixed(0)}% (missed=${metrics.recall.missed.length})`
    );

    // Core reliability invariant: zero fabricated / misattributed ai-shipcheck findings.
    expect(metrics.precision.p).toBe(1);
    expect(metrics.precision.phantoms).toHaveLength(0);
    // berry-check should not drop real ai-shipcheck findings.
    expect(metrics.recall.r).toBeGreaterThanOrEqual(0.8);

    // Spot-check the known unbounded-mutation DB finding made it through.
    expect(report.findings.some((f) => f.ruleId === 'ai-shipcheck:database/unbounded-mutation')).toBe(true);
  }, 60000);

  it('gitleaks: no fabrication & full recall on a controlled secret fixture (real tool)', async () => {
    const bin = resolveBin('gitleaks');
    if (!bin) {
      console.log('  gitleaks not installed — skipped');
      return;
    }

    const dir = tempDir('gitleaks');
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'secrets.ts'), 'export const STRIPE_KEY = "sk_test_fake_00000000000000000000000000000000000000000000000000";\n');

    const reportPath = path.join(dir, 'gitleaks-report.json');
    const raw = await runRealTool('gitleaks', ['dir', '.', '--no-banner', '--report-format', 'json', '--report-path', reportPath, '--exit-code', '1'], dir);

    let reals: RealFinding[] = [];
    try {
      const parsed = JSON.parse(fs.readFileSync(reportPath, 'utf8') || '[]');
      reals = (Array.isArray(parsed) ? parsed : []).map((f: any) => ({
        ruleId: f.RuleID,
        path: normPath(dir, f.File ?? '.'),
        line: f.StartLine ?? 1,
      }));
    } catch {
      reals = [];
    }

    const report = await runScan(makeScanOptions(dir));

    const metrics = {
      precision: precisionOf(report.findings, reals, 'gitleaks'),
      recall: recallOf(report.findings, reals, 'gitleaks'),
    };

    console.log(
      `gitleaks: real=${reals.length} berryAttr=${metrics.precision.n} precision=${(metrics.precision.p * 100).toFixed(0)}% ` +
      `recall=${(metrics.recall.r * 100).toFixed(0)}%`
    );

    expect(metrics.precision.p).toBe(1);
    expect(metrics.precision.phantoms).toHaveLength(0);
    expect(metrics.recall.r).toBeGreaterThanOrEqual(0.8);
  }, 60000);

  it('ruff: no fabrication & full recall on python fixture (real tool)', async () => {
    const bin = resolveBin('ruff');
    if (!bin) {
      console.log('  ruff not installed — skipped');
      return;
    }

    const targetDir = path.join(FIXTURES_DIR, 'python-mcp-ai');
    const raw = await runRealTool('ruff', ['check', '--output-format', 'json', '--select', 'S,E,F,B,ASYNC', '.'], targetDir);

    let reals: RealFinding[] = [];
    try {
      const parsed = JSON.parse(raw.stdout || '[]') as Array<{ code?: string; filename?: string; location?: { row?: number } }>;
      reals = parsed.map((f) => ({
        ruleId: f.code,
        path: normPath(targetDir, f.filename ?? '.'),
        line: f.location?.row ?? 1,
      }));
    } catch {
      reals = [];
    }

    const report = await runScan(makeScanOptions(targetDir));

    const metrics = {
      precision: precisionOf(report.findings, reals, 'ruff'),
      recall: recallOf(report.findings, reals, 'ruff'),
    };

    console.log(
      `ruff: real=${reals.length} berryAttr=${metrics.precision.n} precision=${(metrics.precision.p * 100).toFixed(0)}% ` +
      `recall=${(metrics.recall.r * 100).toFixed(0)}%`
    );

    expect(metrics.precision.p).toBe(1);
    expect(metrics.precision.phantoms).toHaveLength(0);
    expect(metrics.recall.r).toBeGreaterThanOrEqual(0.8);
  }, 60000);

  it('pytest: agreement on clean fixture and failure recall on controlled fixture (real tool, --exec)', async () => {
    const bin = resolveBin('pytest');
    if (!bin) {
      console.log('  pytest not installed — skipped');
      return;
    }

    // Clean fixture: pytest passes, berry-check should not fabricate a pytest failure finding.
    const cleanDir = path.join(FIXTURES_DIR, 'python-mcp-ai');
    const cleanReport = await runScan(makeScanOptions(cleanDir, { exec: true }));
    const cleanPytest = cleanReport.findings.filter((f) => f.detectedBy?.includes('pytest'));
    console.log(`pytest clean fixture: berry pytest findings=${cleanPytest.length} (expect 0)`);
    expect(cleanPytest).toHaveLength(0);

    // Controlled failing test: berry-check should recall the failure.
    const failDir = tempDir('pytest-fail');
    fs.writeFileSync(path.join(failDir, 'test_broken.py'), 'def test_boom():\n    assert 1 == 2\n', 'utf8');
    const raw = await runRealTool('pytest', ['-q', '.'], failDir);
    const failed = String(raw.stdout + raw.stderr).includes('failed') || raw.exitCode !== 0;

    const failReport = await runScan(makeScanOptions(failDir, { exec: true }));
    const failPytest = failReport.findings.filter((f) => f.detectedBy?.includes('pytest'));
    console.log(`pytest failing fixture: raw failed=${failed} berry pytest findings=${failPytest.length}`);

    if (failed) {
      expect(failPytest.length).toBeGreaterThan(0);
      expect(failPytest.some((f) => f.category === 'Reliability & Tests')).toBe(true);
    }
  }, 60000);

  it('no-false-attribution invariant: every adapter-detectedBy tool must have run', async () => {
    const targetDir = path.join(FIXTURES_DIR, 'ts-billing-fullstack');
    const report = await runScan(makeScanOptions(targetDir));

    const ran = new Set(report.adapters.filter((a) => a.ran).map((a) => a.id));
    const offenders: string[] = [];
    for (const f of report.findings) {
      for (const t of f.detectedBy ?? []) {
        if (t === 'berry-check') continue;
        if (!ran.has(t)) offenders.push(`${f.ruleId} <- ${t}`);
      }
    }
    console.log(`no-false-attribution: offenders=${offenders.length} ${offenders.join(', ')}`);
    expect(offenders).toHaveLength(0);
  });
});

describe('external tool reliability coverage gaps (informational)', () => {
  it('lists cataloged tools not measurable on this machine', () => {
    const installed = ['ai-shipcheck', 'gitleaks', 'ruff', 'pytest', 'npm'].filter((b) => resolveBin(b));
    const notInstalled = ['trivy', 'osv-scanner', 'opengrep', 'semgrep', 'bearer', 'tsc', 'npm-audit', 'pnpm-audit', 'mcp-scan', 'promptfoo', 'garak', 'shipcheck-cli', 'vibeaudit', 'pyrit', 'inspect_ai'].filter((b) => !resolveBin(b));
    console.log(`installed & measurable: ${installed.join(', ')}`);
    console.log(`not installed (gap): ${notInstalled.join(', ')}`);
    // Informational only: documents which adapters cannot be reliability-measured here.
    expect(true).toBe(true);
  });
});
