/**
 * compare-tool.mjs — black-box acceptance tests (TDD: RED first).
 *
 * Spawns `node scripts/compare-tool.mjs` and asserts exit codes + output per
 * the spec in docs/compare-tool.mjs.spec.md. The script does not exist yet,
 * so every test here should fail (ENOENT or assertion) before implementation.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, it, expect } from 'vitest';

const execFileAsync = promisify(execFile);
const REPO_ROOT = process.cwd();
const SCRIPT = path.resolve(REPO_ROOT, 'scripts', 'compare-tool.mjs');
const FIXTURE = path.resolve(REPO_ROOT, 'tests', 'fixtures', 'ts-billing-fullstack');

async function runCompareTool(args: string[], envExtra: Record<string, string> = {}) {
  const env = { ...process.env, ...envExtra };
  try {
    const res = await execFileAsync(process.execPath, [SCRIPT, ...args], {
      cwd: REPO_ROOT,
      env,
      timeout: 180000,
      maxBuffer: 16 * 1024 * 1024,
    });
    return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err: any) {
    return {
      exitCode: err.code ?? 1,
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
    };
  }
}

describe('compare-tool.mjs acceptance', () => {
  it('prints help and exits 0', async () => {
    const r = await runCompareTool(['--help']);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain('compare-tool');
    expect(r.stdout).toContain('--adapter');
    expect(r.stdout).toContain('--format');
    expect(r.stdout).toContain('--exec');
  }, 30000);

  it('exits 2 when target dir is missing', async () => {
    const r = await runCompareTool(['/nonexistent-dir-xyz']);
    expect(r.exitCode).toBe(2);
  });

  it('exits 2 when berry-check build is missing', async () => {
    const dist = path.resolve(REPO_ROOT, 'dist');
    const bak = path.resolve(REPO_ROOT, 'dist.compare-tool-bak');
    try {
      if (fs.existsSync(dist)) fs.renameSync(dist, bak);
      const r = await runCompareTool([FIXTURE]);
      expect(r.exitCode).toBe(2);
      expect(r.stderr + r.stdout).toContain('build');
    } finally {
      if (fs.existsSync(bak)) fs.renameSync(bak, dist);
    }
  }, 60000);

  it('runs all installed tools on a fixture and exits 0 when thresholds met', async () => {
    const r = await runCompareTool([FIXTURE, '--format', 'pretty']);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain('measured=');
    expect(r.stdout).toContain('skipped=');
    // ai-shipcheck is installed in this repo's node_modules/.bin and runs on TS fixture.
    expect(r.stdout).toContain('ai-shipcheck');
  }, 180000);

  it('exits 1 when a threshold is forced above the maximum achievable', async () => {
    const r = await runCompareTool([FIXTURE], {
      BERRY_PRECISION_THRESHOLD: '1.0001',
      BERRY_RECALL_THRESHOLD: '1.0001',
    });
    expect(r.exitCode).toBe(1);
  }, 180000);

  it('skips uninstalled tools without failing', async () => {
    const r = await runCompareTool([FIXTURE]);
    expect(r.exitCode).toBe(0);
    // trivy is not installed on this machine.
    expect(r.stdout).toContain('trivy');
    expect(r.stdout).toContain('skipped');
  });

  it('runs only the requested adapter with --adapter filter', async () => {
    const r = await runCompareTool([FIXTURE, '--adapter', 'gitleaks']);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain('gitleaks');
    // Only one tool measured; others should be skipped-by-filter, not measured.
    expect(r.stdout).not.toContain('ai-shipcheck');
  });

  it('emits JSON summary with --format json', async () => {
    const r = await runCompareTool([FIXTURE, '--format', 'json']);
    expect(r.exitCode).toBe(0);
    const summary = JSON.parse(r.stdout);
    expect(summary).toHaveProperty('targetDir');
    expect(summary).toHaveProperty('measured');
    expect(summary).toHaveProperty('skipped');
    expect(summary).toHaveProperty('failures');
    expect(summary).toHaveProperty('anyFailure');
    expect(summary).toHaveProperty('tools');
    expect(Array.isArray(summary.tools)).toBe(true);
  }, 180000);

  it('honors --exec gating (pytest skipped without --exec)', async () => {
    const pythonFixture = path.resolve(REPO_ROOT, 'tests', 'fixtures', 'python-mcp-ai');
    const shimDir = fs.mkdtempSync(path.join(os.tmpdir(), 'compare-pytest-shim-'));
    try {
      const pytestBin = path.join(shimDir, 'pytest');
      fs.writeFileSync(pytestBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      const r = await runCompareTool([pythonFixture], {
        PATH: `${shimDir}${path.delimiter}${process.env.PATH ?? ''}`,
      });
      expect(r.exitCode).toBe(0);
      expect(r.stdout).toContain('pytest');
      expect(r.stdout).toContain('needs --exec');
    } finally {
      fs.rmSync(shimDir, { recursive: true, force: true });
    }
  }, 120000);
});

describe('compare-tool.mjs on neighbour ShipCheck folder', () => {
  const SHIPCHECK = '/Users/yegor/Developer/ShipCheck';
  it.skipIf(!fs.existsSync(SHIPCHECK))('runs on ShipCheck and exits 0', async () => {
    const r = await runCompareTool([SHIPCHECK]);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain('measured=');
    expect(r.stdout).toContain('ai-shipcheck');
  }, 300000);
});
