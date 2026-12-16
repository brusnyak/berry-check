/**
 * Regression test for the silent-data-loss bug where a JSON-emitting external
 * adapter reports `ran: true` and non-empty `assessedCategories` even though
 * `JSON.parse` of its output threw and all parsed findings were discarded.
 *
 * gitleaks (and the other JSON-parsing adapters) gate `ran` on `parsedOk`:
 *   const ranOk = !res.timedOut && !res.spawnError && parsedOk;
 *   status.ran = ranOk;
 *   assessedCategories: ranOk ? ['Security & Secrets'] : []
 *
 * When the tool exits 0 but emits malformed/empty JSON, `parsedOk` must stay
 * false so the adapter does not masquerade as a clean successful run.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, afterEach } from 'vitest';
import { runScan } from '../../src/index.ts';
import type { CliOptions, AdapterStatus, ScanReport } from '../../src/types.ts';

const tempPaths: string[] = [];
const originalPath = process.env.PATH ?? '';

afterEach(() => {
  process.env.PATH = originalPath;
  while (tempPaths.length > 0) {
    const p = tempPaths.pop()!;
    fs.rmSync(p, { recursive: true, force: true });
  }
});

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

/** Prepend a temp bin dir to PATH so resolveBinary picks up our shim. */
function shimmedPath(script: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-parsedok-'));
  tempPaths.push(dir);
  const bin = path.join(dir, 'gitleaks');
  fs.writeFileSync(bin, `#!/usr/bin/env node\n${script}\n`, 'utf8');
  fs.chmodSync(bin, 0o755);
  process.env.PATH = dir + path.delimiter + process.env.PATH;
  return dir;
}

function adapterStatus(report: ScanReport, id: string): AdapterStatus | undefined {
  return report.adapters.find((a) => a.id === id);
}

describe('parsedOk regression — no silent data loss on malformed adapter JSON', () => {
  it('reports ran=false when gitleaks emits malformed JSON (exit 0)', async () => {
    // Shim exits 0 but writes non-JSON to --report-path.
    shimmedPath(`
      import fs from 'node:fs';
      const args = process.argv;
      const reportPath = args[args.indexOf('--report-path') + 1];
      if (reportPath) {
        try { fs.writeFileSync(reportPath, 'this is not json {{{'); } catch {}
      }
      process.exit(0);
    `);

    const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-parsedok-fixture-'));
    tempPaths.push(fixture);
    fs.writeFileSync(path.join(fixture, 'package.json'), '{}', 'utf8');

    const report = await runScan(makeScanOptions(fixture));
    const adapter = adapterStatus(report, 'gitleaks');

    expect(adapter, 'gitleaks adapter status present').toBeDefined();
    expect(adapter!.ran).toBe(false);
    expect(adapter!.assessedCategories).toEqual([]);
    expect(adapter!.findingsCount).toBe(0);
    expect(report.findings.some((f) => (f.detectedBy ?? []).includes('gitleaks'))).toBe(false);
  });

  it('reports ran=false when gitleaks emits empty JSON file (exit 0)', async () => {
    shimmedPath(`
      import fs from 'node:fs';
      const args = process.argv;
      const reportPath = args[args.indexOf('--report-path') + 1];
      if (reportPath) {
        try { fs.writeFileSync(reportPath, ''); } catch {}
      }
      process.exit(0);
    `);

    const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-parsedok-fixture-'));
    tempPaths.push(fixture);
    fs.writeFileSync(path.join(fixture, 'package.json'), '{}', 'utf8');

    const report = await runScan(makeScanOptions(fixture));
    const adapter = adapterStatus(report, 'gitleaks');

    expect(adapter!.ran).toBe(false);
    expect(adapter!.assessedCategories).toEqual([]);
  });

  it('still reports ran=true when gitleaks emits valid JSON (exit 0)', async () => {
    shimmedPath(`
      import fs from 'node:fs';
      const args = process.argv;
      const reportPath = args[args.indexOf('--report-path') + 1];
      if (reportPath) {
        try { fs.writeFileSync(reportPath, JSON.stringify([{ RuleID: 'test-rule', Description: 't', File: 'x.ts', StartLine: 1 }])); } catch {}
      }
      process.exit(0);
    `);

    const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-parsedok-fixture-'));
    tempPaths.push(fixture);
    fs.writeFileSync(path.join(fixture, 'package.json'), '{}', 'utf8');

    const report = await runScan(makeScanOptions(fixture));
    const adapter = adapterStatus(report, 'gitleaks');

    expect(adapter!.ran).toBe(true);
    expect(adapter!.assessedCategories).toContain('Security & Secrets');
  });
});
