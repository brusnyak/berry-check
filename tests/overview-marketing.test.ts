/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Packet P4 — marketing/CI honesty in `berry-check overview`.
 * Reproduces AUDIT-REPRO-2026-12-28 rows A4/A5 before the fix:
 *   A4: an empty `public/` dir made a CLI "accessible via browser"
 *       (publicEntrypoint: true).
 *   A5: CI steps were always [] because workflow YAML was read as JSON.
 */

import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateOverview } from '../src/overview/generator.ts';
import type { CliOptions } from '../src/types.ts';

let tmpDirs: string[] = [];
afterEach(() => {
  for (const dir of tmpDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  tmpDirs = [];
});

function overviewOptions(targetDir: string): CliOptions {
  return {
    command: 'overview',
    targetDir,
    scope: 'full',
    failOn: 'high',
    format: 'pretty',
    strict: false,
    exec: false,
    allowNpx: true,
    quiet: true,
    ossOnly: false,
    auditPack: false,
    auditPackDir: '',
    aiReview: false,
  } as CliOptions;
}

function write(rel: string, content: string, baseDir: string): void {
  fs.writeFileSync(path.resolve(baseDir, rel), content);
}

/** CLI package with an empty public/ dir — the A4 fixture. */
function makeCliWithEmptyPublic(dir: string): void {
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({
      name: 'cli-fixture',
      version: '1.0.0',
      bin: { 'cli-fixture': 'dist/cli.js' },
    }),
  );
  fs.mkdirSync(path.join(dir, 'public'), { recursive: true });
}

describe('overview marketing honesty', () => {
  it('empty public/ alone is not a web entrypoint (A4)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-check-a4-'));
    tmpDirs.push(dir);
    makeCliWithEmptyPublic(dir);
    const report = await generateOverview(overviewOptions(dir));
    expect(report.marketing.publicEntrypoint).toBe(false);
    expect(report.marketing.discovery).not.toContain(
      expect.stringContaining('accessible via browser'),
    );
    // A real entrypoint still counts.
    expect(report.marketing.positioning).toBe('developer-tool');
  });

  it('index.html or framework entry / vite-next config still count', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-check-a4b-'));
    tmpDirs.push(dir);
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'web-fixture', version: '1.0.0' }),
    );
    write('index.html', '<html></html>', dir);
    const report = await generateOverview(overviewOptions(dir));
    expect(report.marketing.publicEntrypoint).toBe(true);
    expect(report.marketing.discovery).toContain(
      'Web entrypoint (accessible via browser)',
    );
  });

  it('ci.steps lists step names from YAML run:/uses: lines (A5)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-check-a5-'));
    tmpDirs.push(dir);
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'ci-fixture', version: '1.0.0' }),
    );
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    write(
      '.github/workflows/ci.yml',
      [
        'name: CI',
        'on:',
        '  push:',
        '    branches: [main]',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: npm ci',
        '      - uses: actions/checkout@v4',
        '      - run: npm test',
      ].join('\n'),
      dir,
    );
    const report = await generateOverview(overviewOptions(dir));
    expect(report.development.ci.hasCI).toBe(true);
    expect(report.development.ci.workflowFiles).toContain(
      '.github/workflows/ci.yml',
    );
    expect(report.development.ci.steps).toContain('npm ci');
    expect(report.development.ci.steps).toContain('actions/checkout@v4');
    expect(report.development.ci.steps).toContain('npm test');
  });

  it('ci.steps lists steps from YAML - name: then indented run:/uses: (A5 continuation style)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-check-a5c-'));
    tmpDirs.push(dir);
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'ci-fixture-cont', version: '1.0.0' }),
    );
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    write(
      '.github/workflows/ci.yml',
      [
        'name: CI',
        'on:',
        '  push:',
        '    branches: [main]',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - name: Install deps',
        '        run: npm ci',
        '      - name: Checkout',
        '        uses: actions/checkout@v4',
        '      - name: Run tests',
        '        run: npm test',
      ].join('\n'),
      dir,
    );
    const report = await generateOverview(overviewOptions(dir));
    expect(report.development.ci.hasCI).toBe(true);
    expect(report.development.ci.workflowFiles).toContain(
      '.github/workflows/ci.yml',
    );
    expect(report.development.ci.steps).toContain('npm ci');
    expect(report.development.ci.steps).toContain('actions/checkout@v4');
    expect(report.development.ci.steps).toContain('npm test');
  });
});
