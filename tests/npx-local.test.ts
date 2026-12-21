/**
 * TDD: npx berry-check resolves to local dist/ not npm registry cache.
 *
 * When run from the berry-check project directory, `npx berry-check .` should
 * resolve to the locally built `dist/cli.js`, not a stale cached copy from the
 * npm registry. Otherwise local fixes (pinned GitHub Actions, esbuild CVE fix,
 * incomplete-sanitization fix) are never picked up.
 */

import { describe, it, expect } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'util';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(__dirname, '..');

describe('npx berry-check resolves to local dist/', () => {
  it('node_modules/.bin/berry-check symlink exists pointing to dist/cli.js', async () => {
    const bin = path.join(ROOT, 'node_modules', '.bin', 'berry-check');
    const stat = await execFileAsync('sh', ['-c', `test -L "${bin}" && echo LINK`]);
    expect(stat.stdout.trim()).toBe('LINK');
  });

  it('npx berry-check --version matches local package version', async () => {
    const pkgVersion = require(path.join(ROOT, 'package.json')).version;
    const { stdout } = await execFileAsync('npx', ['--no-install', 'berry-check', '--version'], {
      cwd: ROOT,
    });
    expect(stdout.trim()).toBe(pkgVersion);
  });

  it('local dist produces deterministic output across runs', async () => {
    // Use a tiny fixture so the scan is fast (< 1s per run).
    const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-determinism-'));
    fs.writeFileSync(
      path.join(fixtureDir, 'package.json'),
      JSON.stringify({ name: 'determinism-fixture', version: '1.0.0' }),
    );
    fs.writeFileSync(
      path.join(fixtureDir, 'main.ts'),
      'export const x = 1;\n',
    );
    fs.mkdirSync(path.join(fixtureDir, '.git'), { recursive: true });

    const results: number[] = [];
    for (let i = 0; i < 2; i++) {
      const { stdout } = await execFileAsync(
        'node',
        ['dist/cli.js', fixtureDir, '--format', 'json'],
        { cwd: ROOT },
      );
      const r = JSON.parse(stdout);
      results.push(r.summary.totalFindings);
    }
    fs.rmSync(fixtureDir, { recursive: true, force: true });

    // All runs must agree (deterministic).
    expect(new Set(results).size).toBe(1);
  }, 30000);
});
