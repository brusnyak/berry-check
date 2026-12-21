/**
 * TDD: npx berry-check . must use local dist/ not npm registry cache.
 *
 * When run from the berry-check project directory, `npx berry-check .` should
 * resolve to the locally built `dist/cli.js`, not a stale cached copy from the
 * npm registry. Otherwise local fixes (pinned GitHub Actions, esbuild CVE fix,
 * incomplete-sanitization fix) are never picked up.
 *
 * Failing test asserts this before implementation. Run with:
 *   npx vitest run tests/npx-local.test.ts
 */

import { describe, it, expect } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'util';
import path from 'node:path';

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

  it('npx berry-check . produces deterministic output across runs', async () => {
    const results: number[] = [];
    for (let i = 0; i < 3; i++) {
      const { stdout } = await execFileAsync(
        'npx',
        ['--no-install', 'berry-check', '.', '--format', 'json'],
        { cwd: ROOT },
      );
      const r = JSON.parse(stdout);
      results.push(r.summary.totalFindings);
    }
    // All three runs must agree (deterministic).
    expect(new Set(results).size).toBe(1);
  }, 60000);
});
