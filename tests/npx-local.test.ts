/**
 * TDD: npx berry-check resolves to local dist/ not npm registry cache.
 *
 * The essential contract: node_modules/.bin/berry-check is a symlink to
 * dist/cli.js, and npx reports the local package version (not the stale
 * registry cache).
 */

import { describe, it, expect } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'util';
import fs from 'node:fs';
import path from 'node:path';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(__dirname, '..');

describe('npx berry-check resolves to local dist/', () => {
  it('node_modules/.bin/berry-check symlink exists pointing to dist/cli.js', async () => {
    const bin = path.join(ROOT, 'node_modules', '.bin', 'berry-check');
    const target = fs.readlinkSync(bin);
    expect(target).toBe('../../dist/cli.js');
  });

  it('npx berry-check --version matches local package version', async () => {
    const pkgVersion = require(path.join(ROOT, 'package.json')).version;
    const { stdout } = await execFileAsync('npx', ['--no-install', 'berry-check', '--version'], {
      cwd: ROOT,
    });
    expect(stdout.trim()).toBe(pkgVersion);
  });
});
