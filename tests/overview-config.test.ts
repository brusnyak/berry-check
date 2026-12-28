/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Reproduces packet P2 bugs: `berry-check overview` must honour the target
 * directory's `.berrycheck.json` `ignore[]` and report the tool's own version
 * (resolved from the module location, never `process.cwd()`).
 */

import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateOverview } from '../src/overview/generator.ts';
import type { CliOptions } from '../src/types.ts';

const ROOT = path.resolve(__dirname, '..');
const TOOL_VERSION = JSON.parse(
  fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'),
).version as string;

let tmpDirs: string[] = [];
afterEach(() => {
  for (const dir of tmpDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  tmpDirs = [];
});

function makeFixture(ignore: string[]): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-check-overview-'));
  tmpDirs.push(dir);
  fs.writeFileSync(path.join(dir, '.berrycheck.json'), JSON.stringify({ ignore }));
  // Fixture package.json declares a bogus version to catch CWD version resolution.
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'overview-fixture', version: '9.9.9' }),
  );
  fs.mkdirSync(path.join(dir, 'examples'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  // Ignored path: bad JWT here must NOT appear in overview risks.
  fs.writeFileSync(
    path.join(dir, 'examples', 'bad.ts'),
    'export const JWT_SECRET = "hardcoded-secret-in-ignored-path";\n',
  );
  // Non-ignored path: bad JWT here MUST still appear in overview risks.
  fs.writeFileSync(
    path.join(dir, 'src', 'auth.ts'),
    'export const JWT_SECRET = "hardcoded-secret-in-visible-path";\n',
  );
  return dir;
}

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

describe('overview honours target config', () => {
  it('reports the tool version, not the fixture/CWD package version', async () => {
    const dir = makeFixture(['examples/**']);
    const report = await generateOverview(overviewOptions(dir));
    expect(report.version).toBe(TOOL_VERSION);
    expect(report.version).not.toBe('9.9.9');
    expect(report.targetDir).toBe(path.resolve(dir));
  });

  it('excludes native findings in ignored paths', async () => {
    const dir = makeFixture(['examples/**']);
    const report = await generateOverview(overviewOptions(dir));
    const ignored = report.business.risks.some(
      (r) => r.path === 'examples/bad.ts' || r.path.startsWith('examples/'),
    );
    expect(ignored).toBe(false);
    // Non-ignored findings are still reported.
    expect(
      report.business.risks.some((r) => r.path === 'src/auth.ts'),
    ).toBe(true);
  });
});
