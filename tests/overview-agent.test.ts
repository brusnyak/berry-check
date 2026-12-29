/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Packet P3: `berry-check overview --format agent` must emit structured JSON
 * (schema "berrycheck/overview/1") with business surfaces carrying per-risk
 * path:line + ruleId, development, marketing, overall, plus unverifiedChecks
 * naming the native-only limit and gate:"not-run".
 *
 * Reproduces AUDIT-REPRO A7: overview agent was lossy prose (no risk paths,
 * no unverified list) while scan --format agent emitted
 * topActions/filesToTouch/unverifiedChecks.
 */

import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateOverview } from '../src/overview/generator.ts';
import { formatOverviewAgent } from '../src/overview/formatters.ts';
import type { CliOptions } from '../src/types.ts';
import type { OverviewAgentReport } from '../src/overview/types.ts';

const ROOT = path.resolve(__dirname, '..');

let tmpDirs: string[] = [];
afterEach(() => {
  for (const dir of tmpDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  tmpDirs = [];
});

function makeFixture(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-check-overview-agent-'));
  tmpDirs.push(dir);
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  // Known JWT risk: hardcoded signing secret, detected natively by the auth analyzer.
  fs.writeFileSync(
    path.join(dir, 'src', 'auth.ts'),
    'export const JWT_SECRET = "hardcoded-secret-in-visible-path";\n',
  );
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'overview-agent-fixture', version: '1.0.0', bin: { 'overview-agent-fixture': './dist/cli.js' } }),
  );
  return dir;
}

function overviewOptions(targetDir: string): CliOptions {
  return {
    command: 'overview',
    targetDir,
    scope: 'full',
    failOn: 'high',
    format: 'agent',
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

describe('overview --format agent', () => {
  it('emits structured JSON with schema berrycheck/overview/1', async () => {
    const dir = makeFixture();
    const report = await generateOverview(overviewOptions(dir));
    const output = formatOverviewAgent(report);

    // Must parse as JSON (previous implementation emitted lossy prose).
    const parsed = JSON.parse(output) as OverviewAgentReport;
    expect(parsed.schema).toBe('berrycheck/overview/1');
    expect(parsed.tool).toBe('berry-check');
    expect(parsed.targetDir).toBe(path.resolve(dir));
    expect(parsed.gate).toBe('not-run');

    // Business surfaces carry per-risk path:line + ruleId.
    const authRisk = parsed.business.risks.find(
      (r) => r.path === 'src/auth.ts' && r.ruleId === 'berry:auth-weak-jwt-secret',
    );
    expect(authRisk).toBeDefined();
    expect(authRisk?.where).toBe('src/auth.ts:1');
    expect(authRisk?.severity).toBe('critical');
    const authSurface = parsed.business.surfaces.find((s) => s.name === 'auth');
    expect(authSurface?.active).toBe(true);
    expect(
      authSurface?.risks.some((r) => r.ruleId === 'berry:auth-weak-jwt-secret'),
    ).toBe(true);

    // Development / marketing / overall sections present.
    expect(Array.isArray(parsed.development.languages)).toBe(true);
    expect(typeof parsed.marketing.positioning).toBe('string');
    expect(typeof parsed.overall.oneLiner).toBe('string');

    // unverifiedChecks names the native-only limit and is non-empty.
    expect(Array.isArray(parsed.unverifiedChecks) && parsed.unverifiedChecks.length).toBeGreaterThan(0);
    expect(
      parsed.unverifiedChecks.some(
        (c) => c.reason === 'external adapters and gate verdict require scan',
      ),
    ).toBe(true);
  });
});
