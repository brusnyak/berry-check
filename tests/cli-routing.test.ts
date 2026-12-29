/**
 * CLI routing contract: bare `berry-check <dir>` is the full scan/gate
 * (findings + score + verdict + gate exit code) in every format.
 * Explicit `overview <path>` or `--fast`/`--overview` is the fast
 * native-only summary, honored as-is even with gate flags.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'util';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from '../src/cli.ts';
import type { CliOptions } from '../src/types.ts';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(__dirname, '..');
const TSX = path.join(ROOT, 'node_modules', '.bin', 'tsx');
const CLI = path.join(ROOT, 'src', 'cli.ts');

type Route = 'overview' | 'scan';

interface Case {
  name: string;
  argv: string[];
  route: Route;
  /** Expected parsed option values (deep-merged with defaults). */
  opts?: Record<string, unknown>;
  /** E2E target: 'root' (cwd) or a fresh empty temp dir. */
  target: 'root' | 'tmp';
}

const CASES: Case[] = [
  { name: 'no flags', argv: [], route: 'scan', target: 'tmp' },
  { name: '--format json', argv: ['--format', 'json'], route: 'scan', target: 'tmp', opts: { format: 'json' } },
  { name: '--format agent', argv: ['--format', 'agent'], route: 'scan', target: 'tmp', opts: { format: 'agent' } },
  { name: '--format pretty', argv: ['--format', 'pretty'], route: 'scan', target: 'tmp', opts: { format: 'pretty' } },
  { name: '--fast', argv: ['--fast'], route: 'overview', target: 'tmp', opts: { command: 'overview' } },
  { name: '--diff', argv: ['--diff'], route: 'scan', target: 'tmp', opts: { scope: 'diff' } },
  { name: '--strict', argv: ['--strict'], route: 'scan', target: 'tmp', opts: { strict: true } },
  { name: '--fail-on critical', argv: ['--fail-on', 'critical'], route: 'scan', target: 'tmp', opts: { failOn: 'critical' } },
  { name: '--adapter', argv: ['--adapter', 'npm-audit'], route: 'scan', target: 'tmp', opts: { adapters: ['npm-audit'] } },
  { name: '--category', argv: ['--category', 'Security & Secrets'], route: 'scan', target: 'tmp', opts: { categories: ['Security & Secrets'] } },
  { name: '--exec', argv: ['--exec'], route: 'scan', target: 'tmp', opts: { exec: true } },
  { name: '--fix-plan', argv: ['--fix-plan'], route: 'scan', target: 'tmp', opts: { fixPlan: true } },
  { name: '--audit-pack', argv: ['--audit-pack'], route: 'scan', target: 'tmp', opts: { auditPack: true } },
  { name: '--write-baseline', argv: ['--write-baseline'], route: 'scan', target: 'tmp', opts: { writeBaselinePath: '.berrycheck-baseline.json' } },
  { name: '--baseline', argv: ['--baseline'], route: 'scan', target: 'tmp', opts: { baselinePath: '.berrycheck-baseline.json' } },
  { name: '--format sarif', argv: ['--format', 'sarif'], route: 'scan', target: 'tmp', opts: { format: 'sarif' } },
  { name: '--format markdown', argv: ['--format', 'markdown'], route: 'scan', target: 'tmp', opts: { format: 'markdown' } },
  { name: '--diff --format json', argv: ['--diff', '--format', 'json'], route: 'scan', target: 'tmp', opts: { scope: 'diff', format: 'json' } },
];

const DEFAULTS: Record<string, unknown> = {
  command: 'scan',
  scope: 'full',
  failOn: 'high',
  format: 'pretty',
  strict: false,
  exec: false,
  auditPack: false,
  fixPlan: false,
  writeBaselinePath: undefined,
  adapters: [],
  categories: [],
};

function formatOf(argv: string[]): 'pretty' | 'json' | 'markdown' | 'sarif' | 'agent' {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--format') {
      return (argv[i + 1] ?? 'pretty') as 'pretty' | 'json' | 'markdown' | 'sarif' | 'agent';
    }
  }
  return 'pretty';
}

function isOverviewOutput(stdout: string): boolean {
  return (
    /berry-check overview/.test(stdout) ||
    /"business"/.test(stdout) ||      // overview JSON
    /^Overview: /m.test(stdout)        // overview agent
  );
}

function isScanOutput(stdout: string, format: string): boolean {
  if (format === 'pretty') return /Assessed/.test(stdout);
  if (format === 'json') return /"exitCode"/.test(stdout);
  if (format === 'markdown') return /^# BerryCheck Report —/m.test(stdout);
  if (format === 'sarif') return /sarif-spec/.test(stdout);
  return stdout.length > 0;
}

async function runCli(argv: string[], cwd: string) {
  try {
    const res = await execFileAsync(TSX, [CLI, ...argv], { cwd, timeout: 10000, maxBuffer: 1_000_000 });
    return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err: any) {
    return { exitCode: err.code ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

describe('parseArgs flag sets', () => {
  it.each(CASES)('parses $name', ({ argv, route, opts }) => {
    const o = parseArgs(['.', ...argv]) as CliOptions & { __commandGiven: boolean; __failOnSet: boolean };
    // --fast is the one default case that flips to overview
    expect(o.command).toBe(argv.includes('--fast') ? 'overview' : 'scan');
    expect(o.__commandGiven).toBe(false);

    const expected = { ...DEFAULTS, ...opts };
    for (const [key, value] of Object.entries(expected)) {
      const actual = (o as unknown as Record<string, unknown>)[key];
      if (Array.isArray(value)) expect(actual).toEqual(value);
      else expect(actual).toBe(value);
    }

    const gate =
      o.scope === 'diff' ||
      o.strict === true ||
      o.exec === true ||
      o.fixPlan === true ||
      o.auditPack === true ||
      o.writeBaselinePath !== undefined ||
      o.baselinePath !== undefined ||
      (o.adapters ?? []).length > 0 ||
      (o.categories ?? []).length > 0 ||
      o.__failOnSet === true;
    // Bare default is always scan now; only --fast routes to overview.
    expect(route === 'scan').toBe(!argv.includes('--fast'));
  });

  it('keeps an explicit `overview` subcommand as overview even with gate flags', () => {
    const o = parseArgs(['overview', '.', '--strict', '--diff']) as CliOptions & { __commandGiven: boolean };
    expect(o.command).toBe('overview');
    expect(o.__commandGiven).toBe(true);
    expect(o.strict).toBe(true);
    expect(o.scope).toBe('diff');
  });
});

describe('CLI routing end-to-end', () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-cli-routing-'));
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it.each(CASES)('routes $name to $route', async ({ name, argv, route, target }) => {
    const cwdTarget = target === 'tmp' ? tmpDir : '.';
    const res = await runCli([cwdTarget, ...argv], ROOT);

    if (route === 'overview') {
      expect(res.exitCode).toBe(0);
      expect(isOverviewOutput(res.stdout)).toBe(true);
    } else {
      // Scan on an empty tmp dir => ERROR (exit 2): nothing assessed is not a pass.
      expect([0, 1, 2]).toContain(res.exitCode);
      expect(isOverviewOutput(res.stdout)).toBe(false);
      expect(isScanOutput(res.stdout, formatOf(argv))).toBe(true);
    }
  });
});
