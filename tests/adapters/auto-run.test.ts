/**
 * TDD regression tests:
 * 1. --allow-npx defaults to true (missing adapters auto-run via npx).
 * 2. Missing npx-able adapters actually run via npx (status.ran === true).
 * 3. code-exec adapters (pytest/promptfoo) still require --exec.
 *
 * Mocks runner.ts so we control binary resolution/execution without real tools.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { runExternalAdapters } from '../../src/adapters/registry.ts';
import { parseArgs } from '../../src/cli.ts';
import type { BerryConfig, CapabilityGraph, CliOptions, SurfaceName } from '../../src/types.ts';

const originalPath = process.env.PATH ?? '';
const mockResolveBinary = vi.fn();
const mockExecBinary = vi.fn();

vi.mock('../../src/adapters/runner.ts', () => ({
  resolveBinary: (binary: string, rootDir: string) => mockResolveBinary(binary, rootDir),
  execBinary: async (
    resolvedPath: string,
    args: string[],
    cwd: string,
    timeoutMs: number
  ) => mockExecBinary(resolvedPath, args, cwd, timeoutMs),
}));

function makeGraph(overrides: Partial<CapabilityGraph> = {}): CapabilityGraph {
  const surfaces: Record<SurfaceName, { active: boolean; evidence: string[] }> = {
    billing: { active: false, evidence: [] },
    aiLlm: { active: false, evidence: [] },
    mcp: { active: false, evidence: [] },
    authDb: { active: false, evidence: [] },
    publicWeb: { active: false, evidence: [] },
    cliPackage: { active: false, evidence: [] },
  };

  return {
    rootDir: '/tmp/test',
    isGitRepo: true,
    languages: ['typescript'],
    frameworks: [],
    packageManagers: ['npm'],
    surfaces,
    allFiles: ['src/cli.ts', 'package.json', 'package-lock.json'],
    targetFiles: ['src/cli.ts'],
    diffHunks: new Map(),
    manifests: {},
    ...overrides,
  };
}

// Minimal valid ai-shipcheck JSON output so its parser marks categories assessed.
const aiShipcheckJson = JSON.stringify({
  findings: [],
  categories: [{ category: 'Security & Secrets', status: 'assessed' }],
});

function statusFor(
  result: { statuses: Array<{ id: string; ran: boolean; skippedReason?: string; available: boolean; findingsCount?: number }> },
  id: string
) {
  return result.statuses.find((s) => s.id === id);
}

describe('--allow-npx defaults to true', () => {
  it('parseArgs returns allowNpx: true with no flags', () => {
    const options = parseArgs(['/tmp/test']);
    expect(options.allowNpx).toBe(true);
  });

  it('parseArgs still allows --allow-npx to be passed explicitly', () => {
    const options = parseArgs(['/tmp/test', '--allow-npx']);
    expect(options.allowNpx).toBe(true);
  });
});

describe('adapter auto-run via npx', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    process.env.PATH = originalPath;
    // npx is always available; nothing else is installed locally
    mockResolveBinary.mockImplementation((binary: string) => {
      return binary === 'npx' ? '/usr/local/bin/npx' : null;
    });
    mockExecBinary.mockImplementation(async (resolvedPath: string) => {
      if (resolvedPath === '/usr/local/bin/npx') {
        return {
          exitCode: 0,
          stdout: aiShipcheckJson,
          stderr: '',
          timedOut: false,
          durationMs: 100,
        };
      }
      return {
        exitCode: 0,
        stdout: '',
        stderr: '',
        timedOut: false,
        durationMs: 100,
      };
    });
  });

  afterEach(() => {
    process.env.PATH = originalPath;
  });

  const optionsWithNpx: CliOptions = {
    command: 'scan',
    targetDir: '/tmp/test',
    scope: 'full',
    failOn: 'high',
    format: 'pretty',
    strict: false,
    exec: false,
    allowNpx: true,
    ossOnly: false,
    auditPack: false,
    auditPackDir: '.berrycheck',
    aiReview: false,
    quiet: true,
  };

  const configWithNpx: BerryConfig = {
    version: '1',
    failOn: 'high',
    strict: false,
    licensePolicy: 'local-byo',
    allowNpx: true,
    ignore: [],
    timeouts: {},
    adapters: {},
  };

  it('auto-runs ai-shipcheck via npx when binary is missing locally', async () => {
    const graph = makeGraph();
    const result = await runExternalAdapters(graph, configWithNpx, optionsWithNpx);
    const aiShipcheck = statusFor(result, 'ai-shipcheck');

    expect(aiShipcheck, 'ai-shipcheck adapter status present').toBeDefined();
    expect(aiShipcheck!.ran).toBe(true);
    expect(aiShipcheck!.skippedReason).toBeUndefined();
    expect(aiShipcheck!.available).toBe(true);
    expect(mockExecBinary.mock.calls.some(([resolved]) => resolved === '/usr/local/bin/npx')).toBe(true);
  });

  it('does not skip npx-able adapters with "not found" skippedReason when npx is available', async () => {
    const graph = makeGraph();
    const result = await runExternalAdapters(graph, configWithNpx, optionsWithNpx);
    const skipped = result.statuses.filter(
      (s) => s.applicable && !s.ran && s.skippedReason && /not found|not installed/i.test(s.skippedReason)
    );
    const aiShipcheckSkipped = skipped.find((s) => s.id === 'ai-shipcheck');
    expect(aiShipcheckSkipped).toBeUndefined();
  });
});

describe('code-exec adapters still require --exec', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    process.env.PATH = originalPath;
    mockResolveBinary.mockImplementation(() => null);
    mockExecBinary.mockResolvedValue({
      exitCode: 0,
      stdout: '',
      stderr: '',
      timedOut: false,
      durationMs: 100,
    });
  });

  afterEach(() => {
    process.env.PATH = originalPath;
  });

  it('pytest is skipped without --exec even when allowNpx is true', async () => {
    const graph = makeGraph({
      languages: ['python'],
      packageManagers: ['pip'],
      allFiles: ['tests/test_example.py', 'requirements.txt'],
    });
    const options: CliOptions = {
      command: 'scan',
      targetDir: '/tmp/test',
      scope: 'full',
      failOn: 'high',
      format: 'pretty',
      strict: false,
      exec: false,
      allowNpx: true,
      ossOnly: false,
      auditPack: false,
      auditPackDir: '.berrycheck',
      aiReview: false,
      quiet: true,
    };
    const config: BerryConfig = {
      version: '1',
      failOn: 'high',
      strict: false,
      licensePolicy: 'local-byo',
      allowNpx: true,
      ignore: [],
      timeouts: {},
      adapters: {},
    };

    const result = await runExternalAdapters(graph, config, options);
    const pytest = statusFor(result, 'pytest');

    expect(pytest, 'pytest adapter status present').toBeDefined();
    expect(pytest!.ran).toBe(false);
    expect(pytest!.skippedReason).toContain('--exec');
  });
});
