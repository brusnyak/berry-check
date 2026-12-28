/**
 * Regression & coverage tests for zero-config adapter resolution & auto-run:
 * 1. --allow-npx defaults to true (and --no-allow-npx disables it).
 * 2. Catalog metadata covers all 18 integrated adapters with npx/uvx/go-run & install hints.
 * 3. Real resolveBinary() resolves local binaries first, then npx/uvx/pipx/go fallbacks.
 * 4. runExternalAdapters auto-runs all 18 integrated adapters when runtimes are available.
 * 5. Graceful degradation when fetch fails (offline/malformed output) & --exec gating.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { ADAPTER_CATALOG } from '../../src/adapters/catalog.ts';
import { ADAPTER_REGISTRY, runExternalAdapters } from '../../src/adapters/registry.ts';
import { parseArgs } from '../../src/cli.ts';
import type { ResolveFallbackOptions, ResolvedBinary } from '../../src/adapters/runner.ts';
import type { BerryConfig, CapabilityGraph, CliOptions, SurfaceName } from '../../src/types.ts';

const originalPath = process.env.PATH ?? '';
const originalHome = process.env.HOME ?? '';
const tempDirs: string[] = [];

const mockLocalBins = new Set<string>();
const mockExecBinary = vi.fn();

vi.mock('../../src/adapters/runner.ts', async () => {
  const actual = await vi.importActual<typeof import('../../src/adapters/runner.ts')>(
    '../../src/adapters/runner.ts'
  );

  function resolveBinaryMock(binary: string, rootDir: string): string | null;
  function resolveBinaryMock(
    binary: string,
    rootDir: string,
    options: ResolveFallbackOptions
  ): ResolvedBinary | null;
  function resolveBinaryMock(
    binary: string,
    _rootDir: string,
    options?: ResolveFallbackOptions
  ): string | null | ResolvedBinary {
    const localPath = mockLocalBins.has(binary) ? `/mock/bin/${binary}` : null;
    if (!options) return localPath;
    if (localPath) {
      return { command: localPath, prefixArgs: [], viaFallback: false };
    }
    if (!options.allowFallback) return null;
    const specs = [options.npxCommand, ...(options.fallbackCommands ?? [])].filter(
      (c): c is string => Boolean(c && c.trim())
    );
    for (const spec of specs) {
      const [runner, ...prefixArgs] = spec.trim().split(/\s+/);
      if (runner && mockLocalBins.has(runner)) {
        return {
          command: `/mock/bin/${runner}`,
          prefixArgs,
          viaFallback: true,
          runnerCommand: spec.trim(),
        };
      }
    }
    return null;
  }

  return {
    ...actual,
    resolveBinary: resolveBinaryMock,
    execBinary: async (resolvedPath: string, args: string[], cwd: string, timeoutMs: number) =>
      mockExecBinary(resolvedPath, args, cwd, timeoutMs),
  };
});

vi.mock('../../src/adapters/bin-cache.ts', () => ({
  resolveCachedBinary: vi.fn(() => Promise.resolve(null)),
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

function makeOptions(overrides: Partial<CliOptions> = {}): CliOptions {
  return {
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
    ...overrides,
  };
}

function makeConfig(overrides: Partial<BerryConfig> = {}): BerryConfig {
  return {
    version: '1',
    failOn: 'high',
    strict: false,
    licensePolicy: 'local-byo',
    allowNpx: true,
    ignore: [],
    timeouts: {},
    adapters: {},
    ...overrides,
  };
}

describe('Ruff security classification', () => {
  it('keeps review warnings without promoting them to secret or execution blockers', async () => {
    mockLocalBins.add('ruff');
    const codes = ['S108', 'S603', 'S607', 'S105', 'S106', 'S107', 'S602', 'S608'];
    mockExecBinary.mockResolvedValueOnce({
      stdout: JSON.stringify(codes.map((code, i) => ({
        code, message: 'review', filename: '/tmp/test/app.py', location: { row: i + 1 },
      }))),
      stderr: '', exitCode: 1, timedOut: false, durationMs: 1,
    });
    try {
      const adapter = ADAPTER_REGISTRY.find(a => a.id === 'ruff')!;
      const result = await adapter.run(makeGraph({ languages: ['python'], targetFiles: ['app.py'] }), makeConfig(), makeOptions());
      expect(result.findings.map(f => [f.ruleId, f.severity, f.findingClass])).toEqual([
        ['ruff:S108', 'medium', 'python-s108'],
        ['ruff:S603', 'medium', 'python-s603'],
        ['ruff:S607', 'medium', 'python-s607'],
        ['ruff:S105', 'critical', 'hardcoded-secret'],
        ['ruff:S106', 'critical', 'hardcoded-secret'],
        ['ruff:S107', 'critical', 'hardcoded-secret'],
        ['ruff:S602', 'high', 'python-s602'],
        ['ruff:S608', 'high', 'python-s608'],
      ]);
    } finally {
      mockLocalBins.clear();
      mockExecBinary.mockReset();
    }
  });
});

function statusFor(
  result: {
    statuses: Array<{
      id: string;
      ran: boolean;
      skippedReason?: string;
      available: boolean;
      resolvedPath?: string;
      findingsCount?: number;
    }>;
  },
  id: string
) {
  return result.statuses.find((s) => s.id === id);
}

afterEach(() => {
  process.env.PATH = originalPath;
  process.env.HOME = originalHome;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('--allow-npx CLI defaults', () => {
  it('parseArgs returns allowNpx: true with no flags', () => {
    const options = parseArgs(['/tmp/test']);
    expect(options.allowNpx).toBe(true);
  });

  it('parseArgs supports --allow-npx and --no-allow-npx', () => {
    expect(parseArgs(['/tmp/test', '--allow-npx']).allowNpx).toBe(true);
    expect(parseArgs(['/tmp/test', '--no-allow-npx']).allowNpx).toBe(false);
  });
});

describe('ADAPTER_CATALOG fetch & install metadata for all integrated external adapters', () => {
  const integrated = ADAPTER_CATALOG.filter((e) => e.implemented);

  it('has integrated external adapters matching ADAPTER_REGISTRY (including osv-native)', () => {
    expect(integrated.length).toBeGreaterThanOrEqual(30);
    expect(ADAPTER_REGISTRY.length).toBe(integrated.length + 1); // +1 for osv-native builtin
    for (const entry of integrated) {
      expect(entry.installCommand, `${entry.id} has installCommand`).toBeTruthy();
    }
  });

  it('gives Go adapters brew install or go install hints and go run fallbacks', () => {
    for (const id of ['govulncheck', 'gosec', 'gitleaks', 'trivy', 'osv-scanner', 'bearer']) {
      const entry = integrated.find((e) => e.id === id)!;
      expect(entry.npxCommand).toMatch(/^go run /);
      expect(entry.installCommand).toMatch(/brew install|go install/);
    }
  });

  it('gives Python adapters uvx fetch commands, pipx fallbacks, and uv/pip install hints', () => {
    for (const id of ['ruff', 'pip-audit', 'semgrep', 'mcp-scan', 'pytest', 'garak']) {
      const entry = integrated.find((e) => e.id === id)!;
      expect(entry.npxCommand).toMatch(/^uvx /);
      expect(entry.fallbackCommands?.some((c) => /^pipx run /.test(c))).toBe(true);
      expect(entry.installCommand).toMatch(/pip install/);
    }
  });

  it('gives Node fetchable adapters npx --yes commands', () => {
    for (const id of ['ai-shipcheck', 'tsc', 'pnpm-audit', 'promptfoo', 'biome', 'oxlint', 'lockfile-lint', 'secretlint']) {
      const entry = integrated.find((e) => e.id === id)!;
      expect(entry.npxCommand).toMatch(/^npx --yes /);
    }
  });
});

describe('real resolveBinary() fallback resolution', () => {
  it('resolves local binary first, then npx/uvx/pipx/go fallbacks on PATH', async () => {
    const actualRunner = await vi.importActual<typeof import('../../src/adapters/runner.ts')>(
      '../../src/adapters/runner.ts'
    );

    const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-bin-'));
    const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-repo-'));
    tempDirs.push(binDir, repoDir);

    for (const name of ['npx', 'uvx', 'pipx', 'go']) {
      const p = path.join(binDir, name);
      fs.writeFileSync(p, '#!/bin/sh\nexit 0\n', 'utf8');
      fs.chmodSync(p, 0o755);
    }

    process.env.PATH = binDir;
    // findLocalBinary() also probes os.homedir()/.local/bin, which on this
    // machine contains a real uvx. Point HOME at an empty dir so resolution is
    // hermetic and only the shims in binDir are discoverable.
    const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-home-'));
    tempDirs.push(fakeHome);
    process.env.HOME = fakeHome;

    // 1. Node fallback via npx
    const promptfooRes = actualRunner.resolveBinary('promptfoo', repoDir, {
      allowFallback: true,
      npxCommand: 'npx --yes promptfoo',
    });
    expect(promptfooRes).toEqual({
      command: path.join(binDir, 'npx'),
      prefixArgs: ['--yes', 'promptfoo'],
      viaFallback: true,
      runnerCommand: 'npx --yes promptfoo',
    });

    // 2. Python fallback via uvx, then pipx when uvx absent
    const ruffRes = actualRunner.resolveBinary('ruff', repoDir, {
      allowFallback: true,
      npxCommand: 'uvx ruff',
      fallbackCommands: ['pipx run ruff'],
    });
    expect(ruffRes?.command).toBe(path.join(binDir, 'uvx'));
    expect(ruffRes?.prefixArgs).toEqual(['ruff']);

    fs.unlinkSync(path.join(binDir, 'uvx'));
    const ruffPipxRes = actualRunner.resolveBinary('ruff', repoDir, {
      allowFallback: true,
      npxCommand: 'uvx ruff',
      fallbackCommands: ['pipx run ruff'],
    });
    expect(ruffPipxRes).toEqual({
      command: path.join(binDir, 'pipx'),
      prefixArgs: ['run', 'ruff'],
      viaFallback: true,
      runnerCommand: 'pipx run ruff',
    });

    // 3. Go fallback via go run
    const gosecRes = actualRunner.resolveBinary('gosec', repoDir, {
      allowFallback: true,
      npxCommand: 'go run github.com/securego/gosec/v2/cmd/gosec@latest',
    });
    expect(gosecRes).toEqual({
      command: path.join(binDir, 'go'),
      prefixArgs: ['run', 'github.com/securego/gosec/v2/cmd/gosec@latest'],
      viaFallback: true,
      runnerCommand: 'go run github.com/securego/gosec/v2/cmd/gosec@latest',
    });

    // 4. Disabled fallback returns null
    expect(
      actualRunner.resolveBinary('gosec', repoDir, {
        allowFallback: false,
        npxCommand: 'go run github.com/securego/gosec/v2/cmd/gosec@latest',
      })
    ).toBeNull();

    // 5. Local binary takes precedence over fallback
    const localGosec = path.join(binDir, 'gosec');
    fs.writeFileSync(localGosec, '#!/bin/sh\nexit 0\n', 'utf8');
    fs.chmodSync(localGosec, 0o755);
    expect(
      actualRunner.resolveBinary('gosec', repoDir, {
        allowFallback: true,
        npxCommand: 'go run github.com/securego/gosec/v2/cmd/gosec@latest',
      })
    ).toEqual({
      command: localGosec,
      prefixArgs: [],
      viaFallback: false,
    });
  });
});

describe('auto-run coverage across all 31 integrated adapters', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockLocalBins.clear();
    process.env.PATH = originalPath;
  });

  it('auto-runs all 31 integrated adapters on a polyglot repo when runtimes are available', async () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-polyglot-'));
    tempDirs.push(tmpRepo);
    fs.writeFileSync(path.join(tmpRepo, 'run.hitlog.jsonl'), '', 'utf8');

    // Only runtimes + built-in npm + standalone CLIs are present; no other adapter binaries installed locally.
    for (const bin of ['npx', 'uvx', 'go', 'npm', 'opengrep', 'cargo-audit', 'cargo', 'hadolint', 'shellcheck', 'clang-tidy', 'cppcheck']) {
      mockLocalBins.add(bin);
    }

    mockExecBinary.mockImplementation(async (resolvedPath: string, args: string[]) => {
      const joined = `${resolvedPath} ${args.join(' ')}`;

      if (joined.includes('gitleaks')) {
        const idx = args.indexOf('--report-path');
        if (idx >= 0 && args[idx + 1]) {
          fs.writeFileSync(args[idx + 1], '[]', 'utf8');
        }
        return { exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('promptfoo')) {
        const idx = args.indexOf('-o');
        if (idx >= 0 && args[idx + 1]) {
          fs.writeFileSync(
            args[idx + 1],
            JSON.stringify({ results: { stats: { failures: 0, errors: 0 } } }),
            'utf8'
          );
        }
        return { exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('ai-shipcheck')) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            findings: [],
            categories: [{ category: 'Security & Secrets', status: 'assessed' }],
          }),
          stderr: '',
          timedOut: false,
          durationMs: 10,
        };
      }

      if (joined.includes('ruff')) {
        return { exitCode: 0, stdout: '[]', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('pip-audit')) {
        return { exitCode: 0, stdout: JSON.stringify({ dependencies: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('govulncheck')) {
        return { exitCode: 0, stdout: JSON.stringify({ config: { protocol_version: 'v1.0.0' } }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('gosec')) {
        return { exitCode: 0, stdout: JSON.stringify({ Issues: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('opengrep') || joined.includes('semgrep')) {
        return { exitCode: 0, stdout: JSON.stringify({ results: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('osv-scanner')) {
        return { exitCode: 0, stdout: JSON.stringify({ results: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('trivy')) {
        return { exitCode: 0, stdout: JSON.stringify({ Results: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('bearer')) {
        return { exitCode: 0, stdout: JSON.stringify({ findings: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('tsc') || joined.includes('--noEmit')) {
        return { exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('lockfile-lint')) {
        return { exitCode: 0, stdout: JSON.stringify({ errors: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('oxlint')) {
        return { exitCode: 0, stdout: JSON.stringify({ diagnostics: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('secretlint')) {
        return { exitCode: 0, stdout: '[]', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('clang-tidy') || joined.includes('cppcheck')) {
        return { exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('npm') && !joined.includes('pnpm')) {
        return { exitCode: 0, stdout: JSON.stringify({ vulnerabilities: {} }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('pnpm')) {
        return { exitCode: 0, stdout: JSON.stringify({ advisories: {} }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('snyk-agent-scan') || joined.includes('mcp-scan')) {
        return { exitCode: 0, stdout: JSON.stringify({ servers: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('agents-shipgate')) {
        return { exitCode: 0, stdout: JSON.stringify({ findings: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('cargo-audit')) {
        return { exitCode: 0, stdout: JSON.stringify({ vulnerabilities: { list: [] } }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('pytest')) {
        return { exitCode: 0, stdout: '1 passed in 0.01s', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('biome')) {
        return { exitCode: 0, stdout: JSON.stringify({ diagnostics: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('clippy')) {
        return { exitCode: 0, stdout: JSON.stringify({ reason: 'build-finished', success: true }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('kubeconform')) {
        return { exitCode: 0, stdout: JSON.stringify({ resources: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('hadolint') || joined.includes('shellcheck')) {
        return { exitCode: 0, stdout: '[]', stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('eslint')) {
        return { exitCode: 0, stdout: JSON.stringify([]), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('cspell')) {
        return { exitCode: 0, stdout: JSON.stringify({ files: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('markdownlint-cli2')) {
        return { exitCode: 0, stdout: JSON.stringify([]), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('knip')) {
        return { exitCode: 0, stdout: JSON.stringify({ dependencies: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('mypy')) {
        return { exitCode: 0, stdout: JSON.stringify([]), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('deptry')) {
        return { exitCode: 0, stdout: JSON.stringify([]), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('staticcheck')) {
        return { exitCode: 0, stdout: JSON.stringify([]), stderr: '', timedOut: false, durationMs: 10 };
      }

      if (joined.includes('syft')) {
        return { exitCode: 0, stdout: JSON.stringify({ components: [] }), stderr: '', timedOut: false, durationMs: 10 };
      }

      return { exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 10 };
    });

    const graph = makeGraph({
      rootDir: tmpRepo,
      languages: ['typescript', 'javascript', 'python', 'go', 'rust', 'c'],
      packageManagers: ['npm', 'pnpm', 'pip', 'go', 'cargo', 'cmake'],
      hasContainersOrIaC: true,
      surfaces: {
        billing: { active: true, evidence: ['dependency:stripe'] },
        aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
        mcp: { active: true, evidence: ['.mcp.json'] },
        authDb: { active: true, evidence: ['dependency:prisma'] },
        publicWeb: { active: true, evidence: ['dependency:next'] },
        cliPackage: { active: false, evidence: [] },
      },
      manifests: {
        requirementsTxt: 'fastapi==0.115.0\n',
        goMod: 'module example.com/app\ngo 1.22\n',
        mcpJson: { mcpServers: {} },
      },
      allFiles: [
        'src/cli.ts',
        'app.py',
        'tests/test_app.py',
        'main.go',
        'go.mod',
        'Cargo.toml',
        'Cargo.lock',
        'main.c',
        'CMakeLists.txt',
        'requirements.txt',
        'tsconfig.json',
        'package.json',
        'package-lock.json',
        'pnpm-lock.yaml',
        '.mcp.json',
        '.secretlintrc.json',
        'promptfooconfig.yaml',
        'Dockerfile',
        'README.md',
        'biome.json',
        'k8s/deploy.yaml',
        'scripts/check.sh',
        'run.hitlog.jsonl',
      ],
      targetFiles: ['src/cli.ts', 'app.py', 'main.go', 'main.c'],
    });
    fs.mkdirSync(path.join(tmpRepo, 'k8s'), { recursive: true });
    fs.writeFileSync(path.join(tmpRepo, 'k8s', 'deploy.yaml'), 'apiVersion: apps/v1\nkind: Deployment\n', 'utf8');

    const result = await runExternalAdapters(
      graph,
      makeConfig(),
      makeOptions({ targetDir: tmpRepo, exec: true })
    );

    expect(result.statuses).toHaveLength(ADAPTER_REGISTRY.length);
    for (const s of result.statuses) {
      expect(s.applicable, `${s.id} should be applicable`).toBe(true);
      expect(s.ran, `${s.id} should have run (skippedReason=${s.skippedReason})`).toBe(true);
    }
  });

  it('degrades gracefully with clear message when fallback fetch fails offline', async () => {
    mockLocalBins.add('go');
    mockLocalBins.add('npx');
    mockExecBinary.mockResolvedValue({
      exitCode: 1,
      stdout: '',
      stderr: 'network unreachable: could not fetch module',
      timedOut: false,
      durationMs: 25,
    });

    const graph = makeGraph({
      allFiles: ['src/cli.ts', 'tsconfig.json', 'package.json'],
      targetFiles: ['src/cli.ts'],
    });

    const result = await runExternalAdapters(graph, makeConfig(), makeOptions());
    const gitleaks = statusFor(result, 'gitleaks');
    const tsc = statusFor(result, 'tsc');

    expect(gitleaks?.ran).toBe(false);
    expect(gitleaks?.available).toBe(false);
    expect(gitleaks?.skippedReason).toContain('Auto-fetch via "go run github.com/gitleaks/gitleaks/v8@v8.30.1" failed');
    expect(gitleaks?.skippedReason).toContain('brew install gitleaks');

    expect(tsc?.ran).toBe(false);
    expect(tsc?.available).toBe(false);
    expect(tsc?.skippedReason).toContain('Auto-fetch via "npx --yes -p typescript@5.5.3 tsc" failed');
  });

  it('keeps pytest and promptfoo gated behind --exec even when allowNpx is true', async () => {
    mockLocalBins.add('uvx');
    mockLocalBins.add('npx');
    mockExecBinary.mockResolvedValue({
      exitCode: 0,
      stdout: '',
      stderr: '',
      timedOut: false,
      durationMs: 10,
    });

    const graph = makeGraph({
      languages: ['python'],
      packageManagers: ['pip'],
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['dependency:openai'] },
      },
      allFiles: ['tests/test_example.py', 'requirements.txt', 'promptfooconfig.yaml'],
    });

    const result = await runExternalAdapters(
      graph,
      makeConfig(),
      makeOptions({ exec: false, allowNpx: true })
    );

    const pytest = statusFor(result, 'pytest');
    const promptfoo = statusFor(result, 'promptfoo');

    expect(pytest?.ran).toBe(false);
    expect(pytest?.skippedReason).toContain('--exec');
    expect(promptfoo?.ran).toBe(false);
    expect(promptfoo?.skippedReason).toContain('--exec');
  });

  it('honors --no-allow-npx even when config.allowNpx is true', async () => {
    mockLocalBins.add('npx');
    mockLocalBins.add('go');

    const graph = makeGraph({
      allFiles: ['src/cli.ts', 'tsconfig.json', 'package.json'],
      targetFiles: ['src/cli.ts'],
    });

    const result = await runExternalAdapters(
      graph,
      makeConfig({ allowNpx: true }),
      makeOptions({ allowNpx: false })
    );

    const tsc = statusFor(result, 'tsc');
    const gitleaks = statusFor(result, 'gitleaks');
    expect(tsc?.ran).toBe(false);
    expect(tsc?.skippedReason).toContain('--no-allow-npx');
    expect(gitleaks?.ran).toBe(false);
    expect(gitleaks?.skippedReason).toContain('--no-allow-npx');
  });
});
