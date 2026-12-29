/**
 * Tests for berry-check adapter/category selection, diff scoping, and gate logic.
 */

import { describe, it, expect } from 'vitest';
import { runExternalAdapters, ADAPTER_REGISTRY } from '../src/adapters/registry.ts';
import { runNativeAnalyzers } from '../src/analyzers/index.ts';
import { evaluateGate } from '../src/gate.ts';
import type { BerryConfig, CapabilityGraph, CliOptions, SurfaceName, AdapterStatus } from '../src/types.ts';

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
    allFiles: ['src/cli.ts', 'src/index.ts', 'package.json', 'package-lock.json'],
    targetFiles: ['src/cli.ts', 'src/index.ts'],
    diffHunks: new Map(),
    manifests: {},
    ...overrides,
  };
}

function makeCliOptions(overrides: Partial<CliOptions> = {}): CliOptions {
  return {
    command: 'scan',
    targetDir: '/tmp/test',
    scope: 'full',
    failOn: 'high',
    format: 'pretty',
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

const DEFAULT_CONFIG: BerryConfig = {
  version: '1',
  failOn: 'high',
  strict: false,
  licensePolicy: 'local-byo',
  allowNpx: false,
  ignore: [],
  timeouts: {},
  adapters: {},
  surfaces: {},
  rules: { disable: [] },
};

const emitsById = new Map(ADAPTER_REGISTRY.map((a) => [a.id, a.emitsCategories ?? [a.category]]));

describe('adapter/category selection', () => {
  it('runs all applicable adapters when no filters given', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
        billing: { active: true, evidence: ['dependency:stripe'] },
      },
    });

    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeCliOptions());

    const aiShipcheck = res.statuses.find((s) => s.id === 'ai-shipcheck');
    expect(aiShipcheck?.applicable).toBe(true);

    const npmAudit = res.statuses.find((s) => s.id === 'npm-audit');
    expect(npmAudit?.applicable).toBe(true);

    // Go and Python tools should NOT be applicable to a pure TS project
    expect(res.statuses.find((s) => s.id === 'ruff')?.applicable).toBe(false);
    expect(res.statuses.find((s) => s.id === 'govulncheck')?.applicable).toBe(false);
    expect(res.statuses.find((s) => s.id === 'gosec')?.applicable).toBe(false);
  });

  it('skips adapters when their required surface is inactive', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: false, evidence: [] },
        billing: { active: false, evidence: [] },
        mcp: { active: false, evidence: [] },
      },
    });

    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeCliOptions());

    expect(res.statuses.find((s) => s.id === 'promptfoo')?.ran).toBe(false);
    expect(res.statuses.find((s) => s.id === 'garak')?.ran).toBe(false);
    expect(res.statuses.find((s) => s.id === 'npm-audit')?.applicable).toBe(true);
  });

  it('filters findings by --adapter flag', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
      },
    });

    const res = await runExternalAdapters(
      graph,
      DEFAULT_CONFIG,
      makeCliOptions({ adapters: ['npm-audit'] })
    );

    for (const f of res.findings) {
      expect(f.detectedBy).toContain('npm-audit');
    }
    expect(res.findings.some((f) => f.detectedBy.includes('ai-shipcheck'))).toBe(false);

    const excluded = res.statuses.find((s) => s.id === 'gitleaks');
    expect(excluded?.skippedReason).toBe('Excluded by --adapter/--category filter');
  });

  it('matches multi-category adapters under --category flag', async () => {
    const graph = makeGraph({
      languages: ['typescript', 'python'],
      allFiles: ['src/cli.ts', 'app.py', 'tsconfig.json'],
      targetFiles: ['src/cli.ts', 'app.py'],
      surfaces: {
        ...makeGraph().surfaces,
        authDb: { active: true, evidence: ['dependency:prisma'] },
      },
    });

    const res = await runExternalAdapters(
      graph,
      DEFAULT_CONFIG,
      makeCliOptions({ categories: ['Database & Data Safety'] })
    );

    // ai-shipcheck emits Database & Data Safety findings, so it remains applicable
    const aiShipcheck = res.statuses.find((s) => s.id === 'ai-shipcheck');
    expect(aiShipcheck?.applicable).toBe(true);

    // Every applicable adapter should emit Database & Data Safety
    for (const s of res.statuses) {
      if (s.applicable) {
        expect(emitsById.get(s.id)).toContain('Database & Data Safety');
      }
    }
  });
});

describe('diff scoping for native analyzers', () => {
  it('filters file-level native findings to targetFiles in diff mode', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['code:src/cli.ts'] },
        billing: { active: true, evidence: ['code:src/cli.ts'] },
      },
      allFiles: ['src/cli.ts', 'src/index.ts', 'package.json', 'package-lock.json'],
      targetFiles: ['src/cli.ts'],
    });

    const res = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'diff');

    for (const f of res.findings) {
      expect(f.path === '.' || graph.targetFiles.includes(f.path)).toBe(true);
    }
  });

  it('runs without error in full mode', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['code:src/cli.ts', 'code:src/index.ts'] },
      },
      allFiles: ['src/cli.ts', 'src/index.ts', 'package.json', 'package-lock.json'],
      targetFiles: ['src/cli.ts', 'src/index.ts', 'package.json', 'package-lock.json'],
    });

    const res = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');
    expect(res.findings.length).toBeGreaterThanOrEqual(0);
  });
});

describe('gate logic', () => {
  it('marks Auth & Access Control as not assessed when 0 tools ran for it', () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        authDb: { active: true, evidence: ['dependency:prisma'] },
        publicWeb: { active: false, evidence: [] },
      },
    });

    const adapters: AdapterStatus[] = [];
    const result = evaluateGate([], [], 'high', false, graph, adapters);

    const authCategory = result.categories.find((c) => c.category === 'Auth & Access Control');
    expect(authCategory?.status).toBe('not assessed');
    expect(authCategory?.score).toBeNull(); // not assessed => no score, excluded from overall
  });

  it('marks Auth & Access Control clean (100) when native auth analyzer assessed it', () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        authDb: { active: true, evidence: ['dependency:prisma'] },
      },
    });

    const result = evaluateGate([], [], 'high', false, graph, [], {
      nativeAssessedCategories: ['Auth & Access Control'],
    });

    const authCategory = result.categories.find((c) => c.category === 'Auth & Access Control');
    expect(authCategory?.status).toBe('clean');
    expect(authCategory?.score).toBe(100); // assessed + clean => honest 100
    expect(authCategory?.toolsUsed).toContain('berry-check');
  });

  it('blocks on critical findings', () => {
    const graph = makeGraph();

    const findings = [
      {
        id: 'T-1',
        ruleId: 'test:rule',
        title: 'Critical finding',
        description: 'desc',
        category: 'Security & Secrets',
        severity: 'critical' as const,
        confidence: 1.0,
        path: 'src/cli.ts',
        line: 1,
        findingClass: 'test',
        dedupKey: '',
        detectedBy: ['test'],
        remediation: 'fix',
      },
    ];

    const result = evaluateGate(findings, [], 'high', false, graph, []);

    expect(result.verdict).toBe('NO-GO');
    expect(result.exitCode).toBe(1);
    expect(result.blockingCount).toBe(1);
  });

  it('does not block on low findings when failOn is high', () => {
    const graph = makeGraph();

    const findings = [
      {
        id: 'T-1',
        ruleId: 'test:rule',
        title: 'Low finding',
        description: 'desc',
        category: 'Security & Secrets',
        severity: 'low' as const,
        confidence: 1.0,
        path: 'src/cli.ts',
        line: 1,
        findingClass: 'test',
        dedupKey: '',
        detectedBy: ['test'],
        remediation: 'fix',
      },
    ];

    const result = evaluateGate(findings, [], 'high', false, graph, []);

    expect(result.verdict).toBe('CONDITIONAL GO');
    expect(result.exitCode).toBe(0);
    expect(result.blockingCount).toBe(0);
  });
});
