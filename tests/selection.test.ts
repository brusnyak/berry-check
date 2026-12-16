/**
 * Tests for berry-check adapter/category selection and diff scoping logic.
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
    scope: 'diff',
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

const catById = new Map(ADAPTER_REGISTRY.map((a) => [a.id, a.category]));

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

    // ai-shipcheck is applicable (TS)
    const aiShipcheck = res.statuses.find((s) => s.id === 'ai-shipcheck');
    expect(aiShipcheck?.applicable).toBe(true);

    // npm-audit is applicable (has package-lock.json)
    const npmAudit = res.statuses.find((s) => s.id === 'npm-audit');
    expect(npmAudit?.applicable).toBe(true);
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

    // promptfoo requires aiLlm surface → should not run
    const promptfoo = res.statuses.find((s) => s.id === 'promptfoo');
    expect(promptfoo?.ran).toBe(false);

    // garak requires aiLlm surface → should not run
    const garak = res.statuses.find((s) => s.id === 'garak');
    expect(garak?.ran).toBe(false);

    // npm-audit (Security & Secrets, no surface requirement) still applicable
    const npmAudit = res.statuses.find((s) => s.id === 'npm-audit');
    expect(npmAudit?.applicable).toBe(true);
  });

  it('filters findings by --adapter flag', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
      },
    });

    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeCliOptions({
      adapters: ['npm-audit'],
    }));

    // Only npm-audit findings should appear
    for (const f of res.findings) {
      expect(f.detectedBy).toContain('npm-audit');
    }
    // No ai-shipcheck findings
    expect(res.findings.some((f) => f.detectedBy.includes('ai-shipcheck'))).toBe(false);
  });

  it('filters statuses by --category flag', async () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
      },
    });

    const res = await runExternalAdapters(graph, DEFAULT_CONFIG, makeCliOptions({
      categories: ['AI Cost & Agent Safety'],
    }));

    // Only adapters in the AI category should have run
    for (const s of res.statuses) {
      if (s.ran) {
        expect(catById.get(s.id)).toBe('AI Cost & Agent Safety');
      }
    }
  });
});

describe('diff scoping for native analyzers', () => {
  it('filters native findings to targetFiles in diff mode', async () => {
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

    // All findings should be scoped to targetFiles
    for (const f of res.findings) {
      expect(graph.targetFiles).toContain(f.path);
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
  it('Auth & Access Control is applicable without ai-shipcheck having run', () => {
    const graph = makeGraph({
      surfaces: {
        ...makeGraph().surfaces,
        authDb: { active: true, evidence: ['dependency:prisma'] },
        publicWeb: { active: false, evidence: [] },
      },
    });

    // No adapters ran at all
    const adapters: AdapterStatus[] = [];

    const result = evaluateGate([], [], 'high', false, graph, adapters);

    const authCategory = result.categories.find((c) => c.category === 'Auth & Access Control');
    expect(authCategory?.status).toBe('clean');
    expect(authCategory?.score).toBe(100);
    expect(authCategory?.score).not.toBeNull();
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
