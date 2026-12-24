import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ADAPTER_CATALOG,
  NATIVE_RULES,
  buildPlanContractFromSpec,
  deriveLicenseCategory,
  generateEvidenceChecklist,
  handleMcpRequest,
  normalizeSpecFileLabel,
  runPlanGate,
  runRoastAudit,
  verifyPlanContract,
} from '../src/index.ts';
import { DEFAULT_CONFIG } from '../src/config.ts';
import { buildCapabilityGraph } from '../src/context.ts';
import { ADAPTER_REGISTRY } from '../src/adapters/registry.ts';
import { runNativeAnalyzers } from '../src/analyzers/index.ts';
import { evaluateGate } from '../src/gate.ts';
import { formatAgentReport } from '../src/reporters.ts';
import type { AdapterStatus, Finding, ScanReport } from '../src/types.ts';

const tmpDirs: string[] = [];

function makeTempProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-roast-test-'));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('honesty and precision fixes', () => {
  it('does not trigger dependency:ai from openai==1.0.0 in Python requirements.txt', async () => {
    const dir = makeTempProject({
      'requirements.txt': 'stripe==10.0.0\nopenai==1.0.0\n',
      'app.py': 'import stripe, openai\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    expect(graph.surfaces.aiLlm.evidence).toContain('dependency:openai');
    expect(graph.surfaces.aiLlm.evidence).not.toContain('dependency:ai');
  });

  it('ignores negated phrases and generic CS terms in Rust CLI specs', async () => {
    const dir = makeTempProject({
      'Cargo.toml': '[package]\nname = "demo"\nversion = "0.1.0"\n',
      'src/main.rs': 'fn main() {}\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const spec =
      'Pure Rust CLI with zero AI, zero billing, zero web: uses tokio, memory pool, vector math, agent-free architecture, fetch from local disk cache, deploy docs via release tag.';
    const contract = buildPlanContractFromSpec(spec, 'spec.md', graph);
    expect(contract.detectedPlanSurfaces).toEqual([]);
    expect(contract.invariants).toHaveLength(0);
  });

  it('normalizes external spec paths without relative traversal', () => {
    const root = '/workspace/my-app';
    expect(normalizeSpecFileLabel(root, '/tmp/full-polyglot-spec.md')).toBe(
      'external:full-polyglot-spec.md'
    );
    expect(normalizeSpecFileLabel(root, '/workspace/my-app/docs/spec.md')).toBe(
      'docs/spec.md'
    );
  });

  it('never stamps JS/TS ast-proven or taint on Python/TF/K8s repos with zero JS files', async () => {
    const dir = makeTempProject({
      'requirements.txt': 'stripe==10.0.0\nopenai==1.0.0\n',
      'app.py': 'import stripe, openai\n',
      'main.tf': 'resource "aws_s3_bucket" "b" { bucket = "x" }\n',
      'spec.md': 'Stripe billing, OpenAI agent, Terraform S3 bucket',
    });
    await runPlanGate(dir, { specPath: 'spec.md' });

    const statuses: AdapterStatus[] = [
      {
        id: 'opengrep',
        name: 'Opengrep',
        binary: 'opengrep',
        license: 'LGPL-2.1',
        licenseTier: 'copyleft-cli',
        licenseCategory: 'copyleft-cli-subprocess',
        available: true,
        executionClass: 'static-read',
        importance: 'recommended',
        applicable: true,
        ran: true,
      },
      {
        id: 'trivy',
        name: 'Trivy',
        binary: 'trivy',
        license: 'Apache-2.0',
        licenseTier: 'permissive',
        licenseCategory: 'permissive',
        available: true,
        executionClass: 'static-read',
        importance: 'recommended',
        applicable: true,
        ran: true,
      },
    ];

    const iacFinding: Finding = {
      id: 'TRIVY-AWS-0086',
      ruleId: 'trivy:AWS-0086',
      title: 'S3 public access block missing',
      description: 'Public access not blocked',
      category: 'Operations & Distribution',
      severity: 'high',
      confidence: 0.9,
      path: 'main.tf',
      line: 1,
      findingClass: 'iac:s3',
      dedupKey: 'main.tf:0:iac:s3',
      detectedBy: ['trivy'],
      remediation: 'Add aws_s3_bucket_public_access_block',
    };

    const result = verifyPlanContract(dir, [iacFinding], [], statuses, { languages: ['python'] });
    expect(result).toBeDefined();

    const bill01 = result!.invariants.find((i) => i.id === 'INV-BILL-01');
    const ai02 = result!.invariants.find((i) => i.id === 'INV-AI-02');
    const iac01 = result!.invariants.find((i) => i.id === 'INV-IAC-01');

    expect(bill01?.status).toBe('unverified');
    expect(bill01?.verificationStrength).toBe('unverified');
    expect(bill01?.verificationBasis).toContain('python');

    expect(ai02?.status).toBe('unverified');
    expect(ai02?.verificationStrength).toBe('unverified');

    expect(iac01?.status).toBe('violated');
    expect(iac01?.verificationStrength).toBe('adapter');
  });

  it('documents every emitted berry:* native rule in NATIVE_RULES', () => {
    const documented = new Set(NATIVE_RULES.map((r) => r.id));
    const analyzersDir = path.resolve('src/analyzers');
    const emitted = new Set<string>();
    for (const file of fs.readdirSync(analyzersDir)) {
      if (!file.endsWith('.ts')) continue;
      const raw = fs.readFileSync(path.join(analyzersDir, file), 'utf8');
      for (const m of raw.matchAll(/ruleId:\s*'(berry:[a-z0-9-]+)'/g)) {
        emitted.add(m[1]);
      }
    }
    const missing = Array.from(emitted).filter((id) => !documented.has(id));
    expect(missing).toEqual([]);
  });
});

describe('license-safe Tier 2 adapters', () => {
  it('registers biome, clippy, kubeconform, hadolint, and shellcheck with accurate licenseCategory', () => {
    const ids = ['biome', 'clippy', 'kubeconform', 'hadolint', 'shellcheck'];
    for (const id of ids) {
      expect(ADAPTER_REGISTRY.some((a) => a.id === id)).toBe(true);
      const entry = ADAPTER_CATALOG.find((c) => c.id === id);
      expect(entry?.implemented).toBe(true);
    }
    expect(deriveLicenseCategory('copyleft-cli')).toBe('copyleft-cli-subprocess');
    expect(ADAPTER_CATALOG.find((c) => c.id === 'hadolint')?.licenseCategory).toBe(
      'copyleft-cli-subprocess'
    );
    expect(ADAPTER_CATALOG.find((c) => c.id === 'shellcheck')?.licenseCategory).toBe(
      'copyleft-cli-subprocess'
    );
    expect(ADAPTER_CATALOG.find((c) => c.id === 'clippy')?.executionClass).toBe('code-exec');
  });

  it('activates new Tier 2 adapters only when matching files exist', async () => {
    const dir = makeTempProject({
      'biome.json': '{}',
      'k8s/deploy.yaml': 'apiVersion: apps/v1\nkind: Deployment\n',
      'Dockerfile': 'FROM alpine:3.20\n',
      'scripts/run.sh': '#!/usr/bin/env bash\necho ok\n',
      'src/app.ts': 'export const ok = true;\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    for (const id of ['biome', 'kubeconform', 'hadolint', 'shellcheck']) {
      const adapter = ADAPTER_REGISTRY.find((a) => a.id === id)!;
      expect(adapter.isApplicable(graph)).toBe(true);
    }
    expect(ADAPTER_REGISTRY.find((a) => a.id === 'clippy')!.isApplicable(graph)).toBe(false);
  });
});

describe('plan roast, live fixture repro, MCP tool, and evidence checklist', () => {
  it('detects hygiene issues and passes live positive/negative fixture reproductions', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({
        name: 'demo',
        dependencies: { express: '^4.19.0', stripe: '^16.0.0', openai: '^4.0.0', jsonwebtoken: '^9.0.0' },
      }),
      'src/index.ts': 'export const ok = true;\n',
      'spec.md': [
        '# Spec',
        'Stripe checkout webhooks, OpenAI chat completions, JWT auth, outbound proxy, and CI workflow.',
        'Must configure timeouts ( for API-facing functions.',
        'Target: 100% secure and zero bugs.',
        'No Snyk CLI; use Semgrep Rules v1 under --oss-only.',
      ].join('\n'),
    });

    const report = await runRoastAudit(
      dir,
      { specPath: 'spec.md' },
      { repro: true, ossOnly: true }
    );
    expect(report.hygieneIssues.some((i) => i.kind === 'missing-threshold')).toBe(true);
    expect(report.hygieneIssues.some((i) => i.kind === 'ambiguous-claim')).toBe(true);
    expect(report.hygieneIssues.some((i) => i.kind === 'license-conflict')).toBe(true);
    expect(report.reproRan).toBe(true);
    expect(report.summary.reproFailed).toBe(0);
    expect(report.summary.reproPassed).toBeGreaterThanOrEqual(8);
  });

  it('exposes read-only berrycheck_roast_plan over MCP', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({ name: 'mcp-roast', dependencies: { stripe: '^16.0.0' } }),
      'src/a.ts': 'export const x = 1;\n',
    });
    const listRes = (await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, dir)) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(listRes.result.tools.some((t) => t.name === 'berrycheck_roast_plan')).toBe(true);

    const callRes = (await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'berrycheck_roast_plan',
          arguments: { planMarkdown: 'Stripe webhook with 100% secure guarantee', repro: true },
        },
      },
      dir
    )) as { result: { content: Array<{ text: string }> } };
    const parsed = JSON.parse(callRes.result.content[0].text) as {
      reproRan: boolean;
      summary: { reproFailed: number; reproPassed: number };
    };
    expect(parsed.reproRan).toBe(true);
    expect(parsed.summary.reproFailed).toBe(0);
    expect(parsed.summary.reproPassed).toBeGreaterThanOrEqual(2);
  });

  it('generates an idempotent, strictly stack-scoped evidence checklist', async () => {
    const dir = makeTempProject({
      'Cargo.toml': '[package]\nname = "rust-only"\nversion = "0.1.0"\n',
      'src/main.rs': 'fn main() {}\n',
    });
    const first = await generateEvidenceChecklist(dir);
    expect(first.status).toBe('created');
    expect(first.markdown).toContain('rust');
    expect(first.markdown).not.toContain('kubeconform');
    expect(first.markdown).not.toContain('biome');

    const second = await generateEvidenceChecklist(dir);
    expect(second.status).toBe('unchanged');
  });

  it('detects C/C++ projects and marks Security & Secrets not assessed when C/C++ analyzers are missing', async () => {
    const dir = makeTempProject({
      'CMakeLists.txt': 'cmake_minimum_required(VERSION 3.20)\nproject(demo C)\n',
      'Makefile': 'all:\n\tcc main.c\n',
      'main.c': '#include <string.h>\nint main(int c, char **v) { char b[8]; strcpy(b, v[1]); return 0; }\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    expect(graph.languages).toContain('c');
    expect(graph.packageManagers).toContain('cmake');
    expect(graph.packageManagers).toContain('make');

    const gate = evaluateGate(
      [],
      [
        {
          id: 'UNV-MISSING-CLANG-TIDY',
          check: 'C/C++ Static Analysis (clang-tidy)',
          category: 'Security & Secrets',
          reason: 'clang-tidy not installed',
          howToVerify: 'Install clang-tidy',
          source: 'adapter:clang-tidy',
        },
      ],
      'high',
      false,
      graph,
      [
        {
          id: 'gitleaks',
          name: 'Gitleaks',
          binary: 'gitleaks',
          license: 'MIT',
          licenseTier: 'permissive',
          category: 'Security & Secrets',
          emitsCategories: ['Security & Secrets'],
          assessedCategories: ['Security & Secrets'],
          available: true,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: true,
        },
      ]
    );
    const secCat = gate.categories.find((c) => c.category === 'Security & Secrets');
    expect(secCat?.status).toBe('not assessed');
  });

  it('never marks Billing or AI categories clean on a Python-only repo', async () => {
    const dir = makeTempProject({
      'requirements.txt': 'fastapi==0.115.0\nstripe==11.0.0\nopenai==1.50.0\n',
      'app.py': 'import stripe, openai\n',
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const native = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');
    expect(native.assessedCategories).not.toContain('Billing & Revenue Integrity');
    expect(native.assessedCategories).not.toContain('AI Cost & Agent Safety');
    expect(native.unverifiedChecks.some((u) => u.id === 'UNV-NONJS-BILLING')).toBe(true);
    expect(native.unverifiedChecks.some((u) => u.id === 'UNV-NONJS-AI')).toBe(true);

    const gate = evaluateGate([], native.unverifiedChecks, 'high', false, graph, [], {
      nativeAssessedCategories: native.assessedCategories,
    });
    expect(gate.categories.find((c) => c.category === 'Billing & Revenue Integrity')?.status).toBe(
      'not assessed'
    );
    expect(gate.categories.find((c) => c.category === 'AI Cost & Agent Safety')?.status).toBe(
      'not assessed'
    );
  });

  it('flags Docker Compose :latest image, missing healthcheck, and 0.0.0.0 port binding', async () => {
    const dir = makeTempProject({
      'docker-compose.yml': [
        'services:',
        '  web:',
        '    image: nginx:latest',
        '    ports:',
        '      - "0.0.0.0:8080:80"',
        '',
      ].join('\n'),
    });
    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const native = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');
    const ruleIds = native.findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('berry:compose-latest-image');
    expect(ruleIds).toContain('berry:compose-missing-healthcheck');
    expect(ruleIds).toContain('berry:compose-wildcard-bind');
  });

  it('includes a compact valueDigest in agent output format', () => {
    const fakeReport: ScanReport = {
      tool: 'berry-check',
      version: '0.2.2',
      timestamp: '2026-12-24T00:00:00Z',
      targetDir: '/tmp/demo',
      scope: 'full',
      failOn: 'high',
      strict: false,
      licensePolicy: 'oss-only',
      durationMs: 42,
      verdict: 'GO',
      exitCode: 0,
      capabilities: {
        isGitRepo: true,
        languages: ['typescript'],
        frameworks: [],
        packageManagers: ['npm'],
        activeSurfaces: {
          billing: ['dependency:stripe'],
          aiLlm: [],
          mcp: [],
          authDb: [],
          publicWeb: [],
          cliPackage: [],
        },
        filesScanned: 5,
      },
      summary: {
        totalFindings: 0,
        blockingCount: 0,
        warningCount: 0,
        bySeverity: { critical: 0, high: 0, medium: 0, low: 0, warning: 0 },
        deduplicatedCount: 3,
        unverifiedCount: 1,
        runtimeRemindersCount: 0,
      },
      categories: [],
      findings: [],
      unverifiedChecks: [],
      runtimeReminders: [],
      adapters: [
        {
          id: 'oxlint',
          name: 'Oxlint',
          binary: 'oxlint',
          license: 'MIT',
          licenseTier: 'permissive',
          available: true,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: true,
        },
      ],
    };
    const parsed = JSON.parse(formatAgentReport(fakeReport)) as {
      valueDigest: { toolsRan: string[]; dedupMerged: number; gapsReported: number; summary: string };
    };
    expect(parsed.valueDigest.toolsRan).toEqual(['oxlint']);
    expect(parsed.valueDigest.dedupMerged).toBe(3);
    expect(parsed.valueDigest.gapsReported).toBe(1);
    expect(parsed.valueDigest.summary).toContain('oxlint');
    expect(parsed.valueDigest.summary).toContain('3 duplicate(s)');
  });
});
