/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic Plan Roast & Live Fixture Reproduction Runner:
 * Audits a design/implementation spec (.md) against BerryCheck's real native
 * rules, language coverage, and installed adapters—and optionally executes
 * ephemeral positive/negative fixture reproductions to prove verifiers work.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { inspectAllAdapters, runExternalAdapters } from './adapters/registry.ts';
import { runNativeAnalyzers } from './analyzers/index.ts';
import { DEFAULT_CONFIG, loadConfig } from './config.ts';
import { buildCapabilityGraph } from './context.ts';
import {
  SURFACE_SPECS,
  buildPlanContractFromSpec,
  evaluateInvariantCoverage,
  normalizeSpecFileLabel,
  stripNegatedAndCodeClauses,
} from './plan.ts';
import { NATIVE_RULES } from './rules.ts';
import type {
  CliOptions,
  PlanContract,
  RoastCoverageEntry,
  RoastHygieneIssue,
  RoastReport,
  RoastReproResult,
} from './types.ts';

interface ReproFixtureSpec {
  fixtureId: string;
  invariantId: string;
  ruleId: string;
  polarity: 'positive' | 'negative';
  expectedDetected: boolean;
  files: Record<string, string>;
  /** If set, requires this external adapter (offline/local/cache only). */
  adapterId?: string;
}

const REPRO_FIXTURES: ReproFixtureSpec[] = [
  {
    fixtureId: 'billing-rawbody-pos',
    invariantId: 'INV-BILL-01',
    ruleId: 'berry:billing-rawbody-order',
    polarity: 'positive',
    expectedDetected: true,
    files: {
      'package.json': JSON.stringify({ dependencies: { express: '^4.19.0', stripe: '^16.0.0' } }),
      'src/server.ts': [
        'import express from "express";',
        'import Stripe from "stripe";',
        'const app = express();',
        'const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);',
        'app.use(express.json());',
        'app.post("/webhook", (req, res) => {',
        '  const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"] as string, process.env.STRIPE_WEBHOOK_SECRET!);',
        '  res.json({ ok: true, id: event.id });',
        '});',
      ].join('\n'),
    },
  },
  {
    fixtureId: 'billing-rawbody-neg',
    invariantId: 'INV-BILL-01',
    ruleId: 'berry:billing-rawbody-order',
    polarity: 'negative',
    expectedDetected: false,
    files: {
      'package.json': JSON.stringify({ dependencies: { express: '^4.19.0', stripe: '^16.0.0' } }),
      'src/server.ts': [
        'import express from "express";',
        'import Stripe from "stripe";',
        'const app = express();',
        'const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);',
        'app.post("/webhook", express.raw({ type: "application/json" }), (req, res) => {',
        '  const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"] as string, process.env.STRIPE_WEBHOOK_SECRET!);',
        '  res.json({ ok: true, id: event.id });',
        '});',
        'app.use(express.json());',
      ].join('\n'),
    },
  },
  {
    fixtureId: 'auth-jwt-fallback-pos',
    invariantId: 'INV-AUTH-01',
    ruleId: 'berry:auth-weak-jwt-secret',
    polarity: 'positive',
    expectedDetected: true,
    files: {
      'package.json': JSON.stringify({ dependencies: { jsonwebtoken: '^9.0.0' } }),
      'src/auth.ts': 'export const secret = process.env.JWT_SECRET || "dev-secret";\n',
    },
  },
  {
    fixtureId: 'auth-jwt-fallback-neg',
    invariantId: 'INV-AUTH-01',
    ruleId: 'berry:auth-weak-jwt-secret',
    polarity: 'negative',
    expectedDetected: false,
    files: {
      'package.json': JSON.stringify({ dependencies: { jsonwebtoken: '^9.0.0' } }),
      'src/auth.ts': 'export const secret = process.env.JWT_SECRET; if (!secret) throw new Error("missing");\n',
    },
  },
  {
    fixtureId: 'ai-tokens-pos',
    invariantId: 'INV-AI-02',
    ruleId: 'berry:ai-unbounded-tokens',
    polarity: 'positive',
    expectedDetected: true,
    files: {
      'package.json': JSON.stringify({ dependencies: { openai: '^4.0.0' } }),
      'src/ai.ts': [
        'import OpenAI from "openai";',
        'const openai = new OpenAI();',
        'export async function run(messages: any[]) {',
        '  return openai.chat.completions.create({ model: "gpt-4o", messages });',
        '}',
      ].join('\n'),
    },
  },
  {
    fixtureId: 'ai-tokens-neg',
    invariantId: 'INV-AI-02',
    ruleId: 'berry:ai-unbounded-tokens',
    polarity: 'negative',
    expectedDetected: false,
    files: {
      'package.json': JSON.stringify({ dependencies: { openai: '^4.0.0' } }),
      'src/ai.ts': [
        'import OpenAI from "openai";',
        'const openai = new OpenAI();',
        'export async function run(messages: any[]) {',
        '  return openai.chat.completions.create({ model: "gpt-4o", messages, max_tokens: 512 });',
        '}',
      ].join('\n'),
    },
  },
  {
    fixtureId: 'egress-ssrf-pos',
    invariantId: 'INV-EGRESS-01',
    ruleId: 'berry:net-ssrf-unguarded',
    polarity: 'positive',
    expectedDetected: true,
    files: {
      'package.json': JSON.stringify({ dependencies: { express: '^4.19.0' } }),
      'src/proxy.ts': [
        'import express from "express";',
        'const app = express();',
        'app.get("/proxy", async (req, res) => {',
        '  const resp = await fetch(String(req.query.url));',
        '  res.send(await resp.text());',
        '});',
      ].join('\n'),
    },
  },
  {
    fixtureId: 'egress-ssrf-neg',
    invariantId: 'INV-EGRESS-01',
    ruleId: 'berry:net-ssrf-unguarded',
    polarity: 'negative',
    expectedDetected: false,
    files: {
      'package.json': JSON.stringify({ dependencies: { express: '^4.19.0' } }),
      'src/proxy.ts': [
        'import express from "express";',
        'const ALLOWED = new Set(["https://api.example.com"]);',
        'const app = express();',
        'app.get("/proxy", async (req, res) => {',
        '  const target = String(req.query.url);',
        '  if (!ALLOWED.has(target)) return res.status(400).end();',
        '  const resp = await fetch(target);',
        '  res.send(await resp.text());',
        '});',
      ].join('\n'),
    },
  },
  {
    fixtureId: 'sc-unpinned-action-pos',
    invariantId: 'INV-SC-01',
    ruleId: 'berry:ci-unpinned-action',
    polarity: 'positive',
    expectedDetected: true,
    files: {
      '.github/workflows/ci.yml': 'name: CI\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n',
    },
  },
  {
    fixtureId: 'sc-unpinned-action-neg',
    invariantId: 'INV-SC-01',
    ruleId: 'berry:ci-unpinned-action',
    polarity: 'negative',
    expectedDetected: false,
    files: {
      '.github/workflows/ci.yml': 'name: CI\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n',
    },
  },
  {
    fixtureId: 'iac-trivy-s3-pos',
    invariantId: 'INV-IAC-01',
    ruleId: 'trivy:AWS-',
    polarity: 'positive',
    expectedDetected: true,
    adapterId: 'trivy',
    files: {
      'main.tf': 'resource "aws_s3_bucket" "insecure" {\n  bucket = "berry-roast-demo"\n}\n',
    },
  },
];

const AMBIGUOUS_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\b100%\s*(?:secure|safe|bug[- ]?free|coverage)\b/i, label: 'Unfalsifiable perfection claim ("100% secure/safe/bug-free")' },
  { pattern: /\bzero\s+(?:bugs?|vulnerabilities|hallucinations?|risk)\b/i, label: 'Absolute claim ("zero bugs/vulnerabilities/risk") without bounded verifier' },
  { pattern: /\bmilitary[- ]grade\b/i, label: 'Vague buzzword ("military-grade") — specify exact algorithm/standard (e.g. AES-256-GCM)' },
  { pattern: /\bfully\s+compliant\b/i, label: 'Broad compliance claim ("fully compliant") — list verifiable technical controls' },
];

export function auditSpecHygiene(
  specText: string,
  specFile: string,
  contract: PlanContract,
  ossOnly: boolean
): RoastHygieneIssue[] {
  const issues: RoastHygieneIssue[] = [];
  const nativeRuleIds = new Set(NATIVE_RULES.map((r) => r.id));

  if (specFile.startsWith('external:') || specFile.startsWith('..')) {
    issues.push({
      id: 'ROAST-EXT-PATH',
      severity: 'low',
      kind: 'external-path',
      message: `Spec file lives outside the repository root (${specFile}). Commit specs inside docs/ for reproducible CI checks.`,
    });
  }

  const { strippedNegations } = stripNegatedAndCodeClauses(specText);
  const matchedNegations = strippedNegations.filter((neg) =>
    SURFACE_SPECS.some((s) => s.pattern.test(neg))
  );
  if (matchedNegations.length > 0) {
    issues.push({
      id: 'ROAST-NEGATION-STRIPPED',
      severity: 'low',
      kind: 'negation-conflict',
      message: `Ignored ${matchedNegations.length} negated surface phrase(s) so they do not trigger false invariants.`,
      evidence: matchedNegations.slice(0, 5).join(', '),
    });
  }

  for (const line of specText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/\(\s*(?:for|to|of|when|if|with)\b[^)]*$/i.test(trimmed) || /\(\s*\)/.test(trimmed)) {
      issues.push({
        id: `ROAST-TRUNC-${issues.length}`,
        severity: 'medium',
        kind: 'missing-threshold',
        message: 'Possible truncated or empty threshold clause detected in spec.',
        evidence: trimmed.slice(0, 120),
      });
    }
  }

  for (const { pattern, label } of AMBIGUOUS_PATTERNS) {
    const m = specText.match(pattern);
    if (m) {
      issues.push({
        id: `ROAST-AMBIG-${issues.length}`,
        severity: 'medium',
        kind: 'ambiguous-claim',
        message: label,
        evidence: m[0],
      });
    }
  }

  if (ossOnly) {
    const restricted = specText.match(/\b(semgrep\s+rules\s+v1|commons\s+clause|snyk\s+cli|bearer\s+elv2)\b/i);
    if (restricted) {
      issues.push({
        id: 'ROAST-LICENSE-CONFLICT',
        severity: 'high',
        kind: 'license-conflict',
        message: `Spec references restricted/source-available tooling ("${restricted[0]}") under --oss-only policy.`,
        evidence: restricted[0],
      });
    }
  }

  for (const inv of contract.invariants) {
    const tokens = inv.verifier
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const tok of tokens) {
      if (tok.startsWith('berry:') && !nativeRuleIds.has(tok)) {
        issues.push({
          id: `ROAST-ORPHAN-${tok}`,
          severity: 'high',
          kind: 'orphan-rule',
          message: `Invariant ${inv.id} references undocumented/missing native rule "${tok}".`,
          evidence: tok,
        });
      }
    }
  }

  return issues;
}

async function runSingleFixture(
  spec: ReproFixtureSpec,
  version: string
): Promise<RoastReproResult> {
  const start = Date.now();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-roast-'));
  try {
    for (const [rel, content] of Object.entries(spec.files)) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }

    const graph = await buildCapabilityGraph(tmpDir, 'full', DEFAULT_CONFIG);
    let actualDetected = false;

    if (spec.adapterId) {
      const dummyOpts: CliOptions = {
        command: 'scan',
        targetDir: tmpDir,
        scope: 'full',
        failOn: 'high',
        format: 'json',
        strict: false,
        exec: false,
        allowNpx: false,
        ossOnly: true,
        auditPack: false,
        auditPackDir: '.berrycheck',
        aiReview: false,
        quiet: true,
        offline: true,
        noDownload: true,
        adapters: [spec.adapterId],
      };
      const ext = await runExternalAdapters(graph, DEFAULT_CONFIG, dummyOpts);
      const st = ext.statuses.find((s) => s.id === spec.adapterId);
      if (!st?.ran) {
        return {
          fixtureId: spec.fixtureId,
          invariantId: spec.invariantId,
          ruleId: spec.ruleId,
          polarity: spec.polarity,
          expectedDetected: spec.expectedDetected,
          actualDetected: false,
          passed: true,
          skipped: true,
          skippedReason: st?.skippedReason ?? `${spec.adapterId} not available offline`,
          durationMs: Date.now() - start,
        };
      }
      actualDetected = ext.findings.some((f) =>
        spec.ruleId.endsWith(':') || spec.ruleId.endsWith('-')
          ? f.ruleId.startsWith(spec.ruleId)
          : f.ruleId === spec.ruleId
      );
    } else {
      const native = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');
      actualDetected = native.findings.some((f) => f.ruleId === spec.ruleId);
    }

    return {
      fixtureId: spec.fixtureId,
      invariantId: spec.invariantId,
      ruleId: spec.ruleId,
      polarity: spec.polarity,
      expectedDetected: spec.expectedDetected,
      actualDetected,
      passed: actualDetected === spec.expectedDetected,
      durationMs: Date.now() - start,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function runRoastAudit(
  rootDir: string,
  specInput: { specPath?: string; markdown?: string },
  options: { repro?: boolean; ossOnly?: boolean; version?: string } = {}
): Promise<RoastReport> {
  const { config, error } = loadConfig(rootDir);
  if (error) throw new Error(error);

  let specText = '';
  let specFile = 'inline-plan.md';

  if (specInput.markdown !== undefined) {
    specText = specInput.markdown;
  } else if (specInput.specPath) {
    const resolvedSpec = path.resolve(rootDir, specInput.specPath);
    if (!fs.existsSync(resolvedSpec) || !fs.statSync(resolvedSpec).isFile()) {
      throw new Error(`Plan spec file not found: ${resolvedSpec}`);
    }
    specText = fs.readFileSync(resolvedSpec, 'utf8');
    specFile = normalizeSpecFileLabel(rootDir, resolvedSpec);
  } else {
    throw new Error('Provide either a spec markdown file path or inline markdown text.');
  }

  const graph = await buildCapabilityGraph(rootDir, 'full', config);
  const contract = buildPlanContractFromSpec(specText, specFile, graph);
  const adapterStatuses = await inspectAllAdapters(graph, config, {
    offline: true,
    noDownload: true,
    allowNpx: false,
    ossOnly: options.ossOnly,
  });

  const availableAdapters = new Set(adapterStatuses.filter((a) => a.available).map((a) => a.id));
  const applicableMissing = new Set(
    adapterStatuses.filter((a) => a.applicable && !a.available).map((a) => a.id)
  );

  const hygieneIssues = auditSpecHygiene(
    specText,
    specFile,
    contract,
    Boolean(options.ossOnly)
  );

  const coverage: RoastCoverageEntry[] = contract.invariants.map((inv) => {
    const cov = evaluateInvariantCoverage(inv, graph.languages, availableAdapters, applicableMissing);
    return {
      invariantId: inv.id,
      surface: inv.surface,
      verifiable: cov.verifiable,
      strength: cov.strength,
      basis: cov.basis,
      missingTools: cov.missingTools,
    };
  });

  const activeInvariantIds = new Set(contract.invariants.map((i) => i.id));
  const reproResults: RoastReproResult[] = [];
  const version = options.version ?? '0.2.2';

  if (options.repro) {
    const selectedFixtures = REPRO_FIXTURES.filter((fx) => activeInvariantIds.has(fx.invariantId));
    for (const fx of selectedFixtures) {
      reproResults.push(await runSingleFixture(fx, version));
    }
  }

  const reproPassed = reproResults.filter((r) => r.passed && !r.skipped).length;
  const reproFailed = reproResults.filter((r) => !r.passed && !r.skipped).length;
  const reproSkipped = reproResults.filter((r) => r.skipped).length;
  const verifiableInvariants = coverage.filter((c) => c.verifiable).length;
  const unverifiedInvariants = coverage.filter((c) => !c.verifiable).length;
  const hasHighHygiene = hygieneIssues.some((i) => i.severity === 'high');

  let verdict: RoastReport['verdict'];
  let exitCode: 0 | 1;
  if (reproFailed > 0 || hasHighHygiene) {
    verdict = 'CONTRADICTIONS FOUND';
    exitCode = 1;
  } else if (unverifiedInvariants > 0 || hygieneIssues.length > 0) {
    verdict = 'GAPS FOUND';
    exitCode = 0;
  } else {
    verdict = 'VERIFIED';
    exitCode = 0;
  }

  return {
    tool: 'berry-check',
    version,
    specFile,
    specHash: contract.specHash,
    timestamp: new Date().toISOString(),
    verdict,
    exitCode,
    detectedPlanSurfaces: contract.detectedPlanSurfaces,
    repoLanguages: graph.languages,
    hygieneIssues,
    coverage,
    reproRan: Boolean(options.repro),
    reproResults,
    summary: {
      hygieneIssues: hygieneIssues.length,
      verifiableInvariants,
      unverifiedInvariants,
      reproPassed,
      reproFailed,
      reproSkipped,
    },
  };
}

export function formatRoastReportPretty(report: RoastReport): string {
  const lines: string[] = [];
  lines.push(`BerryCheck Plan Roast — ${report.verdict} (${report.specFile})`);
  lines.push(`Spec SHA-256: ${report.specHash.slice(0, 16)}...`);
  lines.push(`Detected Surfaces: ${report.detectedPlanSurfaces.join(', ') || 'none'}`);
  lines.push(`Repo Languages: ${report.repoLanguages.join(', ') || 'none'}`);
  lines.push('');

  if (report.coverage.length > 0) {
    lines.push(`Claim-vs-Verifier Coverage (${report.summary.verifiableInvariants} verifiable, ${report.summary.unverifiedInvariants} unverified):`);
    for (const c of report.coverage) {
      const tag = c.verifiable ? c.strength.toUpperCase() : 'UNVERIFIED';
      lines.push(`  [${tag.padEnd(10)}] ${c.invariantId.padEnd(12)} ${c.basis}`);
      if (c.missingTools.length > 0) {
        lines.push(`                          Missing tools: ${c.missingTools.join(', ')}`);
      }
    }
    lines.push('');
  }

  if (report.hygieneIssues.length > 0) {
    lines.push(`Hygiene & Contradiction Findings (${report.hygieneIssues.length}):`);
    for (const i of report.hygieneIssues) {
      lines.push(`  [${i.severity.toUpperCase().padEnd(6)}] ${i.kind}: ${i.message}`);
      if (i.evidence) lines.push(`           Evidence: ${i.evidence}`);
    }
    lines.push('');
  } else {
    lines.push('Hygiene & Contradiction Findings: none');
    lines.push('');
  }

  if (report.reproRan) {
    lines.push(
      `Live Fixture Reproductions (${report.summary.reproPassed} passed, ${report.summary.reproFailed} failed, ${report.summary.reproSkipped} skipped):`
    );
    for (const r of report.reproResults) {
      const badge = r.skipped ? 'SKIP' : r.passed ? 'PASS' : 'FAIL';
      const detail = r.skipped
        ? r.skippedReason ?? 'skipped'
        : `expected=${r.expectedDetected} actual=${r.actualDetected} (${r.durationMs}ms)`;
      lines.push(`  [${badge}] ${r.fixtureId.padEnd(24)} ${r.ruleId} — ${detail}`);
    }
  }

  return lines.join('\n');
}
