/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Pre-Flight Plan Gate:
 * Compiles a design/implementation spec (.md) against the live CapabilityGraph
 * into deterministic, machine-checkable security invariants written to
 * .berrycheck/plan-contract.json, and evaluates diff conformance during scans.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from './config.ts';
import { buildCapabilityGraph } from './context.ts';
import type {
  AdapterStatus,
  CapabilityGraph,
  Finding,
  PlanContract,
  PlanInvariant,
  UnverifiedCheck,
} from './types.ts';

export const PLAN_CONTRACT_REL_PATH = '.berrycheck/plan-contract.json';

interface SurfaceRuleSpec {
  surface: PlanInvariant['surface'];
  pattern: RegExp;
  invariants: Omit<PlanInvariant, 'surface'>[];
}

const SURFACE_SPECS: SurfaceRuleSpec[] = [
  {
    surface: 'billing',
    pattern: /\b(stripe|webhooks?|billing|checkouts?|subscriptions?|payments?|payouts?|transfers?|wires?|withdraw(?:al)?s?|refunds?|invoices?|debits?|ledgers?)\b/i,
    invariants: [
      {
        id: 'INV-BILL-01',
        category: 'Billing & Revenue Integrity',
        severity: 'critical',
        assertion: 'Payment webhooks verify raw-body cryptographic signatures before JSON parsing.',
        targetHints: ['billing', 'webhook', 'stripe'],
        verifier: 'berry:billing-unsigned-webhook,berry:billing-rawbody-order',
      },
      {
        id: 'INV-BILL-02',
        category: 'Billing & Revenue Integrity',
        severity: 'high',
        assertion: 'Webhook and financial mutation handlers enforce event/request idempotency and server-derived pricing.',
        targetHints: ['billing', 'checkout', 'payment'],
        verifier: 'berry:billing-missing-idempotency,berry:billing-client-trusted-price',
      },
      {
        id: 'INV-ACT-01',
        category: 'Auth & Access Control',
        severity: 'critical',
        assertion: 'High-impact money movement or destructive routes/tools enforce auth, limits, and confirmation/approval.',
        targetHints: ['transfer', 'payout', 'refund', 'withdraw', 'wire'],
        verifier: 'berry:action-high-impact-unguarded',
      },
    ],
  },
  {
    surface: 'aiLlm',
    pattern: /\b(llm|gemini|openai|anthropic|claude|agent|prompt|rag|embedding|memory|vector|completion|tool[- ]?call)\b/i,
    invariants: [
      {
        id: 'INV-AI-01',
        category: 'AI Cost & Agent Safety',
        severity: 'high',
        assertion: 'Untrusted external/user content is never interpolated directly into system instructions.',
        targetHints: ['prompt', 'agent', 'rag'],
        verifier: 'berry:ai-indirect-prompt-injection',
      },
      {
        id: 'INV-AI-02',
        category: 'AI Cost & Agent Safety',
        severity: 'high',
        assertion: 'Agent loops enforce max steps, LLM calls cap tokens, and AI endpoints enforce rate limits.',
        targetHints: ['agent', 'chat', 'llm'],
        verifier: 'berry:ai-unbounded-agent-loop,berry:ai-unbounded-tokens,berry:ai-route-no-ratelimit',
      },
      {
        id: 'INV-AI-03',
        category: 'AI Cost & Agent Safety',
        severity: 'high',
        assertion: 'Persistent agent memory writes are tenant/user-scoped with provenance metadata; model outputs never feed eval/exec.',
        targetHints: ['memory', 'vector', 'agent'],
        verifier: 'berry:ai-unscoped-memory-write,berry:ai-unsafe-output-sink',
      },
    ],
  },
  {
    surface: 'mcp',
    pattern: /\b(mcp|model context protocol|server\.json|mcp\.json|tool server|stdio|sse)\b/i,
    invariants: [
      {
        id: 'INV-MCP-01',
        category: 'MCP & Tool Boundaries',
        severity: 'high',
        assertion: 'MCP server configs pin runner versions, avoid wildcard tool permissions, and authenticate remote endpoints.',
        targetHints: ['.mcp.json', 'mcp.json', 'server.json'],
        verifier: 'berry:mcp-unpinned-runner,berry:mcp-remote-http-no-auth,berry:mcp-wildcard-permissions',
      },
      {
        id: 'INV-MCP-02',
        category: 'MCP & Tool Boundaries',
        severity: 'high',
        assertion: 'MCP stdio servers keep stdout strictly JSON-RPC (stderr-only logging) and never bind 0.0.0.0 without auth.',
        targetHints: ['mcp', 'stdio', 'server'],
        verifier: 'berry:mcp-stdio-stdout-pollution,berry:mcp-unauthenticated-bind',
      },
    ],
  },
  {
    surface: 'authDb',
    pattern: /\b(auth|login|jwt|session|oauth|rbac|postgres|supabase|prisma|drizzle|sql|migration|rls|delete account|tenant)\b/i,
    invariants: [
      {
        id: 'INV-AUTH-01',
        category: 'Auth & Access Control',
        severity: 'critical',
        assertion: 'Signing secrets load strictly from env without fallback literals; CORS never combines wildcard origin with credentials.',
        targetHints: ['auth', 'session', 'cors'],
        verifier: 'berry:auth-weak-jwt-secret,berry:auth-cors-wildcard-credentials,berry:auth-tls-disabled',
      },
      {
        id: 'INV-DB-01',
        category: 'Database & Data Safety',
        severity: 'high',
        assertion: 'User/tenant SQL tables enable Row Level Security (RLS) with explicit policies.',
        targetHints: ['migrations', 'schema', 'sql'],
        verifier: 'berry:db-missing-rls',
      },
    ],
  },
  {
    surface: 'egress',
    pattern: /\b(ssrf|fetch|prox(?:y|ies)|webhook\s+callback|outbound|egress|scrape\w*|crawl\w*|download\s+urls?|external\s+urls?|external\s+apis?|http\s+client)\b/i,
    invariants: [
      {
        id: 'INV-EGRESS-01',
        category: 'Security & Secrets',
        severity: 'high',
        assertion: 'Dynamic outbound HTTP requests enforce scheme/host allowlists and block private/metadata IP ranges (169.254.169.254).',
        targetHints: ['fetch', 'proxy', 'scraper'],
        verifier: 'berry:net-ssrf-unguarded',
      },
    ],
  },
  {
    surface: 'supplyChain',
    pattern: /\b(ci|workflow|github action|docker|install script|deploy|release|publish|npm|dependency|lockfile)\b/i,
    invariants: [
      {
        id: 'INV-SC-01',
        category: 'Operations & Distribution',
        severity: 'high',
        assertion: 'CI workflows pin GitHub Actions to 40-char SHAs, avoid unverified curl|sh, pin npx commands, and commit lockfiles.',
        targetHints: ['.github/workflows', 'package.json', 'Dockerfile'],
        verifier: 'berry:ci-unpinned-action,berry:ci-pipe-to-shell,berry:supplychain-floating-npx,berry:supplychain-missing-lockfile',
      },
    ],
  },
];

export function buildPlanContractFromSpec(
  specText: string,
  specFile: string,
  graph: CapabilityGraph
): PlanContract {
  const specHash = createHash('sha256').update(specText).digest('hex');
  const detected = new Set<string>();
  const invariants: PlanInvariant[] = [];

  for (const spec of SURFACE_SPECS) {
    const surfaceActiveInRepo =
      spec.surface !== 'supplyChain' &&
      spec.surface !== 'egress' &&
      Boolean(graph.surfaces[spec.surface]?.active);
    if (spec.pattern.test(specText) || surfaceActiveInRepo) {
      detected.add(spec.surface);
      for (const inv of spec.invariants) {
        invariants.push({
          ...inv,
          surface: spec.surface,
          status: 'unverified',
        });
      }
    }
  }

  return {
    version: '1.0.0',
    specFile,
    specHash,
    generatedAt: new Date().toISOString(),
    detectedPlanSurfaces: Array.from(detected),
    repoLanguages: graph.languages,
    repoFrameworks: graph.frameworks,
    invariants,
  };
}

export async function runPlanGate(
  rootDir: string,
  specPathOrMarkdown: { specPath?: string; markdown?: string },
  options: { write?: boolean } = {}
): Promise<{
  contract: PlanContract;
  contractPath?: string;
}> {
  const { config, error } = loadConfig(rootDir);
  if (error) throw new Error(error);

  let specText = '';
  let specFile = 'inline-plan.md';

  if (specPathOrMarkdown.markdown !== undefined) {
    specText = specPathOrMarkdown.markdown;
  } else if (specPathOrMarkdown.specPath) {
    const resolvedSpec = path.resolve(rootDir, specPathOrMarkdown.specPath);
    if (!fs.existsSync(resolvedSpec) || !fs.statSync(resolvedSpec).isFile()) {
      throw new Error(`Plan spec file not found: ${resolvedSpec}`);
    }
    specText = fs.readFileSync(resolvedSpec, 'utf8');
    specFile = path.relative(rootDir, resolvedSpec).replace(/\\/g, '/') || path.basename(resolvedSpec);
  } else {
    throw new Error('Provide either a spec markdown file path or inline markdown text.');
  }

  const graph = await buildCapabilityGraph(rootDir, 'full', config);
  const contract = buildPlanContractFromSpec(specText, specFile, graph);

  let contractPath: string | undefined;
  if (options.write !== false) {
    contractPath = path.join(rootDir, PLAN_CONTRACT_REL_PATH);
    fs.mkdirSync(path.dirname(contractPath), { recursive: true });
    fs.writeFileSync(contractPath, `${JSON.stringify(contract, null, 2)}\n`, 'utf8');
  }

  return { contract, contractPath };
}

const AST_PROVEN_RULES = new Set([
  'berry:billing-rawbody-order',
  'berry:billing-client-trusted-price',
  'berry:ai-route-no-ratelimit',
  'berry:ai-unsafe-output-sink',
  'berry:auth-cors-wildcard-credentials',
  'berry:net-ssrf-unguarded',
  'berry:ai-indirect-prompt-injection',
  'berry:ai-unscoped-memory-write',
]);

const TAINT_INVARIANT_IDS = new Set([
  'INV-EGRESS-01',
  'INV-AI-01',
  'INV-AI-03',
  'INV-BILL-01',
  'INV-BILL-02',
]);

const AST_INVARIANT_IDS = new Set([
  'INV-BILL-01',
  'INV-BILL-02',
  'INV-AI-01',
  'INV-AI-02',
  'INV-AI-03',
  'INV-AUTH-01',
  'INV-EGRESS-01',
]);

export function verifyPlanContract(
  rootDir: string,
  findings: Finding[],
  unverifiedChecks: UnverifiedCheck[],
  adapterStatuses: AdapterStatus[] = []
):
  | {
      path: string;
      satisfied: number;
      violated: number;
      unverified: number;
      invariants: PlanInvariant[];
    }
  | undefined {
  const contractPath = path.join(rootDir, PLAN_CONTRACT_REL_PATH);
  if (!fs.existsSync(contractPath)) return undefined;

  let contract: PlanContract;
  try {
    contract = JSON.parse(fs.readFileSync(contractPath, 'utf8')) as PlanContract;
  } catch {
    return undefined;
  }
  if (!Array.isArray(contract.invariants)) return undefined;

  const ranAdapters = new Set(adapterStatuses.filter((a) => a.ran).map((a) => a.id));
  const taintAdapterRan = ranAdapters.has('opengrep') || ranAdapters.has('semgrep');

  let satisfied = 0;
  let violated = 0;
  let unverified = 0;
  const evaluated: PlanInvariant[] = [];

  for (const inv of contract.invariants) {
    const verifierRules = inv.verifier
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const matchingFindings = findings.filter((f) => verifierRules.includes(f.ruleId));
    const hitFinding = matchingFindings.length > 0;
    const catUnverified = unverifiedChecks.some(
      (u) => u.category === inv.category && /adapter|timeout|offline|missing/i.test(u.id + ' ' + u.reason)
    );

    const missingRequiredAdapter = adapterStatuses.some(
      (a) =>
        a.applicable &&
        !a.ran &&
        a.importance === 'required' &&
        (a.category === inv.category || (a.emitsCategories ?? []).includes(inv.category))
    );

    let status: PlanInvariant['status'];
    let verificationStrength: PlanInvariant['verificationStrength'];

    if (hitFinding) {
      status = 'violated';
      violated++;
      const hasTaint = matchingFindings.some(
        (f) => f.ruleId.startsWith('opengrep:') || f.ruleId.startsWith('semgrep:')
      );
      const hasAst = matchingFindings.some(
        (f) => AST_PROVEN_RULES.has(f.ruleId) || Boolean(f.evidenceChain?.length)
      );
      verificationStrength = hasTaint ? 'taint' : hasAst ? 'ast-proven' : 'heuristic';
    } else if (catUnverified || missingRequiredAdapter) {
      status = 'unverified';
      unverified++;
      verificationStrength = 'unverified';
    } else {
      status = 'satisfied';
      satisfied++;
      if (taintAdapterRan && TAINT_INVARIANT_IDS.has(inv.id)) {
        verificationStrength = 'taint';
      } else if (AST_INVARIANT_IDS.has(inv.id)) {
        verificationStrength = 'ast-proven';
      } else {
        verificationStrength = 'heuristic';
      }
    }
    evaluated.push({ ...inv, status, verificationStrength });
  }

  return {
    path: PLAN_CONTRACT_REL_PATH,
    satisfied,
    violated,
    unverified,
    invariants: evaluated,
  };
}

export function formatPlanContractPretty(
  contract: PlanContract,
  contractPath?: string
): string {
  const lines: string[] = [];
  lines.push(`BerryCheck Plan Gate (${contract.specFile})`);
  lines.push(`Spec SHA-256: ${contract.specHash.slice(0, 16)}...`);
  lines.push(`Detected Surfaces: ${contract.detectedPlanSurfaces.join(', ') || 'none'}`);
  lines.push(`Repo Stack: ${[...contract.repoFrameworks, ...contract.repoLanguages].join(', ') || 'generic'}`);
  lines.push('');
  if (contract.invariants.length === 0) {
    lines.push('No high-risk security invariants triggered for this plan.');
  } else {
    lines.push(`Required Security Invariants (${contract.invariants.length}):`);
    for (const inv of contract.invariants) {
      lines.push(`  [${inv.severity.toUpperCase().padEnd(8)}] ${inv.id.padEnd(12)} ${inv.assertion}`);
      lines.push(`                        Verify: ${inv.verifier}`);
    }
  }
  if (contractPath) {
    lines.push('');
    lines.push(`Contract written to: ${contractPath}`);
  }
  return lines.join('\n');
}
