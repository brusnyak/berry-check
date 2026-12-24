/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Pre-Flight Plan Gate:
 * Compiles a design/implementation spec (.md) against the live CapabilityGraph
 * into deterministic, machine-checkable security invariants written to
 * .berrycheck/plan-contract.json, and evaluates honest conformance during scans.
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
  PlanSurface,
  UnverifiedCheck,
} from './types.ts';

export const PLAN_CONTRACT_REL_PATH = '.berrycheck/plan-contract.json';

interface SurfaceRuleSpec {
  surface: PlanSurface;
  pattern: RegExp;
  invariants: Omit<PlanInvariant, 'surface'>[];
}

export interface VerifierCoverageSpec {
  /** Languages supported by BerryCheck's native verifier for this invariant. */
  nativeLanguages: string[];
  /** Strength when the native verifier covers the repo's languages. */
  nativeStrength: 'ast-proven' | 'heuristic' | 'none';
  /** External adapters that genuinely cover this invariant when executed. */
  coveringAdapters: string[];
  /** Optional ruleId prefixes matched against findings in addition to exact verifier IDs. */
  rulePrefixes?: string[];
  /** Whether the bundled Apache-2.0 Opengrep taint pack actually has rules for this invariant. */
  taintCovered: boolean;
}

export const INVARIANT_COVERAGE: Record<string, VerifierCoverageSpec> = {
  'INV-BILL-01': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-BILL-02': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-ACT-01': {
    nativeLanguages: ['javascript', 'typescript', 'python'],
    nativeStrength: 'heuristic',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-AI-01': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-AI-02': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-AI-03': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-MCP-01': {
    nativeLanguages: ['javascript', 'typescript', 'python', 'rust', 'go'],
    nativeStrength: 'heuristic',
    coveringAdapters: ['mcp-scan', 'agents-shipgate'],
    rulePrefixes: ['mcp-scan:', 'agents-shipgate:'],
    taintCovered: false,
  },
  'INV-MCP-02': {
    nativeLanguages: ['javascript', 'typescript', 'python'],
    nativeStrength: 'heuristic',
    coveringAdapters: ['mcp-scan'],
    taintCovered: false,
  },
  'INV-AUTH-01': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: ['gosec', 'ruff'],
    rulePrefixes: ['ruff:S105', 'ruff:S106', 'ruff:S107', 'gosec:G402'],
    taintCovered: false,
  },
  'INV-DB-01': {
    nativeLanguages: ['sql', 'javascript', 'typescript'],
    nativeStrength: 'heuristic',
    coveringAdapters: [],
    taintCovered: false,
  },
  'INV-EGRESS-01': {
    nativeLanguages: ['javascript', 'typescript'],
    nativeStrength: 'ast-proven',
    coveringAdapters: ['opengrep', 'semgrep'],
    rulePrefixes: ['opengrep:berry-taint-js-ssrf', 'opengrep:berry-taint-python-ssrf', 'semgrep:'],
    taintCovered: true,
  },
  'INV-SC-01': {
    nativeLanguages: ['javascript', 'typescript', 'python', 'go', 'rust', 'shell'],
    nativeStrength: 'heuristic',
    coveringAdapters: ['shellcheck', 'trivy', 'osv-scanner', 'cargo-audit'],
    rulePrefixes: ['shellcheck:', 'trivy:DS-'],
    taintCovered: false,
  },
  'INV-IAC-01': {
    nativeLanguages: [],
    nativeStrength: 'none',
    coveringAdapters: ['trivy', 'kubeconform', 'hadolint'],
    rulePrefixes: ['trivy:AWS-', 'trivy:KSV-', 'trivy:DS-', 'trivy:GCP-', 'trivy:AZU-', 'kubeconform:', 'hadolint:'],
    taintCovered: false,
  },
};

export const SURFACE_SPECS: SurfaceRuleSpec[] = [
  {
    surface: 'billing',
    pattern:
      /\b(stripe|webhooks?|billing|checkouts?|subscriptions?|payments?|payouts?|wire\s+transfers?|money\s+transfers?|withdraw(?:al)?s?|refunds?|invoices?|debits?|ledgers?)\b/i,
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
    pattern:
      /\b(llms?|genai|gemini|openai|anthropic|claude|langchain|llamaindex|crewai|rag|pgvector|embeddings?|completions?|tool[- ]?call(?:s|ing)?|ai\s+agents?|coding\s+agents?|autonomous\s+agents?|agent\s+loops?|agent\s+memory|vector\s+(?:db|database|store|index)|prompt\s+(?:injection|system|template)|system\s+prompt|system\s+instructions?)\b/i,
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
    pattern:
      /\b(ssrf|webhook\s+callback|outbound\s+(?:http|request|fetch|webhook)|egress|(?:url|reverse|http|ingestion)\s+prox(?:y|ies)|scrape\w*|crawl\w*|download\s+urls?|external\s+urls?|external\s+apis?|http\s+client|remote\s+fetch)\b|fetch\s*\(/i,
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
    pattern:
      /\b(ci\/cd|ci\s+workflows?|github\s+actions?|\.github\/workflows|install\s+scripts?|lockfiles?|npm\s+publish|supply[- ]chain|pin(?:ned)?\s+dependencies|curl\s*\|)\b/i,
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
  {
    surface: 'iacContainer',
    pattern:
      /\b(terraform|opentofu|\.tf\b|kubernetes|k8s|helm|kustomize|podsecurity\w*|dockerfile|docker\s+(?:build|image|compose)|container\s+image|s3\s+bucket|iam\s+policy|kms\s+key)\b/i,
    invariants: [
      {
        id: 'INV-IAC-01',
        category: 'Operations & Distribution',
        severity: 'high',
        assertion: 'Terraform, Kubernetes, and Dockerfile assets pass IaC/container hardening checks (verified via trivy, kubeconform, or hadolint).',
        targetHints: ['main.tf', 'k8s/', 'Chart.yaml', 'Dockerfile'],
        verifier: 'trivy:AWS-,trivy:KSV-,trivy:DS-,kubeconform:,hadolint:',
      },
    ],
  },
];

/**
 * Strip fenced code blocks and explicitly negated phrases (e.g. "zero billing",
 * "no AI", "without auth", "agent-free", "non-payment") before surface matching
 * so specs stating what they do NOT build do not produce bogus invariants.
 */
export function stripNegatedAndCodeClauses(rawSpec: string): {
  cleaned: string;
  strippedNegations: string[];
} {
  const withoutCode = rawSpec.replace(/```[\s\S]*?```/g, ' ');
  const strippedNegations: string[] = [];

  const negationRe =
    /\b(?:zero|no|without|exclude[sd]?|excluding|non[- ]|never\s+(?:use[sd]?|include[sd]?|add(?:ed)?)|not\s+(?:using|including|needed))\s+[a-z][a-z0-9/_-]{1,28}(?:\s+[a-z][a-z0-9/_-]{1,20})?|\b[a-z][a-z0-9-]{1,24}-free\b/gi;

  const cleaned = withoutCode.replace(negationRe, (match) => {
    strippedNegations.push(match.trim());
    return ' ';
  });

  return { cleaned, strippedNegations };
}

export function normalizeSpecFileLabel(rootDir: string, resolvedSpec: string): string {
  const rel = path.relative(rootDir, resolvedSpec).replace(/\\/g, '/');
  if (!rel) return path.basename(resolvedSpec);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return `external:${path.basename(resolvedSpec)}`;
  }
  return rel;
}

export function buildPlanContractFromSpec(
  specText: string,
  specFile: string,
  graph: CapabilityGraph
): PlanContract {
  const specHash = createHash('sha256').update(specText).digest('hex');
  const { cleaned } = stripNegatedAndCodeClauses(specText);
  const detected = new Set<string>();
  const invariants: PlanInvariant[] = [];

  for (const spec of SURFACE_SPECS) {
    let surfaceActiveInRepo = false;
    if (spec.surface === 'iacContainer') {
      surfaceActiveInRepo = Boolean(
        graph.hasContainersOrIaC ||
          graph.allFiles.some((f) => /(^|\/)(k8s|kubernetes)\/.*\.ya?ml$/i.test(f))
      );
    } else if (spec.surface !== 'supplyChain' && spec.surface !== 'egress') {
      surfaceActiveInRepo = Boolean(graph.surfaces[spec.surface]?.active);
    }

    if (spec.pattern.test(cleaned) || surfaceActiveInRepo) {
      detected.add(spec.surface);
      for (const inv of spec.invariants) {
        invariants.push({
          ...inv,
          surface: spec.surface,
          status: 'unverified',
          verificationStrength: 'unverified',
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
    specFile = normalizeSpecFileLabel(rootDir, resolvedSpec);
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

function findingMatchesInvariant(
  finding: Finding,
  exactVerifiers: string[],
  rulePrefixes: string[]
): boolean {
  if (exactVerifiers.includes(finding.ruleId)) return true;
  return rulePrefixes.some((p) => finding.ruleId.startsWith(p));
}

function classifyFindingStrength(
  finding: Finding
): 'ast-proven' | 'taint' | 'adapter' | 'heuristic' {
  if (finding.ruleId.startsWith('opengrep:') || finding.ruleId.startsWith('semgrep:')) {
    return 'taint';
  }
  if (AST_PROVEN_RULES.has(finding.ruleId) || Boolean(finding.evidenceChain?.length)) {
    return 'ast-proven';
  }
  if (
    finding.ruleId.startsWith('trivy:') ||
    finding.ruleId.startsWith('kubeconform:') ||
    finding.ruleId.startsWith('hadolint:') ||
    finding.ruleId.startsWith('shellcheck:') ||
    finding.ruleId.startsWith('ruff:') ||
    finding.ruleId.startsWith('gosec:') ||
    finding.ruleId.startsWith('clippy:') ||
    finding.ruleId.startsWith('biome:') ||
    finding.ruleId.startsWith('mcp-scan:') ||
    finding.ruleId.startsWith('agents-shipgate:')
  ) {
    return 'adapter';
  }
  return 'heuristic';
}

export function evaluateInvariantCoverage(
  inv: PlanInvariant,
  repoLanguages: string[],
  ranAdapters: Set<string>,
  applicableMissingAdapters: Set<string>
): {
  verifiable: boolean;
  strength: 'ast-proven' | 'taint' | 'adapter' | 'heuristic' | 'unverified';
  basis: string;
  missingTools: string[];
} {
  const spec = INVARIANT_COVERAGE[inv.id];
  if (!spec) {
    return {
      verifiable: false,
      strength: 'unverified',
      basis: `No verifier mapping registered for ${inv.id}.`,
      missingTools: [],
    };
  }

  const runningCoveringAdapters = spec.coveringAdapters.filter((id) => ranAdapters.has(id));
  const missingTools = spec.coveringAdapters.filter(
    (id) => !ranAdapters.has(id) && applicableMissingAdapters.has(id)
  );

  // Taint strength is ONLY granted when the taint adapter ran AND has rules for this invariant.
  if (spec.taintCovered && (ranAdapters.has('opengrep') || ranAdapters.has('semgrep'))) {
    const engine = ranAdapters.has('opengrep') ? 'opengrep' : 'semgrep';
    return {
      verifiable: true,
      strength: 'taint',
      basis: `Covered by ${engine} taint rules for ${inv.id}.`,
      missingTools,
    };
  }

  // Adapter-only invariants (e.g. INV-IAC-01) require at least one covering adapter to actually run.
  if (spec.nativeStrength === 'none') {
    if (runningCoveringAdapters.length > 0) {
      return {
        verifiable: true,
        strength: 'adapter',
        basis: `Verified via ${runningCoveringAdapters.join(', ')}.`,
        missingTools,
      };
    }
    return {
      verifiable: false,
      strength: 'unverified',
      basis: `No covering adapter ran (${spec.coveringAdapters.join(', ')} required).`,
      missingTools: missingTools.length > 0 ? missingTools : spec.coveringAdapters,
    };
  }

  const langSet = new Set(repoLanguages.map((l) => l.toLowerCase()));
  const nativeLangCovered =
    langSet.size === 0
      ? false
      : spec.nativeLanguages.some((l) => langSet.has(l));

  if (nativeLangCovered) {
    return {
      verifiable: true,
      strength: spec.nativeStrength,
      basis:
        spec.nativeStrength === 'ast-proven'
          ? `JS/TS AST verifier executed over [${repoLanguages.filter((l) => spec.nativeLanguages.includes(l)).join(', ')}].`
          : `Native heuristic verifier executed over [${repoLanguages.filter((l) => spec.nativeLanguages.includes(l)).join(', ')}].`,
      missingTools,
    };
  }

  if (runningCoveringAdapters.length > 0) {
    return {
      verifiable: true,
      strength: 'adapter',
      basis: `Verified via adapter(s): ${runningCoveringAdapters.join(', ')}.`,
      missingTools,
    };
  }

  const langList = repoLanguages.length > 0 ? repoLanguages.join(', ') : 'none detected';
  return {
    verifiable: false,
    strength: 'unverified',
    basis: `Native verifier supports [${spec.nativeLanguages.join(', ')}]; repo languages are [${langList}] with no covering adapter executed.`,
    missingTools,
  };
}

export function verifyPlanContract(
  rootDir: string,
  findings: Finding[],
  unverifiedChecks: UnverifiedCheck[],
  adapterStatuses: AdapterStatus[] = [],
  graph?: Pick<CapabilityGraph, 'languages'>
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
  const applicableMissing = new Set(
    adapterStatuses.filter((a) => a.applicable && !a.ran).map((a) => a.id)
  );
  const repoLanguages = graph?.languages ?? contract.repoLanguages ?? [];

  let satisfied = 0;
  let violated = 0;
  let unverified = 0;
  const evaluated: PlanInvariant[] = [];

  for (const inv of contract.invariants) {
    const spec = INVARIANT_COVERAGE[inv.id];
    const verifierTokens = inv.verifier
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const exactVerifiers = verifierTokens.filter((t) => !t.endsWith(':'));
    const tokenPrefixes = verifierTokens.filter((t) => t.endsWith(':'));
    const rulePrefixes = [...(spec?.rulePrefixes ?? []), ...tokenPrefixes];

    const matchingFindings = findings.filter((f) =>
      findingMatchesInvariant(f, exactVerifiers, rulePrefixes)
    );
    const hitFinding = matchingFindings.length > 0;
    const catUnverified = unverifiedChecks.some(
      (u) =>
        u.category === inv.category &&
        /adapter|timeout|offline|missing/i.test(`${u.id} ${u.reason}`)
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
    let verificationBasis: string;

    if (hitFinding) {
      status = 'violated';
      violated++;
      const strengths = matchingFindings.map(classifyFindingStrength);
      if (strengths.includes('taint')) verificationStrength = 'taint';
      else if (strengths.includes('ast-proven')) verificationStrength = 'ast-proven';
      else if (strengths.includes('adapter')) verificationStrength = 'adapter';
      else verificationStrength = 'heuristic';
      const ruleList = Array.from(new Set(matchingFindings.map((f) => f.ruleId))).slice(0, 3).join(', ');
      verificationBasis = `Violated by ${matchingFindings.length} finding(s): ${ruleList}.`;
    } else if (missingRequiredAdapter) {
      status = 'unverified';
      unverified++;
      verificationStrength = 'unverified';
      verificationBasis = `Required adapter for ${inv.category} did not execute.`;
    } else {
      const cov = evaluateInvariantCoverage(inv, repoLanguages, ranAdapters, applicableMissing);
      if (!cov.verifiable) {
        status = 'unverified';
        unverified++;
        verificationStrength = 'unverified';
        verificationBasis = cov.basis;
      } else if (catUnverified && cov.strength !== 'adapter' && cov.strength !== 'taint') {
        status = 'unverified';
        unverified++;
        verificationStrength = 'unverified';
        verificationBasis = `Category ${inv.category} reported unverified adapter/offline checks.`;
      } else {
        status = 'satisfied';
        satisfied++;
        verificationStrength = cov.strength;
        verificationBasis = cov.basis;
      }
    }

    evaluated.push({ ...inv, status, verificationStrength, verificationBasis });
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
