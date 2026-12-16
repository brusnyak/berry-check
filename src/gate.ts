/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { STANDARD_CATEGORIES } from './adapters/registry.ts';
import { SEVERITY_RANK } from './dedup.ts';
import type {
  AdapterStatus,
  CapabilityGraph,
  CategoryScore,
  Finding,
  Severity,
  UnverifiedCheck,
  Verdict,
} from './types.ts';

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 35,
  high: 20,
  medium: 10,
  low: 4,
  warning: 4,
};

function isCategoryApplicable(category: string, graph: CapabilityGraph): boolean {
  switch (category) {
    case 'Security & Secrets':
      return true;
    case 'Auth & Access Control':
      return graph.surfaces.authDb.active || graph.surfaces.publicWeb.active;
    case 'Database & Data Safety':
      return graph.surfaces.authDb.active;
    case 'Billing & Revenue Integrity':
      return graph.surfaces.billing.active;
    case 'AI Cost & Agent Safety':
      return graph.surfaces.aiLlm.active;
    case 'MCP & Tool Boundaries':
      return graph.surfaces.mcp.active;
    case 'Reliability & Tests':
      return graph.allFiles.length > 0;
    case 'Privacy & Compliance':
      return graph.surfaces.authDb.active || graph.surfaces.publicWeb.active || graph.surfaces.billing.active;
    case 'Operations & Distribution':
      return (
        graph.surfaces.publicWeb.active ||
        graph.surfaces.cliPackage.active ||
        graph.surfaces.billing.active ||
        Boolean(graph.hasContainersOrIaC)
      );
    default:
      return false;
  }
}

export interface GateOptions {
  selectedCategories?: string[];
  nativeAssessedCategories?: string[];
}

export function evaluateGate(
  findings: Finding[],
  unverifiedChecks: UnverifiedCheck[],
  failOn: Exclude<Severity, 'warning'>,
  strict: boolean,
  graph: CapabilityGraph,
  adapters: AdapterStatus[],
  options: GateOptions = {}
): {
  verdict: Verdict;
  exitCode: 0 | 1;
  blockingCount: number;
  warningCount: number;
  bySeverity: Record<Severity, number>;
  categories: CategoryScore[];
  overallScore: number | null;
  assessedCategoriesCount: number;
  notAssessedCategoriesCount: number;
} {
  const threshold = SEVERITY_RANK[failOn];
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    warning: 0,
  };

  let blockingCount = 0;
  let warningCount = 0;

  for (const f of findings) {
    bySeverity[f.severity]++;
    if (SEVERITY_RANK[f.severity] >= threshold) {
      blockingCount++;
    } else {
      warningCount++;
    }
  }

  const selectedSet = new Set(options.selectedCategories ?? []);
  const nativeAssessed = new Set(options.nativeAssessedCategories ?? []);

  const categories: CategoryScore[] = STANDARD_CATEGORIES.map((category) => {
    if (selectedSet.size > 0 && !selectedSet.has(category)) {
      return {
        category,
        score: null,
        status: 'n/a',
        findingsCount: 0,
        blockingCount: 0,
        toolsUsed: [],
      };
    }

    const catFindings = findings.filter((f) => f.category === category);
    const applicable = isCategoryApplicable(category, graph) || catFindings.length > 0;

    if (!applicable) {
      return {
        category,
        score: null,
        status: 'n/a',
        findingsCount: 0,
        blockingCount: 0,
        toolsUsed: [],
      };
    }

    const toolsSet = new Set<string>();
    if (nativeAssessed.has(category) || catFindings.some((f) => f.detectedBy.includes('berry-check'))) {
      toolsSet.add('berry-check');
    }
    for (const a of adapters) {
      if (!a.ran) continue;
      const assessedByAdapter = a.assessedCategories
        ? a.assessedCategories.includes(category)
        : (a.emitsCategories ?? []).includes(category);
      if (assessedByAdapter || catFindings.some((f) => f.detectedBy.includes(a.id))) {
        toolsSet.add(a.id);
      }
    }

    // Never mark an applicable category "100 clean" if zero checks actually executed for it
    if (toolsSet.size === 0 && catFindings.length === 0) {
      return {
        category,
        score: null,
        status: 'not assessed',
        findingsCount: 0,
        blockingCount: 0,
        toolsUsed: [],
      };
    }

    const penalty = catFindings.reduce((acc, f) => {
      const weight = f.confidence >= 0.85 ? 1 : 0.7;
      return acc + Math.round(SEVERITY_PENALTY[f.severity] * weight);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const catBlocking = catFindings.filter((f) => SEVERITY_RANK[f.severity] >= threshold).length;

    return {
      category,
      score,
      status: catFindings.length === 0 ? 'clean' : 'findings',
      findingsCount: catFindings.length,
      blockingCount: catBlocking,
      toolsUsed: Array.from(toolsSet),
    };
  });

  const scored = categories.filter((c) => c.score !== null);
  const notAssessedCategoriesCount = categories.filter((c) => c.status === 'not assessed').length;
  const overallScore =
    scored.length > 0
      ? Math.round(scored.reduce((acc, c) => acc + (c.score ?? 100), 0) / scored.length)
      : null;

  let verdict: Verdict;
  let exitCode: 0 | 1;

  if (blockingCount > 0) {
    verdict = 'NO-GO';
    exitCode = 1;
  } else if (warningCount > 0 || unverifiedChecks.length > 0) {
    verdict = 'CONDITIONAL GO';
    exitCode = strict ? 1 : 0;
  } else {
    verdict = 'GO';
    exitCode = 0;
  }

  return {
    verdict,
    exitCode,
    blockingCount,
    warningCount,
    bySeverity,
    categories,
    overallScore,
    assessedCategoriesCount: scored.length,
    notAssessedCategoriesCount,
  };
}
