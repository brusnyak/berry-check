/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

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

export interface GateOptions {
  selectedCategories?: string[];
  nativeAssessedCategories?: string[];
}

/** Severity deductions for honest category scores (multiplied by confidence). */
export const SEVERITY_DEDUCTION: Record<Severity, number> = {
  critical: 20,
  high: 12,
  medium: 6,
  low: 2,
  warning: 1,
};

export function categoryScore(findings: Finding[]): number {
  const deducted = findings.reduce(
    (sum, f) => sum + SEVERITY_DEDUCTION[f.severity] * Math.max(0, Math.min(1, f.confidence || 1)),
    0,
  );
  return Math.max(0, Math.min(100, Math.round(100 - deducted)));
}

/**
 * Evaluate the ship-gate verdict directly from real findings.
 * Category score is 100 minus confidence-weighted severity deductions,
 * floored at 0, and only for assessed categories (clean/findings);
 * n/a and not-assessed stay null and are excluded from the overall mean.
 * Verdict derives only from real finding severities vs --fail-on.
 */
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
  exitCode: 0 | 1 | 2;
  blockingCount: number;
  warningCount: number;
  bySeverity: Record<Severity, number>;
  categories: CategoryScore[];
  overallScore: number | null;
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

  const categories: CategoryScore[] = []; // built below only when categories are explicitly selected

  // When no category filter is given, report per-category status as plain labels
  // (clean / findings / not assessed / n/a) without any berry-invented score.
  const allCategories = [
    'Security & Secrets',
    'Auth & Access Control',
    'Database & Data Safety',
    'Billing & Revenue Integrity',
    'AI Cost & Agent Safety',
    'MCP & Tool Boundaries',
    'Reliability & Tests',
    'Privacy & Compliance',
    'Operations & Distribution',
  ];

  for (const category of allCategories) {
    if (selectedSet.size > 0 && !selectedSet.has(category)) continue;

    const catFindings = findings.filter((f) => f.category === category);
    const hasDomainSurface = (() => {
      switch (category) {
        case 'Billing & Revenue Integrity':
          return graph.surfaces.billing.active;
        case 'AI Cost & Agent Safety':
          return graph.surfaces.aiLlm.active;
        case 'MCP & Tool Boundaries':
          return graph.surfaces.mcp.active;
        case 'Auth & Access Control':
          return graph.surfaces.authDb.active || graph.surfaces.publicWeb.active;
        case 'Database & Data Safety':
          return graph.surfaces.authDb.active || graph.allFiles.some((f) => f.endsWith('.sql'));
        default:
          return (
            graph.surfaces.billing.active ||
            graph.surfaces.aiLlm.active ||
            graph.surfaces.mcp.active ||
            graph.surfaces.authDb.active ||
            graph.surfaces.publicWeb.active ||
            graph.surfaces.cliPackage.active ||
            graph.allFiles.length > 0
          );
      }
    })();
    const applicable = hasDomainSurface || catFindings.length > 0;

    if (!applicable) {
      categories.push({
        category,
        score: null,
        status: 'n/a',
        findingsCount: 0,
        blockingCount: 0,
        toolsUsed: [],
      });
      continue;
    }

    const toolsSet = new Set<string>();
    if (
      nativeAssessed.has(category) ||
      catFindings.some((f) => f.detectedBy.includes('berry-check'))
    ) {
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

    const hasCoverageGap = unverifiedChecks.some(
      (u) =>
        u.category === category &&
        (u.id.startsWith('UNV-NONJS-') ||
          u.id === 'UNV-MISSING-CLANG-TIDY' ||
          u.id === 'UNV-MISSING-CPPCHECK')
    );

    if ((toolsSet.size === 0 || hasCoverageGap) && catFindings.length === 0) {
      categories.push({
        category,
        score: null,
        status: 'not assessed',
        findingsCount: 0,
        blockingCount: 0,
        toolsUsed: Array.from(toolsSet),
      });
      continue;
    }

    const catBlocking = catFindings.filter((f) => SEVERITY_RANK[f.severity] >= threshold).length;

    categories.push({
      category,
      score: categoryScore(catFindings),
      status: catFindings.length === 0 ? 'clean' : 'findings',
      findingsCount: catFindings.length,
      blockingCount: catBlocking,
      toolsUsed: Array.from(toolsSet),
    });
  }

  let verdict: Verdict;
  let exitCode: 0 | 1 | 2;

  if (graph.allFiles.length === 0) {
    // Nothing to assess is not a pass. An empty target cannot GO.
    verdict = 'ERROR';
    exitCode = 2;
  } else if (blockingCount > 0) {
    verdict = 'NO-GO';
    exitCode = 1;
  } else if (warningCount > 0 || unverifiedChecks.length > 0) {
    verdict = 'CONDITIONAL GO';
    exitCode = strict ? 1 : 0;
  } else {
    verdict = 'GO';
    exitCode = 0;
  }

  const scored = categories.filter((c) => c.score !== null);
  let overallScore =
    scored.length === 0
      ? null
      : Math.round(scored.reduce((s, c) => s + (c.score ?? 0), 0) / scored.length);
  // A blocking defect must not be diluted by clean categories: cap the
  // headline at the worst assessed category whenever anything blocks.
  if (overallScore !== null && blockingCount > 0) {
    overallScore = Math.min(overallScore, Math.min(...scored.map((c) => c.score ?? 100)));
  }
  if (graph.allFiles.length === 0) overallScore = null;

  return {
    verdict,
    exitCode,
    blockingCount,
    warningCount,
    bySeverity,
    categories,
    overallScore,
  };
}
