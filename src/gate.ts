/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { SEVERITY_RANK } from './dedup.ts';
import type { Finding, Severity, UnverifiedCheck, Verdict } from './types.ts';

export function evaluateGate(
  findings: Finding[],
  unverifiedChecks: UnverifiedCheck[],
  failOn: Exclude<Severity, 'warning'>,
  strict: boolean
): {
  verdict: Verdict;
  exitCode: 0 | 1;
  blockingCount: number;
  warningCount: number;
  bySeverity: Record<Severity, number>;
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

  if (blockingCount > 0) {
    return {
      verdict: 'NO-GO',
      exitCode: 1,
      blockingCount,
      warningCount,
      bySeverity,
    };
  }

  if (warningCount > 0 || unverifiedChecks.length > 0) {
    return {
      verdict: 'CONDITIONAL GO',
      exitCode: strict ? 1 : 0,
      blockingCount,
      warningCount,
      bySeverity,
    };
  }

  return {
    verdict: 'GO',
    exitCode: 0,
    blockingCount,
    warningCount,
    bySeverity,
  };
}
