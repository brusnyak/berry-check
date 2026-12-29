/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Finding, Severity, UnverifiedCheck } from './types.ts';

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  warning: 1,
};

/**
 * Canonical class for cross-tool dedup: different adapters name the same
 * defect differently (berry:sql-injection / ai-shipcheck raw-sql-interpolation
 * / opengrep berry-taint-js-sql-concat). Map known synonyms to one key so a
 * single line of code is counted once, with all tools in detectedBy.
 */
export function normalizedFindingClass(f: Pick<Finding, 'findingClass' | 'ruleId' | 'title'>): string {
  const hay = `${f.findingClass ?? ''} ${f.ruleId ?? ''} ${f.title ?? ''}`.toLowerCase();
  if (/\bsql\b|sql-|sql_|raw-sql|-sql-/.test(hay) && /(inject|raw|taint|concat|interpol)/.test(hay)) return 'sql-injection';
  if (hay.includes('command-exec') || hay.includes('command-injection')) return 'command-injection';
  if (hay.includes('ssrf') || hay.includes('server-side-request')) return 'ssrf';
  return (f.findingClass || f.ruleId || 'finding').toLowerCase();
}

export function deduplicateFindings(rawFindings: Finding[]): {
  findings: Finding[];
  deduplicatedCount: number;
} {
  const byKey = new Map<string, Finding>();
  let mergedCount = 0;

  for (const f of rawFindings) {
    const normPath = f.path.replace(/\\/g, '/').replace(/^\.\//, '') || '.';
    const lineBucket = Math.floor(Math.max(1, f.line) / 3);
    const dedupKey = `${normPath}:${lineBucket}:${normalizedFindingClass(f)}`;

    const existing = byKey.get(dedupKey);
    if (!existing) {
      byKey.set(dedupKey, {
        ...f,
        path: normPath,
        dedupKey,
        detectedBy: Array.from(new Set(f.detectedBy)),
      });
    } else {
      mergedCount++;
      const mergedDetectedBy = Array.from(new Set([...existing.detectedBy, ...f.detectedBy]));
      const pickNew =
        SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.severity] ||
        (SEVERITY_RANK[f.severity] === SEVERITY_RANK[existing.severity] &&
          f.confidence > existing.confidence);

      const winner = pickNew ? f : existing;
      const fallback = pickNew ? existing : f;

      byKey.set(dedupKey, {
        ...winner,
        path: normPath,
        dedupKey,
        detectedBy: mergedDetectedBy,
        snippet: winner.snippet || fallback.snippet,
        remediation: winner.remediation || fallback.remediation,
      });
    }
  }

  const sorted = Array.from(byKey.values()).sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) return rankDiff;
    const pathDiff = a.path.localeCompare(b.path);
    if (pathDiff !== 0) return pathDiff;
    return a.line - b.line;
  });

  return { findings: sorted, deduplicatedCount: mergedCount };
}

export function deduplicateUnverified(checks: UnverifiedCheck[]): UnverifiedCheck[] {
  const map = new Map<string, UnverifiedCheck>();
  for (const c of checks) {
    if (!map.has(c.id)) {
      map.set(c.id, c);
    }
  }
  return Array.from(map.values());
}
