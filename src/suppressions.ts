/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Inline (`berry-ignore`) and baseline (`.berrycheck-baseline.json`) finding
 * suppression utilities so teams can suppress reviewed false positives or
 * adopt BerryCheck incrementally on legacy repos without disabling whole rules.
 */

import fs from 'node:fs';
import path from 'node:path';
import { readCachedText } from './context.ts';
import type { CapabilityGraph, Finding } from './types.ts';

export const DEFAULT_BASELINE_FILE = '.berrycheck-baseline.json';

export interface BaselineEntry {
  ruleId: string;
  path: string;
  line?: number;
  findingClass: string;
  title?: string;
}

export interface BaselineFile {
  version: '1';
  generatedAt: string;
  entries: BaselineEntry[];
}

const IGNORE_DIRECTIVE_RE = /berry-ignore(?:\s+([A-Za-z0-9:_*.,\s-]+?))?(?:\s*\*\/|\s*$)/i;

function lineMatchesSuppression(lineText: string, ruleId: string): boolean {
  const m = lineText.match(IGNORE_DIRECTIVE_RE);
  if (!m) return false;
  const spec = (m[1] ?? '*').trim();
  if (!spec || spec === '*' || spec.toLowerCase() === 'all') return true;
  const tokens = spec
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  for (const tok of tokens) {
    if (tok === '*') return true;
    if (tok === ruleId || `berry:${tok}` === ruleId) return true;
    if (ruleId.endsWith(`:${tok}`)) return true;
  }
  return false;
}

export function isInlineSuppressed(graph: CapabilityGraph, finding: Finding): boolean {
  if (!finding.path || finding.path === '.') return false;
  const content = readCachedText(graph, finding.path);
  if (!content) return false;
  const lines = content.split(/\r?\n/);
  const targetIdx = Math.max(0, finding.line - 1);
  const candidateIndices = [targetIdx];
  if (targetIdx > 0) candidateIndices.push(targetIdx - 1);

  for (const idx of candidateIndices) {
    const text = lines[idx];
    if (!text) continue;
    if (lineMatchesSuppression(text, finding.ruleId)) {
      return true;
    }
  }
  return false;
}

function baselineKey(entry: Pick<BaselineEntry, 'ruleId' | 'path' | 'findingClass'>): string {
  return `${entry.ruleId}|${entry.path}|${entry.findingClass}`;
}

export function loadBaselineSet(rootDir: string, baselinePath?: string): Set<string> | null {
  const relOrAbs = baselinePath ?? DEFAULT_BASELINE_FILE;
  const resolved = path.isAbsolute(relOrAbs) ? relOrAbs : path.join(rootDir, relOrAbs);
  if (!fs.existsSync(resolved)) {
    if (baselinePath) {
      throw new Error(`Baseline file not found: ${resolved}`);
    }
    return null;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8')) as Partial<BaselineFile>;
    const entries = Array.isArray(parsed.entries) ? parsed.entries : [];
    const set = new Set<string>();
    for (const e of entries) {
      if (e && typeof e.ruleId === 'string' && typeof e.path === 'string' && typeof e.findingClass === 'string') {
        set.add(baselineKey(e));
      }
    }
    return set;
  } catch (err) {
    throw new Error(
      `Failed to parse baseline file ${resolved}: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

export function writeBaselineFile(
  rootDir: string,
  findings: Finding[],
  baselinePath?: string
): string {
  const relOrAbs = baselinePath || DEFAULT_BASELINE_FILE;
  const resolved = path.isAbsolute(relOrAbs) ? relOrAbs : path.join(rootDir, relOrAbs);
  const seen = new Set<string>();
  const entries: BaselineEntry[] = [];
  for (const f of findings) {
    const entry: BaselineEntry = {
      ruleId: f.ruleId,
      path: f.path,
      line: f.line,
      findingClass: f.findingClass,
      title: f.title,
    };
    const key = baselineKey(entry);
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push(entry);
  }
  entries.sort((a, b) => baselineKey(a).localeCompare(baselineKey(b)));
  const payload: BaselineFile = {
    version: '1',
    generatedAt: new Date().toISOString(),
    entries,
  };
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  return resolved;
}

export function applySuppressions(
  graph: CapabilityGraph,
  findings: Finding[],
  baselineSet: Set<string> | null
): { active: Finding[]; suppressedCount: number } {
  const active: Finding[] = [];
  let suppressedCount = 0;

  for (const f of findings) {
    if (isInlineSuppressed(graph, f)) {
      suppressedCount++;
      continue;
    }
    if (baselineSet && baselineSet.has(baselineKey({ ruleId: f.ruleId, path: f.path, findingClass: f.findingClass }))) {
      suppressedCount++;
      continue;
    }
    active.push(f);
  }

  return { active, suppressedCount };
}
