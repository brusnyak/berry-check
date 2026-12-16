/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { analyzeAiLlmSurface } from './aiLlm.ts';
import { analyzeBillingSurface } from './billing.ts';
import { analyzeMcpSurface } from './mcp.ts';
import { analyzeOperationsAndCompliance } from './operations.ts';
import { collectBaselineUnverifiedChecks } from './unverified.ts';
import type { BerryConfig, CapabilityGraph, Finding, UnverifiedCheck } from '../types.ts';

export function runNativeAnalyzers(
  graph: CapabilityGraph,
  config: BerryConfig,
  scope: 'diff' | 'full'
): { findings: Finding[]; unverifiedChecks: UnverifiedCheck[] } {
  const disabled = new Set(config.rules?.disable ?? []);
  const diffScoped =
    scope === 'diff' &&
    graph.targetFiles.length > 0 &&
    graph.targetFiles.length < graph.allFiles.length;
  const targetSet = new Set(graph.targetFiles);

  const rawFindings: Finding[] = [
    ...analyzeBillingSurface(graph),
    ...analyzeAiLlmSurface(graph),
    ...analyzeMcpSurface(graph),
    ...analyzeOperationsAndCompliance(graph),
  ]
    .filter((f) => !disabled.has(f.ruleId))
    .filter((f) => !diffScoped || targetSet.has(f.path));

  const unverifiedChecks = collectBaselineUnverifiedChecks(graph, scope);

  return { findings: rawFindings, unverifiedChecks };
}
