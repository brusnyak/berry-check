/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { analyzeAgentSecurity } from './agentSecurity.ts';
import { analyzeAiLlmSurface } from './aiLlm.ts';
import { analyzeAuthSurface } from './auth.ts';
import { analyzeBillingSurface } from './billing.ts';
import { analyzeMcpSurface } from './mcp.ts';
import { analyzeOperationsAndCompliance } from './operations.ts';
import { analyzeSupplyChain } from './supplyChain.ts';
import { collectBaselineUnverifiedChecks } from './unverified.ts';
import type {
  BerryConfig,
  CapabilityGraph,
  Finding,
  RuntimeReminder,
  UnverifiedCheck,
} from '../types.ts';

export function runNativeAnalyzers(
  graph: CapabilityGraph,
  config: BerryConfig,
  scope: 'diff' | 'full'
): {
  findings: Finding[];
  unverifiedChecks: UnverifiedCheck[];
  runtimeReminders: RuntimeReminder[];
  assessedCategories: string[];
} {
  const disabled = new Set(config.rules?.disable ?? []);
  const diffScoped =
    scope === 'diff' &&
    graph.targetFiles.length > 0 &&
    graph.targetFiles.length < graph.allFiles.length;
  const targetSet = new Set(graph.targetFiles);

  const authRes = analyzeAuthSurface(graph);
  const agentRes = analyzeAgentSecurity(graph);
  const supplyRes = analyzeSupplyChain(graph);

  const rawFindings: Finding[] = [
    ...analyzeBillingSurface(graph),
    ...analyzeAiLlmSurface(graph),
    ...analyzeMcpSurface(graph),
    ...authRes.findings,
    ...analyzeOperationsAndCompliance(graph),
    ...agentRes.findings,
    ...supplyRes.findings,
  ]
    .filter((f) => !disabled.has(f.ruleId))
    .filter((f) => !diffScoped || f.path === '.' || targetSet.has(f.path));

  const hasJsTs =
    graph.languages.includes('typescript') || graph.languages.includes('javascript');
  const hasMcpManifest = graph.allFiles.some((f) =>
    /(^|\/)(server\.json|\.mcp\.json|mcp\.json)$/i.test(f)
  );
  const hasComposeFile = graph.allFiles.some((f) =>
    /(^|\/)(docker-)?compose\.ya?ml$/i.test(f)
  );

  const assessedCategories = new Set<string>([
    ...agentRes.assessedCategories,
    ...supplyRes.assessedCategories,
  ]);
  if (hasJsTs && graph.surfaces.billing.active) assessedCategories.add('Billing & Revenue Integrity');
  if (hasJsTs && graph.surfaces.aiLlm.active) assessedCategories.add('AI Cost & Agent Safety');
  if (graph.surfaces.mcp.active && (hasJsTs || hasMcpManifest)) {
    assessedCategories.add('MCP & Tool Boundaries');
  }
  if (hasJsTs && authRes.assessed) assessedCategories.add('Auth & Access Control');

  // Database & Data Safety native rule only inspects SQL migrations
  if (graph.surfaces.authDb.active && graph.targetFiles.some((f) => f.endsWith('.sql'))) {
    assessedCategories.add('Database & Data Safety');
  }
  if (
    hasJsTs &&
    (graph.surfaces.authDb.active || graph.surfaces.publicWeb.active || graph.surfaces.billing.active)
  ) {
    assessedCategories.add('Privacy & Compliance');
  }
  if (
    hasComposeFile ||
    (hasJsTs &&
      (graph.surfaces.publicWeb.active || graph.surfaces.cliPackage.active || graph.surfaces.billing.active))
  ) {
    assessedCategories.add('Operations & Distribution');
  }

  // CI cargo steps surface as assessed capabilities (not blocking findings).
  if (graph.ci) {
    if (graph.ci.cargoCheck || graph.ci.cargoClippy || graph.ci.cargoTest) {
      assessedCategories.add('Reliability & Tests');
    }
    if (graph.ci.cargoCheck || graph.ci.cargoClippy || graph.ci.cargoTest || graph.ci.cargoBuild || graph.ci.cargoFmtCheck) {
      assessedCategories.add('Operations & Distribution');
    }
  }

  const { unverifiedChecks, runtimeReminders } = collectBaselineUnverifiedChecks(graph, scope);

  return {
    findings: rawFindings,
    unverifiedChecks,
    runtimeReminders,
    assessedCategories: Array.from(assessedCategories),
  };
}
