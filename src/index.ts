/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { runExternalAdapters } from './adapters/registry.ts';
import { runNativeAnalyzers } from './analyzers/index.ts';
import { generateAuditPack, runAiReview } from './auditPack.ts';
import { loadConfig } from './config.ts';
import { buildCapabilityGraph } from './context.ts';
import { deduplicateFindings, deduplicateUnverified } from './dedup.ts';
import { evaluateGate } from './gate.ts';
import type { CliOptions, LicensePolicy, ScanReport, SurfaceName } from './types.ts';

export const BERRYCHECK_VERSION = '0.1.0';

export * from './types.ts';
export { ADAPTER_CATALOG, formatAdapterCatalogPretty } from './adapters/catalog.ts';
export { explainRule, formatRulesListPretty, NATIVE_RULES } from './rules.ts';
export { runDoctor, formatDoctorPretty } from './doctor.ts';
export { initConfigFile, loadConfig } from './config.ts';
export {
  formatPrettyReport,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
} from './reporters.ts';

export async function runScan(options: CliOptions): Promise<ScanReport> {
  const startedAt = Date.now();
  const rootDir = path.resolve(options.targetDir);
  const { config, error } = loadConfig(rootDir);
  if (error) {
    throw new Error(error);
  }

  const failOn = options.failOn ?? config.failOn ?? 'high';
  const strict = options.strict || Boolean(config.strict);
  const licensePolicy: LicensePolicy = options.ossOnly
    ? 'oss-only'
    : config.licensePolicy ?? 'local-byo';

  const graph = await buildCapabilityGraph(rootDir, options.scope, config);

  const [externalRes, nativeRes] = await Promise.all([
    runExternalAdapters(graph, config, options),
    Promise.resolve(runNativeAnalyzers(graph, config, options.scope)),
  ]);

  const { findings, deduplicatedCount } = deduplicateFindings([
    ...externalRes.findings,
    ...nativeRes.findings,
  ]);
  const unverifiedChecks = deduplicateUnverified([
    ...externalRes.unverifiedChecks,
    ...nativeRes.unverifiedChecks,
  ]);

  const gate = evaluateGate(
    findings,
    unverifiedChecks,
    failOn,
    strict,
    graph,
    externalRes.statuses
  );

  const activeSurfaces = {} as Record<SurfaceName, string[]>;
  for (const [k, v] of Object.entries(graph.surfaces)) {
    activeSurfaces[k as SurfaceName] = v.active ? v.evidence : [];
  }

  let auditPackPath: string | undefined;
  let aiReview: string | undefined;

  if (options.auditPack || options.aiReview) {
    const outDir = path.isAbsolute(options.auditPackDir)
      ? options.auditPackDir
      : path.join(rootDir, options.auditPackDir);
    const generated = generateAuditPack(graph, findings, unverifiedChecks, outDir);
    auditPackPath = generated.mdPath;
    if (options.aiReview) {
      aiReview = await runAiReview(generated.pack);
    }
  }

  return {
    tool: 'berry-check',
    version: BERRYCHECK_VERSION,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    targetDir: rootDir,
    scope: options.scope,
    failOn,
    strict,
    licensePolicy,
    verdict: gate.verdict,
    exitCode: gate.exitCode,
    overallScore: gate.overallScore,
    assessedCategoriesCount: gate.assessedCategoriesCount,
    totalCategoriesCount: gate.categories.length,
    capabilities: {
      isGitRepo: graph.isGitRepo,
      languages: graph.languages,
      frameworks: graph.frameworks,
      activeSurfaces,
      filesScanned: graph.targetFiles.length,
    },
    categories: gate.categories,
    adapters: externalRes.statuses,
    summary: {
      totalFindings: findings.length,
      bySeverity: gate.bySeverity,
      blockingCount: gate.blockingCount,
      warningCount: gate.warningCount,
      unverifiedCount: unverifiedChecks.length,
      deduplicatedCount,
    },
    findings,
    unverifiedChecks,
    auditPackPath,
    aiReview,
  };
}
