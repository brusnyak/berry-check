/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runExternalAdapters } from './adapters/registry.ts';
import { runNativeAnalyzers } from './analyzers/index.ts';
import { generateAuditPack, runAiReview } from './auditPack.ts';
import { loadConfig } from './config.ts';
import { buildCapabilityGraph } from './context.ts';
import { deduplicateFindings, deduplicateUnverified } from './dedup.ts';
import { evaluateGate } from './gate.ts';
import type { CliOptions, LicensePolicy, ScanReport, SurfaceName } from './types.ts';

export const BERRYCHECK_VERSION = (() => {
  for (const rel of ['../package.json', './package.json']) {
    try {
      const pkgPath = fileURLToPath(new URL(rel, import.meta.url));
      if (fs.existsSync(pkgPath)) {
        const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
        if (parsed.version) return parsed.version;
      }
    } catch {
      // continue
    }
  }
  return '0.1.5';
})();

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

  const { findings: dedupedFindings, deduplicatedCount } = deduplicateFindings([
    ...externalRes.findings,
    ...nativeRes.findings,
  ]);
  const disabledRules = new Set(config.rules?.disable ?? []);
  const findings =
    disabledRules.size > 0
      ? dedupedFindings.filter((f) => !disabledRules.has(f.ruleId))
      : dedupedFindings;
  const unverifiedChecks = deduplicateUnverified([
    ...externalRes.unverifiedChecks,
    ...nativeRes.unverifiedChecks,
  ]);

  // Apply adapter and category selection filters when explicitly requested.
  let filteredFindings = findings;
  let filteredUnverified = unverifiedChecks;
  let filteredStatuses = externalRes.statuses;
  let filteredReminders = nativeRes.runtimeReminders;
  let filteredNativeAssessed = nativeRes.assessedCategories;

  // Rust test evidence overlay: suppress the JS-centric ai-shipcheck
  // "no-test-infrastructure" NO-GO when Rust tests exist
  // (crates/*/tests/*.rs, *_test.rs, scripts/test.mjs invoking cargo test),
  // which BerryCheck's JS analyzer would otherwise miss.
  const hasRustTests = graph.allFiles.some((f) =>
    /(^|\/)crates\/.*\/tests\/.*\.rs$|_test\.rs$|scripts\/test\.mjs$/i.test(f)
  );
  if (hasRustTests) {
    filteredFindings = filteredFindings.filter(
      (f) => !f.ruleId.endsWith('testing/no-test-infrastructure')
    );
  }

  if (options.adapters?.length || options.categories?.length) {
    const adapterSet = new Set(options.adapters ?? []);
    const categorySet = new Set(options.categories ?? []);

    filteredFindings = findings.filter((f) => {
      const byAdapter =
        adapterSet.size === 0 || f.detectedBy.some((d) => adapterSet.has(d));
      const byCat = categorySet.size === 0 || categorySet.has(f.category);
      return byAdapter && byCat;
    });

    filteredUnverified = unverifiedChecks.filter((u) => {
      const byAdapter =
        adapterSet.size === 0 ||
        (u.source.startsWith('adapter:') &&
          adapterSet.has(u.source.replace('adapter:', '')));
      const byCat = categorySet.size === 0 || categorySet.has(u.category);
      return byAdapter && byCat;
    });

    filteredStatuses = externalRes.statuses.filter((s) => {
      if (adapterSet.size > 0 && !adapterSet.has(s.id)) return false;
      if (categorySet.size > 0) {
        const cats = new Set([
          ...(s.category ? [s.category] : []),
          ...(s.emitsCategories ?? []),
        ]);
        if (!Array.from(cats).some((c) => categorySet.has(c))) return false;
      }
      return true;
    });

    filteredReminders = nativeRes.runtimeReminders.filter((r) => {
      if (adapterSet.size > 0) return false;
      return categorySet.size === 0 || categorySet.has(r.category);
    });

    if (adapterSet.size > 0) {
      filteredNativeAssessed = [];
    } else if (categorySet.size > 0) {
      filteredNativeAssessed = filteredNativeAssessed.filter((c) => categorySet.has(c));
    }
  }

  const gate = evaluateGate(
    filteredFindings,
    filteredUnverified,
    failOn,
    strict,
    graph,
    filteredStatuses,
    {
      selectedCategories: options.categories,
      nativeAssessedCategories: filteredNativeAssessed,
    }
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
    const generated = generateAuditPack(graph, filteredFindings, filteredUnverified, outDir);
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
    capabilities: {
      isGitRepo: graph.isGitRepo,
      languages: graph.languages,
      frameworks: graph.frameworks,
      packageManagers: graph.packageManagers,
      ci: graph.ci ?? undefined,
      activeSurfaces,
      filesScanned: graph.targetFiles.length,
    },
    categories: gate.categories,
    adapters: filteredStatuses,
    summary: {
      totalFindings: filteredFindings.length,
      bySeverity: gate.bySeverity,
      blockingCount: gate.blockingCount,
      warningCount: gate.warningCount,
      unverifiedCount: filteredUnverified.length,
      runtimeRemindersCount: filteredReminders.length,
      deduplicatedCount,
    },
    findings: filteredFindings,
    unverifiedChecks: filteredUnverified,
    runtimeReminders: filteredReminders,
    auditPackPath,
    aiReview,
  };
}
