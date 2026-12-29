/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runExternalAdapters, resolveAdapterExec, getTimeout, ADAPTER_REGISTRY } from './adapters/registry.ts';
import { runNativeAnalyzers } from './analyzers/index.ts';
import { generateAuditPack, runAiReview } from './auditPack.ts';
import { loadConfig } from './config.ts';
import { buildCapabilityGraph, isPathIgnored } from './context.ts';
import { deduplicateFindings, deduplicateUnverified } from './dedup.ts';
import { evaluateGate } from './gate.ts';
import { verifyPlanContract } from './plan.ts';
import { applySuppressions, loadBaselineSet, writeBaselineFile } from './suppressions.ts';
import type { BerryConfig, CapabilityGraph, CliOptions, LicensePolicy, ScanReport, SurfaceName } from './types.ts';

import { execBinary } from './adapters/runner.ts';

import { BERRYCHECK_VERSION } from './version.ts';
export { BERRYCHECK_VERSION } from './version.ts';

// Global scan timeout — prevents a single stuck adapter from hanging CI.
// Configurable via timeouts.globalScanMs in .berrycheck.json. Default 5 minutes.
export const GLOBAL_SCAN_TIMEOUT_MS = 300_000;

function withGlobalTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | null = null;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`scan exceeded global timeout of ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

/**
 * Generate an SBOM for the target directory via Syft in the requested format
 * (`cyclonedx-json` or `spdx-json`). Returns the raw SBOM document, or
 * `undefined` when Syft cannot be resolved or executed (caller degrades
 * gracefully — the scan itself is not failed by a missing SBOM generator).
 */
async function runSyftSbom(
  graph: CapabilityGraph,
  config: BerryConfig,
  options: CliOptions,
  format: string
): Promise<string | undefined> {
  const syft = ADAPTER_REGISTRY.find((a) => a.id === 'syft');
  if (!syft) return undefined;
  const { resolved } = await resolveAdapterExec(syft, graph, config, options);
  if (!resolved) return undefined;
  const timeout = getTimeout(syft, config);
  const res = await execBinary(
    resolved.command,
    ['dir', graph.rootDir, '-o', format, '--file', '-'],
    graph.rootDir,
    timeout
  );
  if (res.timedOut || res.spawnError || !res.stdout.trim()) return undefined;
  return res.stdout.trim();
}

export * from './types.ts';
export { ADAPTER_CATALOG, deriveLicenseCategory, formatAdapterCatalogPretty } from './adapters/catalog.ts';
export { explainRule, formatRulesListPretty, NATIVE_RULES } from './rules.ts';
export { runDoctor, formatDoctorPretty } from './doctor.ts';
export { runProbe, type ProbeReport, type ProbeCheck } from './probe.ts';
export { initConfigFile, loadConfig } from './config.ts';
export {
  deriveRootCauseKey,
  formatAgentReport,
  formatPrettyReport,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  groupFindingsByRootCause,
} from './reporters.ts';
export {
  INVARIANT_COVERAGE,
  PLAN_CONTRACT_REL_PATH,
  buildPlanContractFromSpec,
  evaluateInvariantCoverage,
  formatPlanContractPretty,
  normalizeSpecFileLabel,
  runPlanGate,
  stripNegatedAndCodeClauses,
  verifyPlanContract,
} from './plan.ts';
export {
  auditSpecHygiene,
  formatRoastReportPretty,
  runRoastAudit,
} from './roast.ts';
export {
  DEV_CHECKLIST_REL_PATH,
  generateEvidenceChecklist,
} from './checklist.ts';
export { handleMcpRequest, resolveSafeWorkspacePath, startMcpStdioServer } from './mcpServer.ts';
export { initWorkflows, type AgentTarget, type WorkflowInitOptions, type WorkflowInitResult } from './workflowInit.ts';
export { generateAuditPack, runAiReview, type AuditPack } from './auditPack.ts';
export { generateFixPlan, type FixPlan, formatFixPlanText } from './fixplan.ts';
export { generateOverview, type OverviewReport, formatOverviewText, formatOverviewJson, formatOverviewAgent } from './overview';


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

  const globalTimeoutMs = config.timeouts?.globalScanMs ?? GLOBAL_SCAN_TIMEOUT_MS;
  const [externalRes, nativeRes] = await withGlobalTimeout(
    Promise.all([
      runExternalAdapters(graph, config, options),
      Promise.resolve(runNativeAnalyzers(graph, config, options.scope)),
    ]),
    globalTimeoutMs
  );

  const { findings: dedupedFindings, deduplicatedCount } = deduplicateFindings([
    ...externalRes.findings,
    ...nativeRes.findings,
  ]);
  const disabledRules = new Set(config.rules?.disable ?? []);
  const ruleFilteredFindings =
    disabledRules.size > 0
      ? dedupedFindings.filter((f) => !disabledRules.has(f.ruleId))
      : dedupedFindings;
  const baselineSet = loadBaselineSet(rootDir, options.baselinePath);
  const { active: rawActiveFindings, suppressedCount } = applySuppressions(
    graph,
    ruleFilteredFindings,
    baselineSet
  );
  // Lifecycle-stage awareness: downgrade non-production path blockers (tests, fixtures,
  // benchmarks, examples, reference IaC) to medium review warnings so they stay visible
  // without causing fake production NO-GO verdicts.
  const NON_PROD_PATH_RE =
    /(^|\/)(?:tests?|__tests__|fixtures?|examples?|bench|benchmarks|reference-[^/]+)\/|\.(?:test|spec)\.[a-z0-9]+$/i;
  const STAGE_DOWNGRADE_RULE_RE = /^(?:ruff:S10[567]|ruff:S60[248]|gitleaks:|trivy:)/;
  const findings = rawActiveFindings.map((f) => {
    if (
      (f.severity === 'critical' || f.severity === 'high') &&
      STAGE_DOWNGRADE_RULE_RE.test(f.ruleId) &&
      NON_PROD_PATH_RE.test(f.path.replace(/\\/g, '/'))
    ) {
      return {
        ...f,
        severity: 'medium' as const,
        description: `${f.description} [non-prod path: downgraded from ${f.severity} to medium review warning]`,
      };
    }
    return f;
  });
  if (options.writeBaselinePath !== undefined) {
    writeBaselineFile(rootDir, ruleFilteredFindings, options.writeBaselinePath || undefined);
  }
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

    filteredFindings = filteredFindings.filter((f) => {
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

  let sbomOutput: { format: string; output: string } | undefined;
  if (options.sbom) {
    const output = await runSyftSbom(graph, config, options, options.sbom);
    if (output) {
      sbomOutput = { format: options.sbom, output };
    }
  }

  const planConformance = verifyPlanContract(
    rootDir,
    filteredFindings,
    filteredUnverified,
    filteredStatuses,
    graph
  );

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
      overallScore: gate.overallScore,
      ...(suppressedCount > 0 ? { suppressedCount } : {}),
    },
    findings: filteredFindings,
    unverifiedChecks: filteredUnverified,
    runtimeReminders: filteredReminders,
    planContract: planConformance
      ? {
          path: planConformance.path,
          satisfied: planConformance.satisfied,
          violated: planConformance.violated,
          unverified: planConformance.unverified,
          invariants: planConformance.invariants,
        }
      : undefined,
    auditPackPath,
    aiReview,
    ...(sbomOutput ? { sbom: sbomOutput } : {}),
  };
}

function confinePathToWorkspace(
  rootReal: string,
  requested: string
): { absPath: string; relPath: string } {
  const candidate = path.isAbsolute(requested)
    ? path.resolve(requested)
    : path.resolve(rootReal, requested);

  let probe = candidate;
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }

  const realBase = fs.existsSync(probe) ? fs.realpathSync(probe) : probe;
  const tail = path.relative(probe, candidate);
  const realCandidate = tail ? path.resolve(realBase, tail) : realBase;

  if (realCandidate !== rootReal && !realCandidate.startsWith(rootReal + path.sep)) {
    throw new Error(`Access denied: path "${requested}" escapes workspace root.`);
  }

  const relPath = path.relative(rootReal, realCandidate).replace(/\\/g, '/');
  return { absPath: realCandidate, relPath };
}

export async function runCheckFiles(
  rootDirInput: string,
  files: string[],
  options: Partial<CliOptions> = {}
): Promise<ScanReport> {
  const startedAt = Date.now();
  const rootReal = fs.realpathSync(path.resolve(rootDirInput));
  const { config, error } = loadConfig(rootReal);
  if (error) {
    throw new Error(error);
  }

  const failOn = options.failOn ?? config.failOn ?? 'high';
  const strict = Boolean(options.strict || config.strict);
  const licensePolicy: LicensePolicy = options.ossOnly
    ? 'oss-only'
    : config.licensePolicy ?? 'local-byo';

  const requestedRel: string[] = [];
  for (const rawFile of files) {
    const trimmed = rawFile.trim();
    if (!trimmed) continue;
    const { absPath, relPath } = confinePathToWorkspace(rootReal, trimmed);
    if (!relPath || relPath === '.') continue;
    if (isPathIgnored(relPath, config.ignore ?? [])) continue;
    if (fs.existsSync(absPath) && fs.statSync(absPath).isFile()) {
      if (!requestedRel.includes(relPath)) {
        requestedRel.push(relPath);
      }
    }
  }

  const graph = await buildCapabilityGraph(rootReal, 'diff', config, requestedRel);
  const activeSurfaces = {} as Record<SurfaceName, string[]>;
  for (const [k, v] of Object.entries(graph.surfaces)) {
    activeSurfaces[k as SurfaceName] = v.active ? v.evidence : [];
  }

  if (requestedRel.length === 0) {
    return {
      tool: 'berry-check',
      version: BERRYCHECK_VERSION,
      timestamp: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      targetDir: rootReal,
      scope: 'diff',
      failOn,
      strict,
      licensePolicy,
      verdict: 'GO',
      exitCode: 0,
      capabilities: {
        isGitRepo: graph.isGitRepo,
        languages: graph.languages,
        frameworks: graph.frameworks,
        packageManagers: graph.packageManagers,
        ci: graph.ci ?? undefined,
        activeSurfaces,
        filesScanned: 0,
      },
      categories: [],
      adapters: [],
      summary: {
        totalFindings: 0,
        bySeverity: { critical: 0, high: 0, medium: 0, low: 0, warning: 0 },
        blockingCount: 0,
        warningCount: 0,
        unverifiedCount: 0,
        runtimeRemindersCount: 0,
        deduplicatedCount: 0,
      },
      findings: [],
      unverifiedChecks: [],
      runtimeReminders: [],
    };
  }

  const nativeRes = runNativeAnalyzers(graph, config, 'diff');
  const requestedSet = new Set(requestedRel);

  // Retain findings directly on edited files OR cross-file findings whose taint/evidence touches an edited file
  const scopedRawFindings = nativeRes.findings.filter(
    (f) =>
      requestedSet.has(f.path) ||
      Boolean(f.evidenceChain?.some((step) => requestedRel.some((rel) => step.includes(rel))))
  );

  const { findings: dedupedFindings, deduplicatedCount } = deduplicateFindings(scopedRawFindings);
  const disabledRules = new Set(config.rules?.disable ?? []);
  const ruleFilteredFindings =
    disabledRules.size > 0
      ? dedupedFindings.filter((f) => !disabledRules.has(f.ruleId))
      : dedupedFindings;
  const baselineSet = loadBaselineSet(rootReal, options.baselinePath);
  const { active: findings, suppressedCount } = applySuppressions(
    graph,
    ruleFilteredFindings,
    baselineSet
  );

  const gate = evaluateGate(findings, [], failOn, strict, graph, [], {
    nativeAssessedCategories: nativeRes.assessedCategories,
  });

  const planConformance = verifyPlanContract(rootReal, findings, [], [], graph);

  return {
    tool: 'berry-check',
    version: BERRYCHECK_VERSION,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    targetDir: rootReal,
    scope: 'diff',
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
      filesScanned: requestedRel.length,
    },
    categories: gate.categories,
    adapters: [],
    summary: {
      totalFindings: findings.length,
      bySeverity: gate.bySeverity,
      blockingCount: gate.blockingCount,
      warningCount: gate.warningCount,
      unverifiedCount: 0,
      runtimeRemindersCount: nativeRes.runtimeReminders.length,
      deduplicatedCount,
      overallScore: gate.overallScore,
      ...(suppressedCount > 0 ? { suppressedCount } : {}),
    },
    findings,
    unverifiedChecks: [],
    runtimeReminders: nativeRes.runtimeReminders,
    planContract: planConformance
      ? {
          path: planConformance.path,
          satisfied: planConformance.satisfied,
          violated: planConformance.violated,
          unverified: planConformance.unverified,
          invariants: planConformance.invariants,
        }
      : undefined,
  };
}
