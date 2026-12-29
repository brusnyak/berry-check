/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * `berry-check overview` report generator: capability graph + native analyzers
 * only. Fast path — no external binaries, no network, no heavy adapters.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildCapabilityGraph, isPathIgnored } from '../context.ts';
import { loadConfig } from '../config.ts';
import { berryDisplayCommand } from '../command.ts';
import { analyzeBillingSurface } from '../analyzers/billing.ts';
import { analyzeAiLlmSurface } from '../analyzers/aiLlm.ts';
import { analyzeMcpSurface } from '../analyzers/mcp.ts';
import { analyzeAuthSurface } from '../analyzers/auth.ts';
import type { CliOptions, Finding } from '../types.ts';
import type {
  BusinessOverview,
  BusinessRisk,
  DevelopmentOverview,
  MarketingOverview,
  OverallAssessment,
  OverviewReport,
  SurfaceOverview,
} from './types.ts';
import {
  detectTestRunners,
  fileExists,
  dirExists,
  countManifestDeps,
  notableDeps,
  readJsonFile,
  safeExec,
  surfaceRiskLevel,
} from './helpers.ts';

// Resolve the tool version from the package.json next to this module, never
// from process.cwd(), so `berry-check overview <target>` always reports its
// own version even when run from a fixture directory whose package.json
// declares a different version. Works both on the source layout
// (src/overview/ is two levels above the repo root) and on the bundled
// dist/ layout (dist/ is one level above the repo root).
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));

export const BERRYCHECK_VERSION = (() => {
  const candidates = [
    path.join(MODULE_DIR, 'package.json'),
    path.join(MODULE_DIR, '..', 'package.json'),
    path.join(MODULE_DIR, '..', '..', 'package.json'),
  ];
  for (const pkgPath of candidates) {
    try {
      if (fs.existsSync(pkgPath)) {
        const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
        if (parsed.version) return parsed.version;
      }
    } catch {
      // continue
    }
  }
  return '0.0.0-dev';
})();

export async function generateOverview(options: CliOptions): Promise<OverviewReport> {
  const targetDir = path.resolve(options.targetDir ?? process.cwd());
  const version = BERRYCHECK_VERSION;
  const timestamp = new Date().toISOString();

  // --- Capability graph (fast, cached reads, no external binaries) ---
  // Honour the target directory's .berrycheck.json (ignores etc.) instead of
  // DEFAULT_CONFIG, which bypassed ignore[] and flagged ignored paths.
  const config = loadConfig(targetDir).config;
  const ignorePatterns = config.ignore ?? [];
  const graph = await buildCapabilityGraph(targetDir, 'full', config);

  // --- Native analyzers for business risks (fast, no external binaries) ---
  const nativeFindings: Finding[] = [];
  try {
    nativeFindings.push(...analyzeBillingSurface(graph));
  } catch {
    // ignore per-analyzer failure
  }
  try {
    nativeFindings.push(...analyzeAiLlmSurface(graph));
  } catch {
    // ignore
  }
  try {
    nativeFindings.push(...analyzeMcpSurface(graph));
  } catch {
    // ignore
  }
  try {
    const authRes = analyzeAuthSurface(graph);
    nativeFindings.push(...authRes.findings);
  } catch {
    // ignore
  }

  // Exclude native findings whose paths are ignored by the target config
  // (.berrycheck.json ignore[]), so overview honours the same ignore[] as scan.
  const findings = nativeFindings.filter(
    (f) => !isPathIgnored(f.path, ignorePatterns),
  );

  // --- Business overview ---
  const surfaceDefs: Array<{
    name: string;
    active: boolean;
    evidence: string[];
    label: string;
  }> = [
    {
      name: 'Billing & Revenue Integrity',
      active: graph.surfaces.billing.active,
      evidence: graph.surfaces.billing.evidence,
      label: 'billing',
    },
    {
      name: 'AI Cost & Agent Safety',
      active: graph.surfaces.aiLlm.active,
      evidence: graph.surfaces.aiLlm.evidence,
      label: 'ai',
    },
    {
      name: 'MCP & Tool Boundaries',
      active: graph.surfaces.mcp.active,
      evidence: graph.surfaces.mcp.evidence,
      label: 'mcp',
    },
    {
      name: 'Auth & Access Control',
      active: graph.surfaces.authDb.active,
      evidence: graph.surfaces.authDb.evidence,
      label: 'auth',
    },
    {
      name: 'Public Web',
      active: graph.surfaces.publicWeb.active,
      evidence: graph.surfaces.publicWeb.evidence,
      label: 'web',
    },
  ];

  const surfaces: SurfaceOverview[] = surfaceDefs.map((s) => {
    const risk = surfaceRiskLevel(s.name, s.active, findings);
    return {
      name: s.label,
      active: s.active,
      evidence: s.evidence,
      riskLevel: risk.level,
      riskReason: risk.reason,
    };
  });

  const monetization: string[] = [];
  if (graph.surfaces.billing.active) monetization.push('Payments / billing detected (Stripe or similar)');
  if (graph.surfaces.aiLlm.active) monetization.push('AI / LLM usage detected (potential API-cost exposure)');
  if (graph.surfaces.cliPackage.active) monetization.push('CLI package (distributable tool)');

  const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, warning: 4 };
  const businessRisks: BusinessRisk[] = [...findings]
    .sort((a, b) => (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9))
    .slice(0, 10)
    .map((f) => ({
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      path: f.path,
      line: f.line,
      remediation: f.remediation,
    }));

  const hasPayments = graph.surfaces.billing.active;
  const hasAi = graph.surfaces.aiLlm.active;
  const revenueExposure: 'low' | 'medium' | 'high' = hasPayments || hasAi
    ? businessRisks.some((r) => r.severity === 'critical')
      ? 'high'
      : 'medium'
    : 'low';

  const activeSurfaces = surfaces.filter((s) => s.active).map((s) => s.name);
  const businessSummary = activeSurfaces.length === 0
    ? 'No business-critical surfaces detected.'
    : `Active business surfaces: ${activeSurfaces.join(', ')}.`;

  const business: BusinessOverview = {
    summary: businessSummary,
    surfaces,
    monetization,
    risks: businessRisks,
    revenueExposure,
  };

  // --- Development overview ---
  const pkg = readJsonFile(path.join(targetDir, 'package.json'));
  const testSig = detectTestRunners(pkg, graph.allFiles);
  const ciSteps: string[] = [];
  if (graph.ci?.workflowFiles?.length) {
    for (const wf of graph.ci.workflowFiles) {
      // Workflow files are YAML, not JSON — read them as text and collect
      // step names from lines matching `- run:` / `- uses:` directly,
      // with no YAML dependency.
      const raw = fs.readFileSync(path.join(targetDir, wf), 'utf8');
      // Real CI workflows write steps either inline (`- run: npm ci`) or as a
      // `- name:` followed by indented `run:` / `uses:` on continuation lines.
      // Handle both with no YAML dependency.
      let currentStepName: string | undefined;
      for (const line of raw.split(/\r?\n/)) {
        // Inline step: `- run: npm ci` / `- uses: actions/checkout@v4`
        const inline = line.match(/^\s*-\s+(run|uses):\s*(.*)$/);
        if (inline) {
          currentStepName = undefined;
          const rest = inline[2].trim();
          ciSteps.push(rest ? rest : inline[1]);
          continue;
        }
        // Named step: `- name: Install deps`
        const named = line.match(/^\s*-\s+name:\s*(.*)$/);
        if (named) {
          currentStepName = named[1].trim() || undefined;
          continue;
        }
        // Continuation: indented `run:` / `uses:` under the most recent step
        const cont = line.match(/^\s+(run|uses):\s*(.*)$/);
        if (cont && currentStepName !== undefined) {
          const rest = cont[2].trim();
          ciSteps.push(rest ? rest : cont[1]);
          continue;
        }
      }
    }
  }

  const allDeps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
  const notable = notableDeps(pkg);

  const gitLastCommit = safeExec("git log -1 --format='%h %s'", targetDir);
  const gitBranch = safeExec('git branch --show-current', targetDir);
  const gitStatus = safeExec('git status --porcelain', targetDir);

  const development: DevelopmentOverview = {
    summary: `${graph.languages.join(', ') || 'no detected language'} project${graph.packageManagers.length ? ` using ${graph.packageManagers.join(', ')}` : ''}.`,
    languages: graph.languages,
    frameworks: graph.frameworks,
    packageManagers: graph.packageManagers,
    testInfrastructure: {
      hasTests: testSig.hasTests,
      runners: testSig.runners,
      testFiles: testSig.testFiles,
    },
    ci: {
      workflowFiles: graph.ci?.workflowFiles ?? [],
      hasCI: Boolean(graph.ci?.workflowFiles?.length),
      steps: ciSteps,
    },
    codeQuality: {
      tsconfig: fileExists('tsconfig.json', targetDir),
      lintConfig:
        Boolean(pkg?.scripts?.lint) ||
        fileExists('.eslintrc.js', targetDir) ||
        fileExists('.eslintrc.json', targetDir) ||
        fileExists('.eslintrc.cjs', targetDir) ||
        fileExists('eslint.config.js', targetDir) ||
        fileExists('eslint.config.mjs', targetDir) ||
        fileExists('biome.json', targetDir) ||
        fileExists('ruff.toml', targetDir) ||
        fileExists('.ruff.toml', targetDir) ||
        Boolean(pkg?.eslintConfig),
      buildScript: Boolean(pkg?.scripts?.build),
      distBuilt: dirExists('dist', targetDir),
    },
    git: {
      lastCommit: gitLastCommit,
      uncommittedChanges: Boolean(gitStatus && gitStatus.trim().length > 0),
      branch: gitBranch,
    },
    dependencies: {
      count: countManifestDeps(Object.keys(allDeps).length, {
        cargoToml: [
          graph.manifests.cargoToml ?? '',
          ...graph.allFiles
            .filter((f) => /(^|\/)Cargo\.toml$/i.test(f) && f !== 'Cargo.toml')
            .map((f) => { try { return fs.readFileSync(path.join(targetDir, f), 'utf8'); } catch { return ''; } }),
        ].join('\n') || undefined,
        pyprojectToml: graph.manifests.pyprojectToml,
        goMod: graph.manifests.goMod,
      }),
      notable,
    },
  };

  // --- Marketing / positioning overview ---
  // An empty `public/` dir alone is not a web entrypoint: require an HTML
  // entrypoint or a framework/vite/next config signal.
  const hasWebEntrypoint =
    fileExists('index.html', targetDir) ||
    fileExists('public/index.html', targetDir) ||
    graph.allFiles.some((f) => /(^|\/)public\/[^/]+\.html$/i.test(f)) ||
    graph.allFiles.some((f) => /(^|\/)server\.(mjs|cjs|js|ts)$/i.test(f) && /(^|\/)public\//i.test(f)) ||
    fileExists('app/layout.tsx', targetDir) ||
    fileExists('src/App.tsx', targetDir) ||
    fileExists('pages/_app.tsx', targetDir) ||
    fileExists('vite.config.js', targetDir) ||
    fileExists('vite.config.ts', targetDir) ||
    fileExists('next.config.js', targetDir) ||
    fileExists('next.config.mjs', targetDir) ||
    fileExists('next.config.ts', targetDir);
  const isCli = Boolean(pkg?.bin);
  const isDockerized =
    fileExists('Dockerfile', targetDir) ||
    fileExists('docker-compose.yml', targetDir) ||
    fileExists('compose.yaml', targetDir);
  const hasReadme =
    fileExists('README.md', targetDir) ||
    fileExists('README', targetDir) ||
    fileExists('README.txt', targetDir);
  const license = pkg?.license ?? 'none';

  const positioning: MarketingOverview['positioning'] = (() => {
    if (isCli) return 'developer-tool';
    if (hasWebEntrypoint) return 'end-user-app';
    if (isDockerized && !isCli && !hasWebEntrypoint) return 'infrastructure';
    if (!isCli && !hasWebEntrypoint && graph.allFiles.some((f) => f.endsWith('.ts') || f.endsWith('.js')))
      return 'library';
    return 'unknown';
  })();

  const targetAudience: string = (() => {
    if (isCli) return 'Developers / DevOps (command-line tool)';
    if (hasWebEntrypoint) return 'End users (web application)';
    if (isDockerized) return 'Infrastructure / platform teams';
    return 'Developers (library / SDK)';
  })();

  const discovery: string[] = [];
  if (hasReadme) discovery.push('README.md present (discoverable on GitHub / npm)');
  if (isCli) discovery.push('Published as installable CLI (npm `bin`)');
  if (isDockerized) discovery.push('Docker container (deployable via container registry)');
  if (hasWebEntrypoint) discovery.push('Web entrypoint (accessible via browser)');
  if (!discovery.length) discovery.push('No clear public discovery channel detected');

  const marketingSummary = (() => {
    const parts: string[] = [];
    parts.push(`Positioned as ${positioning}.`);
    parts.push(`Target audience: ${targetAudience}.`);
    if (license && license !== 'none') parts.push(`License: ${license}.`);
    return parts.join(' ');
  })();

  const marketing: MarketingOverview = {
    summary: marketingSummary,
    positioning,
    publicEntrypoint: hasWebEntrypoint,
    cliPackage: isCli,
    dockerized: isDockerized,
    readme: hasReadme,
    license,
    targetAudience,
    discovery,
    metadataCompleteness: {
      repository: Boolean(pkg?.repository?.url || pkg?.repository),
      homepage: Boolean(pkg?.homepage),
      bugs: Boolean(pkg?.bugs?.url || pkg?.bugs),
      license: Boolean(pkg?.license),
    },
    docsPresence: {
      changelog: fileExists('CHANGELOG.md', targetDir) || fileExists('CHANGELOG', targetDir),
      contributing: fileExists('CONTRIBUTING.md', targetDir) || fileExists('CONTRIBUTING', targetDir),
      security: fileExists('SECURITY.md', targetDir) || fileExists('SECURITY', targetDir),
    },
    webSignals: {
      robotsTxt: fileExists('robots.txt', targetDir),
      sitemap: fileExists('sitemap.xml', targetDir) || fileExists('sitemap_index.xml', targetDir),
      htmlEntrypoint: hasWebEntrypoint,
    },
    analyticsPresence: { present: false, verified: false }, // heuristic/not-verified: static overview cannot detect analytics; only the probe ring can verify
  };

  // --- Overall assessment ---
  const strengths: string[] = [];
  const concerns: string[] = [];
  const recommendations: string[] = [];

  if (hasReadme) strengths.push('README present — project is documented and discoverable.');
  else concerns.push('No README — hard for new users/contributors to understand the project.');

  if (graph.surfaces.billing.active) {
    strengths.push('Billing surface detected — clear monetization path.');
    const billingRisks = findings.filter(
      (f) => f.category === 'Billing & Revenue Integrity' && f.severity === 'critical'
    );
    if (billingRisks.length) {
      concerns.push('Critical billing finding(s) — revenue integrity at risk.');
      recommendations.push(
        'Fix critical billing issues before shipping (unsigned webhooks, missing idempotency, client-trusted pricing).'
      );
    }
  }

  if (graph.surfaces.aiLlm.active) {
    strengths.push('AI / LLM surface detected — modern AI-integrated product.');
    const aiRisks = findings.filter(
      (f) => f.category === 'AI Cost & Agent Safety' && f.severity === 'critical'
    );
    if (aiRisks.length) {
      concerns.push('Critical AI finding(s) — potential Denial of Wallet or unsafe output.');
      recommendations.push('Add token caps and rate limits to LLM routes before production.');
    }
  }

  if (graph.surfaces.authDb.active) {
    const authRisks = findings.filter(
      (f) => f.category === 'Auth & Access Control' && f.severity === 'critical'
    );
    if (authRisks.length) {
      concerns.push('Critical auth finding(s) — hardcoded secrets or CORS misconfig.');
      recommendations.push('Move secrets to environment variables and fix CORS before production.');
    }
  }

  if (!testSig.hasTests) {
    concerns.push('No test infrastructure detected — regressions will ship silently.');
    recommendations.push('Add test coverage (vitest/jest/pytest/go test) before shipping.');
  } else {
    strengths.push('Test infrastructure present.');
  }

  if (!development.ci.hasCI) {
    concerns.push('No CI configuration detected — no automated gating on push.');
    recommendations.push(`Add CI (GitHub Actions / similar) that runs \`${berryDisplayCommand()} . --strict\`.`);
  } else {
    strengths.push('CI configured — automated gating on push.');
  }

  if (!marketing.cliPackage && !marketing.publicEntrypoint) {
    recommendations.push('Clarify how users access this project (CLI, web, or library).');
  }

  // Evidence-based content recommendations (S3 content tier).
  // Private/unpublished projects have no adopters to convince — skip the boilerplate.
  if (!pkg?.private) {
    if (!marketing.docsPresence.changelog) {
      recommendations.push('Add CHANGELOG.md — release history is a trust signal for adopters.');
    }
    if (!marketing.docsPresence.contributing) {
      recommendations.push('Add CONTRIBUTING.md — helps external contributors engage.');
    }
    if (!marketing.docsPresence.security) {
      recommendations.push('Add SECURITY.md — documents vulnerability reporting policy.');
    }
  }
  // Private/unpublished packages are not marketed; metadata nits are noise there.
  if (pkg && !pkg.private) {
    if (!marketing.metadataCompleteness.repository) {
      recommendations.push('Add repository URL to package.json — improves discoverability and trust.');
    }
    if (!marketing.metadataCompleteness.homepage) {
      recommendations.push('Add homepage URL to package.json — project landing page for users.');
    }
  }

  const mainSurface = surfaces.find((s) => s.active)?.name;
  const oneLiner: string = `A ${positioning} built with ${
    graph.languages.length ? graph.languages.join(', ') : 'unknown language'
  }${mainSurface ? `, with ${mainSurface} surface active` : ''}.`;

  const overall: OverallAssessment = {
    oneLiner,
    strengths,
    concerns,
    recommendations,
  };

  return {
    tool: 'berry-check',
    version,
    timestamp,
    targetDir,
    business,
    development,
    marketing,
    overall,
  };
}
