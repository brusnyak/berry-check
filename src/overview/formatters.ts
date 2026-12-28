/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Output formatters for the `berry-check overview` command: human text, JSON,
 * and agent-readable text.
 */

import type {
  BusinessRisk,
  OverviewAgentReport,
  OverviewAgentRisk,
  OverviewAgentSurface,
  OverviewReport,
} from './types.ts';

const sep = '──────────────────────────────────────────────────────────────';

/** Map a native business ruleId to the overview surface label it belongs to. */
function surfaceForRisk(ruleId: string): string | undefined {
  if (ruleId.startsWith('berry:billing')) return 'billing';
  if (ruleId.startsWith('berry:ai')) return 'ai';
  if (ruleId.startsWith('berry:mcp')) return 'mcp';
  if (ruleId.startsWith('berry:auth')) return 'auth';
  return undefined;
}

function toAgentRisk(f: BusinessRisk): OverviewAgentRisk {
  return {
    ruleId: f.ruleId,
    title: f.title,
    severity: f.severity,
    path: f.path,
    line: f.line,
    where: `${f.path}:${f.line}`,
  };
}

export function formatOverviewText(report: OverviewReport): string {
  const lines: string[] = [];

  lines.push(`berry-check overview — ${report.targetDir}`);
  lines.push(`Generated: ${report.timestamp} | Tool: berry-check ${report.version}`);
  lines.push('');
  lines.push(`Overall: ${report.overall.oneLiner}`);
  lines.push('');

  lines.push('📋 Business');
  lines.push(sep);
  lines.push(`  ${report.business.summary}`);
  if (report.business.monetization.length) {
    lines.push('  Monetization: ' + report.business.monetization.join('; '));
  }
  lines.push(`  Revenue exposure: ${report.business.revenueExposure}`);
  lines.push('');
  lines.push('  Surfaces:');
  for (const s of report.business.surfaces) {
    const mark = s.active ? '●' : '○';
    lines.push(`    ${mark} ${s.name.padEnd(30)} [${s.riskLevel}] ${s.riskReason}`);
  }
  if (report.business.risks.length) {
    lines.push('');
    lines.push('  Top risks:');
    for (const r of report.business.risks.slice(0, 6)) {
      lines.push(`    - [${r.severity}] ${r.ruleId}: ${r.title} (${r.path}:${r.line})`);
    }
  }
  lines.push('');

  lines.push('🛠️  Development');
  lines.push(sep);
  lines.push(`  ${report.development.summary}`);
  lines.push(`  Languages: ${report.development.languages.join(', ') || 'none detected'}`);
  lines.push(`  Package managers: ${report.development.packageManagers.join(', ') || 'none'}`);
  lines.push(`  Frameworks: ${report.development.frameworks.join(', ') || 'none'}`);
  lines.push(`  Tests: ${report.development.testInfrastructure.hasTests ? 'yes' : 'no'} (${report.development.testInfrastructure.runners.join(', ') || 'none'})`);
  lines.push(`  CI: ${report.development.ci.hasCI ? 'yes (' + report.development.ci.workflowFiles.join(', ') + ')' : 'no'}`);
  lines.push(`  Code quality: tsconfig=${report.development.codeQuality.tsconfig ? 'yes' : 'no'}, lint=${report.development.codeQuality.lintConfig ? 'yes' : 'no'}, build=${report.development.codeQuality.buildScript ? 'yes' : 'no'}, dist built=${report.development.codeQuality.distBuilt ? 'yes' : 'no'}`);
  lines.push(`  Git: branch=${report.development.git.branch ?? 'unknown'}, last commit=${report.development.git.lastCommit ?? 'none'}, uncommitted=${report.development.git.uncommittedChanges ? 'yes' : 'no'}`);
  lines.push(`  Dependencies: ${report.development.dependencies.count} total`);
  if (report.development.dependencies.notable.length) {
    lines.push(`  Notable: ${report.development.dependencies.notable.join('; ')}`);
  }
  lines.push('');

  lines.push('📣 Marketing / Positioning');
  lines.push(sep);
  lines.push(`  ${report.marketing.summary}`);
  lines.push(`  Discovery: ${report.marketing.discovery.join('; ')}`);
  lines.push(`  Public entrypoint: ${report.marketing.publicEntrypoint ? 'yes' : 'no'}`);
  lines.push(`  CLI package: ${report.marketing.cliPackage ? 'yes' : 'no'}`);
  lines.push(`  Dockerized: ${report.marketing.dockerized ? 'yes' : 'no'}`);
  lines.push(`  README: ${report.marketing.readme ? 'yes' : 'no'}`);
  lines.push(`  License: ${report.marketing.license}`);
  lines.push(`  Metadata: repository=${report.marketing.metadataCompleteness.repository ? 'yes' : 'no'}, homepage=${report.marketing.metadataCompleteness.homepage ? 'yes' : 'no'}, bugs=${report.marketing.metadataCompleteness.bugs ? 'yes' : 'no'}, license=${report.marketing.metadataCompleteness.license ? 'yes' : 'no'}`);
  lines.push(`  Docs: changelog=${report.marketing.docsPresence.changelog ? 'yes' : 'no'}, contributing=${report.marketing.docsPresence.contributing ? 'yes' : 'no'}, security=${report.marketing.docsPresence.security ? 'yes' : 'no'}`);
  lines.push(`  Web: robots.txt=${report.marketing.webSignals.robotsTxt ? 'yes' : 'no'}, sitemap=${report.marketing.webSignals.sitemap ? 'yes' : 'no'}`);
  lines.push(`  Analytics: ${report.marketing.analyticsPresence ? 'present' : 'not assessed (static only)'}`);
  lines.push('');

  lines.push('💡 Recommendations');
  lines.push(sep);
  if (report.overall.recommendations.length) {
    for (const r of report.overall.recommendations) {
      lines.push(`  - ${r}`);
    }
  } else {
    lines.push('  No major concerns. Ship it.');
  }
  lines.push('');
  lines.push(`Strengths: ${report.overall.strengths.join('; ') || 'none'}`);
  lines.push(`Concerns: ${report.overall.concerns.join('; ') || 'none'}`);
  lines.push('');

  return lines.join('\n');
}

export function formatOverviewJson(report: OverviewReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatOverviewAgent(report: OverviewReport): string {
  const { business, development, marketing, overall } = report;
  const risks = business.risks.map(toAgentRisk);
  const surfaces: OverviewAgentSurface[] = business.surfaces.map((s) => ({
    name: s.name,
    active: s.active,
    riskLevel: s.riskLevel,
    risks: risks.filter((r) => surfaceForRisk(r.ruleId) === s.name),
  }));

  const payload: OverviewAgentReport = {
    schema: 'berrycheck/overview/1',
    tool: report.tool,
    version: report.version,
    timestamp: report.timestamp,
    targetDir: report.targetDir,
    business: {
      summary: business.summary,
      revenueExposure: business.revenueExposure,
      surfaces,
      risks,
    },
    development: {
      summary: development.summary,
      languages: development.languages,
      frameworks: development.frameworks,
      packageManagers: development.packageManagers,
      testInfrastructure: development.testInfrastructure,
      ci: {
        workflowFiles: development.ci.workflowFiles,
        hasCI: development.ci.hasCI,
      },
      codeQuality: development.codeQuality,
      git: development.git,
      dependencies: development.dependencies,
    },
    marketing: {
      summary: marketing.summary,
      positioning: marketing.positioning,
      publicEntrypoint: marketing.publicEntrypoint,
      cliPackage: marketing.cliPackage,
      dockerized: marketing.dockerized,
      readme: marketing.readme,
      license: marketing.license,
      targetAudience: marketing.targetAudience,
      discovery: marketing.discovery,
      metadataCompleteness: marketing.metadataCompleteness,
      docsPresence: marketing.docsPresence,
      webSignals: marketing.webSignals,
      analyticsPresence: marketing.analyticsPresence,
    },
    overall: {
      oneLiner: overall.oneLiner,
      strengths: overall.strengths,
      concerns: overall.concerns,
      recommendations: overall.recommendations,
    },
    unverifiedChecks: [
      {
        id: 'overview:gate-not-run',
        check: 'gate',
        reason: 'external adapters and gate verdict require scan',
        howToVerify:
          'Run `npx berry-check scan <target-dir> --format agent` for external-adapter results and the gate verdict.',
        source: 'berry-check',
      },
    ],
    gate: 'not-run',
  };
  return JSON.stringify(payload, null, 2);
}
