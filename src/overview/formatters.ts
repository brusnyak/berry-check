/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Output formatters for the `berry-check overview` command: human text, JSON,
 * and agent-readable text.
 */

import type { OverviewReport } from './types.ts';

const sep = '──────────────────────────────────────────────────────────────';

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
  const lines: string[] = [];
  lines.push(`Overview: ${report.targetDir}`);
  lines.push(`Overall: ${report.overall.oneLiner}`);
  lines.push(`Positioning: ${report.marketing.positioning}`);
  lines.push(`Revenue exposure: ${report.business.revenueExposure}`);
  lines.push(`Active surfaces: ${report.business.surfaces.filter((s) => s.active).map((s) => s.name).join(', ') || 'none'}`);
  lines.push(`Languages: ${report.development.languages.join(', ') || 'none'}`);
  lines.push(`Tests: ${report.development.testInfrastructure.hasTests ? 'yes' : 'no'}`);
  lines.push(`CI: ${report.development.ci.hasCI ? 'yes' : 'no'}`);
  lines.push(`CLI package: ${report.marketing.cliPackage ? 'yes' : 'no'}`);
  lines.push(`README: ${report.marketing.readme ? 'yes' : 'no'}`);
  lines.push('');
  lines.push('Top concerns:');
  for (const c of report.overall.concerns) lines.push(`  - ${c}`);
  lines.push('');
  lines.push('Top recommendations:');
  for (const r of report.overall.recommendations.slice(0, 8)) lines.push(`  - ${r}`);
  return lines.join('\n');
}
