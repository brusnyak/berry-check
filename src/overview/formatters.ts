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

import { ansiWrap, colorEnabled, compactLine, severityColor } from './ui.ts';
import { berryDisplayCommand } from '../command.ts';

const sep = '──────────────────────────────────────────────────────────────';
export { compactLine };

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

export function formatOverviewText(report: OverviewReport, opts: { compact?: boolean } = {}): string {
  if (opts.compact || process.env.BERRYCHECK_COMPACT === '1') return compactLine(report);
  const color = colorEnabled();
  const lines: string[] = [];
  const name = report.targetDir.split('/').filter(Boolean).pop() ?? report.targetDir;
  const detected: string[] = [
    ...report.development.frameworks,
    ...report.development.languages,
    report.development.testInfrastructure.hasTests ? `tests: ${report.development.testInfrastructure.runners.join(', ') || 'present'}` : null,
    report.development.ci.hasCI ? 'CI configured' : null,
  ].filter(Boolean) as string[];
  lines.push(`  ${ansiWrap('berry-check overview', '1', color)} — ${name}  ${ansiWrap(`v${report.version}`, '90', color)}`);
  lines.push(`  Generated: ${report.timestamp}`);
  if (detected.length) lines.push(`  Detected: ${detected.join(' · ')}`);
  lines.push(`  ${report.overall.oneLiner}`);
  lines.push('');

  const activeSurfaces = report.business.surfaces.filter((s) => s.active);
  if (activeSurfaces.length) {
    lines.push('Business');
    lines.push(sep);
    for (const s of activeSurfaces) {
      lines.push(`  ● ${s.name.padEnd(12)} [${s.riskLevel}] ${s.riskReason}`);
    }
    if (report.business.monetization.length) lines.push(`  Monetization: ${report.business.monetization.join('; ')}`);
    lines.push(`  Revenue exposure: ${report.business.revenueExposure}`);
    lines.push('');
  }

  if (report.business.risks.length) {
    lines.push(`Findings (${report.business.risks.length})`);
    lines.push(sep);
    for (const r of report.business.risks.slice(0, 10)) {
      lines.push(`  ${severityColor(r.severity, r.severity.toUpperCase().padEnd(8), color)} ${r.title}`);
      lines.push(`      ${r.path}:${r.line}`);
      if (r.remediation) lines.push(`      Fix: ${r.remediation}`);
      lines.push(`      ${r.ruleId} · berry-check explain ${r.ruleId}`);
    }
    lines.push('');
  }

  lines.push('Development');
  lines.push(sep);
  lines.push(`  ${report.development.summary}`);
  lines.push(`  Languages: ${report.development.languages.join(', ') || 'none detected'}`);
  lines.push(`  Package managers: ${report.development.packageManagers.join(', ') || 'none'}`);
  lines.push(`  Frameworks: ${report.development.frameworks.join(', ') || 'none'}`);
  lines.push(`  Tests: ${report.development.testInfrastructure.hasTests ? 'yes' : 'no'} (${report.development.testInfrastructure.runners.join(', ') || 'none'})`);
  lines.push(`  CI: ${report.development.ci.hasCI ? 'yes (' + report.development.ci.workflowFiles.join(', ') + ')' : 'no'}`);
  lines.push(`  Code quality: tsconfig=${report.development.codeQuality.tsconfig ? 'yes' : 'no'}, lint=${report.development.codeQuality.lintConfig ? 'yes' : 'no'}, build=${report.development.codeQuality.buildScript ? 'yes' : 'no'}, dist built=${report.development.codeQuality.distBuilt ? 'yes' : 'no'}`);
  lines.push(`  Dependencies: ${report.development.dependencies.count} total`);
  if (report.development.dependencies.notable.length) lines.push(`  Notable: ${report.development.dependencies.notable.join('; ')}`);
  lines.push('');

  // Marketing: only actionable facts, omit the empty-noise matrix.
  const gaps: string[] = [];
  if (!report.marketing.readme) gaps.push('README missing');
  if (report.marketing.license === 'none') gaps.push('license missing');
  if (!report.marketing.docsPresence.changelog) gaps.push('CHANGELOG.md missing');
  if (!report.marketing.docsPresence.security) gaps.push('SECURITY.md missing');
  lines.push('Marketing / Positioning');
  lines.push(sep);
  lines.push(`  ${report.marketing.summary}`);
  if (report.marketing.publicEntrypoint) lines.push('  Public entrypoint: yes');
  if (report.marketing.cliPackage) lines.push('  CLI package: yes');
  if (report.marketing.dockerized) lines.push('  Dockerized: yes');
  lines.push(`  Discovery: ${report.marketing.discovery.join('; ')}`);
  if (gaps.length) lines.push(`  Gaps: ${gaps.join(' · ')}`);
  lines.push('');

  if (report.overall.recommendations.length) {
    lines.push('Next steps');
    lines.push(sep);
    for (const r of report.overall.recommendations.slice(0, 6)) lines.push(`  - ${r}`);
    lines.push('');
  }
  if (report.overall.strengths.length) lines.push(`Strengths: ${report.overall.strengths.join('; ')}`);
  if (report.overall.concerns.length) lines.push(`Concerns: ${report.overall.concerns.join('; ')}`);
  lines.push('');
  lines.push(`  Tip: ${ansiWrap(`${berryDisplayCommand()} .`, '36', color)} runs the full scan/gate (findings + verdict); overview is the fast native summary.`);
  lines.push(`  Static analysis — not a security certification.`);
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
          `Run \`${berryDisplayCommand()} scan <target-dir> --format agent\` for external-adapter results and the gate verdict.`,
        source: 'berry-check',
      },
    ],
    gate: 'not-run',
  };
  return JSON.stringify(payload, null, 2);
}
