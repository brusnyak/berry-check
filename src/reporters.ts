/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { safeReadText } from './context.ts';
import type { CategoryScore, ScanReport } from './types.ts';

function useColor(): boolean {
  if (process.env.NO_COLOR) return false;
  return Boolean(process.stdout.isTTY);
}

function ansi(text: string, code: string): string {
  if (!useColor()) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function renderProgressBar(cat: CategoryScore): string {
  const width = 16;
  if (cat.score === null) {
    return ansi('·'.repeat(width), '90');
  }
  const filled = Math.round((cat.score / 100) * width);
  const empty = width - filled;
  const colorCode = cat.score >= 85 ? '32' : cat.score >= 55 ? '33' : '31';
  return ansi('█'.repeat(filled), colorCode) + ansi('░'.repeat(empty), '90');
}

function readSourceLine(rootDir: string, relPath: string, lineNum: number): string | null {
  if (!relPath || relPath === '.') return null;
  const content = safeReadText(path.join(rootDir, relPath));
  if (!content) return null;
  const lines = content.split(/\r?\n/);
  const target = lines[Math.max(0, lineNum - 1)];
  return target ? target.trim().slice(0, 120) : null;
}

export function formatPrettyReport(report: ScanReport): string {
  const lines: string[] = [];

  const badgeText =
    report.verdict === 'GO'
      ? ansi('  GO  ', '42;30;1')
      : report.verdict === 'CONDITIONAL GO'
        ? ansi('  CONDITIONAL GO  ', '43;30;1')
        : ansi('  NO-GO  ', '41;37;1');

  const scoreSummary = `${ansi(`${report.overallScore}/100`, '1')} across ${report.assessedCategoriesCount}/${report.totalCategoriesCount} assessed categories`;
  const repoLabel = ansi(path.basename(report.targetDir) || report.targetDir, '90');

  lines.push('');
  lines.push(`  ${badgeText}  ${scoreSummary}    ${repoLabel}`);
  lines.push('');

  const stackParts = [
    ...report.capabilities.frameworks,
    ...report.capabilities.languages,
  ];
  const activeSurfaces = Object.entries(report.capabilities.activeSurfaces)
    .filter(([, ev]) => ev.length > 0)
    .map(([name]) => name);

  lines.push(
    `  ${ansi('Detected:', '90')} ${stackParts.join(', ') || 'generic'} · surfaces: ${activeSurfaces.join(', ') || 'none'}`
  );
  lines.push(
    `  ${ansi('Assessed:', '90')} ${report.capabilities.filesScanned} files (--${report.scope}) in ${report.durationMs} ms · ${report.summary.unverifiedCount} unverified · policy: ${report.licensePolicy}`
  );

  const ranAdapters = report.adapters.filter((a) => a.ran).map((a) => a.id);
  lines.push(
    `  ${ansi('Adapters:', '90')} ${ranAdapters.length > 0 ? ranAdapters.join(', ') : 'native analyzers only'}`
  );
  lines.push('');

  // Category score bar table
  for (const cat of report.categories) {
    const label = cat.category.padEnd(28);
    const bar = renderProgressBar(cat);
    if (cat.score === null) {
      lines.push(`  ${ansi(label, '90')} ${bar}  ${ansi(' n/a', '90')}`);
    } else {
      const scoreStr = String(cat.score).padStart(3);
      const countText =
        cat.findingsCount === 0
          ? ansi('clean', '90')
          : `${cat.findingsCount} ${cat.findingsCount === 1 ? 'finding' : 'findings'}`;
      lines.push(`  ${label} ${bar}  ${scoreStr}  ${countText}`);
    }
  }

  // Findings block
  if (report.findings.length > 0) {
    lines.push('');
    lines.push(`  ${ansi('Findings', '1')}`);
    lines.push('');

    for (const f of report.findings) {
      const isBlocking = f.severity === 'critical' || f.severity === 'high';
      const sevLabel =
        f.severity === 'critical'
          ? ansi('CRITICAL BLOCKER', '31;1')
          : f.severity === 'high'
            ? ansi('HIGH', '31;1')
            : f.severity === 'medium'
              ? ansi('MEDIUM', '33;1')
              : ansi(f.severity.toUpperCase(), '36');

      lines.push(`  ${sevLabel} ${ansi(f.title, '1')}`);
      lines.push(`    ${ansi(`${f.path}:${f.line}`, '36')}`);

      const codeLine = f.snippet || readSourceLine(report.targetDir, f.path, f.line);
      if (codeLine) {
        lines.push(`    ${ansi('│', '90')} ${ansi(codeLine, '90')}`);
      }

      lines.push(`    ${f.description}`);
      lines.push(`    ${ansi('Fix:', '32')} ${f.remediation}`);

      const confWord = f.confidence >= 0.9 ? 'high' : f.confidence >= 0.75 ? 'medium' : 'heuristic';
      const tools = f.detectedBy.join('+');
      lines.push(
        `    ${ansi(`${f.ruleId} · confidence ${confWord} · via ${tools} · berry-check explain ${f.ruleId}`, '90')}`
      );
      lines.push('');
    }
  }

  // Unverified Checks
  if (report.unverifiedChecks.length > 0) {
    lines.push(`  ${ansi('Unverified Checks (Cannot be proven statically)', '33;1')}`);
    lines.push('');
    for (const u of report.unverifiedChecks) {
      lines.push(`  · ${ansi(u.check, '1')} ${ansi(`[${u.category}]`, '90')}`);
      lines.push(`    ${u.reason}`);
      lines.push(`    ${ansi('Verify:', '36')} ${u.howToVerify}`);
    }
    lines.push('');
  }

  // Verdict Summary
  lines.push(`  ${ansi('Verdict', '1')}`);
  lines.push('');
  if (report.summary.blockingCount > 0) {
    lines.push(
      `  · ${report.summary.blockingCount} blocking issue(s) (>= ${report.failOn}) force NO-GO (exit 1).`
    );
  } else if (report.verdict === 'CONDITIONAL GO') {
    lines.push(
      `  · 0 blocking issues, with ${report.summary.warningCount} warning(s) and ${report.summary.unverifiedCount} unverified check(s) -> CONDITIONAL GO (exit ${report.exitCode}).`
    );
  } else {
    lines.push('  · All assessed checks passed with zero unverified items -> GO (exit 0).');
  }

  if (report.summary.deduplicatedCount > 0) {
    lines.push(
      `  · Merged ${report.summary.deduplicatedCount} duplicate finding(s) across external adapters.`
    );
  }

  if (report.auditPackPath) {
    lines.push(`  · Audit pack written to ${report.auditPackPath}`);
  }

  if (report.aiReview) {
    lines.push('');
    lines.push(`  ${ansi('Gemini AI Deep Review', '1')}`);
    lines.push('');
    for (const line of report.aiReview.split(/\r?\n/)) {
      lines.push(`  ${line}`);
    }
  }

  lines.push('');
  lines.push(
    `  ${ansi(`berry-check v${report.version} · Static & external-adapter orchestration — not a security certification.`, '90')}`
  );
  lines.push('');
  return lines.join('\n');
}

export function formatJsonReport(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(
    `# BerryCheck Report — **${report.verdict}** (${report.overallScore}/100 · Exit \`${report.exitCode}\`)`
  );
  lines.push('');
  lines.push(
    `- **Target:** \`${report.targetDir}\` (\`--${report.scope}\`, \`--fail-on ${report.failOn}\`)`
  );
  lines.push(`- **Languages:** ${report.capabilities.languages.join(', ') || 'none'}`);
  lines.push(
    `- **Summary:** ${report.summary.totalFindings} findings (${report.summary.blockingCount} blocking, ${report.summary.warningCount} warnings), ${report.summary.unverifiedCount} unverified checks`
  );
  lines.push('');

  lines.push('## Categories');
  lines.push('');
  lines.push('| Category | Score | Status |');
  lines.push('| :--- | :--- | :--- |');
  for (const c of report.categories) {
    lines.push(
      `| ${c.category} | ${c.score === null ? 'n/a' : `${c.score}/100`} | ${c.findingsCount === 0 ? c.status : `${c.findingsCount} findings`} |`
    );
  }
  lines.push('');

  if (report.findings.length > 0) {
    lines.push('## Findings');
    lines.push('');
    lines.push('| Severity | Location | Rule | Title | Tools |');
    lines.push('| :--- | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      lines.push(
        `| ${f.severity.toUpperCase()} | \`${f.path}:${f.line}\` | \`${f.ruleId}\` | ${f.title.replace(/\|/g, '\\|')} | ${f.detectedBy.join(', ')} |`
      );
    }
    lines.push('');
  }

  if (report.unverifiedChecks.length > 0) {
    lines.push('## Unverified Checks');
    lines.push('');
    for (const u of report.unverifiedChecks) {
      lines.push(`- **${u.check}** (${u.category}): ${u.reason}  \n  *How to verify:* \`${u.howToVerify}\``);
    }
    lines.push('');
  }

  if (report.aiReview) {
    lines.push('## AI Deep Review');
    lines.push('');
    lines.push(report.aiReview);
  }

  return lines.join('\n');
}

export function formatSarifReport(report: ScanReport): string {
  const rulesMap = new Map<
    string,
    {
      id: string;
      shortDescription: { text: string };
      fullDescription: { text: string };
      help: { text: string };
    }
  >();

  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        help: { text: f.remediation },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'berry-check',
            version: report.version,
            rules: Array.from(rulesMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level:
            f.severity === 'critical' || f.severity === 'high'
              ? 'error'
              : f.severity === 'medium'
                ? 'warning'
                : 'note',
          message: { text: `${f.title}: ${f.description}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.path },
                region: {
                  startLine: Math.max(1, f.line),
                  endLine: Math.max(1, f.endLine ?? f.line),
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
