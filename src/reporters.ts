/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { ScanReport } from './types.ts';

function useColor(): boolean {
  if (process.env.NO_COLOR) return false;
  return Boolean(process.stdout.isTTY);
}

function colorize(text: string, code: string): string {
  if (!useColor()) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

export function formatPrettyReport(report: ScanReport): string {
  const lines: string[] = [];
  const verdictColor =
    report.verdict === 'GO'
      ? '32;1'
      : report.verdict === 'CONDITIONAL GO'
        ? '33;1'
        : '31;1';

  lines.push('');
  lines.push(
    `${colorize('BERRYCHECK', '1')} ${report.version}  ·  ${colorize(report.verdict, verdictColor)}  (exit ${report.exitCode})`
  );
  lines.push(
    `Target: ${report.targetDir}  ·  Scope: --${report.scope}  ·  Fail-on: ${report.failOn}${report.strict ? ' --strict' : ''}`
  );
  lines.push(
    `Languages: ${report.capabilities.languages.join(', ') || 'none'}  ·  Files scanned: ${report.capabilities.filesScanned}`
  );

  const activeSurfaces = Object.entries(report.capabilities.activeSurfaces)
    .filter(([, ev]) => ev.length > 0)
    .map(([name, ev]) => `${name} (${ev[0]})`);
  lines.push(`Active Surfaces: ${activeSurfaces.join(', ') || 'none'}`);

  const ranAdapters = report.adapters.filter((a) => a.ran).map((a) => a.id);
  const skippedAdapters = report.adapters
    .filter((a) => a.applicable && !a.ran)
    .map((a) => `${a.id} (${a.skippedReason ?? 'skipped'})`);
  lines.push(`Adapters Ran: ${ranAdapters.join(', ') || 'native-only'}`);
  if (skippedAdapters.length > 0) {
    lines.push(`Adapters Skipped: ${skippedAdapters.join(', ')}`);
  }

  lines.push('');
  lines.push(
    `Summary: ${report.summary.totalFindings} findings (${report.summary.blockingCount} blocking, ${report.summary.warningCount} warnings, ${report.summary.deduplicatedCount} deduplicated) · ${report.summary.unverifiedCount} unverified checks`
  );

  if (report.findings.length > 0) {
    lines.push('');
    lines.push(colorize('Findings:', '1'));
    for (const f of report.findings) {
      const sevTag = f.severity.toUpperCase().padEnd(8);
      const sevStyled =
        f.severity === 'critical' || f.severity === 'high'
          ? colorize(sevTag, '31;1')
          : f.severity === 'medium'
            ? colorize(sevTag, '33;1')
            : colorize(sevTag, '36');
      lines.push(`  [${sevStyled}] ${f.path}:${f.line}  ${f.title} (${f.detectedBy.join('+')})`);
      lines.push(`             Rule: ${f.ruleId} · ${f.category}`);
      if (f.snippet) {
        lines.push(`             Code: ${f.snippet}`);
      }
      lines.push(`             Fix:  ${f.remediation}`);
    }
  } else {
    lines.push('');
    lines.push('Findings: None detected.');
  }

  if (report.unverifiedChecks.length > 0) {
    lines.push('');
    lines.push(colorize('Unverified Checks (Cannot be proven statically):', '33;1'));
    for (const u of report.unverifiedChecks) {
      lines.push(`  - ${u.check} [${u.category}]`);
      lines.push(`    Reason: ${u.reason}`);
      lines.push(`    Verify: ${u.howToVerify}`);
    }
  }

  if (report.auditPackPath) {
    lines.push('');
    lines.push(`Audit Pack written to: ${report.auditPackPath}`);
  }

  if (report.aiReview) {
    lines.push('');
    lines.push(colorize('Gemini AI Deep Review:', '1'));
    lines.push(report.aiReview);
  }

  lines.push('');
  return lines.join('\n');
}

export function formatJsonReport(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# BerryCheck Report — **${report.verdict}** (Exit \`${report.exitCode}\`)`);
  lines.push('');
  lines.push(
    `- **Target:** \`${report.targetDir}\` (\`--${report.scope}\`, \`--fail-on ${report.failOn}\`)`
  );
  lines.push(`- **Languages:** ${report.capabilities.languages.join(', ') || 'none'}`);
  lines.push(
    `- **Summary:** ${report.summary.totalFindings} findings (${report.summary.blockingCount} blocking, ${report.summary.warningCount} warnings), ${report.summary.unverifiedCount} unverified checks`
  );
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
