/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { safeReadText } from './context.ts';
import { normalizedFindingClass } from './dedup.ts';
import { berryDisplayCommand } from './command.ts';
import type { CategoryScore, Finding, ScanReport } from './types.ts';

const MAX_PRETTY_FINDINGS = 15;
const MAX_LOCKFILE_CVES_IN_PRETTY = 4;

function useColor(): boolean {
  if (process.env.NO_COLOR) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

function ansi(text: string, code: string): string {
  if (!useColor()) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function readSourceLine(rootDir: string, relPath: string, lineNum: number): string | null {
  if (!relPath || relPath === '.') return null;
  const content = safeReadText(path.join(rootDir, relPath));
  if (!content) return null;
  const lines = content.split(/\r?\n/);
  const target = lines[Math.max(0, lineNum - 1)];
  return target ? target.trim().slice(0, 120) : null;
}

function selectFindingsForPretty(findings: Finding[]): {
  visible: Finding[];
  omittedCves: number;
  omittedTail: number;
  omittedFindings: Finding[];
} {
  const isLockfileCve = (f: Finding) =>
    f.ruleId.startsWith('npm-audit:') ||
    f.ruleId.startsWith('pnpm-audit:') ||
    f.ruleId.startsWith('pip-audit:') ||
    f.ruleId.startsWith('osv:') ||
    f.ruleId.startsWith('trivy:');

  const cveBuckets = new Map<string, number>();
  const compacted: Finding[] = [];
  const omittedFindings: Finding[] = [];
  let omittedCves = 0;

  for (const f of findings) {
    if (isLockfileCve(f) && f.severity !== 'critical') {
      const bucketKey = `${f.path}:${f.detectedBy[0] ?? ''}`;
      const count = cveBuckets.get(bucketKey) ?? 0;
      if (count >= MAX_LOCKFILE_CVES_IN_PRETTY) {
        omittedCves++;
        omittedFindings.push(f);
        continue;
      }
      cveBuckets.set(bucketKey, count + 1);
    }
    compacted.push(f);
  }

  const visible = compacted.slice(0, MAX_PRETTY_FINDINGS);
  const tail = compacted.slice(MAX_PRETTY_FINDINGS);
  const omittedTail = tail.length;
  omittedFindings.push(...tail);
  return { visible, omittedCves, omittedTail, omittedFindings };
}

function wrapText(text: string, width = 76): string[] {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (!clean) return [];
  const words = clean.split(' ');
  const out: string[] = [];
  let line = '';
  for (const w of words) {
    if (!line) {
      line = w;
    } else if (line.length + 1 + w.length <= width) {
      line += ` ${w}`;
    } else {
      out.push(line);
      line = w;
    }
  }
  if (line) out.push(line);
  return out;
}

function pushWrapped(
  lines: string[],
  label: string,
  labelColor: string | null,
  text: string,
  indent = '     ',
  textColor?: string
): void {
  const wrapped = wrapText(text, 74);
  if (wrapped.length === 0) return;
  const styledLabel = labelColor ? ansi(label, labelColor) : label;
  const firstText = textColor ? ansi(wrapped[0], textColor) : wrapped[0];
  lines.push(`${indent}${styledLabel}  ${firstText}`);
  const pad = ' '.repeat(indent.length + label.length + 2);
  for (let i = 1; i < wrapped.length; i++) {
    const restText = textColor ? ansi(wrapped[i], textColor) : wrapped[i];
    lines.push(`${pad}${restText}`);
  }
}

const DIVIDER = '────────────────────────────────────────────────────────────────────────────';

const SEVERITY_ORDER: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  warning: 1,
};

export interface RootCauseGroup {
  rootCauseKey: string;
  ruleId: string;
  severity: Finding['severity'];
  title: string;
  count: number;
  locations: string[];
  exactFix?: string;
  remediation: string;
  evidenceChain?: string[];
}

export function deriveRootCauseKey(f: Finding): string {
  if (f.rootCauseKey) return f.rootCauseKey;
  if (
    f.ruleId.startsWith('osv:') ||
    f.ruleId.startsWith('npm-audit:') ||
    f.ruleId.startsWith('pnpm-audit:') ||
    f.ruleId.startsWith('pip-audit:') ||
    f.ruleId.startsWith('cargo-audit:')
  ) {
    const pkgMatch =
      f.findingClass.match(/^cve:([^:]+)/i) ??
      f.title.match(/(?:in|package)\s+([@a-z0-9_./-]+)/i);
    const pkg = pkgMatch?.[1]?.toLowerCase();
    return pkg ? `${f.path}::pkg:${pkg}` : `${f.path}::${f.findingClass}`;
  }
  if (
    f.ruleId === 'berry:ai-route-no-ratelimit' ||
    f.ruleId === 'berry:db-missing-rls' ||
    f.ruleId === 'berry:billing-rawbody-order' ||
    f.ruleId === 'berry:ci-unpinned-action'
  ) {
    return `${f.ruleId}::${f.path}`;
  }
  return `${normalizedFindingClass(f)}::${f.path}`;
}

export function groupFindingsByRootCause(findings: Finding[]): RootCauseGroup[] {
  const groups = new Map<string, RootCauseGroup>();
  for (const f of findings) {
    const key = deriveRootCauseKey(f);
    const loc = `${f.path}:${f.line}`;
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        rootCauseKey: key,
        ruleId: f.ruleId,
        severity: f.severity,
        title: f.title,
        count: 1,
        locations: [loc],
        ...(f.exactFix ? { exactFix: f.exactFix } : {}),
        remediation: f.remediation,
        ...(f.evidenceChain?.length ? { evidenceChain: [...f.evidenceChain] } : {}),
      });
    } else {
      existing.count++;
      if (!existing.locations.includes(loc)) {
        existing.locations.push(loc);
      }
      if ((SEVERITY_ORDER[f.severity] ?? 0) > (SEVERITY_ORDER[existing.severity] ?? 0)) {
        existing.severity = f.severity;
      }
      if (!existing.exactFix && f.exactFix) existing.exactFix = f.exactFix;
      if ((!existing.evidenceChain || existing.evidenceChain.length === 0) && f.evidenceChain?.length) {
        existing.evidenceChain = [...f.evidenceChain];
      }
    }
  }
  return Array.from(groups.values());
}

export function progressBar(score: number | null, width = 16): string {
  if (score === null) return '·'.repeat(width);
  const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * width);
  return '█'.repeat(filled) + '░'.repeat(width - filled);
}

function formatCategoryRow(c: CategoryScore): string {
  const name = c.category.padEnd(30);
  const bar = progressBar(c.score);
  const scoreStr = c.score === null ? ' n/a' : String(c.score).padStart(4);
  if (c.status === 'clean') {
    return `    ${name} ${ansi(bar + scoreStr, '32')} ${ansi('✓  clean', '32')}`;
  }
  if (c.status === 'not assessed') {
    return `    ${name} ${ansi('·'.repeat(16) + ' n/a', '90')} ${ansi('○  not assessed', '90')}`;
  }
  if (c.status === 'n/a') {
    return `    ${name} ${ansi(bar + scoreStr, '90')} ${ansi('–  n/a', '90')}`;
  }
  const noun = c.findingsCount === 1 ? 'finding' : 'findings';
  const blockingNote = c.blockingCount > 0 ? ` (${c.blockingCount} blocking)` : '';
  const statusStr = `✗  ${c.findingsCount} ${noun}${blockingNote}`;
  return `    ${name} ${ansi(bar + scoreStr, c.blockingCount > 0 ? '31;1' : '33')} ${ansi(statusStr, c.blockingCount > 0 ? '31;1' : '33')}`;
}

export function formatPrettyReport(report: ScanReport): string {
  const lines: string[] = [];

  const badgeText =
    report.verdict === 'GO'
      ? ansi(' GO ', '42;30;1')
      : report.verdict === 'CONDITIONAL GO'
        ? ansi(' CONDITIONAL GO ', '43;30;1')
        : report.verdict === 'ERROR'
          ? ansi(' ERROR ', '45;37;1')
          : ansi(' NO-GO ', '41;37;1');

  const repoName = path.basename(report.targetDir) || report.targetDir;
  const metaTail = ansi(`v${report.version} · --${report.scope} · ${report.durationMs} ms`, '90');

  lines.push('');
  const overallScore = report.summary.overallScore;
  const scoreText = overallScore === null || overallScore === undefined ? '' : `  ${overallScore}/100 assessed`;
  lines.push(`  ${badgeText}${scoreText}  ${ansi(repoName, '1')}  ${metaTail}`);
  lines.push(`  ${ansi(DIVIDER, '90')}`);

  const stackParts = [...report.capabilities.frameworks, ...report.capabilities.languages];
  const activeSurfaces = Object.entries(report.capabilities.activeSurfaces)
    .filter(([, ev]) => ev.length > 0)
    .map(([name]) => name);

  lines.push(`  ${ansi('Stack    ', '90')} ${stackParts.join(', ') || 'generic'}`);
  lines.push(`  ${ansi('Surfaces ', '90')} ${activeSurfaces.join(', ') || 'none'}`);
  lines.push(
    `  ${ansi('Assessed ', '90')} ${report.capabilities.filesScanned} files · ${report.summary.unverifiedCount} unverified · policy: ${report.licensePolicy}`
  );

  const ranAdapters = report.adapters.filter((a) => a.ran).map((a) => a.id);
  const missingApplicable = report.adapters
    .filter((a) => a.applicable && !a.ran && !a.available)
    .map((a) => a.id);
  const adapterParts = [
    ranAdapters.length > 0 ? ranAdapters.join(', ') : 'native analyzers only',
    missingApplicable.length > 0 ? ansi(`(not installed: ${missingApplicable.join(', ')})`, '90') : '',
  ].filter(Boolean);
  lines.push(`  ${ansi('Adapters ', '90')} ${adapterParts.join(' ')}`);
  lines.push('');

  // Category status (aligned, single status + count)
  lines.push(`  ${ansi('Categories', '1')}`);
  for (const c of report.categories) {
    lines.push(formatCategoryRow(c));
  }
  lines.push('');

  // Findings block
  if (report.findings.length > 0) {
    lines.push(`  ${ansi(`Findings (${report.findings.length})`, '1')}`);
    lines.push(`  ${ansi(DIVIDER, '90')}`);
    lines.push('');

    const { visible, omittedCves, omittedTail, omittedFindings } = selectFindingsForPretty(report.findings);
    const failThreshold = SEVERITY_ORDER[report.failOn] ?? 4;

    visible.forEach((f, idx) => {
      const isBlocker = (SEVERITY_ORDER[f.severity] ?? 0) >= failThreshold;
      const sevTag =
        f.severity === 'critical'
          ? ansi('CRITICAL', '31;1')
          : f.severity === 'high'
            ? ansi('HIGH', '31;1')
            : f.severity === 'medium'
              ? ansi('MEDIUM', '33;1')
              : ansi(f.severity.toUpperCase(), '36');
      const blockerTag = isBlocker ? ` ${ansi('[BLOCKER]', '31;1')}` : '';

      lines.push(`  ${ansi(`${idx + 1}.`, '90')} ${sevTag}${blockerTag}  ${ansi(f.title, '1')}`);
      lines.push(`     ${ansi('Where', '90')}  ${ansi(`${f.path}:${f.line}`, '36')}`);

      const codeLine = f.snippet || readSourceLine(report.targetDir, f.path, f.line);
      if (codeLine) {
        lines.push(`     ${ansi('Code ', '90')}  ${ansi('│', '90')} ${ansi(codeLine, '90')}`);
      }

      pushWrapped(lines, 'Why  ', '90', f.description, '     ');

      const normDesc = f.description.replace(/\s+/g, ' ').trim();
      const normFix = f.remediation.replace(/\s+/g, ' ').trim();
      if (f.evidenceChain && f.evidenceChain.length > 0) {
        pushWrapped(lines, 'Chain', '36', f.evidenceChain.join(' -> '), '     ');
      }
      if (normFix && normFix !== normDesc) {
        pushWrapped(lines, 'Fix  ', '32', f.remediation, '     ');
      }

      const confWord = f.confidence >= 0.9 ? 'high' : f.confidence >= 0.75 ? 'medium' : 'heuristic';
      const tools = f.detectedBy.join(' + ');
      const stdTags = [f.cwe, ...(f.owasp ?? [])].filter(Boolean).join(', ');
      const stdSuffix = stdTags ? ` · ${stdTags}` : '';
      lines.push(
        `     ${ansi('Rule ', '90')}  ${ansi(`${f.ruleId}${stdSuffix} · confidence: ${confWord} · via ${tools}`, '90')}`
      );
      lines.push('');
    });

    const totalOmitted = omittedCves + omittedTail;
    if (totalOmitted > 0) {
      const counts = { critical: 0, high: 0, medium: 0, low: 0, warning: 0 };
      for (const f of omittedFindings) counts[f.severity]++;
      const breakdown = (['critical', 'high', 'medium', 'low', 'warning'] as const)
        .filter((k) => counts[k] > 0)
        .map((k) => `${counts[k]} ${k}`)
        .join(', ');
      const suffix = breakdown ? ` (${breakdown})` : '';
      lines.push(
        `  ${ansi(`… and ${totalOmitted} more finding(s)${suffix}. Run with --format json or --format markdown for the full list.`, '90')}`
      );
      lines.push('');
    }

    lines.push(
      `  ${ansi('Tip:', '90')} Run ${ansi(`${berryDisplayCommand()} explain <rule-id>`, '36')} for rationale and fix examples.`
    );
    lines.push('');
  }

  // Unverified Checks (real coverage gaps for this repo's stack)
  if (report.unverifiedChecks.length > 0) {
    lines.push(`  ${ansi(`Unverified Checks (${report.unverifiedChecks.length})`, '33;1')}`);
    lines.push(`  ${ansi(DIVIDER, '90')}`);
    for (const u of report.unverifiedChecks) {
      const catSuffix = `(${u.category})`;
      const cleanName = u.check.endsWith(catSuffix)
        ? u.check.slice(0, -catSuffix.length).trim()
        : u.check;
      lines.push(`  ${ansi('○', '33')} ${ansi(cleanName, '1')}  ${ansi(`[${u.category}]`, '90')}`);
      pushWrapped(lines, 'Why   ', '90', u.reason, '    ');
      pushWrapped(lines, 'Verify', '36', u.howToVerify, '    ');
    }
    lines.push('');
  }

  // Non-blocking runtime reminders
  if (report.runtimeReminders.length > 0) {
    lines.push(`  ${ansi('Runtime Reminders (Non-blocking — verify in staging/console)', '1')}`);
    lines.push(`  ${ansi(DIVIDER, '90')}`);
    for (const r of report.runtimeReminders) {
      lines.push(`  ${ansi('•', '90')} ${r.check}  ${ansi(`[${r.category}]`, '90')}`);
      pushWrapped(lines, 'Action', '90', r.howToVerify, '    ', '90');
    }
    lines.push('');
  }

  // Verdict Summary
  lines.push(`  ${ansi('Verdict', '1')}`);
  lines.push(`  ${ansi(DIVIDER, '90')}`);
  if (report.verdict === 'ERROR') {
    lines.push(
      `  ${ansi('✗', '35;1')} Nothing was assessed (no files found in target) -> ERROR (exit 2). Point berry-check at a source directory.`
    );
  } else if (report.summary.blockingCount > 0) {
    lines.push(
      `  ${ansi('✗', '31;1')} ${report.summary.blockingCount} blocking issue(s) (>= ${report.failOn}) force NO-GO (exit 1).`
    );
  } else if (report.verdict === 'CONDITIONAL GO') {
    lines.push(
      `  ${ansi('!', '33;1')} 0 blocking issues, ${report.summary.warningCount} warning(s), ${report.summary.unverifiedCount} unverified check(s) -> CONDITIONAL GO (exit ${report.exitCode}).`
    );
  } else {
    lines.push(
      `  ${ansi('✓', '32;1')} All assessed checks passed with zero unverified stack gaps -> GO (exit 0).`
    );
  }

  if (report.summary.deduplicatedCount > 0) {
    lines.push(
      `  ${ansi('•', '90')} Merged ${report.summary.deduplicatedCount} duplicate finding(s) across external adapters.`
    );
  }

  if (report.planContract) {
    lines.push(
      `  ${ansi('•', '90')} Plan contract (${report.planContract.path}): ${report.planContract.satisfied} satisfied, ${report.planContract.violated} violated, ${report.planContract.unverified} unverified`
    );
  }

  if (report.auditPackPath) {
    lines.push(`  ${ansi('•', '90')} Audit pack written to ${report.auditPackPath}`);
  }

  if (report.aiReview) {
    lines.push('');
    lines.push(`  ${ansi('Gemini AI Deep Review', '1')}`);
    lines.push(`  ${ansi(DIVIDER, '90')}`);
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
    `# BerryCheck Report — **${report.verdict}** (Exit \`${report.exitCode}\`)`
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

  const byCategory: Record<string, number> = {};
  for (const f of report.findings) {
    byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
  }
  if (report.findings.length > 0) {
    lines.push('## Findings by Category');
    lines.push('');
    lines.push('| Category | Findings |');
    lines.push('| :--- | :--- |');
    for (const [cat, count] of Object.entries(byCategory)) {
      lines.push(`| ${cat} | ${count} |`);
    }
    lines.push('');
  }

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

  if (report.runtimeReminders.length > 0) {
    lines.push('## Runtime Reminders (Non-blocking)');
    lines.push('');
    for (const r of report.runtimeReminders) {
      lines.push(`- **${r.check}** (${r.category}): ${r.howToVerify}`);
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
      properties?: { tags: string[] };
    }
  >();

  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      const tags = [f.cwe, ...(f.owasp ?? [])].filter((t): t is string => Boolean(t));
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        help: { text: f.remediation },
        ...(tags.length > 0 ? { properties: { tags } } : {}),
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

export function formatAgentReport(report: ScanReport): string {
  const failThreshold = SEVERITY_ORDER[report.failOn] ?? 4;
  const rootCauseGroups = groupFindingsByRootCause(report.findings).sort((a, b) => {
    const aBlock = (SEVERITY_ORDER[a.severity] ?? 0) >= failThreshold ? 1 : 0;
    const bBlock = (SEVERITY_ORDER[b.severity] ?? 0) >= failThreshold ? 1 : 0;
    if (bBlock !== aBlock) return bBlock - aBlock;
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    return b.count - a.count;
  });
  const topActions = rootCauseGroups.slice(0, 3).map((g) => ({
    ruleId: g.ruleId,
    severity: g.severity,
    blocking: (SEVERITY_ORDER[g.severity] ?? 0) >= failThreshold,
    count: g.count,
    title: g.title,
    locations: g.locations.slice(0, 5),
    exactFix: g.exactFix ?? g.remediation,
    verifyCmd: `${berryDisplayCommand()} check-files ${g.locations[0]?.split(':')[0] ?? '.'} --format agent`,
  }));
  const blockingFindings = report.findings.filter((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= failThreshold);
  const warningFindings = report.findings.filter((f) => (SEVERITY_ORDER[f.severity] ?? 0) < failThreshold);
  const visibleIssues = [...blockingFindings, ...warningFindings.slice(0, 25)];
  const omittedIssuesCount = Math.max(0, report.findings.length - visibleIssues.length);
  const filesToTouch = Array.from(new Set(blockingFindings.map((f) => f.path))).sort().slice(0, 15);
  const nextCommands = Array.from(new Set(report.unverifiedChecks.map((u) => u.howToVerify))).slice(0, 5);
  const toolsRan = report.adapters.filter((a) => a.ran).map((a) => a.id);
  const valueDigest = {
    toolsRan,
    activeSurfaces: Object.entries(report.capabilities.activeSurfaces ?? {})
      .filter(([, ev]) => Array.isArray(ev) && ev.length > 0)
      .map(([name]) => name),
    dedupMerged: report.summary.deduplicatedCount ?? 0,
    gapsReported: report.summary.unverifiedCount,
    summary: `Ran ${toolsRan.length} external scanner(s) [${toolsRan.join(', ') || 'none'}] + native checks; merged ${report.summary.deduplicatedCount ?? 0} duplicate(s); ${report.summary.unverifiedCount} unverified gap(s).`,
  };
  const payload = {
    verdict: report.verdict,
    exitCode: report.exitCode,
    scope: report.scope,
    failOn: report.failOn,
    durationMs: report.durationMs,
    filesScanned: report.capabilities.filesScanned,
    blockingCount: report.summary.blockingCount,
    warningCount: report.summary.warningCount,
    suppressedCount: report.summary.suppressedCount ?? 0,
    unverifiedCount: report.summary.unverifiedCount,
    valueDigest,
    topActions,
    filesToTouch,
    nextCommands,
    ...(report.planContract ? { planContract: report.planContract } : {}),
    rootCauseGroups,
    issues: visibleIssues.map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      blocking: (SEVERITY_ORDER[f.severity] ?? 0) >= failThreshold,
      where: `${f.path}:${f.line}`,
      title: f.title,
      ...(f.evidenceChain?.length ? { chain: f.evidenceChain } : {}),
      why: f.description,
      exactFix: f.exactFix ?? f.remediation,
      verifyCmd: `${berryDisplayCommand()} check-files ${f.path} --format agent`,
      rootCauseKey: deriveRootCauseKey(f),
    })),
    ...(omittedIssuesCount > 0 ? { omittedIssuesCount } : {}),
    unverifiedChecks: report.unverifiedChecks.map((u) => ({
      id: u.id,
      check: u.check,
      reason: u.reason,
      howToVerify: u.howToVerify,
    })),
  };
  return JSON.stringify(payload, null, 2);
}

