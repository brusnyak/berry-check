/**
 * @license SPDX-License-Identifier: Apache-2.0
 * Pure rendering helpers for overview/scan pretty output. No I/O.
 * Color follows NO_COLOR / FORCE_COLOR / isTTY precedence (clig.dev):
 * NO_COLOR wins, then FORCE_COLOR, then TTY detection. Never color-only:
 * every colored status also carries a text label.
 */
import type { OverviewReport } from './types.ts';
import type { Severity } from '../types.ts';

export function colorEnabled(env: NodeJS.ProcessEnv = process.env, isTTY: boolean | undefined = process.stdout.isTTY): boolean {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '0') return true;
  return Boolean(isTTY);
}

export function ansiWrap(text: string, code: string, enabled = colorEnabled()): string {
  return enabled ? `\x1b[${code}m${text}\x1b[0m` : text;
}


const SEVERITY_CODES: Record<Severity, string> = {
  critical: '31;1', high: '31;1', medium: '33', low: '36', warning: '90',
};
export function severityColor(severity: Severity, text: string, enabled = colorEnabled()): string {
  return ansiWrap(text, SEVERITY_CODES[severity], enabled);
}


/** Single-line summary for scripts/logs. */
export function compactLine(report: OverviewReport): string {
  const dev = report.development;
  const active = report.business.surfaces.filter((s) => s.active).map((s) => s.name).join(',');
  const risks = report.business.risks.length;
  return [
    `berry-check overview ${report.targetDir}`,
    dev.frameworks.length ? `frameworks: ${dev.frameworks.join(',')}` : null,
    dev.languages.length ? `languages: ${dev.languages.join(',')}` : null,
    active ? `surfaces: ${active}` : null,
    risks ? `risks: ${risks}` : 'risks: 0',
    dev.ci.hasCI ? 'ci: yes' : null,
    `positioning: ${report.marketing.positioning}`,
  ].filter(Boolean).join(' · ');
}
