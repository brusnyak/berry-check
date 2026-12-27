/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Phase 3: Remediation playbook / fix plan.
 *
 * Aggregates scan findings into an actionable fix plan grouped by root cause
 * (findingClass), prioritized by severity, with per-group remediation steps and
 * a PR body template for fix pull requests.
 */

import type { Finding, ScanReport, Severity } from './types.ts';

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  warning: 1,
};

export interface FixGroup {
  findingClass: string;
  title: string;
  severity: Severity;
  count: number;
  files: string[];
  findings: Finding[];
  remediation: string;
  howToVerify: string;
}

export interface FixPlan {
  targetDir: string;
  generatedAt: string;
  totalFindings: number;
  blockingCount: number;
  warningCount: number;
  bySeverity: Record<Severity, number>;
  groups: FixGroup[];
  prBody: string;
}

/** Default remediation guidance by findingClass when none is on the finding. */
const DEFAULT_REMEDIATION: Record<string, string> = {
  'billing-unsigned-webhook':
    'Verify the raw request body against the provider signature header (Stripe-Signature) before parsing or trusting event data.',
  'billing-rawbody-order':
    'Mount express.raw({ type: "application/json" }) on the webhook route before global express.json(), or capture req.rawBody via verify.',
  'billing-missing-idempotency':
    'Record processed event.id values in a unique DB constraint (INSERT ... ON CONFLICT DO NOTHING) before applying credits or entitlement changes.',
  'billing-incomplete-lifecycle':
    'Handle customer.subscription.updated, customer.subscription.deleted, and invoice.payment_failed to revoke entitlements on cancellation or unpaid invoices.',
  'billing-client-trusted-price':
    'Look up canonical prices, plans, and credit amounts from a server-side allowlist or Stripe Price ID mapping—never trust client payloads.',
  'ai-unbounded-tokens':
    'Configure max_output_tokens / max_tokens (or explicit length budgets) and request timeouts on LLM calls.',
  'ai-route-no-ratelimit':
    'Enforce per-user/IP RPM & TPM rate limits and pre-flight credit/quota checks before calling upstream LLM APIs.',
  'ai-unbounded-agent-loop':
    'Enforce a strict maximum step/turn counter (e.g. maxSteps <= 10) and total wall-clock timeout around agent loops.',
  'ai-unsafe-output-sink':
    'Never pass raw LLM output to eval/exec/shell/raw HTML; validate structured schemas (Zod/Pydantic) and use safe parameterized sinks.',
  'ai-prompt-logging':
    'Log structural metadata only (requestId, token counts, latency, model) and redact prompt/response payloads.',
  'auth-cors-wildcard-credentials':
    'Use an explicit allowlist of trusted origins when credentials are enabled.',
  'auth-weak-jwt-secret':
    'Require signing secrets strictly from environment variables and fail fast at startup if unset.',
  'auth-tls-disabled':
    'Remove TLS verification bypasses and configure proper CA certificates in staging/production.',
  'mcp-stdio-stdout-pollution':
    'Replace console.log() with console.error() or a stderr logger.',
  'mcp-unauthenticated-bind':
    'Bind to 127.0.0.1 for local servers, or enforce OAuth 2.1 / Bearer token verification on remote HTTP/SSE MCP transports.',
  'mcp-env-secret-flag':
    'Set "isSecret": true on sensitive environment variables inside server.json environmentVariables.',
  'mcp-invalid-manifest':
    'Fix JSON syntax in server.json and validate against the official MCP server schema.',
  'mcp-manifest-name':
    'Set "name" in server.json to reverse-DNS format such as "io.github.<user>/<server>".',
  'mcp-manifest-version':
    'Add a valid SemVer "version" (e.g. "1.0.0") to server.json.',
  'hardcoded-secret':
    'Remove the secret from source, rotate the credential immediately, and load it from environment secrets.',
};

export function generateFixPlan(report: ScanReport): FixPlan {
  const groupsMap = new Map<string, FixGroup>();

  for (const f of report.findings) {
    const key = f.findingClass || f.ruleId;
    const existing = groupsMap.get(key);
    const sev = (f.severity ?? 'medium') as Severity;

    if (existing) {
      existing.count++;
      if (!existing.files.includes(f.path)) existing.files.push(f.path);
      existing.findings.push(f);
      if (SEVERITY_ORDER[sev] > SEVERITY_ORDER[existing.severity]) {
        existing.severity = sev;
      }
    } else {
      groupsMap.set(key, {
        findingClass: key,
        title: f.title,
        severity: sev,
        count: 1,
        files: [f.path],
        findings: [f],
        remediation: f.remediation ?? DEFAULT_REMEDIATION[key] ?? 'Review and remediate per finding details.',
        howToVerify: `npx berry-check check-files ${f.path} --format agent`,
      });
    }
  }

  const groups = Array.from(groupsMap.values()).sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.count - a.count;
  });

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    warning: 0,
  };
  for (const f of report.findings) {
    bySeverity[f.severity as Severity]++;
  }

  const prBody = generatePrBody(report, groups, bySeverity);

  return {
    targetDir: report.targetDir,
    generatedAt: new Date().toISOString(),
    totalFindings: report.findings.length,
    blockingCount: report.summary.blockingCount,
    warningCount: report.summary.warningCount,
    bySeverity,
    groups,
    prBody,
  };
}

function generatePrBody(
  report: ScanReport,
  groups: FixGroup[],
  bySeverity: Record<Severity, number>,
): string {
  const lines: string[] = [];
  lines.push(`## BerryCheck fix plan — ${report.targetDir}`);
  lines.push('');
  lines.push(
    `Generated: ${new Date().toISOString()} | Tool: berry-check ${report.version} | ` +
      `Verdict: ${report.verdict} (exit ${report.exitCode})`,
  );
  lines.push('');
  lines.push('### Summary');
  lines.push(`- Total findings: ${report.findings.length}`);
  lines.push(`- Blocking: ${report.summary.blockingCount}`);
  lines.push(`- Warnings: ${report.summary.warningCount}`);
  lines.push(`- Unverified: ${report.summary.unverifiedCount}`);
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('|----------|-------|');
  for (const [sev, label] of [
    ['critical', 'Critical'],
    ['high', 'High'],
    ['medium', 'Medium'],
    ['low', 'Low'],
    ['warning', 'Warning'],
  ] as const) {
    const c = bySeverity[sev];
    if (c > 0) lines.push(`| ${label} | ${c} |`);
  }
  lines.push('');
  lines.push('### Findings by root cause');
  lines.push('');

  for (const g of groups) {
    lines.push(`#### ${g.title}`);
    lines.push(`- Rule: ${g.findings[0].ruleId}`);
    lines.push(`- Severity: ${g.severity}`);
    lines.push(`- Count: ${g.count} across ${g.files.length} file(s)`);
    lines.push(`- Category: ${g.findings[0].category}`);
    lines.push('');
    lines.push('**Remediation:** ' + g.remediation);
    lines.push('');
    lines.push('**Locations:**');
    for (const f of g.findings.slice(0, 10)) {
      lines.push(`  - ${f.path}:${f.line} — ${f.title}`);
    }
    if (g.findings.length > 10) {
      lines.push(`  - ...and ${g.findings.length - 10} more`);
    }
    lines.push('');
    lines.push('**Verify:** `' + g.howToVerify + '`');
    lines.push('');
  }

  lines.push('---');
  lines.push('*Generated by [berry-check](https://github.com/brusnyak/berry-check) — multi-language code governance ship gate.*');

  return lines.join('\n');
}

export function formatFixPlanText(plan: FixPlan): string {
  const lines: string[] = [];
  lines.push(`BerryCheck fix plan — ${plan.targetDir}`);
  lines.push(`Generated: ${plan.generatedAt} | Verdict: ${''} | Total findings: ${plan.totalFindings}`);
  lines.push(`Blocking: ${plan.blockingCount} | Warnings: ${plan.warningCount}`);
  lines.push('');
  lines.push('By severity:');
  for (const [sev, label] of [
    ['critical', 'Critical'],
    ['high', 'High'],
    ['medium', 'Medium'],
    ['low', 'Low'],
    ['warning', 'Warning'],
  ] as const) {
    const c = plan.bySeverity[sev];
    if (c > 0) lines.push(`  ${label}: ${c}`);
  }
  lines.push('');
  lines.push('Groups (by root cause, priority order):');
  lines.push('');
  for (const g of plan.groups) {
    lines.push(`  [${g.severity}] ${g.title} (${g.count} findings, ${g.files.length} files)`);
    lines.push(`    Rule: ${g.findings[0].ruleId}`);
    lines.push(`    Remediation: ${g.remediation}`);
    lines.push(`    Files: ${g.files.join(', ')}`);
    lines.push(`    Verify: npx berry-check check-files ${g.files[0]} --format agent`);
    lines.push('');
  }
  lines.push('---');
  lines.push('PR body template:');
  lines.push(plan.prBody);
  return lines.join('\n');
}
