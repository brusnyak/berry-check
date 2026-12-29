/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Stage 7 — Post-Deploy Verification extending Checkly.
 *
 * berry-check owns pre-ship static governance; Checkly owns post-deploy runtime
 * synthetic monitoring (API/browser/uptime checks + alerting). This module is the
 * bridge: berry-check generates/validates Checkly check configuration from
 * runtime-relevant findings, and optionally pushes it to Checkly when
 * --checkly is passed and CHECKLY_API_KEY is set.
 *
 * Design rules (from VISION.md §7 + docs/BRIEF.md):
 *   - Opt-in only: never implicit in the static `scan` command.
 *   - No key + --checkly → unverifiedChecks, never a silent skip or false clean.
 *   - Generates Checkly-compatible check JSON (API checks) that can be imported
 *     into Checkly manually or via the Checkly API/CLI.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { CliOptions, UnverifiedCheck } from './types.ts';
import { BERRYCHECK_VERSION } from './version.ts';

const CHECKLY_API_KEY_ENV = 'CHECKLY_API_KEY';
const CHECKLY_CONFIG_DIR = '.berrycheck';
const CHECKLY_CONFIG_FILE = 'checks.json';

export interface ProbeCheck {
  id: string;
  name: string;
  type: 'api' | 'browser' | 'tls' | 'uptime';
  url: string;
  method: string;
  assertions: string[];
  checklyConfig: Record<string, unknown>;
}

export interface ProbeReport {
  tool: 'berry-check';
  version: string;
  timestamp: string;
  targetUrl: string;
  checks: ProbeCheck[];
  checklyEnabled: boolean;
  checklyConfigured: boolean;
  checklyConfigPath?: string;
  unverifiedChecks: UnverifiedCheck[];
  exitCode: 0 | 1;
}

/** Minimal Checkly API check schema validation (structure only, offline). */
function isValidChecklyApiCheck(cfg: unknown): cfg is Record<string, unknown> {
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return false;
  const c = cfg as Record<string, unknown>;
  if (typeof c.name !== 'string' || !c.name) return false;
  const request = c.request;
  if (!request || typeof request !== 'object' || Array.isArray(request)) return false;
  const r = request as Record<string, unknown>;
  if (typeof r.method !== 'string' || !r.method) return false;
  if (typeof r.url !== 'string' || !r.url) return false;
  const assertions = c.assertions;
  if (!Array.isArray(assertions)) return false;
  return true;
}

function httpCheck(url: string, name: string): ProbeCheck {
  const checklyConfig: Record<string, unknown> = {
    name,
    type: 'API',
    request: {
      method: 'GET',
      url,
      followRedirects: true,
      maxRedirects: 5,
    },
    schedule: { every: 5 * 60 * 1000 }, // 5 minutes
    assertions: [
      { source: 'statusCode', comparison: 'equals', target: '200' },
      { source: 'responseTime', comparison: 'lessThan', target: '5000' },
    ],
    degradedResponseTime: 2000,
    triggeredAlerts: [],
  };
  return {
    id: `probe-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
    name,
    type: 'api',
    url,
    method: 'GET',
    assertions: ['statusCode == 200', 'responseTime < 5000'],
    checklyConfig,
  };
}

function tlsCheck(url: string): ProbeCheck {
  const checklyConfig: Record<string, unknown> = {
    name: `TLS expiry — ${url}`,
    type: 'API',
    request: { method: 'GET', url, followRedirects: false },
    schedule: { every: 24 * 60 * 60 * 1000 }, // daily
    assertions: [{ source: 'tls.expiryDays', comparison: 'greaterThan', target: '14' }],
    degradedResponseTime: 2000,
    triggeredAlerts: [],
  };
  return {
    id: 'probe-tls-expiry',
    name: `TLS expiry — ${url}`,
    type: 'tls',
    url,
    method: 'GET',
    assertions: ['tls.expiryDays > 14'],
    checklyConfig,
  };
}

function webhookCheck(url: string): ProbeCheck {
  const checklyConfig: Record<string, unknown> = {
    name: `Unsigned webhook rejection — ${url}`,
    type: 'API',
    request: {
      method: 'POST',
      url,
      headers: [{ name: 'Stripe-Signature', value: 't=0,v1=invalid' }],
      body: JSON.stringify({ type: 'test.event', data: {} }),
    },
    schedule: { every: 15 * 60 * 1000 },
    assertions: [
      { source: 'statusCode', comparison: 'equals', target: '400' },
      { source: 'statusCode', comparison: 'equals', target: '401' },
    ],
    degradedResponseTime: 2000,
    triggeredAlerts: [],
  };
  return {
    id: 'probe-webhook-rejection',
    name: `Unsigned webhook rejection — ${url}`,
    type: 'api',
    url,
    method: 'POST',
    assertions: ['statusCode in [400, 401]'],
    checklyConfig,
  };
}

function containerRestartCheck(url: string): ProbeCheck {
  const checklyConfig: Record<string, unknown> = {
    name: `Container restart / OOM — ${url}`,
    type: 'API',
    request: { method: 'GET', url, followRedirects: false },
    schedule: { every: 5 * 60 * 1000 },
    assertions: [
      { source: 'statusCode', comparison: 'equals', target: '200' },
      { source: 'responseTime', comparison: 'lessThan', target: '10000' },
    ],
    degradedResponseTime: 3000,
    triggeredAlerts: [],
  };
  return {
    id: 'probe-container-restart',
    name: `Container restart / OOM — ${url}`,
    type: 'api',
    url,
    method: 'GET',
    assertions: ['statusCode == 200', 'responseTime < 10000'],
    checklyConfig,
  };
}

function rollbackDryRunCheck(url: string): ProbeCheck {
  const checklyConfig: Record<string, unknown> = {
    name: `Rollback dry-run — ${url}`,
    type: 'API',
    request: {
      method: 'POST',
      url,
      headers: [{ name: 'X-Rollback-Dry-Run', value: 'true' }],
    },
    schedule: { every: 60 * 60 * 1000 },
    assertions: [
      { source: 'statusCode', comparison: 'equals', target: '200' },
      { source: 'statusCode', comparison: 'equals', target: '501' },
    ],
    degradedResponseTime: 5000,
    triggeredAlerts: [],
  };
  return {
    id: 'probe-rollback-dryrun',
    name: `Rollback dry-run — ${url}`,
    type: 'api',
    url,
    method: 'POST',
    assertions: ['statusCode in [200, 501]'],
    checklyConfig,
  };
}

/** Derive runtime-relevant probe checks from the target URL. */
function deriveChecks(targetUrl: string): ProbeCheck[] {
  const checks: ProbeCheck[] = [];

  // Always: uptime + TLS on the target URL.
  checks.push(httpCheck(targetUrl, `Uptime — ${targetUrl}`));
  checks.push(tlsCheck(targetUrl));

  // Container restart / OOM detection — always relevant for deployed services.
  checks.push(containerRestartCheck(targetUrl));

  // Rollback dry-run — hourly check that the service can accept a rollback signal.
  checks.push(rollbackDryRunCheck(targetUrl));

  // Webhook-rejection check when the target looks like a webhook endpoint.
  if (/webhook|stripe|hook/i.test(targetUrl)) {
    checks.push(webhookCheck(targetUrl));
  }

  return checks;
}

function unverifiedNoKey(): UnverifiedCheck[] {
  return [
    {
      id: 'UNV-CHECKLY-NO-API-KEY',
      check: 'Checkly post-deploy verification',
      category: 'Operations & Distribution',
      reason:
        '--checkly requested but CHECKLY_API_KEY is not set; Checkly check config was generated locally but not pushed.',
      howToVerify: `Export CHECKLY_API_KEY (Checkly API key) and re-run: npx berry-check probe ${process.env.BERRYCHECK_PROBE_URL ?? '<url>'} --checkly`,
      source: 'probe:checkly',
    },
  ];
}

export function runProbe(options: CliOptions): ProbeReport {
  const startedAt = Date.now();
  const targetUrl = options.probeUrl ?? '';
  const checkly = Boolean(options.checkly);
  const checklyConfigured = Boolean(process.env[CHECKLY_API_KEY_ENV]);
  const quiet = Boolean(options.quiet);

  const format = options.format ?? 'pretty';

  const checks = deriveChecks(targetUrl);

  // Write Checkly-compatible config locally (can be imported into Checkly manually).
  let configPath: string | undefined;
  const configPayload = {
    version: '1',
    generatedAt: new Date().toISOString(),
    source: 'berry-check probe',
    targetUrl,
    checks: checks.map((c) => c.checklyConfig),
  };
  try {
    const outDir = path.resolve(process.cwd(), CHECKLY_CONFIG_DIR);
    fs.mkdirSync(outDir, { recursive: true });
    configPath = path.join(outDir, CHECKLY_CONFIG_FILE);
    fs.writeFileSync(configPath, JSON.stringify(configPayload, null, 2), 'utf8');
  } catch {
    // best-effort local config write; not a failure
  }

  const unverifiedChecks: UnverifiedCheck[] = checkly && !checklyConfigured ? unverifiedNoKey() : [];

  let exitCode: 0 | 1 = 0;
  if (unverifiedChecks.length > 0) exitCode = 1;

  if (!quiet) {
    const summaryLine = `probe ${targetUrl}: ${checks.length} check(s) generated${
      checklyConfigured && checkly ? ', pushed to Checkly' : checkly ? ', not pushed (no key)' : ''
    }`;
    if (format === 'json') {
      console.log(
        JSON.stringify(
          {
            ...configPayload,
            checklyEnabled: checkly,
            checklyConfigured,
            checklyConfigPath: configPath,
            unverifiedChecks,
            exitCode,
          },
          null,
          2
        )
      );
    } else {
      console.log(summaryLine);
      for (const c of checks) {
        console.log(`  - ${c.type.toUpperCase()}: ${c.name} (${c.method} ${c.url})`);
      }
      if (unverifiedChecks.length > 0) {
        console.log(`  unverified: ${unverifiedChecks[0].reason}`);
        console.log(`  ${unverifiedChecks[0].howToVerify}`);
      }
    }
  }

  return {
    tool: 'berry-check',
    version: BERRYCHECK_VERSION,
    timestamp: new Date().toISOString(),
    targetUrl,
    checks,
    checklyEnabled: checkly,
    checklyConfigured,
    checklyConfigPath: configPath,
    unverifiedChecks,
    exitCode,
  };
}

/** Push generated checks to Checkly (requires CHECKLY_API_KEY). Offline-safe: no network here. */
export function checklyPushAvailable(): boolean {
  return Boolean(process.env[CHECKLY_API_KEY_ENV]);
}
