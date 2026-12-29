/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ADAPTER_CATALOG, deriveLicenseCategory, isAllowedByLicensePolicy } from './catalog.ts';
import { TIER2_EXTRA_ADAPTERS } from './tier2Extras.ts';
import { DEFAULT_IGNORE_DIRS } from '../config.ts';
import { isPathIgnored } from '../context.ts';
import {
  execBinary,
  fallbackAllowed,
  probeVersion,
  redactSecretSnippet,
  resolveBinary,
  type ExecBinaryResult,
  type ResolvedBinary,
} from './runner.ts';
import { resolveCachedBinary } from './bin-cache.ts';
import { binaryPinFor } from './binary-pins.ts';
import { scanOsvNative } from './osv-native.ts';
import { berryDisplayCommand, noNpxMode } from '../command.ts';
import { runStandardAdapter } from './standardAdapter.ts';

// Maximum number of adapters allowed to run concurrently.
// Prevents CI from being overwhelmed by 30+ simultaneous subprocesses.
export const MAX_CONCURRENT_ADAPTERS = 4;

/**
 * Runs an array of promise-returning factories with bounded concurrency.
 * Each factory is invoked only when a slot is free, capping peak
 * subprocess usage while preserving per-adapter error isolation.
 */
async function pLimit<T>(factories: Array<() => Promise<T>>, limit: number): Promise<T[]> {
  const results: Array<T | undefined> = new Array(factories.length);
  if (factories.length === 0) return results as T[];
  let idx = 0;
  let running = 0;
  let done = 0;

  return new Promise<T[]>((resolve, reject) => {
    const next = () => {
      while (running < limit && idx < factories.length) {
        const i = idx++;
        running += 1;
        factories[i]().then(
          (val) => {
            results[i] = val;
            running -= 1;
            done += 1;
            if (done === factories.length) resolve(results as T[]);
            else next();
          },
          (err) => {
            results[i] = undefined as unknown as T;
            running -= 1;
            done += 1;
            if (done === factories.length) resolve(results as T[]);
            else next();
            // Errors are handled per-adapter by the caller; do not reject here.
          }
        );
      }
    };
    next();
  });
}
import type {
  AdapterDescriptor,
  AdapterRunResult,
  AdapterStatus,
  BerryConfig,
  CapabilityGraph,
  CliOptions,
  Finding,
  LicensePolicy,
  ResolutionTier,
  Severity,
  SurfaceName,
  UnverifiedCheck,
} from '../types.ts';

export function getTimeout(adapter: AdapterDescriptor, config: BerryConfig): number {
  return config.timeouts?.[adapter.id] ?? adapter.defaultTimeoutMs;
}

export const STANDARD_CATEGORIES = [
  'Security & Secrets',
  'Auth & Access Control',
  'Database & Data Safety',
  'Billing & Revenue Integrity',
  'AI Cost & Agent Safety',
  'MCP & Tool Boundaries',
  'Reliability & Tests',
  'Privacy & Compliance',
  'Operations & Distribution',
] as const;

export function standardizeCategory(raw: string, ruleId = ''): string {
  const s = `${raw} ${ruleId}`.toLowerCase();
  if (s.includes('billing') || s.includes('stripe') || s.includes('webhook')) {
    return 'Billing & Revenue Integrity';
  }
  if (s.includes('mcp')) {
    return 'MCP & Tool Boundaries';
  }
  if (s.includes('ai-cost') || s.includes('ai cost') || s.includes('llm') || s.includes('promptfoo') || s.includes('garak') || /\bai\b/.test(s)) {
    return 'AI Cost & Agent Safety';
  }
  if (s.includes('database') || s.includes('rls') || s.includes('sql') || s.includes('prisma')) {
    return 'Database & Data Safety';
  }
  if (s.includes('auth') || s.includes('jwt') || s.includes('access')) {
    return 'Auth & Access Control';
  }
  if (s.includes('privacy') || s.includes('pii') || s.includes('gdpr') || s.includes('bearer')) {
    return 'Privacy & Compliance';
  }
  if (s.includes('test') || s.includes('reliability') || s.includes('performance') || s.includes('type safety') || s.includes('tsc')) {
    return 'Reliability & Tests';
  }
  if (s.includes('secret') || s.includes('gitleaks') || s.includes('security') || s.includes('sast') || s.includes('cve') || s.includes('supply chain')) {
    return 'Security & Secrets';
  }
  return 'Operations & Distribution';
}

function classifyRuffRule(code: string): { severity: Severity; findingClass: string; category: string } {
  if (/^S(105|106|107)$/.test(code)) {
    return { severity: 'critical', findingClass: 'hardcoded-secret', category: 'Security & Secrets' };
  }
  // S108, S603 and S607 flag patterns requiring review, not proven secrets or injection.
  if (/^S(602|604|605|608|301|307|506)$/.test(code)) {
    return { severity: 'high', findingClass: `python-${code.toLowerCase()}`, category: 'Security & Secrets' };
  }
  if (/^S/.test(code)) {
    return { severity: 'medium', findingClass: `python-${code.toLowerCase()}`, category: 'Security & Secrets' };
  }
  if (/^(B|ASYNC)/.test(code)) {
    return { severity: 'medium', findingClass: `python-reliability-${code.toLowerCase()}`, category: 'Reliability & Tests' };
  }
  return { severity: 'low', findingClass: `python-lint-${code.toLowerCase()}`, category: 'Reliability & Tests' };
}

function mapSemgrepSeverity(raw?: string): Severity {
  const s = (raw ?? '').toUpperCase();
  if (s === 'ERROR' || s === 'CRITICAL') return 'high';
  if (s === 'WARNING') return 'medium';
  return 'low';
}

function mapAiShipcheckSeverity(raw?: string): Severity {
  const s = (raw ?? '').toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium') return 'medium';
  if (s === 'low') return 'low';
  return 'warning';
}

function getAdapter(id: string): AdapterDescriptor {
  const found = ADAPTER_REGISTRY.find((a) => a.id === id);
  if (!found) {
    throw new Error(`Unknown adapter id: ${id}`);
  }
  return found;
}

const CATALOG_BY_ID = new Map(ADAPTER_CATALOG.map((entry) => [entry.id, entry]));

function getCatalogMeta(adapter: AdapterDescriptor) {
  const cat = CATALOG_BY_ID.get(adapter.id);
  return {
    npxCommand: adapter.npxCommand ?? cat?.npxCommand,
    fallbackCommands: adapter.fallbackCommands ?? cat?.fallbackCommands,
    installCommand: adapter.installCommand ?? cat?.installCommand,
  };
}

export async function resolveAdapterExec(
  adapter: AdapterDescriptor,
  graph: CapabilityGraph,
  config: BerryConfig,
  options: CliOptions
): Promise<{
  resolved: ResolvedBinary | null;
  allowFallback: boolean;
  resolutionTier: ResolutionTier;
  resolvedBinaryName?: string;
}> {
  if (adapter.builtin) {
    return {
      resolved: null,
      allowFallback: false,
      resolutionTier: 'builtin',
      resolvedBinaryName: adapter.binary,
    };
  }

  const allowFallback = fallbackAllowed(options, config);
  const meta = getCatalogMeta(adapter);
  const candidates =
    adapter.altBinaries && adapter.altBinaries.length > 0
      ? adapter.altBinaries
      : [adapter.binary];

  const normalize = (raw: string | ResolvedBinary): ResolvedBinary =>
    typeof raw === 'string'
      ? { command: raw, prefixArgs: [], viaFallback: false }
      : raw;

  // Tier 1: a binary already on the local PATH / project (including test shims).
  for (const binName of candidates) {
    const local = resolveBinary(binName, graph.rootDir, { allowFallback: false });
    if (local) {
      return {
        resolved: normalize(local),
        allowFallback,
        resolutionTier: 'local',
        resolvedBinaryName: binName,
      };
    }
  }

  // Tier 2: official prebuilt binary cache (verified SHA-256), downloaded on
  // demand — makes `npx berry-check .` self-sufficient on a bare machine.
  const pin = binaryPinFor(adapter.id);
  if (pin) {
    const cached = await resolveCachedBinary(pin, {
      offline: options.offline,
      noDownload: options.noDownload,
    });
    if (cached) {
      return {
        resolved: { command: cached, prefixArgs: [], viaFallback: false },
        allowFallback,
        resolutionTier: 'cache',
        resolvedBinaryName: adapter.binary,
      };
    }
  }

  // Tier 3: npx / uvx / pipx / go run fallback.
  const fallback = resolveBinary(adapter.binary, graph.rootDir, {
    allowFallback,
    npxCommand: meta.npxCommand,
    fallbackCommands: meta.fallbackCommands,
  }) as ResolvedBinary | string | null;
  if (!fallback) {
    return { resolved: null, allowFallback, resolutionTier: 'missing' };
  }
  const normalized = normalize(fallback);
  return {
    resolved: normalized,
    allowFallback,
    resolutionTier: normalized.viaFallback ? 'fallback' : 'local',
    resolvedBinaryName: normalized.runnerCommand?.includes('mcp-scan')
      ? 'mcp-scan'
      : adapter.binary,
  };
}

function resolveBundledOpengrepRules(): string | null {
  for (const rel of ['../../rules/taint-security.yml', '../rules/taint-security.yml']) {
    try {
      const candidate = fileURLToPath(new URL(rel, import.meta.url));
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {
      // continue
    }
  }
  return null;
}

function collectIgnoreExcludes(config: BerryConfig): string[] {
  const dirs = new Set<string>(DEFAULT_IGNORE_DIRS);
  for (const raw of config.ignore ?? []) {
    const clean = raw.replace(/\\/g, '/').replace(/\/+\*\*$/, '').replace(/\/+$/, '');
    if (clean && !clean.includes('*')) {
      dirs.add(clean);
    } else if (raw.trim()) {
      dirs.add(raw.trim());
    }
  }
  return Array.from(dirs);
}

function resolveOpengrepConfig(
  graph: CapabilityGraph,
  config: BerryConfig,
  options: CliOptions
): { configArg?: string; source?: 'explicit' | 'local' | 'default'; blockedReason?: string } {
  const explicit = options.opengrepConfig ?? config.opengrepConfig;
  if (explicit && explicit.trim()) {
    return { configArg: explicit.trim(), source: 'explicit' };
  }

  const localCandidates = [
    '.opengrep.yml',
    '.opengrep.yaml',
    '.opengrep',
    '.semgrep.yml',
    '.semgrep.yaml',
    '.semgrep',
  ];
  for (const rel of localCandidates) {
    if (fs.existsSync(path.join(graph.rootDir, rel))) {
      return { configArg: rel, source: 'local' };
    }
  }

  const bundled = resolveBundledOpengrepRules();
  if (bundled) {
    return { configArg: bundled, source: 'default' };
  }

  const licensePolicy: LicensePolicy = options.ossOnly
    ? 'oss-only'
    : config.licensePolicy ?? 'local-byo';
  if (licensePolicy === 'oss-only') {
    return {
      blockedReason:
        'Opengrep requires an explicit --config ruleset. Under --oss-only, BerryCheck skips default registry packs that may carry Commons Clause restrictions. Pass --opengrep-config <local-path|MIT-rules-pack> to enable Opengrep.',
    };
  }

  return { configArg: 'p/security-audit', source: 'default' };
}

export function buildMissingReason(
  adapter: AdapterDescriptor,
  allowFallback: boolean,
  baseMsg: string
): string {
  const meta = getCatalogMeta(adapter);
  const install = meta.installCommand;
  if (!allowFallback && meta.npxCommand) {
    return `${baseMsg} Auto-fetch disabled (--no-allow-npx / --offline / config / env); install via: ${install ?? adapter.installHint}`;
  }
  if (allowFallback && meta.npxCommand) {
    const runners = [meta.npxCommand, ...(meta.fallbackCommands ?? [])]
      .map((c) => c.split(/\s+/)[0])
      .filter(Boolean);
    const uniqueRunners = Array.from(new Set(runners)).join('/');
    return `${baseMsg} No compatible fallback runtime (${uniqueRunners}) found; install via: ${install ?? adapter.installHint}`;
  }
  return install ? `${baseMsg} Install via: ${install}` : baseMsg;
}

export function buildFailureSkippedReason(
  adapter: AdapterDescriptor,
  resolved: ResolvedBinary,
  res: ExecBinaryResult,
  fallbackMsg: string
): string {
  if (res.timedOut) {
    return `${adapter.name} timed out after ${res.durationMs}ms`;
  }
  if (res.spawnError) {
    return `Failed to spawn ${resolved.command}: ${res.spawnError}`;
  }
  const stderrLine = res.stderr
    .trim()
    .split(/\r?\n/)
    .find((l) => l.trim().length > 0)
    ?.slice(0, 140);
  if (resolved.viaFallback) {
    const meta = getCatalogMeta(adapter);
    const detail = stderrLine ? ` (${stderrLine})` : '';
    return `Auto-fetch via "${resolved.runnerCommand}" failed${detail}; install manually: ${meta.installCommand ?? adapter.installHint}`;
  }
  return stderrLine ? `${fallbackMsg} (${stderrLine})` : fallbackMsg;
}

export function makeMissingAdapterResult(
  adapter: AdapterDescriptor,
  importance: 'required' | 'recommended' | 'optional',
  reason: string
): AdapterRunResult {
  const meta = getCatalogMeta(adapter);
  const status: AdapterStatus = {
    id: adapter.id,
    name: adapter.name,
    binary: adapter.binary,
    license: adapter.license,
    licenseTier: adapter.licenseTier,
    available: false,
    resolutionTier: 'missing',
    outcome: 'skipped',
    coverageSlot: adapter.coverageSlot,
    executionClass: adapter.executionClass,
    importance,
    applicable: true,
    ran: false,
    skippedReason: reason,
    category: adapter.category,
    emitsCategories: adapter.emitsCategories ?? [standardizeCategory(adapter.category)],
  };

  // installHint often already embeds the install command in parens; don't repeat it.
  const hintBody =
    meta.installCommand && adapter.installHint.includes(meta.installCommand)
      ? adapter.installHint
      : meta.installCommand
        ? `${adapter.installHint} (${meta.installCommand})`
        : adapter.installHint;
  const enterpriseHint = noNpxMode() ? hintBody.replace(/ or run via `?npx --yes [^`\s]*`?/g, '') : hintBody;
  const verifyHint = `${enterpriseHint.replace(/\.(\s*)$/, '$1')}; then re-run: ${berryDisplayCommand()} .`;

  const unverifiedChecks: UnverifiedCheck[] = [
    {
      id: `UNV-ADAPTER-${adapter.id.toUpperCase()}`,
      check: `${adapter.name} (${adapter.category})`,
      category: standardizeCategory(adapter.category),
      reason,
      howToVerify: verifyHint,
      source: `adapter:${adapter.id}`,
    },
  ];

  return {
    adapterId: adapter.id,
    findings: [],
    unverifiedChecks,
    status,
  };
}

function isDiffScoped(graph: CapabilityGraph, options: CliOptions): boolean {
  return (
    options.scope === 'diff' &&
    graph.targetFiles.length > 0 &&
    graph.targetFiles.length < graph.allFiles.length
  );
}

export const ADAPTER_REGISTRY: AdapterDescriptor[] = [
  {
    id: 'ai-shipcheck',
    name: 'ai-shipcheck',
    binary: 'ai-shipcheck',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Security & Secrets',
    emitsCategories: [
      'Security & Secrets',
      'Auth & Access Control',
      'Database & Data Safety',
      'Reliability & Tests',
      'Operations & Distribution',
      'AI Cost & Agent Safety',
    ],
    installHint: 'Install ai-shipcheck (`npm i -g ai-shipcheck`) or re-run with `--allow-npx`',
    isApplicable: (graph) =>
      graph.languages.includes('typescript') || graph.languages.includes('javascript'),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('ai-shipcheck');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);

      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'ai-shipcheck binary not found locally (pass --allow-npx or upgrade to Node >= 22 for bundled execution).'
          )
        );
      }

      const args = [...resolved.prefixArgs, '.', '--format', 'json'];
      const res = await execBinary(resolved.command, args, graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];
      const assessedCategories = new Set<string>();
      const diffScoped = isDiffScoped(graph, options);

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            categories?: Array<{ category?: string; status?: string }>;
            findings?: Array<{
              ruleId?: string;
              category?: string;
              severity?: string;
              confidence?: string | number;
              explanation?: string;
              message?: string;
              title?: string;
              remediation?: string;
              fix?: string;
              file?: string;
              path?: string;
              line?: number;
              endLine?: number;
              snippet?: string;
              evidence?: Array<{
                file?: string;
                line?: number;
                endLine?: number;
                snippet?: string;
              }>;
            }>;
          };

          for (const cat of parsed.categories ?? []) {
            if (cat.status === 'assessed' && cat.category) {
              assessedCategories.add(standardizeCategory(cat.category));
            }
          }

          for (const item of parsed.findings ?? []) {
            const firstEv = item.evidence?.[0];
            const relPath = (firstEv?.file ?? item.file ?? item.path ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
            if (isPathIgnored(relPath, config.ignore)) continue;
            if (/\.(md|mdx|txt|rst)$/i.test(relPath)) continue;
            const ruleId = item.ruleId ?? 'shipcheck-rule';
            if (
              graph.surfaces.cliPackage.active &&
              !graph.surfaces.publicWeb.active &&
              (ruleId === 'observability/no-error-monitoring' ||
                ruleId === 'reliability/missing-health-endpoint')
            ) {
              continue;
            }
            if (diffScoped && relPath !== '.' && !graph.targetFiles.includes(relPath)) {
              continue;
            }
            const line = firstEv?.line ?? item.line ?? 1;
            const endLine = firstEv?.endLine ?? item.endLine;
            const confRaw = item.confidence;
            const confidence =
              typeof confRaw === 'number'
                ? confRaw
                : confRaw === 'high'
                  ? 0.92
                  : confRaw === 'medium'
                    ? 0.78
                    : 0.65;

            const stdCat = standardizeCategory(item.category ?? '', ruleId);
            assessedCategories.add(stdCat);

            const findingClass =
              ruleId.includes('row-level-security') || ruleId.includes('rls')
                ? 'db-missing-rls'
                : ruleId.includes('secret') || ruleId.includes('credential')
                  ? 'hardcoded-secret'
                  : ruleId.includes('webhook')
                    ? 'billing-unsigned-webhook'
                    : `ai-shipcheck:${ruleId}`;

            findings.push({
              id: `SHIPCHECK-${ruleId}-${relPath}:${line}`,
              ruleId: `ai-shipcheck:${ruleId}`,
              title: item.title ?? item.explanation ?? item.message ?? ruleId,
              description: item.explanation ?? item.message ?? `ai-shipcheck triggered rule ${ruleId}.`,
              category: stdCat,
              severity: mapAiShipcheckSeverity(item.severity),
              confidence,
              path: relPath || '.',
              line,
              endLine,
              snippet: firstEv?.snippet?.trim().slice(0, 180),
              findingClass,
              dedupKey: '',
              detectedBy: ['ai-shipcheck'],
              remediation:
                item.remediation ??
                item.fix ??
                `Run \`npx ai-shipcheck explain ${ruleId}\` for detailed remediation guidance.`,
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && assessedCategories.size > 0;
      const unverifiedChecks: UnverifiedCheck[] = !ranOk
        ? [
            {
              id: 'UNV-ADAPTER-AI-SHIPCHECK',
              check: 'ai-shipcheck (JS/TS Production Readiness)',
              category: 'Security & Secrets',
              reason: res.timedOut
                ? 'ai-shipcheck timed out before producing results.'
                : res.stderr.trim().slice(0, 200) || 'ai-shipcheck did not return valid JSON output (requires Node >= 22).',
              howToVerify: 'Ensure Node >= 22 is active and run: npx ai-shipcheck .',
              source: 'adapter:ai-shipcheck',
            },
          ]
        : [];

      return {
        adapterId: 'ai-shipcheck',
        findings,
        unverifiedChecks,
        status: {
          id: 'ai-shipcheck',
          name: 'ai-shipcheck',
          binary: 'ai-shipcheck',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: Array.from(assessedCategories),
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(
                adapter,
                resolved,
                res,
                'Requires Node >= 22 or failed to return JSON output'
              ),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'gitleaks',
    name: 'Gitleaks',
    binary: 'gitleaks',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 30000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Install gitleaks (`brew install gitleaks` or `go install github.com/gitleaks/gitleaks/v8@latest`)',
    isApplicable: () => true,
    isRequired: (graph) => graph.allFiles.some((f) => /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|go\.mod|Cargo\.lock)$/i.test(f)),
    run: async (graph, config, options) => {
      const adapter = getAdapter('gitleaks');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'gitleaks binary not found on PATH; external secret scanning was skipped.'
          )
        );
      }

      const runId = crypto.randomUUID();
      const tmpReport = path.join(os.tmpdir(), `berrycheck-gitleaks-${runId}.json`);
      // Gitleaks compiles [allowlist] paths as regex, so injecting custom regex
      // patterns panics the scanner (see github.com/brusnyak/berry-check#2).
      // Ignored paths are already filtered post-parse via isPathIgnored, so run
      // gitleaks with its defaults instead of a fragile generated config.
      const args = [
        ...resolved.prefixArgs,
        'dir',
        graph.rootDir,
        '--no-banner',
        '--redact=100',
        '--report-format',
        'json',
        '--report-path',
        tmpReport,
        '--exit-code',
        '1',
      ];

      const res = await execBinary(resolved.command, args, graph.rootDir, getTimeout(adapter, config));
      const parsedFindings: Finding[] = [];
      const diffScoped = isDiffScoped(graph, options);
      let parsedOk = false;

      try {
        if (fs.existsSync(tmpReport)) {
          const raw = fs.readFileSync(tmpReport, 'utf8').trim();
          if (raw) {
            try {
              const parsed = JSON.parse(raw) as Array<{
                RuleID?: string;
                Description?: string;
                File?: string;
                StartLine?: number;
                EndLine?: number;
                Secret?: string;
                Match?: string;
              }>;
              parsedOk = true;
              for (const item of parsed) {
                const relPath = path.relative(graph.rootDir, path.resolve(graph.rootDir, item.File ?? '')).replace(/\\/g, '/');
                if (isPathIgnored(relPath, config.ignore)) continue;
                if (diffScoped && !graph.targetFiles.includes(relPath)) continue;
                const line = item.StartLine ?? 1;
                const ruleId = item.RuleID ?? 'secret-leak';
                parsedFindings.push({
                  id: `GL-${ruleId}-${relPath}:${line}`,
                  ruleId: `gitleaks:${ruleId}`,
                  title: item.Description || `Hardcoded secret (${ruleId})`,
                  description: `Gitleaks detected a potential credential matching rule "${ruleId}".`,
                  category: 'Security & Secrets',
                  severity: 'critical',
                  confidence: 0.95,
                  path: relPath || '.',
                  line,
                  endLine: item.EndLine ?? line,
                  snippet: redactSecretSnippet(item.Match || item.Secret || ''),
                  findingClass: 'hardcoded-secret',
                  dedupKey: '',
                  detectedBy: ['gitleaks'],
                  remediation: 'Remove the secret from source, rotate the credential immediately, and load it from environment secrets.',
                });
              }
            } catch {
              // ignore malformed JSON
            }
          }
        }
      } catch {
        // ignore
      } finally {
        try {
          if (fs.existsSync(tmpReport)) fs.unlinkSync(tmpReport);
        } catch {
          // ignore
        }
      }

      // Never report partial results from a timed-out or failed gitleaks run:
      // an incomplete scan cannot be trusted as complete, so dropping partial
      // findings keeps blocking counts deterministic across runs. The gap is
      // surfaced via UNV-GITLEAKS-TIMEOUT instead (never a false clean).
      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      const findings = ranOk ? parsedFindings : [];
      return {
        adapterId: 'gitleaks',
        findings,
        unverifiedChecks: res.timedOut
          ? [
              {
                id: 'UNV-GITLEAKS-TIMEOUT',
                check: 'Gitleaks Secret Scan',
                category: 'Security & Secrets',
                reason: 'gitleaks execution timed out before finishing.',
                howToVerify: 'Run `gitleaks dir .` manually or raise `timeouts.gitleaks` in .berrycheck.json.',
                source: 'adapter:gitleaks',
              },
            ]
          : [],
        status: {
          id: 'gitleaks',
          name: 'Gitleaks',
          binary: 'gitleaks',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(
                adapter,
                resolved,
                res,
                'gitleaks did not produce valid JSON output'
              ),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'ruff',
    name: 'Ruff',
    binary: 'ruff',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 25000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests', 'Security & Secrets'],
    installHint: 'Install ruff (`uv tool install ruff` or `pip install ruff`) or run via `uvx ruff`',
    isApplicable: (graph) => graph.languages.includes('python'),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('ruff');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);

      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'Python files detected, but ruff binary is missing on PATH or .venv/bin.'
          )
        );
      }

      const pyFiles = graph.targetFiles.filter((f) => f.endsWith('.py'));
      if (pyFiles.length === 0) {
        return {
          adapterId: 'ruff',
          findings: [],
          unverifiedChecks: [],
          status: {
            id: 'ruff',
            name: 'Ruff',
            binary: 'ruff',
            license: adapter.license,
            licenseTier: adapter.licenseTier,
            category: adapter.category,
            emitsCategories: adapter.emitsCategories,
            assessedCategories: [],
            available: true,
            resolvedPath: resolved.command,
            executionClass: 'static-read',
            importance: 'recommended',
            applicable: true,
            ran: true,
            durationMs: 0,
            findingsCount: 0,
          },
        };
      }

      const args = [
        ...resolved.prefixArgs,
        'check',
        '--output-format',
        'json',
        '--select',
        'S,B,ASYNC',
        ...pyFiles.slice(0, 300),
      ];
      const res = await execBinary(resolved.command, args, graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];
      let parsedOk = false;

      try {
        if (res.stdout.trim()) {
          try {
            const parsed = JSON.parse(res.stdout) as Array<{
              code?: string;
              message?: string;
              filename?: string;
              location?: { row?: number; column?: number };
              end_location?: { row?: number };
            }>;
            parsedOk = true;
            for (const item of parsed) {
              const code = item.code ?? 'RUFF';
              const relPath = path.relative(graph.rootDir, item.filename ?? '').replace(/\\/g, '/');
              const line = item.location?.row ?? 1;
              const meta = classifyRuffRule(code);
              findings.push({
                id: `RUFF-${code}-${relPath}:${line}`,
                ruleId: `ruff:${code}`,
                title: `${code}: ${item.message ?? 'Python rule violation'}`,
                description: item.message ?? 'Ruff static analysis finding.',
                category: meta.category,
                severity: meta.severity,
                confidence: 0.9,
                path: relPath || '.',
                line,
                endLine: item.end_location?.row ?? line,
                findingClass: meta.findingClass,
                dedupKey: '',
                detectedBy: ['ruff'],
                remediation: `Resolve Ruff rule ${code} in ${relPath}.`,
              });
            }
          } catch {
            // ignore malformed JSON
          }
        }
      } catch {
        // ignore
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'ruff',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'ruff',
          name: 'Ruff',
          binary: 'ruff',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Reliability & Tests', 'Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'ruff did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'pip-audit',
    name: 'pip-audit',
    binary: 'pip-audit',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 35000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Install pip-audit (`uv tool install pip-audit` or `pip install pip-audit`) or run via `uvx pip-audit`',
    isApplicable: (graph) =>
      graph.languages.includes('python') &&
      Boolean(
        graph.manifests.requirementsTxt ||
          graph.manifests.pyprojectToml ||
          graph.allFiles.some((f) => /^(requirements.*\.txt|pyproject\.toml|poetry\.lock|uv\.lock)$/i.test(f))
      ),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('pip-audit');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);

      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'Python dependencies detected, but pip-audit binary is not installed.'
          )
        );
      }

      const reqFile = graph.allFiles.find((f) => /^requirements.*\.txt$/i.test(f));
      const args = [...resolved.prefixArgs, '-f', 'json'];
      if (reqFile) {
        args.push('-r', reqFile);
      }

      const res = await execBinary(resolved.command, args, graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];
      const manifestPath = reqFile ?? 'pyproject.toml';
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as
            | Array<{
                name?: string;
                version?: string;
                vulns?: Array<{ id?: string; fix_versions?: string[]; description?: string }>;
              }>
            | {
                dependencies?: Array<{
                  name?: string;
                  version?: string;
                  vulns?: Array<{ id?: string; fix_versions?: string[]; description?: string }>;
                }>;
              };
          parsedOk = true;
          const deps = Array.isArray(parsed) ? parsed : parsed.dependencies ?? [];
          for (const dep of deps) {
            const pkgName = dep.name ?? 'package';
            const pkgVer = dep.version ?? '';
            for (const v of dep.vulns ?? []) {
              const vulnId = v.id ?? 'PYSEC';
              findings.push({
                id: `PIPAUDIT-${vulnId}-${pkgName}`,
                ruleId: `pip-audit:${vulnId}`,
                title: `${vulnId}: ${pkgName}@${pkgVer}`,
                description: v.description?.slice(0, 220) || `Known Python vulnerability ${vulnId} in ${pkgName}.`,
                category: 'Security & Secrets',
                severity: 'high',
                confidence: 0.92,
                path: manifestPath,
                line: 1,
                findingClass: `cve:${vulnId}`,
                dedupKey: '',
                detectedBy: ['pip-audit'],
                remediation: v.fix_versions?.length
                  ? `Upgrade ${pkgName} to ${v.fix_versions[0]} or later.`
                  : `Review advisory ${vulnId} for ${pkgName}.`,
              });
            }
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'pip-audit',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'pip-audit',
          name: 'pip-audit',
          binary: 'pip-audit',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(
                adapter,
                resolved,
                res,
                'pip-audit did not produce valid JSON output'
              ),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'govulncheck',
    name: 'govulncheck',
    binary: 'govulncheck',
    license: 'BSD-3-Clause',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Install govulncheck (`go install golang.org/x/vuln/cmd/govulncheck@latest`)',
    isApplicable: (graph) =>
      graph.languages.includes('go') && Boolean(graph.manifests.goMod || graph.allFiles.includes('go.mod')),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('govulncheck');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'Go module detected, but govulncheck binary not found in PATH or ~/go/bin.'
          )
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-format', 'json', './...'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const rawFindings: Finding[] = [];
      const byCveMod = new Map<string, { finding: Finding; count: number }>();
      const osvMeta = new Map<string, { summary?: string; aliases?: string[] }>();
      let parsedOk = false;

      // govulncheck emits a stream of JSON objects
      const chunks = res.stdout.split(/\n(?=\{)/);
      for (const chunk of chunks) {
        const trimmed = chunk.trim();
        if (!trimmed) continue;
        try {
          const obj = JSON.parse(trimmed) as {
            osv?: { id?: string; summary?: string; aliases?: string[] };
            finding?: {
              osv?: string;
              trace?: Array<{
                module?: string;
                version?: string;
                position?: { filename?: string; line?: number };
              }>;
            };
          };
          parsedOk = true;
          if (obj.osv?.id) {
            osvMeta.set(obj.osv.id, { summary: obj.osv.summary, aliases: obj.osv.aliases });
          }
          if (obj.finding?.osv) {
            const osvId = obj.finding.osv;
            const meta = osvMeta.get(osvId);
            const cve = meta?.aliases?.find((a) => a.startsWith('CVE-')) ?? osvId;
            const traceFrame = obj.finding.trace?.find((t) => t.position?.filename) ?? obj.finding.trace?.[0];
            const relPath = traceFrame?.position?.filename
              ? traceFrame.position.filename.replace(/\\/g, '/')
              : 'go.mod';
            const line = traceFrame?.position?.line ?? 1;
            const mod = traceFrame?.module ?? 'go-module';
            const groupKey = `${cve}|${mod}`;
            const existing = byCveMod.get(groupKey);
            if (existing) {
              existing.count++;
            } else {
              byCveMod.set(groupKey, {
                count: 1,
                finding: {
                  id: `GOVULN-${cve}-${mod}`,
                  ruleId: `govulncheck:${cve}`,
                  title: `${cve}: reachable Go vulnerability in ${mod}`,
                  description: meta?.summary || `govulncheck found reachable call path to ${cve}.`,
                  category: 'Security & Secrets',
                  severity: 'high',
                  confidence: 0.96,
                  path: relPath,
                  line,
                  findingClass: `cve:${cve}`,
                  dedupKey: '',
                  detectedBy: ['govulncheck'],
                  remediation: `Upgrade ${mod} in go.mod to a patched version addressing ${cve}.`,
                },
              });
            }
          }
        } catch {
          // ignore non-JSON lines
        }
      }
      for (const { finding, count } of byCveMod.values()) {
        if (count > 1) {
          finding.description = `${finding.description} (${count} reachable call sites grouped into one advisory.)`;
        }
        rawFindings.push(finding);
      }
      const findings = rawFindings;

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'govulncheck',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'govulncheck',
          name: 'govulncheck',
          binary: 'govulncheck',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(
                adapter,
                resolved,
                res,
                'govulncheck did not produce valid JSON output'
              ),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'gosec',
    name: 'gosec',
    binary: 'gosec',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Auth & Access Control', 'Database & Data Safety'],
    installHint: 'Install gosec (`brew install gosec` or `go install github.com/securego/gosec/v2/cmd/gosec@latest`)',
    isApplicable: (graph) => graph.languages.includes('go'),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('gosec');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'Go source files detected, but gosec binary not found in PATH or ~/go/bin.'
          )
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-fmt', 'json', '-quiet', './...'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      const diffScoped = isDiffScoped(graph, options);
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            Issues?: Array<{
              severity?: string;
              confidence?: string;
              cwe?: { id?: string; ID?: string };
              rule_id?: string;
              details?: string;
              file?: string;
              line?: string | number;
              code?: string;
            }>;
            issues?: Array<{
              severity?: string;
              confidence?: string;
              cwe?: { id?: string; ID?: string };
              rule_id?: string;
              details?: string;
              file?: string;
              line?: string | number;
              code?: string;
            }>;
          };
          parsedOk = true;
          for (const issue of parsed.Issues ?? parsed.issues ?? []) {
            const relPath = path.relative(graph.rootDir, path.resolve(graph.rootDir, issue.file ?? '')).replace(/\\/g, '/');
            if (isPathIgnored(relPath, config.ignore)) continue;
            if (diffScoped && !graph.targetFiles.includes(relPath)) continue;
            const ruleId = issue.rule_id ?? 'G000';
            const sevRaw = (issue.severity ?? 'MEDIUM').toLowerCase();
            const severity: Severity =
              sevRaw === 'high' ? 'high' : sevRaw === 'medium' ? 'medium' : 'low';
            const confRaw = (issue.confidence ?? 'MEDIUM').toLowerCase();
            const confidence = confRaw === 'high' ? 0.92 : confRaw === 'medium' ? 0.78 : 0.65;
            const line = Number.parseInt(String(issue.line ?? '1'), 10) || 1;
            const cweId = issue.cwe?.ID ?? issue.cwe?.id;
            const category =
              ruleId === 'G201' || ruleId === 'G202'
                ? 'Database & Data Safety'
                : ruleId === 'G402' || ruleId === 'G101'
                  ? 'Security & Secrets'
                  : standardizeCategory('', ruleId);

            findings.push({
              id: `GOSEC-${ruleId}-${relPath}:${line}`,
              ruleId: `gosec:${ruleId}`,
              title: `${ruleId}: ${issue.details ?? 'Go security finding'}`,
              description: issue.details ?? `gosec triggered rule ${ruleId}.`,
              category,
              severity,
              confidence,
              path: relPath || '.',
              line,
              snippet: issue.code?.trim().slice(0, 180),
              findingClass: cweId ? `cwe-${cweId}` : `gosec:${ruleId}`,
              dedupKey: '',
              detectedBy: ['gosec'],
              remediation: `Resolve gosec ${ruleId} in ${relPath}:${line}.`,
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'gosec',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'gosec',
          name: 'gosec',
          binary: 'gosec',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? (adapter.emitsCategories ?? ['Security & Secrets', 'Database & Data Safety']) : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'gosec did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'opengrep',
    name: 'Opengrep',
    binary: 'opengrep',
    license: 'LGPL-2.1',
    licenseTier: 'copyleft-cli',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 60000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Auth & Access Control', 'Database & Data Safety'],
    installHint: 'Install opengrep (`curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash`)',
    isApplicable: (graph) =>
      graph.languages.some((l) => ['typescript', 'javascript', 'python', 'go'].includes(l)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('opengrep');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'opengrep binary not found on PATH; OSS multi-language SAST skipped.'
          )
        );
      }

      const cfg = resolveOpengrepConfig(graph, config, options);
      if (!cfg.configArg) {
        return {
          adapterId: 'opengrep',
          findings: [],
          unverifiedChecks: [
            {
              id: 'UNV-ADAPTER-OPENGREP',
              check: 'Opengrep (Security & Secrets)',
              category: 'Security & Secrets',
              reason: cfg.blockedReason ?? 'Opengrep requires an explicit --config ruleset.',
              howToVerify: 'Pass --opengrep-config <path-to-rules-or-pack> or add .opengrep.yml.',
              source: 'adapter:opengrep',
            },
          ],
          status: {
            id: 'opengrep',
            name: adapter.name,
            binary: adapter.binary,
            license: adapter.license,
            licenseTier: adapter.licenseTier,
            category: adapter.category,
            emitsCategories: adapter.emitsCategories,
            assessedCategories: [],
            available: true,
            resolvedPath: resolved.command,
            resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
            outcome: 'skipped',
            coverageSlot: 'sast-taint',
            executionClass: 'static-read',
            importance: 'optional',
            applicable: true,
            ran: false,
            skippedReason: cfg.blockedReason,
          },
        };
      }

      const targets =
        graph.targetFiles.length > 0 && graph.targetFiles.length < 150
          ? graph.targetFiles
          : ['.'];
      const excludeArgs = collectIgnoreExcludes(config).flatMap((ex) => ['--exclude', ex]);

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'scan', '--config', cfg.configArg, '--json', '--quiet', ...excludeArgs, ...targets],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            results?: Array<{
              check_id?: string;
              path?: string;
              start?: { line?: number };
              end?: { line?: number };
              extra?: { severity?: string; message?: string; lines?: string; metadata?: { cwe?: string[] | string } };
            }>;
          };
          parsedOk = true;
          for (const r of parsed.results ?? []) {
            const relPath = (r.path ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
            if (isPathIgnored(relPath, config.ignore)) continue;
            const line = r.start?.line ?? 1;
            const checkId = r.check_id ?? 'opengrep-rule';
            const rawTail = checkId.split('.').slice(-1)[0] ?? checkId;
            const humanTitle = rawTail
              .replace(/[-_]+/g, ' ')
              .replace(/\b\w/g, (ch) => ch.toUpperCase());
            const messageText = (r.extra?.message ?? 'Opengrep SAST finding.').trim();
            const cweRaw = r.extra?.metadata?.cwe;
            const cwe = Array.isArray(cweRaw) ? cweRaw[0] : cweRaw;
            findings.push({
              id: `OG-${checkId}-${relPath}:${line}`,
              ruleId: `opengrep:${checkId}`,
              title: humanTitle,
              description: messageText,
              category: standardizeCategory('', checkId),
              severity: mapSemgrepSeverity(r.extra?.severity),
              confidence: 0.9,
              path: relPath,
              line,
              endLine: r.end?.line ?? line,
              snippet: r.extra?.lines?.trim().slice(0, 200),
              findingClass: cwe ? String(cwe).split(':')[0].toLowerCase() : `sast:${checkId}`,
              dedupKey: '',
              detectedBy: ['opengrep'],
              remediation: messageText,
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'opengrep',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'opengrep',
          name: 'Opengrep',
          binary: 'opengrep',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? (adapter.emitsCategories ?? ['Security & Secrets']) : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'opengrep did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'semgrep',
    name: 'Semgrep',
    binary: 'semgrep',
    license: 'LGPL-2.1 (engine) / Semgrep Rules v1.0',
    licenseTier: 'source-available-local-only',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 60000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Auth & Access Control', 'Database & Data Safety'],
    installHint: 'Install semgrep (`uv tool install semgrep` or `pip install semgrep`) or run via `uvx semgrep`',
    isApplicable: (graph) =>
      graph.languages.some((l) => ['typescript', 'javascript', 'python', 'go'].includes(l)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('semgrep');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'semgrep binary not found; AST/taint SAST patterns were skipped.'
          )
        );
      }

      const targets =
        graph.targetFiles.length > 0 && graph.targetFiles.length < 150
          ? graph.targetFiles
          : ['.'];

      const args = [
        ...resolved.prefixArgs,
        'scan',
        '--config',
        'auto',
        '--json',
        '--quiet',
        '--metrics=off',
        ...targets,
      ];
      const res = await execBinary(resolved.command, args, graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];
      const unverifiedChecks: UnverifiedCheck[] = [];
      let parsedOk = false;

      if (res.timedOut || res.spawnError) {
        unverifiedChecks.push({
          id: 'UNV-SEMGREP-EXEC',
          check: 'Semgrep SAST Scan',
          category: 'Security & Secrets',
          reason: res.timedOut ? 'semgrep timed out.' : `semgrep failed: ${res.spawnError}`,
          howToVerify: 'Run `semgrep scan --config auto .` manually.',
          source: 'adapter:semgrep',
        });
      } else if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            results?: Array<{
              check_id?: string;
              path?: string;
              start?: { line?: number };
              end?: { line?: number };
              extra?: {
                severity?: string;
                message?: string;
                lines?: string;
                metadata?: { cwe?: string[] | string };
              };
            }>;
          };
          parsedOk = true;
          for (const r of parsed.results ?? []) {
            const relPath = (r.path ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
            if (isPathIgnored(relPath, config.ignore)) continue;
            const line = r.start?.line ?? 1;
            const checkId = r.check_id ?? 'semgrep-rule';
            const cweRaw = r.extra?.metadata?.cwe;
            const cwe = Array.isArray(cweRaw) ? cweRaw[0] : cweRaw;
            const findingClass = checkId.toLowerCase().includes('secret')
              ? 'hardcoded-secret'
              : cwe
                ? String(cwe).split(':')[0].toLowerCase()
                : `sast:${checkId}`;
            findings.push({
              id: `SG-${checkId}-${relPath}:${line}`,
              ruleId: `semgrep:${checkId}`,
              title: checkId.split('.').slice(-2).join('.'),
              description: r.extra?.message ?? 'Semgrep SAST finding.',
              category: standardizeCategory('', checkId),
              severity: mapSemgrepSeverity(r.extra?.severity),
              confidence: 0.9,
              path: relPath,
              line,
              endLine: r.end?.line ?? line,
              snippet: r.extra?.lines?.trim().slice(0, 200),
              findingClass,
              dedupKey: '',
              detectedBy: ['semgrep'],
              remediation: r.extra?.message ?? 'Review Semgrep rule guidance and remediate.',
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'semgrep',
        findings,
        unverifiedChecks,
        status: {
          id: 'semgrep',
          name: 'Semgrep',
          binary: 'semgrep',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? (adapter.emitsCategories ?? ['Security & Secrets']) : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'semgrep did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'osv-scanner',
    name: 'OSV-Scanner',
    binary: 'osv-scanner',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 35000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Install osv-scanner (`brew install osv-scanner` or `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`)',
    isApplicable: (graph) =>
      graph.allFiles.some((f) =>
        /package-lock\.json|pnpm-lock\.yaml|yarn\.lock|requirements\.txt|poetry\.lock|uv\.lock|go\.mod|Cargo\.lock/i.test(f)
      ),
    isRequired: (graph) => graph.allFiles.some((f) => /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|go\.mod|Cargo\.lock)$/i.test(f)),
    run: async (graph, config, options) => {
      const adapter = getAdapter('osv-scanner');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          adapter.isRequired?.(graph) ? 'required' : 'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'osv-scanner binary not found; lockfile CVE scan was skipped.'
          )
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'scan', 'source', '--format', 'json', '-r', '.'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            results?: Array<{
              source?: { path?: string };
              packages?: Array<{
                package?: { name?: string; version?: string };
                vulnerabilities?: Array<{
                  id?: string;
                  aliases?: string[];
                  summary?: string;
                  database_specific?: { severity?: string };
                }>;
              }>;
            }>;
          };
          parsedOk = true;
          for (const result of parsed.results ?? []) {
            const srcPath = path.relative(graph.rootDir, result.source?.path ?? '.').replace(/\\/g, '/') || '.';
            if (isPathIgnored(srcPath, config.ignore)) continue;
            for (const pkg of result.packages ?? []) {
              const pkgName = pkg.package?.name ?? 'dependency';
              const pkgVer = pkg.package?.version ?? '';
              for (const v of pkg.vulnerabilities ?? []) {
                const vulnId = v.aliases?.find((a) => a.startsWith('CVE-')) ?? v.id ?? 'OSV';
                const sevRaw = (v.database_specific?.severity ?? 'MEDIUM').toUpperCase();
                const severity: Severity =
                  sevRaw === 'CRITICAL' ? 'critical' : sevRaw === 'HIGH' ? 'high' : 'medium';
                findings.push({
                  id: `OSV-${vulnId}-${pkgName}`,
                  ruleId: `osv:${vulnId}`,
                  title: `${vulnId}: ${pkgName}@${pkgVer}`,
                  description: v.summary ?? `Known advisory ${vulnId} in ${pkgName}.`,
                  category: 'Security & Secrets',
                  severity,
                  confidence: 0.94,
                  path: srcPath,
                  line: 1,
                  findingClass: `cve:${vulnId}`,
                  dedupKey: '',
                  detectedBy: ['osv-scanner'],
                  remediation: `Upgrade ${pkgName} to a patched release addressing ${vulnId}.`,
                });
              }
            }
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk && res.exitCode !== 127;
      return {
        adapterId: 'osv-scanner',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'osv-scanner',
          name: 'OSV-Scanner',
          binary: 'osv-scanner',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: adapter.isRequired?.(graph) ? 'required' : 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(
                adapter,
                resolved,
                res,
                'osv-scanner did not produce valid JSON output'
              ),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'trivy',
    name: 'Trivy',
    binary: 'trivy',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Operations & Distribution'],
    installHint: 'Install trivy (`brew install trivy`)',
    isApplicable: (graph) =>
      Boolean(graph.hasContainersOrIaC) ||
      graph.allFiles.some((f) =>
        /package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements\.txt|poetry\.lock|uv\.lock|go\.mod|Dockerfile/i.test(f)
      ),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('trivy');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'trivy binary not found; filesystem CVE/IaC scan was skipped.'
          )
        );
      }

      const skipDirs = collectIgnoreExcludes(config).filter((e) => !e.includes('*'));
      const trivyArgs = [
        ...resolved.prefixArgs,
        'fs',
        '--format',
        'json',
        '--quiet',
        '--scanners',
        'vuln,misconfig',
        ...(skipDirs.length > 0 ? ['--skip-dirs', skipDirs.join(',')] : []),
        '.',
      ];
      const res = await execBinary(
        resolved.command,
        trivyArgs,
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            Results?: Array<{
              Target?: string;
              Vulnerabilities?: Array<{
                VulnerabilityID?: string;
                PkgName?: string;
                InstalledVersion?: string;
                FixedVersion?: string;
                Severity?: string;
                Title?: string;
              }>;
              Misconfigurations?: Array<{
                ID?: string;
                AVDID?: string;
                Title?: string;
                Description?: string;
                Message?: string;
                Resolution?: string;
                Severity?: string;
                Status?: string;
                CauseMetadata?: { StartLine?: number };
              }>;
            }>;
          };
          parsedOk = true;
          for (const result of parsed.Results ?? []) {
            const target = (result.Target ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
            if (isPathIgnored(target, config.ignore)) continue;
            for (const v of result.Vulnerabilities ?? []) {
              const sev = (v.Severity ?? 'MEDIUM').toLowerCase();
              const mapped: Severity =
                sev === 'critical' ? 'critical' : sev === 'high' ? 'high' : sev === 'medium' ? 'medium' : 'low';
              if (mapped === 'low') continue;
              const vulnId = v.VulnerabilityID ?? 'CVE';
              findings.push({
                id: `TRIVY-${vulnId}-${v.PkgName ?? 'pkg'}`,
                ruleId: `trivy:${vulnId}`,
                title: `${vulnId}: ${v.PkgName}@${v.InstalledVersion}`,
                description: v.Title ?? `Known vulnerability in ${v.PkgName}.`,
                category: 'Security & Secrets',
                severity: mapped,
                confidence: 0.92,
                path: target,
                line: 1,
                findingClass: `cve:${vulnId}`,
                dedupKey: '',
                detectedBy: ['trivy'],
                remediation: v.FixedVersion
                  ? `Upgrade ${v.PkgName} to ${v.FixedVersion}.`
                  : `Audit ${v.PkgName} usage for mitigation.`,
              });
            }

            for (const m of result.Misconfigurations ?? []) {
              if (m.Status === 'PASS') continue;
              const sev = (m.Severity ?? 'MEDIUM').toLowerCase();
              const mapped: Severity =
                sev === 'critical' ? 'critical' : sev === 'high' ? 'high' : sev === 'medium' ? 'medium' : 'low';
              const misconfigId = m.AVDID ?? m.ID ?? 'MISCONFIG';
              const line = m.CauseMetadata?.StartLine ?? 1;
              findings.push({
                id: `TRIVY-${misconfigId}-${target}:${line}`,
                ruleId: `trivy:${misconfigId}`,
                title: `${misconfigId}: ${m.Title ?? 'Container/IaC misconfiguration'}`,
                description: m.Message ?? m.Description ?? `Trivy flagged IaC misconfiguration ${misconfigId}.`,
                category: 'Operations & Distribution',
                severity: mapped,
                confidence: 0.91,
                path: target,
                line,
                findingClass: `iac:${misconfigId}`,
                dedupKey: '',
                detectedBy: ['trivy'],
                remediation: m.Resolution ?? `Resolve Trivy rule ${misconfigId} in ${target}.`,
              });
            }
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'trivy',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'trivy',
          name: 'Trivy',
          binary: 'trivy',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk
            ? graph.hasContainersOrIaC
              ? ['Security & Secrets', 'Operations & Distribution']
              : ['Security & Secrets']
            : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'trivy did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'osv-native',
    name: 'OSV.dev (native)',
    binary: 'osv-native',
    builtin: true,
    coverageSlot: 'sca-lockfile',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'network-probe',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Built-in two-step OSV.dev lookup (querybatch + vulns/{id} CVSS hydration); requires network access unless --offline.',
    isApplicable: (graph) =>
      graph.allFiles.some((f) =>
        /package-lock\.json|package\.json|pnpm-lock\.ya?ml|yarn\.lock|requirements\.txt|pyproject\.toml|poetry\.lock|uv\.lock|go\.mod|Cargo\.lock/i.test(f)
      ),
    isRequired: () => false,
    run: async (graph, _config, options) => {
      const adapter = getAdapter('osv-native');
      const startedAt = Date.now();
      const result = await scanOsvNative(graph, {
        fetchImpl: globalThis.fetch,
        offline: options.offline,
        includeDev: options.includeDev,
      });
      const durationMs = Date.now() - startedAt;

      const findings: Finding[] = result.findings.map((f) => ({
        ...f,
        dedupKey: '',
        detectedBy: ['osv-native'],
      }));

      const ranOk = result.status === 'ok';
      const assessedCategories = ranOk ? ['Security & Secrets'] : [];
      const failureReason =
        result.error ??
        (result.status === 'offline'
          ? 'OSV.dev API unreachable or --offline enabled.'
          : 'OSV.dev native scanner failed.');

      const unverifiedChecks: UnverifiedCheck[] = ranOk
        ? []
        : [
            {
              id: 'UNV-ADAPTER-OSV-NATIVE',
              check: 'OSV.dev Native Dependency CVE Lookup',
              category: 'Security & Secrets',
              reason: failureReason,
              howToVerify:
                result.status === 'offline'
                  ? 'Run online without --offline, or install osv-scanner for local DB scanning.'
                  : 'Retry scan or install osv-scanner to verify dependency advisories.',
              source: 'adapter:osv-native',
            },
          ];

      return {
        adapterId: 'osv-native',
        findings,
        unverifiedChecks,
        status: {
          id: 'osv-native',
          name: 'OSV.dev (native)',
          binary: 'osv-native',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories,
          available: result.status !== 'offline',
          resolutionTier: 'builtin',
          outcome: result.status === 'error' ? 'failed' : result.status,
          coverageSlot: 'sca-lockfile',
          resolvedPath: 'builtin://osv-dev',
          executionClass: 'network-probe',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : failureReason,
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'bearer',
    name: 'Bearer',
    binary: 'bearer',
    license: 'Elastic License 2.0 (ELv2)',
    licenseTier: 'source-available-local-only',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Privacy & Compliance',
    emitsCategories: ['Privacy & Compliance'],
    installHint: 'Install bearer (`brew install bearer/tap/bearer` or `go install github.com/Bearer/bearer@latest`; local CLI only)',
    isApplicable: (graph) => graph.surfaces.authDb.active || graph.surfaces.aiLlm.active,
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('bearer');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'bearer binary not found; AST dataflow PII leak scan was skipped.'
          )
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'scan', '.', '--format', 'json', '--quiet', '--exit-code', '0'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            critical?: Array<{ id?: string; title?: string; description?: string; filename?: string; line_number?: number; cwe_ids?: string[] }>;
            high?: Array<{ id?: string; title?: string; description?: string; filename?: string; line_number?: number; cwe_ids?: string[] }>;
            medium?: Array<{ id?: string; title?: string; description?: string; filename?: string; line_number?: number; cwe_ids?: string[] }>;
            low?: Array<{ id?: string; title?: string; description?: string; filename?: string; line_number?: number; cwe_ids?: string[] }>;
            findings?: Array<{
              id?: string;
              title?: string;
              description?: string;
              severity?: string;
              filename?: string;
              line_number?: number;
              location?: { file?: string; line?: number; snippet?: string };
              cwe_ids?: string[];
            }>;
          };
          parsedOk = true;

          for (const sevKey of ['critical', 'high', 'medium', 'low'] as const) {
            for (const item of parsed[sevKey] ?? []) {
              const relPath = (item.filename ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
              if (isPathIgnored(relPath, config.ignore)) continue;
              const line = item.line_number ?? 1;
              findings.push({
                id: `BEARER-${item.id ?? 'RULE'}-${relPath}:${line}`,
                ruleId: `bearer:${item.id ?? 'rule'}`,
                title: item.title ?? 'Bearer dataflow finding',
                description: item.description ?? 'Sensitive dataflow finding.',
                category: 'Privacy & Compliance',
                severity: sevKey,
                confidence: 0.88,
                path: relPath,
                line,
                findingClass: item.cwe_ids?.[0] ? `cwe-${item.cwe_ids[0].replace(/^CWE-/i, '')}` : `bearer:${item.id}`,
                dedupKey: '',
                detectedBy: ['bearer'],
                remediation: 'Sanitize, redact, or encrypt sensitive data before external sink.',
              });
            }
          }

          for (const item of parsed.findings ?? []) {
            const relPath = (item.location?.file ?? item.filename ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
            if (isPathIgnored(relPath, config.ignore)) continue;
            const line = item.location?.line ?? item.line_number ?? 1;
            const sevRaw = (item.severity ?? 'medium').toLowerCase();
            const severity: Severity =
              sevRaw === 'critical' ? 'critical' : sevRaw === 'high' ? 'high' : sevRaw === 'low' ? 'low' : 'medium';
            findings.push({
              id: `BEARER-${item.id ?? 'RULE'}-${relPath}:${line}`,
              ruleId: `bearer:${item.id ?? 'rule'}`,
              title: item.title ?? 'Bearer dataflow finding',
              description: item.description ?? 'Sensitive dataflow finding.',
              category: 'Privacy & Compliance',
              severity,
              confidence: 0.88,
              path: relPath,
              line,
              snippet: item.location?.snippet?.trim().slice(0, 180),
              findingClass: item.cwe_ids?.[0] ? `cwe-${item.cwe_ids[0].replace(/^CWE-/i, '')}` : `bearer:${item.id}`,
              dedupKey: '',
              detectedBy: ['bearer'],
              remediation: 'Sanitize, redact, or encrypt sensitive data before external sink.',
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'bearer',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'bearer',
          name: 'Bearer',
          binary: 'bearer',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Privacy & Compliance'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'bearer did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'tsc',
    name: 'TypeScript Compiler',
    binary: 'tsc',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 30000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installHint: 'Install typescript (`npm i -D typescript`) or run via `npx --yes -p typescript tsc`',
    isApplicable: (graph) =>
      graph.languages.includes('typescript') && graph.allFiles.includes('tsconfig.json'),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('tsc');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'tsc binary not found in node_modules/.bin or PATH; typechecking skipped.'
          )
        );
      }

      const hasDepsInstalled = (() => {
        if (!graph.manifests.packageJson) return true;
        const p = graph.manifests.packageJson as Record<string, unknown>;
        const depCount =
          Object.keys((p.dependencies as Record<string, unknown> | undefined) ?? {}).length +
          Object.keys((p.devDependencies as Record<string, unknown> | undefined) ?? {}).length;
        if (depCount === 0) return true;
        return fs.existsSync(path.join(graph.rootDir, 'node_modules'));
      })();
      if (!hasDepsInstalled) {
        return {
          adapterId: 'tsc',
          findings: [],
          unverifiedChecks: [
            {
              id: 'UNV-TSC-NO-NODE-MODULES',
              check: 'TypeScript Compiler (node_modules missing)',
              category: 'Reliability & Tests',
              reason: 'package.json declares dependencies, but node_modules/ is not installed; skipping tsc to avoid fake TS2307 blockers.',
              howToVerify: 'Run `npm ci` (or `pnpm install`), then re-run `npx berry-check .`.',
              source: 'adapter:tsc',
            },
          ],
          status: {
            id: 'tsc',
            name: 'TypeScript Compiler',
            binary: 'tsc',
            license: adapter.license,
            licenseTier: adapter.licenseTier,
            category: adapter.category,
            emitsCategories: adapter.emitsCategories,
            assessedCategories: [],
            available: true,
            resolvedPath: resolved.command,
            executionClass: 'static-read',
            importance: 'recommended',
            applicable: true,
            ran: false,
            skippedReason: 'node_modules/ not installed (run npm ci before typechecking)',
          },
        };
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '--noEmit', '--pretty', 'false'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      const combined = `${res.stdout}\n${res.stderr}`;

      for (const rawLine of combined.split(/\r?\n/)) {
        const match = rawLine.match(/^(.+?)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$/);
        if (match) {
          const [, file, lineStr, , tsCode, msg] = match;
          const relPath = path.relative(graph.rootDir, path.resolve(graph.rootDir, file)).replace(/\\/g, '/');
          const line = Number(lineStr) || 1;
          findings.push({
            id: `TSC-${tsCode}-${relPath}:${line}`,
            ruleId: `tsc:${tsCode}`,
            title: `${tsCode}: TypeScript compilation error`,
            description: msg.trim(),
            category: 'Reliability & Tests',
            severity: 'high',
            confidence: 1.0,
            path: relPath,
            line,
            findingClass: `type-error:${tsCode}`,
            dedupKey: '',
            detectedBy: ['tsc'],
            remediation: `Fix TypeScript error ${tsCode} at ${relPath}:${line}.`,
          });
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && (res.exitCode === 0 || findings.length > 0);
      return {
        adapterId: 'tsc',
        findings: findings.slice(0, 50),
        unverifiedChecks: [],
        status: {
          id: 'tsc',
          name: 'TypeScript Compiler',
          binary: 'tsc',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Reliability & Tests'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'tsc failed to execute typecheck'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'npm-audit',
    name: 'npm audit',
    binary: 'npm',
    license: 'Artistic-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Ensure npm is installed alongside package-lock.json',
    isApplicable: (graph) => graph.allFiles.includes('package-lock.json'),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('npm-audit');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['audit', '--json', '--omit=dev'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout) as {
                vulnerabilities?: Record<string, { severity?: string; via?: unknown[]; fixAvailable?: boolean | object }>;
                error?: { summary?: string };
              };
              if (!parsed.error) {
                for (const [pkg, info] of Object.entries(parsed.vulnerabilities ?? {})) {
                  const sev = (info.severity ?? 'low').toLowerCase();
                  if (sev !== 'critical' && sev !== 'high') continue;
                  findings.push({
                    id: `NPM-AUDIT-${pkg}`,
                    ruleId: 'npm-audit:vulnerability',
                    title: `Vulnerable dependency: ${pkg} (${sev})`,
                    description: `npm audit reported a ${sev} severity advisory in production dependency "${pkg}".`,
                    category: 'Security & Secrets',
                    severity: sev === 'critical' ? 'critical' : 'high',
                    confidence: 0.9,
                    path: 'package-lock.json',
                    line: 1,
                    findingClass: `npm-vuln-${pkg}`,
                    dedupKey: '',
                    detectedBy: ['npm-audit'],
                    remediation: info.fixAvailable ? `Run npm audit fix or upgrade ${pkg}.` : `Review advisory for ${pkg}.`,
                  });
                }
              }
            }
          } catch {
            // ignore offline/network error
          }
          return findings;
        },
        assessedCategories: ['Security & Secrets'],
      });
    },
  },
  {
    id: 'pnpm-audit',
    name: 'pnpm audit',
    binary: 'pnpm',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Install pnpm (`corepack enable pnpm` or `npm i -g pnpm`) or run via `npx --yes pnpm`',
    isApplicable: (graph) => graph.allFiles.includes('pnpm-lock.yaml'),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('pnpm-audit');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(adapter, allowFallback, 'pnpm-lock.yaml found, but pnpm binary is missing.')
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'audit', '--json', '--prod'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      try {
        if (res.stdout.trim()) {
          const parsed = JSON.parse(res.stdout) as {
            advisories?: Record<string, {
              id?: number;
              module_name?: string;
              severity?: string;
              title?: string;
              recommendation?: string;
              cves?: string[];
            }>;
          };
          if (parsed.advisories) {
            parsedOk = true;
            for (const adv of Object.values(parsed.advisories)) {
              const sev = (adv.severity ?? 'low').toLowerCase();
              if (sev !== 'critical' && sev !== 'high') continue;
              const pkg = adv.module_name ?? 'dependency';
              const cve = adv.cves?.[0] ?? `PNPM-${adv.id ?? pkg}`;
              findings.push({
                id: `PNPM-AUDIT-${cve}-${pkg}`,
                ruleId: 'pnpm-audit:vulnerability',
                title: `Vulnerable dependency: ${pkg} (${sev})`,
                description: adv.title || `pnpm audit reported a ${sev} advisory in "${pkg}".`,
                category: 'Security & Secrets',
                severity: sev === 'critical' ? 'critical' : 'high',
                confidence: 0.9,
                path: 'pnpm-lock.yaml',
                line: 1,
                findingClass: `cve:${cve}`,
                dedupKey: '',
                detectedBy: ['pnpm-audit'],
                remediation: adv.recommendation || `Upgrade ${pkg} in pnpm-lock.yaml.`,
              });
            }
          }
        }
      } catch {
        // ignore
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'pnpm-audit',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'pnpm-audit',
          name: 'pnpm audit',
          binary: 'pnpm',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'Offline or pnpm audit registry unavailable'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'mcp-scan',
    name: 'snyk-agent-scan (mcp-scan)',
    binary: 'snyk-agent-scan',
    altBinaries: ['snyk-agent-scan', 'mcp-scan'],
    coverageSlot: 'mcp-security',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 30000,
    category: 'MCP & Tool Boundaries',
    emitsCategories: ['MCP & Tool Boundaries'],
    installHint: 'Install snyk-agent-scan (`uv tool install snyk-agent-scan`) or legacy mcp-scan (`pip install mcp-scan`)',
    isApplicable: (graph) =>
      graph.surfaces.mcp.active &&
      Boolean(graph.manifests.mcpJson || graph.allFiles.some((f) => /(^|\/)\.?mcp\.json$/i.test(f))),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('mcp-scan');
      const { resolved, allowFallback, resolvedBinaryName } = await resolveAdapterExec(
        adapter,
        graph,
        config,
        options
      );

      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'MCP manifest detected, but snyk-agent-scan (mcp-scan) binary is not installed.'
          )
        );
      }

      const mcpFile = graph.allFiles.find((f) => /(^|\/)\.?mcp\.json$/i.test(f)) ?? '.mcp.json';
      const isLegacyMcpScan =
        resolvedBinaryName === 'mcp-scan' ||
        /mcp-scan/i.test(resolved.command) ||
        resolved.prefixArgs.some((a) => /mcp-scan/i.test(a));
      const invokeArgs = isLegacyMcpScan
        ? [...resolved.prefixArgs, 'scan', '--json', mcpFile]
        : [...resolved.prefixArgs, '--json', mcpFile];
      const res = await execBinary(
        resolved.command,
        invokeArgs,
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          type McpIssue = {
            id?: string;
            code?: string;
            title?: string;
            message?: string;
            description?: string;
            remediation?: string;
            severity?: string;
            tool?: string;
            server?: string;
          };
          const parsed = JSON.parse(res.stdout) as
            | {
                issues?: McpIssue[];
                servers?: Array<{ name?: string; issues?: McpIssue[] }>;
              }
            | Record<string, { servers?: Array<{ name?: string; issues?: McpIssue[] }>; issues?: McpIssue[] }>;

          parsedOk = true;
          const collected: McpIssue[] = [];
          if (Array.isArray((parsed as { issues?: McpIssue[] }).issues)) {
            collected.push(...((parsed as { issues?: McpIssue[] }).issues ?? []));
          }
          if (Array.isArray((parsed as { servers?: Array<{ name?: string; issues?: McpIssue[] }> }).servers)) {
            for (const srv of (parsed as { servers?: Array<{ name?: string; issues?: McpIssue[] }> }).servers ?? []) {
              for (const issue of srv.issues ?? []) {
                collected.push({ ...issue, server: issue.server ?? srv.name });
              }
            }
          }
          for (const [key, val] of Object.entries(parsed)) {
            if (key === 'issues' || key === 'servers' || key === 'summary' || key === 'scan_metadata') continue;
            if (val && typeof val === 'object' && !Array.isArray(val)) {
              const entry = val as { servers?: Array<{ name?: string; issues?: McpIssue[] }>; issues?: McpIssue[] };
              for (const issue of entry.issues ?? []) collected.push(issue);
              for (const srv of entry.servers ?? []) {
                for (const issue of srv.issues ?? []) {
                  collected.push({ ...issue, server: issue.server ?? srv.name });
                }
              }
            }
          }

          for (const issue of collected) {
            const code = issue.code ?? issue.id ?? 'MCP-SCAN';
            const sevRaw = (issue.severity ?? 'high').toLowerCase();
            const severity: Severity =
              sevRaw === 'critical' ? 'critical' : sevRaw === 'medium' ? 'medium' : sevRaw === 'low' ? 'low' : 'high';
            const targetName = issue.tool ?? issue.server ?? 'server';
            findings.push({
              id: `MCPSCAN-${code}-${targetName}`,
              ruleId: `mcp-scan:${code}`,
              title:
                issue.title ??
                (issue.tool
                  ? `${code} in MCP tool "${issue.tool}"`
                  : issue.server
                    ? `${code} in MCP server "${issue.server}"`
                    : `MCP security issue (${code})`),
              description:
                issue.description ??
                issue.message ??
                'mcp-scan flagged a potential tool poisoning or prompt injection risk.',
              category: 'MCP & Tool Boundaries',
              severity,
              confidence: 0.9,
              path: mcpFile,
              line: 1,
              findingClass: `mcp:${code}`,
              dedupKey: '',
              detectedBy: ['mcp-scan'],
              remediation:
                issue.remediation ??
                'Audit MCP tool descriptions, pin server versions, and sanitize untrusted arguments.',
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'mcp-scan',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'mcp-scan',
          name: adapter.name,
          binary: resolvedBinaryName ?? adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['MCP & Tool Boundaries'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          coverageSlot: 'mcp-security',
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, `${adapter.name} did not produce valid JSON output`),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'pytest',
    name: 'Pytest',
    binary: 'pytest',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'code-exec',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installHint: 'Install pytest (`uv tool install pytest` or `pip install pytest`) in .venv or PATH',
    isApplicable: (graph) =>
      graph.languages.includes('python') &&
      graph.allFiles.some((f) => /(^|\/)test_.*\.py$|_test\.py$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('pytest');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!options.exec) {
        return {
          adapterId: 'pytest',
          findings: [],
          unverifiedChecks: [
            {
              id: 'UNV-EXEC-PYTEST',
              check: 'Python Test Suite (pytest)',
              category: 'Reliability & Tests',
              reason: 'Python test files found, but code-executing runners are skipped without --exec.',
              howToVerify: 'npx berry-check . --exec',
              source: 'adapter:pytest',
            },
          ],
          status: {
            id: 'pytest',
            name: 'Pytest',
            binary: 'pytest',
            license: adapter.license,
            licenseTier: adapter.licenseTier,
            category: adapter.category,
            emitsCategories: adapter.emitsCategories,
            assessedCategories: [],
            available: Boolean(resolved),
            resolvedPath: resolved?.command,
            executionClass: 'code-exec',
            importance: 'recommended',
            applicable: true,
            ran: false,
            skippedReason: 'Requires --exec flag',
          },
        };
      }
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(adapter, allowFallback, 'pytest binary not found.')
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-q'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      const fallbackFailedToRun =
        resolved.viaFallback &&
        res.exitCode !== 0 &&
        !res.timedOut &&
        !/failed|passed|error in|no tests ran/i.test(`${res.stdout}\n${res.stderr}`);

      if (res.exitCode !== 0 && !res.timedOut && !res.spawnError && !fallbackFailedToRun) {
        findings.push({
          id: 'PYTEST-FAILED',
          ruleId: 'pytest:failure',
          title: 'Pytest suite failed',
          description: (res.stdout || res.stderr).slice(-800).trim() || 'One or more pytest tests failed.',
          category: 'Reliability & Tests',
          severity: 'high',
          confidence: 1.0,
          path: '.',
          line: 1,
          findingClass: 'test-failure:pytest',
          dedupKey: '',
          detectedBy: ['pytest'],
          remediation: 'Fix failing Python unit/integration tests before shipping.',
        });
      }

      const ranOk = !res.timedOut && !res.spawnError && !fallbackFailedToRun;
      return {
        adapterId: 'pytest',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'pytest',
          name: 'Pytest',
          binary: 'pytest',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Reliability & Tests'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'code-exec',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'pytest execution failed'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'promptfoo',
    name: 'Promptfoo',
    binary: 'promptfoo',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'network-probe',
    supportsDiff: false,
    defaultTimeoutMs: 90000,
    category: 'AI Cost & Agent Safety',
    emitsCategories: ['AI Cost & Agent Safety'],
    installHint: 'Install promptfoo (`npm i -g promptfoo`) or run via `npx --yes promptfoo`',
    isApplicable: (graph) =>
      graph.surfaces.aiLlm.active &&
      graph.allFiles.some((f) => /promptfooconfig\.(ya?ml|json|js|ts)$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('promptfoo');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);

      if (!options.exec) {
        return {
          adapterId: 'promptfoo',
          findings: [],
          unverifiedChecks: [
            {
              id: 'UNV-EXEC-PROMPTFOO',
              check: 'Promptfoo LLM Eval & Red-Team Suite',
              category: 'AI Cost & Agent Safety',
              reason: 'Promptfoo config detected, but live LLM evals require --exec to avoid unexpected API spend.',
              howToVerify: 'npx berry-check . --exec',
              source: 'adapter:promptfoo',
            },
          ],
          status: {
            id: 'promptfoo',
            name: 'Promptfoo',
            binary: 'promptfoo',
            license: adapter.license,
            licenseTier: adapter.licenseTier,
            category: adapter.category,
            emitsCategories: adapter.emitsCategories,
            assessedCategories: [],
            available: Boolean(resolved),
            resolvedPath: resolved?.command,
            executionClass: 'network-probe',
            importance: 'recommended',
            applicable: true,
            ran: false,
            skippedReason: 'Requires --exec flag',
          },
        };
      }

      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(adapter, allowFallback, 'promptfoo binary not found.')
        );
      }

      const tmpOut = path.join(os.tmpdir(), `berrycheck-promptfoo-${Date.now()}.json`);
      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'eval', '--no-progress-bar', '-o', tmpOut],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      try {
        if (fs.existsSync(tmpOut)) {
          const parsed = JSON.parse(fs.readFileSync(tmpOut, 'utf8')) as {
            results?: { stats?: { failures?: number; errors?: number } };
          };
          parsedOk = true;
          const failures = parsed.results?.stats?.failures ?? 0;
          const errors = parsed.results?.stats?.errors ?? 0;
          if (failures > 0 || errors > 0 || res.exitCode === 100) {
            findings.push({
              id: 'PROMPTFOO-EVAL-FAIL',
              ruleId: 'promptfoo:eval-failure',
              title: `Promptfoo evaluation failed (${failures} failures, ${errors} errors)`,
              description: 'One or more LLM safety assertions or red-team checks failed.',
              category: 'AI Cost & Agent Safety',
              severity: 'high',
              confidence: 0.95,
              path: 'promptfooconfig.yaml',
              line: 1,
              findingClass: 'llm-eval-failure',
              dedupKey: '',
              detectedBy: ['promptfoo'],
              remediation: 'Inspect failing Promptfoo assertions and harden system prompts or guardrails.',
            });
          }
        }
      } catch {
        // ignore malformed JSON
      } finally {
        try {
          if (fs.existsSync(tmpOut)) fs.unlinkSync(tmpOut);
        } catch {
          // ignore
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'promptfoo',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'promptfoo',
          name: 'Promptfoo',
          binary: 'promptfoo',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['AI Cost & Agent Safety'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'network-probe',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'promptfoo did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'garak',
    name: 'Garak (hitlog parser)',
    binary: 'garak',
    coverageSlot: 'ai-eval',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'network-probe',
    supportsDiff: false,
    defaultTimeoutMs: 120000,
    category: 'AI Cost & Agent Safety',
    emitsCategories: ['AI Cost & Agent Safety'],
    installHint: 'Generates .hitlog.jsonl externally (`pip install garak`); BerryCheck parses existing hitlog artifacts.',
    isApplicable: (graph) =>
      graph.surfaces.aiLlm.active &&
      graph.allFiles.some((f) => f.endsWith('.hitlog.jsonl')),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('garak');
      const { resolved, resolutionTier } = await resolveAdapterExec(adapter, graph, config, options);
      const hitlogs = graph.allFiles.filter((f) => f.endsWith('.hitlog.jsonl'));
      const findings: Finding[] = [];

      for (const logRel of hitlogs) {
        const content = fs.readFileSync(path.join(graph.rootDir, logRel), 'utf8');
        const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
        if (lines.length > 0) {
          findings.push({
            id: `GARAK-HITS-${logRel}`,
            ruleId: 'garak:vulnerability-hits',
            title: `Garak hitlog contains ${lines.length} vulnerability hit(s)`,
            description: `Garak exits 0 even on hits; ${logRel} recorded ${lines.length} jailbreak/leakage hits.`,
            category: 'AI Cost & Agent Safety',
            severity: 'high',
            confidence: 0.92,
            path: logRel,
            line: 1,
            findingClass: 'llm-garak-hits',
            dedupKey: '',
            detectedBy: ['garak'],
            remediation: 'Review Garak hitlog probes and add input/output guardrails before release.',
            cwe: 'CWE-1427',
            owasp: ['LLM01:2025'],
          });
        }
      }

      return {
        adapterId: 'garak',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'garak',
          name: adapter.name,
          binary: 'garak',
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: hitlogs.length > 0 ? ['AI Cost & Agent Safety'] : [],
          available: hitlogs.length > 0 || Boolean(resolved),
          resolutionTier: hitlogs.length > 0 ? 'builtin' : resolutionTier,
          outcome: hitlogs.length > 0 ? 'ok' : 'skipped',
          coverageSlot: 'ai-eval',
          resolvedPath: resolved?.command,
          executionClass: 'network-probe',
          importance: 'optional',
          applicable: hitlogs.length > 0,
          ran: hitlogs.length > 0,
          skippedReason: hitlogs.length === 0 ? 'No .hitlog.jsonl artifact present (parser-only adapter)' : undefined,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'agents-shipgate',
    name: 'agents-shipgate',
    binary: 'agents-shipgate',
    coverageSlot: 'mcp-security',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 30000,
    category: 'MCP & Tool Boundaries',
    emitsCategories: ['MCP & Tool Boundaries', 'Security & Secrets'],
    installHint: 'Install agents-shipgate (`uv tool install agents-shipgate` or `pip install agents-shipgate`)',
    isApplicable: (graph) =>
      graph.surfaces.mcp.active ||
      graph.allFiles.some((f) => /(?:^|\/)(?:\.?mcp\.json|server\.json|openapi\.(?:ya?ml|json))$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('agents-shipgate');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'optional',
          buildMissingReason(
            adapter,
            allowFallback,
            'MCP or OpenAPI contract detected, but agents-shipgate binary is not installed.'
          )
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'scan', '--json', '.'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            findings?: Array<{
              id?: string;
              ruleId?: string;
              title?: string;
              message?: string;
              description?: string;
              severity?: string;
              file?: string;
              path?: string;
              line?: number;
              remediation?: string;
            }>;
            issues?: Array<{
              id?: string;
              code?: string;
              title?: string;
              message?: string;
              severity?: string;
              file?: string;
              line?: number;
              remediation?: string;
            }>;
          };
          parsedOk = true;
          const items = [...(parsed.findings ?? []), ...(parsed.issues ?? [])];
          for (const item of items) {
            const relPath = (item.file ?? (item as { path?: string }).path ?? '.').replace(/\\/g, '/').replace(/^\.\//, '');
            if (isPathIgnored(relPath, config.ignore)) continue;
            const code = (item as { ruleId?: string; code?: string }).ruleId ?? (item as { code?: string }).code ?? item.id ?? 'SHIPGATE';
            const sevRaw = (item.severity ?? 'high').toLowerCase();
            const severity: Severity =
              sevRaw === 'critical' ? 'critical' : sevRaw === 'medium' ? 'medium' : sevRaw === 'low' ? 'low' : 'high';
            const line = item.line ?? 1;
            findings.push({
              id: `SHIPGATE-${code}-${relPath}:${line}`,
              ruleId: `agents-shipgate:${code}`,
              title: item.title ?? item.message ?? `Agent/MCP gate issue (${code})`,
              description: (item as { description?: string }).description ?? item.message ?? `agents-shipgate flagged ${code}.`,
              category: 'MCP & Tool Boundaries',
              severity,
              confidence: 0.9,
              path: relPath || '.',
              line,
              findingClass: `mcp:${code}`,
              dedupKey: '',
              detectedBy: ['agents-shipgate'],
              remediation: item.remediation ?? 'Review tool manifest permissions, schemas, and auth bindings.',
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'agents-shipgate',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'agents-shipgate',
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['MCP & Tool Boundaries'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          coverageSlot: 'mcp-security',
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'agents-shipgate did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'cargo-audit',
    name: 'cargo-audit',
    binary: 'cargo-audit',
    coverageSlot: 'sca-lockfile',
    license: 'MIT OR Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 35000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    installHint: 'Install cargo-audit (`cargo install cargo-audit --locked`)',
    isApplicable: (graph) =>
      graph.languages.includes('rust') &&
      graph.allFiles.some((f) => /(^|\/)Cargo\.lock$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('cargo-audit');
      const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          'recommended',
          buildMissingReason(
            adapter,
            allowFallback,
            'Rust Cargo.lock detected, but cargo-audit binary is missing.'
          )
        );
      }

      const res = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'audit', '--json'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      const lockFile = graph.allFiles.find((f) => /(^|\/)Cargo\.lock$/i.test(f)) ?? 'Cargo.lock';
      let parsedOk = false;

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as {
            vulnerabilities?: {
              list?: Array<{
                advisory?: { id?: string; title?: string; description?: string; cvss?: string };
                package?: { name?: string; version?: string };
                versions?: { patched?: string[] };
              }>;
            };
          };
          parsedOk = true;
          for (const item of parsed.vulnerabilities?.list ?? []) {
            const vulnId = item.advisory?.id ?? 'RUSTSEC';
            const pkgName = item.package?.name ?? 'crate';
            const pkgVer = item.package?.version ?? '';
            const patched = item.versions?.patched ?? [];
            findings.push({
              id: `CARGOAUDIT-${vulnId}-${pkgName}`,
              ruleId: `cargo-audit:${vulnId}`,
              title: `${vulnId}: ${pkgName}@${pkgVer}${item.advisory?.title ? ` (${item.advisory.title})` : ''}`,
              description: item.advisory?.description?.slice(0, 220) ?? `RustSec advisory ${vulnId} in ${pkgName}.`,
              category: 'Security & Secrets',
              severity: 'high',
              confidence: 0.94,
              path: lockFile,
              line: 1,
              findingClass: `cve:${vulnId}`,
              rootCauseKey: `cve:${pkgName}@${pkgVer}:${lockFile}`,
              dedupKey: '',
              detectedBy: ['cargo-audit'],
              remediation: patched.length > 0 ? `Upgrade ${pkgName} to ${patched[0]}.` : `Review RustSec advisory ${vulnId} for ${pkgName}.`,
            });
          }
        } catch {
          // ignore malformed JSON
        }
      }

      const ranOk = !res.timedOut && !res.spawnError && parsedOk;
      return {
        adapterId: 'cargo-audit',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'cargo-audit',
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolvedPath: resolved.command,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk
            ? undefined
            : buildFailureSkippedReason(adapter, resolved, res, 'cargo-audit did not produce valid JSON output'),
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'eslint',
    name: 'ESLint',
    binary: 'eslint',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 60000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests', 'Security & Secrets'],
    installHint: 'Install eslint (`npm i -D eslint`) or run via `npx --yes eslint@9.9.1`.',
    isApplicable: (graph) => graph.allFiles.some((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('eslint');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['--format', 'json', '.'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              for (const file of parsed) {
                const fpath = file.filePath ?? file.file ?? '.';
                for (const problem of file.messages ?? []) {
                  findings.push({
                    id: `ESLINT-${problem.ruleId}-${fpath}:${problem.line}`,
                    ruleId: `eslint:${problem.ruleId ?? 'unknown'}`,
                    title: `ESLint ${problem.ruleId}: ${problem.message}`,
                    description: problem.message,
                    category: problem.severity === 2 ? 'Security & Secrets' : 'Reliability & Tests',
                    severity: problem.severity === 2 ? 'high' : 'medium',
                    confidence: 0.9,
                    path: fpath,
                    line: Number(problem.line) || 1,
                    findingClass: `eslint-${problem.ruleId ?? 'unknown'}`,
                    dedupKey: '',
                    detectedBy: ['eslint'],
                    remediation: `Fix ESLint ${problem.ruleId} in ${fpath}.`,
                  });
                }
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Reliability & Tests', 'Security & Secrets'],
      });
    },
  },
  {
    id: 'cspell',
    name: 'cspell',
    binary: 'cspell',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Operations & Distribution',
    emitsCategories: ['Operations & Distribution'],
    installHint: 'Install cspell (`npm i -D cspell`) or run via `npx --yes cspell@8.15.2`.',
    isApplicable: (graph) => graph.allFiles.some((f) => /\.(md|txt|json|yaml|yml|ts|tsx|js|jsx|py|go|rs)$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('cspell');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['--format', 'json', '--no-progress', '.'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              const files = parsed.files ?? parsed;
              const fileList = Array.isArray(files) ? files : Object.values(files);
              for (const file of fileList) {
                const fpath = file.file ?? file.path ?? '.';
                for (const issue of file.textIssues ?? file.issues ?? []) {
                  findings.push({
                    id: `CSPELL-${issue.word}-${fpath}:${issue.line}`,
                    ruleId: 'cspell:misspelling',
                    title: `cspell: unknown word "${issue.word}"`,
                    description: `Unknown word: ${issue.word}`,
                    category: 'Operations & Distribution',
                    severity: 'low',
                    confidence: 0.85,
                    path: fpath,
                    line: Number(issue.line) || 1,
                    findingClass: 'cspell-misspelling',
                    dedupKey: '',
                    detectedBy: ['cspell'],
                    remediation: `Add "${issue.word}" to cspell dictionary or correct spelling.`,
                  });
                }
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Operations & Distribution'],
      });
    },
  },
  {
    id: 'markdownlint-cli2',
    name: 'markdownlint-cli2',
    binary: 'markdownlint-cli2',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 30000,
    category: 'Operations & Distribution',
    emitsCategories: ['Operations & Distribution'],
    installHint: 'Install markdownlint-cli2 (`npm i -D markdownlint-cli2`) or run via `npx --yes markdownlint-cli2@0.14.0`.',
    isApplicable: (graph) => graph.allFiles.some((f) => f.endsWith('.md')),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('markdownlint-cli2');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['--format', 'json', '.'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              for (const file of parsed) {
                const fpath = file.fileName ?? file.file ?? '.';
                for (const problem of file.problems ?? []) {
                  findings.push({
                    id: `MARKDOWNLINT-${problem.ruleNames?.join(',') ?? 'unknown'}-${fpath}:${problem.lineNumber}`,
                    ruleId: `markdownlint:${problem.ruleNames?.[0] ?? 'unknown'}`,
                    title: `markdownlint: ${problem.ruleNames?.join(', ') ?? 'unknown'}`,
                    description: problem.problem ?? 'Markdown lint issue',
                    category: 'Operations & Distribution',
                    severity: 'low',
                    confidence: 0.9,
                    path: fpath,
                    line: Number(problem.lineNumber) || 1,
                    findingClass: `markdownlint-${problem.ruleNames?.[0] ?? 'unknown'}`,
                    dedupKey: '',
                    detectedBy: ['markdownlint-cli2'],
                    remediation: `Fix markdownlint issue in ${fpath}.`,
                  });
                }
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Operations & Distribution'],
      });
    },
  },
  {
    id: 'knip',
    name: 'knip',
    binary: 'knip',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installHint: 'Install knip (`npm i -D knip`) or run via `npx --yes knip@5.9.1`.',
    isApplicable: (graph) => graph.allFiles.some((f) => /package\.json$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('knip');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['--format', 'json'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              const deps = parsed.dependencies ?? parsed.unusedDependencies ?? [];
              for (const dep of deps) {
                findings.push({
                  id: `KNIP-${dep.name ?? dep}-package.json:1`,
                  ruleId: 'knip:unused-dependency',
                  title: `knip: unused dependency "${dep.name ?? dep}"`,
                  description: `Unused dependency: ${dep.name ?? dep}`,
                  category: 'Reliability & Tests',
                  severity: 'low',
                  confidence: 0.8,
                  path: 'package.json',
                  line: 1,
                  findingClass: 'knip-unused-dependency',
                  dedupKey: '',
                  detectedBy: ['knip'],
                  remediation: `Remove unused dependency "${dep.name ?? dep}".`,
                });
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Reliability & Tests'],
      });
    },
  },
  {
    id: 'mypy',
    name: 'mypy',
    binary: 'mypy',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 120000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installHint: 'Install mypy (`uv tool install mypy || pip install mypy`) or run via `uvx mypy@1.11.2`.',
    isApplicable: (graph) => graph.allFiles.some((f) => f.endsWith('.py')),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('mypy');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['--json', '.'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              for (const item of parsed) {
                findings.push({
                  id: `MYPY-${item.code}-${item.file}:${item.line}`,
                  ruleId: `mypy:${item.code}`,
                  title: `mypy ${item.code}: ${item.message}`,
                  description: item.message,
                  category: 'Reliability & Tests',
                  severity: item.severity === 'error' ? 'high' : 'medium',
                  confidence: 0.9,
                  path: item.file ?? '.',
                  line: Number(item.line) || 1,
                  findingClass: `mypy-${item.code}`,
                  dedupKey: '',
                  detectedBy: ['mypy'],
                  remediation: `Fix mypy ${item.code} in ${item.file}.`,
                });
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Reliability & Tests'],
      });
    },
  },
  {
    id: 'deptry',
    name: 'deptry',
    binary: 'deptry',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installHint: 'Install deptry (`uv tool install deptry || pip install deptry`) or run via `uvx deptry@0.12.0`.',
    isApplicable: (graph) => graph.allFiles.some((f) => /(pyproject\.toml|setup\.py|requirements\.txt)$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('deptry');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['--output-format', 'json', '.'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              for (const issue of parsed) {
                findings.push({
                  id: `DEPTRY-${issue.code}-pyproject.toml:1`,
                  ruleId: `deptry:${issue.code}`,
                  title: `deptry ${issue.code}: ${issue.message}`,
                  description: issue.message,
                  category: 'Reliability & Tests',
                  severity: 'medium',
                  confidence: 0.85,
                  path: issue.file ?? 'pyproject.toml',
                  line: Number(issue.line) || 1,
                  findingClass: `deptry-${issue.code}`,
                  dedupKey: '',
                  detectedBy: ['deptry'],
                  remediation: `Fix deptry ${issue.code} dependency issue.`,
                });
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Reliability & Tests'],
      });
    },
  },
  {
    id: 'staticcheck',
    name: 'staticcheck',
    binary: 'staticcheck',
    license: 'BSD-3-Clause',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 120000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installHint: 'Install staticcheck (`go install honnef.co/go/tools/cmd/staticcheck@latest`) or run via `go run honnef.co/go/tools/cmd/staticcheck@v0.4.8`.',
    isApplicable: (graph) => graph.allFiles.some((f) => f.endsWith('.go')),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('staticcheck');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['-f', 'json', './...'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              for (const item of parsed) {
                findings.push({
                  id: `STATICCHECK-${item.id}-${item.pos?.filename ?? 'go.mod'}:${item.pos?.line ?? 1}`,
                  ruleId: `staticcheck:${item.id}`,
                  title: `staticcheck ${item.id}: ${item.msg}`,
                  description: item.msg,
                  category: 'Reliability & Tests',
                  severity: 'medium',
                  confidence: 0.9,
                  path: item.pos?.filename ?? 'go.mod',
                  line: Number(item.pos?.line) || 1,
                  findingClass: `staticcheck-${item.id}`,
                  dedupKey: '',
                  detectedBy: ['staticcheck'],
                  remediation: `Fix staticcheck ${item.id} in ${item.pos?.filename}.`,
                });
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Reliability & Tests'],
      });
    },
  },
  {
    id: 'syft',
    name: 'Syft',
    binary: 'syft',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 120000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Operations & Distribution'],
    installHint: 'Install syft (`brew install syft || go install github.com/anchore/syft/cmd/syft@latest`).',
    isApplicable: (graph) => graph.allFiles.some((f) => /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|requirements\.txt|poetry\.lock|uv\.lock|go\.mod|Cargo\.lock)$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = getAdapter('syft');
      return runStandardAdapter({
        adapter,
        graph,
        config,
        options,
        args: () => ['dir', '.', '-o', 'cyclonedx-json', '--file', '-'],
        parse: (stdout) => {
          const findings: Finding[] = [];
          try {
            if (stdout.trim()) {
              const parsed = JSON.parse(stdout);
              const components = parsed.components ?? [];
              for (const comp of components) {
                const vulns = comp.vulnerabilities ?? [];
                for (const v of vulns) {
                  findings.push({
                    id: `SYFT-${v.id ?? 'unknown'}-${comp.name ?? 'unknown'}`,
                    ruleId: `syft:${v.id ?? 'unknown'}`,
                    title: `Syft: ${v.id ?? 'vulnerability'} in ${comp.name ?? 'unknown'}`,
                    description: v.title ?? v.description ?? 'Vulnerability detected in dependency',
                    category: 'Security & Secrets',
                    severity: v.severity ? v.severity.toLowerCase() as Severity : 'medium',
                    confidence: 0.85,
                    path: comp.purl ?? comp.name ?? 'unknown',
                    line: 1,
                    findingClass: `syft-${v.id ?? 'unknown'}`,
                    dedupKey: '',
                    detectedBy: ['syft'],
                    remediation: `Upgrade ${comp.name ?? 'dependency'} to address ${v.id ?? 'vulnerability'}.`,
                  });
                }
              }
            }
          } catch {
            // ignore parse errors
          }
          return findings;
        },
        assessedCategories: ['Security & Secrets', 'Operations & Distribution'],
      });
    },
  },
  ...TIER2_EXTRA_ADAPTERS,
];

function adapterRequiresSurface(adapter: AdapterDescriptor): SurfaceName | null {
  switch (adapter.category) {
    case 'AI Cost & Agent Safety':
      return 'aiLlm';
    case 'MCP & Tool Boundaries':
      return 'mcp';
    case 'Billing & Revenue Integrity':
      return 'billing';
    case 'Database & Data Safety':
      return 'authDb';
    default:
      return null;
  }
}

function adapterMatchesCategoryFilter(
  adapter: AdapterDescriptor,
  selectedCategories: Set<string>
): boolean {
  if (selectedCategories.size === 0) return true;
  if (selectedCategories.has(adapter.category)) return true;
  return (adapter.emitsCategories ?? []).some((c) => selectedCategories.has(c));
}

function shouldSuppressMissingUnverified(
  adapter: AdapterDescriptor,
  graph: CapabilityGraph,
  ranIds: Set<string>,
  explicitAdapters: Set<string>
): boolean {
  // If user explicitly asked for this adapter via --adapter, always surface if missing.
  if (explicitAdapters.has(adapter.id)) return false;

  // Lockfile CVE slot: don't nag about osv-scanner or trivy if primary lockfile auditors already covered the repo
  if (adapter.id === 'osv-scanner') {
    if (adapter.isRequired?.(graph)) return false;
    const unhandledLockfile =
      graph.allFiles.some((f) => /yarn\.lock/i.test(f)) ||
      (graph.allFiles.some((f) => /Cargo\.lock/i.test(f)) && !ranIds.has('cargo-audit'));
    const coveredNpm = !graph.allFiles.includes('package-lock.json') || ranIds.has('npm-audit');
    const coveredPnpm = !graph.allFiles.includes('pnpm-lock.yaml') || ranIds.has('pnpm-audit');
    const coveredPy = !graph.languages.includes('python') || ranIds.has('pip-audit');
    const coveredGo = !graph.languages.includes('go') || ranIds.has('govulncheck');
    const coveredByNative = ranIds.has('osv-native');
    if ((!unhandledLockfile && coveredNpm && coveredPnpm && coveredPy && coveredGo) || coveredByNative) {
      return true;
    }
  }

  if (adapter.id === 'cargo-audit') {
    if (ranIds.has('osv-native') || ranIds.has('osv-scanner') || ranIds.has('trivy')) {
      return true;
    }
  }

  if (adapter.id === 'trivy') {
    if (graph.hasContainersOrIaC) return false;
    if (
      ranIds.has('osv-scanner') ||
      ranIds.has('npm-audit') ||
      ranIds.has('pnpm-audit') ||
      ranIds.has('pip-audit') ||
      ranIds.has('govulncheck') ||
      ranIds.has('cargo-audit') ||
      ranIds.has('osv-native')
    ) {
      return true;
    }
  }

  // SAST taint slot: do NOT suppress opengrep merely because ai-shipcheck ran on JS/TS
  // (js-readiness !== sast-taint). Only suppress when another taint SAST engine actually ran.
  if (adapter.id === 'semgrep') {
    if (ranIds.has('opengrep')) return true;
    // Semgrep is opt-in local-BYO; prefer opengrep in OSS/standard hints
    return true;
  }

  if (adapter.id === 'opengrep') {
    if (ranIds.has('semgrep')) return true;
    return false;
  }

  // C/C++ SAST slot: only warn once if neither clang-tidy nor cppcheck ran.
  if (adapter.id === 'clang-tidy' && ranIds.has('cppcheck')) {
    return true;
  }
  if (adapter.id === 'cppcheck' && ranIds.has('clang-tidy')) {
    return true;
  }

  // Bearer (legacy Cycode ELv2 opt-in) & snyk-agent-scan/mcp-scan/agents-shipgate are optional enhancers
  if (adapter.id === 'bearer' || adapter.id === 'mcp-scan' || adapter.id === 'agents-shipgate') {
    return true;
  }

  return false;
}

export async function runExternalAdapters(
  graph: CapabilityGraph,
  config: BerryConfig,
  options: CliOptions
): Promise<{
  findings: Finding[];
  unverifiedChecks: UnverifiedCheck[];
  statuses: AdapterStatus[];
}> {
  const licensePolicy: LicensePolicy = options.ossOnly
    ? 'oss-only'
    : config.licensePolicy ?? 'local-byo';

  const selectedCategories = new Set(options.categories ?? []);
  const selectedAdapters = new Set(options.adapters ?? []);

  const applicable = ADAPTER_REGISTRY.filter((adapter) => {
    if (config.adapters?.[adapter.id] === false) return false;
    if (!adapter.isApplicable(graph)) return false;
    const requiredSurface = adapterRequiresSurface(adapter);
    if (requiredSurface && !graph.surfaces[requiredSurface as SurfaceName].active) return false;
    if (!adapterMatchesCategoryFilter(adapter, selectedCategories)) return false;
    if (selectedAdapters.size > 0 && !selectedAdapters.has(adapter.id)) return false;
    return isAllowedByLicensePolicy(adapter.licenseTier, licensePolicy);
  });

  const results = await pLimit(
    applicable.map((adapter) => async () => {
      try {
        return await adapter.run(graph, config, options);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return makeMissingAdapterResult(adapter, 'optional', `Adapter crashed: ${msg}`);
      }
    }),
    MAX_CONCURRENT_ADAPTERS
  );

  const ranIds = new Set(
    results.filter((r) => r.status.ran).map((r) => r.adapterId)
  );

  const findings: Finding[] = [];
  const unverifiedChecks: UnverifiedCheck[] = [];
  const statuses: AdapterStatus[] = [];

  for (const adapter of ADAPTER_REGISTRY) {
    const res = results.find((r) => r.adapterId === adapter.id);
    if (res) {
      findings.push(...res.findings);
      const suppressMissing =
        !res.status.available &&
        !res.status.ran &&
        shouldSuppressMissingUnverified(adapter, graph, ranIds, selectedAdapters);
      if (!suppressMissing) {
        if (res.unverifiedChecks.length > 0) {
          unverifiedChecks.push(...res.unverifiedChecks);
        } else if (res.status.applicable && !res.status.ran && res.status.available) {
          unverifiedChecks.push({
            id: `UNV-ADAPTER-${adapter.id.toUpperCase()}`,
            check: `${adapter.name} (${standardizeCategory(adapter.category)})`,
            category: standardizeCategory(adapter.category),
            reason: res.status.skippedReason ?? `${adapter.name} did not complete successfully.`,
            howToVerify: adapter.installHint,
            source: `adapter:${adapter.id}`,
          });
        }
      }
      statuses.push(res.status);
    } else {
      const stackApplicable =
        adapter.isApplicable(graph) &&
        (!adapterRequiresSurface(adapter) || graph.surfaces[adapterRequiresSurface(adapter)!].active);
      const filteredOutByCli =
        (selectedAdapters.size > 0 && !selectedAdapters.has(adapter.id)) ||
        !adapterMatchesCategoryFilter(adapter, selectedCategories);
      const blockedByLicense =
        stackApplicable && !filteredOutByCli && !isAllowedByLicensePolicy(adapter.licenseTier, licensePolicy);

      const reason =
        config.adapters?.[adapter.id] === false
          ? 'Disabled in config'
          : filteredOutByCli
            ? 'Excluded by --adapter/--category filter'
            : blockedByLicense
              ? `Skipped under --oss-only policy (${adapter.license})`
              : 'Not applicable to repo stack';

      if (blockedByLicense && adapter.id === 'semgrep' && !ranIds.has('opengrep')) {
        unverifiedChecks.push({
          id: `UNV-LICENSE-${adapter.id.toUpperCase()}`,
          check: `${adapter.name} (${adapter.license})`,
          category: standardizeCategory(adapter.category),
          reason: `Adapter skipped because licensePolicy is "${licensePolicy}".`,
          howToVerify: 'Install opengrep for OSS-only SAST or omit --oss-only for local BYO execution.',
          source: `adapter:${adapter.id}`,
        });
      }

      statuses.push({
        id: adapter.id,
        name: adapter.name,
        binary: adapter.binary,
        license: adapter.license,
        licenseTier: adapter.licenseTier,
        licenseCategory: deriveLicenseCategory(adapter.licenseTier),
        category: adapter.category,
        emitsCategories: adapter.emitsCategories ?? [standardizeCategory(adapter.category)],
        assessedCategories: [],
        available: Boolean(resolveBinary(adapter.binary, graph.rootDir)),
        executionClass: adapter.executionClass,
        importance: 'optional',
        applicable: stackApplicable && !filteredOutByCli,
        ran: false,
        skippedReason: reason,
      });
    }
  }

  // --offline fail-closed: required adapters (gitleaks, osv-scanner for lockfile repos)
  // must be available or the scan hard-fails. This prevents silent supply-chain
  // coverage gaps on air-gapped CI.
  if (options?.offline) {
    for (const adapter of ADAPTER_REGISTRY) {
      if (!adapter.isRequired?.(graph)) continue;
      const res = results.find((r) => r.adapterId === adapter.id);
      const ran = res?.status.ran ?? false;
      if (!ran) {
        findings.push({
          id: `REQUIRED-ADAPTER-MISSING-${adapter.id.toUpperCase()}`,
          ruleId: `required-adapter:${adapter.id}`,
          title: `Required adapter "${adapter.id}" unavailable under --offline`,
          description: `${adapter.name} is a required supply-chain adapter for this repo but could not be resolved or executed under --offline. Install it locally or disable --offline.`,
          category: 'Security & Secrets',
          severity: 'critical',
          confidence: 1.0,
          path: '.',
          line: 1,
          findingClass: `required-adapter-${adapter.id}`,
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: `Install ${adapter.name} locally (${adapter.installHint}) or run without --offline.`,
        });
        unverifiedChecks.push({
          id: `UNV-REQUIRED-ADAPTER-${adapter.id.toUpperCase()}`,
          check: `${adapter.name} (required under --offline)`,
          category: standardizeCategory(adapter.category),
          reason: `${adapter.name} is required but unavailable under --offline.`,
          howToVerify: adapter.installHint,
          source: `adapter:${adapter.id}`,
        });
      }
    }
  }

  return { findings, unverifiedChecks, statuses };
}

export async function inspectAllAdapters(
  graph: CapabilityGraph,
  config?: BerryConfig,
  options?: Partial<CliOptions>
): Promise<AdapterStatus[]> {
  const effectiveConfig: BerryConfig = config ?? {
    version: '1',
    failOn: 'high',
    strict: false,
    licensePolicy: 'local-byo',
    allowNpx: true,
    ignore: [],
    timeouts: {},
    adapters: {},
  };
  const licensePolicy: LicensePolicy = options?.ossOnly
    ? 'oss-only'
    : effectiveConfig.licensePolicy ?? 'local-byo';
  const allowFallback =
    options?.allowNpx === false
      ? false
      : Boolean((options?.allowNpx ?? true) && effectiveConfig.allowNpx !== false);

  return Promise.all(
    ADAPTER_REGISTRY.map(async (adapter) => {
      const requiredSurface = adapterRequiresSurface(adapter);
      const stackApplicable =
        adapter.isApplicable(graph) &&
        (!requiredSurface || graph.surfaces[requiredSurface].active);
      const disabledByConfig = effectiveConfig.adapters?.[adapter.id] === false;
      const blockedByLicense = !isAllowedByLicensePolicy(adapter.licenseTier, licensePolicy);
      const applicable = stackApplicable && !disabledByConfig && !blockedByLicense;
      const required = adapter.isRequired ? adapter.isRequired(graph) : false;

      let resolutionTier: ResolutionTier = 'missing';
      let resolvedPath: string | undefined;
      let version: string | undefined;
      let outcome: AdapterStatus['outcome'] = 'skipped';

      if (adapter.builtin) {
        resolutionTier = 'builtin';
        resolvedPath = 'builtin://osv-dev';
        outcome = options?.offline ? 'offline' : 'ok';
      } else {
        const meta = getCatalogMeta(adapter);
        const candidates =
          adapter.altBinaries && adapter.altBinaries.length > 0
            ? adapter.altBinaries
            : [adapter.binary];

        // Tier 1: local PATH / project binaries
        for (const binName of candidates) {
          const local = resolveBinary(binName, graph.rootDir, { allowFallback: false });
          const localPath = typeof local === 'string' ? local : local?.command;
          if (localPath) {
            resolvedPath = localPath;
            resolutionTier = 'local';
            break;
          }
        }

        // Tier 2: verified binary cache (read-only probe, never downloads in doctor)
        if (!resolvedPath) {
          const pin = binaryPinFor(adapter.id);
          if (pin) {
            const cached = await resolveCachedBinary(pin, {
              offline: true,
              noDownload: true,
            });
            if (cached) {
              resolvedPath = cached;
              resolutionTier = 'cache';
            }
          }
        }

        // Tier 3: npx / uvx / pipx / go run fallback runtime
        if (!resolvedPath && allowFallback && meta.npxCommand) {
          const fb = resolveBinary(adapter.binary, graph.rootDir, {
            allowFallback: true,
            npxCommand: meta.npxCommand,
            fallbackCommands: meta.fallbackCommands,
          });
          if (fb && typeof fb !== 'string' && fb.viaFallback) {
            resolvedPath = fb.runnerCommand ?? fb.command;
            resolutionTier = 'fallback';
          }
        }

        if (resolutionTier === 'local' || resolutionTier === 'cache') {
          if (resolvedPath) {
            version = await probeVersion(resolvedPath, graph.rootDir);
          }
          outcome = 'ok';
        } else if (resolutionTier === 'fallback') {
          outcome = 'ok';
        }
      }

      const available =
        resolutionTier === 'builtin'
          ? !options?.offline
          : resolutionTier !== 'missing';

      let skippedReason: string | undefined;
      if (disabledByConfig) {
        skippedReason = 'Disabled in config';
      } else if (blockedByLicense && stackApplicable) {
        skippedReason = `Skipped under --oss-only policy (${adapter.license})`;
      } else if (!stackApplicable) {
        skippedReason = 'Not applicable to repo stack';
      } else if (adapter.builtin && options?.offline) {
        skippedReason = 'Skipped in --offline mode';
      } else if (
        adapter.id === 'opengrep' &&
        options?.ossOnly &&
        !options?.opengrepConfig &&
        !effectiveConfig.opengrepConfig &&
        !resolveBundledOpengrepRules()
      ) {
        skippedReason = 'Requires --opengrep-config under --oss-only';
      }

      return {
        id: adapter.id,
        name: adapter.name,
        binary: adapter.binary,
        license: adapter.license,
        licenseTier: adapter.licenseTier,
        licenseCategory: deriveLicenseCategory(adapter.licenseTier),
        category: adapter.category,
        emitsCategories: adapter.emitsCategories ?? [standardizeCategory(adapter.category)],
        coverageSlot: adapter.coverageSlot,
        available,
        resolutionTier,
        outcome,
        resolvedPath,
        version,
        executionClass: adapter.executionClass,
        importance: required ? 'required' : applicable ? 'recommended' : 'optional',
        applicable,
        ran: false,
        skippedReason,
      };
    })
  );
}
