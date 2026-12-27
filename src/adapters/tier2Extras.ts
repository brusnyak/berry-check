/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Modular Tier 2 External CLI Adapters:
 * - biome (MIT OR Apache-2.0): JS/TS/JSON correctness linting (when biome.json[c] exists)
 * - clippy (MIT OR Apache-2.0): Rust AST linter (when Cargo.toml exists)
 * - kubeconform (Apache-2.0): Kubernetes YAML OpenAPI schema validator
 * - hadolint (GPL-3.0, isolated subprocess only): Dockerfile linter
 * - shellcheck (GPL-3.0, isolated subprocess only): Bash/POSIX script analyzer
 */

import fs from 'node:fs';
import path from 'node:path';
import { execBinary, resolveBinary } from './runner.ts';
import type {
  AdapterDescriptor,
  AdapterRunResult,
  BerryConfig,
  CapabilityGraph,
  CliOptions,
  Finding,
  Severity,
  UnverifiedCheck,
} from '../types.ts';

function normalizeRel(rootDir: string, filePath: string): string {
  if (!filePath) return '.';
  return path.isAbsolute(filePath)
    ? path.relative(rootDir, filePath).replace(/\\/g, '/')
    : filePath.replace(/\\/g, '/').replace(/^\.\//, '');
}

function makeSkippedResult(
  adapter: AdapterDescriptor,
  reason: string,
  available: boolean,
  resolvedPath?: string,
  unverifiedChecks: UnverifiedCheck[] = []
): AdapterRunResult {
  return {
    adapterId: adapter.id,
    findings: [],
    unverifiedChecks,
    status: {
      id: adapter.id,
      name: adapter.name,
      binary: adapter.binary,
      license: adapter.license,
      licenseTier: adapter.licenseTier,
      licenseCategory:
        adapter.licenseTier === 'copyleft-cli'
          ? 'copyleft-cli-subprocess'
          : adapter.licenseTier === 'source-available-local-only'
            ? 'source-available-local-only'
            : 'permissive',
      category: adapter.category,
      emitsCategories: adapter.emitsCategories ?? [adapter.category],
      assessedCategories: [],
      available,
      resolvedPath,
      executionClass: adapter.executionClass,
      importance: 'optional',
      applicable: true,
      ran: false,
      skippedReason: reason,
    },
  };
}

function getTimeout(adapter: AdapterDescriptor, config: BerryConfig): number {
  return config.timeouts?.[adapter.id] ?? adapter.defaultTimeoutMs;
}

function isK8sYaml(relPath: string, rootDir?: string): boolean {
  if (
    !/(^|\/)(k8s|kubernetes|manifests|deploy)\/.*\.ya?ml$/i.test(relPath) ||
    /Chart\.yaml$|values.*\.ya?ml$/i.test(relPath)
  ) {
    return false;
  }
  if (!rootDir) return true;
  try {
    const raw = fs.readFileSync(path.join(rootDir, relPath), 'utf8').slice(0, 8192);
    return /^apiVersion:\s*\S+/m.test(raw) && /^kind:\s*\S+/m.test(raw);
  } catch {
    return false;
  }
}

function isDockerfile(relPath: string): boolean {
  return /(^|\/)Dockerfile(\.[^/]+)?$/i.test(relPath);
}

function isShellScript(relPath: string): boolean {
  return /\.sh$/i.test(relPath);
}

function mapHadolintSeverity(level?: string): Severity {
  const s = (level ?? '').toLowerCase();
  if (s === 'error') return 'high';
  if (s === 'warning') return 'medium';
  return 'low';
}

function mapShellcheckSeverity(level?: string): Severity {
  const s = (level ?? '').toLowerCase();
  if (s === 'error') return 'high';
  if (s === 'warning') return 'medium';
  return 'low';
}

function mapBiomeSeverity(raw?: string): Severity {
  const s = (raw ?? '').toLowerCase();
  if (s === 'fatal' || s === 'error') return 'medium';
  return 'low';
}

export const TIER2_EXTRA_ADAPTERS: AdapterDescriptor[] = [
  {
    id: 'biome',
    name: 'Biome',
    binary: 'biome',
    coverageSlot: 'js-readiness',
    license: 'MIT OR Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    npxCommand: 'npx --yes @biomejs/biome',
    installCommand: 'npm i -D @biomejs/biome',
    installHint: 'Install Biome (`npm i -D @biomejs/biome`)',
    isApplicable: (graph: CapabilityGraph) =>
      (graph.languages.includes('typescript') || graph.languages.includes('javascript')) &&
      graph.allFiles.some((f) => /(^|\/)biome\.jsonc?$/i.test(f)),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig, options: CliOptions) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'biome')!;
      const allowFallback =
        options.allowNpx === false ? false : Boolean(options.allowNpx || config.allowNpx);
      const resolved = resolveBinary('biome', graph.rootDir, {
        allowFallback,
        npxCommand: adapter.npxCommand,
      });
      if (!resolved) {
        return makeSkippedResult(adapter, 'biome not installed (run `npm i -D @biomejs/biome`)', false);
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'check', '--reporter=json', '--max-diagnostics=100', '.'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('{')) {
          const parsed = JSON.parse(raw) as {
            diagnostics?: Array<{
              category?: string;
              severity?: string;
              description?: string;
              message?: string;
              location?: { path?: { file?: string }; span?: [number, number] };
            }>;
          };
          parsedOk = true;
          for (const d of parsed.diagnostics ?? []) {
            const rel = normalizeRel(graph.rootDir, d.location?.path?.file ?? '.');
            const code = d.category ?? 'lint';
            const sev = mapBiomeSeverity(d.severity);
            const msg = d.description ?? d.message ?? `Biome diagnostic: ${code}`;
            findings.push({
              id: `BIOME-${code}-${findings.length}`,
              ruleId: `biome:${code}`,
              title: msg.slice(0, 120),
              description: msg,
              category: 'Reliability & Tests',
              severity: sev,
              confidence: 0.9,
              path: rel,
              line: 1,
              findingClass: `biome:${code}`,
              dedupKey: `${rel}:0:biome:${code}`,
              detectedBy: ['biome'],
              remediation: `Fix Biome rule \`${code}\` (run \`npx biome check --write ${rel}\`).`,
            });
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Reliability & Tests'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse JSON output',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'clippy',
    name: 'Clippy',
    binary: 'cargo',
    license: 'MIT OR Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'code-exec',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    installCommand: 'rustup component add clippy',
    installHint: 'Install Clippy (`rustup component add clippy`)',
    isApplicable: (graph: CapabilityGraph) =>
      graph.languages.includes('rust') && graph.allFiles.some((f) => /(^|\/)Cargo\.toml$/i.test(f)),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig, options: CliOptions) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'clippy')!;
      const resolved = resolveBinary('cargo', graph.rootDir, { allowFallback: false });
      if (!resolved) {
        return makeSkippedResult(adapter, 'cargo/clippy not installed', false);
      }
      if (!options.exec) {
        return makeSkippedResult(
          adapter,
          'Requires --exec flag (cargo clippy runs build scripts)',
          true,
          resolved.command
        );
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, 'clippy', '--no-deps', '--message-format=json', '--offline'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedLines = 0;
      for (const line of execRes.stdout.split(/\r?\n/)) {
        if (!line.trim().startsWith('{')) continue;
        try {
          const msg = JSON.parse(line) as {
            reason?: string;
            message?: {
              level?: string;
              message?: string;
              code?: { code?: string };
              spans?: Array<{ file_name?: string; line_start?: number }>;
            };
          };
          parsedLines++;
          if (msg.reason !== 'compiler-message' || !msg.message) continue;
          const level = (msg.message.level ?? '').toLowerCase();
          if (level !== 'error' && level !== 'warning') continue;
          const code = msg.message.code?.code ?? level;
          const span = msg.message.spans?.[0];
          const rel = normalizeRel(graph.rootDir, span?.file_name ?? 'Cargo.toml');
          const lineNo = span?.line_start ?? 1;
          findings.push({
            id: `CLIPPY-${code}-${findings.length}`,
            ruleId: `clippy:${code}`,
            title: (msg.message.message ?? `Clippy ${code}`).slice(0, 120),
            description: msg.message.message ?? `Clippy diagnostic ${code}`,
            category: 'Reliability & Tests',
            severity: level === 'error' ? 'high' : 'low',
            confidence: 0.95,
            path: rel,
            line: lineNo,
            findingClass: `clippy:${code}`,
            dedupKey: `${rel}:${Math.floor(lineNo / 5)}:clippy:${code}`,
            detectedBy: ['clippy'],
            remediation: `Resolve Clippy lint \`${code}\` in ${rel}:${lineNo}.`,
          });
        } catch {
          // ignore non-JSON lines
        }
      }

      const ranOk = parsedLines > 0 && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Reliability & Tests'] : [],
          available: true,
          resolutionTier: 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Clippy returned no JSON diagnostics',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'kubeconform',
    name: 'Kubeconform',
    binary: 'kubeconform',
    coverageSlot: 'iac',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 30000,
    category: 'Operations & Distribution',
    emitsCategories: ['Operations & Distribution'],
    npxCommand: 'go run github.com/yannh/kubeconform/cmd/kubeconform@latest',
    installCommand: 'brew install kubeconform || go install github.com/yannh/kubeconform/cmd/kubeconform@latest',
    installHint: 'Install Kubeconform (`brew install kubeconform`)',
    isApplicable: (graph: CapabilityGraph) => graph.allFiles.some((f) => isK8sYaml(f, graph.rootDir)),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig, options: CliOptions) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'kubeconform')!;
      const targets = graph.allFiles.filter((f) => isK8sYaml(f, graph.rootDir));
      const allowFallback =
        options.allowNpx === false ? false : Boolean(options.allowNpx || config.allowNpx);
      const resolved = resolveBinary('kubeconform', graph.rootDir, {
        allowFallback,
        npxCommand: adapter.npxCommand,
      });
      if (!resolved) {
        return makeSkippedResult(adapter, 'kubeconform not installed', false);
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-output', 'json', '-ignore-missing-schemas', ...targets],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('{')) {
          const parsed = JSON.parse(raw) as {
            resources?: Array<{
              filename?: string;
              kind?: string;
              name?: string;
              status?: string;
              msg?: string;
            }>;
          };
          parsedOk = true;
          for (const res of parsed.resources ?? []) {
            if (res.status !== 'statusInvalid' && res.status !== 'statusError') continue;
            const rel = normalizeRel(graph.rootDir, res.filename ?? targets[0] ?? '.');
            findings.push({
              id: `KUBECONFORM-${res.kind ?? 'MANIFEST'}-${findings.length}`,
              ruleId: 'kubeconform:schema-invalid',
              title: `Invalid Kubernetes manifest (${res.kind ?? 'unknown'}): ${res.name ?? ''}`.trim(),
              description: res.msg ?? 'Kubernetes manifest failed OpenAPI schema validation.',
              category: 'Operations & Distribution',
              severity: 'high',
              confidence: 0.95,
              path: rel,
              line: 1,
              findingClass: 'k8s-schema-invalid',
              dedupKey: `${rel}:0:k8s-schema-invalid`,
              detectedBy: ['kubeconform'],
              remediation: `Fix OpenAPI schema violation in ${rel} and re-run \`kubeconform ${rel}\`.`,
            });
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Operations & Distribution'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          coverageSlot: 'iac',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse kubeconform JSON',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'hadolint',
    name: 'Hadolint',
    binary: 'hadolint',
    coverageSlot: 'iac',
    license: 'GPL-3.0',
    licenseTier: 'copyleft-cli',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Operations & Distribution',
    emitsCategories: ['Operations & Distribution'],
    installCommand: 'brew install hadolint',
    installHint: 'Install Hadolint (`brew install hadolint`) — GPL-3.0 standalone subprocess',
    isApplicable: (graph: CapabilityGraph) => graph.allFiles.some(isDockerfile),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'hadolint')!;
      const targets = graph.allFiles.filter(isDockerfile);
      const resolved = resolveBinary('hadolint', graph.rootDir, { allowFallback: false });
      if (!resolved) {
        return makeSkippedResult(
          adapter,
          'hadolint not installed (GPL-3.0 standalone CLI)',
          false,
          undefined,
          [
            {
              id: 'UNV-MISSING-HADOLINT',
              check: 'Hadolint Dockerfile Lint (GPL-3.0)',
              category: 'Operations & Distribution',
              reason: `Dockerfile(s) detected (${targets.length}), but hadolint binary is not installed.`,
              howToVerify: 'Install hadolint (`brew install hadolint`) and re-run `npx berry-check .`.',
              source: 'adapter:hadolint',
            },
          ]
        );
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-f', 'json', ...targets],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('[')) {
          const items = JSON.parse(raw) as Array<{
            code?: string;
            file?: string;
            line?: number;
            level?: string;
            message?: string;
          }>;
          parsedOk = true;
          for (const item of items) {
            const code = item.code ?? 'DL0000';
            const rel = normalizeRel(graph.rootDir, item.file ?? targets[0] ?? 'Dockerfile');
            const lineNo = item.line ?? 1;
            findings.push({
              id: `HADOLINT-${code}-${findings.length}`,
              ruleId: `hadolint:${code}`,
              title: (item.message ?? `Dockerfile lint ${code}`).slice(0, 120),
              description: item.message ?? `Hadolint rule ${code}`,
              category: 'Operations & Distribution',
              severity: mapHadolintSeverity(item.level),
              confidence: 0.9,
              path: rel,
              line: lineNo,
              findingClass: `hadolint:${code}`,
              dedupKey: `${rel}:${Math.floor(lineNo / 5)}:hadolint:${code}`,
              detectedBy: ['hadolint'],
              remediation: `Fix Hadolint rule \`${code}\` (see https://github.com/hadolint/hadolint/wiki/${code}).`,
            });
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'copyleft-cli-subprocess',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Operations & Distribution'] : [],
          available: true,
          resolutionTier: 'local',
          outcome: ranOk ? 'ok' : 'failed',
          coverageSlot: 'iac',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse hadolint JSON',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'shellcheck',
    name: 'ShellCheck',
    binary: 'shellcheck',
    license: 'GPL-3.0',
    licenseTier: 'copyleft-cli',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Reliability & Tests'],
    installCommand: 'brew install shellcheck || apt-get install shellcheck',
    installHint: 'Install ShellCheck (`brew install shellcheck`) — GPL-3.0 standalone subprocess',
    isApplicable: (graph: CapabilityGraph) => graph.allFiles.some(isShellScript),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'shellcheck')!;
      const targets = graph.allFiles.filter(isShellScript);
      const resolved = resolveBinary('shellcheck', graph.rootDir, { allowFallback: false });
      if (!resolved) {
        return makeSkippedResult(
          adapter,
          'shellcheck not installed (GPL-3.0 standalone CLI)',
          false,
          undefined,
          [
            {
              id: 'UNV-MISSING-SHELLCHECK',
              check: 'ShellCheck Script Analysis (GPL-3.0)',
              category: 'Security & Secrets',
              reason: `Shell script(s) detected (${targets.length}), but shellcheck binary is not installed.`,
              howToVerify: 'Install shellcheck (`brew install shellcheck || apt-get install shellcheck`) and re-run `npx berry-check .`.',
              source: 'adapter:shellcheck',
            },
          ]
        );
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-f', 'json', ...targets],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('[')) {
          const items = JSON.parse(raw) as Array<{
            file?: string;
            line?: number;
            level?: string;
            code?: number;
            message?: string;
          }>;
          parsedOk = true;
          for (const item of items) {
            const code = `SC${item.code ?? 0}`;
            const rel = normalizeRel(graph.rootDir, item.file ?? targets[0] ?? 'script.sh');
            const lineNo = item.line ?? 1;
            const sev = mapShellcheckSeverity(item.level);
            findings.push({
              id: `SHELLCHECK-${code}-${findings.length}`,
              ruleId: `shellcheck:${code}`,
              title: (item.message ?? `ShellCheck ${code}`).slice(0, 120),
              description: item.message ?? `ShellCheck diagnostic ${code}`,
              category: sev === 'high' ? 'Security & Secrets' : 'Reliability & Tests',
              severity: sev,
              confidence: 0.9,
              path: rel,
              line: lineNo,
              findingClass: `shellcheck:${code}`,
              dedupKey: `${rel}:${Math.floor(lineNo / 5)}:shellcheck:${code}`,
              detectedBy: ['shellcheck'],
              remediation: `Fix ShellCheck \`${code}\` (https://www.shellcheck.net/wiki/${code}).`,
            });
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'copyleft-cli-subprocess',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets', 'Reliability & Tests'] : [],
          available: true,
          resolutionTier: 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse shellcheck JSON',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'oxlint',
    name: 'Oxlint',
    binary: 'oxlint',
    coverageSlot: 'js-readiness',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 25000,
    category: 'Reliability & Tests',
    emitsCategories: ['Reliability & Tests'],
    npxCommand: 'npx --yes oxlint',
    installCommand: 'npm i -D oxlint',
    installHint: 'Install Oxlint (`npm i -D oxlint`) — official MIT npm package',
    isApplicable: (graph: CapabilityGraph) =>
      graph.languages.includes('typescript') || graph.languages.includes('javascript'),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig, options: CliOptions) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'oxlint')!;
      const allowFallback =
        options.allowNpx === false ? false : Boolean(options.allowNpx || config.allowNpx);
      const resolved = resolveBinary('oxlint', graph.rootDir, {
        allowFallback,
        npxCommand: adapter.npxCommand,
      });
      if (!resolved) {
        return makeSkippedResult(adapter, 'oxlint not installed (run `npm i -D oxlint` or enable npx)', false);
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '--format=json', '--quiet', '.'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('{') || raw.startsWith('[')) {
          const parsed = JSON.parse(raw) as
            | Array<{ code?: string; message?: string; severity?: string; filename?: string; labels?: Array<{ span?: { line?: number } }> }>
            | { diagnostics?: Array<{ code?: string; message?: string; severity?: string; filename?: string; labels?: Array<{ span?: { line?: number } }> }> };
          const items = Array.isArray(parsed) ? parsed : (parsed.diagnostics ?? []);
          parsedOk = true;
          for (const d of items) {
            const rel = normalizeRel(graph.rootDir, d.filename ?? '.');
            const code = d.code ?? 'oxlint';
            const lineNo = d.labels?.[0]?.span?.line ?? 1;
            const sev: Severity = (d.severity ?? '').toLowerCase() === 'error' ? 'medium' : 'low';
            findings.push({
              id: `OXLINT-${code}-${findings.length}`,
              ruleId: `oxlint:${code}`,
              title: (d.message ?? `Oxlint ${code}`).slice(0, 120),
              description: d.message ?? `Oxlint diagnostic ${code}`,
              category: 'Reliability & Tests',
              severity: sev,
              confidence: 0.9,
              path: rel,
              line: lineNo,
              findingClass: `oxlint:${code}`,
              dedupKey: `${rel}:${Math.floor(lineNo / 5)}:oxlint:${code}`,
              detectedBy: ['oxlint'],
              remediation: `Fix Oxlint rule \`${code}\` in ${rel}:${lineNo}.`,
            });
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Reliability & Tests'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse oxlint JSON',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'lockfile-lint',
    name: 'lockfile-lint',
    binary: 'lockfile-lint',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    npxCommand: 'npx --yes lockfile-lint',
    installCommand: 'npm i -D lockfile-lint',
    installHint: 'Install lockfile-lint (`npm i -D lockfile-lint`) — official Apache-2.0 npm package',
    isApplicable: (graph: CapabilityGraph) =>
      graph.allFiles.some((f) => /(^|\/)(package-lock\.json|yarn\.lock)$/i.test(f)),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig, options: CliOptions) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'lockfile-lint')!;
      const npmLock = graph.allFiles.find((f) => f === 'package-lock.json' || f.endsWith('/package-lock.json'));
      const yarnLock = !npmLock ? graph.allFiles.find((f) => f === 'yarn.lock' || f.endsWith('/yarn.lock')) : undefined;
      const lockPath = npmLock ?? yarnLock;
      if (!lockPath) {
        return makeSkippedResult(adapter, 'No package-lock.json or yarn.lock found', false);
      }

      const allowFallback =
        options.allowNpx === false ? false : Boolean(options.allowNpx || config.allowNpx);
      const resolved = resolveBinary('lockfile-lint', graph.rootDir, {
        allowFallback,
        npxCommand: adapter.npxCommand,
      });
      if (!resolved) {
        return makeSkippedResult(adapter, 'lockfile-lint not installed (run `npm i -D lockfile-lint` or enable npx)', false);
      }

      const lockType = npmLock ? 'npm' : 'yarn';
      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [
          ...resolved.prefixArgs,
          '--type',
          lockType,
          '--path',
          lockPath,
          '--allowed-hosts',
          lockType,
          '--validate-https',
          '--format',
          'json',
        ],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('{')) {
          const parsed = JSON.parse(raw) as {
            errors?: Array<{ message?: string; package?: string; validator?: string }>;
          };
          parsedOk = true;
          for (const err of parsed.errors ?? []) {
            const rule = err.validator ?? 'integrity';
            findings.push({
              id: `LOCKFILE-LINT-${rule}-${findings.length}`,
              ruleId: `lockfile-lint:${rule}`,
              title: (err.message ?? `Lockfile integrity failure (${rule})`).slice(0, 120),
              description: err.message ?? `Lockfile check failed for ${err.package ?? lockPath}.`,
              category: 'Security & Secrets',
              severity: 'high',
              confidence: 0.95,
              path: lockPath,
              line: 1,
              findingClass: `lockfile-lint:${rule}`,
              dedupKey: `${lockPath}:0:lockfile-lint:${rule}:${err.package ?? ''}`,
              detectedBy: ['lockfile-lint'],
              remediation: `Ensure ${lockPath} only resolves packages over HTTPS from the official ${lockType} registry.`,
            });
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse lockfile-lint JSON',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'secretlint',
    name: 'Secretlint',
    binary: 'secretlint',
    license: 'MIT',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 30000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets'],
    npxCommand: 'npx --yes secretlint',
    installCommand: 'npm i -D secretlint @secretlint/secretlint-rule-preset-recommend',
    installHint: 'Install Secretlint (`npm i -D secretlint @secretlint/secretlint-rule-preset-recommend`)',
    isApplicable: (graph: CapabilityGraph) =>
      graph.allFiles.some((f) => /(^|\/)\.secretlintrc(\.json|\.ya?ml|\.js|\.cjs)?$/i.test(f)) ||
      Boolean(
        (graph.manifests.packageJson?.devDependencies as Record<string, string> | undefined)?.secretlint ||
          (graph.manifests.packageJson?.dependencies as Record<string, string> | undefined)?.secretlint
      ),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig, options: CliOptions) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'secretlint')!;
      const allowFallback =
        options.allowNpx === false ? false : Boolean(options.allowNpx || config.allowNpx);
      const resolved = resolveBinary('secretlint', graph.rootDir, {
        allowFallback,
        npxCommand: adapter.npxCommand,
      });
      if (!resolved) {
        return makeSkippedResult(adapter, 'secretlint not installed', false);
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '--format', 'json', '**/*'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      let parsedOk = false;
      try {
        const raw = execRes.stdout.trim();
        if (raw.startsWith('[')) {
          const files = JSON.parse(raw) as Array<{
            filePath?: string;
            messages?: Array<{ ruleId?: string; message?: string; line?: number; severity?: number }>;
          }>;
          parsedOk = true;
          for (const file of files) {
            const rel = normalizeRel(graph.rootDir, file.filePath ?? '.');
            for (const msg of file.messages ?? []) {
              const lineNo = msg.line ?? 1;
              const rule = msg.ruleId ?? 'secret';
              findings.push({
                id: `SECRETLINT-${rule}-${findings.length}`,
                ruleId: `secretlint:${rule}`,
                title: (msg.message ?? `Potential secret detected (${rule})`).slice(0, 120),
                description: msg.message ?? `Secretlint flagged ${rel}:${lineNo}.`,
                category: 'Security & Secrets',
                severity: (msg.severity ?? 2) >= 2 ? 'critical' : 'high',
                confidence: 0.9,
                path: rel,
                line: lineNo,
                findingClass: 'hardcoded-secret',
                dedupKey: `${rel}:${Math.floor(lineNo / 3)}:hardcoded-secret`,
                detectedBy: ['secretlint'],
                remediation: `Rotate the exposed credential and remove it from ${rel}:${lineNo}.`,
              });
            }
          }
        }
      } catch {
        parsedOk = false;
      }

      const ranOk = parsedOk && !execRes.timedOut;
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets'] : [],
          available: ranOk ? true : !resolved.viaFallback,
          resolutionTier: resolved.viaFallback ? 'fallback' : 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : 'Failed to parse secretlint JSON',
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'clang-tidy',
    name: 'clang-tidy',
    binary: 'clang-tidy',
    license: 'Apache-2.0',
    licenseTier: 'permissive',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Reliability & Tests'],
    installCommand: 'brew install llvm || apt-get install clang-tidy',
    installHint: 'Install clang-tidy (`brew install llvm || apt-get install clang-tidy`)',
    isApplicable: (graph: CapabilityGraph) =>
      graph.languages.includes('c') || graph.languages.includes('cpp'),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'clang-tidy')!;
      const targets = graph.allFiles.filter((f) => /\.(c|cpp|cc|cxx)$/i.test(f)).slice(0, 50);
      const resolved = resolveBinary('clang-tidy', graph.rootDir, { allowFallback: false });
      if (!resolved) {
        return makeSkippedResult(
          adapter,
          'clang-tidy not installed (Apache-2.0 LLVM CLI)',
          false,
          undefined,
          [
            {
              id: 'UNV-MISSING-CLANG-TIDY',
              check: 'C/C++ Static Analysis (clang-tidy)',
              category: 'Security & Secrets',
              reason: `C/C++ source files detected (${targets.length}), but clang-tidy is not installed; memory-safety and command-injection checks were not run.`,
              howToVerify: 'Install clang-tidy or cppcheck, build with ASan/UBSan (`-fsanitize=address,undefined`), and re-run `npx berry-check .`.',
              source: 'adapter:clang-tidy',
            },
          ]
        );
      }
      if (targets.length === 0) {
        return makeSkippedResult(adapter, 'No .c/.cpp/.cc/.cxx translation units found', true, resolved.command);
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [...resolved.prefixArgs, '-checks=bugprone-*,cert-*,clang-analyzer-*', ...targets, '--'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      const combined = `${execRes.stdout}\n${execRes.stderr}`;
      for (const line of combined.split(/\r?\n/)) {
        const m = line.match(/^([^:]+):(\d+):(?:\d+:)?\s*(error|warning):\s*(.+?)(?:\s+\[([^\]]+)\])?$/i);
        if (!m) continue;
        const rel = normalizeRel(graph.rootDir, m[1]);
        const lineNo = Number(m[2]) || 1;
        const lvl = m[3].toLowerCase();
        const msg = m[4].trim();
        const code = (m[5] ?? 'diagnostic').split(',')[0].trim();
        findings.push({
          id: `CLANG-TIDY-${code}-${findings.length}`,
          ruleId: `clang-tidy:${code}`,
          title: msg.slice(0, 120),
          description: msg,
          category: /security|cert|buffer|strcpy|overflow|command|system/i.test(`${code} ${msg}`)
            ? 'Security & Secrets'
            : 'Reliability & Tests',
          severity: lvl === 'error' ? 'high' : 'medium',
          confidence: 0.9,
          path: rel,
          line: lineNo,
          findingClass: `clang-tidy:${code}`,
          dedupKey: `${rel}:${Math.floor(lineNo / 3)}:clang-tidy:${code}`,
          detectedBy: ['clang-tidy'],
          remediation: `Resolve clang-tidy check \`${code}\` at ${rel}:${lineNo}.`,
        });
      }

      const ranOk = !execRes.timedOut && !execRes.spawnError && (execRes.exitCode === 0 || findings.length > 0);
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'permissive',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets', 'Reliability & Tests'] : [],
          available: true,
          resolutionTier: 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : execRes.spawnError ?? `Exited with status ${execRes.exitCode}`,
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'cppcheck',
    name: 'Cppcheck',
    binary: 'cppcheck',
    license: 'GPL-3.0',
    licenseTier: 'copyleft-cli',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Security & Secrets',
    emitsCategories: ['Security & Secrets', 'Reliability & Tests'],
    installCommand: 'brew install cppcheck || apt-get install cppcheck',
    installHint: 'Install Cppcheck (`brew install cppcheck`) — GPL-3.0 standalone subprocess',
    isApplicable: (graph: CapabilityGraph) =>
      graph.languages.includes('c') || graph.languages.includes('cpp'),
    isRequired: () => false,
    run: async (graph: CapabilityGraph, config: BerryConfig) => {
      const adapter = TIER2_EXTRA_ADAPTERS.find((a) => a.id === 'cppcheck')!;
      const targets = graph.allFiles.filter((f) => /\.(c|cpp|cc|cxx)$/i.test(f)).slice(0, 100);
      const resolved = resolveBinary('cppcheck', graph.rootDir, { allowFallback: false });
      if (!resolved) {
        return makeSkippedResult(
          adapter,
          'cppcheck not installed (GPL-3.0 standalone CLI)',
          false,
          undefined,
          [
            {
              id: 'UNV-MISSING-CPPCHECK',
              check: 'C/C++ Memory & Bug Analysis (Cppcheck)',
              category: 'Security & Secrets',
              reason: `C/C++ source files detected (${targets.length}), but cppcheck is not installed.`,
              howToVerify: 'Install cppcheck (`brew install cppcheck || apt-get install cppcheck`) and re-run `npx berry-check .`.',
              source: 'adapter:cppcheck',
            },
          ]
        );
      }
      if (targets.length === 0) {
        return makeSkippedResult(adapter, 'No .c/.cpp/.cc/.cxx translation units found', true, resolved.command);
      }

      const start = Date.now();
      const execRes = await execBinary(
        resolved.command,
        [
          ...resolved.prefixArgs,
          '--enable=warning,portability',
          '--quiet',
          '--template={file}::{line}::{severity}::{id}::{message}',
          ...targets,
        ],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const durationMs = Date.now() - start;

      const findings: Finding[] = [];
      const combined = `${execRes.stdout}\n${execRes.stderr}`;
      for (const line of combined.split(/\r?\n/)) {
        const parts = line.split('::');
        if (parts.length < 5) continue;
        const [rawFile, rawLine, rawSev, rawId, ...msgParts] = parts;
        const rel = normalizeRel(graph.rootDir, rawFile.trim());
        const lineNo = Number(rawLine) || 1;
        const sevRaw = rawSev.trim().toLowerCase();
        const code = rawId.trim() || 'cppcheck';
        const msg = msgParts.join('::').trim();
        const sev: Severity =
          sevRaw === 'error' ? 'high' : sevRaw === 'warning' ? 'medium' : 'low';
        findings.push({
          id: `CPPCHECK-${code}-${findings.length}`,
          ruleId: `cppcheck:${code}`,
          title: msg.slice(0, 120),
          description: msg,
          category: sev === 'high' ? 'Security & Secrets' : 'Reliability & Tests',
          severity: sev,
          confidence: 0.9,
          path: rel,
          line: lineNo,
          findingClass: `cppcheck:${code}`,
          dedupKey: `${rel}:${Math.floor(lineNo / 3)}:cppcheck:${code}`,
          detectedBy: ['cppcheck'],
          remediation: `Resolve Cppcheck diagnostic \`${code}\` at ${rel}:${lineNo}.`,
        });
      }

      const ranOk = !execRes.timedOut && !execRes.spawnError && (execRes.exitCode === 0 || findings.length > 0);
      return {
        adapterId: adapter.id,
        findings,
        unverifiedChecks: [],
        status: {
          id: adapter.id,
          name: adapter.name,
          binary: adapter.binary,
          license: adapter.license,
          licenseTier: adapter.licenseTier,
          licenseCategory: 'copyleft-cli-subprocess',
          category: adapter.category,
          emitsCategories: adapter.emitsCategories,
          assessedCategories: ranOk ? ['Security & Secrets', 'Reliability & Tests'] : [],
          available: true,
          resolutionTier: 'local',
          outcome: ranOk ? 'ok' : 'failed',
          resolvedPath: resolved.command,
          executionClass: adapter.executionClass,
          importance: 'optional',
          applicable: true,
          ran: ranOk,
          skippedReason: ranOk ? undefined : execRes.timedOut ? 'Timed out' : execRes.spawnError ?? `Exited with status ${execRes.exitCode}`,
          durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
];
