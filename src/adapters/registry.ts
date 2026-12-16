/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execBinary, probeVersion, redactSecretSnippet, resolveBinary } from './runner.ts';
import type {
  AdapterDescriptor,
  AdapterRunResult,
  AdapterStatus,
  BerryConfig,
  CapabilityGraph,
  CliOptions,
  Finding,
  Severity,
  UnverifiedCheck,
} from '../types.ts';

function getTimeout(adapter: AdapterDescriptor, config: BerryConfig): number {
  return config.timeouts?.[adapter.id] ?? adapter.defaultTimeoutMs;
}

function classifyRuffRule(code: string): { severity: Severity; findingClass: string; category: string } {
  if (/^S(105|106|107|108)/.test(code)) {
    return { severity: 'critical', findingClass: 'hardcoded-secret', category: 'Security & Secrets' };
  }
  if (/^S(602|603|604|605|607|608|301|307|506)/.test(code)) {
    return { severity: 'high', findingClass: `python-${code.toLowerCase()}`, category: 'Security & Injection' };
  }
  if (/^S/.test(code)) {
    return { severity: 'medium', findingClass: `python-${code.toLowerCase()}`, category: 'Security' };
  }
  if (/^(B|ASYNC)/.test(code)) {
    return { severity: 'medium', findingClass: `python-reliability-${code.toLowerCase()}`, category: 'Reliability' };
  }
  return { severity: 'low', findingClass: `python-lint-${code.toLowerCase()}`, category: 'Code Quality' };
}

function mapSemgrepSeverity(raw?: string): Severity {
  const s = (raw ?? '').toUpperCase();
  if (s === 'ERROR' || s === 'CRITICAL') return 'high';
  if (s === 'WARNING') return 'medium';
  return 'low';
}

function makeMissingAdapterResult(
  adapter: AdapterDescriptor,
  graph: CapabilityGraph,
  importance: 'required' | 'recommended' | 'optional',
  reason: string
): AdapterRunResult {
  const status: AdapterStatus = {
    id: adapter.id,
    name: adapter.name,
    binary: adapter.binary,
    available: false,
    executionClass: adapter.executionClass,
    importance,
    applicable: true,
    ran: false,
    skippedReason: reason,
  };

  const unverifiedChecks: UnverifiedCheck[] = [
    {
      id: `UNV-ADAPTER-${adapter.id.toUpperCase()}`,
      check: `${adapter.name} (${adapter.category})`,
      category: adapter.category,
      reason,
      howToVerify: `${adapter.installHint} && npx berry-check ${graph.rootDir}`,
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

export const ADAPTER_REGISTRY: AdapterDescriptor[] = [
  {
    id: 'gitleaks',
    name: 'Gitleaks',
    binary: 'gitleaks',
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 30000,
    category: 'Secrets & Credentials',
    installHint: 'Install gitleaks (e.g. brew install gitleaks)',
    isApplicable: () => true,
    isRequired: () => false,
    run: async (graph, config) => {
      const resolved = resolveBinary('gitleaks', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(
          ADAPTER_REGISTRY[0],
          graph,
          'recommended',
          'gitleaks binary not found on PATH; external secret scanning was skipped.'
        );
      }

      const tmpReport = path.join(os.tmpdir(), `berrycheck-gitleaks-${Date.now()}.json`);
      const args = [
        'dir',
        graph.rootDir,
        '--no-banner',
        '--report-format',
        'json',
        '--report-path',
        tmpReport,
        '--exit-code',
        '1',
      ];

      const res = await execBinary(resolved, args, graph.rootDir, getTimeout(ADAPTER_REGISTRY[0], config));
      const findings: Finding[] = [];

      try {
        if (fs.existsSync(tmpReport)) {
          const raw = fs.readFileSync(tmpReport, 'utf8').trim();
          if (raw) {
            const parsed = JSON.parse(raw) as Array<{
              RuleID?: string;
              Description?: string;
              File?: string;
              StartLine?: number;
              EndLine?: number;
              Secret?: string;
              Match?: string;
            }>;
            for (const item of parsed) {
              const relPath = path.relative(graph.rootDir, path.resolve(graph.rootDir, item.File ?? '')).replace(/\\/g, '/');
              if (graph.targetFiles.length > 0 && graph.targetFiles.length < graph.allFiles.length) {
                if (!graph.targetFiles.includes(relPath)) continue;
              }
              const line = item.StartLine ?? 1;
              const ruleId = item.RuleID ?? 'secret-leak';
              findings.push({
                id: `GL-${ruleId}-${relPath}:${line}`,
                ruleId: `gitleaks:${ruleId}`,
                title: item.Description || `Hardcoded secret (${ruleId})`,
                description: `Gitleaks detected potential secret matching rule "${ruleId}".`,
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
                remediation: 'Remove secret from source, rotate the credential immediately, and load it from environment secrets.',
              });
            }
          }
        }
      } catch {
        // malformed report handled gracefully below
      } finally {
        try {
          if (fs.existsSync(tmpReport)) fs.unlinkSync(tmpReport);
        } catch {
          // ignore cleanup failure
        }
      }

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
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 25000,
    category: 'Python Security & Lint',
    installHint: 'Install ruff (e.g. uv tool install ruff or pip install ruff)',
    isApplicable: (graph) => graph.languages.includes('python'),
    isRequired: () => false,
    run: async (graph, config) => {
      const adapter = ADAPTER_REGISTRY[1];
      const resolved = resolveBinary('ruff', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          graph,
          'recommended',
          'Python files detected, but ruff binary is missing on PATH or .venv/bin.'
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
            available: true,
            resolvedPath: resolved,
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
        'check',
        '--output-format',
        'json',
        '--select',
        'S,E,F,B,ASYNC',
        ...pyFiles.slice(0, 300),
      ];
      const res = await execBinary(resolved, args, graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];

      try {
        if (res.stdout.trim()) {
          const parsed = JSON.parse(res.stdout) as Array<{
            code?: string;
            message?: string;
            filename?: string;
            location?: { row?: number; column?: number };
            end_location?: { row?: number };
          }>;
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
        }
      } catch {
        // ignore JSON parse issues
      }

      return {
        adapterId: 'ruff',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'ruff',
          name: 'Ruff',
          binary: 'ruff',
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'static-read',
    supportsDiff: true,
    defaultTimeoutMs: 60000,
    category: 'Multi-Language SAST',
    installHint: 'Install semgrep (e.g. pip install semgrep or brew install semgrep)',
    isApplicable: (graph) =>
      graph.languages.some((l) => ['typescript', 'javascript', 'python', 'go'].includes(l)),
    isRequired: () => false,
    run: async (graph, config) => {
      const adapter = ADAPTER_REGISTRY[2];
      const resolved = resolveBinary('semgrep', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          graph,
          'recommended',
          'semgrep binary not found; AST/taint SAST patterns were skipped.'
        );
      }

      const targets =
        graph.targetFiles.length > 0 && graph.targetFiles.length < 150
          ? graph.targetFiles
          : ['.'];

      const args = ['scan', '--config', 'auto', '--json', '--quiet', '--metrics=off', ...targets];
      const res = await execBinary(resolved, args, graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];
      const unverifiedChecks: UnverifiedCheck[] = [];

      if (res.timedOut || res.spawnError) {
        unverifiedChecks.push({
          id: 'UNV-SEMGREP-EXEC',
          check: 'Semgrep SAST Scan',
          category: 'Multi-Language SAST',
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
          for (const r of parsed.results ?? []) {
            const relPath = (r.path ?? '.').replace(/\\/g, '/');
            const line = r.start?.line ?? 1;
            const checkId = r.check_id ?? 'semgrep-rule';
            const cweRaw = r.extra?.metadata?.cwe;
            const cwe = Array.isArray(cweRaw) ? cweRaw[0] : cweRaw;
            const findingClass = checkId.toLowerCase().includes('secret')
              ? 'hardcoded-secret'
              : cwe
                ? String(cwe).split(':')[0].toLowerCase()
                : `semgrep:${checkId}`;
            findings.push({
              id: `SG-${checkId}-${relPath}:${line}`,
              ruleId: `semgrep:${checkId}`,
              title: checkId.split('.').slice(-2).join('.'),
              description: r.extra?.message ?? 'Semgrep SAST finding.',
              category: 'Security & SAST',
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
          // ignore parse failures
        }
      }

      return {
        adapterId: 'semgrep',
        findings,
        unverifiedChecks,
        status: {
          id: 'semgrep',
          name: 'Semgrep',
          binary: 'semgrep',
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Supply Chain & CVEs',
    installHint: 'Install trivy (e.g. brew install trivy)',
    isApplicable: (graph) =>
      graph.allFiles.some((f) =>
        /package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements\.txt|poetry\.lock|uv\.lock|go\.mod|Dockerfile/i.test(f)
      ),
    isRequired: () => false,
    run: async (graph, config) => {
      const adapter = ADAPTER_REGISTRY[3];
      const resolved = resolveBinary('trivy', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          graph,
          'optional',
          'trivy binary not found; filesystem CVE/IaC scan was skipped.'
        );
      }

      const res = await execBinary(
        resolved,
        ['fs', '--format', 'json', '--quiet', '--scanners', 'vuln,misconfig', '.'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];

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
                Title?: string;
                Description?: string;
                Severity?: string;
              }>;
            }>;
          };
          for (const result of parsed.Results ?? []) {
            const target = (result.Target ?? '.').replace(/\\/g, '/');
            for (const v of result.Vulnerabilities ?? []) {
              const sev = (v.Severity ?? 'MEDIUM').toLowerCase();
              const mapped: Severity =
                sev === 'critical' ? 'critical' : sev === 'high' ? 'high' : sev === 'medium' ? 'medium' : 'low';
              if (mapped === 'low') continue;
              findings.push({
                id: `TRIVY-${v.VulnerabilityID ?? 'CVE'}-${v.PkgName ?? 'pkg'}`,
                ruleId: `trivy:${v.VulnerabilityID ?? 'CVE'}`,
                title: `${v.VulnerabilityID}: ${v.PkgName}@${v.InstalledVersion}`,
                description: v.Title ?? `Known vulnerability in ${v.PkgName}.`,
                category: 'Supply Chain & CVEs',
                severity: mapped,
                confidence: 0.92,
                path: target,
                line: 1,
                findingClass: `cve:${v.VulnerabilityID ?? v.PkgName}`,
                dedupKey: '',
                detectedBy: ['trivy'],
                remediation: v.FixedVersion
                  ? `Upgrade ${v.PkgName} to ${v.FixedVersion}.`
                  : `Audit ${v.PkgName} usage for mitigation.`,
              });
            }
          }
        } catch {
          // ignore
        }
      }

      return {
        adapterId: 'trivy',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'trivy',
          name: 'Trivy',
          binary: 'trivy',
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'bearer',
    name: 'Bearer',
    binary: 'bearer',
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 45000,
    category: 'Dataflow & PII Security',
    installHint: 'Install bearer (https://docs.bearer.com)',
    isApplicable: (graph) => graph.surfaces.authDb.active || graph.surfaces.aiLlm.active,
    isRequired: () => false,
    run: async (graph, config) => {
      const adapter = ADAPTER_REGISTRY[4];
      const resolved = resolveBinary('bearer', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          graph,
          'optional',
          'bearer binary not found; AST dataflow PII leak scan was skipped.'
        );
      }

      const res = await execBinary(
        resolved,
        ['scan', '.', '--format', 'json', '--quiet', '--exit-code', '0'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];

      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as Record<string, Array<{
            id?: string;
            title?: string;
            description?: string;
            filename?: string;
            line_number?: number;
            cwe_ids?: string[];
          }>>;
          for (const sevKey of ['critical', 'high', 'medium', 'low'] as const) {
            for (const item of parsed[sevKey] ?? []) {
              const relPath = (item.filename ?? '.').replace(/\\/g, '/');
              const line = item.line_number ?? 1;
              findings.push({
                id: `BEARER-${item.id ?? 'RULE'}-${relPath}:${line}`,
                ruleId: `bearer:${item.id ?? 'rule'}`,
                title: item.title ?? 'Bearer dataflow finding',
                description: item.description ?? 'Sensitive dataflow finding.',
                category: 'Privacy & Dataflow',
                severity: sevKey,
                confidence: 0.88,
                path: relPath,
                line,
                findingClass: item.cwe_ids?.[0] ? `cwe-${item.cwe_ids[0]}` : `bearer:${item.id}`,
                dedupKey: '',
                detectedBy: ['bearer'],
                remediation: 'Sanitize, redact, or encrypt sensitive data before external sink.',
              });
            }
          }
        } catch {
          // ignore
        }
      }

      return {
        adapterId: 'bearer',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'bearer',
          name: 'Bearer',
          binary: 'bearer',
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 30000,
    category: 'Type Safety',
    installHint: 'Install typescript in project devDependencies',
    isApplicable: (graph) =>
      graph.languages.includes('typescript') && graph.allFiles.includes('tsconfig.json'),
    isRequired: () => false,
    run: async (graph, config) => {
      const adapter = ADAPTER_REGISTRY[5];
      const resolved = resolveBinary('tsc', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(
          adapter,
          graph,
          'recommended',
          'tsc binary not found in node_modules/.bin or PATH; typechecking skipped.'
        );
      }

      const res = await execBinary(
        resolved,
        ['--noEmit', '--pretty', 'false'],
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
            category: 'Type Safety',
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

      return {
        adapterId: 'tsc',
        findings: findings.slice(0, 50),
        unverifiedChecks: [],
        status: {
          id: 'tsc',
          name: 'TypeScript Compiler',
          binary: 'tsc',
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'recommended',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'static-read',
    supportsDiff: false,
    defaultTimeoutMs: 25000,
    category: 'Supply Chain & CVEs',
    installHint: 'Ensure npm is installed and package-lock.json exists',
    isApplicable: (graph) => graph.allFiles.includes('package-lock.json'),
    isRequired: () => false,
    run: async (graph, config) => {
      const adapter = ADAPTER_REGISTRY[6];
      const resolved = resolveBinary('npm', graph.rootDir);
      if (!resolved) {
        return makeMissingAdapterResult(adapter, graph, 'optional', 'npm binary not found.');
      }

      const res = await execBinary(
        resolved,
        ['audit', '--json', '--omit=dev'],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];
      try {
        if (res.stdout.trim()) {
          const parsed = JSON.parse(res.stdout) as {
            vulnerabilities?: Record<string, { severity?: string; via?: unknown[]; fixAvailable?: boolean | object }>;
          };
          for (const [pkg, info] of Object.entries(parsed.vulnerabilities ?? {})) {
            const sev = (info.severity ?? 'low').toLowerCase();
            if (sev !== 'critical' && sev !== 'high') continue;
            findings.push({
              id: `NPM-AUDIT-${pkg}`,
              ruleId: 'npm-audit:vulnerability',
              title: `Vulnerable dependency: ${pkg} (${sev})`,
              description: `npm audit reported a ${sev} severity advisory in production dependency "${pkg}".`,
              category: 'Supply Chain & CVEs',
              severity: sev === 'critical' ? 'critical' : 'high',
              confidence: 0.9,
              path: 'package-lock.json',
              line: 1,
              findingClass: `npm-vuln:${pkg}`,
              dedupKey: '',
              detectedBy: ['npm-audit'],
              remediation: info.fixAvailable ? `Run npm audit fix or upgrade ${pkg}.` : `Review advisory for ${pkg}.`,
            });
          }
        }
      } catch {
        // ignore network/offline npm audit error
      }

      return {
        adapterId: 'npm-audit',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'npm-audit',
          name: 'npm audit',
          binary: 'npm',
          available: true,
          resolvedPath: resolved,
          executionClass: 'static-read',
          importance: 'optional',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'code-exec',
    supportsDiff: false,
    defaultTimeoutMs: 60000,
    category: 'Reliability & Tests',
    installHint: 'Install pytest in .venv or PATH',
    isApplicable: (graph) =>
      graph.languages.includes('python') &&
      graph.allFiles.some((f) => /(^|\/)test_.*\.py$|_test\.py$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = ADAPTER_REGISTRY[7];
      const resolved = resolveBinary('pytest', graph.rootDir);
      if (!options.exec) {
        return {
          adapterId: 'pytest',
          findings: [],
          unverifiedChecks: [
            {
              id: 'UNV-EXEC-PYTEST',
              check: 'Python Test Suite (pytest)',
              category: 'Reliability & Tests',
              reason: 'Code-executing test runners are skipped in default static mode.',
              howToVerify: `npx berry-check ${graph.rootDir} --exec`,
              source: 'adapter:pytest',
            },
          ],
          status: {
            id: 'pytest',
            name: 'Pytest',
            binary: 'pytest',
            available: Boolean(resolved),
            resolvedPath: resolved ?? undefined,
            executionClass: 'code-exec',
            importance: 'recommended',
            applicable: true,
            ran: false,
            skippedReason: 'Requires --exec flag',
          },
        };
      }
      if (!resolved) {
        return makeMissingAdapterResult(adapter, graph, 'recommended', 'pytest binary not found.');
      }

      const res = await execBinary(resolved, ['-q'], graph.rootDir, getTimeout(adapter, config));
      const findings: Finding[] = [];
      if (res.exitCode !== 0 && !res.timedOut) {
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

      return {
        adapterId: 'pytest',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'pytest',
          name: 'Pytest',
          binary: 'pytest',
          available: true,
          resolvedPath: resolved,
          executionClass: 'code-exec',
          importance: 'recommended',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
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
    executionClass: 'network-probe',
    supportsDiff: false,
    defaultTimeoutMs: 90000,
    category: 'AI & LLM Evals / Red-Teaming',
    installHint: 'Install promptfoo (npm i -g promptfoo)',
    isApplicable: (graph) =>
      graph.surfaces.aiLlm.active &&
      graph.allFiles.some((f) => /promptfooconfig\.(ya?ml|json|js|ts)$/i.test(f)),
    isRequired: () => false,
    run: async (graph, config, options) => {
      const adapter = ADAPTER_REGISTRY[8];
      const resolved = resolveBinary('promptfoo', graph.rootDir);
      if (!options.exec) {
        return {
          adapterId: 'promptfoo',
          findings: [],
          unverifiedChecks: [
            {
              id: 'UNV-EXEC-PROMPTFOO',
              check: 'Promptfoo LLM Eval & Red-Team Suite',
              category: 'AI & LLM Evals / Red-Teaming',
              reason: 'Promptfoo config detected, but live LLM evals require --exec to avoid unexpected API spend.',
              howToVerify: `npx berry-check ${graph.rootDir} --exec`,
              source: 'adapter:promptfoo',
            },
          ],
          status: {
            id: 'promptfoo',
            name: 'Promptfoo',
            binary: 'promptfoo',
            available: Boolean(resolved),
            resolvedPath: resolved ?? undefined,
            executionClass: 'network-probe',
            importance: 'recommended',
            applicable: true,
            ran: false,
            skippedReason: 'Requires --exec flag',
          },
        };
      }
      if (!resolved) {
        return makeMissingAdapterResult(adapter, graph, 'recommended', 'promptfoo binary not found.');
      }

      const tmpOut = path.join(os.tmpdir(), `berrycheck-promptfoo-${Date.now()}.json`);
      const res = await execBinary(
        resolved,
        ['eval', '--no-progress-bar', '-o', tmpOut],
        graph.rootDir,
        getTimeout(adapter, config)
      );
      const findings: Finding[] = [];

      try {
        if (fs.existsSync(tmpOut)) {
          const parsed = JSON.parse(fs.readFileSync(tmpOut, 'utf8')) as {
            results?: { stats?: { failures?: number; errors?: number } };
          };
          const failures = parsed.results?.stats?.failures ?? 0;
          const errors = parsed.results?.stats?.errors ?? 0;
          if (failures > 0 || errors > 0 || res.exitCode === 100) {
            findings.push({
              id: 'PROMPTFOO-EVAL-FAIL',
              ruleId: 'promptfoo:eval-failure',
              title: `Promptfoo evaluation failed (${failures} failures, ${errors} errors)`,
              description: 'One or more LLM safety assertions or red-team checks failed.',
              category: 'AI & Agent Safety',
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
        // ignore
      } finally {
        try {
          if (fs.existsSync(tmpOut)) fs.unlinkSync(tmpOut);
        } catch {
          // ignore
        }
      }

      return {
        adapterId: 'promptfoo',
        findings,
        unverifiedChecks: [],
        status: {
          id: 'promptfoo',
          name: 'Promptfoo',
          binary: 'promptfoo',
          available: true,
          resolvedPath: resolved,
          executionClass: 'network-probe',
          importance: 'recommended',
          applicable: true,
          ran: !res.timedOut && !res.spawnError,
          durationMs: res.durationMs,
          findingsCount: findings.length,
        },
      };
    },
  },
  {
    id: 'garak',
    name: 'Garak',
    binary: 'garak',
    executionClass: 'network-probe',
    supportsDiff: false,
    defaultTimeoutMs: 120000,
    category: 'AI & LLM Red-Teaming',
    installHint: 'Install garak (pip install garak)',
    isApplicable: (graph) => graph.surfaces.aiLlm.active,
    isRequired: () => false,
    run: async (graph) => {
      const resolved = resolveBinary('garak', graph.rootDir);
      // Garak requires explicit model target & API credentials; always surface as structured unverified check
      // unless a pre-existing garak hitlog is present in .berrycheck or garak_runs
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
            category: 'AI & Agent Safety',
            severity: 'high',
            confidence: 0.92,
            path: logRel,
            line: 1,
            findingClass: 'llm-garak-hits',
            dedupKey: '',
            detectedBy: ['garak'],
            remediation: 'Review Garak hitlog probes and add input/output guardrails before release.',
          });
        }
      }

      return {
        adapterId: 'garak',
        findings,
        unverifiedChecks:
          hitlogs.length === 0
            ? [
                {
                  id: 'UNV-GARAK-PROBE',
                  check: 'Garak Model Endpoint Adversarial Probing',
                  category: 'AI & Agent Safety',
                  reason:
                    'AI/LLM SDK detected, but no Garak hitlog (.hitlog.jsonl) found and live model probing requires an active target endpoint.',
                  howToVerify:
                    'Run `python -m garak --model_type <provider> --model_name <model> --probes promptinject,leakreplay` and re-run berry-check.',
                  source: 'adapter:garak',
                },
              ]
            : [],
        status: {
          id: 'garak',
          name: 'Garak',
          binary: 'garak',
          available: Boolean(resolved),
          resolvedPath: resolved ?? undefined,
          executionClass: 'network-probe',
          importance: 'optional',
          applicable: true,
          ran: hitlogs.length > 0,
          skippedReason: hitlogs.length === 0 ? 'No .hitlog.jsonl artifact; manual endpoint probe required' : undefined,
          findingsCount: findings.length,
        },
      };
    },
  },
];

export async function runExternalAdapters(
  graph: CapabilityGraph,
  config: BerryConfig,
  options: CliOptions
): Promise<{
  findings: Finding[];
  unverifiedChecks: UnverifiedCheck[];
  statuses: AdapterStatus[];
}> {
  const applicable = ADAPTER_REGISTRY.filter((adapter) => {
    if (config.adapters?.[adapter.id] === false) return false;
    return adapter.isApplicable(graph);
  });

  const results = await Promise.all(
    applicable.map(async (adapter) => {
      try {
        return await adapter.run(graph, config, options);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return makeMissingAdapterResult(adapter, graph, 'optional', `Adapter crashed: ${msg}`);
      }
    })
  );

  const findings: Finding[] = [];
  const unverifiedChecks: UnverifiedCheck[] = [];
  const statuses: AdapterStatus[] = [];

  for (const adapter of ADAPTER_REGISTRY) {
    const res = results.find((r) => r.adapterId === adapter.id);
    if (res) {
      findings.push(...res.findings);
      unverifiedChecks.push(...res.unverifiedChecks);
      statuses.push(res.status);
    } else {
      statuses.push({
        id: adapter.id,
        name: adapter.name,
        binary: adapter.binary,
        available: Boolean(resolveBinary(adapter.binary, graph.rootDir)),
        executionClass: adapter.executionClass,
        importance: 'optional',
        applicable: false,
        ran: false,
        skippedReason: config.adapters?.[adapter.id] === false ? 'Disabled in config' : 'Not applicable to repo stack',
      });
    }
  }

  return { findings, unverifiedChecks, statuses };
}

export async function inspectAllAdapters(graph: CapabilityGraph): Promise<AdapterStatus[]> {
  return Promise.all(
    ADAPTER_REGISTRY.map(async (adapter) => {
      const resolved = resolveBinary(adapter.binary, graph.rootDir);
      const version = resolved ? await probeVersion(resolved, graph.rootDir) : undefined;
      const applicable = adapter.isApplicable(graph);
      const required = adapter.isRequired ? adapter.isRequired(graph) : false;
      return {
        id: adapter.id,
        name: adapter.name,
        binary: adapter.binary,
        available: Boolean(resolved),
        resolvedPath: resolved ?? undefined,
        version,
        executionClass: adapter.executionClass,
        importance: required ? 'required' : applicable ? 'recommended' : 'optional',
        applicable,
        ran: false,
      };
    })
  );
}
