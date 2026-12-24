/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Phase 4 Agent UX & Workflow Integration Tests:
 * Covers --format agent, root-cause grouping, runCheckFiles latency & safety,
 * honest verifyPlanContract verificationStrength, and idempotent init workflows.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeSupplyChain } from '../src/analyzers/supplyChain.ts';
import { parseArgs } from '../src/cli.ts';
import { DEFAULT_CONFIG } from '../src/config.ts';
import { buildCapabilityGraph } from '../src/context.ts';
import {
  formatAgentReport,
  groupFindingsByRootCause,
  initWorkflows,
  runCheckFiles,
  runPlanGate,
  verifyPlanContract,
} from '../src/index.ts';
import type { AdapterStatus, Finding, UnverifiedCheck } from '../src/types.ts';

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makeRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-workflow-'));
  tempDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

describe('Phase 4 CLI & Agent report format', () => {
  it('parses check-files, --format agent, and init --agent/--hooks/--ci/--mcp', () => {
    const cf = parseArgs(['check-files', 'src/a.ts', 'src/b.ts', '--format', 'agent']);
    expect(cf.command).toBe('check-files');
    expect(cf.checkFiles).toEqual(['src/a.ts', 'src/b.ts']);
    expect(cf.format).toBe('agent');

    const initOpts = parseArgs([
      'init',
      '/tmp/demo',
      '--agent',
      'all',
      '--hooks',
      '--ci',
      '--mcp',
    ]);
    expect(initOpts.command).toBe('init');
    expect(initOpts.targetDir).toBe('/tmp/demo');
    expect(initOpts.initAgent).toBe('all');
    expect(initOpts.initHooks).toBe(true);
    expect(initOpts.initCi).toBe(true);
    expect(initOpts.initMcp).toBe(true);
  });

  it('runs check-files across 1-hop AST blast radius and formats compact agent output with root-cause grouping', async () => {
    const repo = makeRepo({
      'package.json': JSON.stringify({
        name: 'check-files-demo',
        dependencies: { express: '4.21.0' },
      }),
      'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
      'src/lib/http.ts': [
        'export async function forwardRequest(target: string) {',
        '  return fetch(target);',
        '}',
      ].join('\n'),
      'src/routes/proxy.ts': [
        'import { forwardRequest } from "../lib/http.js";',
        'export async function proxyHandler(req: any) {',
        '  const dest = req.query.url;',
        '  return forwardRequest(dest);',
        '}',
      ].join('\n'),
      'src/unrelated.ts': [
        'export function ok() { return 1; }',
      ].join('\n'),
    });

    // Checking the helper file alone pulls in src/routes/proxy.ts via 1-hop reverse-import blast radius
    const report = await runCheckFiles(repo, ['src/lib/http.ts'], { failOn: 'high' });
    expect(report.exitCode).toBe(1);
    expect(report.verdict).toBe('NO-GO');
    expect(report.findings.some((f) => f.ruleId === 'berry:net-ssrf-unguarded')).toBe(true);
    expect(report.durationMs).toBeLessThan(3000);

    const agentJson = JSON.parse(formatAgentReport(report));
    expect(agentJson.verdict).toBe('NO-GO');
    expect(agentJson.blockingCount).toBeGreaterThanOrEqual(1);
    expect(agentJson.issues[0].verifyCmd).toContain('npx berry-check check-files');
    expect(agentJson.issues[0].chain?.some((c: string) => c.includes('src/lib/http.ts'))).toBe(true);
    expect(agentJson.rootCauseGroups.length).toBeGreaterThanOrEqual(1);

    // Path traversal confinement
    await expect(runCheckFiles(repo, ['../outside.ts'])).rejects.toThrow(/Access denied/);
  });

  it('groups repeated lockfile/CI/file findings cleanly via groupFindingsByRootCause', () => {
    const sample: Finding[] = [
      {
        id: '1',
        ruleId: 'osv:GHSA-1',
        title: 'CVE-1 in lodash',
        description: 'vuln 1',
        category: 'Security & Secrets',
        severity: 'high',
        confidence: 0.95,
        path: 'package-lock.json',
        line: 1,
        findingClass: 'cve:lodash:1',
        dedupKey: 'k1',
        detectedBy: ['osv-native'],
        remediation: 'Upgrade lodash',
      },
      {
        id: '2',
        ruleId: 'osv:GHSA-2',
        title: 'CVE-2 in lodash',
        description: 'vuln 2',
        category: 'Security & Secrets',
        severity: 'critical',
        confidence: 0.95,
        path: 'package-lock.json',
        line: 1,
        findingClass: 'cve:lodash:2',
        dedupKey: 'k2',
        detectedBy: ['osv-native'],
        remediation: 'Upgrade lodash',
      },
    ];
    const groups = groupFindingsByRootCause(sample);
    expect(groups).toHaveLength(1);
    expect(groups[0].count).toBe(2);
    expect(groups[0].severity).toBe('critical');
    expect(groups[0].rootCauseKey).toBe('package-lock.json::pkg:lodash');
  });
});

describe('Phase 4 Honest Plan Contract verificationStrength', () => {
  it('assigns taint, ast-proven, heuristic, and unverified accurately based on executed adapters', async () => {
    const repo = makeRepo({
      'SPEC.md': '# Plan\nAdd outbound webhook URL proxy and billing checkout with SQL table storage.\n',
      'package.json': JSON.stringify({ name: 'plan-strength-demo', dependencies: { stripe: '16.0.0' } }),
      'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
    });

    await runPlanGate(repo, { specPath: 'SPEC.md' });

    const unverified: UnverifiedCheck[] = [
      {
        id: 'UNV-MISSING-OPENGREP',
        check: 'Opengrep SAST missing',
        category: 'Security & Secrets',
        reason: 'Required SAST adapter not installed',
        howToVerify: 'Install opengrep',
        source: 'adapter:opengrep',
      },
    ];
    const statusesNoTaint: AdapterStatus[] = [
      {
        id: 'opengrep',
        name: 'Opengrep',
        binary: 'opengrep',
        license: 'LGPL-2.1',
        licenseTier: 'copyleft-cli',
        available: false,
        executionClass: 'static-read',
        importance: 'required',
        applicable: true,
        ran: false,
        category: 'Security & Secrets',
      },
    ];

    const resMissing = verifyPlanContract(repo, [], unverified, statusesNoTaint)!;
    const egressMissing = resMissing.invariants.find((i) => i.id === 'INV-EGRESS-01');
    expect(egressMissing?.status).toBe('unverified');
    expect(egressMissing?.verificationStrength).toBe('unverified');

    const statusesWithTaint: AdapterStatus[] = [
      {
        ...statusesNoTaint[0],
        available: true,
        ran: true,
      },
    ];
    const resRan = verifyPlanContract(repo, [], [], statusesWithTaint, { languages: ['typescript'] })!;
    const egressRan = resRan.invariants.find((i) => i.id === 'INV-EGRESS-01');
    expect(egressRan?.status).toBe('satisfied');
    expect(egressRan?.verificationStrength).toBe('taint');

    const billAst = resRan.invariants.find((i) => i.id === 'INV-BILL-02');
    expect(billAst?.status).toBe('satisfied');
    expect(billAst?.verificationStrength).toBe('ast-proven');

    const billAction = resRan.invariants.find((i) => i.id === 'INV-ACT-01');
    expect(billAction?.status).toBe('satisfied');
    expect(billAction?.verificationStrength).toBe('heuristic');

    const resNoJs = verifyPlanContract(repo, [], [], statusesWithTaint, { languages: ['python'] })!;
    expect(resNoJs.invariants.find((i) => i.id === 'INV-BILL-02')?.status).toBe('unverified');
    expect(resNoJs.invariants.find((i) => i.id === 'INV-BILL-02')?.verificationStrength).toBe('unverified');
  });
});

describe('Phase 4 Workflow Initializer (init --agent/--hooks/--ci/--mcp)', () => {
  it('writes idempotent configs preserving existing user settings and emits SHA-pinned CI workflow', async () => {
    const repo = makeRepo({
      'package.json': JSON.stringify({ name: 'wf-demo', scripts: { test: 'echo ok' } }),
      'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
      '.claude/settings.json': JSON.stringify({
        permissions: { allow: ['Read'] },
        hooks: { PostToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo user-hook' }] }] },
      }),
      '.mcp.json': JSON.stringify({
        mcpServers: { other: { command: 'node', args: ['other.js'] } },
      }),
      'AGENTS.md': '# Existing Project Rules\nKeep edits minimal.\n',
    });
    fs.mkdirSync(path.join(repo, '.git', 'hooks'), { recursive: true });

    const first = initWorkflows(repo, { agent: 'all', hooks: true, ci: true, mcp: true });
    expect(first.files.some((f) => f.path.endsWith('.claude/settings.json') && f.status === 'updated')).toBe(true);
    expect(first.files.some((f) => f.path.endsWith('.cursor/rules/berrycheck.mdc') && f.status === 'created')).toBe(true);
    expect(first.files.some((f) => f.path.endsWith('.github/workflows/berrycheck.yml') && f.status === 'created')).toBe(true);

    // Preserved existing Claude permissions & user hook
    const claudeCfg = JSON.parse(fs.readFileSync(path.join(repo, '.claude/settings.json'), 'utf8'));
    expect(claudeCfg.permissions.allow).toEqual(['Read']);
    expect(claudeCfg.hooks.PostToolUse).toHaveLength(2);

    // Preserved existing MCP server alongside berry-check
    const mcpCfg = JSON.parse(fs.readFileSync(path.join(repo, '.mcp.json'), 'utf8'));
    expect(mcpCfg.mcpServers.other).toBeDefined();
    expect(mcpCfg.mcpServers['berry-check']).toBeDefined();

    // Preserved existing AGENTS.md content
    const agentsMd = fs.readFileSync(path.join(repo, 'AGENTS.md'), 'utf8');
    expect(agentsMd).toContain('# Existing Project Rules');
    expect(agentsMd).toContain('BerryCheck Automated Verification Gate');

    // Pre-commit hook is executable
    const hookStat = fs.statSync(path.join(repo, '.git/hooks/pre-commit'));
    expect((hookStat.mode & 0o111) !== 0).toBe(true);

    // Second run is strictly idempotent (every artifact 'unchanged')
    const second = initWorkflows(repo, { agent: 'all', hooks: true, ci: true, mcp: true });
    expect(second.files.every((f) => f.status === 'unchanged')).toBe(true);

    // Generated .github/workflows/berrycheck.yml passes BerryCheck's own supply-chain check cleanly
    const graph = await buildCapabilityGraph(repo, 'full', DEFAULT_CONFIG);
    const sc = analyzeSupplyChain(graph);
    expect(sc.findings.filter((f) => f.path.includes('berrycheck.yml'))).toEqual([]);
  });
});
