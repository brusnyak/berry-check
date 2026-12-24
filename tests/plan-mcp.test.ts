/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Tests for Pre-Flight Plan Gate (berry-check plan) and read-only MCP stdio
 * oracle (berry-check mcp).
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  PLAN_CONTRACT_REL_PATH,
  handleMcpRequest,
  resolveSafeWorkspacePath,
  runPlanGate,
  runScan,
} from '../src/index.ts';
import { parseArgs } from '../src/cli.ts';

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makeRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-plan-mcp-'));
  tempDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

describe('CLI parsing for plan, mcp, and --opengrep-config', () => {
  it('parses plan <spec.md> [dir], mcp [dir], and --opengrep-config', () => {
    const planOpts = parseArgs(['plan', 'SPEC.md', '/tmp/repo', '--format', 'json']);
    expect(planOpts.command).toBe('plan');
    expect(planOpts.planSpecPath).toBe('SPEC.md');
    expect(planOpts.targetDir).toBe('/tmp/repo');
    expect(planOpts.format).toBe('json');

    const mcpOpts = parseArgs(['mcp', '/tmp/repo']);
    expect(mcpOpts.command).toBe('mcp');
    expect(mcpOpts.targetDir).toBe('/tmp/repo');

    const ogOpts = parseArgs(['/tmp/repo', '--opengrep-config', 'rules/custom.yml']);
    expect(ogOpts.opengrepConfig).toBe('rules/custom.yml');
  });
});

describe('Pre-Flight Plan Gate', () => {
  it('writes .berrycheck/plan-contract.json and flags violated invariants during scan', async () => {
    const repo = makeRepo({
      'SPEC.md': '# Feature\nAdd an AI agent tool that calls external URLs and initiates wire transfers.\n',
      'src/transfer.ts': `
export function register(app: any) {
  app.post('/api/wire-transfer', async (req: any, res: any) => {
    const data = await fetch(req.query.url);
    res.json(await data.text());
  });
}
`,
    });

    const { contract, contractPath } = await runPlanGate(repo, { specPath: 'SPEC.md' });
    expect(contractPath).toBe(path.join(repo, PLAN_CONTRACT_REL_PATH));
    expect(fs.existsSync(contractPath!)).toBe(true);
    expect(contract.detectedPlanSurfaces).toContain('billing');
    expect(contract.detectedPlanSurfaces).toContain('aiLlm');
    expect(contract.detectedPlanSurfaces).toContain('egress');
    expect(contract.specHash).toMatch(/^[0-9a-f]{64}$/);

    const report = await runScan({
      command: 'scan',
      targetDir: repo,
      scope: 'full',
      failOn: 'high',
      format: 'json',
      strict: false,
      exec: false,
      allowNpx: false,
      noDownload: true,
      offline: true,
      ossOnly: false,
      auditPack: false,
      auditPackDir: '.berrycheck',
      aiReview: false,
      quiet: true,
    });

    expect(report.planContract).toBeDefined();
    expect(report.planContract!.violated).toBeGreaterThanOrEqual(2);
    expect(report.verdict).toBe('NO-GO');
  });
});

describe('Read-only MCP stdio oracle', () => {
  it('handles initialize, tools/list, tools/call, and rejects path traversal', async () => {
    const repo = makeRepo({
      'package.json': JSON.stringify({ name: 'demo', dependencies: { express: '4.21.0' } }),
      'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
    });

    const init = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' }, repo);
    expect((init?.result as { serverInfo: { name: string } }).serverInfo.name).toBe('berry-check');

    const list = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, repo);
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      'berrycheck_inspect_capabilities',
      'berrycheck_validate_plan',
      'berrycheck_roast_plan',
      'berrycheck_verify_diff',
      'berrycheck_check_files',
      'berrycheck_explain_rule',
    ]);

    const checkFilesCall = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 21,
        method: 'tools/call',
        params: { name: 'berrycheck_check_files', arguments: { files: ['package.json'] } },
      },
      repo
    );
    const checkFilesPayload = JSON.parse(
      (checkFilesCall?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(checkFilesPayload.verdict).toBeDefined();
    expect(Array.isArray(checkFilesPayload.issues)).toBe(true);

    const checkFilesEscape = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 22,
        method: 'tools/call',
        params: { name: 'berrycheck_check_files', arguments: { files: ['../../etc/passwd'] } },
      },
      repo
    );
    expect((checkFilesEscape?.result as { isError?: boolean }).isError).toBe(true);

    const explain = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'berrycheck_explain_rule', arguments: { ruleId: 'berry:net-ssrf-unguarded' } },
      },
      repo
    );
    const explainText = (explain?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(explainText).toContain('CWE-918');

    const validate = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'berrycheck_validate_plan',
          arguments: { planMarkdown: '# Plan\nAdd an MCP server exposing payouts.\n' },
        },
      },
      repo
    );
    const planJson = JSON.parse(
      (validate?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(planJson.detectedPlanSurfaces).toContain('mcp');
    expect(planJson.detectedPlanSurfaces).toContain('billing');
    // Read-only guarantee: validate_plan must NOT write .berrycheck/plan-contract.json
    expect(fs.existsSync(path.join(repo, PLAN_CONTRACT_REL_PATH))).toBe(false);

    // Path traversal confinement check
    const escapeRes = await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'berrycheck_inspect_capabilities', arguments: { path: '../../etc' } },
      },
      repo
    );
    expect((escapeRes?.result as { isError?: boolean }).isError).toBe(true);
    expect(() => resolveSafeWorkspacePath(fs.realpathSync(repo), '../../etc')).toThrow(/Access denied|ENOENT/);
  });

  it('keeps stdout strictly JSON-RPC over a live stdio spawn', async () => {
    const repo = makeRepo({
      'package.json': JSON.stringify({ name: 'stdio-demo' }),
    });
    const tsxBin = path.resolve('node_modules/.bin/tsx');
    const cliPath = path.resolve('src/cli.ts');

    const stdoutLines: string[] = [];
    const stderrChunks: string[] = [];

    await new Promise<void>((resolve, reject) => {
      const child = spawn(tsxBin, [cliPath, 'mcp', repo], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      const timer = setTimeout(() => {
        child.kill('SIGTERM');
        reject(new Error('MCP stdio smoke test timed out'));
      }, 10000);

      let buf = '';
      child.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (line) stdoutLines.push(line);
          if (stdoutLines.length >= 2) {
            clearTimeout(timer);
            child.stdin.end();
          }
        }
      });
      child.stderr.on('data', (chunk) => stderrChunks.push(chunk.toString('utf8')));
      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.on('close', () => {
        clearTimeout(timer);
        resolve();
      });

      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' })}\n`);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
    });

    expect(stdoutLines.length).toBeGreaterThanOrEqual(2);
    for (const line of stdoutLines) {
      const parsed = JSON.parse(line);
      expect(parsed.jsonrpc).toBe('2.0');
    }
    expect(stderrChunks.join('')).toContain('MCP stdio server ready');
  });
});
