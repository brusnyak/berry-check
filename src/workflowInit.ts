/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Agent, Git Hook, MCP, and CI Workflow Initializer:
 * Generates idempotent, non-destructive integrations for Claude Code hooks,
 * Cursor rules/MCP, Codex AGENTS.md, pre-commit hooks, and SHA-pinned GitHub CI.
 */

import fs from 'node:fs';
import path from 'node:path';
import { initConfigFile } from './config.ts';

export type AgentTarget = 'claude' | 'cursor' | 'codex' | 'all';

export interface WorkflowInitOptions {
  agent?: AgentTarget;
  hooks?: boolean;
  ci?: boolean;
  mcp?: boolean;
}

export interface WorkflowInitResult {
  files: Array<{ path: string; status: 'created' | 'updated' | 'unchanged' }>;
}

const AGENTS_SECTION_START = '<!-- berry-check:workflow:start -->';
const AGENTS_SECTION_END = '<!-- berry-check:workflow:end -->';

const CLAUDE_POST_TOOL_CMD =
  'node -e "const fs=require(\'fs\');const d=JSON.parse(fs.readFileSync(0,\'utf8\')||\'{}\');const f=d.tool_input?.file_path||d.tool_response?.filePath;if(!f)process.exit(0);const {execFileSync}=require(\'child_process\');try{execFileSync(\'npx\',[\'--no-install\',\'berry-check\',\'check-files\',f,\'--format\',\'agent\'],{stdio:\'inherit\'});}catch(e){process.exit(e.status||1);}"';

function ensureDir(filePath: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function readJsonObj(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Preserve invalid JSON carefully? Only throw explicit error on malformed config file
    throw new Error(`Refusing to overwrite malformed JSON at ${filePath}`);
  }
  return {};
}

function upsertMcpJson(filePath: string): 'created' | 'updated' | 'unchanged' {
  const existed = fs.existsSync(filePath);
  const obj = readJsonObj(filePath);
  const servers =
    obj.mcpServers && typeof obj.mcpServers === 'object' && !Array.isArray(obj.mcpServers)
      ? ({ ...(obj.mcpServers as Record<string, unknown>) })
      : {};

  if (servers['berry-check']) {
    return 'unchanged';
  }

  servers['berry-check'] = {
    command: 'npx',
    args: ['--no-install', 'berry-check', 'mcp', '.'],
  };
  obj.mcpServers = servers;

  ensureDir(filePath);
  fs.writeFileSync(filePath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  return existed ? 'updated' : 'created';
}

function upsertClaudeSettings(rootDir: string): 'created' | 'updated' | 'unchanged' {
  const filePath = path.join(rootDir, '.claude', 'settings.json');
  const existed = fs.existsSync(filePath);
  const obj = readJsonObj(filePath);

  const hooks =
    obj.hooks && typeof obj.hooks === 'object' && !Array.isArray(obj.hooks)
      ? ({ ...(obj.hooks as Record<string, unknown>) })
      : {};
  const postToolUse = Array.isArray(hooks.PostToolUse) ? [...hooks.PostToolUse] : [];

  const alreadyConfigured = postToolUse.some((entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const rec = entry as { hooks?: Array<{ command?: string }> };
    return (
      Array.isArray(rec.hooks) &&
      rec.hooks.some((h) => {
        const cmd = String(h.command ?? '');
        return cmd.includes('berry-check') && cmd.includes('check-files');
      })
    );
  });

  if (alreadyConfigured) {
    return 'unchanged';
  }

  postToolUse.push({
    matcher: 'Edit|MultiEdit|Write',
    hooks: [
      {
        type: 'command',
        command: CLAUDE_POST_TOOL_CMD,
      },
    ],
  });

  hooks.PostToolUse = postToolUse;
  obj.hooks = hooks;
  ensureDir(filePath);
  fs.writeFileSync(filePath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  return existed ? 'updated' : 'created';
}

function upsertCursorRule(rootDir: string): 'created' | 'updated' | 'unchanged' {
  const filePath = path.join(rootDir, '.cursor', 'rules', 'berrycheck.mdc');
  const content = [
    '---',
    'description: Enforce BerryCheck security, billing, AI/MCP, and ship-gate verification after code changes',
    'alwaysApply: true',
    '---',
    '',
    '# BerryCheck Verification Workflow',
    '',
    '- Before implementing billing, auth, outbound fetch/SSRF, AI agent, or MCP changes, call MCP tool `berrycheck_validate_plan` (or `npx berry-check plan <spec.md>`).',
    '- After editing files, run `npx berry-check check-files <changed-files...> --format agent` or MCP tool `berrycheck_check_files` to inspect AST chains and exact fixes.',
    '- Before finishing a task, run `npx berry-check . --diff --format agent` and resolve any blocking findings.',
    '',
  ].join('\n');

  if (fs.existsSync(filePath)) {
    const existing = fs.readFileSync(filePath, 'utf8');
    if (existing === content) return 'unchanged';
    fs.writeFileSync(filePath, content, 'utf8');
    return 'updated';
  }
  ensureDir(filePath);
  fs.writeFileSync(filePath, content, 'utf8');
  return 'created';
}

function upsertAgentsMd(rootDir: string): 'created' | 'updated' | 'unchanged' {
  const filePath = path.join(rootDir, 'AGENTS.md');
  const block = [
    AGENTS_SECTION_START,
    '## BerryCheck Automated Verification Gate',
    '',
    '- **Fast edit check:** `npx --no-install berry-check check-files <paths...> --format agent`',
    '- **Pre-ship diff gate:** `npx --no-install berry-check . --diff --fail-on high --format agent`',
    '- **Plan gate (before billing/auth/AI/MCP/egress changes):** `npx --no-install berry-check plan <spec.md>`',
    '- **Explain a rule:** `npx --no-install berry-check explain <rule-id>`',
    AGENTS_SECTION_END,
  ].join('\n');

  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, `${block}\n`, 'utf8');
    return 'created';
  }

  const current = fs.readFileSync(filePath, 'utf8');
  const startIdx = current.indexOf(AGENTS_SECTION_START);
  const endIdx = current.indexOf(AGENTS_SECTION_END);

  if (startIdx >= 0 && endIdx > startIdx) {
    const before = current.slice(0, startIdx);
    const after = current.slice(endIdx + AGENTS_SECTION_END.length);
    const next = `${before}${block}${after}`;
    if (next === current) return 'unchanged';
    fs.writeFileSync(filePath, next, 'utf8');
    return 'updated';
  }

  const sep = current.endsWith('\n') ? '\n' : '\n\n';
  fs.writeFileSync(filePath, `${current}${sep}${block}\n`, 'utf8');
  return 'updated';
}

function upsertPreCommitHook(rootDir: string): { path: string; status: 'created' | 'updated' | 'unchanged' } {
  const huskyDir = path.join(rootDir, '.husky');
  const gitDir = path.join(rootDir, '.git');
  const hookPath = fs.existsSync(huskyDir)
    ? path.join(huskyDir, 'pre-commit')
    : fs.existsSync(gitDir)
      ? path.join(gitDir, 'hooks', 'pre-commit')
      : path.join(rootDir, '.githooks', 'pre-commit');

  const marker = '# berry-check pre-commit';
  const snippet = [
    marker,
    'npx --no-install berry-check . --diff --fail-on high --format agent',
  ].join('\n');

  if (!fs.existsSync(hookPath)) {
    ensureDir(hookPath);
    fs.writeFileSync(hookPath, `#!/usr/bin/env sh\nset -e\n\n${snippet}\n`, {
      encoding: 'utf8',
      mode: 0o755,
    });
    fs.chmodSync(hookPath, 0o755);
    return { path: hookPath, status: 'created' };
  }

  const current = fs.readFileSync(hookPath, 'utf8');
  if (current.includes(marker) || current.includes('berry-check')) {
    return { path: hookPath, status: 'unchanged' };
  }
  const sep = current.endsWith('\n') ? '' : '\n';
  fs.writeFileSync(hookPath, `${current}${sep}\n${snippet}\n`, 'utf8');
  fs.chmodSync(hookPath, 0o755);
  return { path: hookPath, status: 'updated' };
}

function upsertCiWorkflow(rootDir: string): { path: string; status: 'created' | 'updated' | 'unchanged' } {
  const wfPath = path.join(rootDir, '.github', 'workflows', 'berrycheck.yml');
  // All GitHub Actions are 40-char SHA pinned so generated workflows pass BerryCheck's own supply-chain check.
  const content = [
    'name: BerryCheck Ship Gate',
    '',
    'on:',
    '  pull_request:',
    '  push:',
    '    branches: [main]',
    '',
    'permissions:',
    '  contents: read',
    '  security-events: write',
    '',
    'jobs:',
    '  berrycheck:',
    '    name: Security & Readiness Gate',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: Checkout repository',
    '        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2',
    '',
    '      - name: Setup Node.js',
    '        uses: actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0',
    '        with:',
    '          node-version: "20"',
    '',
    '      - name: Install dependencies',
    '        run: |',
    '          if [ -f package-lock.json ]; then',
    '            npm ci',
    '          else',
    '            npm install --no-audit --no-fund',
    '          fi',
    '',
    '      - name: Run BerryCheck Gate (SARIF)',
    '        run: npx --no-install berry-check . --oss-only --fail-on high --format sarif > berrycheck.sarif',
    '',
  ].join('\n');

  if (fs.existsSync(wfPath)) {
    const existing = fs.readFileSync(wfPath, 'utf8');
    if (existing === content) return { path: wfPath, status: 'unchanged' };
    fs.writeFileSync(wfPath, content, 'utf8');
    return { path: wfPath, status: 'updated' };
  }
  ensureDir(wfPath);
  fs.writeFileSync(wfPath, content, 'utf8');
  return { path: wfPath, status: 'created' };
}

export function initWorkflows(
  rootDir: string,
  options: WorkflowInitOptions = {}
): WorkflowInitResult {
  const files: WorkflowInitResult['files'] = [];
  const cfg = initConfigFile(rootDir);
  files.push({
    path: cfg.path,
    status: cfg.created ? 'created' : 'unchanged',
  });

  const agent = options.agent;
  if (agent === 'claude' || agent === 'all') {
    files.push({
      path: path.join(rootDir, '.claude', 'settings.json'),
      status: upsertClaudeSettings(rootDir),
    });
  }
  if (agent === 'cursor' || agent === 'all') {
    files.push({
      path: path.join(rootDir, '.cursor', 'rules', 'berrycheck.mdc'),
      status: upsertCursorRule(rootDir),
    });
    if (options.mcp || agent === 'cursor' || agent === 'all') {
      const cursorMcp = path.join(rootDir, '.cursor', 'mcp.json');
      files.push({ path: cursorMcp, status: upsertMcpJson(cursorMcp) });
    }
  }
  if (agent === 'codex' || agent === 'all') {
    files.push({
      path: path.join(rootDir, 'AGENTS.md'),
      status: upsertAgentsMd(rootDir),
    });
  }
  if (options.mcp) {
    const mcpPath = path.join(rootDir, '.mcp.json');
    files.push({ path: mcpPath, status: upsertMcpJson(mcpPath) });
  }
  if (options.hooks) {
    files.push(upsertPreCommitHook(rootDir));
  }
  if (options.ci) {
    files.push(upsertCiWorkflow(rootDir));
  }

  return { files };
}
