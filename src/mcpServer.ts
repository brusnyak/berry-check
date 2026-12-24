/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Read-only MCP stdio oracle for coding agents.
 *
 * Transport rules:
 *   - stdout is strictly reserved for newline-delimited JSON-RPC 2.0 responses.
 *   - All logs/diagnostics go strictly to stderr.
 *   - All file/directory arguments are confined to the workspace root via realpathSync.
 *   - Never enables --exec or downloads remote binaries.
 */

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { runDoctor } from './doctor.ts';
import { BERRYCHECK_VERSION, formatAgentReport, runCheckFiles, runScan } from './index.ts';
import { runPlanGate } from './plan.ts';
import { runRoastAudit } from './roast.ts';
import { explainRule } from './rules.ts';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: 'berrycheck_inspect_capabilities',
    description:
      'Inspect repository languages, frameworks, active risk surfaces, and adapter readiness tiers (read-only).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Optional relative path inside the workspace root.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'berrycheck_validate_plan',
    description:
      'Compile a markdown implementation plan into required security invariants against the repo capability graph (read-only, does not write contract files).',
    inputSchema: {
      type: 'object',
      properties: {
        planMarkdown: { type: 'string', description: 'Inline markdown plan or specification.' },
        specPath: { type: 'string', description: 'Relative path to a spec markdown file inside the workspace root.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'berrycheck_roast_plan',
    description:
      'Audit a markdown plan for hygiene issues, negated/ambiguous claims, orphan rules, and honest verifier coverage (read-only; optional ephemeral repro fixtures).',
    inputSchema: {
      type: 'object',
      properties: {
        planMarkdown: { type: 'string', description: 'Inline markdown plan or specification.' },
        specPath: { type: 'string', description: 'Relative path to a spec markdown file inside the workspace root.' },
        repro: { type: 'boolean', description: 'Run ephemeral positive/negative native fixture reproductions (default: false).' },
        ossOnly: { type: 'boolean', description: 'Audit against --oss-only license policy (default: false).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'berrycheck_verify_diff',
    description:
      'Run a read-only BerryCheck scan on changed git files (or full repo) without --exec or binary downloads.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Optional relative directory inside the workspace root.' },
        scope: { type: 'string', enum: ['diff', 'full'], description: 'Scan scope (default: diff).' },
        offline: { type: 'boolean', description: 'Skip network lookups such as OSV.dev (default: false).' },
        format: { type: 'string', enum: ['agent', 'full'], description: 'Output format: compact agent JSON or full ScanReport JSON (default: full).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'berrycheck_check_files',
    description:
      'Fast sub-second verification of specific changed files plus 1-hop AST blast radius (read-only, returns compact agent JSON).',
    inputSchema: {
      type: 'object',
      properties: {
        files: {
          type: 'array',
          items: { type: 'string' },
          description: 'Relative file paths inside the workspace root to verify.',
        },
        format: { type: 'string', enum: ['agent', 'full'], description: 'Output format: agent (default) or full.' },
      },
      required: ['files'],
      additionalProperties: false,
    },
  },
  {
    name: 'berrycheck_explain_rule',
    description:
      'Explain a BerryCheck native or external rule ID with CWE/OWASP tags, rationale, and vulnerable/secure examples.',
    inputSchema: {
      type: 'object',
      properties: {
        ruleId: { type: 'string', description: 'Rule identifier (e.g. berry:action-high-impact-unguarded).' },
      },
      required: ['ruleId'],
      additionalProperties: false,
    },
  },
];

export function resolveSafeWorkspacePath(rootReal: string, requested?: unknown): string {
  const rel = typeof requested === 'string' && requested.trim() ? requested.trim() : '.';
  if (path.isAbsolute(rel)) {
    const absReal = fs.realpathSync(rel);
    if (absReal !== rootReal && !absReal.startsWith(rootReal + path.sep)) {
      throw new Error('Access denied: path escapes workspace root.');
    }
    return absReal;
  }
  const candidate = path.resolve(rootReal, rel);
  const resolved = fs.realpathSync(candidate);
  if (resolved !== rootReal && !resolved.startsWith(rootReal + path.sep)) {
    throw new Error('Access denied: path escapes workspace root.');
  }
  return resolved;
}

function sendJsonRpc(message: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function sendError(id: string | number | null, code: number, message: string): void {
  sendJsonRpc({
    jsonrpc: '2.0',
    id,
    error: { code, message },
  });
}

export async function handleMcpRequest(
  req: JsonRpcRequest,
  workspaceRoot: string
): Promise<Record<string, unknown> | null> {
  const id = req.id ?? null;
  const rootReal = fs.realpathSync(workspaceRoot);

  if (req.method === 'notifications/initialized' || req.method === 'initialized') {
    return null;
  }

  if (req.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (req.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'berry-check', version: BERRYCHECK_VERSION },
      },
    };
  }

  if (req.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS },
    };
  }

  if (req.method === 'tools/call') {
    const params = req.params ?? {};
    const toolName = String(params.name ?? '');
    const args = (params.arguments && typeof params.arguments === 'object'
      ? params.arguments
      : {}) as Record<string, unknown>;

    try {
      if (toolName === 'berrycheck_inspect_capabilities') {
        const target = resolveSafeWorkspacePath(rootReal, args.path);
        const doc = await runDoctor(target, { allowNpx: false, noDownload: true });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(doc, null, 2) }],
          },
        };
      }

      if (toolName === 'berrycheck_validate_plan') {
        let planRes;
        if (typeof args.planMarkdown === 'string') {
          planRes = await runPlanGate(
            rootReal,
            { markdown: args.planMarkdown },
            { write: false }
          );
        } else if (typeof args.specPath === 'string') {
          const safeSpec = resolveSafeWorkspacePath(rootReal, args.specPath);
          const relSpec = path.relative(rootReal, safeSpec);
          planRes = await runPlanGate(rootReal, { specPath: relSpec }, { write: false });
        } else {
          throw new Error('Provide either planMarkdown or specPath.');
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(planRes.contract, null, 2) }],
          },
        };
      }

      if (toolName === 'berrycheck_roast_plan') {
        const repro = Boolean(args.repro);
        const ossOnly = Boolean(args.ossOnly);
        let report;
        if (typeof args.planMarkdown === 'string') {
          report = await runRoastAudit(
            rootReal,
            { markdown: args.planMarkdown },
            { repro, ossOnly, version: BERRYCHECK_VERSION }
          );
        } else if (typeof args.specPath === 'string') {
          const safeSpec = resolveSafeWorkspacePath(rootReal, args.specPath);
          const relSpec = path.relative(rootReal, safeSpec);
          report = await runRoastAudit(
            rootReal,
            { specPath: relSpec },
            { repro, ossOnly, version: BERRYCHECK_VERSION }
          );
        } else {
          throw new Error('Provide either planMarkdown or specPath.');
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          },
        };
      }

      if (toolName === 'berrycheck_verify_diff') {
        const target = resolveSafeWorkspacePath(rootReal, args.path);
        const scope = args.scope === 'full' ? 'full' : 'diff';
        const offline = Boolean(args.offline);
        const format = args.format === 'agent' ? 'agent' : 'json';
        const report = await runScan({
          command: 'scan',
          targetDir: target,
          scope,
          failOn: 'high',
          format,
          strict: false,
          exec: false,
          allowNpx: false,
          noDownload: true,
          offline,
          ossOnly: false,
          auditPack: false,
          auditPackDir: '.berrycheck',
          aiReview: false,
          quiet: true,
        });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: format === 'agent' ? formatAgentReport(report) : JSON.stringify(report, null, 2),
              },
            ],
          },
        };
      }

      if (toolName === 'berrycheck_check_files') {
        if (!Array.isArray(args.files) || args.files.length === 0) {
          throw new Error('Missing required argument: files (non-empty array of workspace paths).');
        }
        const fileList = args.files.map((f) => String(f));
        const report = await runCheckFiles(rootReal, fileList, {
          offline: true,
          allowNpx: false,
          noDownload: true,
        });
        const useFull = args.format === 'full';
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: useFull ? JSON.stringify(report, null, 2) : formatAgentReport(report),
              },
            ],
          },
        };
      }

      if (toolName === 'berrycheck_explain_rule') {
        const ruleId = typeof args.ruleId === 'string' ? args.ruleId : '';
        if (!ruleId.trim()) {
          throw new Error('Missing required argument: ruleId');
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: explainRule(ruleId) }],
          },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: msg }],
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startMcpStdioServer(workspaceRoot: string): void {
  const rootReal = fs.realpathSync(workspaceRoot);
  process.stderr.write(`berry-check MCP stdio server ready (root: ${rootReal})\n`);

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      sendError(null, -32700, 'Parse error: invalid JSON');
      return;
    }
    if (!parsed || parsed.jsonrpc !== '2.0' || typeof parsed.method !== 'string') {
      sendError(parsed?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request');
      return;
    }
    try {
      const response = await handleMcpRequest(parsed, rootReal);
      if (response) sendJsonRpc(response);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`berry-check MCP error: ${msg}\n`);
      sendError(parsed.id ?? null, -32603, msg);
    }
  });
}
