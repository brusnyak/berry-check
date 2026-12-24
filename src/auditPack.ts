/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import { GoogleGenAI } from '@google/genai';
import { safeReadText } from './context.ts';
import type { CapabilityGraph, Finding, UnverifiedCheck } from './types.ts';

const MAX_PACK_BYTES = 48 * 1024;

export interface AuditSlice {
  findingId: string;
  ruleId: string;
  severity: string;
  category: string;
  path: string;
  line: number;
  title: string;
  remediation: string;
  contextWindow: string;
  diffHunk?: string;
  neighborImports: string[];
  rubric: string;
}

export interface AuditPack {
  version: '1.0.0';
  generatedAt: string;
  rootDir: string;
  activeSurfaces: string[];
  slices: AuditSlice[];
  unverifiedChecks: UnverifiedCheck[];
  truncated: boolean;
}

function extractContextWindow(rootDir: string, relPath: string, targetLine: number): string {
  const txt = safeReadText(path.join(rootDir, relPath));
  if (!txt) return '';
  const lines = txt.split(/\r?\n/);
  const start = Math.max(0, targetLine - 9);
  const end = Math.min(lines.length, targetLine + 8);
  return lines
    .slice(start, end)
    .map((l, idx) => `${String(start + idx + 1).padStart(4, ' ')} | ${l}`)
    .join('\n');
}

function extractNeighborImports(rootDir: string, relPath: string): string[] {
  const txt = safeReadText(path.join(rootDir, relPath));
  if (!txt) return [];
  const imports = new Set<string>();
  for (const m of txt.matchAll(/from\s+['"](\.[^'"]+)['"]|require\(['"](\.[^'"]+)['"]\)/g)) {
    imports.add(m[1] || m[2]);
  }
  for (const m of txt.matchAll(/^from\s+(\.[a-zA-Z0-9_.]+)\s+import/gm)) {
    imports.add(m[1]);
  }
  return Array.from(imports).slice(0, 8);
}

function buildRubric(finding: Finding): string {
  if (finding.surface === 'billing') {
    return 'Verify cryptographic signature verification on raw body, event.id idempotency, subscription lifecycle revocation, and server-side price lookup.';
  }
  if (finding.surface === 'aiLlm') {
    return 'Verify bounded token/step limits, per-user rate/credit quotas, prompt PII redaction, and strict schema validation of model outputs.';
  }
  if (finding.surface === 'mcp') {
    return 'Verify stderr-only logging for stdio transports, valid server.json metadata, and schema/auth boundaries on all MCP tools.';
  }
  return 'Verify root cause, input validation, least privilege, and add an automated regression test.';
}

export function generateAuditPack(
  graph: CapabilityGraph,
  findings: Finding[],
  unverifiedChecks: UnverifiedCheck[],
  outDir: string
): { pack: AuditPack; jsonPath: string; mdPath: string } {
  fs.mkdirSync(outDir, { recursive: true });

  const activeSurfaces = Object.entries(graph.surfaces)
    .filter(([, s]) => s.active)
    .map(([name]) => name);

  const slices: AuditSlice[] = [];
  let byteBudget = 4096;
  let truncated = false;

  for (const f of findings) {
    const contextWindow = extractContextWindow(graph.rootDir, f.path, f.line);
    const diffHunk = graph.diffHunks.get(f.path);
    const slice: AuditSlice = {
      findingId: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      category: f.category,
      path: f.path,
      line: f.line,
      title: f.title,
      remediation: f.remediation,
      contextWindow,
      diffHunk: diffHunk ? diffHunk.slice(0, 1500) : undefined,
      neighborImports: extractNeighborImports(graph.rootDir, f.path),
      rubric: buildRubric(f),
    };
    const size = Buffer.byteLength(JSON.stringify(slice), 'utf8');
    if (byteBudget + size > MAX_PACK_BYTES) {
      truncated = true;
      break;
    }
    byteBudget += size;
    slices.push(slice);
  }

  const pack: AuditPack = {
    version: '1.0.0',
    generatedAt: new Date().toISOString(),
    rootDir: graph.rootDir,
    activeSurfaces,
    slices,
    unverifiedChecks,
    truncated,
  };

  const jsonPath = path.join(outDir, 'audit-pack.json');
  const mdPath = path.join(outDir, 'audit-pack.md');
  fs.writeFileSync(jsonPath, JSON.stringify(pack, null, 2) + '\n', 'utf8');

  const mdLines: string[] = [
    '# BerryCheck Audit Pack',
    '',
    `- **Generated:** ${pack.generatedAt}`,
    `- **Active Surfaces:** ${activeSurfaces.join(', ') || 'none'}`,
    `- **Slices Included:** ${slices.length}${truncated ? ' (truncated at 48KB budget)' : ''}`,
    '',
  ];

  for (const s of slices) {
    mdLines.push(`## [${s.severity.toUpperCase()}] ${s.path}:${s.line} — ${s.title}`);
    mdLines.push(`- **Rule:** \`${s.ruleId}\` (${s.category})`);
    mdLines.push(`- **Rubric:** ${s.rubric}`);
    if (s.neighborImports.length > 0) {
      mdLines.push(`- **1-Hop Neighbors:** ${s.neighborImports.join(', ')}`);
    }
    if (s.contextWindow) {
      mdLines.push('```');
      mdLines.push(s.contextWindow);
      mdLines.push('```');
    }
    mdLines.push('');
  }

  if (unverifiedChecks.length > 0) {
    mdLines.push('## Unverified Checks');
    for (const u of unverifiedChecks) {
      mdLines.push(`- **${u.check}:** ${u.reason} (Verify: \`${u.howToVerify}\`)`);
    }
  }

  fs.writeFileSync(mdPath, mdLines.join('\n') + '\n', 'utf8');

  return { pack, jsonPath, mdPath };
}

export async function runAiReview(pack: AuditPack): Promise<string> {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return 'AI review skipped: GEMINI_API_KEY is not set in the environment.';
  }

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-2.5-flash',
      system_instruction:
        'You are a principal application security and production-readiness reviewer. Analyze the provided BerryCheck audit pack concisely: highlight top systemic risks, cross-cutting blind spots across billing/AI/MCP/auth, and exact next remediation actions in crisp Markdown.',
      input: JSON.stringify(pack, null, 2),
      generation_config: {
        max_output_tokens: 4096,
      },
      store: false,
    });
    if (interaction.output_text?.trim()) {
      return interaction.output_text.trim();
    }
  } catch (err: unknown) {
    try {
      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: `You are a principal application security and production-readiness reviewer. Analyze the provided BerryCheck audit pack concisely: highlight top systemic risks, cross-cutting blind spots across billing/AI/MCP/auth, and exact next remediation actions in crisp Markdown.\n\nAudit Pack Data:\n${JSON.stringify(pack, null, 2)}`,
      });
      if (response.text?.trim()) {
        return response.text.trim();
      }
    } catch (fallbackErr: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      const fallbackMsg = fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr);
      return `AI review encountered an error: ${msg || fallbackMsg}`;
    }
  }

  return 'No AI review output returned.';
}

