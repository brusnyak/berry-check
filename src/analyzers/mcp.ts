/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { safeReadText } from '../context.ts';
import { maskNonCodeTokens, stripCommentsAndRegexLiterals } from './codeUtils.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

export function analyzeMcpSurface(graph: CapabilityGraph): Finding[] {
  if (!graph.surfaces.mcp.active) return [];
  const findings: Finding[] = [];

  // 1. Validate server.json manifest if present
  const serverJsonText = safeReadText(path.join(graph.rootDir, 'server.json'));
  if (serverJsonText) {
    const serverJson = graph.manifests.serverJson;
    if (!serverJson) {
      findings.push({
        id: 'MCP-001-server.json:1',
        ruleId: 'berry:mcp-invalid-manifest',
        title: 'server.json is not valid JSON',
        description: 'MCP server.json manifest failed JSON parsing.',
        category: 'MCP & Tool Boundaries',
        severity: 'high',
        confidence: 1.0,
        path: 'server.json',
        line: 1,
        findingClass: 'mcp-invalid-manifest',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Fix JSON syntax in server.json and validate against the official MCP server schema.',
        surface: 'mcp',
      });
    } else {
      const name = typeof serverJson.name === 'string' ? serverJson.name : '';
      const version = typeof serverJson.version === 'string' ? serverJson.version : '';
      if (!name || !/^[a-z0-9.-]+\/[a-z0-9._-]+$/i.test(name)) {
        findings.push({
          id: 'MCP-002-server.json:1',
          ruleId: 'berry:mcp-manifest-name',
          title: 'server.json name missing or not in reverse-DNS owner/name format',
          description: 'MCP registry manifests require a globally unique reverse-DNS identifier (e.g. io.github.owner/repo).',
          category: 'MCP & Tool Boundaries',
          severity: 'medium',
          confidence: 0.9,
          path: 'server.json',
          line: 1,
          findingClass: 'mcp-manifest-name',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Set "name" in server.json to reverse-DNS format such as "io.github.<user>/<server>".',
          surface: 'mcp',
        });
      }
      if (!version || !/^\d+\.\d+\.\d+/.test(version)) {
        findings.push({
          id: 'MCP-003-server.json:1',
          ruleId: 'berry:mcp-manifest-version',
          title: 'server.json missing valid SemVer version',
          description: 'MCP server.json must specify a SemVer version string.',
          category: 'MCP & Tool Boundaries',
          severity: 'medium',
          confidence: 0.9,
          path: 'server.json',
          line: 1,
          findingClass: 'mcp-manifest-version',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Add a valid SemVer "version" (e.g. "1.0.0") to server.json.',
          surface: 'mcp',
        });
      }

      const packages = Array.isArray(serverJson.packages) ? serverJson.packages : [];
      for (const pkg of packages) {
        if (!pkg || typeof pkg !== 'object') continue;
        const envVars = Array.isArray((pkg as { environmentVariables?: unknown[] }).environmentVariables)
          ? ((pkg as { environmentVariables: Array<Record<string, unknown>> }).environmentVariables)
          : [];
        for (const ev of envVars) {
          const evName = String(ev.name ?? '');
          if (/(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)/i.test(evName) && ev.isSecret !== true) {
            findings.push({
              id: `MCP-004-server.json:${evName}`,
              ruleId: 'berry:mcp-env-secret-flag',
              title: `MCP environment variable "${evName}" missing "isSecret": true`,
              description: `server.json declares sensitive env var "${evName}" without isSecret: true, risking plaintext display in MCP clients.`,
              category: 'MCP & Tool Boundaries',
              severity: 'high',
              confidence: 0.92,
              path: 'server.json',
              line: 1,
              findingClass: 'mcp-env-secret-flag',
              dedupKey: '',
              detectedBy: ['berry-check'],
              remediation: `Set "isSecret": true on "${evName}" inside server.json environmentVariables.`,
              surface: 'mcp',
            });
          }
        }
      }
    }
  }

  // 2. Stdio stdout pollution & unauthenticated 0.0.0.0 binding
  const codeFiles = graph.targetFiles.filter((f) => /\.(ts|tsx|js|jsx|mjs|py|rs)$/i.test(f));
  for (const rel of codeFiles) {
    const content = safeReadText(path.join(graph.rootDir, rel));
    if (!content) continue;
    const maskedContent = stripCommentsAndRegexLiterals(content);
    const isMcpStdio = /StdioServerTransport|mcp\.server\.stdio|FastMCP|transport\s*=\s*["']stdio["']/i.test(maskedContent);
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      const maskedLine = maskNonCodeTokens(l);
      if (!maskedLine) continue;

      if (isMcpStdio) {
        if (/\bconsole\.log\s*\(/.test(maskedLine)) {
          findings.push({
            id: `MCP-005-${rel}:${i + 1}`,
            ruleId: 'berry:mcp-stdio-stdout-pollution',
            title: 'console.log() writes to stdout in MCP stdio server (corrupts JSON-RPC)',
            description: `MCP stdio transport uses stdout strictly for JSON-RPC frames. console.log() at ${rel}:${i + 1} will break host client parsing.`,
            category: 'MCP & Tool Boundaries',
            severity: 'high',
            confidence: 0.95,
            path: rel,
            line: i + 1,
            snippet: l.trim().slice(0, 140),
            findingClass: 'mcp-stdio-stdout-pollution',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Replace console.log() with console.error() or a stderr logger.',
            surface: 'mcp',
          });
        }
        if (rel.endsWith('.py') && /(?:^|\s)print\s*\(/.test(maskedLine) && !/file\s*=\s*sys\.stderr/.test(maskedLine)) {
          findings.push({
            id: `MCP-006-${rel}:${i + 1}`,
            ruleId: 'berry:mcp-stdio-stdout-pollution',
            title: 'Python print() writes to stdout in MCP stdio server (corrupts JSON-RPC)',
            description: `Bare print() at ${rel}:${i + 1} writes to stdout in a stdio MCP server, corrupting JSON-RPC transport.`,
            category: 'MCP & Tool Boundaries',
            severity: 'high',
            confidence: 0.92,
            path: rel,
            line: i + 1,
            snippet: l.trim().slice(0, 140),
            findingClass: 'mcp-stdio-stdout-pollution',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Use Python logging (stderr) or print(..., file=sys.stderr).',
            surface: 'mcp',
          });
        }
      }

      // 0.0.0.0 bind check must run on the RAW line because the address is a
      // string literal that maskNonCodeTokens would blank out.
      const isDocExample = /example(Bad|Good)/.test(l);
      if (!isDocExample && /listen\s*\([^)]*0\.0\.0\.0|host\s*=\s*["']0\.0\.0\.0["']/i.test(l)) {
        const hasAuth = /bearer|oauth|authorization|apiKey|x-api-key|authenticate/i.test(maskedContent);
        if (!hasAuth) {
          findings.push({
            id: `MCP-007-${rel}:${i + 1}`,
            ruleId: 'berry:mcp-unauthenticated-bind',
            title: 'MCP HTTP/SSE server binds 0.0.0.0 without visible authentication',
            description: `Server in ${rel}:${i + 1} listens on all network interfaces (0.0.0.0) without OAuth/token authentication.`,
            category: 'MCP & Tool Boundaries',
            severity: 'critical',
            confidence: 0.85,
            path: rel,
            line: i + 1,
            snippet: l.trim().slice(0, 140),
            findingClass: 'mcp-unauthenticated-bind',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Bind to 127.0.0.1 for local servers, or enforce OAuth 2.1 / Bearer token verification on remote HTTP/SSE MCP transports.',
            surface: 'mcp',
          });
        }
      }
    }
  }

  return findings;
}
