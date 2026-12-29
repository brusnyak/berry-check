/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { getOrBuildJsGraph, JS_AST_FILE_RE } from '../ast/jsGraph.ts';
import { readCachedText } from '../context.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

function isCommentLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('#')
  );
}

function isTestOrFixturePath(relPath: string): boolean {
  return /(^|\/)(tests?|__tests__|fixtures?|eval)\/|\.(test|spec)\./i.test(relPath);
}

export function analyzeAuthSurface(graph: CapabilityGraph): {
  findings: Finding[];
  assessed: boolean;
} {
  if (!graph.surfaces.authDb.active && !graph.surfaces.publicWeb.active) {
    return { findings: [], assessed: false };
  }

  const findings: Finding[] = [];
  const jsGraph = getOrBuildJsGraph(graph);
  const codeFiles = graph.targetFiles.filter(
    (f) => /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs|py|go)$/i.test(f) && !isTestOrFixturePath(f)
  );

  for (const rel of codeFiles) {
    const content = readCachedText(graph, rel);
    if (!content) continue;
    const normRel = rel.replace(/\\/g, '/');
    const mod = JS_AST_FILE_RE.test(normRel) ? jsGraph.modules.get(normRel) : undefined;

    if (mod) {
      for (const hit of mod.authHits) {
        if (hit.rule === 'cors-wildcard') {
          findings.push({
            id: `AUTH-001-${rel}:${hit.line}`,
            ruleId: 'berry:auth-cors-wildcard-credentials',
            title: 'CORS configured with wildcard origin ("*") and credentials enabled',
            description: `${rel}:${hit.line} pairs wildcard CORS origin with credentials=true, exposing authenticated endpoints to cross-origin token/cookie theft.`,
            category: 'Auth & Access Control',
            severity: 'high',
            confidence: 0.94,
            path: rel,
            line: hit.line,
            snippet: hit.snippet,
            findingClass: 'auth-cors-wildcard-credentials',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Use an explicit allowlist of trusted origins when credentials are enabled.',
            surface: 'authDb',
          });
        } else if (hit.rule === 'weak-jwt') {
          findings.push({
            id: `AUTH-002-${rel}:${hit.line}`,
            ruleId: 'berry:auth-weak-jwt-secret',
            title: 'Hardcoded or fallback JWT/session signing secret detected',
            description: `${rel}:${hit.line} provides a hardcoded literal or fallback signing secret, allowing attackers to forge session tokens.`,
            category: 'Auth & Access Control',
            severity: 'critical',
            confidence: 0.94,
            path: rel,
            line: hit.line,
            snippet: hit.snippet,
            findingClass: 'auth-weak-jwt-secret',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Require signing secrets strictly from environment variables and fail fast at startup if unset.',
            surface: 'authDb',
          });
        } else if (hit.rule === 'tls-disabled') {
          findings.push({
            id: `AUTH-003-${rel}:${hit.line}`,
            ruleId: 'berry:auth-tls-disabled',
            title: 'TLS certificate verification explicitly disabled',
            description: `${rel}:${hit.line} disables TLS certificate verification, exposing auth tokens and API traffic to MITM attacks.`,
            category: 'Auth & Access Control',
            severity: 'high',
            confidence: 0.95,
            path: rel,
            line: hit.line,
            snippet: hit.snippet,
            findingClass: 'auth-tls-disabled',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Remove TLS verification bypasses and configure proper CA certificates in staging/production.',
            surface: 'authDb',
          });
        }
      }
      // Fall through to fallback regex checks as well — AST catches function-call
      // patterns (cors(), jwt.sign(..., "literal")) while fallback catches direct
      // assignments (export const JWT_SECRET = "...", cors = { origin: '*', ... }).
    }

    // Fallback for Python / Go / unparsed files
    const lines = content.split(/\r?\n/);

    // Wildcard origin and credentials:true must be paired in the SAME
    // options object — separate configs in one file (public wildcard CORS
    // here, allowlisted credentialed CORS there) are not a vulnerability.
    const wildcardRe =
      /origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/i;
    const credentialsRe =
      /credentials\s*:\s*true|AllowCredentials\s*:\s*true|allow_credentials\s*=\s*True/i;
    const hasPairedWildcardCredentials = [...content.matchAll(/\{[^{}]*\}/g)].some(
      (m) => wildcardRe.test(m[0]) && credentialsRe.test(m[0])
    );
    if (hasPairedWildcardCredentials) {
      const lineIdx = lines.findIndex(
        (l) => !isCommentLine(l) && /origin\s*:\s*['"]\*['"]|allow_origins|Allow-Origin/i.test(l)
      );
      const line = Math.max(1, lineIdx + 1);
      findings.push({
        id: `AUTH-001-${rel}:${line}`,
        ruleId: 'berry:auth-cors-wildcard-credentials',
        title: 'CORS configured with wildcard origin ("*") and credentials enabled',
        description: `${rel}:${line} pairs wildcard CORS origin with credentials=true, exposing authenticated endpoints to cross-origin token/cookie theft.`,
        category: 'Auth & Access Control',
        severity: 'high',
        confidence: 0.9,
        path: rel,
        line,
        snippet: lines[line - 1]?.trim().slice(0, 140),
        findingClass: 'auth-cors-wildcard-credentials',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Use an explicit allowlist of trusted origins when credentials are enabled.',
        surface: 'authDb',
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (isCommentLine(l)) continue;

      if (
        /(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|TOKEN_SECRET)\s*\|\|\s*['"][^'"]{2,}['"]/i.test(l) ||
        /(?:const|let|var|export)\s+(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|TOKEN_SECRET)\s*=\s*['"][^'"]{2,}['"]/i.test(l) ||
        /os\.getenv\(\s*['"](?:JWT_SECRET|SECRET_KEY|SESSION_SECRET)['"]\s*,\s*['"][^'"]{2,}['"]\s*\)/i.test(l) ||
        /jwt\.sign\s*\([^,]+,\s*['"][A-Za-z0-9_!@#$%^&*-]{4,}['"]/i.test(l)
      ) {
        findings.push({
          id: `AUTH-002-${rel}:${i + 1}`,
          ruleId: 'berry:auth-weak-jwt-secret',
          title: 'Hardcoded or fallback JWT/session signing secret detected',
          description: `${rel}:${i + 1} provides a hardcoded literal or fallback signing secret, allowing attackers to forge session tokens.`,
          category: 'Auth & Access Control',
          severity: 'critical',
          confidence: 0.9,
          path: rel,
          line: i + 1,
          snippet: l.trim().slice(0, 140),
          findingClass: 'auth-weak-jwt-secret',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Require signing secrets strictly from environment variables and fail fast at startup if unset.',
          surface: 'authDb',
        });
      }

      if (
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|\bverify\s*=\s*False/i.test(
          l
        )
      ) {
        findings.push({
          id: `AUTH-003-${rel}:${i + 1}`,
          ruleId: 'berry:auth-tls-disabled',
          title: 'TLS certificate verification explicitly disabled',
          description: `${rel}:${i + 1} disables TLS certificate verification, exposing auth tokens and API traffic to MITM attacks.`,
          category: 'Auth & Access Control',
          severity: 'high',
          confidence: 0.92,
          path: rel,
          line: i + 1,
          snippet: l.trim().slice(0, 140),
          findingClass: 'auth-tls-disabled',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Remove TLS verification bypasses and configure proper CA certificates in staging/production.',
          surface: 'authDb',
        });
      }
    }
  }

  return { findings, assessed: codeFiles.length > 0 };
}
