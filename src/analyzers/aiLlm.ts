/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { getOrBuildJsGraph, JS_AST_FILE_RE } from '../ast/jsGraph.ts';
import { readCachedText } from '../context.ts';
import { maskNonCodeTokens, stripCommentsAndRegexLiterals } from './codeUtils.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

export function analyzeAiLlmSurface(graph: CapabilityGraph): Finding[] {
  if (!graph.surfaces.aiLlm.active) return [];
  const findings: Finding[] = [];
  const jsGraph = getOrBuildJsGraph(graph);

  const codeFiles = graph.targetFiles.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs|mts|py|go)$/i.test(f));

  for (const rel of codeFiles) {
    const content = readCachedText(graph, rel);
    if (!content) continue;
    const normRel = rel.replace(/\\/g, '/');
    const isJs = JS_AST_FILE_RE.test(normRel);
    const mod = isJs ? jsGraph.modules.get(normRel) : undefined;
    const maskedContent = stripCommentsAndRegexLiterals(content);
    const lines = content.split(/\r?\n/);

    const callsLlm =
      (mod?.callsLlm ?? false) ||
      /(?:interactions|models|chat\.completions|messages)\.create\s*\(|(?:generateContent|generateText|streamText|litellm\.completion)\s*\(/i.test(
        maskedContent
      );

    if (callsLlm) {
      // 1. Missing token cap ("Denial of Wallet" / OWASP LLM10)
      const hasTokenCap =
        (mod?.hasTokenCap ?? false) ||
        /max_tokens|max_output_tokens|maxOutputTokens|maxTokens/i.test(maskedContent);
      if (!hasTokenCap) {
        const lineIdx = lines.findIndex((l) =>
          /(?:interactions|models|chat\.completions|messages)\.create\s*\(|(?:generateContent|generateText|streamText|completion)\s*\(/i.test(
            maskNonCodeTokens(l)
          )
        );
        findings.push({
          id: `AI-001-${rel}:${lineIdx + 1}`,
          ruleId: 'berry:ai-unbounded-tokens',
          title: 'LLM invocation lacks max_tokens / max_output_tokens cap',
          description: `Model call in ${rel} does not specify an output token ceiling, risking unbounded generation costs (OWASP LLM10).`,
          category: 'AI Cost & Agent Safety',
          severity: 'medium',
          confidence: 0.85,
          path: rel,
          line: Math.max(1, lineIdx + 1),
          findingClass: 'ai-unbounded-tokens',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Configure max_output_tokens / max_tokens (or explicit length budgets) and request timeouts on LLM calls.',
          surface: 'aiLlm',
        });
      }

      // 2. Public/API route calling LLM without rate limiting or credit/quota guard
      const isRouteFile =
        /app\.(post|get|all)\s*\(|router\.(post|get)\s*\(|export\s+async\s+function\s+(POST|GET)|@app\.(post|get)|@router\.(post|get)/i.test(
          maskedContent
        );
      const mounts = jsGraph.routerMounts.get(normRel) ?? [];
      const protectedByParentMount = mounts.some((m) => m.protectedByRateLimiter);
      const hasRateOrQuota =
        protectedByParentMount ||
        (mod?.hasRateLimiterDefOrUsage ?? false) ||
        /rateLimit|ratelimit|Ratelimit|limiter|quota|credits|tokenBucket|checkUsage|consumeCredits|SlowAPI/i.test(
          maskedContent
        );
      if (isRouteFile && !hasRateOrQuota) {
        const lineIdx = lines.findIndex((l) =>
          /app\.post|router\.post|function\s+POST|@app\.post|@router\.post/i.test(maskNonCodeTokens(l))
        );
        findings.push({
          id: `AI-002-${rel}:${Math.max(1, lineIdx + 1)}`,
          ruleId: 'berry:ai-route-no-ratelimit',
          title: 'HTTP AI endpoint lacks visible rate limiting or per-user spend quota',
          description: `Route handler in ${rel} invokes an LLM API without rate-limiting or token/credit quota checks ("Denial of Wallet" exposure).`,
          category: 'AI Cost & Agent Safety',
          severity: 'high',
          confidence: 0.82,
          path: rel,
          line: Math.max(1, lineIdx + 1),
          findingClass: 'ai-route-no-ratelimit',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Enforce per-user/IP RPM & TPM rate limits and pre-flight credit/quota checks before calling upstream LLM APIs.',
          surface: 'aiLlm',
        });
      }

      // 3. Unbounded agent / tool loop
      if (mod) {
        for (const hit of mod.taintHits) {
          if (hit.rule !== 'ai-unbounded-loop') continue;
          findings.push({
            id: `AI-003-${rel}:${hit.line}`,
            ruleId: 'berry:ai-unbounded-agent-loop',
            title: hit.toolPattern ? 'Agentic tool-calling loop lacks explicit max-steps/iteration cap' : 'Potential unbounded agentic loop in LLM-handling module',
            description: hit.toolPattern
              ? `Agent loop in ${rel} executes tool calls inside a while-loop without a hard iteration limit (OWASP LLM06 Excessive Agency).`
              : `Module ${rel} calls an LLM and contains a while-loop without a hard iteration limit — possible unbounded agent loop (OWASP LLM06 Excessive Agency).`,
            category: 'AI Cost & Agent Safety',
            severity: hit.toolPattern ? 'high' : 'medium',
            confidence: hit.toolPattern ? 0.9 : 0.72,
            path: rel,
            line: hit.line,
            snippet: hit.snippet,
            findingClass: 'ai-unbounded-agent-loop',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Enforce a strict maximum step/turn counter (e.g. maxSteps <= 10) and total wall-clock timeout around agent loops.',
            evidenceChain: hit.evidenceChain,
            surface: 'aiLlm',
          });
        }
      } else if (callsLlm && /\bwhile\s*\(/i.test(maskedContent)) {
        const hasStepCap = /maxSteps|max_steps|maxIterations|max_iterations|maxTurns|MAX_TURNS|steps\s*<\s*\d+|iteration\s*<\s*\d+/i.test(
          maskedContent
        );
        if (!hasStepCap) {
          const lineIdx = lines.findIndex((l) => /\bwhile\s*\(/i.test(maskNonCodeTokens(l)));
          findings.push({
            id: `AI-003-${rel}:${Math.max(1, lineIdx + 1)}`,
            ruleId: 'berry:ai-unbounded-agent-loop',
            title: 'Potential unbounded agentic loop in LLM-handling module',
            description: `Module ${rel} calls an LLM and contains a while-loop without a hard iteration limit — possible unbounded agent loop (OWASP LLM06 Excessive Agency).`,
            category: 'AI Cost & Agent Safety',
            severity: 'medium',
            confidence: 0.72,
            path: rel,
            line: Math.max(1, lineIdx + 1),
            findingClass: 'ai-unbounded-agent-loop',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Enforce a strict maximum step/turn counter (e.g. maxSteps <= 10) and total wall-clock timeout around agent loops.',
            surface: 'aiLlm',
          });
        }
      }
    }

    // 4. Dangerous execution of LLM output (OWASP LLM05) & prompt PII logging (OWASP LLM02)
    const astUnsafeSinkLines = new Set<number>();
    if (mod) {
      for (const hit of mod.taintHits) {
        if (hit.rule !== 'ai-unsafe-sink') continue;
        astUnsafeSinkLines.add(hit.line);
        findings.push({
          id: `AI-004-${rel}:${hit.line}`,
          ruleId: 'berry:ai-unsafe-output-sink',
          title: 'Dangerous code/HTML execution sink in LLM-handling module',
          description: `Module ${rel} combines LLM calls with unsafe execution sink (${hit.snippet.slice(0, 60)}) — OWASP LLM05 Improper Output Handling.`,
          category: 'AI Cost & Agent Safety',
          severity: 'critical',
          confidence: 0.9,
          path: rel,
          line: hit.line,
          snippet: hit.snippet,
          findingClass: 'ai-unsafe-output-sink',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Never pass raw LLM output to eval/exec/shell/raw HTML; validate structured schemas (Zod/Pydantic) and use safe parameterized sinks.',
          evidenceChain: hit.evidenceChain,
          surface: 'aiLlm',
        });
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      const maskedLine = maskNonCodeTokens(l);
      if (!maskedLine) continue;

      if (callsLlm && !astUnsafeSinkLines.has(i + 1)) {
        // For JS/TS parsed via AST, avoid false positives on regex.exec(...)
        const sinkHit = mod
          ? /dangerouslySetInnerHTML/i.test(maskedLine)
          : /\b(?:eval|exec)\s*\(|new\s+Function\s*\(|dangerouslySetInnerHTML|shell\s*=\s*True/i.test(maskedLine);
        if (sinkHit) {
          findings.push({
            id: `AI-004-${rel}:${i + 1}`,
            ruleId: 'berry:ai-unsafe-output-sink',
            title: 'Dangerous code/HTML execution sink in LLM-handling module',
            description: `Module ${rel} combines LLM calls with unsafe execution sink (${l.trim().slice(0, 60)}) — OWASP LLM05 Improper Output Handling.`,
            category: 'AI Cost & Agent Safety',
            severity: 'critical',
            confidence: 0.84,
            path: rel,
            line: i + 1,
            snippet: l.trim().slice(0, 160),
            findingClass: 'ai-unsafe-output-sink',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Never pass raw LLM output to eval/exec/shell/raw HTML; validate structured schemas (Zod/Pydantic) and use safe parameterized sinks.',
            surface: 'aiLlm',
          });
        }
      }

      if (
        /(?:console\.log|logger\.info|print)\s*\([^)]*(?:prompt|userMessage|messages|system_instruction|completion|output_text)/i.test(
          maskedLine
        )
      ) {
        findings.push({
          id: `AI-005-${rel}:${i + 1}`,
          ruleId: 'berry:ai-prompt-logging',
          title: 'Raw LLM prompt or user message logged directly',
          description: `Logging raw prompts or model payloads at ${rel}:${i + 1} risks leaking customer PII and proprietary system instructions (OWASP LLM02).`,
          category: 'AI Cost & Agent Safety',
          severity: 'medium',
          confidence: 0.78,
          path: rel,
          line: i + 1,
          snippet: l.trim().slice(0, 160),
          findingClass: 'ai-prompt-logging',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Log structural metadata only (requestId, token counts, latency, model) and redact prompt/response payloads.',
          surface: 'aiLlm',
        });
      }
    }
  }

  return findings;
}
