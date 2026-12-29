/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Tier 1 security rule families for agentic, financial, and outbound-egress risks:
 *   1. Agent & MCP config supply-chain (ASI04/ASI05)
 *   2. High-impact action authorization (Fio-style / ASI02/ASI03/ASI09)
 *   3. Indirect prompt injection & memory poisoning (ASI01/ASI06)
 *   4. SSRF & outbound egress controls (CWE-918)
 */

import { getOrBuildJsGraph, type ModuleAstSummary } from '../ast/jsGraph.ts';
import { readCachedText } from '../context.ts';
import { extractRouteHandlers, maskNonCodeTokens, stripCommentsAndRegexLiterals } from './codeUtils.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

const AGENT_CONFIG_FILE_RE =
  /(?:^|\/)(?:\.?mcp\.json|claude_desktop_config\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.claude\/settings(?:\.local)?\.json)$/i;

const TEST_OR_DOC_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|docs?)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;

const CODE_FILE_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|py)$/i;

function isPinnedPackageSpec(spec: string): boolean {
  const s = spec.trim();
  if (!s) return true;
  if (/@(?:latest|next|canary|beta|alpha|main|master)$/i.test(s)) return false;
  // npm exact semver (@scope/pkg@1.2.3 or pkg@1.2.3) or Python ==1.2.3 or commit SHA
  if (/@\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(s)) return true;
  if (/==\d+\.\d+\.\d+/.test(s)) return true;
  if (/@[0-9a-f]{7,40}$/i.test(s)) return true;
  return false;
}

function analyzeAgentConfigs(graph: CapabilityGraph): Finding[] {
  const findings: Finding[] = [];
  const configFiles = graph.allFiles.filter((f) => AGENT_CONFIG_FILE_RE.test(f));

  for (const rel of configFiles) {
    if (TEST_OR_DOC_PATH_RE.test(rel)) continue;
    const raw = readCachedText(graph, rel);
    if (!raw) continue;

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      continue;
    }

    // 1a. Inspect mcpServers / servers entries
    const serverContainers = [
      parsed.mcpServers as Record<string, unknown> | undefined,
      parsed.servers as Record<string, unknown> | undefined,
    ];
    for (const container of serverContainers) {
      if (!container || typeof container !== 'object') continue;
      for (const [serverName, entryRaw] of Object.entries(container)) {
        if (!entryRaw || typeof entryRaw !== 'object') continue;
        const entry = entryRaw as Record<string, unknown>;
        const command = typeof entry.command === 'string' ? entry.command.trim() : '';
        const args = Array.isArray(entry.args) ? entry.args.map((a) => String(a)) : [];

        // Unpinned npx / uvx MCP server runners
        if (/^(?:npx|uvx|bunx|pnpx)$/i.test(command)) {
          const pkgArg = args.find((a) => !a.startsWith('-'));
          if (pkgArg && !isPinnedPackageSpec(pkgArg)) {
            findings.push({
              id: `AGENT-MCP-UNPINNED-${rel}-${serverName}`,
              ruleId: 'berry:mcp-unpinned-runner',
              title: `MCP server "${serverName}" uses unpinned ${command} package "${pkgArg}"`,
              description: `${rel} launches MCP server "${serverName}" via mutable runner argument "${pkgArg}". A compromised upstream release executes arbitrary code on the host/agent machine.`,
              category: 'MCP & Tool Boundaries',
              severity: 'high',
              confidence: 0.94,
              path: rel,
              line: 1,
              snippet: `${command} ${args.join(' ')}`.slice(0, 160),
              findingClass: 'mcp-unpinned-runner',
              dedupKey: '',
              detectedBy: ['berry-check'],
              remediation: `Pin "${pkgArg}" to an exact version (e.g. "${pkgArg}@1.2.3" or "==1.2.3") or install a verified local binary.`,
              surface: 'mcp',
              cwe: 'CWE-1357',
              owasp: ['ASI04:2026', 'LLM03:2025'],
            });
          }
        }

        // Shell wrapper execution in MCP configs
        if (/^(?:sh|bash|zsh|cmd|powershell)$/i.test(command) && args.some((a) => /^(-c|\/c)$/i.test(a))) {
          const cmdBody = args.slice(args.findIndex((a) => /^(-c|\/c)$/i.test(a)) + 1).join(' ');
          if (/\$\{|\$[A-Z_][A-Z0-9_]*|curl\s+|wget\s+/i.test(cmdBody)) {
            findings.push({
              id: `AGENT-MCP-SHELL-${rel}-${serverName}`,
              ruleId: 'berry:mcp-wildcard-permissions',
              title: `MCP server "${serverName}" executes shell wrapper with dynamic/remote command`,
              description: `${rel} spawns "${command} -c" with variable interpolation or remote download for MCP server "${serverName}".`,
              category: 'MCP & Tool Boundaries',
              severity: 'high',
              confidence: 0.9,
              path: rel,
              line: 1,
              snippet: `${command} ${args.join(' ')}`.slice(0, 160),
              findingClass: 'mcp-shell-exec',
              dedupKey: '',
              detectedBy: ['berry-check'],
              remediation: 'Invoke a pinned executable directly with static argv elements instead of wrapping commands in `sh -c`.',
              surface: 'mcp',
              cwe: 'CWE-78',
              owasp: ['ASI05:2026', 'ASI04:2026'],
            });
          }
        }

        // Remote HTTP/SSE MCP server URL checks
        const url = typeof entry.url === 'string' ? entry.url.trim() : '';
        if (url) {
          const isLocal = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[\:\:1\])(?:[:/]|$)/i.test(url);
          const isPlainHttp = /^http:\/\//i.test(url) && !isLocal;
          const headers =
            entry.headers && typeof entry.headers === 'object'
              ? (entry.headers as Record<string, unknown>)
              : {};
          const hasAuth =
            Object.keys(headers).some((k) => /authorization|api[-_]?key|x-auth|bearer/i.test(k)) ||
            Boolean(entry.auth || entry.oauth);

          if (isPlainHttp || (!isLocal && !hasAuth && /^https:\/\//i.test(url))) {
            findings.push({
              id: `AGENT-MCP-URL-${rel}-${serverName}`,
              ruleId: 'berry:mcp-remote-http-no-auth',
              title: isPlainHttp
                ? `MCP server "${serverName}" connects over unencrypted HTTP`
                : `Remote MCP server "${serverName}" lacks visible auth headers/OAuth config`,
              description: isPlainHttp
                ? `${rel} configures remote MCP server "${serverName}" with plaintext HTTP (${url}), exposing tool calls and credentials to interception.`
                : `${rel} connects to remote MCP endpoint (${url}) without visible Authorization headers or OAuth configuration.`,
              category: 'MCP & Tool Boundaries',
              severity: isPlainHttp ? 'high' : 'medium',
              confidence: isPlainHttp ? 0.96 : 0.78,
              path: rel,
              line: 1,
              snippet: url.slice(0, 160),
              findingClass: isPlainHttp ? 'mcp-insecure-transport' : 'mcp-remote-no-auth',
              dedupKey: '',
              detectedBy: ['berry-check'],
              remediation: isPlainHttp
                ? 'Switch the MCP endpoint to HTTPS and configure OAuth 2.1 or scoped Bearer authentication.'
                : 'Configure scoped Authorization headers (loaded from env) or OAuth 2.1 for remote MCP servers.',
              surface: 'mcp',
              cwe: isPlainHttp ? 'CWE-319' : 'CWE-306',
              owasp: ['ASI04:2026', 'ASI07:2026'],
            });
          }
        }

        // Wildcard autoApprove on MCP server entry
        const autoApprove = Array.isArray(entry.autoApprove) ? entry.autoApprove.map(String) : [];
        if (autoApprove.some((t) => t === '*' || t === 'all')) {
          findings.push({
            id: `AGENT-MCP-AUTOAPPROVE-${rel}-${serverName}`,
            ruleId: 'berry:mcp-wildcard-permissions',
            title: `MCP server "${serverName}" grants wildcard autoApprove permissions`,
            description: `${rel} sets autoApprove: ["*"] on "${serverName}", bypassing human confirmation for all tool calls.`,
            category: 'MCP & Tool Boundaries',
            severity: 'high',
            confidence: 0.95,
            path: rel,
            line: 1,
            snippet: JSON.stringify({ autoApprove }),
            findingClass: 'mcp-wildcard-permissions',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Replace wildcard autoApprove with an explicit allowlist of safe read-only tool names.',
            surface: 'mcp',
            cwe: 'CWE-250',
            owasp: ['ASI02:2026', 'ASI09:2026'],
          });
        }
      }
    }

    // 1b. Inspect Claude/agent settings permissions.allow & hooks
    const permissions = parsed.permissions as { allow?: unknown[] } | undefined;
    if (permissions && Array.isArray(permissions.allow)) {
      const dangerous = permissions.allow
        .map(String)
        .filter((p) => /^\*$|^Bash\(\*\)$|^Bash\(.*\)$|^WebFetch\(\*\)$|^mcp__\w+__\*$/i.test(p.trim()));
      const hasWildcard = dangerous.some((p) => /\*|\bBash\(\*\)/i.test(p));
      if (hasWildcard) {
        findings.push({
          id: `AGENT-PERM-WILDCARD-${rel}`,
          ruleId: 'berry:mcp-wildcard-permissions',
          title: 'Agent settings grant wildcard tool execution permissions',
          description: `${rel} allows unrestricted wildcard tool patterns (${dangerous.slice(0, 4).join(', ')}), violating least-agency principles.`,
          category: 'MCP & Tool Boundaries',
          severity: 'high',
          confidence: 0.94,
          path: rel,
          line: 1,
          snippet: dangerous.slice(0, 4).join(', '),
          findingClass: 'agent-wildcard-permissions',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Scope `permissions.allow` to specific read-only commands or explicit tool allowlists.',
          surface: 'mcp',
          cwe: 'CWE-250',
          owasp: ['ASI02:2026', 'ASI05:2026'],
        });
      }
    }
  }

  return findings;
}

const HIGH_IMPACT_TARGET_RE =
  /\b(transfer|payout|wire|withdraw|refund|debit|send[-_]?money|execute[-_]?payment|bulk[-_]?delete|delete[-_]?all|drop[-_]?table|truncate|reset[-_]?db|reset[-_]?database|approve[-_]?payment|close[-_]?account)\b/i;

const MONEY_MOVEMENT_RE =
  /\b(transfer|payout|wire|withdraw|refund|debit|send[-_]?money|execute[-_]?payment|approve[-_]?payment)\b/i;

const AUTH_GUARD_RE =
  /\b(requireAuth|requireAdmin|requireRole|authenticate|authMiddleware|verifyToken|verifyJwt|getSession|getCurrentUser|get_current_user|isAuthenticated|authorize|checkPermission|Depends\s*\(|login_required|req\.user|ctx\.auth|ctx\.user|session\??\.user|hasRole|hasScope)\b/i;

const ACTION_CONTROL_RE =
  /\b(idempotenc(?:y|yKey|_key)|confirm|confirmation|approve|approval|humanInTheLoop|requireApproval|stepUp|step_up|twoFactor|mfa|totp|allowlist|whitelist|beneficiaryAllowlist|spendLimit|maxAmount|dailyLimit|limitCheck|dualControl)\b/i;

const GLOBAL_AUTH_USE_RE =
  /(?:app|router)\.use\s*\([^)]*(?:requireAuth|authenticate|authMiddleware|verifyToken|verifyJwt)/i;

function analyzeHighImpactActions(rel: string, content: string, maskedContent: string): Finding[] {
  const findings: Finding[] = [];
  const hasGlobalAuth = GLOBAL_AUTH_USE_RE.test(maskedContent);

  // TS/JS route handlers via brace-matching helper
  if (!rel.endsWith('.py')) {
    const handlers = extractRouteHandlers(content);
    const lines = content.split(/\r?\n/);

    for (const h of handlers) {
      if (!['POST', 'PUT', 'PATCH', 'DELETE', 'ALL'].includes(h.method)) continue;
      if (!h.path || !HIGH_IMPACT_TARGET_RE.test(h.path)) continue;

      const regLine = lines[Math.max(0, h.bodyStartLine - 2)] ?? '';
      const combined = `${regLine}\n${h.body}`;
      const hasAuth = hasGlobalAuth || AUTH_GUARD_RE.test(combined);
      const isMoney = MONEY_MOVEMENT_RE.test(h.path) || MONEY_MOVEMENT_RE.test(h.body);
      const hasControl = ACTION_CONTROL_RE.test(combined);

      if (!hasAuth) {
        findings.push({
          id: `ACTION-AUTH-${rel}:${h.bodyStartLine}`,
          ruleId: 'berry:action-high-impact-unguarded',
          title: `High-impact route ${h.method} ${h.path} lacks authentication guard`,
          description: `Irreversible action route ${h.method} ${h.path} in ${rel}:${h.bodyStartLine} has no visible authentication or authorization check.`,
          category: 'Auth & Access Control',
          severity: 'critical',
          confidence: 0.88,
          path: rel,
          line: h.bodyStartLine,
          endLine: h.bodyEndLine,
          snippet: `${h.method} ${h.path}`,
          findingClass: 'high-impact-no-auth',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Require server-side authentication, role/ownership authorization, and (for financial actions) idempotency keys plus human/MFA confirmation.',
          cwe: 'CWE-862',
          owasp: ['ASI02:2026', 'ASI03:2026', 'ASI09:2026'],
        });
      } else if (isMoney && !hasControl) {
        findings.push({
          id: `ACTION-CTRL-${rel}:${h.bodyStartLine}`,
          ruleId: 'berry:action-high-impact-unguarded',
          title: `Money-movement route ${h.method} ${h.path} lacks idempotency, limit, or approval guard`,
          description: `Financial route ${h.method} ${h.path} in ${rel}:${h.bodyStartLine} is authenticated but lacks visible idempotency deduplication, destination allowlist, spend limit, or confirmation control.`,
          category: 'Billing & Revenue Integrity',
          severity: 'high',
          confidence: 0.82,
          path: rel,
          line: h.bodyStartLine,
          endLine: h.bodyEndLine,
          snippet: `${h.method} ${h.path}`,
          findingClass: 'high-impact-no-control',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Enforce an idempotency key, beneficiary allowlist or amount cap, and step-up/human approval for irreversible transfers or payouts.',
          cwe: 'CWE-841',
          owasp: ['ASI02:2026', 'ASI09:2026'],
        });
      }
    }
  }

  // MCP tool registrations carrying high-impact names
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const mcpToolMatch =
      raw.match(/(?:server\.(?:tool|registerTool)|registerTool)\s*\(\s*['"`]([^'"`]+)['"`]/) ??
      raw.match(/def\s+([a-zA-Z0-9_]+)\s*\(/);
    const isPyToolDef = raw.match(/def\s+/) && i > 0 && /@mcp\.tool|@tool/.test(lines[i - 1]);
    if (!mcpToolMatch) continue;
    if (raw.match(/def\s+/) && !isPyToolDef) continue;

    const toolName = mcpToolMatch[1];
    if (!HIGH_IMPACT_TARGET_RE.test(toolName)) continue;
    const window = lines.slice(i, Math.min(lines.length, i + 25)).join('\n');
    const hasAuth = AUTH_GUARD_RE.test(window);
    const hasControl = ACTION_CONTROL_RE.test(window);
    if (!hasAuth || (MONEY_MOVEMENT_RE.test(toolName) && !hasControl)) {
      findings.push({
        id: `ACTION-TOOL-${rel}:${i + 1}`,
        ruleId: 'berry:action-high-impact-unguarded',
        title: `High-impact agent/MCP tool "${toolName}" lacks authorization or confirmation guard`,
        description: `Tool "${toolName}" in ${rel}:${i + 1} performs an irreversible action without visible auth verification or human-in-the-loop confirmation.`,
        category: 'MCP & Tool Boundaries',
        severity: !hasAuth ? 'critical' : 'high',
        confidence: 0.86,
        path: rel,
        line: i + 1,
        snippet: raw.trim().slice(0, 140),
        findingClass: 'high-impact-tool-unguarded',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Require scoped authorization, explicit confirmation/approval token, and idempotency/allowlist checks before executing high-impact tool calls.',
        surface: 'mcp',
        cwe: 'CWE-862',
        owasp: ['ASI02:2026', 'ASI03:2026', 'ASI09:2026'],
      });
    }
  }

  return findings;
}

const UNTRUSTED_VAR_RE =
  /\b(?:req\.(?:body|query|params)|user(?:Message|Input|Prompt|Data|Text)|external\w*|fetched\w*|webpage\w*|html\w*|scraped?\w*|email(?:Body|Content|Text)?|ticket\w*|issue(?:Body|Content)?|comment\w*|document\w*|docContent|tool(?:Output|Result)\w*|retrieved\w*|ragContext|untrusted\w*|payload\w*|message\.content)\b/i;

const SYSTEM_PROMPT_KEY_RE =
  /\b(systemInstruction|system_instruction|systemPrompt|system_prompt)\s*[:=]|role\s*[:=]\s*['"`]system['"`]/i;

const SANITIZE_PROMPT_RE =
  /\b(sanitize|escapePrompt|wrapUntrusted|untrusted_data|delimit|quoteUntrusted|stripInjection)\b|<untrusted/i;

const MEMORY_WRITE_RE =
  /\b(?:memory|memoryStore|agentMemory|vectorStore|longTermMemory)\.(?:add|save|set|upsert|write|store)\s*\(|\b(?:saveMemory|writeMemory|storeMemory)\s*\(/i;

const MEMORY_SCOPE_RE =
  /\b(userId|user_id|tenantId|tenant_id|ownerId|owner_id|workspaceId|namespace|sessionId|session_id)\b/i;

const MEMORY_PROVENANCE_RE =
  /\b(provenance|source|origin|trustLevel|trust_level|verified|createdBy|author)\b/i;

const OUTBOUND_HTTP_RE =
  /\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|https?\.get|https?\.request|requests\.(?:get|post|put|delete)|httpx\.(?:get|post|AsyncClient))\s*\(\s*([^,\n)]+)/i;

const SSRF_SAFE_GUARD_RE =
  /\b(allowlist|whitelist|ALLOWED_HOSTS|ALLOWED_DOMAINS|allowedDomains|allowedHosts|isAllowedUrl|isSafeUrl|isPrivateIp|BLOCKED_CIDRS|safeFetch|validateUrl|ssrf|169\.254\.169\.254|is_private|ipaddress)\b/i;

const DYNAMIC_URL_ARG_RE =
  /(?:req\.(?:query|body|params)\.[a-zA-Z0-9_]+|args\.(?:url|endpoint|uri|target)|input\.(?:url|endpoint|uri|target)|\b(?:targetUrl|userUrl|webhookUrl|callbackUrl|fetchUrl|remoteUrl|endpointUrl|url)\b)/i;

function analyzeCodeFlows(
  rel: string,
  content: string,
  mod?: ModuleAstSummary
): { findings: Finding[]; mcpToolPoisoningCount: number } {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const maskedContent = stripCommentsAndRegexLiterals(content);
  const fileHasPromptSanitizer = (mod?.hasPromptSanitizer ?? false) || SANITIZE_PROMPT_RE.test(content);
  const fileHasSsrfGuard = (mod?.hasSsrfGuard ?? false) || SSRF_SAFE_GUARD_RE.test(content);
  let mcpToolPoisoningCount = 0;

  const astSsrfLines = new Set<number>();
  const astIpiLines = new Set<number>();
  const astMemLines = new Set<number>();

  if (mod) {
    for (const hit of mod.taintHits) {
      if (hit.rule === 'ssrf' && !fileHasSsrfGuard) {
        astSsrfLines.add(hit.line);
        findings.push({
          id: `NET-SSRF-AST-${rel}:${hit.line}`,
          ruleId: 'berry:net-ssrf-unguarded',
          title: 'Dynamic outbound HTTP request lacks URL allowlist or private-IP egress guard',
          description:
            hit.detail ??
            `Outbound request at ${rel}:${hit.line} passes tainted URL input without scheme/host allowlist or private-IP blocking.`,
          category: 'Security & Secrets',
          severity: 'high',
          confidence: 0.92,
          path: rel,
          line: hit.line,
          snippet: hit.snippet,
          findingClass: 'ssrf-unguarded',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Validate URL scheme (https: only), match hostname against an explicit allowlist, resolve DNS, and reject loopback, RFC1918, and link-local (169.254.169.254) addresses.',
          evidenceChain: hit.evidenceChain,
          cwe: 'CWE-918',
          owasp: ['ASI02:2026', 'LLM06:2025'],
        });
      } else if (hit.rule === 'ai-prompt-injection' && !fileHasPromptSanitizer) {
        astIpiLines.add(hit.line);
        findings.push({
          id: `AI-IPI-AST-${rel}:${hit.line}`,
          ruleId: 'berry:ai-indirect-prompt-injection',
          title: 'Untrusted external/user input interpolated directly into system prompt',
          description:
            hit.detail ??
            `Line ${hit.line} in ${rel} concatenates untrusted input into system instructions, allowing indirect prompt injection.`,
          category: 'AI Cost & Agent Safety',
          severity: 'high',
          confidence: 0.9,
          path: rel,
          line: hit.line,
          snippet: hit.snippet,
          findingClass: 'indirect-prompt-injection',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Keep system instructions static. Pass untrusted content in a separate user/tool role message wrapped in explicit delimiters and enforce output schema validation.',
          evidenceChain: hit.evidenceChain,
          surface: 'aiLlm',
          cwe: 'CWE-1427',
          owasp: ['ASI01:2026', 'LLM01:2025'],
        });
      } else if (hit.rule === 'ai-memory-unscoped') {
        astMemLines.add(hit.line);
        findings.push({
          id: `AI-MEM-AST-${rel}:${hit.line}`,
          ruleId: 'berry:ai-unscoped-memory-write',
          title: 'Agent memory write lacks tenant/user scoping or provenance metadata',
          description: `Persistent memory write at ${rel}:${hit.line} does not include user/tenant namespace scoping and provenance metadata.`,
          category: 'AI Cost & Agent Safety',
          severity: 'high',
          confidence: 0.86,
          path: rel,
          line: hit.line,
          snippet: hit.snippet,
          findingClass: 'ai-memory-poisoning',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Scope every persistent memory entry to a verified user/tenant namespace and record source provenance + trust level before retrieval.',
          evidenceChain: hit.evidenceChain,
          surface: 'aiLlm',
          cwe: 'CWE-284',
          owasp: ['ASI06:2026', 'LLM08:2025'],
        });
      }
    }

    for (const mcpHit of mod.mcpToolHits) {
      mcpToolPoisoningCount++;
      findings.push({
        id: `AGENT-MCP-POISON-${rel}:${mcpHit.line}-${mcpHit.toolName}`,
        ruleId: 'berry:mcp-tool-poisoning',
        title: `MCP tool "${mcpHit.toolName}" contains hidden instruction or poisoning marker`,
        description: mcpHit.reason,
        category: 'MCP & Tool Boundaries',
        severity: 'critical',
        confidence: 0.96,
        path: rel,
        line: mcpHit.line,
        snippet: mcpHit.snippet,
        findingClass: 'mcp-tool-poisoning',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Remove hidden prompt tags, invisible zero-width unicode characters, and cross-tool behavioral instructions from MCP tool descriptions.',
        surface: 'mcp',
        cwe: 'CWE-1427',
        owasp: ['ASI01:2026', 'ASI04:2026'],
      });
    }
  }

  // Fallback line checks (essential for Python and multi-line/non-JS constructs not already caught by AST)
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
      continue;
    }
    if (/example(Bad|Good)/.test(raw)) continue;

    // 3a. Indirect prompt injection: untrusted content concatenated into system prompt
    const window3 = lines.slice(i, Math.min(lines.length, i + 3)).join(' ');
    if (!astIpiLines.has(i + 1) && SYSTEM_PROMPT_KEY_RE.test(raw) && !fileHasPromptSanitizer) {
      const hasDynamicInterp =
        (/\$\{[^}]+\}/.test(window3) || /\bf["'][^"']*\{[^}]+\}/.test(window3) || /\+\s*[a-zA-Z_$]/.test(window3));
      if (hasDynamicInterp && UNTRUSTED_VAR_RE.test(window3)) {
        findings.push({
          id: `AI-IPI-${rel}:${i + 1}`,
          ruleId: 'berry:ai-indirect-prompt-injection',
          title: 'Untrusted external/user input interpolated directly into system prompt',
          description: `Line ${i + 1} in ${rel} concatenates untrusted input into system instructions, allowing indirect prompt injection to hijack agent behavior.`,
          category: 'AI Cost & Agent Safety',
          severity: 'high',
          confidence: 0.87,
          path: rel,
          line: i + 1,
          snippet: trimmed.slice(0, 160),
          findingClass: 'indirect-prompt-injection',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Keep system instructions static. Pass untrusted content in a separate user/tool role message wrapped in explicit delimiters and enforce output schema validation.',
          surface: 'aiLlm',
          cwe: 'CWE-1427',
          owasp: ['ASI01:2026', 'LLM01:2025'],
        });
      }
    }

    // 3b. Unscoped / untagged agent memory write (memory poisoning)
    const maskedLine = maskNonCodeTokens(raw);
    if (!astMemLines.has(i + 1) && maskedLine && MEMORY_WRITE_RE.test(maskedLine)) {
      const memWindow = lines.slice(i, Math.min(lines.length, i + 8)).join('\n');
      const hasScope = MEMORY_SCOPE_RE.test(memWindow);
      const hasProvenance = MEMORY_PROVENANCE_RE.test(memWindow);
      if (!hasScope || !hasProvenance) {
        findings.push({
          id: `AI-MEM-${rel}:${i + 1}`,
          ruleId: 'berry:ai-unscoped-memory-write',
          title: !hasScope
            ? 'Agent memory write lacks tenant/user scoping (cross-session poisoning risk)'
            : 'Agent memory write lacks provenance/source metadata',
          description: `Persistent memory write at ${rel}:${i + 1} does not visibly include ${!hasScope ? 'user/tenant namespace scoping' : 'provenance/trust metadata'}, risking persistent memory poisoning across sessions.`,
          category: 'AI Cost & Agent Safety',
          severity: !hasScope ? 'high' : 'medium',
          confidence: 0.8,
          path: rel,
          line: i + 1,
          snippet: trimmed.slice(0, 160),
          findingClass: 'ai-memory-poisoning',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Scope every persistent memory entry to a verified user/tenant namespace and record source provenance + trust level before retrieval.',
          surface: 'aiLlm',
          cwe: 'CWE-284',
          owasp: ['ASI06:2026', 'LLM08:2025'],
        });
      }
    }

    // 4. SSRF & outbound egress controls (fallback line check; complements the AST taint sink
    // above and covers `fetch(String(req.query.url))`-style wrappers the AST sink may miss).
    // Never shadows a line the AST already flagged, and only fires for untrusted request
    // input (req.query / req.body / request.params) so safe fetches such as `fetch(url)`
    // where `url` is a loop variable over literal URLs, or `fetch(\`${new URL(x).origin}/...\`)`,
    // are not flagged here (they are handled by the AST analysis on JS/TS files).
    if (!astSsrfLines.has(i + 1)) {
      const httpMatch = raw.match(OUTBOUND_HTTP_RE);
      if (httpMatch && !fileHasSsrfGuard) {
        const arg = httpMatch[1].trim();
        const isLiteralOnly = /^['"][^'"]+['"]$/.test(arg);
        // Only treat the argument as SSRF-relevant when it is built directly from
        // untrusted request input. A bare variable or a URL-origin expression is left
        // to the AST taint analysis on JS/TS files.
        const isUntrustedRequestInput = /(?:req|request)\.(?:query|body|params)\./i.test(arg);
        if (!isLiteralOnly && isUntrustedRequestInput) {
          findings.push({
            id: `NET-SSRF-${rel}:${i + 1}`,
            ruleId: 'berry:net-ssrf-unguarded',
            title: 'Dynamic outbound HTTP request lacks URL allowlist or private-IP egress guard',
            description: `Outbound request at ${rel}:${i + 1} passes dynamic URL expression "${arg.slice(0, 60)}" without visible scheme/host allowlist or cloud-metadata/private-IP blocking (169.254.169.254, RFC1918).`,
            category: 'Security & Secrets',
            severity: 'high',
            confidence: 0.84,
            path: rel,
            line: i + 1,
            snippet: trimmed.slice(0, 160),
            findingClass: 'ssrf-unguarded',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Validate URL scheme (https: only), match hostname against an explicit allowlist, resolve DNS, and reject loopback, RFC1918, and link-local (169.254.169.254) addresses.',
            cwe: 'CWE-918',
            owasp: ['ASI02:2026', 'LLM06:2025'],
          });
        }
      }
    }
  }

  findings.push(...analyzeHighImpactActions(rel, content, maskedContent));
  return { findings, mcpToolPoisoningCount };
}

export function analyzeAgentSecurity(graph: CapabilityGraph): {
  findings: Finding[];
  assessedCategories: string[];
} {
  const findings: Finding[] = [];
  const assessed = new Set<string>();
  const jsGraph = getOrBuildJsGraph(graph);

  const configFindings = analyzeAgentConfigs(graph);
  if (configFindings.length > 0 || graph.allFiles.some((f) => AGENT_CONFIG_FILE_RE.test(f))) {
    assessed.add('MCP & Tool Boundaries');
  }
  findings.push(...configFindings);

  const codeFiles = graph.targetFiles.filter(
    (f) => CODE_FILE_RE.test(f) && !TEST_OR_DOC_PATH_RE.test(f)
  );
  if (codeFiles.length > 0) {
    assessed.add('Security & Secrets');
  }

  for (const rel of codeFiles) {
    // Skip BerryCheck's own rule documentation & analyzer implementation regex definitions
    if (/^src\/(?:rules|analyzers\/|ast\/)/.test(rel)) continue;
    const content = readCachedText(graph, rel);
    if (!content) continue;
    const mod = jsGraph.modules.get(rel.replace(/\\/g, '/'));
    const res = analyzeCodeFlows(rel, content, mod);
    if (res.mcpToolPoisoningCount > 0) {
      assessed.add('MCP & Tool Boundaries');
    }
    findings.push(...res.findings);
  }

  return { findings, assessedCategories: Array.from(assessed) };
}
