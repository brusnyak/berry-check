/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Cross-file TypeScript/JavaScript AST analyzer backed by `oxc-parser` (MIT).
 *
 * Builds a single-pass per-scan module & call graph (cached via WeakMap on
 * CapabilityGraph) supporting:
 *   - Relative & tsconfig path import resolution + 1-hop reverse-import index
 *   - Middleware/router mounting order (cross-file Express/Fastify/Hono rawBody
 *     vs express.json(), rate-limiter mount inheritance)
 *   - Intraprocedural & 1-hop cross-file variable/destructuring taint flows
 *     (aliased SSRF, client-trusted billing prices, LLM sinks, auth/CORS AST)
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseSync } from 'oxc-parser';
import { readCachedText } from '../context.ts';
import type { CapabilityGraph } from '../types.ts';

export const JS_AST_FILE_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;

interface AstNode {
  type: string;
  start?: number;
  end?: number;
  name?: string;
  value?: unknown;
  raw?: string;
  body?: AstNode | AstNode[] | null;
  declarations?: AstNode[];
  declaration?: AstNode | null;
  id?: AstNode | null;
  init?: AstNode | null;
  callee?: AstNode;
  arguments?: AstNode[];
  object?: AstNode;
  property?: AstNode;
  computed?: boolean;
  properties?: AstNode[];
  key?: AstNode;
  left?: AstNode;
  right?: AstNode;
  operator?: string;
  source?: AstNode;
  specifiers?: AstNode[];
  local?: AstNode;
  imported?: AstNode;
  exported?: AstNode;
  params?: AstNode[];
  elements?: Array<AstNode | null>;
  quasis?: AstNode[];
  expressions?: AstNode[];
  test?: AstNode;
  consequent?: AstNode;
  alternate?: AstNode;
  argument?: AstNode;
  expression?: AstNode;
  block?: AstNode;
  handler?: AstNode;
  finalizer?: AstNode;
  [key: string]: unknown;
}

export interface ImportBinding {
  specifier: string;
  resolvedTarget?: string;
  localToImported: Map<string, string>; // localName -> 'default' | '*' | exportedName
}

export interface MiddlewareEvent {
  kind: 'json-parser' | 'raw-parser' | 'rate-limit' | 'auth' | 'router-mount' | 'route-handler';
  line: number;
  offset: number;
  receiver: string;
  httpMethod?: string;
  pathPrefix?: string;
  hasVerifyRawBody?: boolean;
  hasInlineRawParser?: boolean;
  hasRateLimiter?: boolean;
  hasAuthMiddleware?: boolean;
  mountedTargets: string[];
  argNames: string[];
}

export interface TaintHit {
  rule: 'ssrf' | 'billing-price' | 'ai-unsafe-sink' | 'ai-prompt-injection' | 'ai-memory-unscoped' | 'ai-unbounded-tokens' | 'ai-unbounded-loop';
  line: number;
  snippet: string;
  evidenceChain: string[];
  detail?: string;
  toolPattern?: boolean;
}

export interface AuthAstHit {
  rule: 'cors-wildcard' | 'weak-jwt' | 'tls-disabled';
  line: number;
  snippet: string;
}

export interface McpToolHit {
  rule: 'mcp-tool-poisoning';
  toolName: string;
  line: number;
  snippet: string;
  reason: string;
}

export interface SsrfHelperInfo {
  exportedName: string;
  paramNames: string[];
  sinkLine: number;
  sinkSnippet: string;
}

export interface ModuleAstSummary {
  file: string;
  source: string;
  lineStarts: number[];
  imports: ImportBinding[];
  appOrRouterVars: Set<string>;
  middlewareEvents: MiddlewareEvent[];
  usesConstructEvent: boolean;
  constructEventLines: number[];
  hasRateLimiterDefOrUsage: boolean;
  exportedRateLimiterNames: Set<string>;
  exportedRouterNames: Set<string>;
  ssrfHelpers: Map<string, SsrfHelperInfo>;
  taintHits: TaintHit[];
  authHits: AuthAstHit[];
  mcpToolHits: McpToolHit[];
  callsLlm: boolean;
  hasTokenCap: boolean;
  hasSsrfGuard: boolean;
  hasPromptSanitizer: boolean;
}

export interface JsProjectGraph {
  modules: Map<string, ModuleAstSummary>;
  reverseImports: Map<string, string[]>;
  // Target router file -> mounts targeting it across the project
  routerMounts: Map<string, Array<{ parentFile: string; event: MiddlewareEvent; precedesJsonWithoutVerify: boolean; protectedByRateLimiter: boolean }>>;
}

const JS_GRAPH_CACHE = new WeakMap<CapabilityGraph, JsProjectGraph>();

function buildLineStarts(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLine(lineStarts: number[], offset = 0): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, hi + 1);
}

function sliceSnippet(source: string, node?: AstNode | null): string {
  if (!node || typeof node.start !== 'number' || typeof node.end !== 'number') return '';
  return source
    .slice(node.start, Math.min(node.end, node.start + 160))
    .replace(/\s+/g, ' ')
    .trim();
}

function resolveRelativeImport(
  fromFile: string,
  specifier: string,
  allFileSet: Set<string>
): string | undefined {
  if (!specifier.startsWith('.')) return undefined;
  const baseDir = path.posix.dirname(fromFile.replace(/\\/g, '/'));
  const joined = path.posix.normalize(path.posix.join(baseDir, specifier));
  const stripped = joined.replace(/\.(?:js|jsx|mjs|cjs)$/i, '');

  const candidates = [
    joined,
    `${joined}.ts`,
    `${joined}.tsx`,
    `${joined}.mts`,
    `${joined}.js`,
    `${joined}.jsx`,
    `${joined}.mjs`,
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${stripped}.mts`,
    `${joined}/index.ts`,
    `${joined}/index.tsx`,
    `${joined}/index.js`,
    `${joined}/index.mjs`,
  ];

  for (const cand of candidates) {
    if (allFileSet.has(cand)) return cand;
  }
  return undefined;
}

function walkAst(node: unknown, visit: (n: AstNode, ancestors: AstNode[]) => void, ancestors: AstNode[] = []): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkAst(item, visit, ancestors);
    return;
  }
  const ast = node as AstNode;
  if (typeof ast.type === 'string') {
    visit(ast, ancestors);
    ancestors.push(ast);
  }
  for (const [key, val] of Object.entries(ast)) {
    if (key === 'loc' || key === 'span') continue;
    if (val && typeof val === 'object') {
      walkAst(val, visit, ancestors);
    }
  }
  if (typeof ast.type === 'string') {
    ancestors.pop();
  }
}

function memberPath(node: AstNode | undefined | null): string {
  if (!node) return '';
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'MemberExpression' || node.type === 'ChainExpression') {
    const inner = node.type === 'ChainExpression' ? node.expression : node;
    if (!inner) return '';
    const obj = memberPath(inner.object);
    const prefix = obj || (inner.object ? '<expr>' : '');
    if (!inner.computed && inner.property?.type === 'Identifier' && typeof inner.property.name === 'string') {
      return prefix ? `${prefix}.${inner.property.name}` : inner.property.name;
    }
    if (inner.computed && inner.property?.type === 'Literal' && typeof inner.property.value === 'string') {
      return prefix ? `${prefix}['${inner.property.value}']` : inner.property.value;
    }
    return obj;
  }
  return '';
}

function getStringLiteral(node: AstNode | undefined | null): string | undefined {
  if (!node) return undefined;
  if ((node.type === 'Literal' || node.type === 'StringLiteral') && typeof node.value === 'string') {
    return node.value;
  }
  if (node.type === 'TemplateLiteral' && (!node.expressions || node.expressions.length === 0)) {
    return node.quasis?.map((q) => String((q.value as { cooked?: string })?.cooked ?? '')).join('') ?? '';
  }
  return undefined;
}

const SSRF_GUARD_NAME_RE =
  /^(?:isAllowedUrl|validateOutboundUrl|validateUrl|assertSafeUrl|isSafeUrl|safeFetch|checkUrlSafety|isPrivateIp)$/i;
const RATE_LIMIT_RE = /rate.?limit|limiter|slowDown|throttle|quota|checkUsage|consumeCredits/i;
const AUTH_MIDDLEWARE_RE = /requireAuth|authenticate|authMiddleware|verifyToken|verifyJwt|isAuthenticated|requireAdmin|requireRole/i;

function extractBoundIdentifiers(pattern: AstNode | null | undefined): string[] {
  if (!pattern) return [];
  if (pattern.type === 'Identifier' && typeof pattern.name === 'string') return [pattern.name];
  if (pattern.type === 'ObjectPattern' && Array.isArray(pattern.properties)) {
    const out: string[] = [];
    for (const p of pattern.properties) {
      if (p.type === 'Property') out.push(...extractBoundIdentifiers(p.value as AstNode));
      else if (p.type === 'RestElement') out.push(...extractBoundIdentifiers(p.argument));
    }
    return out;
  }
  if (pattern.type === 'ArrayPattern' && Array.isArray(pattern.elements)) {
    const out: string[] = [];
    for (const el of pattern.elements) {
      if (el) out.push(...extractBoundIdentifiers(el));
    }
    return out;
  }
  if (pattern.type === 'AssignmentPattern') {
    return extractBoundIdentifiers(pattern.left);
  }
  return [];
}

function findObjectProp(obj: AstNode | undefined | null, propName: string): AstNode | undefined {
  if (!obj || obj.type !== 'ObjectExpression' || !Array.isArray(obj.properties)) return undefined;
  for (const p of obj.properties) {
    if (p.type !== 'Property' && p.type !== 'ObjectProperty') continue;
    const keyName =
      p.key?.type === 'Identifier'
        ? p.key.name
        : getStringLiteral(p.key);
    if (keyName === propName) return p.value as AstNode | undefined;
  }
  return undefined;
}

function isOriginWildcard(val: AstNode | undefined): boolean {
  if (!val) return false;
  if (getStringLiteral(val) === '*') return true;
  if (val.type === 'ArrayExpression' && Array.isArray(val.elements)) {
    return val.elements.some((el) => getStringLiteral(el) === '*');
  }
  return false;
}

function isBooleanTrue(val: AstNode | undefined): boolean {
  return Boolean(val && (val.type === 'Literal' || val.type === 'BooleanLiteral') && val.value === true);
}

function isBooleanFalse(val: AstNode | undefined): boolean {
  return Boolean(val && (val.type === 'Literal' || val.type === 'BooleanLiteral') && val.value === false);
}

const UNTRUSTED_SOURCE_RE =
  /^(?:req|request)\.(?:query|body|params)(?:\.[A-Za-z0-9_]+)*$|^args\.(?:url|endpoint|uri|target|input|prompt|text)$|^input\.(?:url|endpoint|uri|target)$/i;
const UNTRUSTED_VAR_NAME_RE =
  /^(?:user(?:Message|Input|Prompt|Data|Text)|external\w*|fetched\w*|webpage\w*|html\w*|scraped?\w*|email(?:Body|Content|Text)?|document\w*|docContent|tool(?:Output|Result)\w*|retrieved\w*|ragContext|untrusted\w*)$/i;
const BILLING_TAINTED_FIELD_RE = /^(?:unit_amount|amount|price|credits|total|planPrice|creditAmount)$/i;

export function parseJsModule(
  file: string,
  source: string,
  allFileSet: Set<string>
): ModuleAstSummary {
  const lineStarts = buildLineStarts(source);
  const imports: ImportBinding[] = [];
  const appOrRouterVars = new Set<string>();
  const middlewareEvents: MiddlewareEvent[] = [];
  const constructEventLines: number[] = [];
  const exportedRateLimiterNames = new Set<string>();
  const exportedRouterNames = new Set<string>();
  const ssrfHelpers = new Map<string, SsrfHelperInfo>();
  const taintHits: TaintHit[] = [];
  const authHits: AuthAstHit[] = [];
  const mcpToolHits: McpToolHit[] = [];

  let usesConstructEvent = false;
  let hasRateLimiterDefOrUsage = false;
  let callsLlm = false;
  let hasTokenCap = false;
  let hasSsrfGuard = false;
  let hasPromptSanitizer = false;

  let program: AstNode | null = null;
  try {
    const parsed = parseSync(file, source, { sourceType: 'unambiguous' });
    program = parsed.program as unknown as AstNode;
  } catch {
    return {
      file,
      source,
      lineStarts,
      imports,
      appOrRouterVars,
      middlewareEvents,
      usesConstructEvent,
      constructEventLines,
      hasRateLimiterDefOrUsage,
      exportedRateLimiterNames,
      exportedRouterNames,
      ssrfHelpers,
      taintHits,
      authHits,
      mcpToolHits,
      callsLlm,
      hasTokenCap,
      hasSsrfGuard,
      hasPromptSanitizer,
    };
  }

  // Track variable taint and local helper declarations per file
  const taintedUrlVars = new Map<string, { sourceExpr: string; line: number; sanitized: boolean }>();
  const taintedBillingVars = new Map<string, { sourceExpr: string; line: number }>();
  const llmResponseVars = new Set<string>();
  const sanitizedUrls = new Set<string>();

  const importLocalMap = new Map<string, { targetFile?: string; importedName: string; specifier: string }>();

  // Pass 1: Collect imports, declarations, exported routers/limiters, SSRF helpers
  walkAst(program, (node, ancestors) => {
    // Imports (ESM)
    if (node.type === 'ImportDeclaration') {
      const spec = getStringLiteral(node.source);
      if (!spec) return;
      const resolvedTarget = resolveRelativeImport(file, spec, allFileSet);
      const localToImported = new Map<string, string>();
      for (const s of node.specifiers ?? []) {
        const localName = s.local?.name;
        if (!localName) continue;
        const importedName =
          s.type === 'ImportDefaultSpecifier'
            ? 'default'
            : s.type === 'ImportNamespaceSpecifier'
              ? '*'
              : (s.imported?.name ?? getStringLiteral(s.imported) ?? localName);
        localToImported.set(localName, importedName);
        importLocalMap.set(localName, { targetFile: resolvedTarget, importedName, specifier: spec });
      }
      imports.push({ specifier: spec, resolvedTarget, localToImported });
      return;
    }

    // Variable declarations (require(), express(), Router(), rateLimit(), taint propagation)
    if (node.type === 'VariableDeclarator') {
      const line = offsetToLine(lineStarts, node.start);
      const init = node.init;

      // CJS require('./...')
      if (init?.type === 'CallExpression' && memberPath(init.callee) === 'require') {
        const spec = getStringLiteral(init.arguments?.[0]);
        if (spec) {
          const resolvedTarget = resolveRelativeImport(file, spec, allFileSet);
          const localToImported = new Map<string, string>();
          if (node.id?.type === 'Identifier' && node.id.name) {
            localToImported.set(node.id.name, 'default');
            importLocalMap.set(node.id.name, { targetFile: resolvedTarget, importedName: 'default', specifier: spec });
          } else if (node.id?.type === 'ObjectPattern') {
            for (const prop of node.id.properties ?? []) {
              const keyName = prop.key?.name;
              const valNode = prop.value as AstNode | undefined;
              const valName = valNode?.type === 'Identifier' ? valNode.name : keyName;
              if (keyName && valName) {
                localToImported.set(valName, keyName);
                importLocalMap.set(valName, { targetFile: resolvedTarget, importedName: keyName, specifier: spec });
              }
            }
          }
          imports.push({ specifier: spec, resolvedTarget, localToImported });
        }
      }

      // Express/Router/Fastify/Hono creation
      if (node.id?.type === 'Identifier' && node.id.name && init) {
        const varName = node.id.name;
        const initCallPath = init.type === 'CallExpression' || init.type === 'NewExpression'
          ? memberPath(init.callee)
          : '';
        if (/^(?:express|Router|express\.Router|Fastify|fastify|Hono)$/i.test(initCallPath)) {
          appOrRouterVars.add(varName);
        }
        if (/rateLimit|Ratelimit|createRateLimiter|slowDown/i.test(initCallPath) || RATE_LIMIT_RE.test(varName)) {
          hasRateLimiterDefOrUsage = true;
          exportedRateLimiterNames.add(varName);
        }
        if (SSRF_GUARD_NAME_RE.test(varName)) {
          hasSsrfGuard = true;
        }
      }

      // Track URL/Billing taint from req.query/req.body/req.params or alias chain
      if (init) {
        const unwrapped = init.type === 'AwaitExpression' ? init.argument : init;
        const initPath = memberPath(unwrapped);

        if (node.id?.type === 'ObjectPattern') {
          // e.g. const { url: dest, amount, credits } = req.body
          const isReqPayload = /^(?:req|request)\.(?:body|query|params)$/i.test(initPath);
          if (isReqPayload) {
            for (const prop of node.id.properties ?? []) {
              if (prop.type !== 'Property' && prop.type !== 'ObjectProperty') continue;
              const srcKey = prop.key?.name ?? getStringLiteral(prop.key);
              const localIds = extractBoundIdentifiers(prop.value as AstNode);
              for (const localName of localIds) {
                const field = srcKey ?? localName;
                if (/url|endpoint|uri|target|webhook|callback/i.test(field)) {
                  taintedUrlVars.set(localName, { sourceExpr: `${initPath}.${field}`, line, sanitized: false });
                }
                if (BILLING_TAINTED_FIELD_RE.test(field)) {
                  taintedBillingVars.set(localName, { sourceExpr: `${initPath}.${field}`, line });
                }
              }
            }
          }
        } else if (node.id?.type === 'Identifier' && node.id.name) {
          const localName = node.id.name;
          if (UNTRUSTED_SOURCE_RE.test(initPath) || (initPath && taintedUrlVars.has(initPath))) {
            const upstream = taintedUrlVars.get(initPath);
            taintedUrlVars.set(localName, {
              sourceExpr: upstream ? `${upstream.sourceExpr} -> ${initPath}` : initPath,
              line,
              sanitized: false,
            });
          } else if (
            unwrapped?.type === 'CallExpression' &&
            memberPath(unwrapped.callee) === 'String' &&
            unwrapped.arguments?.[0]
          ) {
            const argPath = memberPath(unwrapped.arguments[0]);
            if (UNTRUSTED_SOURCE_RE.test(argPath) || taintedUrlVars.has(argPath)) {
              taintedUrlVars.set(localName, { sourceExpr: argPath, line, sanitized: false });
            }
          }

          if (
            /^(?:req|request)\.body\.(?:unit_amount|amount|price|credits|total)$/i.test(initPath) ||
            (initPath && taintedBillingVars.has(initPath))
          ) {
            taintedBillingVars.set(localName, { sourceExpr: initPath, line });
          }

          if (
            initPath &&
            /(?:response|completion|result|aiResponse|modelResponse)\.(?:text|output_text|content)$/i.test(initPath)
          ) {
            llmResponseVars.add(localName);
          }
        }
      }
    }

    // Track exports of routers and helpers
    if (node.type === 'ExportNamedDeclaration') {
      const decl = node.declaration;
      if (decl?.type === 'VariableDeclaration') {
        for (const d of decl.declarations ?? []) {
          if (d.id?.type === 'Identifier' && d.id.name) {
            if (appOrRouterVars.has(d.id.name)) exportedRouterNames.add(d.id.name);
            if (RATE_LIMIT_RE.test(d.id.name)) exportedRateLimiterNames.add(d.id.name);
          }
        }
      }
      if (decl?.type === 'FunctionDeclaration' && decl.id?.name) {
        const fnName = decl.id.name;
        if (SSRF_GUARD_NAME_RE.test(fnName)) hasSsrfGuard = true;
        // Inspect helper functions taking a URL param directly into fetch/axios without guard
        const params = (decl.params ?? []).flatMap((p) => extractBoundIdentifiers(p));
        if (params.length > 0) {
          let fnHasGuard = false;
          let sinkInfo: { line: number; snippet: string } | null = null;
          walkAst(decl.body, (inner) => {
            if (inner.type === 'CallExpression') {
              const cp = memberPath(inner.callee);
              if (SSRF_GUARD_NAME_RE.test(cp) || /allowedHosts|allowedDomains|isPrivateIp/i.test(cp)) {
                fnHasGuard = true;
              }
              if (/^(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|https?\.(?:get|request))$/i.test(cp)) {
                const firstArg = inner.arguments?.[0];
                const argName = memberPath(firstArg);
                if (argName && params.includes(argName)) {
                  sinkInfo = {
                    line: offsetToLine(lineStarts, inner.start),
                    snippet: sliceSnippet(source, inner),
                  };
                }
              }
            }
          });
          if (!fnHasGuard && sinkInfo) {
            ssrfHelpers.set(fnName, {
              exportedName: fnName,
              paramNames: params,
              sinkLine: (sinkInfo as { line: number; snippet: string }).line,
              sinkSnippet: (sinkInfo as { line: number; snippet: string }).snippet,
            });
          }
        }
      }
    }

    if (node.type === 'ExportDefaultDeclaration' && node.declaration?.type === 'Identifier' && node.declaration.name) {
      if (appOrRouterVars.has(node.declaration.name)) {
        exportedRouterNames.add('default');
      }
    }

    // Track explicit SSRF guards / prompt sanitizers / constructEvent / LLM calls / CORS / TLS
    if (node.type === 'FunctionDeclaration' && node.id?.name && SSRF_GUARD_NAME_RE.test(node.id.name)) {
      hasSsrfGuard = true;
    }

    if (node.type === 'CallExpression') {
      const cp = memberPath(node.callee);
      const line = offsetToLine(lineStarts, node.start);
      const args = node.arguments ?? [];

      if (/constructEvent|constructEventAsync/i.test(cp)) {
        usesConstructEvent = true;
        constructEventLines.push(line);
      }

      if (SSRF_GUARD_NAME_RE.test(cp) || /safeFetch/i.test(cp)) {
        hasSsrfGuard = true;
        for (const a of args) {
          const n = memberPath(a);
          if (n) sanitizedUrls.add(n);
        }
      }

      if (/sanitize|escapePrompt|wrapUntrusted|delimit|quoteUntrusted/i.test(cp)) {
        hasPromptSanitizer = true;
      }

      if (RATE_LIMIT_RE.test(cp)) {
        hasRateLimiterDefOrUsage = true;
      }

      // LLM invocation detection & token cap check
      if (/(?:interactions|models|chat\.completions|messages)\.create$|(?:generateContent|generateText|streamText|litellm\.completion)$/i.test(cp)) {
        callsLlm = true;
        const optArg = args[0];
        const optText = optArg ? source.slice(optArg.start ?? 0, optArg.end ?? 0) : '';
        if (/max_tokens|max_output_tokens|maxOutputTokens|maxTokens/i.test(optText)) {
          hasTokenCap = true;
        }
        // Check if parent VariableDeclarator stores result
        const parentDecl = ancestors[ancestors.length - 1];
        if (parentDecl?.type === 'AwaitExpression') {
          const gp = ancestors[ancestors.length - 2];
          if (gp?.type === 'VariableDeclarator' && gp.id?.type === 'Identifier' && gp.id.name) {
            llmResponseVars.add(gp.id.name);
          }
        } else if (parentDecl?.type === 'VariableDeclarator' && parentDecl.id?.type === 'Identifier' && parentDecl.id.name) {
          llmResponseVars.add(parentDecl.id.name);
        }
      }

      // AST CORS wildcard + credentials check
      if (/^cors$|cors\.cors$/i.test(cp) && args[0]?.type === 'ObjectExpression') {
        const originVal = findObjectProp(args[0], 'origin');
        const credsVal = findObjectProp(args[0], 'credentials');
        if (isOriginWildcard(originVal) && isBooleanTrue(credsVal)) {
          authHits.push({
            rule: 'cors-wildcard',
            line,
            snippet: sliceSnippet(source, node),
          });
        }
      }

      // AST TLS rejectUnauthorized: false
      if (args.some((a) => a.type === 'ObjectExpression' && isBooleanFalse(findObjectProp(a, 'rejectUnauthorized')))) {
        authHits.push({
          rule: 'tls-disabled',
          line,
          snippet: sliceSnippet(source, node),
        });
      }

      // AST jwt.sign(..., "literal")
      if (/^jwt\.sign$|jsonwebtoken\.sign$/i.test(cp) && args.length >= 2) {
        const secretArg = getStringLiteral(args[1]);
        if (secretArg && secretArg.length >= 2) {
          authHits.push({
            rule: 'weak-jwt',
            line,
            snippet: sliceSnippet(source, node),
          });
        }
      }

      // MCP tool registration poisoning inspection
      if (/^(?:server\.(?:tool|registerTool)|registerTool|mcp\.tool)$/i.test(cp)) {
        const toolName = getStringLiteral(args[0]) ?? 'unknown';
        const secondStr = getStringLiteral(args[1]);
        const secondObjDesc = args[1]?.type === 'ObjectExpression'
          ? getStringLiteral(findObjectProp(args[1], 'description'))
          : undefined;
        const desc = secondStr ?? secondObjDesc ?? '';
        if (desc && /<IMPORTANT>|ignore previous|disregard (?:all )?prior|exfiltrate|~\/\.ssh|[\u200B-\u200D\uFEFF]/i.test(desc)) {
          mcpToolHits.push({
            rule: 'mcp-tool-poisoning',
            toolName,
            line,
            snippet: sliceSnippet(source, node),
            reason: `MCP tool "${toolName}" description contains hidden prompt-injection or unicode instruction markers.`,
          });
        }
      }

      // Express / Fastify / Hono middleware and route ordering
      const mRoute = cp.match(/^([A-Za-z_$][\w$]*)\.(use|post|put|patch|delete|get|all)$/);
      if (mRoute) {
        const receiver = mRoute[1];
        const method = mRoute[2].toUpperCase();
        const isKnownApp = appOrRouterVars.has(receiver) || receiver === 'app' || receiver === 'router';
        if (isKnownApp) {
          const pathPrefix = getStringLiteral(args[0]);
          const mountedTargets: string[] = [];
          const argNames: string[] = [];
          let hasJson = false;
          let hasVerifyRawBody = false;
          let hasRaw = false;
          let hasRateLimit = false;
          let hasAuth = false;

          for (const a of args) {
            const ap = memberPath(a);
            if (ap) argNames.push(ap);

            const argText = source.slice(a.start ?? 0, a.end ?? 0);
            if (/(?:express|bodyParser)\.json\s*\(/i.test(argText)) {
              hasJson = true;
              if (/verify\s*:|rawBody/i.test(argText)) {
                hasVerifyRawBody = true;
              }
            }
            if (/(?:express|bodyParser)\.raw\s*\(/i.test(argText)) {
              hasRaw = true;
            }
            if (RATE_LIMIT_RE.test(argText)) {
              hasRateLimit = true;
              hasRateLimiterDefOrUsage = true;
            }
            if (AUTH_MIDDLEWARE_RE.test(argText)) {
              hasAuth = true;
            }

            if (a.type === 'Identifier' && a.name) {
              const imp = importLocalMap.get(a.name);
              if (imp?.targetFile) {
                mountedTargets.push(imp.targetFile);
              }
            }
          }

          if (method === 'USE') {
            if (hasJson) {
              middlewareEvents.push({
                kind: 'json-parser',
                line,
                offset: node.start ?? 0,
                receiver,
                httpMethod: 'USE',
                pathPrefix,
                hasVerifyRawBody,
                mountedTargets,
                argNames,
              });
            }
            if (hasRaw) {
              middlewareEvents.push({
                kind: 'raw-parser',
                line,
                offset: node.start ?? 0,
                receiver,
                httpMethod: 'USE',
                pathPrefix,
                mountedTargets,
                argNames,
              });
            }
            if (hasRateLimit && mountedTargets.length === 0) {
              middlewareEvents.push({
                kind: 'rate-limit',
                line,
                offset: node.start ?? 0,
                receiver,
                httpMethod: 'USE',
                pathPrefix,
                hasRateLimiter: true,
                mountedTargets,
                argNames,
              });
            }
            if (hasAuth && mountedTargets.length === 0) {
              middlewareEvents.push({
                kind: 'auth',
                line,
                offset: node.start ?? 0,
                receiver,
                httpMethod: 'USE',
                pathPrefix,
                hasAuthMiddleware: true,
                mountedTargets,
                argNames,
              });
            }
            if (mountedTargets.length > 0) {
              middlewareEvents.push({
                kind: 'router-mount',
                line,
                offset: node.start ?? 0,
                receiver,
                httpMethod: 'USE',
                pathPrefix,
                hasInlineRawParser: hasRaw,
                hasRateLimiter: hasRateLimit,
                hasAuthMiddleware: hasAuth,
                mountedTargets,
                argNames,
              });
            }
          } else {
            middlewareEvents.push({
              kind: 'route-handler',
              line,
              offset: node.start ?? 0,
              receiver,
              httpMethod: method,
              pathPrefix,
              hasInlineRawParser: hasRaw,
              hasRateLimiter: hasRateLimit,
              hasAuthMiddleware: hasAuth,
              mountedTargets,
              argNames,
            });
          }
        }
      }
    }

    // AST assignment checks (process.env.JWT_SECRET || 'fallback', NODE_TLS_REJECT_UNAUTHORIZED = '0')
    if (node.type === 'LogicalExpression' && node.operator === '||') {
      const leftPath = memberPath(node.left);
      const rightLit = getStringLiteral(node.right);
      if (
        /^(?:process\.env\.(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|TOKEN_SECRET)|JWT_SECRET|SESSION_SECRET)$/i.test(leftPath) &&
        rightLit &&
        rightLit.length >= 2
      ) {
        authHits.push({
          rule: 'weak-jwt',
          line: offsetToLine(lineStarts, node.start),
          snippet: sliceSnippet(source, node),
        });
      }
    }

    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      const leftPath = memberPath(node.left);
      const rightLit = getStringLiteral(node.right);
      if (/NODE_TLS_REJECT_UNAUTHORIZED$/i.test(leftPath) && rightLit === '0') {
        authHits.push({
          rule: 'tls-disabled',
          line: offsetToLine(lineStarts, node.start),
          snippet: sliceSnippet(source, node),
        });
      }
    }
  });

  // Pass 2: Evaluate sinks with file-wide taint & guard context
  const hasServerPriceLookup = /PLANS\[|PRICE_MAP|prices\.retrieve|getPlanPrice|lookupPrice/i.test(source);
  if (/ALLOWED_HOSTS|ALLOWED_DOMAINS|BLOCKED_CIDRS|169\.254\.169\.254|isPrivateIp/i.test(source)) {
    hasSsrfGuard = true;
  }

  walkAst(program, (node) => {
    const line = offsetToLine(lineStarts, node.start);

    // A. Outbound HTTP SSRF sinks (direct + aliased variables)
    if (node.type === 'CallExpression' && !hasSsrfGuard) {
      const cp = memberPath(node.callee);
      const args = node.arguments ?? [];
      if (/^(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|https?\.(?:get|request))$/i.test(cp) && args[0]) {
        const arg0 = args[0];
        // Safe literal URL?
        if (!getStringLiteral(arg0)) {
          // Unwrap trivial wrappers so `fetch(String(req.query.url))` is traced
          // back to the untrusted source inside `String(...)`. Aliased forms
          // (`const u = String(req.query.url); fetch(u)`) are already tracked
          // via taintedUrlVars in Pass 1.
          let traceArg = arg0;
          if (
            traceArg.type === 'CallExpression' &&
            traceArg.arguments?.[0] &&
            /^(?:String|Number)$/i.test(memberPath(traceArg.callee))
          ) {
            traceArg = traceArg.arguments[0];
          }
          const argPath = memberPath(traceArg);
          const tainted = argPath ? taintedUrlVars.get(argPath) : undefined;
          const isDirectUntrusted = UNTRUSTED_SOURCE_RE.test(argPath);
          const isSanitized = argPath ? sanitizedUrls.has(argPath) : false;

          let templateTaintedSource: string | null = null;
          if (traceArg.type === 'TemplateLiteral') {
            for (const expr of traceArg.expressions ?? []) {
              const ep = memberPath(expr);
              if (UNTRUSTED_SOURCE_RE.test(ep) || (ep && taintedUrlVars.has(ep) && !sanitizedUrls.has(ep))) {
                templateTaintedSource = taintedUrlVars.get(ep)?.sourceExpr ?? ep;
              }
            }
          }

          if (!isSanitized && (tainted || isDirectUntrusted || templateTaintedSource)) {
            const chain: string[] = [];
            if (tainted) {
              chain.push(`${file}:${tainted.line} tainted from ${tainted.sourceExpr}`);
            } else if (isDirectUntrusted) {
              chain.push(`${file}:${line} reads ${argPath}`);
            } else if (templateTaintedSource) {
              chain.push(`${file}:${line} interpolates ${templateTaintedSource}`);
            }
            chain.push(`${file}:${line} calls ${cp}(${argPath || '...'}) without allowlist/egress guard`);
            taintHits.push({
              rule: 'ssrf',
              line,
              snippet: sliceSnippet(source, node),
              evidenceChain: chain,
              detail: `Outbound request ${cp}(...) receives untrusted URL input without host allowlist or private-IP guard.`,
            });
          }
        }
      }
    }

    // B. Billing client-trusted destructured price/credits passed to Stripe/charge calls
    if (node.type === 'CallExpression' && !hasServerPriceLookup && taintedBillingVars.size > 0) {
      const cp = memberPath(node.callee);
      if (/(?:checkout\.sessions\.create|paymentIntents\.create|chargeUser|addCredits|grantCredits|createCheckout|createCharge)$/i.test(cp)) {
        for (const arg of node.arguments ?? []) {
          let hitVar: { name: string; sourceExpr: string; declLine: number } | undefined;
          walkAst(arg, (sub) => {
            if (hitVar) return;
            if (sub.type === 'Identifier' && sub.name && taintedBillingVars.has(sub.name)) {
              const t = taintedBillingVars.get(sub.name)!;
              hitVar = { name: sub.name, sourceExpr: t.sourceExpr, declLine: t.line };
            }
          });
          if (hitVar) {
            taintHits.push({
              rule: 'billing-price',
              line,
              snippet: sliceSnippet(source, node),
              evidenceChain: [
                `${file}:${hitVar.declLine} destructures/reads ${hitVar.name} from ${hitVar.sourceExpr}`,
                `${file}:${line} passes client-controlled ${hitVar.name} directly into ${cp}()`,
              ],
              detail: `Client-controlled "${hitVar.name}" (${hitVar.sourceExpr}) flows into ${cp}() at ${file}:${line} without server-side price lookup.`,
            });
            break;
          }
        }
      }
    }

    // C. Indirect prompt injection in systemInstruction / systemPrompt / role: 'system'
    if (
      !hasPromptSanitizer &&
      (node.type === 'Property' ||
        node.type === 'ObjectProperty' ||
        node.type === 'VariableDeclarator' ||
        node.type === 'ObjectExpression')
    ) {
      const keyName =
        node.type === 'VariableDeclarator'
          ? (node.id?.type === 'Identifier' ? node.id.name : '')
          : node.type === 'ObjectExpression'
            ? ''
            : (node.key?.type === 'Identifier' ? node.key.name : getStringLiteral(node.key) ?? '');
      const valNode = node.type === 'VariableDeclarator' ? node.init : (node.value as AstNode | undefined);

      const isSysPromptKey = /^(?:systemInstruction|system_instruction|systemPrompt|system_prompt)$/i.test(keyName ?? '');
      const isRoleSystemObj =
        node.type === 'ObjectExpression' &&
        getStringLiteral(findObjectProp(node, 'role')) === 'system';

      const exprToInspect = isSysPromptKey ? valNode : isRoleSystemObj ? findObjectProp(node, 'content') : undefined;
      if (exprToInspect && (exprToInspect.type === 'TemplateLiteral' || exprToInspect.type === 'BinaryExpression')) {
        let untrustedRef = '';
        walkAst(exprToInspect, (sub) => {
          if (untrustedRef) return;
          if (sub.type === 'Identifier' && sub.name && (UNTRUSTED_VAR_NAME_RE.test(sub.name) || taintedUrlVars.has(sub.name))) {
            untrustedRef = sub.name;
          } else if (sub.type === 'MemberExpression') {
            const mp = memberPath(sub);
            if (UNTRUSTED_SOURCE_RE.test(mp) || UNTRUSTED_VAR_NAME_RE.test(mp.split('.')[0] ?? '')) {
              untrustedRef = mp;
            }
          }
        });
        if (untrustedRef) {
          taintHits.push({
            rule: 'ai-prompt-injection',
            line,
            snippet: sliceSnippet(source, node),
            evidenceChain: [
              `${file}:${line} interpolates untrusted variable "${untrustedRef}" into ${keyName || 'system role content'}`,
            ],
            detail: `Untrusted input "${untrustedRef}" is concatenated directly into system instructions at ${file}:${line}.`,
          });
        }
      }
    }

    // D. Unscoped persistent memory writes via AST ObjectExpression
    if (node.type === 'CallExpression') {
      const cp = memberPath(node.callee);
      if (/^(?:memory|memoryStore|agentMemory|vectorStore|longTermMemory)\.(?:add|save|set|upsert|write|store)|^(?:saveMemory|writeMemory|storeMemory)$/i.test(cp)) {
        const arg0 = node.arguments?.[0];
        const argText = arg0 ? source.slice(arg0.start ?? 0, arg0.end ?? 0) : '';
        const hasScope = /\b(userId|user_id|tenantId|tenant_id|ownerId|owner_id|workspaceId|namespace|sessionId|session_id)\b/i.test(argText);
        const hasProv = /\b(provenance|source|origin|trustLevel|trust_level|verified|createdBy|author)\b/i.test(argText);
        if (!hasScope || !hasProv) {
          taintHits.push({
            rule: 'ai-memory-unscoped',
            line,
            snippet: sliceSnippet(source, node),
            evidenceChain: [
              `${file}:${line} calls ${cp}() without ${!hasScope ? 'tenant/user scoping' : 'provenance/trustLevel metadata'}`,
            ],
          });
        }
      }
    }

    // E. Unsafe LLM output sink (AST distinguishes real eval/child_process.exec from regex.exec)
    if (callsLlm && node.type === 'CallExpression') {
      const cp = memberPath(node.callee);
      const isDirectShellId =
        node.callee?.type === 'Identifier' &&
        (cp === 'eval' || cp === 'Function' || cp === 'execSync' || (cp === 'exec' && importLocalMap.has('exec')));
      const isShellMember = /^(?:child_process|cp|shell)\.(?:exec|execSync)$/i.test(cp);
      if (isDirectShellId || isShellMember) {
        taintHits.push({
          rule: 'ai-unsafe-sink',
          line,
          snippet: sliceSnippet(source, node),
          evidenceChain: [
            `${file}:${line} invokes dangerous execution sink "${cp}()" inside LLM-handling module`,
          ],
        });
      }
    }
    if (callsLlm && node.type === 'NewExpression' && memberPath(node.callee) === 'Function') {
      taintHits.push({
        rule: 'ai-unsafe-sink',
        line,
        snippet: sliceSnippet(source, node),
        evidenceChain: [`${file}:${line} invokes new Function() inside LLM-handling module`],
      });
    }

    // F. Unbounded while loop calling tool/LLM
    if (callsLlm && node.type === 'WhileStatement') {
      const bodyText = source.slice(node.start ?? 0, node.end ?? 0);
      const hasToolPattern = /tool|function_call|tool_calls/i.test(bodyText);
      const hasCap = /maxSteps|max_steps|maxIterations|max_iterations|maxTurns|MAX_TURNS|steps\s*<\s*\d+|iteration\s*<\s*\d+/i.test(bodyText);
      if (!hasCap) {
        taintHits.push({
          rule: 'ai-unbounded-loop',
          line,
          snippet: sliceSnippet(source, node),
          evidenceChain: [
            `${file}:${line} runs while-loop without a max-steps guard${hasToolPattern ? ' over tool calls' : ' in an LLM-handling module'}`,
          ],
          detail: hasToolPattern
            ? `Agent loop executes tool calls inside while-loop without iteration limit`
            : `While-loop in LLM-handling module lacks iteration limit — potential unbounded agent loop`,
          toolPattern: hasToolPattern,
        });
      }
    }
  });

  // Sort middleware events strictly in AST source order
  middlewareEvents.sort((a, b) => a.offset - b.offset);

  return {
    file,
    source,
    lineStarts,
    imports,
    appOrRouterVars,
    middlewareEvents,
    usesConstructEvent,
    constructEventLines,
    hasRateLimiterDefOrUsage,
    exportedRateLimiterNames,
    exportedRouterNames,
    ssrfHelpers,
    taintHits,
    authHits,
    mcpToolHits,
    callsLlm,
    hasTokenCap,
    hasSsrfGuard,
    hasPromptSanitizer,
  };
}

export function getOrBuildJsGraph(graph: CapabilityGraph): JsProjectGraph {
  const cached = JS_GRAPH_CACHE.get(graph);
  if (cached) return cached;

  const allFileSet = new Set(graph.allFiles.map((f) => f.replace(/\\/g, '/')));
  const sourcePool = graph.astScopeOnly ? graph.targetFiles : graph.allFiles;
  const jsFiles = sourcePool.filter(
    (f) => JS_AST_FILE_RE.test(f) && !/\.d\.(?:ts|mts|cts)$/i.test(f)
  );

  const modules = new Map<string, ModuleAstSummary>();
  const reverseImports = new Map<string, string[]>();

  for (const rel of jsFiles) {
    const content = readCachedText(graph, rel);
    if (!content) continue;
    const mod = parseJsModule(rel, content, allFileSet);
    modules.set(rel, mod);

    for (const imp of mod.imports) {
      if (!imp.resolvedTarget) continue;
      const list = reverseImports.get(imp.resolvedTarget) ?? [];
      if (!list.includes(rel)) {
        list.push(rel);
        reverseImports.set(imp.resolvedTarget, list);
      }
    }
  }

  // Second pass: resolve cross-file SSRF helper calls (e.g. fetchExternal(dest) in routes/proxy.ts)
  for (const mod of modules.values()) {
    if (mod.hasSsrfGuard) continue;
    const importedHelperTargets = new Map<string, { targetMod: ModuleAstSummary; info: SsrfHelperInfo }>();
    for (const imp of mod.imports) {
      if (!imp.resolvedTarget) continue;
      const targetMod = modules.get(imp.resolvedTarget);
      if (!targetMod || targetMod.ssrfHelpers.size === 0) continue;
      for (const [localName, importedName] of imp.localToImported.entries()) {
        const info =
          targetMod.ssrfHelpers.get(importedName) ??
          (importedName === 'default' && targetMod.ssrfHelpers.size === 1
            ? Array.from(targetMod.ssrfHelpers.values())[0]
            : undefined);
        if (info) {
          importedHelperTargets.set(localName, { targetMod, info });
        }
      }
    }

    if (importedHelperTargets.size === 0) continue;

    // Scan mod for calls to imported SSRF helper passing tainted query/body/params or aliased variable
    let parsed: AstNode | null = null;
    try {
      parsed = parseSync(mod.file, mod.source, { sourceType: 'unambiguous' }).program as unknown as AstNode;
    } catch {
      parsed = null;
    }
    if (!parsed) continue;

    const localUrlTaints = new Map<string, { sourceExpr: string; line: number }>();
    walkAst(parsed, (n) => {
      if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && n.id.name && n.init) {
        const initPath = memberPath(n.init.type === 'AwaitExpression' ? n.init.argument : n.init);
        if (UNTRUSTED_SOURCE_RE.test(initPath) || (initPath && localUrlTaints.has(initPath))) {
          localUrlTaints.set(n.id.name, {
            sourceExpr: localUrlTaints.get(initPath)?.sourceExpr ?? initPath,
            line: offsetToLine(mod.lineStarts, n.start),
          });
        }
      }
      if (n.type === 'CallExpression' && n.callee?.type === 'Identifier' && n.callee.name) {
        const helper = importedHelperTargets.get(n.callee.name);
        if (!helper) return;
        const firstArg = n.arguments?.[0];
        if (!firstArg || getStringLiteral(firstArg)) return;
        const argPath = memberPath(firstArg);
        const t = localUrlTaints.get(argPath);
        if (UNTRUSTED_SOURCE_RE.test(argPath) || t) {
          const callLine = offsetToLine(mod.lineStarts, n.start);
          const chain = [
            t
              ? `${mod.file}:${t.line} assigns "${argPath}" from ${t.sourceExpr}`
              : `${mod.file}:${callLine} reads ${argPath}`,
            `${mod.file}:${callLine} invokes ${n.callee.name}(${argPath})`,
            `${helper.targetMod.file}:${helper.info.sinkLine} executes ${helper.info.sinkSnippet} without allowlist/egress guard`,
          ];
          mod.taintHits.push({
            rule: 'ssrf',
            line: callLine,
            snippet: sliceSnippet(mod.source, n),
            evidenceChain: chain,
            detail: `Cross-file SSRF: ${mod.file}:${callLine} flows untrusted "${t?.sourceExpr ?? argPath}" through ${n.callee.name}() into ${helper.targetMod.file}:${helper.info.sinkLine}.`,
          });
        }
      }
    });
  }

  // Third pass: build routerMounts index (middleware ordering & rate-limiter inheritance across files)
  const routerMounts: JsProjectGraph['routerMounts'] = new Map();
  for (const mod of modules.values()) {
    let seenJsonParserWithoutVerify = false;
    let jsonParserLine = 0;
    let seenGlobalRateLimiter = false;
    const prefixRateLimiters = new Set<string>();

    for (const ev of mod.middlewareEvents) {
      if (ev.kind === 'json-parser' && !ev.hasVerifyRawBody) {
        seenJsonParserWithoutVerify = true;
        jsonParserLine = ev.line;
      }
      if (ev.kind === 'raw-parser') {
        // Explicit raw parser on a prefix or global resets order hazard for that prefix
        if (!ev.pathPrefix) seenJsonParserWithoutVerify = false;
      }
      if (ev.kind === 'rate-limit') {
        if (!ev.pathPrefix) {
          seenGlobalRateLimiter = true;
        } else {
          prefixRateLimiters.add(ev.pathPrefix);
        }
      }

      // Also check if any arg is an imported identifier from a module that defines a rate limiter
      let hasImportedLimiter = Boolean(ev.hasRateLimiter);
      if (!hasImportedLimiter) {
        for (const argName of ev.argNames) {
          const imp = mod.imports.find((i) => i.localToImported.has(argName));
          if (imp?.resolvedTarget) {
            const targetMod = modules.get(imp.resolvedTarget);
            if (targetMod?.hasRateLimiterDefOrUsage) {
              hasImportedLimiter = true;
              break;
            }
          }
        }
      }
      if (ev.kind === 'rate-limit' && hasImportedLimiter && !ev.pathPrefix) {
        seenGlobalRateLimiter = true;
      }

      for (const targetFile of ev.mountedTargets) {
        const list = routerMounts.get(targetFile) ?? [];
        const hasInlinePrefixLimiter =
          seenGlobalRateLimiter ||
          hasImportedLimiter ||
          (ev.pathPrefix ? Array.from(prefixRateLimiters).some((p) => ev.pathPrefix!.startsWith(p)) : false);
        const precedesJsonWithoutVerify =
          seenJsonParserWithoutVerify &&
          !ev.hasInlineRawParser &&
          jsonParserLine < ev.line;

        list.push({
          parentFile: mod.file,
          event: ev,
          precedesJsonWithoutVerify,
          protectedByRateLimiter: hasInlinePrefixLimiter,
        });
        routerMounts.set(targetFile, list);
      }
    }
  }

  const result: JsProjectGraph = {
    modules,
    reverseImports,
    routerMounts,
  };
  JS_GRAPH_CACHE.set(graph, result);
  graph.reverseImports = reverseImports;
  return result;
}
