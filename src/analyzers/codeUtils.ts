/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */
/**
 * Masks string literals, template literals, regex literals, and comments on a line
 * so heuristic checks only inspect executable tokens rather than error messages or regexes.
 */
export function maskNonCodeTokens(line: string): string {
  const trimmed = line.trim();
  if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
    return '';
  }
  return line
    .replace(/\/(?:\\.|[^/\\])+\/[gimsuy]*/g, ' /REGEX/ ')
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/`(?:\\.|[^`\\])*`/g, '``');
}

export function stripCommentsAndRegexLiterals(source: string): string {
  return source
    .split(/\r?\n/)
    .map((line) => maskNonCodeTokens(line))
    .join('\n');
}

/**
 * Matches `success_url: "http://localhost..."` or `redirect_uri = 'http://127.0.0.1...'`
 * only when the key itself is outside surrounding string quotes or comments.
 */
export function hasHardcodedLocalhostAssignment(line: string): boolean {
  const trimmed = line.trim();
  if (
    !trimmed ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('if (') ||
    /test\s*\(/.test(trimmed)
  ) {
    return false;
  }
  const masked = maskNonCodeTokens(line);
  const keyPattern =
    /(?:^|[\s{,(])(?:success_url|cancel_url|redirect_uri|callbackUrl|return_url|canonical)\s*[:=]\s*(?:""|''|``)/i;
  if (!keyPattern.test(masked)) {
    return false;
  }
  return /(?:success_url|cancel_url|redirect_uri|callbackUrl|return_url|canonical)\s*[:=]\s*['"`]https?:\/\/(?:localhost|127\.0\.0\.1)/i.test(
    line
  );
}

/**
 * Finds the index just past the matching closing brace for the brace that opens
 * at `openIdx`, scanning forward while tracking strings/comments so braces inside
 * them are ignored. Returns -1 if unbalanced.
 */
function matchingCloseBrace(source: string, openIdx: number): number {
  let depth = 0;
  let i = openIdx;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '/' && source[i + 1] === '/') {
      const nl = source.indexOf('\n', i);
      i = nl === -1 ? source.length : nl;
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? source.length : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      i = findStringEnd(source, i);
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i + 1;
    }
    i++;
  }
  return -1;
}

function findStringEnd(source: string, start: number): number {
  const quote = source[start];
  let i = start + 1;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === quote) return i + 1;
    i++;
  }
  return source.length;
}

function lineOf(source: string, idx: number): number {
  return source.slice(0, idx).split(/\r?\n/).length;
}

/**
 * Extracts HTTP route handler registrations from a source file.
 *
 * Uses lightweight brace/paren matching (no external parser) so it works on bare
 * Node and correctly captures multi-line Express/Fastify/Next route handlers,
 * which line-scanning regexes get wrong. Only top-level registrations are
 * returned: `app.METHOD(...)`, `router.METHOD(...)`, `app.use(...)`,
 * `export async function METHOD(...)`, and Next.js route exports.
 */
export interface RouteHandler {
  method: string;
  path?: string;
  body: string;
  bodyStartLine: number; // 1-based
  bodyEndLine: number;   // 1-based inclusive
}

const ROUTE_CALL_RE =
  /(?:^|[\s;{(,])(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(/i;
const EXPORT_FUNC_RE =
  /(?:^|[\s;])export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|ALL|OPTIONS|HEAD)\s*\(/i;

/**
 * Scans forward from `openParenIdx` (the call's `(`) tracking paren depth and
 * skipping strings/comments. Returns the index of the `{` that opens the handler
 * callback body (the last top-level brace inside the call's arguments), or -1.
 */
function findHandlerBodyOpen(source: string, openParenIdx: number): number {
  let depth = 1; // we are inside the call's argument list
  let i = openParenIdx + 1;
  let handlerOpen = -1;
  while (i < source.length && depth > 0) {
    const ch = source[i];
    if (ch === '/' && source[i + 1] === '/') {
      const nl = source.indexOf('\n', i);
      i = nl === -1 ? source.length : nl;
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? source.length : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      i = findStringEnd(source, i);
      continue;
    }
    if (ch === '(') {
      depth++;
      i++;
      continue;
    }
    if (ch === ')') {
      depth--;
      if (depth === 0) break;
      i++;
      continue;
    }
    if (ch === '{' && depth === 1) {
      handlerOpen = i; // keep the last top-level brace = handler body open
    }
    i++;
  }
  return handlerOpen;
}

export function extractRouteHandlers(source: string): RouteHandler[] {
  const handlers: RouteHandler[] = [];
  const lines = source.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let method: string | undefined;
    let path: string | undefined;
    let openParenIdx: number | undefined;

    const m1 = line.match(ROUTE_CALL_RE);
    if (m1) {
      method = m1[1].toUpperCase();
      openParenIdx = line.indexOf('(', line.indexOf(m1[0]));
    } else {
      const m2 = line.match(EXPORT_FUNC_RE);
      if (m2) {
        method = m2[1].toUpperCase();
        openParenIdx = line.indexOf('(', line.indexOf(m2[0]));
      }
    }
    if (openParenIdx === undefined || openParenIdx < 0) continue;

    // Convert the line-relative paren index to a source-relative index.
    let lineStart = 0;
    for (let li = 0; li < i; li++) {
      lineStart += lines[li].length + 1; // +1 for the newline
    }
    const openIdx = lineStart + openParenIdx;

    const bodyOpen = findHandlerBodyOpen(source, openIdx);
    if (bodyOpen < 0) continue;

    const bodyClose = matchingCloseBrace(source, bodyOpen);
    if (bodyClose < 0) continue;

    const body = source.slice(bodyOpen + 1, bodyClose - 1);

    // Grab the path string literal as the first argument when present.
    const afterParen = source.slice(openIdx + 1).trim();
    const pathMatch = afterParen.match(/^(['"`])((?:\\.|[^\\])*?)\1\s*(?:,|$)/);
    if (pathMatch) path = pathMatch[2];

    handlers.push({
      method: method ?? 'USE',
      path,
      body,
      bodyStartLine: lineOf(source, bodyOpen) + 1,
      bodyEndLine: lineOf(source, bodyClose - 1),
    });
  }

  return handlers;
}
