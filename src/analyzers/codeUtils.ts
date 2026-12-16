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

