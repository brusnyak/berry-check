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
