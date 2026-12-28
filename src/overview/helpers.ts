/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Pure helpers used by the `overview` generator. All filesystem/git reads are
 * scoped to an explicit `baseDir` so `berry-check overview <target>` reports on
 * the target directory, not the caller's CWD.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import type { Finding } from '../types.ts';
import type { TestSignal } from './types.ts';

export function safeExec(cmd: string, cwd: string): string | undefined {
  try {
    return execSync(cmd, { cwd, encoding: 'utf8', timeout: 5000 }).trim() || undefined;
  } catch {
    return undefined;
  }
}

export function readJsonFile(filePath: string): any | null {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

export function fileExists(rel: string, baseDir: string): boolean {
  try {
    return fs.existsSync(path.resolve(baseDir, rel));
  } catch {
    return false;
  }
}

export function dirExists(rel: string, baseDir: string): boolean {
  try {
    return fs.statSync(path.resolve(baseDir, rel)).isDirectory();
  } catch {
    return false;
  }
}

/** Detect test runners from package.json devDependencies + test files present. */
export function detectTestRunners(
  pkg: any,
  allFiles: string[],
): TestSignal {
  const runners: string[] = [];
  const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
  const runnerMap: Record<string, string> = {
    vitest: 'vitest',
    jest: 'jest',
    mocha: 'mocha',
    jasmine: 'jasmine',
    ava: 'ava',
    tape: 'tape',
    '@vitest/runner': 'vitest',
    playwright: 'playwright',
    cypress: 'cypress',
    pytest: 'pytest',
    cargo: 'cargo test',
    go: 'go test',
  };
  for (const [dep, label] of Object.entries(runnerMap)) {
    if (dep in deps) runners.push(label);
  }
  const hasTestFiles = allFiles.some((f) =>
    /\.(test|spec)\.(ts|tsx|js|jsx|py|go|rs)$/i.test(f) ||
    /(^|\/)(tests?|__tests__)\//i.test(f)
  );
  if (!runners.length && hasTestFiles) runners.push('unknown-runner');
  return { hasTests: runners.length > 0, runners, testFiles: hasTestFiles ? 1 : 0 };
}

/** Notable deps that signal business/domain intent. */
export function notableDeps(pkg: any): string[] {
  const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
  const signals: Array<[string, string]> = [
    ['stripe', 'Payments / billing'],
    ['@stripe/stripe-js', 'Payments / billing'],
    ['@google/genai', 'AI / LLM'],
    ['openai', 'AI / LLM'],
    ['anthropic', 'AI / LLM'],
    ['litellm', 'AI / LLM'],
    ['@modelcontextprotocol/sdk', 'MCP server'],
    ['fastmcp', 'MCP server'],
    ['next', 'Next.js web app'],
    ['react', 'React frontend'],
    ['vue', 'Vue frontend'],
    ['svelte', 'Svelte frontend'],
    ['express', 'Node.js backend'],
    ['fastify', 'Node.js backend'],
    ['prisma', 'ORM / database'],
    ['drizzle-orm', 'ORM / database'],
    ['dockerode', 'Docker integration'],
    ['kubernetes', 'Kubernetes / infrastructure'],
    ['trivy', 'Security scanning'],
    ['gitleaks', 'Secret scanning'],
  ];
  const found: string[] = [];
  for (const [dep, label] of signals) {
    if (dep in deps) found.push(`${dep} (${label})`);
  }
  return found.slice(0, 12);
}

export function surfaceRiskLevel(
  name: string,
  active: boolean,
  findings: Finding[],
): { level: 'none' | 'low' | 'medium' | 'high'; reason: string } {
  if (!active) return { level: 'none', reason: 'No signals detected for this surface.' };
  const surfFindings = findings.filter((f) => f.category === name);
  const critical = surfFindings.some((f) => f.severity === 'critical');
  const high = surfFindings.some((f) => f.severity === 'high');
  if (critical) return { level: 'high', reason: 'Critical finding(s) detected on this surface.' };
  if (high) return { level: 'medium', reason: 'High-severity finding(s) detected on this surface.' };
  return { level: 'low', reason: 'Surface active, no critical findings.' };
}
