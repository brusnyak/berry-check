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
  const testFileList = allFiles.filter((f) =>
    /\.(test|spec)\.(ts|tsx|mts|cts|js|jsx|mjs|cjs|py|go|rs)$/i.test(f) ||
    /(^|\/)(tests?|__tests__)\//i.test(f)
  );
  const hasTestFiles = testFileList.length > 0;
  if (pkg?.scripts?.test && typeof pkg.scripts.test === 'string') {
    const script = String(pkg.scripts.test);
    const inferred =
      /\bvitest\b/.test(script) ? 'vitest' :
      /\bjest\b/.test(script) ? 'jest' :
      /\bmocha\b/.test(script) ? 'mocha' :
      /\bnode\s+--test\b/.test(script) ? 'node:test' :
      /\bpytest\b/.test(script) ? 'pytest' :
      /\bcargo test\b/.test(script) ? 'cargo test' : null;
    if (inferred && !runners.includes(inferred)) runners.push(inferred);
    else if (!runners.length) runners.push('npm test');
  }
  // Polyglot repos can have several runners: collect every signal.
  if (allFiles.some((f) => /(^|\/)Cargo\.toml$/i.test(f)) && allFiles.some((f) => f.endsWith('.rs')) && !runners.includes('cargo test')) {
    runners.push('cargo test');
  }
  if (allFiles.some((f) => /(^|\/)go\.mod$/i.test(f)) && !runners.includes('go test')) runners.push('go test');
  const jsTestFile =
    testFileList.find((f) => /\.(mjs|cjs)$/i.test(f)) ??
    testFileList.find((f) => /\.(js|ts|mts|cts)$/i.test(f));
  if (jsTestFile && !runners.some((r) => ['vitest','jest','mocha','node:test','npm test'].includes(r))) {
    runners.push(/\.(mjs|cjs)$/i.test(jsTestFile) ? 'node:test' : 'unknown-runner');
  } else if (!runners.length && hasTestFiles) {
    runners.push('unknown-runner');
  }
  return { hasTests: runners.length > 0 || hasTestFiles, runners, testFiles: testFileList.length };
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

/** Count direct dependencies across npm / Cargo / pyproject / go.mod manifests. */
export function countManifestDeps(
  npmDeps: number,
  manifests: { cargoToml?: string; pyprojectToml?: string; goMod?: string },
): number {
  let total = npmDeps;
  if (manifests.cargoToml) {
    const names = new Set<string>();
    for (const part of manifests.cargoToml.split(/^\s*\[/m)) {
      if (/^(workspace\.dependencies|dependencies|dev-dependencies|build-dependencies)\s*\]/i.test(part.trim())) {
        for (const line of part.split(/\r?\n/)) {
          const m = line.match(/^\s*([A-Za-z0-9_-]+)\s*(=|\.)/);
          if (m) names.add(m[1].toLowerCase());
        }
      }
    }
    total += names.size;
  }
  if (manifests.pyprojectToml) {
    const depsMatch = manifests.pyprojectToml.match(/dependencies\s*=\s*\[([\s\S]*?)\]/i);
    if (depsMatch) total += (depsMatch[1].match(/["'][A-Za-z0-9_.-]+/g) ?? []).length;
  }
  if (manifests.goMod) {
    for (const line of manifests.goMod.split(/\r?\n/)) {
      if (/^\s*require\s+\S+/.test(line) && !/^\s*require\s*\($/.test(line)) total++;
      else if (/^\s*\S+\s+v\d/.test(line) && line.trim() && !line.startsWith('//')) {
        // lines inside require ( ... ) blocks
        total += 0; // handled below via block count to avoid double-count single-line
      }
    }
    const block = manifests.goMod.match(/require\s*\(([\s\S]*?)\)/);
    if (block) total += block[1].split(/\r?\n/).filter((l) => /^\s*\S+\s+v\d/.test(l)).length;
  }
  return total;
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
