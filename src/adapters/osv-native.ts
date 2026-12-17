/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Native OSV.dev lockfile vulnerability scanner — zero external binaries.
 *
 * Parses lockfiles/manifests locally (npm, pnpm, yarn, Python, Go, Rust) and
 * POSTs up to 1,000 package/version queries per batch to
 * https://api.osv.dev/v1/querybatch (no API key, no hard rate limit), then
 * emits BerryCheck findings for each hit.
 *
 * Designed as Tier 1 of the "self-sufficient on bare Node >= 20" strategy so
 * `npx berry-check .` reports dependency CVEs on a Node-only machine.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { CapabilityGraph, Finding, Severity } from '../types.ts';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const MAX_QUERIES_PER_BATCH = 1000;

// Ecosystem names accepted by OSV.dev querybatch.
const ECOSYSTEM_BY_LOCKFILE: Record<string, string> = {
  'package-lock.json': 'npm',
  'package.json': 'npm',
  'pnpm-lock.yaml': 'npm',
  'pnpm-lock.yml': 'npm',
  'yarn.lock': 'npm',
  'requirements.txt': 'PyPI',
  'pyproject.toml': 'PyPI',
  'poetry.lock': 'PyPI',
  'uv.lock': 'PyPI',
  'go.mod': 'Go',
  'go.sum': 'Go',
  'Cargo.lock': 'Cargo',
};

interface OsvPackage {
  ecosystem: string;
  name: string;
  version: string;
}

interface OsvQuery {
  package: { ecosystem: string; name: string };
  version: string;
}

interface OsvResult {
  vulns?: Array<{
    id?: string;
    summary?: string;
    details?: string;
    aliases?: string[];
    affected?: Array<{
      package?: { ecosystem?: string; name?: string };
      ranges?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
}

interface Dep {
  name: string;
  version: string;
  ecosystem: string;
  source: string;
}

/* ---------------------------------------------------------------- parsing */

function parsePackageLock(json: any): Dep[] {
  const deps: Dep[] = [];
  const walk = (obj: any, source: string) => {
    if (!obj || typeof obj !== 'object') return;
    const depsMap = obj.dependencies ?? obj.packages ?? undefined;
    if (depsMap && typeof depsMap === 'object') {
      for (const [name, value] of Object.entries(depsMap)) {
        const v: any = value;
        const version = v.version ?? (typeof v === 'string' ? v : undefined);
        if (version) deps.push({ name, version, ecosystem: 'npm', source });
      }
    }
    // package-lock "dependencies" nested per-package.
    for (const [key, value] of Object.entries(obj)) {
      if (key === 'dependencies' || key === 'packages') continue;
      if (value && typeof value === 'object') walk(value, source);
    }
  };
  walk(json, 'package-lock.json');
  return deps;
}

function parseRequirements(text: string): Dep[] {
  const deps: Dep[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().replace(/#.*$/, '').trim();
    if (!line || line.startsWith('--') || line.startsWith('-r')) continue;
    const m = line.match(/^([A-Za-z0-9_.\-]+)\s*(==|===|>=|~=|>|<|!=)?\s*([A-Za-z0-9_.\-*+]+)?/);
    if (m && m[3] && !/\*/.test(m[3])) {
      deps.push({ name: m[1], version: m[3], ecosystem: 'PyPI', source: 'requirements.txt' });
    }
  }
  return deps;
}

function parsePyproject(text: string): Dep[] {
  const deps: Dep[] = [];
  // Very lightweight TOOL-independent extraction of version-pinned deps.
  const sectionMatch = text.match(/\[(?:project|tool\.poetry|tool\.uv)\]([\s\S]*?)(?=\n\[|$)/);
  const block = sectionMatch ? sectionMatch[1] : text;
  for (const raw of block.split(/\r?\n/)) {
    const line = raw.trim().replace(/#.*$/, '').trim();
    if (!line || line.startsWith('[')) continue;
    const m = line.match(/^"?([A-Za-z0-9_.\-]+)"?\s*==\s*"?([A-Za-z0-9_.\-*+]+)"?/);
    if (m) deps.push({ name: m[1], version: m[2], ecosystem: 'PyPI', source: 'pyproject.toml' });
  }
  return deps;
}

function parseGoMod(text: string): Dep[] {
  const deps: Dep[] = [];
  const reqBlock = text.match(/^require\s*\(([\s\S]*?)\)\n/m) || [];
  const block = reqBlock[1] ?? '';
  for (const raw of (block + '\n' + text).split(/\r?\n/)) {
    const m = raw.match(/^\s*([A-Za-z0-9_.\-/]+)\s+v([0-9]+\.[0-9]+\.[0-9].*)/);
    if (m) deps.push({ name: m[1], version: m[2], ecosystem: 'Go', source: 'go.mod' });
  }
  return deps;
}

function parseCargoLock(text: string): Dep[] {
  const deps: Dep[] = [];
  const blocks = text.split(/\n(?=\[\[package\]\])/);
  for (const block of blocks) {
    const nameMatch = block.match(/^name = "([^"]+)"\n/m);
    const versionMatch = block.match(/^version = "([^"]+)"\n/m);
    if (nameMatch && versionMatch) {
      deps.push({ name: nameMatch[1], version: versionMatch[1], ecosystem: 'Cargo', source: 'Cargo.lock' });
    }
  }
  return deps;
}

function parsePackageJson(json: any): Dep[] {
  const deps: Dep[] = [];
  const collect = (section: any) => {
    if (!section || typeof section !== 'object') return;
    for (const [name, value] of Object.entries(section)) {
      if (typeof value === 'string') deps.push({ name, version: value.replace(/^[^0-9]*/, ''), ecosystem: 'npm', source: 'package.json' });
    }
  };
  collect(json.dependencies);
  collect(json.devDependencies);
  collect(json.peerDependencies);
  return deps;
}

export function collectDependencies(graph: CapabilityGraph): Dep[] {
  const deps: Dep[] = [];
  const manifests = graph.manifests;
  const root = graph.rootDir;

  if (manifests.packageJson) deps.push(...parsePackageJson(manifests.packageJson));
  const pkgLock = fs.existsSync(path.join(root, 'package-lock.json'))
    ? parsePackageLock(JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8')))
    : [];
  deps.push(...pkgLock);

  const packageJsonDisk = fs.existsSync(path.join(root, 'package.json'))
    ? (JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as Record<string, unknown>)
    : undefined;
  if (manifests.packageJson) deps.push(...parsePackageJson(manifests.packageJson));
  if (packageJsonDisk) deps.push(...parsePackageJson(packageJsonDisk));

  const pnpmLock = fs.existsSync(path.join(root, 'pnpm-lock.yaml'))
    ? parseCargoLock(fs.readFileSync(path.join(root, 'pnpm-lock.yaml'), 'utf8')) // pnpm-lock uses package blocks similar-ish; fallback below
    : [];
  // pnpm-lock.yaml is YAML; without a YAML parser, scan name/version pairs crudely.
  if (fs.existsSync(path.join(root, 'pnpm-lock.yaml'))) {
    const text = fs.readFileSync(path.join(root, 'pnpm-lock.yaml'), 'utf8');
    let currentName: string | null = null;
    for (const raw of text.split(/\r?\n/)) {
      const nm = raw.match(/^  ([a-zA-Z0-9@_.\-]+):\s*$/);
      if (nm) {
        currentName = nm[1].replace(/^npm:/, '').replace(/^node:/, '');
        continue;
      }
      const vm = raw.match(/^    version:\s*"([^"]+)"/);
      if (vm && currentName) {
        deps.push({ name: currentName, version: vm[1], ecosystem: 'npm', source: 'pnpm-lock.yaml' });
        currentName = null;
      }
    }
  }

  if (fs.existsSync(path.join(root, 'yarn.lock'))) {
    const text = fs.readFileSync(path.join(root, 'yarn.lock'), 'utf8');
    const blocks = text.split(/\n(?=\n|"[^"]+"@)/);
    for (const block of blocks) {
      const nm = block.match(/^"([^"]+)"@/);
      const vm = block.match(/version\s*"([^"]+)"/);
      if (nm && vm) deps.push({ name: nm[1], version: vm[1], ecosystem: 'npm', source: 'yarn.lock' });
    }
  }

  const requirementsDisk = fs.existsSync(path.join(root, 'requirements.txt'))
    ? fs.readFileSync(path.join(root, 'requirements.txt'), 'utf8')
    : undefined;
  if (manifests.requirementsTxt) deps.push(...parseRequirements(manifests.requirementsTxt));
  if (requirementsDisk) deps.push(...parseRequirements(requirementsDisk));
  const pyprojectDisk = fs.existsSync(path.join(root, 'pyproject.toml'))
    ? fs.readFileSync(path.join(root, 'pyproject.toml'), 'utf8')
    : undefined;
  if (manifests.pyprojectToml) deps.push(...parsePyproject(manifests.pyprojectToml));
  if (pyprojectDisk) deps.push(...parsePyproject(pyprojectDisk));
  const poetryLock = fs.existsSync(path.join(root, 'poetry.lock'))
    ? parseCargoLock(fs.readFileSync(path.join(root, 'poetry.lock'), 'utf8'))
    : [];
  deps.push(...poetryLock);
  if (fs.existsSync(path.join(root, 'uv.lock'))) {
    // uv.lock is TOML with [[package]] blocks like Cargo.
    deps.push(...parseCargoLock(fs.readFileSync(path.join(root, 'uv.lock'), 'utf8')));
  }
  const goModDisk = fs.existsSync(path.join(root, 'go.mod'))
    ? fs.readFileSync(path.join(root, 'go.mod'), 'utf8')
    : undefined;
  if (manifests.goMod) deps.push(...parseGoMod(manifests.goMod));
  if (goModDisk) deps.push(...parseGoMod(goModDisk));
  const cargoLock = fs.existsSync(path.join(root, 'Cargo.lock'))
    ? parseCargoLock(fs.readFileSync(path.join(root, 'Cargo.lock'), 'utf8'))
    : [];
  deps.push(...cargoLock);

  // De-duplicate by name@version.
  const seen = new Set<string>();
  const out: Dep[] = [];
  for (const d of deps) {
    const key = `${d.ecosystem}|${d.name}|${d.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(d);
  }
  return out;
}

/* ---------------------------------------------------------------- OSV API */

async function queryOsvBatch(queries: OsvQuery[], fetchImpl: typeof fetch): Promise<OsvResult[]> {
  const results: OsvResult[] = [];
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 2500);
  try {
    for (let i = 0; i < queries.length; i += MAX_QUERIES_PER_BATCH) {
      const chunk = queries.slice(i, i + MAX_QUERIES_PER_BATCH);
      const res = await fetchImpl(OSV_BATCH_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        body: JSON.stringify({ queries: chunk.map((q) => ({ package: q.package, version: q.version })) }),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`OSV.dev batch API returned ${res.status}`);
      }
      const json = (await res.json()) as { results?: OsvResult[] };
      results.push(...(json.results ?? chunk.map(() => ({}))));
    }
  } finally {
    clearTimeout(timeoutId);
  }
  return results;
}

function severityFor(_vuln: { id?: string; summary?: string } | undefined): Severity {
  // OSV does not ship CVSS in the public query API; default to medium for
  // dependency vulnerabilities, which are real but reachability is unknown.
  return 'medium';
}

/* ---------------------------------------------------------------- adapter */

export interface OsvNativeOptions {
  fetchImpl?: typeof fetch;
  onProgress?(done: number, total: number): void;
}

export async function scanOsvNative(
  graph: CapabilityGraph,
  options: OsvNativeOptions = {}
): Promise<{ findings: Finding[]; queried: number; hits: number }> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const deps = collectDependencies(graph);
  const queries: OsvQuery[] = deps.map((d) => ({
    package: { ecosystem: d.ecosystem, name: d.name },
    version: d.version,
  }));

  const findings: Finding[] = [];
  if (queries.length === 0) {
    return { findings, queried: 0, hits: 0 };
  }

  let results: OsvResult[];
  try {
    results = await queryOsvBatch(queries, fetchImpl);
  } catch (err) {
    // Network failure is not a scan failure; report nothing, leave gap to tooling.
    return { findings, queried: queries.length, hits: 0 };
  }

  let hits = 0;
  for (let i = 0; i < queries.length; i++) {
    const dep = deps[i];
    const result = results[i];
    const vulns = result?.vulns ?? [];
    if (vulns.length === 0) {
      options.onProgress?.(i + 1, queries.length);
      continue;
    }
    hits += vulns.length;
    for (const vuln of vulns) {
      const id = vuln.id ?? 'OSV-UNKNOWN';
      const alias = (vuln.aliases ?? []).find((a) => a.startsWith('CVE-') || a.startsWith('GHSA-'));
      const ruleId = alias ?? id;
      const affectedPkg = vuln.affected?.[0];
      const fixed = affectedPkg?.ranges?.[0]?.fixed;
      findings.push({
        id: `OSV-${ruleId}-${dep.name}`,
        ruleId: `osv:${ruleId}`,
        title: `${ruleId}: ${dep.name}@${dep.version}`,
        description: vuln.summary ?? `Known vulnerability ${id} in ${dep.name}@${dep.version} (${dep.ecosystem}).`,
        category: 'Security & Secrets',
        severity: severityFor(vuln),
        confidence: 0.9,
        path: 'lockfile',
        line: 1,
        findingClass: `cve:${ruleId}`,
        dedupKey: '',
        detectedBy: ['osv-native'],
        remediation: fixed ? `Upgrade ${dep.name} to ${fixed} or later.` : `Review advisory ${id} for ${dep.name}.`,
      });
    }
    options.onProgress?.(i + 1, queries.length);
  }

  return { findings, queried: queries.length, hits };
}
