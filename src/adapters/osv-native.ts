/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Native OSV.dev lockfile vulnerability scanner — zero external binaries.
 *
 * Two-step OSV.dev API integration:
 *   1. POST https://api.osv.dev/v1/querybatch (returns lightweight { id, modified })
 *   2. GET  https://api.osv.dev/v1/vulns/{id} (bounded concurrency, cached) for
 *      CVSS severity, aliases, summary, and fixed versions.
 *
 * Never swallows network/API failures as a clean scan: returns an explicit
 * status ('ok' | 'offline' | 'error') so the gate reports honest unverified gaps.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { CapabilityGraph, Finding, Severity } from '../types.ts';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns';
const MAX_QUERIES_PER_BATCH = 1000;
const DETAIL_CONCURRENCY = 8;
const MAX_DETAIL_FETCHES = 60;
const REQUEST_TIMEOUT_MS = 4000;

interface OsvQuery {
  package: { ecosystem: string; name: string };
  version: string;
}

interface OsvSeverityEntry {
  type?: string;
  score?: string;
}

interface OsvVuln {
  id?: string;
  modified?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: OsvSeverityEntry[];
  database_specific?: { severity?: string; [key: string]: unknown };
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ecosystem_specific?: { severity?: string; [key: string]: unknown };
    database_specific?: { severity?: string; [key: string]: unknown };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
      introduced?: string;
      fixed?: string;
    }>;
  }>;
}

interface OsvResult {
  vulns?: OsvVuln[];
}

interface Dep {
  name: string;
  version: string;
  ecosystem: string;
  source: string;
  isDev?: boolean;
}

export type OsvScanStatus = 'ok' | 'offline' | 'error';

export interface OsvNativeResult {
  findings: Finding[];
  queried: number;
  hits: number;
  omittedDev?: number;
  status: OsvScanStatus;
  error?: string;
}

/* ---------------------------------------------------------------- parsing */

function parsePackageLock(json: Record<string, unknown>, source = 'package-lock.json'): Dep[] {
  const deps: Dep[] = [];
  const packages = json.packages as
    | Record<string, { version?: string; dev?: boolean; devOptional?: boolean }>
    | undefined;
  if (packages && typeof packages === 'object') {
    for (const [pkgPath, entry] of Object.entries(packages)) {
      if (!pkgPath || !entry || typeof entry !== 'object') continue;
      if (!entry.version || typeof entry.version !== 'string') continue;
      const nmIdx = pkgPath.lastIndexOf('node_modules/');
      const name = nmIdx >= 0 ? pkgPath.slice(nmIdx + 'node_modules/'.length) : pkgPath;
      if (name) {
        deps.push({
          name,
          version: entry.version,
          ecosystem: 'npm',
          source,
          isDev: Boolean(entry.dev || entry.devOptional),
        });
      }
    }
  }

  const walkLegacy = (node: unknown) => {
    if (!node || typeof node !== 'object') return;
    const rec = node as { dependencies?: Record<string, unknown> };
    if (rec.dependencies && typeof rec.dependencies === 'object') {
      for (const [name, value] of Object.entries(rec.dependencies)) {
        const v = value as { version?: string; dev?: boolean; dependencies?: Record<string, unknown> };
        if (v && typeof v.version === 'string' && !v.version.startsWith('file:')) {
          deps.push({
            name,
            version: v.version,
            ecosystem: 'npm',
            source,
            isDev: Boolean(v.dev),
          });
        }
        if (v && v.dependencies) walkLegacy(v);
      }
    }
  };
  if (!packages) {
    walkLegacy(json);
  }
  return deps;
}

function parsePnpmLock(text: string, source = 'pnpm-lock.yaml'): Dep[] {
  const deps: Dep[] = [];
  let section: 'none' | 'packages' | 'snapshots' = 'none';
  let currentSpec: { name: string; version: string; isDev: boolean } | null = null;
  const snapshotDevByKey = new Map<string, boolean>();

  const flushCurrent = () => {
    if (!currentSpec) return;
    const key = `${currentSpec.name}@${currentSpec.version}`;
    if (section === 'snapshots') {
      snapshotDevByKey.set(key, currentSpec.isDev);
    } else if (section === 'packages') {
      const snapDev = snapshotDevByKey.get(key);
      deps.push({
        name: currentSpec.name,
        version: currentSpec.version,
        ecosystem: 'npm',
        source,
        isDev: snapDev ?? currentSpec.isDev,
      });
    }
    currentSpec = null;
  };

  for (const raw of text.split(/\r?\n/)) {
    if (/^packages:\s*$/.test(raw)) {
      flushCurrent();
      section = 'packages';
      continue;
    }
    if (/^snapshots:\s*$/.test(raw)) {
      flushCurrent();
      section = 'snapshots';
      continue;
    }
    if (section !== 'none' && /^[a-zA-Z]/.test(raw)) {
      flushCurrent();
      section = 'none';
      continue;
    }
    if (section === 'none') continue;

    // pnpm v9: "  '@scope/pkg@1.2.3':" or "  lodash@4.17.21:"
    // pnpm v6: "  /@scope/pkg@1.2.3:" or "  /lodash/4.17.21:"
    const trimmed = raw.match(/^  ['"]?\/?([^'"\s:(]+)['"]?(?:\([^)]*\))?:\s*$/);
    if (trimmed) {
      flushCurrent();
      const spec = trimmed[1];
      const atIdx = spec.lastIndexOf('@');
      if (atIdx > 0) {
        const name = spec.slice(0, atIdx);
        const version = spec.slice(atIdx + 1);
        if (/^\d+\.\d+\.\d+/.test(version)) {
          currentSpec = { name, version, isDev: false };
        }
      }
      continue;
    }

    if (currentSpec && /^\s+dev:\s*true\b/.test(raw)) {
      currentSpec.isDev = true;
    }
  }
  flushCurrent();

  // In pnpm v9, snapshots often appear after packages, so reconcile snapshot dev flags.
  if (snapshotDevByKey.size > 0) {
    for (const d of deps) {
      const snapDev = snapshotDevByKey.get(`${d.name}@${d.version}`);
      if (typeof snapDev === 'boolean') {
        d.isDev = snapDev;
      }
    }
  }

  return deps;
}

function parseYarnLock(
  text: string,
  devOnlyDirectNames: Set<string> = new Set(),
  source = 'yarn.lock'
): Dep[] {
  const deps: Dep[] = [];
  const blocks = text.split(/\r?\n(?=\r?\n|"[^"]+"@|[^#\s"][^\s]*@)/);
  for (const block of blocks) {
    const nm = block.match(/^"?(@?[^"@\s]+(?:\/[^"@\s]+)?)@/);
    const vm = block.match(/^\s+version\s+["']?([0-9][^"'\s]*)["']?/m);
    if (nm && vm) {
      deps.push({
        name: nm[1],
        version: vm[1],
        ecosystem: 'npm',
        source,
        isDev: devOnlyDirectNames.has(nm[1]),
      });
    }
  }
  return deps;
}

function parseRequirements(text: string, source = 'requirements.txt'): Dep[] {
  const deps: Dep[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().replace(/#.*$/, '').trim();
    if (!line || line.startsWith('--') || line.startsWith('-r')) continue;
    const m = line.match(/^([A-Za-z0-9_.\-]+)\s*(==|===)\s*([A-Za-z0-9_.\-+]+)/);
    if (m && m[3] && !/\*/.test(m[3])) {
      deps.push({ name: m[1], version: m[3], ecosystem: 'PyPI', source });
    }
  }
  return deps;
}

function parsePyproject(text: string, source = 'pyproject.toml'): Dep[] {
  const deps: Dep[] = [];
  const sectionMatch = text.match(/\[(?:project|tool\.poetry|tool\.uv)\]([\s\S]*?)(?=\n\[|$)/);
  const block = sectionMatch ? sectionMatch[1] : text;
  for (const raw of block.split(/\r?\n/)) {
    const line = raw.trim().replace(/#.*$/, '').trim();
    if (!line || line.startsWith('[')) continue;
    const m = line.match(/^"?([A-Za-z0-9_.\-]+)"?\s*==\s*"?([A-Za-z0-9_.\-+]+)"?/);
    if (m) deps.push({ name: m[1], version: m[2], ecosystem: 'PyPI', source });
  }
  return deps;
}

function parseGoMod(text: string, source = 'go.mod'): Dep[] {
  const deps: Dep[] = [];
  const reqBlocks = [...text.matchAll(/^require\s*\(([\s\S]*?)\)/gm)];
  const lines: string[] = [];
  for (const b of reqBlocks) lines.push(...b[1].split(/\r?\n/));
  for (const raw of text.split(/\r?\n/)) {
    if (/^\s*require\s+[^\s(]+\s+v\d/.test(raw)) {
      lines.push(raw.replace(/^\s*require\s+/, ''));
    }
  }
  for (const raw of lines) {
    const clean = raw.replace(/\/\/.*$/, '').trim();
    const m = clean.match(/^([A-Za-z0-9_.\-/]+)\s+v([0-9]+\.[0-9]+\.[0-9][A-Za-z0-9_.\-+]*)/);
    if (m) deps.push({ name: m[1], version: m[2], ecosystem: 'Go', source });
  }
  return deps;
}

function parseTomlPackageLock(text: string, ecosystem: string, source: string): Dep[] {
  const deps: Dep[] = [];
  const blocks = text.split(/\n(?=\[\[package\]\])/);
  for (const block of blocks) {
    const nameMatch = block.match(/^name = "([^"]+)"/m);
    const versionMatch = block.match(/^version = "([^"]+)"/m);
    if (nameMatch && versionMatch) {
      deps.push({ name: nameMatch[1], version: versionMatch[1], ecosystem, source });
    }
  }
  return deps;
}

function parsePackageJson(
  json: Record<string, unknown>,
  hasLockfile: boolean,
  source = 'package.json'
): Dep[] {
  const deps: Dep[] = [];
  const collect = (section: unknown, isDev: boolean) => {
    if (!section || typeof section !== 'object') return;
    for (const [name, value] of Object.entries(section as Record<string, unknown>)) {
      if (typeof value !== 'string') continue;
      const trimmed = value.trim();
      // Always accept exact pinned versions; when no lockfile exists, skip wildcards/URLs/workspace refs.
      if (/^(workspace:|file:|link:|git\+|https?:|\*|latest$)/i.test(trimmed)) continue;
      if (hasLockfile && !/^\d+\.\d+\.\d+/.test(trimmed)) continue;
      const exact = trimmed.match(/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?/);
      const ranged = trimmed.match(/^[~^=]\s*(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?)/);
      const version = exact?.[0] ?? (!hasLockfile ? ranged?.[1] : undefined);
      if (version) {
        deps.push({ name, version, ecosystem: 'npm', source, isDev });
      }
    }
  };
  collect(json.dependencies, false);
  collect(json.devDependencies, true);
  collect(json.peerDependencies, false);
  return deps;
}

function safeReadFile(filePath: string): string | undefined {
  try {
    return fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : undefined;
  } catch {
    return undefined;
  }
}

function collectFromDir(
  dir: string,
  relPrefix: string,
  rootManifests?: CapabilityGraph['manifests']
): Dep[] {
  const deps: Dep[] = [];
  const prefixSource = (file: string) => (relPrefix ? `${relPrefix}/${file}` : file);

  const pkgLockText = safeReadFile(path.join(dir, 'package-lock.json'));
  const pnpmLockText = safeReadFile(path.join(dir, 'pnpm-lock.yaml'));
  const yarnLockText = safeReadFile(path.join(dir, 'yarn.lock'));
  const hasJsLockfile = Boolean(pkgLockText || pnpmLockText || yarnLockText);

  const pkgJson =
    (!relPrefix ? rootManifests?.packageJson : undefined) ??
    (() => {
      const raw = safeReadFile(path.join(dir, 'package.json'));
      if (!raw) return undefined;
      try {
        return JSON.parse(raw) as Record<string, unknown>;
      } catch {
        return undefined;
      }
    })();

  const prodNames = new Set<string>(
    Object.keys((pkgJson?.dependencies as Record<string, unknown> | undefined) ?? {})
  );
  const devOnlyDirectNames = new Set<string>(
    Object.keys((pkgJson?.devDependencies as Record<string, unknown> | undefined) ?? {}).filter(
      (n) => !prodNames.has(n)
    )
  );

  if (pkgLockText) {
    try {
      const parsed = parsePackageLock(
        JSON.parse(pkgLockText) as Record<string, unknown>,
        prefixSource('package-lock.json')
      );
      for (const d of parsed) {
        if (!d.isDev && devOnlyDirectNames.has(d.name)) d.isDev = true;
      }
      deps.push(...parsed);
    } catch {
      // malformed lockfile ignored here
    }
  }
  if (pnpmLockText) {
    const parsed = parsePnpmLock(pnpmLockText, prefixSource('pnpm-lock.yaml'));
    for (const d of parsed) {
      if (!d.isDev && devOnlyDirectNames.has(d.name)) d.isDev = true;
    }
    deps.push(...parsed);
  }
  if (yarnLockText) {
    deps.push(...parseYarnLock(yarnLockText, devOnlyDirectNames, prefixSource('yarn.lock')));
  }

  if (pkgJson) {
    deps.push(...parsePackageJson(pkgJson, hasJsLockfile, prefixSource('package.json')));
  }

  const reqText =
    (!relPrefix ? rootManifests?.requirementsTxt : undefined) ??
    safeReadFile(path.join(dir, 'requirements.txt'));
  if (reqText) deps.push(...parseRequirements(reqText, prefixSource('requirements.txt')));

  const pyprojectText =
    (!relPrefix ? rootManifests?.pyprojectToml : undefined) ??
    safeReadFile(path.join(dir, 'pyproject.toml'));
  if (pyprojectText) deps.push(...parsePyproject(pyprojectText, prefixSource('pyproject.toml')));

  const poetryText = safeReadFile(path.join(dir, 'poetry.lock'));
  if (poetryText) deps.push(...parseTomlPackageLock(poetryText, 'PyPI', prefixSource('poetry.lock')));

  const uvText = safeReadFile(path.join(dir, 'uv.lock'));
  if (uvText) deps.push(...parseTomlPackageLock(uvText, 'PyPI', prefixSource('uv.lock')));

  const goModText =
    (!relPrefix ? rootManifests?.goMod : undefined) ?? safeReadFile(path.join(dir, 'go.mod'));
  if (goModText) deps.push(...parseGoMod(goModText, prefixSource('go.mod')));

  const cargoLockText =
    (!relPrefix ? rootManifests?.cargoLock : undefined) ?? safeReadFile(path.join(dir, 'Cargo.lock'));
  if (cargoLockText) {
    deps.push(...parseTomlPackageLock(cargoLockText, 'crates.io', prefixSource('Cargo.lock')));
  }

  return deps;
}

export function collectDependencies(
  graph: CapabilityGraph,
  options: { includeDev?: boolean } = {}
): Dep[] {
  const includeDev = Boolean(options.includeDev);
  const rawDeps: Dep[] = [...collectFromDir(graph.rootDir, '', graph.manifests)];

  for (const ws of graph.workspaces ?? []) {
    const cleanWs = ws.replace(/\\/g, '/').replace(/\/+$/, '');
    if (!cleanWs || cleanWs === '.') continue;
    rawDeps.push(...collectFromDir(path.join(graph.rootDir, cleanWs), cleanWs));
  }

  // Deduplicate by ecosystem|name|version; a package required in prod anywhere stays prod.
  const deduped = new Map<string, Dep>();
  for (const d of rawDeps) {
    const key = `${d.ecosystem}|${d.name}|${d.version}`;
    const existing = deduped.get(key);
    if (!existing) {
      deduped.set(key, { ...d });
    } else if (existing.isDev && !d.isDev) {
      existing.isDev = false;
    }
  }

  const out: Dep[] = [];
  for (const d of deduped.values()) {
    if (!includeDev && d.isDev) continue;
    out.push(d);
  }
  return out;
}

/* ---------------------------------------------------------------- severity */

function mapStringSeverity(raw: string | undefined): Severity | undefined {
  if (!raw) return undefined;
  const s = raw.trim().toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'HIGH') return 'high';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'medium';
  if (s === 'LOW') return 'low';
  return undefined;
}

/**
 * Derive severity from OSV advisory fields:
 * 1. Explicit database_specific / ecosystem_specific rating (GHSA, PyPI, Go, etc.)
 * 2. Numeric CVSS score string if provided directly
 * 3. Lightweight CVSS v3.x/4.0 vector impact heuristic
 * 4. Fallback 'medium' only when advisory contains zero severity metadata.
 */
export function deriveOsvSeverity(vuln: OsvVuln | undefined): Severity {
  if (!vuln) return 'medium';

  const direct = mapStringSeverity(vuln.database_specific?.severity);
  if (direct) return direct;

  for (const aff of vuln.affected ?? []) {
    const affSev =
      mapStringSeverity(aff.database_specific?.severity) ??
      mapStringSeverity(aff.ecosystem_specific?.severity);
    if (affSev) return affSev;
  }

  for (const sev of vuln.severity ?? []) {
    const scoreStr = sev.score?.trim() ?? '';
    if (/^\d+(?:\.\d+)?$/.test(scoreStr)) {
      const n = Number(scoreStr);
      if (n >= 9.0) return 'critical';
      if (n >= 7.0) return 'high';
      if (n >= 4.0) return 'medium';
      return 'low';
    }
    if (scoreStr.startsWith('CVSS:')) {
      // Approximate base severity from AV/AC/PR/UI/C/I/A impact triad when no numeric score is shipped.
      const avN = /\/AV:N/.test(scoreStr);
      const acL = /\/AC:L/.test(scoreStr);
      const prN = /\/PR:N/.test(scoreStr);
      const uiN = /\/UI:N/.test(scoreStr);
      const highImpacts = (scoreStr.match(/\/(?:S?C|S?I|S?A):H/g) ?? []).length;
      if (avN && acL && prN && uiN && highImpacts >= 2) return 'critical';
      if ((avN && highImpacts >= 1) || highImpacts >= 2) return 'high';
      if (/\/(?:S?C|S?I|S?A):L/.test(scoreStr)) return 'medium';
      return 'low';
    }
  }

  return 'medium';
}

function extractFixedVersion(vuln: OsvVuln): string | undefined {
  for (const aff of vuln.affected ?? []) {
    for (const range of aff.ranges ?? []) {
      if (range.fixed) return range.fixed;
      for (const ev of range.events ?? []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return undefined;
}

/* ---------------------------------------------------------------- OSV API */

async function fetchWithTimeout(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs = REQUEST_TIMEOUT_MS
): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timeoutId);
  }
}

async function queryOsvBatch(queries: OsvQuery[], fetchImpl: typeof fetch): Promise<OsvResult[]> {
  const results: OsvResult[] = [];
  for (let i = 0; i < queries.length; i += MAX_QUERIES_PER_BATCH) {
    const chunk = queries.slice(i, i + MAX_QUERIES_PER_BATCH);
    const res = await fetchWithTimeout(fetchImpl, OSV_BATCH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        queries: chunk.map((q) => ({ package: q.package, version: q.version })),
      }),
    });
    if (!res.ok) {
      throw new Error(`OSV.dev batch API returned HTTP ${res.status}`);
    }
    const json = (await res.json()) as { results?: OsvResult[] };
    results.push(...(json.results ?? chunk.map(() => ({}))));
  }
  return results;
}

async function hydrateVulnDetails(
  vulns: OsvVuln[],
  fetchImpl: typeof fetch,
  cache: Map<string, OsvVuln>
): Promise<void> {
  const needsDetail = new Set<string>();
  for (const v of vulns) {
    if (!v.id) continue;
    const hasDetails = Boolean(v.summary || v.aliases?.length || v.severity?.length || v.database_specific?.severity || v.affected?.length);
    if (!hasDetails && !cache.has(v.id)) {
      needsDetail.add(v.id);
    }
  }
  const ids = Array.from(needsDetail).slice(0, MAX_DETAIL_FETCHES);
  if (ids.length === 0) return;

  let cursor = 0;
  const worker = async () => {
    while (cursor < ids.length) {
      const id = ids[cursor++];
      try {
        const res = await fetchWithTimeout(fetchImpl, `${OSV_VULN_URL}/${encodeURIComponent(id)}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
        });
        if (res.ok) {
          cache.set(id, (await res.json()) as OsvVuln);
        }
      } catch {
        // Keep lightweight entry if detail fetch fails for a single advisory.
      }
    }
  };

  const workers = Array.from({ length: Math.min(DETAIL_CONCURRENCY, ids.length) }, () => worker());
  await Promise.all(workers);
}

/* ---------------------------------------------------------------- adapter */

export interface OsvNativeOptions {
  fetchImpl?: typeof fetch;
  offline?: boolean;
  includeDev?: boolean;
  onProgress?(done: number, total: number): void;
}

export async function scanOsvNative(
  graph: CapabilityGraph,
  options: OsvNativeOptions = {}
): Promise<OsvNativeResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const allDeps = collectDependencies(graph, { includeDev: true });
  const deps = options.includeDev ? allDeps : allDeps.filter((d) => !d.isDev);
  const omittedDev = allDeps.length - deps.length;
  const queries: OsvQuery[] = deps.map((d) => ({
    package: { ecosystem: d.ecosystem, name: d.name },
    version: d.version,
  }));

  if (queries.length === 0) {
    return { findings: [], queried: 0, hits: 0, omittedDev, status: 'ok' };
  }

  if (options.offline) {
    return {
      findings: [],
      queried: queries.length,
      hits: 0,
      omittedDev,
      status: 'offline',
      error: 'Skipped OSV.dev lookup because --offline is enabled.',
    };
  }

  let results: OsvResult[];
  try {
    results = await queryOsvBatch(queries, fetchImpl);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isNetwork =
      err instanceof TypeError ||
      /abort|timeout|fetch failed|enotfound|econnrefused|network|socket/i.test(msg);
    return {
      findings: [],
      queried: queries.length,
      hits: 0,
      omittedDev,
      status: isNetwork ? 'offline' : 'error',
      error: msg,
    };
  }

  // Step 2: Hydrate full vulnerability records for querybatch IDs that lack details.
  const allVulns: OsvVuln[] = [];
  for (const r of results) {
    for (const v of r?.vulns ?? []) allVulns.push(v);
  }
  const detailCache = new Map<string, OsvVuln>();
  await hydrateVulnDetails(allVulns, fetchImpl, detailCache);

  const findings: Finding[] = [];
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
    for (const rawVuln of vulns) {
      const hydrated = rawVuln.id ? detailCache.get(rawVuln.id) : undefined;
      const vuln: OsvVuln = hydrated ? { ...rawVuln, ...hydrated } : rawVuln;
      const id = vuln.id ?? 'OSV-UNKNOWN';
      const alias = (vuln.aliases ?? []).find((a) => a.startsWith('CVE-') || a.startsWith('GHSA-'));
      const ruleId = alias ?? id;
      const fixed = extractFixedVersion(vuln);
      const severity = deriveOsvSeverity(vuln);

      findings.push({
        id: `OSV-${ruleId}-${dep.name}`,
        ruleId: `osv:${ruleId}`,
        title: `${ruleId}: ${dep.name}@${dep.version}`,
        description:
          vuln.summary ??
          `Known vulnerability ${id} in ${dep.name}@${dep.version} (${dep.ecosystem}).`,
        category: 'Security & Secrets',
        severity,
        confidence: 0.92,
        path: dep.source,
        line: 1,
        findingClass: `cve:${ruleId}`,
        dedupKey: '',
        detectedBy: ['osv-native'],
        remediation: fixed
          ? `Upgrade ${dep.name} to ${fixed} or later.`
          : `Review advisory ${id} for ${dep.name}.`,
        cwe: 'CWE-1395',
        rootCauseKey: `dep:${dep.ecosystem}:${dep.name}@${dep.version}`,
      });
    }
    options.onProgress?.(i + 1, queries.length);
  }

  return { findings, queried: queries.length, hits, omittedDev, status: 'ok' };
}
