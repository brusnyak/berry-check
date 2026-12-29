/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { DEFAULT_IGNORE_DIRS } from './config.ts';
import { stripCommentsAndRegexLiterals } from './analyzers/codeUtils.ts';
import type { BerryConfig, CapabilityGraph, SurfaceName, SurfaceSignal } from './types.ts';

const execFileAsync = promisify(execFile);

const MAX_FALLBACK_FILES = 50000;
const MAX_FILE_BYTES = 512 * 1024;
const MAX_CACHE_TOTAL_BYTES = 64 * 1024 * 1024;
const FILE_CACHE_BYTES = new WeakMap<Map<string, string>, number>();

async function tryGit(rootDir: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('git', args, {
      cwd: rootDir,
      timeout: 10000,
      maxBuffer: 64 * 1024 * 1024,
    });
    return stdout;
  } catch {
    return null;
  }
}

export function isPathIgnored(relPath: string, ignorePatterns: string[] = []): boolean {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalized || normalized === '.') return false;
  const segments = normalized.split('/');
  if (segments.some((seg) => DEFAULT_IGNORE_DIRS.has(seg))) {
    return true;
  }
  return matchesIgnore(normalized, ignorePatterns);
}

function matchesIgnore(relPath: string, ignorePatterns: string[]): boolean {
  const normalized = relPath.replace(/\\/g, '/');
  for (const rawPattern of ignorePatterns) {
    const pat = rawPattern.replace(/\\/g, '/').replace(/\/+$/, '');
    if (!pat) continue;
    if (pat.endsWith('/**')) {
      const prefix = pat.slice(0, -3);
      if (normalized === prefix || normalized.startsWith(prefix + '/')) return true;
    } else if (pat.startsWith('**/')) {
      const suffix = pat.slice(3);
      if (suffix.startsWith('*.')) {
        if (normalized.endsWith(suffix.slice(1))) return true;
      } else if (normalized.endsWith('/' + suffix) || normalized === suffix) {
        return true;
      }
    } else if (pat.includes('*')) {
      const regex = new RegExp(
        '^' + pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$'
      );
      if (regex.test(normalized)) return true;
    } else if (normalized === pat || normalized.startsWith(pat + '/')) {
      return true;
    }
  }
  return false;
}

function walkFiles(rootDir: string, ignorePatterns: string[]): string[] {
  const results: string[] = [];
  const stack: string[] = [rootDir];

  while (stack.length > 0 && results.length < MAX_FALLBACK_FILES) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (results.length >= MAX_FALLBACK_FILES) break;
      const fullPath = path.join(current, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
        if (matchesIgnore(relPath, ignorePatterns)) continue;
        stack.push(fullPath);
      } else if (entry.isFile()) {
        if (matchesIgnore(relPath, ignorePatterns)) continue;
        results.push(relPath);
      }
    }
  }
  return results;
}

async function listGitFiles(rootDir: string, ignorePatterns: string[]): Promise<string[] | null> {
  const [listed, deleted] = await Promise.all([
    tryGit(rootDir, ['ls-files', '-z', '--cached', '--others', '--exclude-standard']),
    tryGit(rootDir, ['ls-files', '-z', '--deleted']),
  ]);
  if (listed === null) return null;

  const deletedSet = new Set<string>();
  if (deleted) {
    for (const raw of deleted.split('\0')) {
      if (raw) deletedSet.add(raw.replace(/\\/g, '/'));
    }
  }

  const seen = new Set<string>();
  for (const raw of listed.split('\0')) {
    if (!raw) continue;
    const norm = raw.replace(/\\/g, '/').replace(/^\.\//, '');
    if (!norm || deletedSet.has(norm)) continue;
    if (isPathIgnored(norm, ignorePatterns)) continue;
    seen.add(norm);
  }
  return Array.from(seen).sort();
}

export function safeReadText(filePath: string): string | null {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function readCachedFromMap(
  rootDir: string,
  cache: Map<string, string>,
  relPath: string
): string | null {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalized || normalized === '.') return null;
  const cached = cache.get(normalized);
  if (cached !== undefined) return cached;
  const content = safeReadText(path.join(rootDir, normalized));
  if (content !== null) {
    const used = FILE_CACHE_BYTES.get(cache) ?? 0;
    if (used + content.length <= MAX_CACHE_TOTAL_BYTES) {
      cache.set(normalized, content);
      FILE_CACHE_BYTES.set(cache, used + content.length);
    }
  }
  return content;
}

export function readCachedText(graph: CapabilityGraph, relPath: string): string | null {
  if (!graph.fileCache) {
    graph.fileCache = new Map<string, string>();
  }
  return readCachedFromMap(graph.rootDir, graph.fileCache, relPath);
}

function safeReadJson(filePath: string): Record<string, unknown> | undefined {
  const txt = safeReadText(filePath);
  if (!txt) return undefined;
  try {
    return JSON.parse(txt) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function parseDiffHunks(rawDiff: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!rawDiff.trim()) return map;

  const chunks = rawDiff.split(/^diff --git /m);
  for (const chunk of chunks) {
    if (!chunk.trim()) continue;
    const match = chunk.match(/^a\/(.+?) b\/(.+?)\n/);
    if (match) {
      const file = match[2].trim();
      map.set(file, chunk.slice(0, 6000));
    }
  }
  return map;
}

function resolveRelativeJsTarget(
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

function extractRelativeImportSpecs(content: string): string[] {
  const specs: string[] = [];
  const re =
    /(?:import|export)\s+(?:[^'"`\n;]*?\bfrom\s*)?['"](\.[^'"]+)['"]|import\s*\(\s*['"](\.[^'"]+)['"]\s*\)|require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    const spec = m[1] ?? m[2] ?? m[3];
    if (spec) specs.push(spec);
  }
  return specs;
}

const DIFF_JS_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;

function expandDiffBlastRadius(
  rootDir: string,
  allFiles: string[],
  changedSet: Set<string>,
  cache: Map<string, string>
): { expandedFiles: string[]; reverseImports: Map<string, string[]> } {
  const expanded = new Set<string>(changedSet);
  const reverseImports = new Map<string, string[]>();
  const allFileSet = new Set(allFiles.map((f) => f.replace(/\\/g, '/')));

  // 1. Forward 1-hop dependencies of changed JS/TS files
  const changedJs = Array.from(changedSet).filter((f) => DIFF_JS_RE.test(f));
  const changedStemSet = new Set<string>();

  for (const rel of changedJs) {
    const base = path.posix.basename(rel).replace(/\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i, '');
    changedStemSet.add(base === 'index' ? path.posix.basename(path.posix.dirname(rel)) : base);
    const content = readCachedFromMap(rootDir, cache, rel);
    if (!content) continue;
    for (const spec of extractRelativeImportSpecs(content)) {
      const target = resolveRelativeJsTarget(rel, spec, allFileSet);
      if (target) {
        expanded.add(target);
        const list = reverseImports.get(target) ?? [];
        if (!list.includes(rel)) {
          list.push(rel);
          reverseImports.set(target, list);
        }
      }
    }
  }

  if (changedStemSet.size === 0) {
    return { expandedFiles: Array.from(expanded).sort(), reverseImports };
  }

  // 2. Reverse 1-hop importers across all repo JS/TS files (fast pre-filter on stem string)
  const stems = Array.from(changedStemSet).filter(Boolean);
  for (const rel of allFiles) {
    if (!DIFF_JS_RE.test(rel) || rel.endsWith('.d.ts')) continue;
    if (changedSet.has(rel)) continue;
    const content = readCachedFromMap(rootDir, cache, rel);
    if (!content) continue;
    if (!stems.some((stem) => content.includes(stem))) continue;

    for (const spec of extractRelativeImportSpecs(content)) {
      const target = resolveRelativeJsTarget(rel, spec, allFileSet);
      if (target && changedSet.has(target)) {
        expanded.add(rel);
        const list = reverseImports.get(target) ?? [];
        if (!list.includes(rel)) {
          list.push(rel);
          reverseImports.set(target, list);
        }
      }
    }
  }

  return { expandedFiles: Array.from(expanded).sort(), reverseImports };
}

function globPrefixToRegex(pattern: string): RegExp {
  const clean = pattern
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+$/, '');
  const escaped = clean
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]+');
  return new RegExp(`^${escaped}$`);
}

function discoverWorkspaces(
  rootDir: string,
  allFiles: string[],
  packageJson: Record<string, unknown> | undefined,
  cargoToml: string | undefined,
  cache: Map<string, string>
): { workspaces: string[]; extraPkgDeps: Record<string, string> } {
  const workspacePatterns: string[] = [];

  if (packageJson?.workspaces) {
    if (Array.isArray(packageJson.workspaces)) {
      workspacePatterns.push(...packageJson.workspaces.map(String));
    } else if (
      typeof packageJson.workspaces === 'object' &&
      Array.isArray((packageJson.workspaces as { packages?: unknown[] }).packages)
    ) {
      workspacePatterns.push(
        ...((packageJson.workspaces as { packages: unknown[] }).packages.map(String))
      );
    }
  }

  const pnpmWs = readCachedFromMap(rootDir, cache, 'pnpm-workspace.yaml');
  if (pnpmWs) {
    for (const line of pnpmWs.split(/\r?\n/)) {
      const m = line.match(/^\s*-\s+['"]?([^'"#\n]+?)['"]?\s*$/);
      if (m && m[1] && !m[1].startsWith('!')) {
        workspacePatterns.push(m[1].trim());
      }
    }
  }

  if (cargoToml && /\[workspace\]/i.test(cargoToml)) {
    const membersMatch = cargoToml.match(/\[workspace\][\s\S]*?members\s*=\s*\[([\s\S]*?)\]/i);
    if (membersMatch) {
      for (const m of membersMatch[1].matchAll(/['"]([^'"]+)['"]/g)) {
        workspacePatterns.push(m[1]);
      }
    }
  }

  const goWork = readCachedFromMap(rootDir, cache, 'go.work');
  if (goWork) {
    for (const m of goWork.matchAll(/^\s*(?:\.\/)?([A-Za-z0-9_./*-]+)\s*$/gm)) {
      const tok = m[1].trim();
      if (tok && tok !== 'use' && !tok.startsWith('go ')) {
        workspacePatterns.push(tok);
      }
    }
  }

  const manifestDirs = new Set<string>();
  const extraPkgDeps: Record<string, string> = {};

  for (const rel of allFiles) {
    if (rel === 'package.json') continue;
    if (rel.endsWith('/package.json')) {
      const dir = path.posix.dirname(rel);
      manifestDirs.add(dir);
      const raw = readCachedFromMap(rootDir, cache, rel);
      if (raw) {
        try {
          const parsed = JSON.parse(raw) as {
            dependencies?: Record<string, string>;
            devDependencies?: Record<string, string>;
          };
          Object.assign(extraPkgDeps, parsed.dependencies ?? {}, parsed.devDependencies ?? {});
        } catch {
          // ignore invalid nested package.json
        }
      }
    } else if (/\/(?:Cargo\.toml|go\.mod|pyproject\.toml)$/.test(rel)) {
      manifestDirs.add(path.posix.dirname(rel));
    }
  }

  const matchedWorkspaces = new Set<string>();
  const matchers = workspacePatterns
    .filter((p) => !p.startsWith('!'))
    .map(globPrefixToRegex);

  for (const dir of manifestDirs) {
    if (matchers.length === 0 || matchers.some((re) => re.test(dir))) {
      matchedWorkspaces.add(dir);
    }
  }
  // Always retain declared manifest directories if patterns didn't explicitly exclude
  for (const dir of manifestDirs) {
    matchedWorkspaces.add(dir);
  }

  return {
    workspaces: Array.from(matchedWorkspaces).sort(),
    extraPkgDeps,
  };
}

export async function buildCapabilityGraph(
  rootDir: string,
  scope: 'diff' | 'full',
  config: BerryConfig,
  explicitFiles?: string[]
): Promise<CapabilityGraph> {
  const ignorePatterns = config.ignore ?? [];
  const fileCache = new Map<string, string>();

  const gitCheck = await tryGit(rootDir, ['rev-parse', '--is-inside-work-tree']);
  const isGitRepo = gitCheck?.trim() === 'true';

  const allFiles =
    (isGitRepo ? await listGitFiles(rootDir, ignorePatterns) : null) ??
    walkFiles(rootDir, ignorePatterns);

  let targetFiles = allFiles;
  let diffHunks = new Map<string, string>();
  let reverseImports: Map<string, string[]> | undefined;
  let astScopeOnly = false;

  if (explicitFiles && explicitFiles.length > 0) {
    const explicitSet = new Set(
      explicitFiles
        .map((f) => f.replace(/\\/g, '/').replace(/^\.\//, ''))
        .filter((f) => Boolean(f) && !isPathIgnored(f, ignorePatterns))
    );
    const blast = expandDiffBlastRadius(rootDir, allFiles, explicitSet, fileCache);
    targetFiles = blast.expandedFiles;
    reverseImports = blast.reverseImports;
    astScopeOnly = true;
  } else if (isGitRepo && scope === 'diff') {
    const changedSet = new Set<string>();
    const [headDiff, stagedDiff, untracked] = await Promise.all([
      tryGit(rootDir, ['diff', '--name-only', 'HEAD']),
      tryGit(rootDir, ['diff', '--cached', '--name-only']),
      tryGit(rootDir, ['ls-files', '--others', '--exclude-standard']),
    ]);

    for (const out of [headDiff, stagedDiff, untracked]) {
      if (!out) continue;
      for (const line of out.split(/\r?\n/)) {
        const trimmed = line.trim().replace(/\\/g, '/');
        if (trimmed && fs.existsSync(path.join(rootDir, trimmed)) && !isPathIgnored(trimmed, ignorePatterns)) {
          changedSet.add(trimmed);
        }
      }
    }

    // If working tree is clean, inspect last commit diff if available
    if (changedSet.size === 0) {
      const lastCommit = await tryGit(rootDir, ['diff', '--name-only', 'HEAD~1', 'HEAD']);
      if (lastCommit) {
        for (const line of lastCommit.split(/\r?\n/)) {
          const trimmed = line.trim().replace(/\\/g, '/');
          if (trimmed && fs.existsSync(path.join(rootDir, trimmed)) && !isPathIgnored(trimmed, ignorePatterns)) {
            changedSet.add(trimmed);
          }
        }
        const raw = await tryGit(rootDir, ['diff', 'HEAD~1', 'HEAD', '--unified=3']);
        if (raw) diffHunks = parseDiffHunks(raw);
      }
    } else {
      const raw = await tryGit(rootDir, ['diff', 'HEAD', '--unified=3']);
      if (raw) diffHunks = parseDiffHunks(raw);
    }

    if (changedSet.size > 0) {
      const blast = expandDiffBlastRadius(rootDir, allFiles, changedSet, fileCache);
      targetFiles = blast.expandedFiles;
      reverseImports = blast.reverseImports;
      if (allFiles.length > 500) {
        astScopeOnly = true;
      }
    }
  }

  // Read manifests
  const packageJson = safeReadJson(path.join(rootDir, 'package.json'));
  const pyprojectToml = readCachedFromMap(rootDir, fileCache, 'pyproject.toml') ?? undefined;
  const requirementsTxt = readCachedFromMap(rootDir, fileCache, 'requirements.txt') ?? undefined;
  const goMod = readCachedFromMap(rootDir, fileCache, 'go.mod') ?? undefined;
  const cargoToml = readCachedFromMap(rootDir, fileCache, 'Cargo.toml') ?? undefined;
  const cargoLock = readCachedFromMap(rootDir, fileCache, 'Cargo.lock') ?? undefined;
  const serverJson = safeReadJson(path.join(rootDir, 'server.json'));
  const mcpJson =
    safeReadJson(path.join(rootDir, '.mcp.json')) ??
    safeReadJson(path.join(rootDir, 'mcp.json'));
  const envExample = readCachedFromMap(rootDir, fileCache, '.env.example') ?? undefined;

  const { workspaces, extraPkgDeps } = discoverWorkspaces(
    rootDir,
    allFiles,
    packageJson,
    cargoToml,
    fileCache
  );

  const languages = new Set<string>();
  const frameworks = new Set<string>();
  const packageManagers = new Set<string>();

  for (const file of allFiles) {
    if (file.endsWith('.ts') || file.endsWith('.tsx') || file.endsWith('.mts') || file.endsWith('.cts')) {
      languages.add('typescript');
    }
    if (file.endsWith('.js') || file.endsWith('.jsx') || file.endsWith('.mjs') || file.endsWith('.cjs')) {
      languages.add('javascript');
    }
    if (file.endsWith('.py')) languages.add('python');
    if (file.endsWith('.go')) languages.add('go');
    if (file.endsWith('.sql')) languages.add('sql');
    if (file.endsWith('.sh')) languages.add('shell');
    if (file.endsWith('.rs')) languages.add('rust');
    if (/\.(c|h)$/i.test(file)) languages.add('c');
    if (/\.(cpp|cc|cxx|hpp|hh|hxx)$/i.test(file)) languages.add('cpp');
  }

  if (allFiles.some((f) => /(^|\/)package-lock\.json$/.test(f))) packageManagers.add('npm');
  if (allFiles.some((f) => /(^|\/)pnpm-lock\.yaml$/.test(f))) packageManagers.add('pnpm');
  if (allFiles.some((f) => /(^|\/)yarn\.lock$/.test(f))) packageManagers.add('yarn');
  if (allFiles.some((f) => /(^|\/)bun\.lockb?$/.test(f))) packageManagers.add('bun');
  if (allFiles.some((f) => /(^|\/)uv\.lock$/.test(f)) || pyprojectToml || requirementsTxt) {
    packageManagers.add('uv/pip');
  }
  if (allFiles.some((f) => /(^|\/)poetry\.lock$/.test(f))) packageManagers.add('poetry');
  if (goMod || allFiles.some((f) => /(^|\/)go\.(?:mod|sum)$/.test(f))) packageManagers.add('go');
  if (allFiles.some((f) => /(^|\/)Cargo\.(?:toml|lock)$/.test(f))) packageManagers.add('cargo');
  if (allFiles.some((f) => /(^|\/)CMakeLists\.txt$/i.test(f))) packageManagers.add('cmake');
  if (
    (languages.has('c') || languages.has('cpp')) &&
    allFiles.some((f) => /(^|\/)(GNU)?[Mm]akefile(\.am|\.in)?$/.test(f))
  ) {
    packageManagers.add('make');
  }

  const hasContainersOrIaC = allFiles.some((f) =>
    /(^|\/)(Dockerfile(\.[^/]+)?|(docker-)?compose\.ya?ml|Chart\.yaml)$|\.tf$/i.test(f)
  );

  const pkgDeps: Record<string, string> = {
    ...extraPkgDeps,
    ...((packageJson?.dependencies as Record<string, string> | undefined) ?? {}),
    ...((packageJson?.devDependencies as Record<string, string> | undefined) ?? {}),
  };
  const depNames = Object.keys(pkgDeps).map((d) => d.toLowerCase());
  const pyManifestText = `${pyprojectToml ?? ''}\n${requirementsTxt ?? ''}`.toLowerCase();

  const hasPythonDep = (pkg: string): boolean => {
    const escaped = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(?:^|[\\s,;"'\\[\\]])${escaped}(?=$|[\\s=<>!~;,"'\\[\\]#@])`, 'im');
    return re.test(pyManifestText);
  };

  // Detect frameworks
  if (depNames.includes('next')) frameworks.add('nextjs');
  if (depNames.includes('react')) frameworks.add('react');
  if (depNames.includes('express')) frameworks.add('express');
  if (depNames.includes('fastify')) frameworks.add('fastify');
  if (depNames.includes('hono')) frameworks.add('hono');
  if (depNames.includes('@nestjs/core')) frameworks.add('nestjs');
  if (hasPythonDep('fastapi')) frameworks.add('fastapi');
  if (hasPythonDep('django')) frameworks.add('django');
  if (hasPythonDep('flask')) frameworks.add('flask');
  if (allFiles.some((f) => /(^|\/)server\.(mjs|cjs|js|ts)$/i.test(f))) frameworks.add('node:http');

  // Build evidence-driven surfaces
  const surfaces: Record<SurfaceName, SurfaceSignal> = {
    billing: { active: false, evidence: [] },
    aiLlm: { active: false, evidence: [] },
    mcp: { active: false, evidence: [] },
    authDb: { active: false, evidence: [] },
    publicWeb: { active: false, evidence: [] },
    cliPackage: { active: false, evidence: [] },
  };

  const billingDeps = ['stripe', '@stripe/stripe-js', '@polar-sh/sdk', '@paddle/paddle-node-sdk', 'lemonsqueezy'];
  for (const dep of billingDeps) {
    if (depNames.includes(dep) || hasPythonDep(dep)) {
      surfaces.billing.evidence.push(`dependency:${dep}`);
    }
  }

  const aiDeps = [
    '@google/genai',
    'google-genai',
    'openai',
    '@anthropic-ai/sdk',
    'anthropic',
    'ai',
    'litellm',
    'langchain',
    '@langchain/core',
    'llamaindex',
    'crewai',
    'pydantic-ai',
    'promptfoo',
  ];
  for (const dep of aiDeps) {
    if (depNames.includes(dep) || (dep !== 'ai' && hasPythonDep(dep))) {
      surfaces.aiLlm.evidence.push(`dependency:${dep}`);
    }
  }

  if (serverJson) surfaces.mcp.evidence.push('manifest:server.json');
  if (mcpJson) surfaces.mcp.evidence.push('manifest:mcp.json');
  const extraMcpConfigs = allFiles.filter((f) =>
    /(?:^|\/)(?:\.cursor\/mcp\.json|\.vscode\/mcp\.json|claude_desktop_config\.json)$/i.test(f)
  );
  for (const cfg of extraMcpConfigs) {
    if (surfaces.mcp.evidence.length < 5) surfaces.mcp.evidence.push(`manifest:${cfg}`);
  }
  for (const dep of ['@modelcontextprotocol/sdk', 'fastmcp', 'mcp']) {
    if (depNames.includes(dep) || hasPythonDep(dep)) {
      surfaces.mcp.evidence.push(`dependency:${dep}`);
    }
  }

  // Rust MCP / agent server source files and axum/tokio daemon patterns.
  const rustMcpFiles = allFiles.filter(
    (f) => f.endsWith('.rs') && /(^|\/)(mcp|tools|hooks|providers|server|daemon)\.rs$/i.test(f)
  );
  for (const rel of rustMcpFiles) {
    if (surfaces.mcp.evidence.length < 5) surfaces.mcp.evidence.push(`code:${rel}`);
  }
  const rustCode = allFiles.filter((f) => f.endsWith('.rs'));
  for (const rel of rustCode) {
    const raw = readCachedFromMap(rootDir, fileCache, rel);
    if (!raw) continue;
    if (
      /use\s+(?:axum|tokio|tower_http|tokio_stream)\b|mod\s+(mcp|tools|hooks|providers)\s*{/i.test(raw)
    ) {
      if (surfaces.mcp.evidence.length < 5) surfaces.mcp.evidence.push(`code:${rel}`);
    }
    if (
      /(gemini|openai|anthropic|claude|chat\.completions|generate_content|run_provider_turn|run_gemini|boa_engine|reqwest)/i.test(raw)
    ) {
      if (surfaces.aiLlm.evidence.length < 5) surfaces.aiLlm.evidence.push(`code:${rel}`);
    }
  }

  // CI workflow parsing: detect cargo check / clippy / test / build / fmt --check steps.
  const workflowFiles: string[] = allFiles.filter((f) =>
    /^\.github\/workflows\/.*\.(ya?ml)$/i.test(f)
  );
  const ci: CapabilityGraph['ci'] = { workflowFiles };
  for (const wf of workflowFiles) {
    const raw = readCachedFromMap(rootDir, fileCache, wf);
    if (!raw) continue;
    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (/cargo\s+check\b/i.test(trimmed)) ci.cargoCheck = true;
      if (/cargo\s+clippy\b/i.test(trimmed)) ci.cargoClippy = true;
      if (/cargo\s+test\b/i.test(trimmed)) ci.cargoTest = true;
      if (/cargo\s+build\b/i.test(trimmed)) ci.cargoBuild = true;
      if (/cargo\s+fmt\s+--check\b/i.test(trimmed)) ci.cargoFmtCheck = true;
    }
  }

  const dbAuthDeps = [
    '@supabase/supabase-js',
    'supabase',
    '@prisma/client',
    'prisma',
    'drizzle-orm',
    'firebase-admin',
    'firebase',
    'next-auth',
    '@auth/core',
    '@clerk/nextjs',
    'jsonwebtoken',
    'jose',
    'passport',
    'express-session',
    'sqlalchemy',
    'alembic',
    'pg',
    'pyjwt',
    'python-jose',
  ];
  for (const dep of dbAuthDeps) {
    if (depNames.includes(dep) || hasPythonDep(dep)) {
      surfaces.authDb.evidence.push(`dependency:${dep}`);
    }
  }
  if (goMod && /golang-jwt|gorm\.io|jackc\/pgx|database\/sql/i.test(goMod)) {
    surfaces.authDb.evidence.push('go.mod:auth-db');
  }

  const webDeps = ['next', 'react', 'vue', 'svelte', '@sveltejs/kit', 'astro', 'express', 'fastify', 'hono', '@nestjs/core'];
  for (const dep of webDeps) {
    if (depNames.includes(dep)) {
      surfaces.publicWeb.evidence.push(`dependency:${dep}`);
    }
  }
  if (allFiles.some((f) => f === 'index.html' || f === 'public/robots.txt' || f === 'app/layout.tsx')) {
    surfaces.publicWeb.evidence.push('web-entrypoint');
  }

  // Sample ALL source files (no arbitrary 250 cap!) using cached reads, exiting early only once all buckets reach 5 items
  const codeFiles = allFiles.filter(
    (f) => /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs|py|go|sql)$/i.test(f) && !f.endsWith('.d.ts')
  );
  for (const rel of codeFiles) {
    if (
      surfaces.billing.evidence.length >= 5 &&
      surfaces.aiLlm.evidence.length >= 5 &&
      surfaces.mcp.evidence.length >= 5 &&
      surfaces.authDb.evidence.length >= 5
    ) {
      break;
    }
    const raw = readCachedFromMap(rootDir, fileCache, rel);
    if (!raw) continue;
    const isSql = rel.endsWith('.sql');
    if (!isSql) {
      // Fast substring pre-check before stripping comments & regex literals
      const maybeBilling = surfaces.billing.evidence.length < 5 && /stripe/i.test(raw);
      const maybeAi = surfaces.aiLlm.evidence.length < 5 && /(?:genai|openai|anthropic)/i.test(raw);
      const maybeMcp = surfaces.mcp.evidence.length < 5 && /(?:modelcontextprotocol|FastMCP|McpServer|StdioServerTransport|\bmcp\b)/i.test(raw);
      const maybeAuth = surfaces.authDb.evidence.length < 5 && /(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|TOKEN_SECRET|cors|origin\s*:\s*['"]\*['"]|credentials\s*:\s*true|\bmcp\b)/i.test(raw);
      if (!maybeBilling && !maybeAi && !maybeMcp && !maybeAuth) continue;

      const masked = stripCommentsAndRegexLiterals(raw);
      if (
        maybeBilling &&
        (/^\s*(?:import\b.*['"]stripe['"]|import\s+stripe\b|from\s+stripe\b)/m.test(raw) ||
          /new\s+Stripe\s*\(|stripe\.webhooks\.constructEvent\s*\(|stripe\.(?:charges|paymentIntents|checkout|billing)\./i.test(masked))
      ) {
        surfaces.billing.evidence.push(`code:${rel}`);
      }
      if (
        maybeAi &&
        /^\s*(?:import\b.*['"](?:@google\/genai|openai|@anthropic-ai\/sdk)['"]|import\s+(?:openai|anthropic)\b|from\s+google\s+import\s+genai)/m.test(
          raw
        )
      ) {
        surfaces.aiLlm.evidence.push(`code:${rel}`);
      }
      if (
        maybeMcp &&
        (/^\s*(?:import\b.*['"]@modelcontextprotocol\/sdk|from\s+(?:mcp|fastmcp)\b)/m.test(raw) ||
          /(?:new\s+)?(?:McpServer|StdioServerTransport|FastMCP)\s*\(|mcp\.server\s*\(|createMcpServer\s*\(/.test(masked))
      ) {
        surfaces.mcp.evidence.push(`code:${rel}`);
      }
      if (maybeAuth) {
        // Code-based auth surface detection: JWT secrets, CORS configs, auth middleware.
        // Use raw content here (surface activation is a heuristic; the analyzer does
        // precise detection on masked content) because stripCommentsAndRegexLiterals
        // strips chars like "*" from string literals, breaking origin: "*" patterns.
        if (
          /(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|TOKEN_SECRET)\s*(?:=|:)\s*['"]/i.test(masked) ||
          /jwt\.sign\s*\(|jsonwebtoken|verifyJwt|requireAuth|authenticate/i.test(masked) ||
          /origin\s*:\s*['"]\*['"].{0,80}credentials\s*:\s*true|credentials\s*:\s*true.{0,80}origin\s*:\s*['"]\*['"]/i.test(raw)
        ) {
          surfaces.authDb.evidence.push(`code:${rel}`);
        }
      }
    } else if (surfaces.authDb.evidence.length < 5 && /^\s*create\s+table\b/im.test(raw)) {
      surfaces.authDb.evidence.push(`sql:${rel}`);
    }
  }

  if (packageJson?.bin) surfaces.cliPackage.evidence.push('package.json:bin');
  if (pyprojectToml && /\[project\.scripts\]|\[tool\.poetry\.scripts\]/.test(pyprojectToml)) {
    surfaces.cliPackage.evidence.push('pyproject.toml:scripts');
  }

  // Activate surfaces based on evidence, respecting explicit config overrides
  for (const name of Object.keys(surfaces) as SurfaceName[]) {
    surfaces[name].active = surfaces[name].evidence.length > 0;
  }
  // cliPackage suppresses publicWeb when no actual web entrypoint files exist
  const hasActualWebEntrypoint = allFiles.some((f) =>
    /^(index\.html|app\/layout\.tsx|src\/App\.tsx|pages\/_app\.tsx|src\/routes\/\+layout\.svelte)$/i.test(f)
  );
  if (surfaces.cliPackage.active && !hasActualWebEntrypoint) {
    surfaces.publicWeb.active = false;
  }

  if (config.surfaces) {
    for (const [key, val] of Object.entries(config.surfaces)) {
      const surfaceKey = key as SurfaceName;
      if (typeof val === 'boolean' && surfaces[surfaceKey]) {
        surfaces[surfaceKey].active = val;
        if (val && surfaces[surfaceKey].evidence.length === 0) {
          surfaces[surfaceKey].evidence.push('config-override');
        }
      }
    }
  }

  // Explicit language override from config: force-declare languages so polyglot
  // repos with a package.json preview wrapper aren't misclassified as JS-only.
  if (Array.isArray(config.languages) && config.languages.length > 0) {
    for (const lang of config.languages) {
      languages.add(String(lang).toLowerCase());
    }
  }

  return {
    rootDir,
    isGitRepo,
    languages: Array.from(languages).sort(),
    frameworks: Array.from(frameworks).sort(),
    packageManagers: Array.from(packageManagers).sort(),
    workspaces,
    ci,
    surfaces,
    manifests: {
      packageJson,
      pyprojectToml,
      requirementsTxt,
      goMod,
      cargoToml,
      cargoLock,
      serverJson,
      mcpJson,
      envExample,
    },
    hasContainersOrIaC,
    allFiles,
    targetFiles,
    reverseImports,
    ...(astScopeOnly ? { astScopeOnly: true } : {}),
    diffHunks,
    fileCache,
  };
}
