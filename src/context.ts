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

const MAX_FILES = 5000;
const MAX_FILE_BYTES = 512 * 1024;

async function tryGit(rootDir: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('git', args, {
      cwd: rootDir,
      timeout: 5000,
      maxBuffer: 8 * 1024 * 1024,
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

  while (stack.length > 0 && results.length < MAX_FILES) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (results.length >= MAX_FILES) break;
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

export function safeReadText(filePath: string): string | null {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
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

export async function buildCapabilityGraph(
  rootDir: string,
  scope: 'diff' | 'full',
  config: BerryConfig
): Promise<CapabilityGraph> {
  const ignorePatterns = config.ignore ?? [];
  const allFiles = walkFiles(rootDir, ignorePatterns);

  const gitCheck = await tryGit(rootDir, ['rev-parse', '--is-inside-work-tree']);
  const isGitRepo = gitCheck?.trim() === 'true';

  let targetFiles = allFiles;
  let diffHunks = new Map<string, string>();

  if (isGitRepo && scope === 'diff') {
    const changedSet = new Set<string>();
    const headDiff = await tryGit(rootDir, ['diff', '--name-only', 'HEAD']);
    const stagedDiff = await tryGit(rootDir, ['diff', '--cached', '--name-only']);
    const untracked = await tryGit(rootDir, ['ls-files', '--others', '--exclude-standard']);

    for (const out of [headDiff, stagedDiff, untracked]) {
      if (!out) continue;
      for (const line of out.split(/\r?\n/)) {
        const trimmed = line.trim().replace(/\\/g, '/');
        if (trimmed && fs.existsSync(path.join(rootDir, trimmed)) && !matchesIgnore(trimmed, ignorePatterns)) {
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
          if (trimmed && fs.existsSync(path.join(rootDir, trimmed)) && !matchesIgnore(trimmed, ignorePatterns)) {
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
      targetFiles = Array.from(changedSet).sort();
    }
  }

  // Read manifests
  const packageJson = safeReadJson(path.join(rootDir, 'package.json'));
  const pyprojectToml = safeReadText(path.join(rootDir, 'pyproject.toml')) ?? undefined;
  const requirementsTxt = safeReadText(path.join(rootDir, 'requirements.txt')) ?? undefined;
  const goMod = safeReadText(path.join(rootDir, 'go.mod')) ?? undefined;
  const cargoToml = safeReadText(path.join(rootDir, 'Cargo.toml')) ?? undefined;
  const cargoLock = safeReadText(path.join(rootDir, 'Cargo.lock')) ?? undefined;
  const serverJson = safeReadJson(path.join(rootDir, 'server.json'));
  const mcpJson =
    safeReadJson(path.join(rootDir, '.mcp.json')) ??
    safeReadJson(path.join(rootDir, 'mcp.json'));
  const envExample = safeReadText(path.join(rootDir, '.env.example')) ?? undefined;

  const languages = new Set<string>();
  const frameworks = new Set<string>();
  const packageManagers = new Set<string>();

  for (const file of allFiles) {
    if (file.endsWith('.ts') || file.endsWith('.tsx') || file.endsWith('.mts')) languages.add('typescript');
    if (file.endsWith('.js') || file.endsWith('.jsx') || file.endsWith('.mjs')) languages.add('javascript');
    if (file.endsWith('.py')) languages.add('python');
    if (file.endsWith('.go')) languages.add('go');
    if (file.endsWith('.sql')) languages.add('sql');
    if (file.endsWith('.sh')) languages.add('shell');
    if (file.endsWith('.rs')) languages.add('rust');
  }

  if (allFiles.includes('package-lock.json')) packageManagers.add('npm');
  if (allFiles.includes('pnpm-lock.yaml')) packageManagers.add('pnpm');
  if (allFiles.includes('yarn.lock')) packageManagers.add('yarn');
  if (allFiles.includes('bun.lock') || allFiles.includes('bun.lockb')) packageManagers.add('bun');
  if (allFiles.includes('uv.lock') || pyprojectToml || requirementsTxt) packageManagers.add('uv/pip');
  if (allFiles.includes('poetry.lock')) packageManagers.add('poetry');
  if (goMod || allFiles.includes('go.sum')) packageManagers.add('go');
  if (allFiles.includes('Cargo.toml') || allFiles.includes('Cargo.lock')) packageManagers.add('cargo');

  const hasContainersOrIaC = allFiles.some((f) =>
    /(^|\/)(Dockerfile(\.[^/]+)?|(docker-)?compose\.ya?ml|Chart\.yaml)$|\.tf$/i.test(f)
  );

  const pkgDeps: Record<string, string> = {
    ...((packageJson?.dependencies as Record<string, string> | undefined) ?? {}),
    ...((packageJson?.devDependencies as Record<string, string> | undefined) ?? {}),
  };
  const depNames = Object.keys(pkgDeps).map((d) => d.toLowerCase());
  const pyManifestText = `${pyprojectToml ?? ''}\n${requirementsTxt ?? ''}`.toLowerCase();

  // Detect frameworks
  if (depNames.includes('next')) frameworks.add('nextjs');
  if (depNames.includes('react')) frameworks.add('react');
  if (depNames.includes('express')) frameworks.add('express');
  if (depNames.includes('fastify')) frameworks.add('fastify');
  if (depNames.includes('hono')) frameworks.add('hono');
  if (depNames.includes('@nestjs/core')) frameworks.add('nestjs');
  if (pyManifestText.includes('fastapi')) frameworks.add('fastapi');
  if (pyManifestText.includes('django')) frameworks.add('django');
  if (pyManifestText.includes('flask')) frameworks.add('flask');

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
    if (depNames.includes(dep) || pyManifestText.includes(dep)) {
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
    if (depNames.includes(dep) || pyManifestText.includes(dep)) {
      surfaces.aiLlm.evidence.push(`dependency:${dep}`);
    }
  }

  if (serverJson) surfaces.mcp.evidence.push('manifest:server.json');
  if (mcpJson) surfaces.mcp.evidence.push('manifest:mcp.json');
  for (const dep of ['@modelcontextprotocol/sdk', 'fastmcp', 'mcp']) {
    if (depNames.includes(dep) || pyManifestText.includes(dep)) {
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
    const raw = safeReadText(path.join(rootDir, rel));
    if (!raw) continue;
    if (
      /use\s+(?:axum|tokio|tower_http|tokio_stream)\b|mod\s+(mcp|tools|hooks|providers)\s*{/i.test(raw)
    ) {
      if (surfaces.mcp.evidence.length < 5) surfaces.mcp.evidence.push(`code:${rel}`);
    }
  }

  // Rust AI / LLM usage (agent harnesses calling Gemini/OpenAI/Anthropic, boa_engine, reqwest chat).
  for (const rel of rustCode) {
    const raw = safeReadText(path.join(rootDir, rel));
    if (!raw) continue;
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
    const raw = safeReadText(path.join(rootDir, wf));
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
    if (depNames.includes(dep) || pyManifestText.includes(dep)) {
      surfaces.authDb.evidence.push(`dependency:${dep}`);
    }
  }
  if (goMod && /golang-jwt|gorm\.io|jackc\/pgx|database\/sql/i.test(goMod)) {
    surfaces.authDb.evidence.push('go.mod:auth-db');
  }

  const webDeps = ['next', 'react', 'vue', 'svelte', '@sveltejs/kit', 'astro'];
  for (const dep of webDeps) {
    if (depNames.includes(dep)) {
      surfaces.publicWeb.evidence.push(`dependency:${dep}`);
    }
  }
  if (allFiles.some((f) => f === 'index.html' || f === 'public/robots.txt' || f === 'app/layout.tsx')) {
    surfaces.publicWeb.evidence.push('web-entrypoint');
  }

  // Sample source files for real import/SQL evidence (ignoring regex/string literals)
  const codeFiles = allFiles.filter((f) =>
    /\.(ts|tsx|js|jsx|mjs|py|go|sql)$/i.test(f)
  );
  for (const rel of codeFiles.slice(0, 250)) {
    const raw = safeReadText(path.join(rootDir, rel));
    if (!raw) continue;
    const isSql = rel.endsWith('.sql');
    if (!isSql) {
      const masked = stripCommentsAndRegexLiterals(raw);
      if (
        /^\s*(?:import\b.*['"]stripe['"]|import\s+stripe\b|from\s+stripe\b)/m.test(raw) ||
        /new\s+Stripe\s*\(|stripe\.webhooks\.constructEvent\s*\(/.test(masked)
      ) {
        if (surfaces.billing.evidence.length < 5) surfaces.billing.evidence.push(`code:${rel}`);
      }
      if (
        /^\s*(?:import\b.*['"](?:@google\/genai|openai|@anthropic-ai\/sdk)['"]|import\s+(?:openai|anthropic)\b|from\s+google\s+import\s+genai)/m.test(
          raw
        )
      ) {
        if (surfaces.aiLlm.evidence.length < 5) surfaces.aiLlm.evidence.push(`code:${rel}`);
      }
      if (
        /^\s*(?:import\b.*['"]@modelcontextprotocol\/sdk|from\s+(?:mcp|fastmcp)\b)/m.test(raw) ||
        /new\s+(?:McpServer|StdioServerTransport)\s*\(|FastMCP\s*\(/.test(masked)
      ) {
        if (surfaces.mcp.evidence.length < 5) surfaces.mcp.evidence.push(`code:${rel}`);
      }
    } else if (/^\s*create\s+table\b/im.test(raw)) {
      if (surfaces.authDb.evidence.length < 5) surfaces.authDb.evidence.push(`sql:${rel}`);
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
    diffHunks,
  };
}
