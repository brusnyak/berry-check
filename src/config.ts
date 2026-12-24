/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import type { BerryConfig } from './types.ts';

export const DEFAULT_IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.ruff_cache',
  '.mypy_cache',
  'coverage',
  '.berrycheck',
  'target',
  'vendor',
  'fixtures',
  'test-results',
]);

export const DEFAULT_CONFIG: BerryConfig = {
  version: '1',
  failOn: 'high',
  strict: false,
  licensePolicy: 'local-byo',
  allowNpx: true,
  ignore: [],
  timeouts: {},
  adapters: {},
  surfaces: {},
  rules: { disable: [] },
};

export function loadConfig(rootDir: string): {
  config: BerryConfig;
  configPath?: string;
  error?: string;
} {
  const candidates = ['.berrycheck.json', 'berry.config.json'];
  for (const name of candidates) {
    const fullPath = path.join(rootDir, name);
    if (fs.existsSync(fullPath)) {
      try {
        const raw = fs.readFileSync(fullPath, 'utf8');
        const parsed = JSON.parse(raw) as BerryConfig;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return {
            config: DEFAULT_CONFIG,
            configPath: fullPath,
            error: `Invalid config format in ${name}: expected a JSON object.`,
          };
        }
        return {
          config: {
            ...DEFAULT_CONFIG,
            ...parsed,
            ignore: [...(DEFAULT_CONFIG.ignore ?? []), ...(parsed.ignore ?? [])],
            timeouts: { ...(DEFAULT_CONFIG.timeouts ?? {}), ...(parsed.timeouts ?? {}) },
            adapters: { ...(DEFAULT_CONFIG.adapters ?? {}), ...(parsed.adapters ?? {}) },
            surfaces: { ...(DEFAULT_CONFIG.surfaces ?? {}), ...(parsed.surfaces ?? {}) },
            rules: {
              disable: parsed.rules?.disable ?? [],
            },
          },
          configPath: fullPath,
        };
      } catch (err) {
        return {
          config: DEFAULT_CONFIG,
          configPath: fullPath,
          error: `Failed to parse ${name}: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    }
  }
  return { config: DEFAULT_CONFIG };
}

export function initConfigFile(rootDir: string): { path: string; created: boolean } {
  const target = path.join(rootDir, '.berrycheck.json');
  if (fs.existsSync(target)) {
    return { path: target, created: false };
  }
  const starter: BerryConfig = {
    version: '1',
    failOn: 'high',
    strict: false,
    licensePolicy: 'local-byo',
    allowNpx: true,
    ignore: ['fixtures/**', '**/*.test.*'],
    adapters: {
      'ai-shipcheck': true,
      gitleaks: true,
      ruff: true,
      'pip-audit': true,
      govulncheck: true,
      gosec: true,
      opengrep: true,
      semgrep: true,
      'osv-scanner': true,
      trivy: true,
      bearer: true,
      tsc: true,
      'npm-audit': true,
      'pnpm-audit': true,
      'mcp-scan': true,
      'agents-shipgate': true,
      'cargo-audit': true,
      promptfoo: true,
      garak: true,
      pytest: true,
    },
    surfaces: {},
    rules: {
      disable: [],
    },
  };
  fs.writeFileSync(target, JSON.stringify(starter, null, 2) + '\n', 'utf8');
  return { path: target, created: true };
}
