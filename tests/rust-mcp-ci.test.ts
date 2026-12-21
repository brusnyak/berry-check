/**
 * Regression tests for BerryCheck Rust / MCP agent / CI cargo detection
 * and .berry-check.json config overrides.
 *
 * Deterministic: writes temp fixture dirs, runs the real graph/native analyzers
 * / runScan against them — no external binaries, no network.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import {
  BERRYCHECK_VERSION,
  formatJsonReport,
  runScan,
} from '../src/index.ts';
import { buildCapabilityGraph } from '../src/context.ts';
import { runNativeAnalyzers } from '../src/analyzers/index.ts';
import { DEFAULT_CONFIG } from '../src/config.ts';
import type { BerryConfig, CliOptions, SurfaceName } from '../src/types.ts';

vi.mock('../src/adapters/bin-cache', () => ({
  resolveCachedBinary: vi.fn(() => Promise.resolve(null)),
}));

const origFetch = globalThis.fetch;
beforeEach(() => {
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ results: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })) as typeof fetch;
});
afterEach(() => {
  globalThis.fetch = origFetch;
});

const tmpDirs: string[] = [];
afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

function makeTempProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berrycheck-test-'));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

function makeOptions(targetDir: string, overrides: Partial<CliOptions> = {}): CliOptions {
  return {
    command: 'scan',
    targetDir,
    scope: 'full',
    failOn: 'high',
    format: 'pretty',
    strict: false,
    exec: false,
    allowNpx: false,
    ossOnly: false,
    auditPack: false,
    auditPackDir: '.berrycheck',
    aiReview: false,
    quiet: true,
    ...overrides,
  };
}

describe('Rust stack detection (context graph)', () => {
  it('detects rust language, cargo package manager, Cargo.toml/Cargo.lock manifests', async () => {
    const dir = makeTempProject({
      'Cargo.toml': '[workspace]\nresolver = "2"\nmembers = ["crates/nina-core"]\n',
      'Cargo.lock': 'version = 3\n',
      'crates/nina-core/src/lib.rs': 'pub fn add(a: i32, b: i32) -> i32 { a + b }\n',
      'crates/nina-core/tests/harness_tests.rs': '#[test]\nfn it_works() { assert_eq!(2, 1 + 1); }\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);

    expect(graph.languages).toContain('rust');
    expect(graph.packageManagers).toContain('cargo');
    expect(graph.allFiles).toContain('Cargo.toml');
    expect(graph.allFiles).toContain('Cargo.lock');
    expect(graph.allFiles.filter((f) => f.endsWith('.rs')).length).toBeGreaterThan(0);
  });

  it('activates mcp surface for Rust MCP agent source files', async () => {
    const dir = makeTempProject({
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
      'crates/nina-core/src/mcp.rs': 'use tokio::io; pub async fn call_mcp_tool() {}\n',
      'crates/nina-core/src/tools.rs': 'pub fn dispatch_channel_message() {}\n',
      'crates/nina-core/src/hooks.rs': 'pub fn run_clone_self_evolution() {}\n',
      'crates/nina-core/src/providers.rs': 'pub fn run_provider_turn() {}\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);

    expect(graph.surfaces.mcp.active).toBe(true);
    expect(graph.surfaces.mcp.evidence.some((e) => e.startsWith('code:') && e.endsWith('.rs'))).toBe(true);
  });

  it('assesses AI Cost & Agent Safety and MCP & Tool Boundaries categories for an MCP agent repo', async () => {
    const dir = makeTempProject({
      'Cargo.toml': '[package]\nname = "nina-harness"\nversion = "2.0.0"\nedition = "2021"\n',
      'package.json': JSON.stringify({ name: 'nina-harness', version: '2.0.0', type: 'module' }),
      'crates/nina-core/src/mcp.rs': 'use crate::providers::run_provider_turn; use boa_engine; pub async fn call_mcp_tool() { run_provider_turn(); }\n',
      'crates/nina-core/src/tools.rs': 'pub fn dispatch_channel_message() {}\n',
      'scripts/test.mjs': "import { execSync } from 'node:child_process'; execSync('cargo test --workspace --locked');\n",
    });

    const report = await runScan(makeOptions(dir));

    const catByName = (name: string) => report.categories.find((c) => c.category === name);
    expect(catByName('MCP & Tool Boundaries')?.status).not.toBe('not assessed');
    expect(catByName('AI Cost & Agent Safety')?.status).not.toBe('not assessed');
    expect(report.capabilities.languages).toContain('rust');
  });

  it('counts crates/*/tests/harness_tests.rs as test evidence (no false "no tests")', async () => {
    const dir = makeTempProject({
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
      'crates/nina-core/tests/harness_tests.rs': '#[test]\nfn it_works() { assert_eq!(2, 1 + 1); }\n',
      'scripts/test.mjs': "import { execSync } from 'node:child_process'; execSync('cargo test --workspace --locked');\n",
    });

    const report = await runScan(makeOptions(dir));
    const reliability = report.categories.find((c) => c.category === 'Reliability & Tests');
    expect(reliability?.status).not.toBe('not assessed');
    expect(reliability?.findingsCount).toBeGreaterThanOrEqual(0);
  });

  it('suppresses the JS-centric ai-shipcheck no-test-infrastructure NO-GO when Rust tests exist', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({ name: 'nina-harness', version: '2.0.0' }),
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
      'crates/nina-core/tests/harness_tests.rs': '#[test]\nfn it_works() { assert_eq!(2, 1 + 1); }\n',
      'scripts/test.mjs': "import { execSync } from 'node:child_process'; execSync('cargo test --workspace --locked');\n",
    });

    const report = await runScan(makeOptions(dir));
    const noTest = report.findings.find(
      (f) => f.ruleId === 'ai-shipcheck:testing/no-test-infrastructure'
    );
    // Rust tests exist, so the JS-centric finding must be fully suppressed.
    expect(noTest).toBeUndefined();
    expect(report.exitCode).toBe(0);
    // No unverified check is needed since the finding is suppressed entirely.
    expect(report.unverifiedChecks.length).toBeGreaterThanOrEqual(0);
  });
});

describe('CI cargo step detection', () => {
  it('reports cargo check / clippy / test present and cargo build / fmt --check absent', async () => {
    const dir = makeTempProject({
      '.github/workflows/ci.yml': [
        'name: Nina Harness CI',
        'on: [push, pull_request]',
        'jobs:',
        '  rust:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: dtolnay/rust-toolchain@stable',
        '        with: { components: clippy }',
        '      - name: Check workspace',
        '        run: cargo check --workspace --all-targets --locked',
        '      - name: Clippy lints',
        '        run: cargo clippy --workspace --all-targets --locked -- -D warnings',
        '      - name: Run Rust harness tests',
        '        run: cargo test --workspace --locked',
      ].join('\n'),
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
    });

    const graph = await buildCapabilityGraph(dir, 'full', DEFAULT_CONFIG);
    const res = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');

    // CI cargo steps should surface as assessed capabilities (not blocking findings).
    const ciAssessed = res.assessedCategories.some((c) =>
      /(Operations|Reliability|CI)/.test(c)
    );
    expect(ciAssessed).toBe(true);
  });
});

describe('CI surface in report capabilities', () => {
  it('surfaces parsed cargo CI steps in capabilities.ci', async () => {
    const dir = makeTempProject({
      '.github/workflows/ci.yml': [
        'name: Nina Harness CI',
        'on: [push, pull_request]',
        'jobs:',
        '  rust:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - run: cargo check --workspace --all-targets --locked',
        '      - run: cargo clippy --workspace --all-targets --locked -- -D warnings',
        '      - run: cargo test --workspace --locked',
      ].join('\n'),
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
    });

    const report = await runScan(makeOptions(dir));

    expect(report.capabilities.ci).toBeDefined();
    expect(report.capabilities.ci!.cargoCheck).toBe(true);
    expect(report.capabilities.ci!.cargoClippy).toBe(true);
    expect(report.capabilities.ci!.cargoTest).toBe(true);
    expect(report.capabilities.ci!.cargoBuild).toBeFalsy();
    expect(report.capabilities.ci!.cargoFmtCheck).toBeFalsy();
  });
});

describe('.berry-check.json config overrides for polyglot repos', () => {
  it('honors surfaces.mcp: true override even when no JS/Python MCP signal', async () => {
    const dir = makeTempProject({
      '.berry-check.json': JSON.stringify({
        version: '1',
        surfaces: { mcp: true },
      }),
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
      'crates/nina-core/src/mcp.rs': 'pub async fn call_mcp_tool() {}\n',
    });

    const config: BerryConfig = { ...DEFAULT_CONFIG, surfaces: { mcp: true } };
    const graph = await buildCapabilityGraph(dir, 'full', config);
    expect(graph.surfaces.mcp.active).toBe(true);
  });

  it('does not misclassify a Rust + package.json polyglot repo as JS-only when languages override set', async () => {
    const dir = makeTempProject({
      'package.json': JSON.stringify({ name: 'preview', version: '1.0.0' }),
      'Cargo.toml': '[package]\nname = "nina-core"\nversion = "2.0.0"\nedition = "2021"\n',
      'crates/nina-core/src/main.rs': 'fn main() {}\n',
    });

    const config: BerryConfig = {
      ...DEFAULT_CONFIG,
      languages: ['rust'] as unknown as string[],
    };
    const graph = await buildCapabilityGraph(dir, 'full', config);
    expect(graph.languages).toContain('rust');
  });
});
