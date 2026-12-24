/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Phase 3 Scale & Monorepo Benchmark:
 * Verifies git ls-files discovery (>12,000 files without the old 5,000 cap),
 * monorepo workspace aggregation (>250 file sampling fix), and 1-hop --diff
 * blast-radius expansion on a real git repository.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { runNativeAnalyzers } from '../src/analyzers/index.ts';
import { DEFAULT_CONFIG } from '../src/config.ts';
import { buildCapabilityGraph } from '../src/context.ts';

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function runGit(cwd: string, args: string[]) {
  execFileSync('git', args, { cwd, stdio: 'ignore' });
}

describe('Phase 3 scale, workspace, and diff blast-radius benchmark', () => {
  it('scans a 12,000+ file git monorepo without truncation and detects deep billing issues', async () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-scale-'));
    tempDirs.push(repo);

    fs.writeFileSync(
      path.join(repo, 'package.json'),
      JSON.stringify({
        name: 'mega-monorepo',
        private: true,
        workspaces: ['packages/*'],
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(repo, 'package-lock.json'),
      '{"lockfileVersion":3,"packages":{}}',
      'utf8'
    );

    // Create 12,000 dummy TypeScript source files across 120 packages (sorted lexically BEFORE z99-billing)
    const pkgCount = 120;
    const filesPerPkg = 100;
    for (let p = 0; p < pkgCount; p++) {
      const pkgName = `pkg-${String(p).padStart(3, '0')}`;
      const srcDir = path.join(repo, 'packages', pkgName, 'src');
      fs.mkdirSync(srcDir, { recursive: true });
      for (let f = 0; f < filesPerPkg; f++) {
        fs.writeFileSync(
          path.join(srcDir, `mod_${String(f).padStart(3, '0')}.ts`),
          `export const v_${p}_${f} = ${f};\n`,
          'utf8'
        );
      }
    }

    // Place a workspace package with Stripe/Express at the very end alphabetically
    const billingDir = path.join(repo, 'packages', 'z99-billing');
    fs.mkdirSync(path.join(billingDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(billingDir, 'package.json'),
      JSON.stringify({
        name: '@mega/billing',
        dependencies: { express: '4.21.0', stripe: '16.0.0' },
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(billingDir, 'src', 'lib.ts'),
      'export function formatCents(n: number) { return Math.max(0, Math.round(n)); }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(billingDir, 'src', 'route.ts'),
      [
        'import { formatCents } from "./lib.js";',
        'export function computeDisplay(raw: number) { return formatCents(raw); }',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(billingDir, 'src', 'webhook.ts'),
      [
        'import express from "express";',
        'import Stripe from "stripe";',
        'const app = express();',
        'const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);',
        'app.post("/webhook", (req, res) => {',
        '  const payload = req.body;',
        '  const sig = req.headers["stripe-signature"] as string;',
        '  const event = stripe.webhooks.constructEvent(payload, sig, "whsec_live");',
        '  res.json({ ok: event.id });',
        '});',
        'app.post("/pay", async (req, res) => {',
        '  const { amount } = req.body;',
        '  await stripe.checkout.sessions.create({ mode: "payment", unit_amount: amount });',
        '  res.json({ ok: true });',
        '});',
      ].join('\n'),
      'utf8'
    );

    runGit(repo, ['init']);
    runGit(repo, ['config', 'user.email', 'bench@example.com']);
    runGit(repo, ['config', 'user.name', 'Bench User']);
    runGit(repo, ['add', '.']);
    runGit(repo, ['commit', '-m', 'init 12k monorepo']);

    const t0 = Date.now();
    const graph = await buildCapabilityGraph(repo, 'full', DEFAULT_CONFIG);
    const native = runNativeAnalyzers(graph, DEFAULT_CONFIG, 'full');
    const elapsedMs = Date.now() - t0;

    // 1. No 5,000 file cap
    expect(graph.allFiles.length).toBeGreaterThanOrEqual(12005);
    // 2. Workspace discovery + dependency aggregation
    expect(graph.workspaces).toContain('packages/z99-billing');
    expect(graph.surfaces.billing.active).toBe(true);
    // 3. Deep file beyond position 12,000 is analyzed
    const clientPrice = native.findings.find(
      (f) =>
        f.ruleId === 'berry:billing-client-trusted-price' &&
        f.path === 'packages/z99-billing/src/webhook.ts'
    );
    expect(clientPrice).toBeDefined();
    expect(elapsedMs).toBeLessThan(15000);

    // 4. Verify 1-hop --diff blast-radius expansion without touching the other 12,000 files
    fs.writeFileSync(
      path.join(billingDir, 'src', 'lib.ts'),
      'export function formatCents(n: number) { return Math.max(1, Math.round(n)); }\n',
      'utf8'
    );

    const diffGraph = await buildCapabilityGraph(repo, 'diff', DEFAULT_CONFIG);
    expect(diffGraph.targetFiles).toContain('packages/z99-billing/src/lib.ts');
    expect(diffGraph.targetFiles).toContain('packages/z99-billing/src/route.ts');
    expect(diffGraph.targetFiles.length).toBeLessThan(10);
    expect(
      diffGraph.reverseImports?.get('packages/z99-billing/src/lib.ts')
    ).toContain('packages/z99-billing/src/route.ts');
  }, 30000);
});
