/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Evidence-Derived Developer Checklist Generator:
 * Emits .berrycheck/dev-checklist.md strictly from real detected languages,
 * missing applicable adapters, and active plan invariants (zero generic fluff).
 */

import fs from 'node:fs';
import path from 'node:path';
import { ADAPTER_CATALOG, deriveLicenseCategory } from './adapters/catalog.ts';
import { inspectAllAdapters } from './adapters/registry.ts';
import { loadConfig } from './config.ts';
import { buildCapabilityGraph } from './context.ts';
import { PLAN_CONTRACT_REL_PATH, evaluateInvariantCoverage } from './plan.ts';
import type { PlanContract } from './types.ts';

export const DEV_CHECKLIST_REL_PATH = '.berrycheck/dev-checklist.md';

export async function generateEvidenceChecklist(
  rootDir: string,
  options: { ossOnly?: boolean; write?: boolean } = {}
): Promise<{
  path: string;
  markdown: string;
  status: 'created' | 'updated' | 'unchanged';
}> {
  const { config, error } = loadConfig(rootDir);
  if (error) throw new Error(error);

  const graph = await buildCapabilityGraph(rootDir, 'full', config);
  const statuses = await inspectAllAdapters(graph, config, {
    offline: true,
    noDownload: true,
    allowNpx: false,
    ossOnly: options.ossOnly,
  });

  const catalogById = new Map(ADAPTER_CATALOG.map((e) => [e.id, e]));
  const activeSurfaces = Object.entries(graph.surfaces)
    .filter(([, sig]) => sig.active)
    .map(([name, sig]) => `${name} (${sig.evidence.slice(0, 2).join(', ')})`);

  const missingApplicable = statuses.filter((s) => s.applicable && !s.available);
  const readyApplicable = statuses.filter((s) => s.applicable && s.available);

  const contractPath = path.join(rootDir, PLAN_CONTRACT_REL_PATH);
  let contract: PlanContract | undefined;
  if (fs.existsSync(contractPath)) {
    try {
      contract = JSON.parse(fs.readFileSync(contractPath, 'utf8')) as PlanContract;
    } catch {
      contract = undefined;
    }
  }

  const lines: string[] = [];
  lines.push('# BerryCheck Evidence Checklist');
  lines.push('');
  lines.push(`- **Languages detected:** ${graph.languages.join(', ') || 'none'}`);
  if (graph.frameworks.length > 0) {
    lines.push(`- **Frameworks detected:** ${graph.frameworks.join(', ')}`);
  }
  if (graph.packageManagers.length > 0) {
    lines.push(`- **Package managers:** ${graph.packageManagers.join(', ')}`);
  }
  if (activeSurfaces.length > 0) {
    lines.push(`- **Active surfaces:** ${activeSurfaces.join('; ')}`);
  }
  if (readyApplicable.length > 0) {
    lines.push(`- **Ready adapters (${readyApplicable.length}):** ${readyApplicable.map((a) => a.id).join(', ')}`);
  }
  lines.push('');

  if (missingApplicable.length > 0) {
    lines.push('## Missing Applicable Tools');
    lines.push('');
    for (const s of missingApplicable) {
      const meta = catalogById.get(s.id);
      const lcat = s.licenseCategory ?? deriveLicenseCategory(s.licenseTier);
      const install = meta?.installCommand ?? `install ${s.binary}`;
      lines.push(`- [ ] **${s.name}** (\`${s.license}\`, \`${lcat}\`) — \`${install}\``);
    }
    lines.push('');
  }

  if (contract && Array.isArray(contract.invariants) && contract.invariants.length > 0) {
    const availSet = new Set(readyApplicable.map((a) => a.id));
    const missingSet = new Set(missingApplicable.map((a) => a.id));
    lines.push(`## Active Plan Contract (\`${contract.specFile}\`)`);
    lines.push('');
    for (const inv of contract.invariants) {
      const cov = evaluateInvariantCoverage(inv, graph.languages, availSet, missingSet);
      const badge = cov.verifiable ? cov.strength : 'unverified';
      lines.push(`- [ ] **${inv.id}** [\`${badge}\`] — ${inv.assertion} (${cov.basis})`);
    }
    lines.push('');
  }

  lines.push('## Verification Commands');
  lines.push('');
  lines.push('- Fast inner loop: `npx --no-install berry-check check-files <paths...> --format agent`');
  lines.push('- Pre-ship gate: `npx --no-install berry-check . --diff --oss-only --fail-on high`');
  if (contract && contract.specFile && !contract.specFile.startsWith('external:')) {
    lines.push(`- Roast & live repro: \`npx --no-install berry-check roast ${contract.specFile} --repro\``);
  }
  lines.push('');

  const markdown = lines.join('\n');
  const outPath = path.join(rootDir, DEV_CHECKLIST_REL_PATH);
  let status: 'created' | 'updated' | 'unchanged' = 'unchanged';

  if (options.write !== false) {
    if (fs.existsSync(outPath)) {
      const existing = fs.readFileSync(outPath, 'utf8');
      if (existing !== markdown) {
        fs.writeFileSync(outPath, markdown, 'utf8');
        status = 'updated';
      }
    } else {
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, markdown, 'utf8');
      status = 'created';
    }
  }

  return { path: outPath, markdown, status };
}
