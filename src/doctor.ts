/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { inspectAllAdapters } from './adapters/registry.ts';
import { execBinary, resolveBinary } from './adapters/runner.ts';
import { buildCapabilityGraph } from './context.ts';
import { loadConfig } from './config.ts';
import type { AdapterStatus, CapabilityGraph, CliOptions } from './types.ts';

export interface DoctorReport {
  tool: 'berry-check';
  command: 'doctor';
  targetDir: string;
  runtime: {
    node: string;
    platform: string;
    gitAvailable: boolean;
    pythonAvailable: boolean;
    geminiKeyConfigured: boolean;
  };
  capabilities: {
    languages: string[];
    frameworks: string[];
    activeSurfaces: string[];
  };
  adapters: AdapterStatus[];
  requiredMissing: string[];
  exitCode: 0 | 2;
}

export async function runDoctor(
  targetDir: string,
  options?: Partial<CliOptions>
): Promise<DoctorReport> {
  const { config, error } = loadConfig(targetDir);
  if (error) {
    throw new Error(error);
  }

  const graph: CapabilityGraph = await buildCapabilityGraph(targetDir, 'full', config);
  const adapters = await inspectAllAdapters(graph, config, options);

  const gitBin = resolveBinary('git', targetDir);
  const pyBin = resolveBinary('python3', targetDir) ?? resolveBinary('python', targetDir);

  let gitVersionOk = false;
  if (gitBin) {
    const r = await execBinary(gitBin, ['--version'], targetDir, 2000);
    gitVersionOk = r.exitCode === 0;
  }

  const requiredMissing = adapters
    .filter((a) => a.importance === 'required' && !a.available)
    .map((a) => a.id);

  const activeSurfaces = Object.entries(graph.surfaces)
    .filter(([, sig]) => sig.active)
    .map(([name]) => name);

  return {
    tool: 'berry-check',
    command: 'doctor',
    targetDir,
    runtime: {
      node: process.version,
      platform: process.platform,
      gitAvailable: gitVersionOk,
      pythonAvailable: Boolean(pyBin),
      geminiKeyConfigured: Boolean(process.env.GEMINI_API_KEY),
    },
    capabilities: {
      languages: graph.languages,
      frameworks: graph.frameworks,
      activeSurfaces,
    },
    adapters,
    requiredMissing,
    exitCode: requiredMissing.length > 0 ? 2 : 0,
  };
}

export function formatDoctorPretty(report: DoctorReport): string {
  const lines: string[] = [];
  lines.push(`BerryCheck Doctor (${report.targetDir})`);
  lines.push(`Runtime: Node ${report.runtime.node} · ${report.runtime.platform} · Git: ${report.runtime.gitAvailable ? 'ok' : 'missing'} · Python: ${report.runtime.pythonAvailable ? 'ok' : 'missing'} · GEMINI_API_KEY: ${report.runtime.geminiKeyConfigured ? 'set' : 'unset'}`);
  lines.push(`Detected Languages: ${report.capabilities.languages.join(', ') || 'none'}`);
  lines.push(`Active Surfaces: ${report.capabilities.activeSurfaces.join(', ') || 'none'}`);
  lines.push('');
  lines.push('Adapters:');
  for (const a of report.adapters) {
    const tier = a.resolutionTier ?? (a.available ? 'local' : 'missing');
    const state =
      tier === 'builtin'
        ? a.available ? 'BUILTIN' : 'OFFLINE'
        : tier === 'local'
          ? 'READY'
          : tier === 'cache'
            ? 'CACHED'
            : tier === 'fallback'
              ? 'FALLBACK'
              : 'MISSING';
    const scope = a.applicable ? a.importance.toUpperCase() : 'N/A';
    const ver = a.version ? ` (${a.version})` : '';
    const detail = a.resolvedPath ?? (a.skippedReason ? a.skippedReason : 'not found');
    lines.push(
      `  [${state.padEnd(8)}] ${a.id.padEnd(13)} ${scope.padEnd(11)} ${a.license.padEnd(28)} ${detail}${ver}`
    );
  }
  lines.push('');
  if (report.requiredMissing.length > 0) {
    lines.push(`Doctor failed: missing required adapters: ${report.requiredMissing.join(', ')}`);
  } else {
    lines.push('Doctor OK: core runtime ready. Missing optional/recommended adapters will surface in unverifiedChecks.');
  }
  return lines.join('\n');
}
