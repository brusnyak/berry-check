/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Standard adapter runner — encapsulates the boilerplate every adapter's
 * `run()` repeats: resolve binary → execute → parse output → build status.
 *
 * Adapters pass only their args-builder and parse function. The helper
 * handles missing-binary results, parse errors, timeouts, and unverified
 * checks uniformly, so no adapter is a hand-written snowflake.
 */

import {
  execBinary,
} from './runner.ts';
import {
  buildFailureSkippedReason,
  buildMissingReason,
  makeMissingAdapterResult,
  resolveAdapterExec,
  getTimeout,
} from './registry.ts';
import type {
  AdapterDescriptor,
  AdapterRunResult,
  BerryConfig,
  CapabilityGraph,
  CliOptions,
  Finding,
  UnverifiedCheck,
} from '../types.ts';

export interface StandardAdapterOptions {
  adapter: AdapterDescriptor;
  graph: CapabilityGraph;
  config: BerryConfig;
  options: CliOptions;
  /** Build the CLI args from the resolved binary command. */
  args: (resolvedCommand: string) => string[];
  /** Parse tool stdout into findings. Throws are caught internally. */
  parse: (stdout: string, rootDir: string) => Finding[];
  /** Categories this adapter assessed when it runs successfully. */
  assessedCategories?: string[];
  /** Override the default category for findings (defaults to adapter.category). */
  findingCategory?: string;
}

export async function runStandardAdapter(
  opts: StandardAdapterOptions
): Promise<AdapterRunResult> {
  const {
    adapter,
    graph,
    config,
    options,
    args,
    parse,
    assessedCategories = [],
    findingCategory = adapter.category,
  } = opts;

  const { resolved, allowFallback } = await resolveAdapterExec(adapter, graph, config, options);

  if (!resolved) {
    return makeMissingAdapterResult(
      adapter,
      adapter.isRequired?.(graph) ? 'required' : 'optional',
      buildMissingReason(adapter, allowFallback, `${adapter.name} binary not found.`)
    );
  }

  const commandArgs = [...(resolved.prefixArgs ?? []), ...args(resolved.command)];
  const res = await execBinary(resolved.command, commandArgs, graph.rootDir, getTimeout(adapter, config));

  let findings: Finding[] = [];
  let parsedOk = false;

  try {
    if (res.stdout.trim()) {
      findings = parse(res.stdout, graph.rootDir);
      parsedOk = true;
    }
  } catch {
    // parse error -> findings stays [], parsedOk stays false
  }

  const ranOk = !res.timedOut && !res.spawnError && parsedOk;

  const unverifiedChecks: UnverifiedCheck[] = [];
  if (!ranOk) {
    unverifiedChecks.push({
      id: `UNV-ADAPTER-FAILED-${adapter.id.toUpperCase()}`,
      check: `${adapter.name} (${adapter.category})`,
      category: adapter.category,
      reason: `${adapter.name} did not complete successfully.`,
      howToVerify: adapter.installHint,
      source: `adapter:${adapter.id}`,
    });
  }

  return {
    adapterId: adapter.id,
    findings,
    unverifiedChecks,
    status: {
      id: adapter.id,
      name: adapter.name,
      binary: adapter.binary,
      license: adapter.license,
      licenseTier: adapter.licenseTier,
      category: adapter.category,
      emitsCategories: adapter.emitsCategories,
      assessedCategories: ranOk ? assessedCategories : [],
      available: ranOk ? true : !resolved.viaFallback,
      resolvedPath: resolved.command,
      executionClass: adapter.executionClass,
      importance: adapter.isRequired?.(graph) ? 'required' : 'recommended',
      applicable: true,
      ran: ranOk,
      skippedReason: ranOk
        ? undefined
        : buildFailureSkippedReason(adapter, resolved, res, `${adapter.name} did not produce valid output`),
      durationMs: res.durationMs,
      findingsCount: findings.length,
    },
  };
}
