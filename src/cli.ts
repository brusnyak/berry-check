/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import {
  ADAPTER_CATALOG,
  BERRYCHECK_VERSION,
  explainRule,
  formatAdapterCatalogPretty,
  formatDoctorPretty,
  formatJsonReport,
  formatMarkdownReport,
  formatPrettyReport,
  formatRulesListPretty,
  formatSarifReport,
  initConfigFile,
  runDoctor,
  runScan,
} from './index.ts';
import { refreshPins } from './adapters/pin-refresh.ts';
import type { CliOptions, LicensePolicy, OutputFormat, Severity } from './types.ts';

dotenv.config({ quiet: true });

const HELP_TEXT = `
berry-check v${BERRYCHECK_VERSION} — Multi-language code governance, AI/MCP & business readiness ship gate

Usage:
  npx berry-check [path] [options]
  npx berry-check doctor [path] [--format json|pretty]
  npx berry-check explain <rule-id>
  npx berry-check rules [--format json|pretty]
  npx berry-check adapters [--oss-only] [--format json|pretty]
  npx berry-check init [path]

Options:
  --full                   Scan entire repository (default)
  --diff                   Scope analysis to changed git files
  --fail-on <severity>     Blocking threshold: critical | high | medium | low (default: high)
  --format <format>        Output format: pretty | json | markdown | sarif (default: pretty)
  --strict                 Treat CONDITIONAL GO (warnings or unverifiedChecks) as exit 1
  --exec                   Allow code-executing / network-probing adapters (pytest, promptfoo, garak)
  --allow-npx              Auto-run missing adapters via npx / uvx / pipx / go run (default: on)
  --no-allow-npx           Disable auto-run of missing adapters via fallback runners
  --oss-only               Exclude source-available adapters (Semgrep Rules v1.0, Bearer ELv2)
  --audit-pack [dir]       Emit bounded offline bundle in .berrycheck/ (or custom dir)
  --ai-review              Opt-in Gemini review of the audit pack (requires GEMINI_API_KEY)
  --offline                Never download missing binaries; fail closed on cache miss
  --no-download            Do not fetch prebuilt binaries; use local PATH / npx fallbacks only
  --quiet                  Suppress output; rely on exit code
  --adapter <id>           Run only the named adapter (repeatable, e.g. --adapter npm-audit --adapter gitleaks)
  --category <name>        Run only the named category (repeatable, e.g. --category "Security & Secrets")
  -v, --version            Print version
  -h, --help               Show this help

Exit Codes:
  0  GO or CONDITIONAL GO (unless --strict is passed)
  1  NO-GO (blocking findings >= --fail-on, or CONDITIONAL GO with --strict)
  2  Configuration, argument, or runtime error
`.trim();

export function parseArgs(argv: string[]): CliOptions {
  const args = [...argv];
  let command: CliOptions['command'] = 'scan';
  let targetDir = '.';
  let explainRuleId: string | undefined;
  let scope: 'diff' | 'full' = 'full';
  let failOn: Exclude<Severity, 'warning'> = 'high';
  let format: OutputFormat = 'pretty';
  let strict = false;
  let exec = false;
  let allowNpx = true;
  let ossOnly = false;
  let auditPack = false;
  let auditPackDir = '.berrycheck';
  let aiReview = false;
  let quiet = false;
  let offline = false;
  let noDownload = false;
  let refreshPins = false;
  let adapters: string[] = [];
  let categories: string[] = [];

  const baseOpts = () => ({
    command,
    targetDir,
    explainRuleId,
    scope,
    failOn,
    format,
    strict,
    exec,
    allowNpx,
    ossOnly,
    auditPack,
    auditPackDir,
    aiReview,
    quiet,
    offline,
    noDownload,
    refreshPins,
    adapters,
    categories,
  });

  if (args[0] === '--help' || args[0] === '-h') {
    command = 'help';
    return baseOpts();
  }
  if (args[0] === '--version' || args[0] === '-v') {
    command = 'version';
    return baseOpts();
  }

  let idx = 0;
  if (
    args[0] === 'doctor' ||
    args[0] === 'init' ||
    args[0] === 'scan' ||
    args[0] === 'explain' ||
    args[0] === 'rules' ||
    args[0] === 'adapters'
  ) {
    command = args[0];
    idx = 1;
  }

  if (command === 'explain') {
    if (!args[idx] || args[idx].startsWith('-')) {
      throw new Error('Missing <rule-id>. Usage: berry-check explain <rule-id>');
    }
    explainRuleId = args[idx];
    idx++;
  } else if (args[idx] && !args[idx].startsWith('-')) {
    targetDir = args[idx];
    idx++;
  }

  for (; idx < args.length; idx++) {
    const arg = args[idx];
    if (arg === '-h' || arg === '--help') {
      command = 'help';
      break;
    }
    if (arg === '-v' || arg === '--version') {
      command = 'version';
      break;
    }
    if (arg === '--diff') {
      scope = 'diff';
    } else if (arg === '--full') {
      scope = 'full';
    } else if (arg === '--strict') {
      strict = true;
    } else if (arg === '--exec') {
      exec = true;
    } else if (arg === '--allow-npx') {
      allowNpx = true;
    } else if (arg === '--no-allow-npx') {
      allowNpx = false;
    } else if (arg === '--oss-only') {
      ossOnly = true;
    } else if (arg === '--offline') {
      offline = true;
    } else if (arg === '--no-download') {
      noDownload = true;
    } else if (arg === '--refresh-pins') {
      refreshPins = true;
    } else if (arg === '--ai-review') {
      aiReview = true;
    } else if (arg === '--quiet') {
      quiet = true;
    } else if (arg === '--audit-pack') {
      auditPack = true;
      const next = args[idx + 1];
      if (next && !next.startsWith('-')) {
        auditPackDir = next;
        idx++;
      }
    } else if (arg === '--adapter') {
      const val = args[++idx];
      if (!val || val.startsWith('-')) {
        throw new Error('Missing value for --adapter. Usage: --adapter <id>');
      }
      adapters.push(val);
    } else if (arg === '--category') {
      const val = args[++idx];
      if (!val || val.startsWith('-')) {
        throw new Error('Missing value for --category. Usage: --category <name>');
      }
      categories.push(val);
    } else if (arg === '--fail-on') {
      const val = args[++idx];
      if (!val || !['critical', 'high', 'medium', 'low'].includes(val)) {
        throw new Error(`Invalid --fail-on value "${val ?? ''}". Expected critical|high|medium|low.`);
      }
      failOn = val as Exclude<Severity, 'warning'>;
    } else if (arg === '--format') {
      const val = args[++idx];
      if (!val || !['pretty', 'json', 'markdown', 'sarif'].includes(val)) {
        throw new Error(`Invalid --format value "${val ?? ''}". Expected pretty|json|markdown|sarif.`);
      }
      format = val as OutputFormat;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return baseOpts();
}

async function main(): Promise<void> {
  let options: CliOptions;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    console.error('Run `berry-check --help` for usage.');
    process.exit(2);
  }

  if (options.command === 'help') {
    console.log(HELP_TEXT);
    process.exit(0);
  }

  if (options.command === 'version') {
    console.log(BERRYCHECK_VERSION);
    process.exit(0);
  }

  if (options.command === 'explain') {
    console.log(explainRule(options.explainRuleId ?? ''));
    process.exit(0);
  }

  if (options.command === 'rules') {
    console.log(formatRulesListPretty());
    process.exit(0);
  }

  if (options.command === 'adapters') {
    const policy: LicensePolicy = options.ossOnly ? 'oss-only' : 'local-byo';
    if (options.format === 'json') {
      console.log(JSON.stringify({ licensePolicy: policy, adapters: ADAPTER_CATALOG }, null, 2));
    } else {
      console.log(formatAdapterCatalogPretty(policy));
    }
    process.exit(0);
  }

  if (options.refreshPins) {
    const { manifest } = await refreshPins({ fetchImpl: globalThis.fetch });
    console.log(manifest);
    process.exit(0);
  }

  const resolvedTarget = path.resolve(options.targetDir);
  if (!fs.existsSync(resolvedTarget) || !fs.statSync(resolvedTarget).isDirectory()) {
    console.error(`Error: Target path is not a directory: ${resolvedTarget}`);
    process.exit(2);
  }

  try {
    if (options.command === 'init') {
      const res = initConfigFile(resolvedTarget);
      if (!options.quiet) {
        console.log(
          res.created
            ? `Created ${res.path}`
            : `Config already exists at ${res.path}`
        );
      }
      process.exit(0);
    }

    if (options.command === 'doctor') {
      const doc = await runDoctor(resolvedTarget);
      if (!options.quiet) {
        console.log(
          options.format === 'json' ? JSON.stringify(doc, null, 2) : formatDoctorPretty(doc)
        );
      }
      process.exit(doc.exitCode);
    }

    const report = await runScan(options);
    if (!options.quiet) {
      if (options.format === 'json') {
        console.log(formatJsonReport(report));
      } else if (options.format === 'markdown') {
        console.log(formatMarkdownReport(report));
      } else if (options.format === 'sarif') {
        console.log(formatSarifReport(report));
      } else {
        console.log(formatPrettyReport(report));
      }
    }
    process.exit(report.exitCode);
  } catch (err) {
    console.error(`BerryCheck error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

const isCliEntry = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
})();

if (isCliEntry) {
  main();
}
