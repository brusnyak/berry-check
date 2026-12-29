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
  formatAgentReport,
  formatDoctorPretty,
  formatJsonReport,
  formatMarkdownReport,
  formatPlanContractPretty,
  formatPrettyReport,
  formatRoastReportPretty,
  formatRulesListPretty,
  formatSarifReport,
  generateEvidenceChecklist,
  initConfigFile,
  initWorkflows,
  runCheckFiles,
  runDoctor,
  runPlanGate,
  runRoastAudit,
  runScan,
  startMcpStdioServer,
} from './index.ts';
import { refreshPins } from './adapters/pin-refresh.ts';
import { runProbe } from './probe.ts';
import { generateFixPlan, formatFixPlanText } from './fixplan.ts';
import { generateOverview, formatOverviewText, formatOverviewJson, formatOverviewAgent } from './overview';
import type { CliOptions, LicensePolicy, OutputFormat, Severity } from './types.ts';

dotenv.config({ quiet: true });

/**
 * parseArgs returns a CliOptions, but the returned object additionally carries
 * two non-typed flags used to route the default command:
 *   __commandGiven  - the user typed an explicit subcommand keyword
 *   __failOnSet     - --fail-on was passed explicitly (default is 'high')
 */
interface ParsedCliOptions extends CliOptions {
  __commandGiven: boolean;
  __failOnSet: boolean;
}

export const HELP_TEXT = `
berry-check v${BERRYCHECK_VERSION} — Multi-language code governance, AI/MCP & business readiness ship gate

Usage:
  npx berry-check [path] [options]
  npx berry-check check-files <paths...> [--format agent|json|pretty]
  npx berry-check doctor [path] [--format json|pretty]
  npx berry-check plan <spec.md> [path] [--format json|pretty]
  npx berry-check roast <spec.md> [path] [--repro] [--oss-only] [--format json|pretty|agent]
  npx berry-check mcp [path]
  npx berry-check probe <url> [--checkly] [--format json|pretty]
  npx berry-check overview <path> [--format json|pretty|agent]
  npx berry-check explain <rule-id>
  npx berry-check rules [--format json|pretty]
  npx berry-check adapters [--oss-only] [--format json|pretty]
  npx berry-check init [path] [--agent claude|cursor|codex|all] [--hooks] [--ci] [--mcp] [--checklist]

Options:
  --full                   Scan entire repository (default)
  --fast                   Fast native-only overview summary instead of full scan (alias: overview <path>)
  --overview               Alias for --fast
  --compact                Single-line pretty output (overview); scan pretty stays structured
  --diff                   Scope analysis to changed git files
  --fail-on <severity>     Blocking threshold: critical | high | medium | low (default: high)
  --format <format>        Output format: pretty | json | markdown | sarif | agent (default: pretty)
  --strict                 Treat CONDITIONAL GO (warnings or unverifiedChecks) as exit 1
  --exec                   Allow code-executing / network-probing adapters (pytest, promptfoo, garak)
  --allow-npx              Auto-run missing adapters via npx / uvx / pipx / go run (default: on)
  --no-allow-npx           Disable auto-run of missing adapters via fallback runners
                           (enterprise no-npx: also BERRYCHECK_NO_NPX=1, BERRYCHECK_ALLOW_NPX=0,
                            or "allowNpx": false in .berrycheck.json; --offline implies this)
  --oss-only               Exclude source-available adapters (Semgrep Rules v1.0, Bearer ELv2)
  --checkly                With probe: push generated Checkly check config to Checkly (requires CHECKLY_API_KEY)
  --fix-plan               Emit a remediation fix plan grouped by root cause with PR body template
  --sbom <format>          Emit an SBOM via Syft: cyclonedx-json or spdx-json
  --opengrep-config <ref>  Explicit Opengrep ruleset path or registry pack
  --audit-pack [dir]       Emit bounded offline bundle in .berrycheck/ (or custom dir)
  --ai-review              Opt-in Gemini review of the audit pack (requires GEMINI_API_KEY)
  --offline                Never download missing binaries; fail closed on cache miss
  --no-download            Do not fetch prebuilt binaries; use local PATH / npx fallbacks only
  --include-dev            Include devDependencies when auditing JS lockfiles
  --baseline [path]        Compare against .berrycheck-baseline.json (or custom path)
  --write-baseline [path]  Write current findings to .berrycheck-baseline.json (or custom path)
  --repro                  With roast: run live ephemeral fixture reproduction checks
  --agent <target>         With init: claude | cursor | codex | all
  --hooks                  With init: install git pre-commit hook
  --ci                     With init: generate SHA-pinned .github/workflows/berrycheck.yml
  --mcp                    With init: register berry-check MCP server (.mcp.json)
  --checklist              With init: generate evidence-derived .berrycheck/dev-checklist.md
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
  let commandGiven = false;
  let targetDir = '.';
  let failOnExplicit = false;
  let explainRuleId: string | undefined;
  let planSpecPath: string | undefined;
  let opengrepConfig: string | undefined;
  let scope: 'diff' | 'full' = 'full';
  let failOn: Exclude<Severity, 'warning'> = 'high';
  let format: OutputFormat = 'pretty';
  let strict = false;
  let exec = false;
  let allowNpx = !(process.env.BERRYCHECK_NO_NPX === '1' || process.env.BERRYCHECK_ALLOW_NPX === '0');
  let allowNpxExplicit = false;
  let ossOnly = false;
  let auditPack = false;
  let auditPackDir = '.berrycheck';
  let aiReview = false;
  let quiet = false;
  let offline = false;
  let noDownload = false;
  let refreshPins = false;
  let includeDev = false;
  let baselinePath: string | undefined;
  let writeBaselinePath: string | undefined;
  let roastRepro = false;
  let initAgent: CliOptions['initAgent'];
  let initHooks = false;
  let initCi = false;
  let initMcp = false;
  let initChecklist = false;
  let probeUrl: string | undefined;
  let checkly = false;
  let fixPlan = false;
  let sbom: string | undefined;
  let overview: string | undefined;
  let fast = false;
  let compact = false;
  const checkFiles: string[] = [];
  let adapters: string[] = [];
  let categories: string[] = [];

  const baseOpts = () => ({
    command,
    targetDir,
    checkFiles,
    explainRuleId,
    planSpecPath,
    opengrepConfig,
    scope,
    failOn,
    format,
    strict,
    exec,
    allowNpx,
    allowNpxExplicit,
    ossOnly,
    auditPack,
    auditPackDir,
    aiReview,
    quiet,
    offline,
    noDownload,
    refreshPins,
    includeDev,
    baselinePath,
    writeBaselinePath,
    roastRepro,
    initAgent,
    initHooks,
    initCi,
    initMcp,
    initChecklist,
    probeUrl,
    checkly,
    fixPlan,
    sbom,
    overview,
    compact,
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
    args[0] === 'check-files' ||
    args[0] === 'explain' ||
    args[0] === 'rules' ||
    args[0] === 'adapters' ||
    args[0] === 'plan' ||
    args[0] === 'roast' ||
    args[0] === 'mcp' ||
    args[0] === 'probe' ||
    args[0] === 'overview'
  ) {
    command = args[0];
    commandGiven = true;
    idx = 1;
  }

  if (command === 'explain') {
    if (!args[idx] || args[idx].startsWith('-')) {
      throw new Error('Missing <rule-id>. Usage: berry-check explain <rule-id>');
    }
    explainRuleId = args[idx];
    idx++;
  } else if (command === 'plan' || command === 'roast') {
    if (!args[idx] || args[idx].startsWith('-')) {
      throw new Error(`Missing <spec.md>. Usage: berry-check ${command} <spec.md> [targetDir]`);
    }
    planSpecPath = args[idx];
    idx++;
    if (args[idx] && !args[idx].startsWith('-')) {
      targetDir = args[idx];
      idx++;
    }
  } else if (command === 'probe') {
    if (!args[idx] || args[idx].startsWith('-')) {
      throw new Error('Missing <url>. Usage: berry-check probe <url> [--checkly]');
    }
    probeUrl = args[idx];
    idx++;
  } else if (command === 'overview') {
    if (args[idx] && !args[idx].startsWith('-')) {
      targetDir = args[idx];
      idx++;
    }
  } else if (command === 'check-files') {
    while (args[idx] && !args[idx].startsWith('-')) {
      checkFiles.push(args[idx]);
      idx++;
    }
    if (checkFiles.length === 0) {
      throw new Error('Missing file paths. Usage: berry-check check-files <paths...>');
    }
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
    if (arg === '--fast' || arg === '--overview') {
      fast = true;
    } else if (arg === '--compact') {
      compact = true;
    } else if (arg === '--diff') {
      scope = 'diff';
    } else if (arg === '--full') {
      scope = 'full';
    } else if (arg === '--strict') {
      strict = true;
    } else if (arg === '--exec') {
      exec = true;
    } else if (arg === '--allow-npx') {
      allowNpx = true;
      allowNpxExplicit = true;
    } else if (arg === '--no-allow-npx') {
      allowNpx = false;
      allowNpxExplicit = true;
    } else if (arg === '--oss-only') {
      ossOnly = true;
    } else if (arg === '--opengrep-config') {
      const val = args[++idx];
      if (!val || val.startsWith('-')) {
        throw new Error('Missing value for --opengrep-config. Usage: --opengrep-config <path|pack>');
      }
      opengrepConfig = val;
    } else if (arg === '--offline') {
      offline = true;
    } else if (arg === '--no-download') {
      noDownload = true;
    } else if (arg === '--refresh-pins') {
      refreshPins = true;
    } else if (arg === '--include-dev') {
      includeDev = true;
    } else if (arg === '--baseline') {
      const next = args[idx + 1];
      if (next && !next.startsWith('-')) {
        baselinePath = next;
        idx++;
      } else {
        baselinePath = '.berrycheck-baseline.json';
      }
    } else if (arg === '--write-baseline') {
      const next = args[idx + 1];
      if (next && !next.startsWith('-')) {
        writeBaselinePath = next;
        idx++;
      } else {
        writeBaselinePath = '.berrycheck-baseline.json';
      }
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
    } else if (arg === '--agent') {
      const val = args[++idx];
      if (!val || !['claude', 'cursor', 'codex', 'all'].includes(val)) {
        throw new Error(`Invalid --agent value "${val ?? ''}". Expected claude|cursor|codex|all.`);
      }
      initAgent = val as CliOptions['initAgent'];
    } else if (arg === '--repro') {
      roastRepro = true;
    } else if (arg === '--checkly') {
      checkly = true;
    } else if (arg === '--fix-plan') {
      fixPlan = true;
    } else if (arg === '--sbom') {
      const val = args[++idx];
      if (!val || !['cyclonedx-json', 'spdx-json'].includes(val)) {
        throw new Error(`Invalid --sbom value "${val ?? ''}". Expected cyclonedx-json|spdx-json.`);
      }
      sbom = val;
    } else if (arg === '--hooks') {
      initHooks = true;
    } else if (arg === '--ci') {
      initCi = true;
    } else if (arg === '--mcp') {
      initMcp = true;
    } else if (arg === '--checklist') {
      initChecklist = true;
    } else if (arg === '--fail-on') {
      const val = args[++idx];
      if (!val || !['critical', 'high', 'medium', 'low'].includes(val)) {
        throw new Error(`Invalid --fail-on value "${val ?? ''}". Expected critical|high|medium|low.`);
      }
      failOn = val as Exclude<Severity, 'warning'>;
      failOnExplicit = true;
    } else if (arg === '--format') {
      const val = args[++idx];
      if (!val || !['pretty', 'json', 'markdown', 'sarif', 'agent'].includes(val)) {
        throw new Error(`Invalid --format value "${val ?? ''}". Expected pretty|json|markdown|sarif|agent.`);
      }
      format = val as OutputFormat;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (fast && !commandGiven) command = 'overview';
  const opts = baseOpts() as ParsedCliOptions;
  opts.__commandGiven = commandGiven;
  opts.__failOnSet = failOnExplicit;
  return opts;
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
      if (options.initAgent || options.initHooks || options.initCi || options.initMcp) {
        const res = initWorkflows(resolvedTarget, {
          agent: options.initAgent,
          hooks: options.initHooks,
          ci: options.initCi,
          mcp: options.initMcp,
        });
        if (!options.quiet) {
          for (const f of res.files) {
            console.log(`${f.status}: ${f.path}`);
          }
        }
      } else if (!options.initChecklist) {
        const res = initConfigFile(resolvedTarget);
        if (!options.quiet) {
          console.log(
            res.created
              ? `Created ${res.path}`
              : `Config already exists at ${res.path}`
          );
        }
      }
      if (options.initChecklist) {
        const chk = await generateEvidenceChecklist(resolvedTarget, { ossOnly: options.ossOnly });
        if (!options.quiet) {
          console.log(`${chk.status}: ${chk.path}`);
        }
      }
      process.exit(0);
    }

    if (options.command === 'mcp') {
      startMcpStdioServer(resolvedTarget);
      return;
    }

    if (options.command === 'plan') {
      const res = await runPlanGate(resolvedTarget, { specPath: options.planSpecPath });
      if (!options.quiet) {
        console.log(
          options.format === 'json'
            ? JSON.stringify({ ...res.contract, contractPath: res.contractPath }, null, 2)
            : formatPlanContractPretty(res.contract, res.contractPath)
        );
      }
      process.exit(0);
    }

    if (options.command === 'roast') {
      const report = await runRoastAudit(
        resolvedTarget,
        { specPath: options.planSpecPath },
        { repro: options.roastRepro, ossOnly: options.ossOnly, version: BERRYCHECK_VERSION }
      );
      if (!options.quiet) {
        console.log(
          options.format === 'json' || options.format === 'agent'
            ? JSON.stringify(report, null, 2)
            : formatRoastReportPretty(report)
        );
      }
      process.exit(report.exitCode);
    }

    if (options.command === 'doctor') {
      const doc = await runDoctor(resolvedTarget, options);
      if (!options.quiet) {
        console.log(
          options.format === 'json' ? JSON.stringify(doc, null, 2) : formatDoctorPretty(doc)
        );
      }
      process.exit(doc.exitCode);
    }

    if (options.command === 'probe') {
      const report = runProbe(options);
      process.exit(report.exitCode);
    }

    // Default command is the full scan/gate (findings + score + verdict +
    // exit code). Explicit `overview` or `--fast`/`--overview` is the fast
    // native-only summary. Gate flags/formats no longer gate routing: bare
    // `berry-check <dir>` is always scan.
    const wantOverview = options.command === 'overview';

    if (wantOverview) {
      const report = await generateOverview(options);
      if (!options.quiet) {
        if (options.format === 'json') {
          console.log(formatOverviewJson(report));
        } else if (options.format === 'agent') {
          console.log(formatOverviewAgent(report));
        } else {
          console.log(formatOverviewText(report, { compact: options.compact === true }));
        }
      }
      process.exit(0);
    }

    const report =
      options.command === 'check-files'
        ? await runCheckFiles(resolvedTarget, options.checkFiles ?? [], options)
        : await runScan(options);
    if (!options.quiet) {
      if (options.sbom !== undefined) {
        console.log(report.sbom?.output ?? '');
      } else if (options.format === 'agent') {
        console.log(formatAgentReport(report));
      } else if (options.format === 'json') {
        console.log(formatJsonReport(report));
      } else if (options.format === 'markdown') {
        console.log(formatMarkdownReport(report));
      } else if (options.format === 'sarif') {
        console.log(formatSarifReport(report));
      } else {
        console.log(options.compact ? `${report.verdict} ${report.summary.overallScore ?? 'n/a'}/100 · ${report.summary.totalFindings} findings · ${new Date().toISOString()} · berry-check ${report.version}` : formatPrettyReport(report));
      }
    }

    if (options.fixPlan && !options.quiet && options.format !== 'json') {
      const plan = generateFixPlan(report);
      console.log(formatFixPlanText(plan));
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
