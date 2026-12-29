#!/usr/bin/env node
/**
 * compare-tool.mjs — measure every standalone adapter's real output against
 * berry-check's attributed findings on a target directory.
 *
 * For each installed adapter it runs the standalone command on the target dir,
 * runs berry-check (`dist/cli.js --format json`) on the same dir, normalizes
 * both outputs into `{ruleId, path, line}` findings, then computes precision
 * (berry attributions traceable to real tool output) and recall (real tool
 * findings represented in berry). Exits nonzero when any measured tool falls
 * below the precision/recall thresholds. Tools not installed are skipped,
 * never failures.
 *
 * Usage:
 *   node scripts/compare-tool.mjs <targetDir> [--adapter <id>] [--format pretty|json] [--quiet] [--exec] [--allow-npx]
 *
 * Env:
 *   BERRY_PRECISION_THRESHOLD  default 1.0
 *   BERRY_RECALL_THRESHOLD     default 0.8
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const REPO_ROOT = process.cwd();
const BERRY_CLI = path.resolve(REPO_ROOT, 'dist', 'cli.js');
const PRECISION_THRESHOLD = Number(process.env.BERRY_PRECISION_THRESHOLD ?? 1.0);
const RECALL_THRESHOLD = Number(process.env.BERRY_RECALL_THRESHOLD ?? 0.8);

const VERSION = '0.1.5';

function lineBucket(line) {
  return Math.floor(Math.max(1, line) / 3);
}

function normPath(rootDir, p) {
  return path
    .relative(rootDir, path.resolve(rootDir, p))
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
}

function matchesReal(berry, reals) {
  const bRule = berry.ruleId ? berry.ruleId.split(':').slice(1).join(':') : '';
  const bBucket = lineBucket(berry.line);
  return reals.some((r) => {
    if (r.ruleId && bRule && r.ruleId === bRule) return true;
    return r.path === berry.path && lineBucket(r.line) === bBucket;
  });
}

function precisionOf(berrys, reals, toolId) {
  const attributed = berrys.filter((b) => (b.detectedBy ?? []).includes(toolId));
  const phantoms = attributed.filter((b) => !matchesReal(b, reals));
  return {
    p: attributed.length ? (attributed.length - phantoms.length) / attributed.length : 1,
    n: attributed.length,
    phantoms,
  };
}

function recallOf(berrys, reals, toolId) {
  const missed = reals.filter(
    (r) => !berrys.some((b) => (b.detectedBy ?? []).includes(toolId) && matchesReal(b, [r]))
  );
  return {
    r: reals.length ? (reals.length - missed.length) / reals.length : 1,
    n: reals.length,
    missed,
  };
}

const HELP = `Usage: compare-tool.mjs <targetDir> [options]

Compare every standalone adapter's real output against berry-check's attributed
findings on a target directory, printing per-tool precision/recall metrics.

Options:
  <targetDir>   Directory to scan (required).
  --adapter <id>  Run only this adapter (repeatable). Default: all applicable.
  --format <pretty|json>  Output format of this report (default: pretty).
  --quiet         Suppress per-tool detail; rely on exit code + summary line.
  --exec          Allow code-exec / network-probe adapters (pytest, promptfoo, garak).
  --allow-npx     Resolve missing binaries via npx (mirrors berry-check --allow-npx).
  -h, --help      Print this help.
  -v, --version   Print version.

Env:
  BERRY_PRECISION_THRESHOLD  default 1.0  (any phantom attribution = failure)
  BERRY_RECALL_THRESHOLD     default 0.8

Exit codes:
  0  all measured tools at/above thresholds
  1  any measured tool below a precision or recall threshold
  2  argument/config/runtime error
`;

/** Resolve a binary: repo node_modules/.bin first, then PATH, then npx fetch. */
function resolveBin(bin, allowNpx) {
  const local = path.resolve(REPO_ROOT, 'node_modules', '.bin', bin);
  let localOk = false;
  try {
    localOk = fs.existsSync(local) && fs.statSync(local).isFile();
  } catch {
    // ignore
  }
  if (localOk) return local;
  const envPath = process.env.PATH ?? '';
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir) continue;
    const c = path.join(dir, bin);
    try {
      if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
    } catch {
      // ignore
    }
  }
  if (allowNpx) {
    const npx = path.resolve(REPO_ROOT, 'node_modules', '.bin', 'npx');
    try {
      if (fs.existsSync(npx) && fs.statSync(npx).isFile()) return npx;
    } catch {
      // ignore
    }
    const envPath2 = process.env.PATH ?? '';
    for (const dir of envPath2.split(path.delimiter)) {
      if (!dir) continue;
      const c = path.join(dir, 'npx');
      try {
        if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
      } catch {
        // ignore
      }
    }
  }
  return null;
}

async function runCmd(bin, args, cwd) {
  const started = Date.now();
  try {
    const res = await execFileAsync(bin, args, {
      cwd,
      timeout: 180000,
      maxBuffer: 64 * 1024 * 1024,
    });
    return { ok: true, code: 0, stdout: res.stdout, stderr: res.stderr, ms: Date.now() - started };
  } catch (err) {
    return {
      ok: false,
      code: err.code ?? 1,
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
      spawnError: err.errno === 'ENOENT' || err.code === 'ENOENT',
      ms: Date.now() - started,
    };
  }
}

// ---------------------------------------------------------------------------
// Tool command table (standalone commands from ADAPTER_REGISTRY / catalog.ts)
// ---------------------------------------------------------------------------

const TOOL_SPECS = [
  {
    id: 'ai-shipcheck',
    bin: 'ai-shipcheck',
    langs: ['typescript', 'javascript'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['.', '--format', 'json'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const f of parsed.findings ?? []) {
        const ev = f.evidence?.[0] ?? {};
        reals.push({ ruleId: f.ruleId, path: ev.file ?? f.file ?? f.path ?? '.', line: ev.line ?? f.line ?? 1 });
      }
      return reals;
    },
  },
  {
    id: 'gitleaks',
    bin: 'gitleaks',
    langs: ['*'],
    class: 'static-read',
    output: 'json-tmpfile',
    args: (rootDir) => {
      const tmpPath = path.join(os.tmpdir(), `berrycheck-gl-${Date.now()}.json`);
      const args = ['dir', rootDir, '--no-banner', '--report-format', 'json', '--report-path', tmpPath, '--exit-code', '1'];
      args._glTmp = tmpPath;
      return args;
    },
    parse: (stdout, rootDir, execRes) => {
      const reals = [];
      const tmpPath = execRes?._glTmp;
      try {
        if (tmpPath && fs.existsSync(tmpPath)) {
          const raw = fs.readFileSync(tmpPath, 'utf8').trim();
          if (raw) {
            for (const f of JSON.parse(raw)) {
              reals.push({ ruleId: f.RuleID, path: f.File ?? '.', line: f.StartLine ?? 1 });
            }
          }
        }
      } catch {
        // parse error -> reals stays []
      } finally {
        try {
          if (tmpPath && fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
        } catch {
          // ignore
        }
      }
      return reals;
    },
  },
  {
    id: 'ruff',
    bin: 'ruff',
    langs: ['python'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['check', '--output-format', 'json', '--select', 'S,B,ASYNC', '.'],
    parse: (stdout) => {
      const reals = [];
      for (const f of JSON.parse(stdout || '[]')) {
        reals.push({ ruleId: f.code, path: f.filename ?? '.', line: f.location?.row ?? 1 });
      }
      return reals;
    },
  },
  {
    id: 'pip-audit',
    bin: 'pip-audit',
    langs: ['python'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => {
      const reqFile = ['requirements.txt', 'requirements-dev.txt', 'pyproject.toml'].find((f) =>
        fs.existsSync(path.join(rootDir, f))
      );
      const args = ['-f', 'json'];
      if (reqFile) args.push('-r', reqFile);
      return args;
    },
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '[]');
      const deps = Array.isArray(parsed) ? parsed : parsed.dependencies ?? [];
      for (const dep of deps) {
        for (const v of dep.vulns ?? []) {
          reals.push({ ruleId: v.id, path: 'requirements.txt', line: 1 });
        }
      }
      return reals;
    },
  },
  {
    id: 'govulncheck',
    bin: 'govulncheck',
    langs: ['go'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['-format', 'json', './...'],
    parse: (stdout) => {
      const reals = [];
      for (const chunk of (stdout || '').split(/\n(?=\{)/)) {
        const trimmed = chunk.trim();
        if (!trimmed) continue;
        try {
          const obj = JSON.parse(trimmed);
          if (obj.finding?.osv) {
            const frame = obj.finding.trace?.find((t) => t.position?.filename) ?? obj.finding.trace?.[0];
            reals.push({
              ruleId: obj.finding.osv,
              path: frame?.position?.filename ?? 'go.mod',
              line: frame?.position?.line ?? 1,
            });
          }
        } catch {
          // ignore non-JSON lines
        }
      }
      return reals;
    },
  },
  {
    id: 'gosec',
    bin: 'gosec',
    langs: ['go'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['-fmt', 'json', '-quiet', './...'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const issue of parsed.Issues ?? []) {
        reals.push({ ruleId: issue.rule_id, path: issue.file ?? '.', line: Number(issue.line) || 1 });
      }
      return reals;
    },
  },
  {
    id: 'trivy',
    bin: 'trivy',
    langs: ['*'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['fs', '--format', 'json', '--quiet', '--scanners', 'vuln,misconfig', '.'],
    parse: (stdout, rootDir) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const result of parsed.Results ?? []) {
        const target = result.Target ?? '.';
        for (const v of result.Vulnerabilities ?? []) {
          reals.push({ ruleId: v.VulnerabilityID, path: target, line: 1 });
        }
        for (const m of result.Misconfigurations ?? []) {
          if (m.Status === 'PASS') continue;
          reals.push({ ruleId: m.AVDID ?? m.ID, path: target, line: m.CauseMetadata?.StartLine ?? 1 });
        }
      }
      return reals;
    },
  },
  {
    id: 'osv-scanner',
    bin: 'osv-scanner',
    langs: ['*'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['scan', '--format', 'json', '-r', '.'],
    parse: (stdout, rootDir) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const result of parsed.results ?? []) {
        const srcPath = result.source?.path ?? '.';
        for (const pkg of result.packages ?? []) {
          for (const v of pkg.vulnerabilities ?? []) {
            reals.push({ ruleId: v.id, path: srcPath, line: 1 });
          }
        }
      }
      return reals;
    },
  },
  {
    id: 'opengrep',
    bin: 'opengrep',
    langs: ['typescript', 'javascript', 'python', 'go'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['scan', '--json', '--quiet', '.'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const r of parsed.results ?? []) {
        reals.push({ ruleId: r.check_id, path: r.path ?? '.', line: r.start?.line ?? 1 });
      }
      return reals;
    },
  },
  {
    id: 'semgrep',
    bin: 'semgrep',
    langs: ['typescript', 'javascript', 'python', 'go'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['scan', '--config', 'auto', '--json', '--quiet', '--metrics=off', '.'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const r of parsed.results ?? []) {
        reals.push({ ruleId: r.check_id, path: r.path ?? '.', line: r.start?.line ?? 1 });
      }
      return reals;
    },
  },
  {
    id: 'bearer',
    bin: 'bearer',
    langs: ['*'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['scan', '.', '--format', 'json', '--quiet', '--exit-code', '0'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const sevKey of ['critical', 'high', 'medium', 'low']) {
        for (const item of parsed[sevKey] ?? []) {
          reals.push({ ruleId: item.id, path: item.filename ?? '.', line: item.line_number ?? 1 });
        }
      }
      for (const item of parsed.findings ?? []) {
        reals.push({
          ruleId: item.id,
          path: item.location?.file ?? item.filename ?? '.',
          line: item.location?.line ?? item.line_number ?? 1,
        });
      }
      return reals;
    },
  },
  {
    id: 'tsc',
    bin: 'tsc',
    langs: ['typescript'],
    class: 'static-read',
    output: 'text',
    args: (rootDir) => ['--noEmit', '--pretty', 'false'],
    parse: (stdout, rootDir) => {
      const reals = [];
      const combined = `${stdout}\n`;
      const re = /^(.+?)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$/gm;
      let m;
      while ((m = re.exec(combined))) {
        reals.push({ ruleId: `tsc:${m[4]}`, path: m[1], line: Number(m[2]) || 1 });
      }
      return reals;
    },
  },
  {
    id: 'npm-audit',
    bin: 'npm',
    langs: ['*'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['audit', '--json', '--omit=dev'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      if (parsed.error) return reals;
      for (const [pkg, info] of Object.entries(parsed.vulnerabilities ?? {})) {
        reals.push({ ruleId: `npm-audit:${pkg}`, path: 'package-lock.json', line: 1 });
      }
      return reals;
    },
  },
  {
    id: 'pnpm-audit',
    bin: 'pnpm',
    langs: ['*'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['audit', '--json', '--prod'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const [id, info] of Object.entries(parsed.advisories ?? {})) {
        reals.push({ ruleId: `pnpm-audit:${id}`, path: 'pnpm-lock.yaml', line: 1 });
      }
      return reals;
    },
  },
  {
    id: 'mcp-scan',
    bin: 'mcp-scan',
    langs: ['mcp'],
    class: 'static-read',
    output: 'json-stdout',
    args: (rootDir) => ['scan', '--json', '.mcp.json'],
    parse: (stdout) => {
      const reals = [];
      const parsed = JSON.parse(stdout || '{}');
      for (const server of parsed.servers ?? []) {
        for (const issue of server.issues ?? []) {
          reals.push({ ruleId: issue.id, path: '.mcp.json', line: 1 });
        }
      }
      return reals;
    },
  },
  {
    id: 'pytest',
    bin: 'pytest',
    langs: ['python'],
    class: 'code-exec',
    output: 'text',
    requiresExec: true,
    args: (rootDir) => ['-q', '.'],
    parse: (stdout, rootDir, execRes) => {
      const reals = [];
      const failed = (execRes.exitCode ?? 0) !== 0 || /failed/i.test(stdout + execRes.stderr);
      if (failed) reals.push({ ruleId: 'pytest:failure', path: '.', line: 1 });
      return reals;
    },
  },
  {
    id: 'promptfoo',
    bin: 'promptfoo',
    langs: ['*'],
    class: 'network-probe',
    output: 'json-tmpfile',
    requiresExec: true,
    args: (rootDir) => ['eval', '--no-progress-bar', '-o', '__PF_TMP__.json'],
    parse: (stdout, rootDir, execRes) => {
      const reals = [];
      const tmpPath = path.join(os.tmpdir(), `berrycheck-pf-${Date.now()}.json`);
      try {
        if (fs.existsSync(tmpPath)) {
          const raw = fs.readFileSync(tmpPath, 'utf8').trim();
          if (raw) {
            const parsed = JSON.parse(raw);
            const results = parsed.results ?? [];
            for (const r of results) {
              if (r.status === 'fail' || r.error) {
                reals.push({ ruleId: `promptfoo:${r.test?.title ?? 'unknown'}`, path: r.test?.file ?? '.', line: 1 });
              }
            }
          }
        }
      } catch {
        // parse error -> reals stays []
      } finally {
        try {
          if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
        } catch {
          // ignore
        }
      }
      return reals;
    },
  },
  {
    id: 'garak',
    bin: 'garak',
    langs: ['*'],
    class: 'network-probe',
    output: 'hitlog',
    requiresExec: true,
    args: (rootDir) => [],
    parse: (stdout, rootDir) => {
      const reals = [];
      try {
        const entries = fs.readdirSync(rootDir, { withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith('.hitlog.jsonl'));
        for (const e of entries) {
          const content = fs.readFileSync(path.join(rootDir, e.name), 'utf8');
          const lines = content.split(/\r?\n/).filter((l) => l.trim());
          if (lines.length > 0) {
            reals.push({ ruleId: 'garak:vulnerability-hits', path: e.name, line: 1 });
          }
        }
      } catch {
        // ignore
      }
      return reals;
    },
  },
];

function isApplicable(spec, rootDir) {
  if (spec.langs.includes('*')) return true;
  // Heuristic applicability: check for language marker files.
  const markers = {
    typescript: ['tsconfig.json', 'package.json'],
    javascript: ['package.json'],
    python: ['requirements.txt', 'pyproject.toml', 'app.py', '*.py'],
    go: ['go.mod'],
    mcp: ['.mcp.json', 'mcp.json'],
  };
  const entries = fs.readdirSync(rootDir, { withFileTypes: true }).map((e) => e.name);
  for (const lang of spec.langs) {
    const ms = markers[lang] ?? [];
    for (const m of ms) {
      if (m.includes('*')) {
        const prefix = m.replaceAll('*', '');
        if (entries.some((e) => e.startsWith(prefix) && e.endsWith('.py'))) return true;
      } else if (entries.includes(m)) {
        return true;
      }
    }
  }
  return false;
}

async function measureTool(spec, rootDir, allowExec, allowNpx, berryStatus) {
  const result = {
    id: spec.id,
    installed: false,
    skippedReason: undefined,
    ran: false,
    stdout: '',
    stderr: '',
    exitCode: null,
    ms: 0,
    realFindings: [],
    parseError: undefined,
    precision: { p: 1, n: 0, phantoms: [] },
    recall: { r: 1, n: 0, missed: [] },
    ok: true,
  };
  result.realFindings = [];

  const app = isApplicable(spec, rootDir);
  if (!app) {
    result.skippedReason = 'not applicable';
    return result;
  }

  const resolved = resolveBin(spec.bin, allowNpx);
  const viaNpx = allowNpx && resolved && resolved.endsWith('npx');
  if (!resolved) {
    result.skippedReason = 'not installed';
    return result;
  }
  result.installed = true;

  if ((spec.requiresExec || spec.class === 'code-exec' || spec.class === 'network-probe') && !allowExec) {
    result.skippedReason = 'needs --exec';
    return result;
  }

  // Mirror berry-check's own applicability/precondition decisions: if berry
  // skipped the adapter (e.g. tsc without node_modules), comparing standalone
  // output against zero attributed findings would report a false recall miss.
  if (berryStatus) {
    if (berryStatus.applicable === false) {
      result.skippedReason = 'not applicable';
      return result;
    }
    if (berryStatus.ran === false && berryStatus.skippedReason) {
      result.skippedReason = `berry skipped: ${berryStatus.skippedReason}`;
      return result;
    }
  }

  const args = spec.args(rootDir);
  if (viaNpx) {
    // npx <tool> <tool-args...>  (mirrors berry-check's --allow-npx behavior)
    args.unshift(spec.bin);
    args.unshift('--yes');
  }
  const res = await runCmd(resolved, args, rootDir);
  res._glTmp = args._glTmp;
  result.stdout = res.stdout;
  result.stderr = res.stderr;
  result.exitCode = res.code;
  result.ms = res.ms;
  result.ran = !res.spawnError;

  if (res.spawnError) {
    result.skippedReason = 'spawn error';
    return result;
  }

  let reals = [];
  let parseError;
  try {
    reals = spec.parse(res.stdout, rootDir, res);
  } catch (err) {
    parseError = err instanceof Error ? err.message : String(err);
    reals = [];
  }
  result.realFindings = reals;
  result.parseError = parseError;
  return result;
}

async function runBerryCheck(targetDir, allowNpx) {
  const tmpPath = path.join(os.tmpdir(), `berrycheck-report-${Date.now()}.json`);
  const npxFlag = allowNpx ? '--allow-npx' : '--no-allow-npx';
  const shellCmd = `node "${BERRY_CLI}" scan "${targetDir}" --format json ${npxFlag} > "${tmpPath}"`;
  const res = await runCmd('sh', ['-c', shellCmd], REPO_ROOT);
  if (res.code !== 0 && res.code !== 1) {
    throw new Error(`berry-check exited ${res.code}`);
  }
  const raw = fs.readFileSync(tmpPath, 'utf8').trim();
  if (!raw) throw new Error('empty output');
  return JSON.parse(raw);
}

function formatPct(n) {
  return (n * 100).toFixed(0);
}

async function main(argv) {
  const args = argv.slice(2);
  let targetDir;
  const selectedAdapters = new Set();
  let format = 'pretty';
  let quiet = false;
  let allowExec = false;
  let allowNpx = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-h' || a === '--help') {
      console.log(HELP);
      process.exit(0);
    }
    if (a === '-v' || a === '--version') {
      console.log(VERSION);
      process.exit(0);
    }
    if (a === '--format') {
      format = args[++i];
      continue;
    }
    if (a === '--quiet') {
      quiet = true;
      continue;
    }
    if (a === '--exec') {
      allowExec = true;
      continue;
    }
    if (a === '--allow-npx') {
      allowNpx = true;
      continue;
    }
    if (a === '--adapter') {
      selectedAdapters.add(args[++i]);
      continue;
    }
    if (a.startsWith('--adapter=')) {
      selectedAdapters.add(a.slice('--adapter='.length));
      continue;
    }
    if (!targetDir) {
      targetDir = a;
      continue;
    }
    console.error(`Unexpected argument: ${a}`);
    console.error(HELP);
    process.exit(2);
  }

  if (!targetDir) {
    console.error('Error: missing <targetDir>.');
    console.error(HELP);
    process.exit(2);
  }

  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Error: target dir not found or not a directory: ${targetDir}`);
    process.exit(2);
  }

  if (!fs.existsSync(BERRY_CLI)) {
    console.error('Error: Missing dist/cli.js — run `npm run build` first.');
    process.exit(2);
  }

  let report;
  try {
    report = await runBerryCheck(targetDir, allowNpx);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  const berrys = report.findings ?? [];
  const berryStatuses = new Map((report.adapters ?? []).map((a) => [a.id, a]));
  const tools = [];
  let measured = 0;
  let skipped = 0;
  let failures = 0;

  for (const spec of TOOL_SPECS) {
    if (selectedAdapters.size > 0 && !selectedAdapters.has(spec.id)) {
      skipped += 1;
      continue;
    }
    const result = await measureTool(spec, targetDir, allowExec, allowNpx, berryStatuses.get(spec.id));
    if (!result.installed) {
      if (!quiet && format !== 'json') console.log(`  - ${spec.id.padEnd(16)} not installed (skipped)`);
      skipped += 1;
      tools.push({ ...result, ok: true });
      continue;
    }
    if (result.skippedReason) {
      if (!quiet && format !== 'json') console.log(`  - ${spec.id.padEnd(16)} ${result.skippedReason} (skipped)`);
      skipped += 1;
      tools.push({ ...result, ok: true });
      continue;
    }

    const precision = precisionOf(berrys, result.realFindings, spec.id);
    const recall = recallOf(berrys, result.realFindings, spec.id);
    result.precision = precision;
    result.recall = recall;
    const ok = precision.p >= PRECISION_THRESHOLD && recall.r >= RECALL_THRESHOLD;
    result.ok = ok;
    if (!ok) failures += 1;
    measured += 1;
    tools.push(result);

    const showDetail = !quiet && format !== 'json';
    if (showDetail) {
      const status = ok ? 'OK' : 'BELOW THRESHOLD';
      console.log(
        `  - ${spec.id.padEnd(16)} real=${result.realFindings.length} berryAttr=${precision.n} ` +
        `precision=${formatPct(precision.p)}% recall=${formatPct(recall.r)}% ` +
        `(missed=${recall.missed.length}, phantoms=${precision.phantoms.length}) ${status}`
      );
      for (const phantom of precision.phantoms.slice(0, 3)) {
        console.log(`      PHANTOM: ${phantom.ruleId} @ ${normPath(targetDir, phantom.path)}:${phantom.line}`);
      }
      for (const missed of recall.missed.slice(0, 3)) {
        console.log(`      MISSED: ${missed.ruleId} @ ${normPath(targetDir, missed.path)}:${missed.line}`);
      }
    }
  }

  const anyFailure = failures > 0;
  const summary = {
    targetDir: path.resolve(targetDir),
    measured,
    skipped,
    failures,
    precisionThreshold: PRECISION_THRESHOLD,
    recallThreshold: RECALL_THRESHOLD,
    anyFailure,
    tools: tools.map((t) => ({
      id: t.id,
      installed: t.installed,
      skippedReason: t.skippedReason,
      ran: t.ran,
      realFindings: t.realFindings.length,
      berryAttributed: t.precision.n,
      precision: t.precision.p,
      recall: t.recall.r,
      phantoms: t.precision.phantoms.length,
      missed: t.recall.missed.length,
      ok: t.ok,
      parseError: t.parseError,
    })),
  };

  if (format === 'json') {
    console.log(JSON.stringify(summary, null, 2));
  } else if (!quiet) {
    console.log(
      `\nSummary: measured=${measured} skipped=${skipped} failures=${failures} ` +
        `${anyFailure ? 'THRESHOLD BREACHES DETECTED' : 'all thresholds met'}`
    );
  }

  process.exit(anyFailure ? 1 : 0);
}

await main(process.argv).catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
});
