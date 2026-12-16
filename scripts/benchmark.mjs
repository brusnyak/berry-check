#!/usr/bin/env node
/**
 * Multi-stack benchmark runner: executes built berry-check alongside whichever
 * standalone ecosystem tools are installed on PATH across all benchmark fixtures,
 * then measures each tool's output against berry-check's normalized output
 * (precision + recall). Exits nonzero when any measured tool falls below the
 * reliability thresholds. Tools not installed are logged as skipped, not failures.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const FIXTURES_ROOT = path.resolve('tests/fixtures');
const BERRY_CLI = path.resolve('dist/cli.js');
const PRECISION_THRESHOLD = 1.0; // any phantom attribution = failure
const RECALL_THRESHOLD = Number(process.env.BERRY_RECALL_THRESHOLD ?? 0.8);

const STANDALONE_TOOLS = [
  { id: 'ai-shipcheck', bin: path.resolve('node_modules/.bin/ai-shipcheck'), fallbackBin: 'ai-shipcheck', args: ['.', '--format', 'json'], langs: ['typescript', 'javascript'] },
  { id: 'gitleaks', bin: 'gitleaks', args: ['dir', '.', '--no-banner', '--report-format', 'json', '--report-path', '/dev/stdout'], langs: ['*'] },
  { id: 'ruff', bin: 'ruff', args: ['check', '--output-format', 'json', '--select', 'S,E,F,B,ASYNC', '.'], langs: ['python'] },
  { id: 'pip-audit', bin: 'pip-audit', args: ['-f', 'json', '-r', 'requirements.txt'], langs: ['python'] },
  { id: 'govulncheck', bin: 'govulncheck', args: ['-format', 'json', './...'], langs: ['go'] },
  { id: 'gosec', bin: 'gosec', args: ['-fmt', 'json', '-quiet', './...'], langs: ['go'] },
  { id: 'trivy', bin: 'trivy', args: ['fs', '--format', 'json', '--quiet', '--scanners', 'vuln,misconfig', '.'], langs: ['*'] },
  { id: 'osv-scanner', bin: 'osv-scanner', args: ['scan', '--format', 'json', '-r', '.'], langs: ['*'] },
  { id: 'opengrep', bin: 'opengrep', args: ['scan', '--json', '--quiet', '.'], langs: ['*'] },
  { id: 'mcp-scan', bin: 'mcp-scan', args: ['scan', '--json', '.mcp.json'], langs: ['mcp'] },
];

function lineBucket(line) {
  return Math.floor(Math.max(1, line) / 3);
}

function normPath(rootDir, p) {
  return path.relative(rootDir, path.resolve(rootDir, p)).replace(/\\/g, '/').replace(/^\.\//, '');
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
  return { p: attributed.length ? (attributed.length - phantoms.length) / attributed.length : 1, n: attributed.length, phantoms };
}

function recallOf(berrys, reals, toolId) {
  const missed = reals.filter((r) => !berrys.some((b) => (b.detectedBy ?? []).includes(toolId) && matchesReal(b, [r])));
  return { r: reals.length ? (reals.length - missed.length) / reals.length : 1, n: reals.length, missed };
}

/** Parse a standalone tool's raw stdout into normalized real findings. */
function parseRealOutput(toolId, stdout, rootDir) {
  const reals = [];
  const text = (stdout ?? '').trim();
  if (!text) return reals;

  try {
    switch (toolId) {
      case 'ai-shipcheck': {
        const parsed = JSON.parse(text);
        for (const f of parsed.findings ?? []) {
          const ev = f.evidence?.[0] ?? {};
          reals.push({ ruleId: f.ruleId, path: normPath(rootDir, ev.file ?? f.file ?? f.path ?? '.'), line: ev.line ?? f.line ?? 1 });
        }
        break;
      }
      case 'gitleaks': {
        for (const f of JSON.parse(text)) {
          reals.push({ ruleId: f.RuleID, path: normPath(rootDir, f.File ?? '.'), line: f.StartLine ?? 1 });
        }
        break;
      }
      case 'ruff': {
        for (const f of JSON.parse(text)) {
          reals.push({ ruleId: f.code, path: normPath(rootDir, f.filename ?? '.'), line: f.location?.row ?? 1 });
        }
        break;
      }
      case 'pip-audit': {
        const parsed = JSON.parse(text);
        const deps = Array.isArray(parsed) ? parsed : parsed.dependencies ?? [];
        for (const dep of deps) {
          for (const v of dep.vulns ?? []) {
            reals.push({ ruleId: v.id, path: 'requirements.txt', line: 1 });
          }
        }
        break;
      }
      case 'govulncheck': {
        // NDJSON stream of objects.
        for (const chunk of text.split(/\n(?=\{)/)) {
          const trimmed = chunk.trim();
          if (!trimmed) continue;
          try {
            const obj = JSON.parse(trimmed);
            if (obj.finding?.osv) {
              const frame = obj.finding.trace?.find((t) => t.position?.filename) ?? obj.finding.trace?.[0];
              reals.push({ ruleId: obj.finding.osv, path: normPath(rootDir, frame?.position?.filename ?? 'go.mod'), line: frame?.position?.line ?? 1 });
            }
          } catch {
            // ignore non-JSON lines
          }
        }
        break;
      }
      case 'gosec': {
        const parsed = JSON.parse(text);
        for (const issue of parsed.Issues ?? []) {
          reals.push({ ruleId: issue.rule_id, path: normPath(rootDir, issue.file ?? '.'), line: Number(issue.line) || 1 });
        }
        break;
      }
      case 'trivy': {
        const parsed = JSON.parse(text);
        for (const result of parsed.Results ?? []) {
          const target = result.Target ?? '.';
          for (const v of result.Vulnerabilities ?? []) {
            reals.push({ ruleId: v.VulnerabilityID, path: normPath(rootDir, target), line: 1 });
          }
          for (const m of result.Misconfigurations ?? []) {
            if (m.Status === 'PASS') continue;
            reals.push({ ruleId: m.AVDID ?? m.ID, path: normPath(rootDir, target), line: m.CauseMetadata?.StartLine ?? 1 });
          }
        }
        break;
      }
      case 'osv-scanner': {
        const parsed = JSON.parse(text);
        for (const result of parsed.results ?? []) {
          const srcPath = normPath(rootDir, result.source?.path ?? '.');
          for (const pkg of result.packages ?? []) {
            for (const v of pkg.vulnerabilities ?? []) {
              reals.push({ ruleId: v.id, path: srcPath, line: 1 });
            }
          }
        }
        break;
      }
      case 'opengrep': {
        const parsed = JSON.parse(text);
        for (const r of parsed.results ?? []) {
          reals.push({ ruleId: r.check_id, path: normPath(rootDir, r.path ?? '.'), line: r.start?.line ?? 1 });
        }
        break;
      }
      case 'mcp-scan': {
        const parsed = JSON.parse(text);
        for (const server of parsed.servers ?? []) {
          for (const issue of server.issues ?? []) {
            reals.push({ ruleId: issue.id, path: '.mcp.json', line: 1 });
          }
        }
        break;
      }
      default:
        // Unknown tool: best-effort, no findings.
        break;
    }
  } catch {
    // Malformed / non-JSON output: treat as zero real findings (recall vacuous).
  }
  return reals;
}

async function runCmd(bin, args, cwd) {
  const started = Date.now();
  try {
    const res = await execFileAsync(bin, args, { cwd, timeout: 30000, maxBuffer: 8 * 1024 * 1024 });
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

async function main() {
  if (!fs.existsSync(BERRY_CLI)) {
    console.error('Missing dist/cli.js — run `npm run build` first.');
    process.exit(1);
  }

  const fixtures = fs.readdirSync(FIXTURES_ROOT, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  let anyFailure = false;
  let measured = 0;
  let skipped = 0;

  for (const name of fixtures) {
    const dir = path.join(FIXTURES_ROOT, name);
    const berryRes = await runCmd(process.execPath, [BERRY_CLI, dir, '--format', 'json'], process.cwd());
    let report;
    try {
      report = JSON.parse(berryRes.stdout);
    } catch {
      console.error(`\n=== ${name} ===`);
      console.error(`  berry-check produced non-JSON output; cannot benchmark.`);
      anyFailure = true;
      continue;
    }
    const langs = new Set(report.capabilities.languages);
    if (report.capabilities.activeSurfaces?.mcp?.length) langs.add('mcp');

    console.log(`\n=== ${name} ===`);
    console.log(
      `berry-check: ${report.verdict} | ${report.overallScore ?? 'unscored'}/100 | ` +
      `${report.summary.totalFindings} findings (${report.summary.blockingCount} blocking) | ` +
      `${report.summary.unverifiedCount} unverified | ${report.durationMs}ms`
    );
    console.log(
      `adapters ran: ${report.adapters.filter((a) => a.ran).map((a) => `${a.id}(${a.findingsCount ?? 0})`).join(', ') || 'none'}`
    );

    for (const tool of STANDALONE_TOOLS) {
      if (!tool.langs.includes('*') && !tool.langs.some((l) => langs.has(l))) continue;
      if (tool.id === 'pip-audit' && !fs.existsSync(path.join(dir, 'requirements.txt'))) continue;
      if (tool.id === 'mcp-scan' && !fs.existsSync(path.join(dir, '.mcp.json'))) continue;

      // node_modules/.bin preferred; bare names (fallbackBin) resolve via PATH by execFile.
      const binPath = fs.existsSync(tool.bin) ? tool.bin : tool.fallbackBin ?? tool.bin;

      const res = await runCmd(binPath, tool.args, dir);
      if (res.spawnError) {
        console.log(`  - ${tool.id.padEnd(13)} not installed locally (skipped)`);
        skipped += 1;
        continue;
      }

      const reals = parseRealOutput(tool.id, res.stdout, dir);
      const berrys = report.findings ?? [];
      const precision = precisionOf(berrys, reals, tool.id);
      const recall = recallOf(berrys, reals, tool.id);
      measured += 1;

      const pct = (n) => (n * 100).toFixed(0);
      const precisionOk = precision.p >= PRECISION_THRESHOLD;
      const recallOk = recall.r >= RECALL_THRESHOLD;
      if (!precisionOk || !recallOk) anyFailure = true;

      console.log(
        `  - ${tool.id.padEnd(13)} real=${reals.length} berryAttr=${precision.n} ` +
        `precision=${pct(precision.p)}% recall=${pct(recall.r)}% ` +
        `(missed=${recall.missed.length}, phantoms=${precision.phantoms.length}) ` +
        `${precisionOk && recallOk ? 'OK' : 'BELOW THRESHOLD'}`
      );

      for (const phantom of precision.phantoms.slice(0, 3)) {
        console.log(`      PHANTOM: ${phantom.ruleId} @ ${phantom.path}:${phantom.line}`);
      }
      for (const missed of recall.missed.slice(0, 3)) {
        console.log(`      MISSED: ${missed.ruleId} @ ${missed.path}:${missed.line}`);
      }
    }
  }

  console.log(`\nBenchmark summary: measured=${measured} skipped=${skipped} ${anyFailure ? 'FAILURES DETECTED' : 'all thresholds met'}`);
  process.exit(anyFailure ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
