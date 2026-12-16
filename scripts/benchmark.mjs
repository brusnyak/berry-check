#!/usr/bin/env node
/**
 * Multi-stack benchmark runner: executes built berry-check alongside whichever
 * standalone ecosystem tools are installed on PATH across all benchmark fixtures.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const FIXTURES_ROOT = path.resolve('tests/fixtures');
const BERRY_CLI = path.resolve('dist/cli.js');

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

  for (const name of fixtures) {
    const dir = path.join(FIXTURES_ROOT, name);
    const berryRes = await runCmd(process.execPath, [BERRY_CLI, dir, '--format', 'json'], process.cwd());
    const report = JSON.parse(berryRes.stdout);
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

      const binPath = fs.existsSync(tool.bin) ? tool.bin : tool.fallbackBin ?? tool.bin;
      const res = await runCmd(binPath, tool.args, dir);
      if (res.spawnError) {
        console.log(`  - ${tool.id.padEnd(13)} not installed locally (skipped)`);
      } else {
        console.log(`  - ${tool.id.padEnd(13)} ran in ${res.ms}ms (exit ${res.code}, ${res.stdout.length} bytes JSON)`);
      }
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
