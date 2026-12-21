#!/usr/bin/env node
/**
 * verify-determinism.mjs — Run berry-check . multiple ways and confirm
 * deterministic output. Verifies that npx berry-check . uses local dist/.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);
const ROOT = process.cwd();
const runs = 3;

async function once(cmd, args) {
  const { stdout } = await execFileAsync(cmd, args, { cwd: ROOT });
  const r = JSON.parse(stdout);
  return { findings: r.summary.totalFindings, blocking: r.summary.blockingCount, verdict: r.verdict };
}

async function runAll() {
  console.log('## Local dist (node dist/cli.js .)\n');
  const local = [];
  for (let i = 1; i <= runs; i++) {
    const r = await once('node', ['dist/cli.js', '.', '--format', 'json']);
    local.push(r.findings);
    console.log(`Run ${i}: findings=${r.findings} blocking=${r.blocking} verdict=${r.verdict}`);
  }
  const localDeterministic = new Set(local).size === 1;

  console.log('\n## npx --no-install berry-check .\n');
  const npx = [];
  for (let i = 1; i <= runs; i++) {
    const r = await once('npx', ['--no-install', 'berry-check', '.', '--format', 'json']);
    npx.push(r.findings);
    console.log(`Run ${i}: findings=${r.findings} blocking=${r.blocking} verdict=${r.verdict}`);
  }
  const npxDeterministic = new Set(npx).size === 1;

  console.log('\n## Symlink check\n');
  const bin = path.join(ROOT, 'node_modules', '.bin', 'berry-check');
  const isLink = fs.existsSync(bin) && fs.lstatSync(bin).isSymbolicLink();
  console.log(`node_modules/.bin/berry-check is symlink: ${isLink}`);

  const ok = localDeterministic && npxDeterministic && isLink;
  console.log(`\n## Overall: ${ok ? 'PASS' : 'FAIL'}`);
  process.exit(ok ? 0 : 1);
}

await runAll();
