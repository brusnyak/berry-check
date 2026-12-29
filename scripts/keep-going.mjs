#!/usr/bin/env node
/**
 * keep-going.mjs — BerryCheck autonomous operating loop.
 *
 * Reads NEXT_STEPS.md, picks the top un-done item, and runs the verification
 * battery so an agent has objective evidence before acting. Invoked at the
 * start of every session:
 *   node scripts/keep-going.mjs [--no-battery]
 *
 * --no-battery prints the parsed state only (safe inside tests, where the full
 * battery would spawn `npm test` recursively).
 *
 * The agent does the edits; this script is the hook that keeps it going.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);
const ROOT = process.cwd();
const NEXT_STEPS = path.join(ROOT, 'NEXT_STEPS.md');

function parseItems(md) {
  const items = [];
  const lines = md.split('\n');
  let current = null;
  for (const line of lines) {
    const m = line.match(/^###\s+(.+)$/);
    if (m) {
      if (current) items.push(current);
      const rawTitle = m[1].trim();
      const done = /\[DONE\]/i.test(rawTitle);
      current = { done, title: rawTitle.replace(/\s*\[DONE\]\s*/gi, ' ').trim(), body: '' };
    } else if (current && line.trim() && !line.startsWith('---') && !line.startsWith('#')) {
      current.body += line + '\n';
    }
  }
  if (current) items.push(current);
  return items;
}

async function run(cmd) {
  try {
    const { stdout, stderr } = await execFileAsync('sh', ['-c', cmd], {
      cwd: ROOT,
      maxBuffer: 10 * 1024 * 1024,
    });
    return { code: 0, output: (stdout || '') + (stderr || '') };
  } catch (e) {
    return {
      code: e.code || 1,
      output: (e.stdout || '') + (e.stderr || '') + (e.message || ''),
    };
  }
}

async function main() {
  const md = fs.existsSync(NEXT_STEPS)
    ? fs.readFileSync(NEXT_STEPS, 'utf8')
    : '';
  const items = parseItems(md);
  const pending = items.filter((i) => !i.done);

  console.log('# BerryCheck keep-going loop\n');
  console.log('Items: ' + items.length + ' total, ' + pending.length + ' pending, ' + (items.length - pending.length) + ' done.\n');

  if (pending.length === 0) {
    console.log('All items done. Nothing to keep going on.\n');
    return 0;
  }

  const top = pending[0];
  console.log('## Top pending item: ' + top.title + '\n');
  console.log(top.body.trim());
  console.log('\n---\n');

  if (process.argv.includes('--no-battery')) {
    console.log('## Verification battery skipped (--no-battery)\n');
    return 0;
  }

  // Verification battery so the agent has objective evidence before acting.
  console.log('## Verification battery (pre-flight)\n');
  const battery = [
    ['lint', 'npm run lint'],
    ['test', 'npm test'],
    ['build', 'npm run build'],
  ];
  let allGreen = true;
  for (const entry of battery) {
    const name = entry[0];
    const cmd = entry[1];
    const res = await run(cmd);
    const status = res.code === 0 ? 'PASS' : 'FAIL';
    if (res.code !== 0) allGreen = false;
    console.log('### ' + name + ': ' + status);
    console.log(res.output.trim().slice(0, 3000));
    console.log('');
  }

  console.log('## Summary\n');
  console.log('Verification battery: ' + (allGreen ? 'ALL GREEN' : 'SOME FAILURES — fix before acting') + '.');
  console.log('Act on: "' + top.title + '"\n');
  console.log('After acting, update NEXT_STEPS.md: mark "[DONE]" with evidence, then re-run this script.\n');

  return allGreen ? 0 : 1;
}

await main().then((code) => process.exit(code));
