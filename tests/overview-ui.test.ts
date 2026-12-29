import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compactLine, colorEnabled } from '../src/overview/ui.ts';
import { progressBar } from '../src/reporters.ts';
import { deduplicateFindings } from '../src/dedup.ts';
import { fallbackAllowed } from '../src/adapters/runner.ts';
import { berryDisplayCommand } from '../src/command.ts';
import { formatOverviewText, generateOverview } from '../src/overview/index.ts';
import { evaluateGate, categoryScore } from '../src/gate.ts';
import type { Finding } from '../src/types.ts';

const finding = (severity: Finding['severity'], confidence = 1): Finding => ({
  id: 'x', ruleId: 'berry:x', title: 't', description: 'd', category: 'Security & Secrets',
  severity, confidence, path: 'a.ts', line: 1, findingClass: 'x', dedupKey: '', detectedBy: ['berry-check'], remediation: 'fix',
});

describe('score math', () => {
  it('deducts confidence-weighted severity, floors at 0', () => {
    expect(categoryScore([])).toBe(100);
    expect(categoryScore([finding('critical')])).toBe(80);
    expect(categoryScore([finding('high', 0.5)])).toBe(94);
    expect(categoryScore(Array(10).fill(finding('critical')))).toBe(0);
  });
  it('overall excludes n/a and not-assessed categories', () => {
    const graph: any = { surfaces: { billing: {active:false,evidence:[]}, aiLlm:{active:false,evidence:[]}, mcp:{active:false,evidence:[]}, authDb:{active:false,evidence:[]}, publicWeb:{active:false,evidence:[]}, cliPackage:{active:false,evidence:[]} }, allFiles: ['a.ts'] };
    const gate = evaluateGate([finding('medium')], [], 'high', false, graph, [], { nativeAssessedCategories: ['Security & Secrets'] });
    expect(gate.categories.find(c=>c.category==='Security & Secrets')?.score).toBe(94);
    expect(gate.overallScore).not.toBeNull();
    expect(gate.categories.filter(c=>c.score!==null).every(c=>c.status==='clean'||c.status==='findings')).toBe(true);
  });
});

describe('cross-tool dedup + gate honesty', () => {
  const sqlFinding = (ruleId: string, findingClass: string, title: string, detectedBy: string, severity: Finding['severity'] = 'high'): Finding => ({
    ...finding(severity), ruleId, findingClass, title, category: 'Database & Data Safety', detectedBy: [detectedBy],
  });
  it('merges the same SQLi line from three tools into one finding', () => {
    const { findings, deduplicatedCount } = deduplicateFindings([
      sqlFinding('berry:sql-injection', 'sql-injection', 'SQL injection via interpolated template-literal query', 'berry-check', 'critical'),
      sqlFinding('ai-shipcheck:database/raw-sql-interpolation', 'raw-sql-interpolation', 'SQL query built by string interpolation', 'ai-shipcheck'),
      sqlFinding('opengrep:berry-taint-js-sql-concat', 'berry-taint-js-sql-concat', 'Berry Taint Js Sql Concat', 'opengrep'),
    ]);
    expect(findings).toHaveLength(1);
    expect(deduplicatedCount).toBe(2);
    expect(findings[0].detectedBy.sort()).toEqual(['ai-shipcheck', 'berry-check', 'opengrep']);
    expect(findings[0].severity).toBe('critical'); // highest severity wins
  });
  it('empty target is ERROR exit 2, never GO', () => {
    const graph: any = { surfaces: { billing: {active:false,evidence:[]}, aiLlm:{active:false,evidence:[]}, mcp:{active:false,evidence:[]}, authDb:{active:false,evidence:[]}, publicWeb:{active:false,evidence:[]}, cliPackage:{active:false,evidence:[]} }, allFiles: [] };
    const gate = evaluateGate([], [], 'high', false, graph, []);
    expect(gate.verdict).toBe('ERROR');
    expect(gate.exitCode).toBe(2);
    expect(gate.overallScore).toBeNull();
  });
  it('blocking findings cap overall score at the worst assessed category', () => {
    const graph: any = { surfaces: { billing: {active:false,evidence:[]}, aiLlm:{active:false,evidence:[]}, mcp:{active:false,evidence:[]}, authDb:{active:false,evidence:[]}, publicWeb:{active:false,evidence:[]}, cliPackage:{active:false,evidence:[]} }, allFiles: ['a.ts'] };
    const gate = evaluateGate([{ ...finding('critical'), category: 'Database & Data Safety' }], [], 'high', false, graph, [], { nativeAssessedCategories: ['Database & Data Safety', 'Security & Secrets'] });
    expect(gate.verdict).toBe('NO-GO');
    expect(gate.overallScore).toBe(80); // worst category, not the diluted mean 90
  });
});

describe('no-npx enterprise mode', () => {
  it('fallback precedence: offline > explicit flag > config > env > default', () => {
    const saved = { ...process.env };
    try {
      delete process.env.BERRYCHECK_NO_NPX; delete process.env.BERRYCHECK_ALLOW_NPX;
      expect(fallbackAllowed({ allowNpx: true }, {})).toBe(true);
      expect(fallbackAllowed({ allowNpx: true }, { allowNpx: false })).toBe(false); // config beats CLI default
      expect(fallbackAllowed({ allowNpx: true, allowNpxExplicit: true }, { allowNpx: false })).toBe(true); // explicit wins
      expect(fallbackAllowed({ allowNpx: false, allowNpxExplicit: true }, {})).toBe(false);
      expect(fallbackAllowed({ allowNpx: true, offline: true }, {})).toBe(false);
      process.env.BERRYCHECK_NO_NPX = '1';
      expect(fallbackAllowed({ allowNpx: true }, {})).toBe(false);
      expect(berryDisplayCommand()).toBe('berry-check');
      delete process.env.BERRYCHECK_NO_NPX;
      expect(berryDisplayCommand()).toBe('npx berry-check');
    } finally { process.env = saved; }
  });
  it('express dependency activates the publicWeb surface', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-express-'));
    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'api', dependencies: { express: '^4' } }));
      fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'src', 'a.js'), 'app.listen(3000);\n');
      const report = await generateOverview({ command: 'overview', targetDir: dir, scope: 'full', failOn: 'high', format: 'pretty', strict: false, exec: false, allowNpx: true, ossOnly: false, auditPack: false, auditPackDir: '.berrycheck', aiReview: false, quiet: false } as any);
      expect(report.business.surfaces.find((s) => s.name === 'web')?.active).toBe(true);
      expect(report.development.frameworks).toContain('express');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('overview ui helpers', () => {
  it('progressBar renders filled/empty and n/a dots', () => {
    expect(progressBar(100, 4)).toBe('████');
    expect(progressBar(0, 4)).toBe('░░░░');
    expect(progressBar(null, 4)).toBe('····');
  });
  it('colorEnabled precedence NO_COLOR > FORCE_COLOR > TTY', () => {
    expect(colorEnabled({ NO_COLOR: '1', FORCE_COLOR: '1' } as any, true)).toBe(false);
    expect(colorEnabled({ FORCE_COLOR: '1' } as any, false)).toBe(true);
    expect(colorEnabled({} as any, false)).toBe(false);
  });
});

describe('nina-lean-like detection fixture', () => {
  it('detects node:test, lint script, public entrypoint, deps, server framework', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'berry-nina-'));
    try {
      const w = (rel: string, c: string) => { fs.mkdirSync(path.join(dir, path.dirname(rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), c); };
      w('package.json', JSON.stringify({ name: 'harness', private: true, type: 'module', scripts: { start: 'node server.mjs', lint: 'node --check server.mjs', build: 'node --check server.mjs' } }));
      w('server.mjs', "import http from 'node:http';\nhttp.createServer((q,r)=>r.end('ok')).listen(3000);\n");
      w('public/index.html', '<html></html>\n');
      w('tests/x.test.mjs', "import test from 'node:test';\n");
      w('src/main.rs', 'fn main(){}\n');
      w('Cargo.toml', '[package]\nname="x"\nversion="0.1.0"\n[dependencies]\nserde = "1"\ntokio = "1"\n');
      const report = await generateOverview({ command: 'overview', targetDir: dir, scope: 'full', failOn: 'high', format: 'pretty', strict: false, exec: false, allowNpx: true, ossOnly: false, auditPack: false, auditPackDir: '.berrycheck', aiReview: false, quiet: false } as any);
      expect(report.development.testInfrastructure.runners).toContain('node:test');
      expect(report.development.codeQuality.lintConfig).toBe(true);
      expect(report.marketing.publicEntrypoint).toBe(true);
      expect(report.marketing.positioning).toBe('end-user-app');
      expect(report.development.frameworks).toContain('node:http');
      expect(report.development.dependencies.count).toBeGreaterThanOrEqual(2);
      expect(report.overall.recommendations.join(' ')).not.toContain('repository URL');
      expect(report.overall.recommendations.join(' ')).not.toContain('CHANGELOG.md');
      const text = formatOverviewText(report);
      expect(text).toContain('Tests: yes');
      expect(text).toContain('node:test');
      expect(text).toContain('Public entrypoint: yes');
      expect(compactLine(report)).toContain('node:test'.length ? 'positioning:' : '');
      expect(formatOverviewText(report, { compact: true })).not.toContain('\n');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
