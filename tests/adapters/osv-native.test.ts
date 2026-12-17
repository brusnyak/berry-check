/**
 * Unit tests for the native OSV.dev lockfile scanner.
 */

import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { collectDependencies, scanOsvNative } from '../../src/adapters/osv-native.ts';
import type { CapabilityGraph } from '../../src/types.ts';

const tempPaths: string[] = [];
afterEach(() => {
  while (tempPaths.length > 0) {
    fs.rmSync(tempPaths.pop()!, { recursive: true, force: true });
  }
});

function makeGraph(rootDir: string): CapabilityGraph {
  return {
    rootDir,
    isGitRepo: false,
    languages: [],
    frameworks: [],
    packageManagers: [],
    surfaces: {
      billing: { active: false, evidence: [] },
      aiLlm: { active: false, evidence: [] },
      mcp: { active: false, evidence: [] },
      authDb: { active: false, evidence: [] },
      publicWeb: { active: false, evidence: [] },
      cliPackage: { active: false, evidence: [] },
    },
    allFiles: [],
    targetFiles: [],
    diffHunks: new Map(),
    manifests: {},
  };
}

function responseWith(json: unknown, status = 200): Response {
  return new Response(JSON.stringify(json), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('collectDependencies', () => {
  it('parses package-lock.json and requirements.txt', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osv-deps-'));
    tempPaths.push(dir);
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({ dependencies: { lodash: { version: '4.17.21' }, express: { version: '4.18.2' } } })
    );
    fs.writeFileSync(path.join(dir, 'requirements.txt'), 'requests==2.28.1\nnumpy==1.24.0\n# comment\n');

    const graph = makeGraph(dir);
    graph.allFiles = ['package-lock.json', 'requirements.txt'];
    const deps = collectDependencies(graph);
    const byName = Object.fromEntries(deps.map((d) => [d.name, d]));

    expect(byName['lodash'].version).toBe('4.17.21');
    expect(byName['express'].version).toBe('4.18.2');
    expect(byName['requests'].version).toBe('2.28.1');
    expect(byName['numpy'].version).toBe('1.24.0');
    expect(byName['lodash'].ecosystem).toBe('npm');
    expect(byName['requests'].ecosystem).toBe('PyPI');
  });

  it('returns empty for a repo with no lockfiles', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osv-empty-'));
    tempPaths.push(dir);
    fs.writeFileSync(path.join(dir, 'package.json'), '{}');
    const graph = makeGraph(dir);
    graph.allFiles = ['package.json'];
    expect(collectDependencies(graph)).toEqual([]);
  });
});

describe('scanOsvNative', () => {
  it('returns zero queries when there are no dependencies', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osv-nodeps-'));
    tempPaths.push(dir);
    const graph = makeGraph(dir);
    graph.allFiles = [];
    const res = await scanOsvNative(graph);
    expect(res.queried).toBe(0);
    expect(res.hits).toBe(0);
    expect(res.findings).toEqual([]);
  });

  it('emits findings for OSV batch hits', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osv-hit-'));
    tempPaths.push(dir);
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { lodash: '4.17.20' } })
    );
    const graph = makeGraph(dir);
    graph.allFiles = ['package.json'];

    let calls = 0;
    const fetchImpl = async (_input: string | Request | URL, init: any) => {
      calls++;
      const body = JSON.parse(init.body as string);
      expect(body.queries[0].package.name).toBe('lodash');
      return responseWith({
        results: [
          {
            vulns: [
              {
                id: 'GHSA-lodash-1',
                summary: 'Prototype pollution in lodash',
                aliases: ['CVE-2020-8203'],
                affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ introduced: '0', fixed: '4.17.21' }] }],
              },
            ],
          },
        ],
      });
    };

    const res = await scanOsvNative(graph, { fetchImpl });
    expect(calls).toBe(1);
    expect(res.queried).toBe(1);
    expect(res.hits).toBe(1);
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].ruleId).toBe('osv:CVE-2020-8203');
    expect(res.findings[0].title).toContain('lodash@4.17.20');
    expect(res.findings[0].remediation).toContain('4.17.21');
  });

  it('does not throw when the OSV API is unreachable', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osv-down-'));
    tempPaths.push(dir);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { lodash: '4.17.20' } }));
    const graph = makeGraph(dir);
    graph.allFiles = ['package.json'];

    const fetchImpl = async () => {
      throw new Error('network down');
    };
    const res = await scanOsvNative(graph, { fetchImpl });
    expect(res.findings).toEqual([]);
    expect(res.hits).toBe(0);
  });
});
