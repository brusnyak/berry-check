/**
 * Unit tests for native surface analyzers.
 *
 * Writes controlled fixture files to temp dirs and runs the real analyzers
 * against them — deterministic, no external binaries, no network.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, afterEach } from 'vitest';
import { analyzeBillingSurface } from '../../src/analyzers/billing.ts';
import { analyzeAiLlmSurface } from '../../src/analyzers/aiLlm.ts';
import { analyzeMcpSurface } from '../../src/analyzers/mcp.ts';
import { analyzeAuthSurface } from '../../src/analyzers/auth.ts';
import type { CapabilityGraph, Finding } from '../../src/types.ts';

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function writeGraph(
  rootDir: string,
  files: Record<string, string>,
  surfaces: Partial<Record<keyof CapabilityGraph['surfaces'], { active: boolean; evidence: string[] }>> = {}
): CapabilityGraph {
  for (const [rel, content] of Object.entries(files)) {
    const fullPath = path.join(rootDir, rel);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, 'utf8');
  }
  const allFiles = Object.keys(files);
  return {
    rootDir,
    isGitRepo: true,
    languages: ['typescript'],
    frameworks: [],
    packageManagers: ['npm'],
    surfaces: {
      billing: { active: false, evidence: [] },
      aiLlm: { active: false, evidence: [] },
      mcp: { active: false, evidence: [] },
      authDb: { active: false, evidence: [] },
      publicWeb: { active: false, evidence: [] },
      cliPackage: { active: false, evidence: [] },
      ...surfaces,
    },
    allFiles,
    targetFiles: allFiles,
    diffHunks: new Map(),
    manifests: {},
  };
}

describe('analyzeBillingSurface', () => {
  it('flags unsigned webhook handler (no constructEvent)', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-billing-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/webhook.ts': `
import express from 'express';
const app = express();
app.post('/webhook', (req, res) => {
  // no signature verification
  res.sendStatus(200);
});
`,
    }, {
      billing: { active: true, evidence: ['dependency:stripe'] },
    });
    const findings = analyzeBillingSurface(graph);
    const unsigned = findings.find((f: Finding) => f.ruleId === 'berry:billing-unsigned-webhook');
    expect(unsigned).toBeDefined();
    expect(unsigned!.severity).toBe('critical');
    expect(unsigned!.path).toBe('src/webhook.ts');
  });

  it('flags raw-body ordering hazard', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-billing-order-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/app.ts': `
const express = require('express');
const app = express();
app.use(express.json());
app.post('/webhook', (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, sig, secret);
  res.sendStatus(200);
});
`,
    }, {
      billing: { active: true, evidence: ['dependency:stripe'] },
    });
    const findings = analyzeBillingSurface(graph);
    const order = findings.find((f: Finding) => f.ruleId === 'berry:billing-rawbody-order');
    expect(order).toBeDefined();
    expect(order!.severity).toBe('high');
  });

  it('flags missing idempotency', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-billing-idem-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/webhook.ts': `
app.post('/webhook', (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, sig, secret);
  res.sendStatus(200);
});
`,
    }, {
      billing: { active: true, evidence: ['dependency:stripe'] },
    });
    const findings = analyzeBillingSurface(graph);
    const idem = findings.find((f: Finding) => f.ruleId === 'berry:billing-missing-idempotency');
    expect(idem).toBeDefined();
    expect(idem!.severity).toBe('high');
  });

  it('flags client-trusted pricing', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-billing-price-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/checkout.ts': `
const config = { unit_amount: req.body.unit_amount, plan: body.plan };
`,
    }, {
      billing: { active: true, evidence: ['dependency:stripe'] },
    });
    const findings = analyzeBillingSurface(graph);
    const price = findings.find((f: Finding) => f.ruleId === 'berry:billing-client-trusted-price');
    expect(price).toBeDefined();
    expect(price!.severity).toBe('critical');
  });

  it('returns empty when billing inactive', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-billing-off-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/webhook.ts': 'app.post("/webhook", (req, res) => {});',
    });
    expect(analyzeBillingSurface(graph)).toEqual([]);
  });
});

describe('analyzeAiLlmSurface', () => {
  it('flags LLM call without token cap', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-ai-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/ai.ts': `
import { GoogleGenerativeAI } from '@google/genai';
const model = genAI.getGenerativeModel({ model: 'gemini-pro' });
const result = model.generateContent(prompt);
`,
    }, {
      aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
    });
    const findings = analyzeAiLlmSurface(graph);
    const tokenCap = findings.find((f: Finding) => f.ruleId === 'berry:ai-unbounded-tokens');
    expect(tokenCap).toBeDefined();
    expect(tokenCap!.severity).toBe('medium');
  });

  it('flags AI route without rate limit', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-ai-route-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/route.ts': `
app.post('/ai', async (req, res) => {
  const result = await model.generateContent(prompt);
  res.json(result);
});
`,
    }, {
      aiLlm: { active: true, evidence: ['dependency:@google/genai'] },
    });
    const findings = analyzeAiLlmSurface(graph);
    const ratelimit = findings.find((f: Finding) => f.ruleId === 'berry:ai-route-no-ratelimit');
    expect(ratelimit).toBeDefined();
    expect(ratelimit!.severity).toBe('high');
  });

  it('returns empty when aiLlm inactive', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-ai-off-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/ai.ts': 'const x = 1;',
    });
    expect(analyzeAiLlmSurface(graph)).toEqual([]);
  });
});

describe('analyzeMcpSurface', () => {
  it('flags stdio stdout pollution', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-mcp-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/server.ts': `
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
const transport = new StdioServerTransport();
console.log('starting server');
`,
    }, {
      mcp: { active: true, evidence: ['dependency:@modelcontextprotocol/sdk'] },
    });
    const findings = analyzeMcpSurface(graph);
    const pollution = findings.find((f: Finding) => f.ruleId === 'berry:mcp-stdio-stdout-pollution');
    expect(pollution).toBeDefined();
    expect(pollution!.severity).toBe('high');
  });

  it('flags unauthenticated 0.0.0.0 bind', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-mcp-bind-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/server.ts': `
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
const transport = new StdioServerTransport();
server.listen(0, '0.0.0.0');
`,
    }, {
      mcp: { active: true, evidence: ['dependency:@modelcontextprotocol/sdk'] },
    });
    const findings = analyzeMcpSurface(graph);
    const bind = findings.find((f: Finding) => f.ruleId === 'berry:mcp-unauthenticated-bind');
    expect(bind).toBeDefined();
    expect(bind!.severity).toBe('critical');
  });

  it('returns empty when mcp inactive', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-mcp-off-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/server.ts': 'const x = 1;',
    });
    expect(analyzeMcpSurface(graph)).toEqual([]);
  });
});

describe('analyzeAuthSurface', () => {
  it('flags CORS wildcard + credentials', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-auth-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/app.ts': `
app.use(cors({ origin: '*', credentials: true }));
`,
    }, {
      publicWeb: { active: true, evidence: ['dependency:express'] },
    });
    const res = analyzeAuthSurface(graph);
    const cors = res.findings.find((f: Finding) => f.ruleId === 'berry:auth-cors-wildcard-credentials');
    expect(cors).toBeDefined();
    expect(cors!.severity).toBe('high');
    expect(res.assessed).toBe(true);
  });

  it('flags hardcoded JWT secret', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-auth-jwt-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/auth.ts': `
const JWT_SECRET = process.env.JWT_SECRET || 'fallback-secret-12345';
`,
    }, {
      authDb: { active: true, evidence: ['dependency:jsonwebtoken'] },
    });
    const res = analyzeAuthSurface(graph);
    const jwt = res.findings.find((f: Finding) => f.ruleId === 'berry:auth-weak-jwt-secret');
    expect(jwt).toBeDefined();
    expect(jwt!.severity).toBe('critical');
  });

  it('flags disabled TLS', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-auth-tls-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/client.ts': `
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
`,
    }, {
      authDb: { active: true, evidence: ['dependency:axios'] },
    });
    const res = analyzeAuthSurface(graph);
    const tls = res.findings.find((f: Finding) => f.ruleId === 'berry:auth-tls-disabled');
    expect(tls).toBeDefined();
    expect(tls!.severity).toBe('high');
  });

  it('does not flag identifiers ending in Verify assigned false', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-auth-tls-fp-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/parser.ts': `
let seenJsonParserWithoutVerify = false;
`,
    }, {
      authDb: { active: true, evidence: ['dependency:axios'] },
    });
    const res = analyzeAuthSurface(graph);
    expect(res.findings.filter((f: Finding) => f.ruleId === 'berry:auth-tls-disabled')).toEqual([]);
  });

  it('returns empty when no auth surfaces', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-auth-off-'));
    tempDirs.push(dir);
    const graph = writeGraph(dir, {
      'src/app.ts': 'const x = 1;',
    });
    const res = analyzeAuthSurface(graph);
    expect(res.findings).toEqual([]);
    expect(res.assessed).toBe(false);
  });
});
