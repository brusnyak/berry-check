/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { getOrBuildJsGraph } from '../ast/jsGraph.ts';
import { readCachedText } from '../context.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

function findLineNumber(content: string, regex: RegExp): number {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (regex.test(lines[i])) return i + 1;
  }
  return 1;
}

function hasSignatureVerification(content: string): boolean {
  return /constructEvent|constructEventAsync|webhooks\.verify|verifyWebhook|timingSafeEqual|Stripe-Signature/i.test(
    content
  );
}

function hasDelegatedVerifiedHandler(
  relFile: string,
  content: string,
  graph: CapabilityGraph,
  verifiedFiles: Map<string, boolean>
): boolean {
  const importRe = /import\s+(?:\{([^}]+)\}|([A-Za-z_$][\w$]*))\s+from\s+['"](\.[^'"]+)['"]/g;
  let match: RegExpExecArray | null;
  while ((match = importRe.exec(content)) !== null) {
    const rawNames = (match[1] ?? match[2] ?? '')
      .split(',')
      .map((part) => part.trim().split(/\s+as\s+/i).pop()?.trim() ?? '')
      .filter(Boolean);
    const importSpec = match[3];
    const baseDir = path.posix.dirname(relFile.replace(/\\/g, '/'));
    const rawTarget = path.posix.normalize(path.posix.join(baseDir, importSpec));
    const candidates = [
      rawTarget,
      `${rawTarget}.ts`,
      `${rawTarget}.tsx`,
      `${rawTarget}.js`,
      `${rawTarget}.mjs`,
      rawTarget.replace(/\.js$/, '.ts'),
      `${rawTarget}/index.ts`,
      `${rawTarget}/index.js`,
    ];

    let targetVerified = false;
    for (const cand of candidates) {
      if (verifiedFiles.has(cand)) {
        targetVerified = Boolean(verifiedFiles.get(cand));
        if (targetVerified) break;
      } else {
        const text = readCachedText(graph, cand);
        if (text !== null) {
          const ok = hasSignatureVerification(text);
          verifiedFiles.set(cand, ok);
          if (ok) {
            targetVerified = true;
            break;
          }
        }
      }
    }

    if (targetVerified && rawNames.length > 0) {
      const mountsImported = rawNames.some((name) =>
        new RegExp(`(?:post|use)\\s*\\([^;\\n]*\\b${name}\\b`, 'i').test(content)
      );
      if (mountsImported) return true;
    }
  }
  return false;
}

export function analyzeBillingSurface(graph: CapabilityGraph): Finding[] {
  if (!graph.surfaces.billing.active) return [];
  const findings: Finding[] = [];
  const jsGraph = getOrBuildJsGraph(graph);

  const codeFiles = graph.targetFiles.filter((f) => /\.(ts|tsx|js|jsx|mjs|py|go)$/i.test(f));
  const allCodeFiles = graph.allFiles.filter((f) => /\.(ts|tsx|js|jsx|mjs|py|go|sql)$/i.test(f));

  const webhookFiles: Array<{ file: string; content: string }> = [];
  const verifiedFiles = new Map<string, boolean>();
  let hasIdempotencyPattern = false;
  let hasCheckoutCompleted = false;
  let hasSubscriptionLifecycle = false;

  for (const rel of allCodeFiles) {
    const content = readCachedText(graph, rel);
    if (!content) continue;
    verifiedFiles.set(rel.replace(/\\/g, '/'), hasSignatureVerification(content));

    if (
      /webhook/i.test(rel) ||
      /stripe.*webhook|constructEvent|Stripe-Signature|paddle.*webhook|polar.*webhook/i.test(content) ||
      (/stripe\.(?:charges|paymentIntents|checkout|billing)\./i.test(content) &&
        /(?:event|webhook|payload|req\.body|request\.body)/i.test(content))
    ) {
      webhookFiles.push({ file: rel, content });
    }
    if (/processed_stripe_events|stripe_events|event\.id|idempotency|ON CONFLICT\s*\(\s*event_id/i.test(content)) {
      hasIdempotencyPattern = true;
    }
    if (/checkout\.session\.completed/i.test(content)) {
      hasCheckoutCompleted = true;
    }
    if (/customer\.subscription\.(updated|deleted)|invoice\.payment_failed|past_due/i.test(content)) {
      hasSubscriptionLifecycle = true;
    }
  }

  const emittedRawBodyKeys = new Set<string>();

  for (const { file, content } of webhookFiles) {
    const normFile = file.replace(/\\/g, '/');
    const isTarget = codeFiles.includes(file) || graph.targetFiles.length === graph.allFiles.length;
    const mod = jsGraph.modules.get(normFile);
    const mounts = jsGraph.routerMounts.get(normFile) ?? [];

    // 1. Missing signature verification
    if (isTarget) {
      const hasSigVerify =
        hasSignatureVerification(content) ||
        hasDelegatedVerifiedHandler(file, content, graph, verifiedFiles);
      // Stripe signature verification requires the raw request body; a webhook
      // that parses the body as JSON (or never preserves it via express.raw()
      // / express.json({ verify })) cannot actually verify the signature at
      // runtime, so it counts as unsigned even when constructEvent() is called.
      const hasRawBody = /express\.raw\s*\(|verify\s*:|rawBody/i.test(content);
      if ((!hasSigVerify || !hasRawBody) && /post\(|app\.post|router\.post|export\s+async\s+function\s+POST|@app\.post|@router\.post/i.test(content)) {
        const line = findLineNumber(content, /app\.post|router\.post|export\s+async\s+function\s+POST|@app\.post|@router\.post|post\(/i);
        findings.push({
          id: `BILL-001-${file}:${line}`,
          ruleId: 'berry:billing-unsigned-webhook',
          title: 'Billing webhook handler lacks cryptographic signature verification',
          description: `Webhook handler in ${file} processes billing events without verifying the provider signature (e.g. stripe.webhooks.constructEvent).`,
          category: 'Billing & Revenue Integrity',
          severity: 'critical',
          confidence: 0.92,
          path: file,
          line,
          findingClass: 'billing-unsigned-webhook',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Verify the raw request body against the provider signature header (Stripe-Signature) before parsing or trusting event data.',
          surface: 'billing',
        });
      }
    }

    // 2a. Single-file Express/Fastify JSON body parser ordering hazard
    if (isTarget && /express\.json\s*\(|bodyParser\.json\s*\(/i.test(content) && /constructEvent/i.test(content)) {
      const jsonLine = findLineNumber(content, /express\.json\s*\(|bodyParser\.json\s*\(/i);
      const webhookLine = findLineNumber(content, /constructEvent/i);
      const usesRawOrVerify = /express\.raw|verify\s*:|rawBody/i.test(content);
      if (jsonLine < webhookLine && !usesRawOrVerify) {
        const key = `${file}:${jsonLine}`;
        emittedRawBodyKeys.add(key);
        findings.push({
          id: `BILL-002-${file}:${jsonLine}`,
          ruleId: 'berry:billing-rawbody-order',
          title: 'JSON body parser mounted before Stripe raw-body webhook verification',
          description: `express.json() runs at line ${jsonLine} before constructEvent() at line ${webhookLine} without preserving rawBody, invalidating Stripe signatures at runtime.`,
          category: 'Billing & Revenue Integrity',
          severity: 'high',
          confidence: 0.88,
          path: file,
          line: jsonLine,
          findingClass: 'billing-rawbody-order',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Mount express.raw({ type: "application/json" }) on the webhook route before global express.json(), or capture rawBody in express.json({ verify }).',
          surface: 'billing',
        });
      }
    }

    // 2b. Cross-file AST mount ordering (e.g. server.ts mounts webhook router after app.use(express.json()))
    if (mod?.usesConstructEvent) {
      for (const mount of mounts) {
        if (!mount.precedesJsonWithoutVerify) continue;
        const parentIsTarget =
          isTarget ||
          codeFiles.includes(mount.parentFile) ||
          graph.targetFiles.length === graph.allFiles.length;
        if (!parentIsTarget) continue;
        const key = `${mount.parentFile}:${mount.event.line}`;
        if (emittedRawBodyKeys.has(key)) continue;
        emittedRawBodyKeys.add(key);
        const constructLine = mod.constructEventLines[0] ?? 1;
        findings.push({
          id: `BILL-002-XFILE-${mount.parentFile}:${mount.event.line}`,
          ruleId: 'berry:billing-rawbody-order',
          title: 'Global JSON parser mounted before cross-file Stripe webhook router',
          description: `${mount.parentFile}:${mount.event.line} mounts ${file} after express.json() without verify/rawBody preservation before constructEvent() runs in ${file}:${constructLine}.`,
          category: 'Billing & Revenue Integrity',
          severity: 'high',
          confidence: 0.92,
          path: mount.parentFile,
          line: mount.event.line,
          findingClass: 'billing-rawbody-order',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: `Mount express.raw({ type: "application/json" }) on ${mount.event.pathPrefix ?? 'the webhook route'} in ${mount.parentFile} before app.use(express.json()), or capture req.rawBody via verify.`,
          exactFix: `Move \`app.use(${mount.event.pathPrefix ? `'${mount.event.pathPrefix}', ` : ''}express.raw({ type: 'application/json' }), webhookRouter)\` above \`app.use(express.json())\` in ${mount.parentFile}.`,
          evidenceChain: [
            `${mount.parentFile}: app.use(express.json()) registered without verify callback`,
            `${mount.parentFile}:${mount.event.line} mounts ${file}${mount.event.pathPrefix ? ` at "${mount.event.pathPrefix}"` : ''}`,
            `${file}:${constructLine} calls constructEvent() expecting unparsed raw body`,
          ],
          surface: 'billing',
        });
      }
    }
  }

  // 3. Missing idempotency inbox across webhook handlers
  if (webhookFiles.length > 0 && !hasIdempotencyPattern) {
    const first = webhookFiles[0];
    findings.push({
      id: `BILL-003-${first.file}:1`,
      ruleId: 'berry:billing-missing-idempotency',
      title: 'Billing webhook handler lacks event-ID idempotency deduplication',
      description: 'Payment providers guarantee at-least-once webhook delivery. No event.id inbox table or idempotency guard was detected.',
      category: 'Billing & Revenue Integrity',
      severity: 'high',
      confidence: 0.82,
      path: first.file,
      line: 1,
      findingClass: 'billing-missing-idempotency',
      dedupKey: '',
      detectedBy: ['berry-check'],
      remediation: 'Record processed event.id values in a unique DB constraint (INSERT ... ON CONFLICT DO NOTHING) before applying credits or entitlement changes.',
      surface: 'billing',
    });
  }

  // 4. Incomplete subscription lifecycle
  if (hasCheckoutCompleted && !hasSubscriptionLifecycle) {
    const first = webhookFiles[0] ?? { file: graph.targetFiles[0] ?? '.' };
    findings.push({
      id: `BILL-004-${first.file}:1`,
      ruleId: 'berry:billing-incomplete-lifecycle',
      title: 'Checkout handler detected without subscription cancellation/renewal lifecycle events',
      description: 'Handled checkout.session.completed without customer.subscription.updated, customer.subscription.deleted, or invoice.payment_failed. Churned or past_due users may keep permanent free access.',
      category: 'Billing & Revenue Integrity',
      severity: 'high',
      confidence: 0.84,
      path: first.file,
      line: 1,
      findingClass: 'billing-incomplete-lifecycle',
      dedupKey: '',
      detectedBy: ['berry-check'],
      remediation: 'Handle customer.subscription.updated, customer.subscription.deleted, and invoice.payment_failed to revoke entitlements on cancellation or unpaid invoices.',
      surface: 'billing',
    });
  }

  // 5. Client-trusting pricing or credit grants (AST destructuring/aliasing + direct inline)
  for (const rel of codeFiles) {
    const normRel = rel.replace(/\\/g, '/');
    const astBillingLines = new Set<number>();
    const mod = jsGraph.modules.get(normRel);
    if (mod) {
      for (const hit of mod.taintHits) {
        if (hit.rule !== 'billing-price') continue;
        astBillingLines.add(hit.line);
        findings.push({
          id: `BILL-005-AST-${rel}:${hit.line}`,
          ruleId: 'berry:billing-client-trusted-price',
          title: 'Client-supplied price, amount, or credit value flows into billing/charge call',
          description:
            hit.detail ??
            `Server code at ${rel}:${hit.line} passes destructured/aliased client request pricing directly into a billing call.`,
          category: 'Billing & Revenue Integrity',
          severity: 'critical',
          confidence: 0.94,
          path: rel,
          line: hit.line,
          snippet: hit.snippet,
          findingClass: 'billing-client-trusted-price',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Look up canonical prices, plans, and credit amounts from a server-side allowlist or Stripe Price ID mapping—never trust client payloads.',
          evidenceChain: hit.evidenceChain,
          surface: 'billing',
        });
      }
    }

    const content = readCachedText(graph, rel);
    if (!content) continue;
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (astBillingLines.has(i + 1)) continue;
      const lineTxt = lines[i];
      if (
        /(?:unit_amount|amount|price|credits|plan|tier)\s*:\s*(?:req\.body|body|payload|input)\.(?:unit_amount|amount|price|credits|plan|tier)/i.test(
          lineTxt
        )
      ) {
        findings.push({
          id: `BILL-005-${rel}:${i + 1}`,
          ruleId: 'berry:billing-client-trusted-price',
          title: 'Client-supplied price, amount, or credit value used directly on server',
          description: `Server code at ${rel}:${i + 1} trusts price/amount/credits directly from client request payload.`,
          category: 'Billing & Revenue Integrity',
          severity: 'critical',
          confidence: 0.9,
          path: rel,
          line: i + 1,
          snippet: lineTxt.trim().slice(0, 160),
          findingClass: 'billing-client-trusted-price',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Look up canonical prices, plans, and credit amounts from a server-side allowlist or Stripe Price ID mapping—never trust client payloads.',
          surface: 'billing',
        });
      }
    }
  }

  return findings;
}
