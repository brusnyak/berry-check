/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { CapabilityGraph, UnverifiedCheck } from '../types.ts';

export function collectBaselineUnverifiedChecks(
  graph: CapabilityGraph,
  scope: 'diff' | 'full'
): UnverifiedCheck[] {
  const checks: UnverifiedCheck[] = [];

  if (!graph.isGitRepo && scope === 'diff') {
    checks.push({
      id: 'UNV-NO-GIT-DIFF',
      check: 'Git Diff Scoping',
      category: 'Execution Context',
      reason: 'Target directory is not a git repository; --diff fell back to walking all workspace files.',
      howToVerify: 'Initialize git (`git init`) or pass `--full` explicitly.',
      source: 'context',
    });
  }

  if (graph.surfaces.billing.active) {
    checks.push({
      id: 'UNV-BILLING-LIVE-WEBHOOK',
      check: 'Live Payment Provider Webhook Delivery & Secret Rotation',
      category: 'Billing & Revenue Integrity',
      reason: 'Static scanning cannot confirm that live-mode webhook signing secrets and retry endpoints are configured in Stripe/Paddle.',
      howToVerify: 'Run `stripe trigger checkout.session.completed` against staging and verify 200 OK + idempotent DB state.',
      source: 'surface:billing',
    });
  }

  if (graph.surfaces.authDb.active) {
    checks.push({
      id: 'UNV-DB-APPLIED-RLS',
      check: 'Live Database Row-Level Security & Migration Rollback',
      category: 'Database & Multi-Tenancy',
      reason: 'Static SQL inspection cannot verify that RLS policies are applied and enforce cross-tenant isolation in the live database.',
      howToVerify: 'Execute cross-tenant integration tests with two distinct user JWTs against staging Postgres/Supabase.',
      source: 'surface:authDb',
    });
  }

  if (graph.surfaces.aiLlm.active) {
    checks.push({
      id: 'UNV-AI-RUNTIME-ABUSE',
      check: 'Live LLM Rate-Limit Enforcement & Spend Alerting',
      category: 'AI Unit Economics & Safety',
      reason: 'Static analysis cannot verify provider billing hard-caps or Redis/edge rate-limiter enforcement under concurrent load.',
      howToVerify: 'Verify hard monthly spend limits in OpenAI/Anthropic/Google Cloud console and load-test AI route rate-limiters.',
      source: 'surface:aiLlm',
    });
  }

  return checks;
}
