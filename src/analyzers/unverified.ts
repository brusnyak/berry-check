/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { CapabilityGraph, RuntimeReminder, UnverifiedCheck } from '../types.ts';

export function collectBaselineUnverifiedChecks(
  graph: CapabilityGraph,
  scope: 'diff' | 'full'
): { unverifiedChecks: UnverifiedCheck[]; runtimeReminders: RuntimeReminder[] } {
  const unverifiedChecks: UnverifiedCheck[] = [];
  const runtimeReminders: RuntimeReminder[] = [];

  if (!graph.isGitRepo && scope === 'diff') {
    unverifiedChecks.push({
      id: 'UNV-NO-GIT-DIFF',
      check: 'Git Diff Scoping',
      category: 'Operations & Distribution',
      reason: 'Target directory is not a git repository; --diff fell back to walking all workspace files.',
      howToVerify: 'Initialize git (`git init`) or run with `--full` (default).',
      source: 'context',
    });
  }

  if (graph.surfaces.billing.active) {
    runtimeReminders.push({
      id: 'REM-BILLING-LIVE-WEBHOOK',
      check: 'Live Payment Provider Webhook Delivery & Secret Rotation',
      category: 'Billing & Revenue Integrity',
      reason: 'Static analysis cannot confirm live-mode webhook signing secrets and retry endpoints in Stripe/Paddle.',
      howToVerify: 'stripe trigger checkout.session.completed',
      source: 'surface:billing',
    });
  }

  if (graph.surfaces.authDb.active) {
    runtimeReminders.push({
      id: 'REM-DB-APPLIED-RLS',
      check: 'Live Database Row-Level Security & Migration Rollback',
      category: 'Database & Data Safety',
      reason: 'Static inspection cannot verify that RLS policies are applied and enforce cross-tenant isolation in the live DB.',
      howToVerify: 'Run cross-tenant integration tests with two distinct user JWTs against staging DB.',
      source: 'surface:authDb',
    });
  }

  if (graph.surfaces.aiLlm.active) {
    runtimeReminders.push({
      id: 'REM-AI-RUNTIME-ABUSE',
      check: 'Provider Spend Caps & Live Rate-Limit Load Verification',
      category: 'AI Cost & Agent Safety',
      reason: 'Static analysis cannot verify cloud billing hard-caps or distributed rate-limiter behavior under concurrent load.',
      howToVerify: 'Verify monthly hard spend limits in AI provider console and load-test AI routes.',
      source: 'surface:aiLlm',
    });
  }

  return { unverifiedChecks, runtimeReminders };
}
