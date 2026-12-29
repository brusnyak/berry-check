/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Shared TypeScript interfaces for the `berry-check overview` command.
 * Covers business, development, marketing, and overall assessment shapes.
 */

import type { Finding, Severity } from '../types.ts';

export interface SurfaceOverview {
  name: string;
  active: boolean;
  evidence: string[];
  riskLevel: 'none' | 'low' | 'medium' | 'high';
  riskReason: string;
}

export interface BusinessRisk {
  ruleId: string;
  title: string;
  severity: Severity;
  path: string;
  line: number;
  remediation: string;
}

export interface BusinessOverview {
  summary: string;
  surfaces: SurfaceOverview[];
  monetization: string[];
  risks: BusinessRisk[];
  revenueExposure: 'low' | 'medium' | 'high';
}

interface TestSignal {
  hasTests: boolean;
  runners: string[];
  testFiles: number;
}

export interface DevelopmentOverview {
  summary: string;
  languages: string[];
  frameworks: string[];
  packageManagers: string[];
  testInfrastructure: TestSignal;
  ci: { workflowFiles: string[]; hasCI: boolean; steps: string[] };
  codeQuality: {
    tsconfig: boolean;
    lintConfig: boolean;
    buildScript: boolean;
    distBuilt: boolean;
  };
  git: { lastCommit?: string; uncommittedChanges: boolean; branch?: string };
  dependencies: { count: number; notable: string[] };
}

export interface MarketingOverview {
  summary: string;
  positioning:
    | 'developer-tool'
    | 'end-user-app'
    | 'infrastructure'
    | 'library'
    | 'unknown';
  publicEntrypoint: boolean;
  cliPackage: boolean;
  dockerized: boolean;
  readme: boolean;
  license: string;
  targetAudience: string;
  discovery: string[];
  // Evidence-based signals (file-level, no network) for the content tier
  metadataCompleteness: {
    repository: boolean;
    homepage: boolean;
    bugs: boolean;
    license: boolean;
  };
  docsPresence: {
    changelog: boolean;
    contributing: boolean;
    security: boolean;
  };
  webSignals: {
    robotsTxt: boolean;
    sitemap: boolean;
    htmlEntrypoint: boolean;
  };
  // Heuristic/not-verified: the static overview cannot detect analytics
  // instrumentation; only the (unbuilt) probe ring can verify it.
  analyticsPresence: { present: boolean; verified: boolean };
}

export interface OverallAssessment {
  oneLiner: string;
  strengths: string[];
  concerns: string[];
  recommendations: string[];
}

export interface OverviewReport {
  tool: 'berry-check';
  version: string;
  timestamp: string;
  targetDir: string;
  business: BusinessOverview;
  development: DevelopmentOverview;
  marketing: MarketingOverview;
  overall: OverallAssessment;
}

// --- Agent-readable JSON schema: "berrycheck/overview/1" ---
// Returned by formatOverviewAgent. Keep this shape stable; consumers (agents,
// CI tooling) depend on the field names below.

export interface OverviewAgentRisk {
  ruleId: string;
  title: string;
  severity: Severity;
  path: string;
  line: number;
  /** `path:line`, ready to pass to `npx berry-check check-files <path>`. */
  where: string;
}

export interface OverviewAgentSurface {
  name: string;
  active: boolean;
  riskLevel: 'none' | 'low' | 'medium' | 'high';
  risks: OverviewAgentRisk[];
}

export interface OverviewAgentBusiness {
  summary: string;
  revenueExposure: 'low' | 'medium' | 'high';
  /** Per-surface risks (each risk appears under its matching surface). */
  surfaces: OverviewAgentSurface[];
  /** All native business risks with path:line + ruleId. */
  risks: OverviewAgentRisk[];
}

export interface OverviewAgentDevelopment {
  summary: string;
  languages: string[];
  frameworks: string[];
  packageManagers: string[];
  testInfrastructure: TestSignal;
  ci: { workflowFiles: string[]; hasCI: boolean };
  codeQuality: DevelopmentOverview['codeQuality'];
  git: DevelopmentOverview['git'];
  dependencies: DevelopmentOverview['dependencies'];
}

export interface OverviewAgentMarketing {
  summary: string;
  positioning: MarketingOverview['positioning'];
  publicEntrypoint: boolean;
  cliPackage: boolean;
  dockerized: boolean;
  readme: boolean;
  license: string;
  targetAudience: string;
  discovery: string[];
  metadataCompleteness: MarketingOverview['metadataCompleteness'];
  docsPresence: MarketingOverview['docsPresence'];
  webSignals: MarketingOverview['webSignals'];
  analyticsPresence: MarketingOverview['analyticsPresence'];
}

export interface OverviewAgentOverall {
  oneLiner: string;
  strengths: string[];
  concerns: string[];
  recommendations: string[];
}

export interface OverviewAgentUnverifiedCheck {
  id: string;
  check: string;
  reason: string;
  howToVerify: string;
  source: string;
}

export interface OverviewAgentReport {
  schema: 'berrycheck/overview/1';
  tool: 'berry-check';
  version: string;
  timestamp: string;
  targetDir: string;
  business: OverviewAgentBusiness;
  development: OverviewAgentDevelopment;
  marketing: OverviewAgentMarketing;
  overall: OverviewAgentOverall;
  unverifiedChecks: OverviewAgentUnverifiedCheck[];
  /** The overview command runs native analyzers only; the gate verdict is
   *  produced by `scan`, so the gate is not run here. */
  gate: 'not-run';
}

export { type TestSignal };
