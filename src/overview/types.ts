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

export { type TestSignal };
