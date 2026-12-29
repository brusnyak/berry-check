/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'warning';

export type Verdict = 'GO' | 'CONDITIONAL GO' | 'NO-GO' | 'ERROR';

export type OutputFormat = 'pretty' | 'json' | 'markdown' | 'sarif' | 'agent';

export type ExecutionClass = 'static-read' | 'code-exec' | 'network-probe';

export type LicenseTier = 'permissive' | 'copyleft-cli' | 'source-available-local-only';

export type LicenseCategory =
  | 'permissive'
  | 'copyleft-cli-subprocess'
  | 'source-available-local-only';

export type LicensePolicy = 'local-byo' | 'oss-only';

export type SurfaceName =
  | 'billing'
  | 'aiLlm'
  | 'mcp'
  | 'authDb'
  | 'publicWeb'
  | 'cliPackage';

export interface SurfaceSignal {
  active: boolean;
  evidence: string[];
}

export interface CapabilityGraph {
  rootDir: string;
  isGitRepo: boolean;
  languages: string[];
  frameworks: string[];
  packageManagers: string[];
  surfaces: Record<SurfaceName, SurfaceSignal>;
  workspaces?: string[];
  manifests: {
    packageJson?: Record<string, unknown>;
    pyprojectToml?: string;
    requirementsTxt?: string;
    goMod?: string;
    cargoToml?: string;
    cargoLock?: string;
    serverJson?: Record<string, unknown>;
    mcpJson?: Record<string, unknown>;
    envExample?: string;
  };
  hasContainersOrIaC?: boolean;
  ci?: {
    workflowFiles: string[];
    cargoCheck?: boolean;
    cargoClippy?: boolean;
    cargoTest?: boolean;
    cargoBuild?: boolean;
    cargoFmtCheck?: boolean;
  };
  allFiles: string[];
  targetFiles: string[];
  diffHunks: Map<string, string>;
  reverseImports?: Map<string, string[]>;
  astScopeOnly?: boolean;
  fileCache?: Map<string, string>;
}

export type ResolutionTier = 'builtin' | 'local' | 'cache' | 'fallback' | 'missing';

export type AdapterOutcome = 'ok' | 'failed' | 'offline' | 'skipped';

export type CoverageSlot =
  | 'secrets'
  | 'sast-taint'
  | 'sca-lockfile'
  | 'iac'
  | 'privacy-dataflow'
  | 'mcp-security'
  | 'js-readiness'
  | 'typecheck'
  | 'tests'
  | 'ai-eval';

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  category: string;
  severity: Severity;
  confidence: number;
  path: string;
  line: number;
  endLine?: number;
  snippet?: string;
  findingClass: string;
  dedupKey: string;
  detectedBy: string[];
  remediation: string;
  surface?: SurfaceName;
  cwe?: string;
  owasp?: string[];
  evidenceChain?: string[];
  rootCauseKey?: string;
  exactFix?: string;
}

export interface UnverifiedCheck {
  id: string;
  check: string;
  category: string;
  reason: string;
  howToVerify: string;
  source: string;
}

export interface BerryConfig {
  version?: string;
  failOn?: Exclude<Severity, 'warning'>;
  strict?: boolean;
  licensePolicy?: LicensePolicy;
  allowNpx?: boolean;
  opengrepConfig?: string;
  ignore?: string[];
  timeouts?: Record<string, number>;
  adapters?: Record<string, boolean>;
  surfaces?: Partial<Record<SurfaceName, boolean>>;
  languages?: string[];
  rules?: {
    disable?: string[];
  };
}

export interface CliOptions {
  command:
    | 'scan'
    | 'check-files'
    | 'doctor'
    | 'init'
    | 'explain'
    | 'rules'
    | 'adapters'
    | 'plan'
    | 'roast'
    | 'mcp'
    | 'probe'
    | 'overview'
    | 'help'
    | 'version';
  targetDir: string;
  checkFiles?: string[];
  explainRuleId?: string;
  planSpecPath?: string;
  opengrepConfig?: string;
  scope: 'diff' | 'full';
  failOn: Exclude<Severity, 'warning'>;
  format: OutputFormat;
  strict: boolean;
  exec: boolean;
  allowNpx: boolean;
  /** True when --allow-npx/--no-allow-npx was passed explicitly (beats config/env). */
  allowNpxExplicit?: boolean;
  ossOnly: boolean;
  auditPack: boolean;
  auditPackDir: string;
  aiReview: boolean;
  quiet: boolean;
  offline?: boolean;
  noDownload?: boolean;
  refreshPins?: boolean;
  includeDev?: boolean;
  baselinePath?: string;
  writeBaselinePath?: string;
  roastRepro?: boolean;
  initAgent?: 'claude' | 'cursor' | 'codex' | 'all';
  initHooks?: boolean;
  initCi?: boolean;
  initMcp?: boolean;
  initChecklist?: boolean;
  adapters?: string[];
  categories?: string[];
  probeUrl?: string;
  checkly?: boolean;
  fixPlan?: boolean;
  overview?: string;
  compact?: boolean;
  sbom?: string;
}

export type PlanSurface = SurfaceName | 'supplyChain' | 'egress' | 'iacContainer';

export interface PlanInvariant {
  id: string;
  surface: PlanSurface;
  category: string;
  severity: Exclude<Severity, 'warning'>;
  assertion: string;
  targetHints: string[];
  verifier: string;
  status?: 'satisfied' | 'violated' | 'unverified';
  verificationStrength?: 'ast-proven' | 'taint' | 'adapter' | 'heuristic' | 'unverified';
  verificationBasis?: string;
}

export interface PlanContract {
  version: '1.0.0';
  specFile: string;
  specHash: string;
  generatedAt: string;
  detectedPlanSurfaces: string[];
  repoLanguages: string[];
  repoFrameworks: string[];
  invariants: PlanInvariant[];
}

export interface RoastHygieneIssue {
  id: string;
  severity: 'high' | 'medium' | 'low';
  kind: 'negation-conflict' | 'ambiguous-claim' | 'missing-threshold' | 'external-path' | 'orphan-rule' | 'license-conflict';
  message: string;
  evidence?: string;
}

export interface RoastCoverageEntry {
  invariantId: string;
  surface: PlanSurface;
  verifiable: boolean;
  strength: 'ast-proven' | 'taint' | 'adapter' | 'heuristic' | 'unverified';
  basis: string;
  missingTools: string[];
}

export interface RoastReproResult {
  fixtureId: string;
  invariantId: string;
  ruleId: string;
  polarity: 'positive' | 'negative';
  expectedDetected: boolean;
  actualDetected: boolean;
  passed: boolean;
  skipped?: boolean;
  skippedReason?: string;
  durationMs: number;
}

export interface RoastReport {
  tool: 'berry-check';
  version: string;
  specFile: string;
  specHash: string;
  timestamp: string;
  verdict: 'VERIFIED' | 'GAPS FOUND' | 'CONTRADICTIONS FOUND';
  exitCode: 0 | 1;
  detectedPlanSurfaces: string[];
  repoLanguages: string[];
  hygieneIssues: RoastHygieneIssue[];
  coverage: RoastCoverageEntry[];
  reproRan: boolean;
  reproResults: RoastReproResult[];
  summary: {
    hygieneIssues: number;
    verifiableInvariants: number;
    unverifiedInvariants: number;
    reproPassed: number;
    reproFailed: number;
    reproSkipped: number;
  };
}

export interface AdapterCatalogEntry {
  id: string;
  name: string;
  binary: string;
  repo: string;
  license: string;
  licenseTier: LicenseTier;
  licenseCategory?: LicenseCategory;
  saasAllowed: boolean;
  domain: string;
  outputFlags: string;
  executionClass: ExecutionClass;
  supportsDiff: boolean;
  implemented: boolean;
  npxCommand?: string;
  fallbackCommands?: string[];
  installCommand?: string;
  notes: string;
}

export interface AdapterStatus {
  id: string;
  name: string;
  binary: string;
  license: string;
  licenseTier: LicenseTier;
  licenseCategory?: LicenseCategory;
  available: boolean;
  resolutionTier?: ResolutionTier;
  outcome?: AdapterOutcome;
  coverageSlot?: CoverageSlot;
  resolvedPath?: string;
  version?: string;
  executionClass: ExecutionClass;
  importance: 'required' | 'recommended' | 'optional';
  applicable: boolean;
  ran: boolean;
  skippedReason?: string;
  durationMs?: number;
  findingsCount?: number;
  category?: string;
  emitsCategories?: string[];
  assessedCategories?: string[];
}

export interface CategoryScore {
  category: string;
  score: number | null;
  status: 'clean' | 'findings' | 'n/a' | 'not assessed';
  findingsCount: number;
  blockingCount: number;
  toolsUsed?: string[];
}

export interface RuntimeReminder {
  id: string;
  check: string;
  category: string;
  reason: string;
  howToVerify: string;
  source: string;
}

export interface ScanReport {
  tool: 'berry-check';
  version: string;
  timestamp: string;
  durationMs: number;
  targetDir: string;
  scope: 'diff' | 'full';
  failOn: Exclude<Severity, 'warning'>;
  strict: boolean;
  licensePolicy: LicensePolicy;
  verdict: Verdict;
  exitCode: 0 | 1 | 2;
  capabilities: {
    isGitRepo: boolean;
    languages: string[];
    frameworks: string[];
    packageManagers: string[];
    ci?: {
      workflowFiles: string[];
      cargoCheck?: boolean;
      cargoClippy?: boolean;
      cargoTest?: boolean;
      cargoBuild?: boolean;
      cargoFmtCheck?: boolean;
    };
    activeSurfaces: Record<SurfaceName, string[]>;
    filesScanned: number;
  };
  categories: CategoryScore[];
  adapters: AdapterStatus[];
  summary: {
    totalFindings: number;
    bySeverity: Record<Severity, number>;
    blockingCount: number;
    warningCount: number;
    unverifiedCount: number;
    runtimeRemindersCount: number;
    deduplicatedCount: number;
    suppressedCount?: number;
    /** Mean of assessed category scores; null when nothing was assessed. */
    overallScore?: number | null;
  };
  findings: Finding[];
  unverifiedChecks: UnverifiedCheck[];
  runtimeReminders: RuntimeReminder[];
  planContract?: {
    path: string;
    satisfied: number;
    violated: number;
    unverified: number;
    invariants?: PlanInvariant[];
  };
  auditPackPath?: string;
  aiReview?: string;
  sbom?: { format: string; output: string };
}

export interface AdapterRunResult {
  adapterId: string;
  findings: Finding[];
  unverifiedChecks: UnverifiedCheck[];
  status: AdapterStatus;
}

export interface AdapterDescriptor {
  id: string;
  name: string;
  binary: string;
  altBinaries?: string[];
  builtin?: boolean;
  coverageSlot?: CoverageSlot;
  license: string;
  licenseTier: LicenseTier;
  executionClass: ExecutionClass;
  supportsDiff: boolean;
  defaultTimeoutMs: number;
  category: string;
  emitsCategories?: string[];
  npxCommand?: string;
  fallbackCommands?: string[];
  installCommand?: string;
  installHint: string;
  isApplicable: (graph: CapabilityGraph) => boolean;
  isRequired?: (graph: CapabilityGraph) => boolean;
  run: (
    graph: CapabilityGraph,
    config: BerryConfig,
    options: CliOptions
  ) => Promise<AdapterRunResult>;
}


