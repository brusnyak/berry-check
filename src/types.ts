/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'warning';

export type Verdict = 'GO' | 'CONDITIONAL GO' | 'NO-GO' | 'ERROR';

export type OutputFormat = 'pretty' | 'json' | 'markdown' | 'sarif';

export type ExecutionClass = 'static-read' | 'code-exec' | 'network-probe';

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
  manifests: {
    packageJson?: Record<string, unknown>;
    pyprojectToml?: string;
    requirementsTxt?: string;
    serverJson?: Record<string, unknown>;
    mcpJson?: Record<string, unknown>;
    envExample?: string;
  };
  allFiles: string[];
  targetFiles: string[];
  diffHunks: Map<string, string>;
}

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
  ignore?: string[];
  timeouts?: Record<string, number>;
  adapters?: Record<string, boolean>;
  surfaces?: Partial<Record<SurfaceName, boolean>>;
  rules?: {
    disable?: string[];
  };
}

export interface CliOptions {
  command: 'scan' | 'doctor' | 'init' | 'help' | 'version';
  targetDir: string;
  scope: 'diff' | 'full';
  failOn: Exclude<Severity, 'warning'>;
  format: OutputFormat;
  strict: boolean;
  exec: boolean;
  auditPack: boolean;
  auditPackDir: string;
  aiReview: boolean;
  quiet: boolean;
}

export interface AdapterStatus {
  id: string;
  name: string;
  binary: string;
  available: boolean;
  resolvedPath?: string;
  version?: string;
  executionClass: ExecutionClass;
  importance: 'required' | 'recommended' | 'optional';
  applicable: boolean;
  ran: boolean;
  skippedReason?: string;
  durationMs?: number;
  findingsCount?: number;
}

export interface ScanReport {
  tool: 'berry-check';
  version: string;
  timestamp: string;
  targetDir: string;
  scope: 'diff' | 'full';
  failOn: Exclude<Severity, 'warning'>;
  strict: boolean;
  verdict: Verdict;
  exitCode: 0 | 1 | 2;
  capabilities: {
    isGitRepo: boolean;
    languages: string[];
    frameworks: string[];
    activeSurfaces: Record<SurfaceName, string[]>;
    filesScanned: number;
  };
  adapters: AdapterStatus[];
  summary: {
    totalFindings: number;
    bySeverity: Record<Severity, number>;
    blockingCount: number;
    warningCount: number;
    unverifiedCount: number;
    deduplicatedCount: number;
  };
  findings: Finding[];
  unverifiedChecks: UnverifiedCheck[];
  auditPackPath?: string;
  aiReview?: string;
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
  executionClass: ExecutionClass;
  supportsDiff: boolean;
  defaultTimeoutMs: number;
  category: string;
  installHint: string;
  isApplicable: (graph: CapabilityGraph) => boolean;
  isRequired?: (graph: CapabilityGraph) => boolean;
  run: (
    graph: CapabilityGraph,
    config: BerryConfig,
    options: CliOptions
  ) => Promise<AdapterRunResult>;
}
