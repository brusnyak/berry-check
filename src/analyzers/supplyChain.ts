/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Tier 1 supply-chain & CI workflow pinning analyzer:
 *   - Unpinned GitHub Actions (mutable tags vs 40-char commit SHA)
 *   - Pipe-to-shell remote execution (`curl | sh`, `wget | bash`)
 *   - Floating `npx --yes <pkg>` in package.json scripts & CI workflows
 *   - Missing lockfiles for runnable Node/Python/Go repos
 */

import { readCachedText } from '../context.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

const SHA_PIN_RE = /@[0-9a-f]{40}(?:\s|$|#)/i;
const MUTABLE_REF_RE = /@(main|master|latest|HEAD)(?:\s|$|#)/i;
const PIPE_TO_SHELL_RE = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i;
const INTEGRITY_CHECK_RE = /\b(?:sha256sum|sha512sum|shasum|gpg\s+--verify|checksum)\b/i;
const FLOATING_NPX_RE = /\bnpx\s+(?:--yes|-y)\s+((?:@[a-zA-Z0-9_.-]+\/)?[a-zA-Z0-9_.-]+(?:@[^\s"'`&;|]+)?)/g;

function isPinnedNpmToken(token: string): boolean {
  if (/@\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(token)) return true;
  return false;
}

export function analyzeSupplyChain(graph: CapabilityGraph): {
  findings: Finding[];
  assessedCategories: string[];
} {
  const findings: Finding[] = [];
  const assessed = new Set<string>();

  // 1. GitHub Actions workflows
  const workflows = graph.allFiles.filter((f) => /^\.github\/workflows\/.*\.ya?ml$/i.test(f));
  if (workflows.length > 0) {
    assessed.add('Operations & Distribution');
    assessed.add('Security & Secrets');
  }

  for (const wf of workflows) {
    const raw = readCachedText(graph, wf);
    if (!raw) continue;
    const lines = raw.split(/\r?\n/);
    const fileHasIntegrityCheck = INTEGRITY_CHECK_RE.test(raw);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;

      const usesMatch = line.match(/\buses:\s*['"]?([^\s'"#]+)['"]?/);
      if (usesMatch) {
        const ref = usesMatch[1];
        if (!ref.startsWith('./') && !ref.startsWith('docker://') && ref.includes('@')) {
          if (!SHA_PIN_RE.test(ref)) {
            const isMutableBranch = MUTABLE_REF_RE.test(ref);
            findings.push({
              id: `CI-ACTION-UNPINNED-${wf}:${i + 1}`,
              ruleId: 'berry:ci-unpinned-action',
              title: `GitHub Action "${ref}" is not pinned to a 40-char commit SHA`,
              description: `Workflow ${wf}:${i + 1} references mutable ref "${ref}". Tag/branch hijacking in a compromised action gains access to CI secrets and publish tokens.`,
              category: 'Operations & Distribution',
              severity: isMutableBranch ? 'high' : 'medium',
              confidence: 0.98,
              path: wf,
              line: i + 1,
              snippet: trimmed.slice(0, 160),
              findingClass: 'ci-unpinned-action',
              dedupKey: '',
              detectedBy: ['berry-check'],
              remediation: 'Pin `uses:` to the full 40-character commit SHA with a version comment (e.g. `actions/checkout@11bd7190... # v4.2.2`).',
              cwe: 'CWE-1357',
              owasp: ['ASI04:2026'],
            });
          }
        }
      }

      if (PIPE_TO_SHELL_RE.test(line) && !fileHasIntegrityCheck) {
        findings.push({
          id: `CI-PIPE-SH-${wf}:${i + 1}`,
          ruleId: 'berry:ci-pipe-to-shell',
          title: 'Remote script piped directly to shell without checksum verification',
          description: `${wf}:${i + 1} downloads and executes an unverified remote script via pipe-to-shell.`,
          category: 'Security & Secrets',
          severity: 'high',
          confidence: 0.96,
          path: wf,
          line: i + 1,
          snippet: trimmed.slice(0, 160),
          findingClass: 'ci-pipe-to-shell',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Download to a file, verify its SHA-256 checksum or GPG signature, then execute.',
          cwe: 'CWE-494',
          owasp: ['ASI04:2026'],
        });
      }

      FLOATING_NPX_RE.lastIndex = 0;
      let npxMatch: RegExpExecArray | null;
      while ((npxMatch = FLOATING_NPX_RE.exec(line)) !== null) {
        const pkg = npxMatch[1];
        if (!isPinnedNpmToken(pkg)) {
          findings.push({
            id: `CI-NPX-FLOAT-${wf}:${i + 1}-${pkg}`,
            ruleId: 'berry:supplychain-floating-npx',
            title: `CI workflow runs floating \`npx --yes ${pkg}\` without exact version pin`,
            description: `${wf}:${i + 1} auto-installs and executes unpinned package "${pkg}".`,
            category: 'Security & Secrets',
            severity: 'medium',
            confidence: 0.92,
            path: wf,
            line: i + 1,
            snippet: trimmed.slice(0, 160),
            findingClass: 'supplychain-floating-npx',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: `Pin "${pkg}" to an exact semver version or install it in the repo lockfile.`,
            cwe: 'CWE-829',
            owasp: ['ASI04:2026'],
          });
        }
      }
    }
  }

  // 2. Shell scripts & Dockerfiles for curl|sh / wget|bash
  const shellFiles = graph.targetFiles.filter(
    (f) => /(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|.*\.sh)$/i.test(f) && !/(?:^|\/)tests?\//i.test(f)
  );
  for (const rel of shellFiles) {
    const raw = readCachedText(graph, rel);
    if (!raw) continue;
    const fileHasIntegrityCheck = INTEGRITY_CHECK_RE.test(raw);
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (PIPE_TO_SHELL_RE.test(line) && !fileHasIntegrityCheck) {
        findings.push({
          id: `SC-PIPE-SH-${rel}:${i + 1}`,
          ruleId: 'berry:ci-pipe-to-shell',
          title: 'Remote script piped directly to shell without checksum verification',
          description: `${rel}:${i + 1} executes a remote download directly in a shell without verifying checksum/signature.`,
          category: 'Security & Secrets',
          severity: 'high',
          confidence: 0.95,
          path: rel,
          line: i + 1,
          snippet: trimmed.slice(0, 160),
          findingClass: 'ci-pipe-to-shell',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Download to a temporary file, verify its SHA-256 digest against a pinned hash, then run it.',
          cwe: 'CWE-494',
          owasp: ['ASI04:2026'],
        });
      }
    }
  }

  // 3. package.json scripts floating `npx --yes`
  const pkgJson = graph.manifests.packageJson;
  if (pkgJson && pkgJson.scripts && typeof pkgJson.scripts === 'object') {
    for (const [scriptName, cmdRaw] of Object.entries(pkgJson.scripts as Record<string, unknown>)) {
      if (typeof cmdRaw !== 'string') continue;
      FLOATING_NPX_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = FLOATING_NPX_RE.exec(cmdRaw)) !== null) {
        const pkg = m[1];
        if (!isPinnedNpmToken(pkg)) {
          findings.push({
            id: `PKG-NPX-FLOAT-${scriptName}-${pkg}`,
            ruleId: 'berry:supplychain-floating-npx',
            title: `package.json script "${scriptName}" uses unpinned \`npx --yes ${pkg}\``,
            description: `Script "${scriptName}" silently fetches and runs mutable package "${pkg}" without a version pin.`,
            category: 'Operations & Distribution',
            severity: 'medium',
            confidence: 0.9,
            path: 'package.json',
            line: 1,
            snippet: `"${scriptName}": "${cmdRaw.slice(0, 120)}"`,
            findingClass: 'supplychain-floating-npx',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: `Pin "${pkg}" to an exact version or add it as a devDependency locked in package-lock.json.`,
            cwe: 'CWE-829',
            owasp: ['ASI04:2026'],
          });
        }
      }
    }
  }

  // 4. Missing lockfiles for runnable repos with declared dependencies
  const hasAnyNodeDep = Boolean(
    pkgJson &&
      (Object.keys((pkgJson.dependencies as Record<string, unknown> | undefined) ?? {}).length > 0 ||
        Object.keys((pkgJson.devDependencies as Record<string, unknown> | undefined) ?? {}).length > 0)
  );
  const hasNodeLock = graph.allFiles.some((f) =>
    /^(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|bun\.lockb|npm-shrinkwrap\.json)$/.test(f)
  );
  const hasScripts = Boolean(
    pkgJson &&
      pkgJson.scripts &&
      typeof pkgJson.scripts === 'object' &&
      Object.keys(pkgJson.scripts as Record<string, unknown>).length > 0
  );
  const isRunnableNodeRepo = hasScripts || graph.isGitRepo || workflows.length > 0;
  if (hasAnyNodeDep && isRunnableNodeRepo && !hasNodeLock) {
    assessed.add('Operations & Distribution');
    findings.push({
      id: 'SC-NO-LOCKFILE-NODE',
      ruleId: 'berry:supplychain-missing-lockfile',
      title: 'Node.js repository has dependencies but no lockfile',
      description: 'package.json declares dependencies without a committed package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock. Builds are non-reproducible and exposed to transitive dependency drift.',
      category: 'Operations & Distribution',
      severity: 'low',
      confidence: 0.95,
      path: 'package.json',
      line: 1,
      findingClass: 'missing-lockfile:node',
      dedupKey: '',
      detectedBy: ['berry-check'],
      remediation: 'Generate and commit a lockfile (e.g. `npm install --package-lock-only` or `pnpm install`) and use `npm ci` in CI.',
      cwe: 'CWE-1395',
      owasp: ['ASI04:2026'],
    });
  }

  const goMod = graph.manifests.goMod;
  if (goMod && /\brequire\b/.test(goMod) && !graph.allFiles.includes('go.sum')) {
    assessed.add('Operations & Distribution');
    findings.push({
      id: 'SC-NO-LOCKFILE-GO',
      ruleId: 'berry:supplychain-missing-lockfile',
      title: 'Go module declares requirements without go.sum',
      description: 'go.mod specifies external module requirements but no go.sum checksum file is committed.',
      category: 'Operations & Distribution',
      severity: 'low',
      confidence: 0.95,
      path: 'go.mod',
      line: 1,
      findingClass: 'missing-lockfile:go',
      dedupKey: '',
      detectedBy: ['berry-check'],
      remediation: 'Run `go mod tidy` and commit go.sum to enforce module integrity.',
      cwe: 'CWE-1395',
      owasp: ['ASI04:2026'],
    });
  }

  return { findings, assessedCategories: Array.from(assessed) };
}
