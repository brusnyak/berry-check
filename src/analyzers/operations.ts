/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { safeReadText } from '../context.ts';
import { maskNonCodeTokens } from './codeUtils.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

export function analyzeOperationsAndCompliance(graph: CapabilityGraph): Finding[] {
  const findings: Finding[] = [];

  // 1. Auth & DB surface checks (RLS + Data Deletion lifecycle)
  if (graph.surfaces.authDb.active) {
    const sqlFiles = graph.targetFiles.filter((f) => f.endsWith('.sql'));
    for (const rel of sqlFiles) {
      const sql = safeReadText(path.join(graph.rootDir, rel));
      if (!sql) continue;
      const createTableMatches = [...sql.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_."]+)/gi)];
      const sensitiveTable = createTableMatches.find((m) =>
        /user|account|profile|workspace|org|project|document|memory|memories|message|billing|subscription|api_key/i.test(
          m[1]
        )
      );
      if (sensitiveTable && !/enable\s+row\s+level\s+security/i.test(sql)) {
        findings.push({
          id: `DB-001-${rel}:1`,
          ruleId: 'berry:db-missing-rls',
          title: `SQL migration creates "${sensitiveTable[1]}" without Row Level Security (RLS)`,
          description: `Migration ${rel} creates tenant/user table "${sensitiveTable[1]}" without enabling ROW LEVEL SECURITY.`,
          category: 'Database & Multi-Tenancy',
          severity: 'high',
          confidence: 0.88,
          path: rel,
          line: 1,
          findingClass: 'db-missing-rls',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: `Add ALTER TABLE ${sensitiveTable[1]} ENABLE ROW LEVEL SECURITY; and explicit tenant-scoped policies.`,
          surface: 'authDb',
        });
      }
    }

    // Account deletion pathway check (GDPR/CCPA/App-Store)
    const allCode = graph.allFiles.filter((f) => /\.(ts|tsx|js|jsx|py|go)$/i.test(f));
    let hasUserAccounts = false;
    let hasDeletionPath = false;
    for (const rel of allCode.slice(0, 300)) {
      const txt = safeReadText(path.join(graph.rootDir, rel));
      if (!txt) continue;
      if (/signUp|createUser|register|next-auth|clerk|auth\.users/i.test(txt)) {
        hasUserAccounts = true;
      }
      if (/deleteUser|deleteAccount|DELETE\s+FROM\s+users|\/account.*delete|app\.delete\(['"`].*(account|user)/i.test(txt)) {
        hasDeletionPath = true;
      }
    }
    if (hasUserAccounts && !hasDeletionPath) {
      findings.push({
        id: 'OPS-001-account-deletion',
        ruleId: 'berry:compliance-no-account-deletion',
        title: 'User registration detected without an account/data deletion pathway',
        description: 'User account creation exists, but no account/user deletion route or handler was found (required by GDPR/CCPA and mobile/SaaS stores).',
        category: 'Privacy & Compliance',
        severity: 'medium',
        confidence: 0.78,
        path: '.',
        line: 1,
        findingClass: 'compliance-no-account-deletion',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Implement an authenticated account deletion endpoint that cascades or anonymizes user PII across DB tables and external processors.',
        surface: 'authDb',
      });
    }
  }

  // 2. PII & Analytics / Error-Tracker checks + hardcoded localhost callbacks
  if (graph.surfaces.authDb.active || graph.surfaces.publicWeb.active || graph.surfaces.billing.active) {
    const codeFiles = graph.targetFiles.filter((f) => /\.(ts|tsx|js|jsx|mjs|py)$/i.test(f));
    for (const rel of codeFiles) {
      const content = safeReadText(path.join(graph.rootDir, rel));
      if (!content) continue;
      const lines = content.split(/\r?\n/);

      for (let i = 0; i < lines.length; i++) {
        const l = lines[i];
        const maskedLine = maskNonCodeTokens(l);
        if (!maskedLine) continue;

        if (/sendDefaultPii\s*:\s*true/i.test(maskedLine)) {
          findings.push({
            id: `OPS-002-${rel}:${i + 1}`,
            ruleId: 'berry:privacy-sentry-pii',
            title: 'Sentry initialized with sendDefaultPii: true',
            description: `Error monitoring at ${rel}:${i + 1} captures raw user IP addresses, headers, and cookies by default.`,
            category: 'Privacy & Compliance',
            severity: 'medium',
            confidence: 0.95,
            path: rel,
            line: i + 1,
            snippet: l.trim().slice(0, 140),
            findingClass: 'privacy-sentry-pii',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Set sendDefaultPii: false and configure beforeSend scrubbing for auth headers and tokens.',
            surface: 'publicWeb',
          });
        }

        if (
          /(?:success_url|cancel_url|redirect_uri|callbackUrl|return_url|canonical)\s*[:=]\s*['"`]https?:\/\/(?:localhost|127\.0\.0\.1)/i.test(
            l
          ) &&
          !l.trim().startsWith('if (') &&
          !/test\s*\(/.test(l)
        ) {
          findings.push({
            id: `OPS-003-${rel}:${i + 1}`,
            ruleId: 'berry:ops-hardcoded-localhost-url',
            title: 'Hardcoded localhost URL in billing/OAuth callback or canonical link',
            description: `Hardcoded localhost URL at ${rel}:${i + 1} will break checkout redirects or OAuth logins in staging/production.`,
            category: 'Launch & Operations',
            severity: 'high',
            confidence: 0.9,
            path: rel,
            line: i + 1,
            snippet: l.trim().slice(0, 140),
            findingClass: 'ops-hardcoded-localhost-url',
            dedupKey: '',
            detectedBy: ['berry-check'],
            remediation: 'Derive callback and canonical URLs from a validated APP_URL / SITE_URL environment variable.',
            surface: 'publicWeb',
          });
        }
      }
    }
  }

  // 3. Public Web SEO / Crawl Boundary Hygiene (only when publicWeb is active)
  if (graph.surfaces.publicWeb.active) {
    const robotsPath = graph.allFiles.find((f) => f === 'public/robots.txt' || f === 'robots.txt');
    if (robotsPath) {
      const robots = safeReadText(path.join(graph.rootDir, robotsPath)) ?? '';
      if (!/Disallow:\s*\/api/i.test(robots) && graph.allFiles.some((f) => /\/api\/|server\.ts/i.test(f))) {
        findings.push({
          id: `OPS-004-${robotsPath}:1`,
          ruleId: 'berry:web-robots-api-exposed',
          title: 'robots.txt does not disallow /api routes',
          description: `${robotsPath} does not disallow /api, allowing crawlers to hit API endpoints.`,
          category: 'Launch & Operations',
          severity: 'low',
          confidence: 0.75,
          path: robotsPath,
          line: 1,
          findingClass: 'web-robots-api-exposed',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Add `Disallow: /api/` (and `/admin/` if applicable) to robots.txt.',
          surface: 'publicWeb',
        });
      }
    }
  }

  // 4. CLI / Library Package Hygiene
  if (graph.surfaces.cliPackage.active && graph.manifests.packageJson) {
    const pkg = graph.manifests.packageJson;
    if (!Array.isArray(pkg.files) && !graph.allFiles.includes('.npmignore')) {
      findings.push({
        id: 'CLI-001-package.json:1',
        ruleId: 'berry:pkg-missing-files-allowlist',
        title: 'npm package lacks "files" allowlist or .npmignore',
        description: 'Publishing without a "files" allowlist in package.json risks bundling local artifacts, tests, or sensitive files into the npm tarball.',
        category: 'Package & Distribution Hygiene',
        severity: 'medium',
        confidence: 0.9,
        path: 'package.json',
        line: 1,
        findingClass: 'pkg-missing-files-allowlist',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Add a strict "files": ["dist", "README.md"] allowlist to package.json.',
        surface: 'cliPackage',
      });
    }

    if (!graph.allFiles.some((f) => /^license(\.md|\.txt)?$/i.test(f))) {
      findings.push({
        id: 'CLI-002-package.json:1',
        ruleId: 'berry:pkg-missing-license',
        title: 'Package missing LICENSE file',
        description: 'No LICENSE file detected at repository root.',
        category: 'Package & Distribution Hygiene',
        severity: 'low',
        confidence: 0.95,
        path: 'package.json',
        line: 1,
        findingClass: 'pkg-missing-license',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Add a LICENSE file matching the license field in package.json.',
        surface: 'cliPackage',
      });
    }
  }

  return findings;
}
