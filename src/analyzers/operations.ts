/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { readCachedText } from '../context.ts';
import { hasHardcodedLocalhostAssignment, maskNonCodeTokens } from './codeUtils.ts';
import type { CapabilityGraph, Finding } from '../types.ts';

export function analyzeOperationsAndCompliance(graph: CapabilityGraph): Finding[] {
  const findings: Finding[] = [];

  // 1. Auth & DB surface checks (RLS + Data Deletion lifecycle)
  if (graph.surfaces.authDb.active) {
    const sqlFiles = graph.targetFiles.filter((f) => f.endsWith('.sql'));
    for (const rel of sqlFiles) {
      const sql = readCachedText(graph, rel);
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
          category: 'Database & Data Safety',
          severity: 'high',
          confidence: 0.88,
          path: rel,
          line: 1,
          findingClass: 'db-missing-rls',
          dedupKey: '',
          detectedBy: ['berry-check'],
          remediation: 'Enable Row Level Security on ' + sensitiveTable[1] + ' (ALTER TABLE ... ENABLE ROW LEVEL SECURITY) and add explicit tenant-scoped policies.',
          surface: 'authDb',
        });
      }
    }

    // Account deletion pathway check (GDPR/CCPA/App-Store)
    const allCode = graph.allFiles.filter((f) => /\.(ts|tsx|js|jsx|py|go)$/i.test(f) && !f.endsWith('.d.ts'));
    let hasUserAccounts = false;
    let hasDeletionPath = false;
    for (const rel of allCode) {
      if (hasUserAccounts && hasDeletionPath) break;
      const txt = readCachedText(graph, rel);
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
      const content = readCachedText(graph, rel);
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

        if (hasHardcodedLocalhostAssignment(l)) {
          findings.push({
            id: `OPS-003-${rel}:${i + 1}`,
            ruleId: 'berry:ops-hardcoded-localhost-url',
            title: 'Hardcoded localhost URL in billing/OAuth callback or canonical link',
            description: `Hardcoded localhost URL at ${rel}:${i + 1} will break checkout redirects or OAuth logins in staging/production.`,
            category: 'Operations & Distribution',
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
      const robots = readCachedText(graph, robotsPath) ?? '';
      if (!/Disallow:\s*\/api/i.test(robots) && graph.allFiles.some((f) => /\/api\/|server\.ts/i.test(f))) {
        findings.push({
          id: `OPS-004-${robotsPath}:1`,
          ruleId: 'berry:web-robots-api-exposed',
          title: 'robots.txt does not disallow /api routes',
          description: `${robotsPath} does not disallow /api, allowing crawlers to hit API endpoints.`,
          category: 'Operations & Distribution',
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
        category: 'Operations & Distribution',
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
        category: 'Operations & Distribution',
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

  // 5. Docker Compose Runtime Hygiene (:latest tags, missing healthcheck, 0.0.0.0 binds)
  const composeFiles = graph.allFiles.filter((f) =>
    /(^|\/)(docker-)?compose\.ya?ml$/i.test(f)
  );
  for (const rel of composeFiles) {
    const content = readCachedText(graph, rel);
    if (!content) continue;
    const lines = content.split(/\r?\n/);

    let inServices = false;
    let serviceIndent = -1;
    let currentService: { name: string; line: number; hasHealthcheck: boolean } | null = null;
    const services: Array<{ name: string; line: number; hasHealthcheck: boolean }> = [];

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = raw.search(/\S/);

      if (indent === 0 && /^services\s*:/.test(trimmed)) {
        inServices = true;
        serviceIndent = -1;
        continue;
      }
      if (indent === 0 && !/^services\s*:/.test(trimmed)) {
        inServices = false;
        if (currentService) {
          services.push(currentService);
          currentService = null;
        }
      }

      if (inServices && indent > 0) {
        if (serviceIndent === -1 && /^[a-zA-Z0-9_.-]+\s*:/.test(trimmed)) {
          serviceIndent = indent;
        }
        if (indent === serviceIndent && /^[a-zA-Z0-9_.-]+\s*:/.test(trimmed)) {
          if (currentService) services.push(currentService);
          currentService = {
            name: trimmed.split(':')[0].trim(),
            line: i + 1,
            hasHealthcheck: false,
          };
          continue;
        }
        if (currentService && indent > serviceIndent && /^healthcheck\s*:/.test(trimmed)) {
          currentService.hasHealthcheck = true;
        }
      }

      const imgMatch = trimmed.match(/^image\s*:\s*['"]?([^'"\s#]+)['"]?/);
      if (imgMatch) {
        const ref = imgMatch[1];
        const hasDigest = ref.includes('@sha256:');
        const lastSlash = ref.lastIndexOf('/');
        const tagPart = ref.indexOf(':', lastSlash + 1);
        const isLatest = !hasDigest && (tagPart === -1 || ref.slice(tagPart + 1).toLowerCase() === 'latest');
        if (isLatest) {
          findings.push({
            id: `OPS-COMPOSE-IMG-${rel}:${i + 1}`,
            ruleId: 'berry:compose-latest-image',
            title: `Container image "${ref}" is unpinned or uses :latest`,
            description: `Service image at ${rel}:${i + 1} is mutable (${ref}), risking non-reproducible deploys and surprise breaking updates.`,
            category: 'Operations & Distribution',
            severity: 'medium',
            confidence: 0.92,
            path: rel,
            line: i + 1,
            snippet: trimmed.slice(0, 140),
            findingClass: 'compose-latest-image',
            dedupKey: `${rel}:${i + 1}:compose-latest-image`,
            detectedBy: ['berry-check'],
            remediation: 'Pin the image to an explicit minor/patch version tag or immutable `@sha256:...` digest.',
          });
        }
      }

      if (/^-\s*['"]?0\.0\.0\.0:\d+:\d+/.test(trimmed)) {
        findings.push({
          id: `OPS-COMPOSE-BIND-${rel}:${i + 1}`,
          ruleId: 'berry:compose-wildcard-bind',
          title: 'Compose port mapping binds directly to 0.0.0.0',
          description: `Port mapping at ${rel}:${i + 1} exposes the service on all host network interfaces (0.0.0.0), bypassing loopback-only access.`,
          category: 'Security & Secrets',
          severity: 'medium',
          confidence: 0.9,
          path: rel,
          line: i + 1,
          snippet: trimmed.slice(0, 140),
          findingClass: 'compose-wildcard-bind',
          dedupKey: `${rel}:${i + 1}:compose-wildcard-bind`,
          detectedBy: ['berry-check'],
          remediation: 'Bind local/internal ports to `127.0.0.1:<host>:<container>` or route external traffic through a TLS reverse proxy.',
        });
      }
    }

    if (currentService) services.push(currentService);
    for (const svc of services) {
      if (!svc.hasHealthcheck) {
        findings.push({
          id: `OPS-COMPOSE-HC-${rel}:${svc.line}-${svc.name}`,
          ruleId: 'berry:compose-missing-healthcheck',
          title: `Compose service "${svc.name}" has no healthcheck defined`,
          description: `Service "${svc.name}" in ${rel}:${svc.line} lacks a healthcheck block, so orchestrators cannot detect wedged processes or gate readiness.`,
          category: 'Operations & Distribution',
          severity: 'low',
          confidence: 0.85,
          path: rel,
          line: svc.line,
          findingClass: 'compose-missing-healthcheck',
          dedupKey: `${rel}:${svc.line}:compose-missing-healthcheck:${svc.name}`,
          detectedBy: ['berry-check'],
          remediation: `Add a \`healthcheck:\` probe (test, interval, timeout, retries) to service "${svc.name}".`,
        });
      }
    }
  }

  // 6. SQL injection via template-literal query interpolation
  // Interpolating request input directly into a SQL string (e.g. `db.query(`... ${req.params.id} \``))
  // enables SQL injection. Parameterized queries ($1 / ? with a values array) are safe.
  const sqlCodeFiles = graph.targetFiles.filter((f) =>
    /\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(f)
  );
  const SQL_QUERY_CALL_RE = /\b(?:db|pool|conn|client|sequelize|knex|prisma|sqlite)\.(?:query|execute|raw|\$queryRaw|\$executeRaw)\s*\(/i;
  const SQL_TEMPLATE_INTERPOLATION_RE =
    /`[^`]*\$\{[^}]*req\.(?:params|body|query)\.[^}]*\}[^`]*`/;
  for (const rel of sqlCodeFiles) {
    const content = readCachedText(graph, rel);
    if (!content) continue;
    const lines = content.split(/\r?\n/);
    let inBlockComment = false;
    for (let i = 0; i < lines.length; i++) {
      const trimmedStart = lines[i].trimStart();
      // Never flag comments (incl. docs describing this very pattern).
      if (inBlockComment) {
        if (lines[i].includes('*/')) inBlockComment = false;
        continue;
      }
      if (trimmedStart.startsWith('//')) continue;
      if (trimmedStart.startsWith('/*')) {
        if (!trimmedStart.includes('*/')) inBlockComment = true;
        continue;
      }
      if (trimmedStart.startsWith('*')) continue;
      if (!SQL_QUERY_CALL_RE.test(lines[i])) continue;
      if (!SQL_TEMPLATE_INTERPOLATION_RE.test(lines[i])) continue;
      findings.push({
        id: `SQLI-001-${rel}:${i + 1}`,
        ruleId: 'berry:sql-injection',
        title: 'SQL injection via interpolated template-literal query',
        description: `Server code at ${rel}:${i + 1} builds a SQL query from a template literal interpolating untrusted request input, enabling SQL injection.`,
        category: 'Database & Data Safety',
        severity: 'critical',
        confidence: 0.9,
        path: rel,
        line: i + 1,
        snippet: lines[i].trim().slice(0, 160),
        findingClass: 'sql-injection',
        dedupKey: '',
        detectedBy: ['berry-check'],
        remediation: 'Use parameterized queries (e.g. $1 / ? placeholders with a separate values array) instead of interpolating request input into SQL strings.',
      });
    }
  }

  return findings;
}
