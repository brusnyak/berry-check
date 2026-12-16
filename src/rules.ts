/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Severity } from './types.ts';

export interface RuleDoc {
  id: string;
  category: string;
  defaultSeverity: Severity;
  title: string;
  why: string;
  fix: string;
  exampleBad: string;
  exampleGood: string;
}

export const NATIVE_RULES: RuleDoc[] = [
  {
    id: 'berry:billing-unsigned-webhook',
    category: 'Billing & Revenue Integrity',
    defaultSeverity: 'critical',
    title: 'Billing webhook handler lacks cryptographic signature verification',
    why: 'Anyone on the internet can POST forged checkout.session.completed payloads to an unverified webhook endpoint and grant themselves free subscriptions or credits.',
    fix: 'Verify the raw request body using the provider signature header (e.g. stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET!)) before reading event fields.',
    exampleBad: 'app.post("/api/webhook", (req, res) => { grantCredits(req.body.data.object); });',
    exampleGood: 'const event = stripe.webhooks.constructEvent(req.rawBody, sig, webhookSecret);',
  },
  {
    id: 'berry:billing-rawbody-order',
    category: 'Billing & Revenue Integrity',
    defaultSeverity: 'high',
    title: 'JSON body parser mounted before Stripe raw-body webhook verification',
    why: 'Express/Fastify JSON middleware re-serializes whitespace and key ordering, causing constructEvent() signature checks to fail 100% of the time in production.',
    fix: 'Mount express.raw({ type: "application/json" }) on the webhook route before app.use(express.json()), or capture req.rawBody in express.json({ verify }).',
    exampleBad: 'app.use(express.json());\napp.post("/webhook", (req, res) => stripe.webhooks.constructEvent(req.body, sig, secret));',
    exampleGood: 'app.post("/webhook", express.raw({ type: "application/json" }), handler);\napp.use(express.json());',
  },
  {
    id: 'berry:billing-missing-idempotency',
    category: 'Billing & Revenue Integrity',
    defaultSeverity: 'high',
    title: 'Billing webhook handler lacks event-ID idempotency deduplication',
    why: 'Payment providers guarantee at-least-once delivery. Retries or concurrent manual replays will double-credit users or corrupt billing balances.',
    fix: 'Insert event.id into a unique inbox table (INSERT INTO processed_events (event_id) VALUES ($1) ON CONFLICT DO NOTHING) before applying mutations.',
    exampleBad: 'if (event.type === "invoice.paid") await addCredits(userId, 1000);',
    exampleGood: 'const inserted = await db.insertEventIfNew(event.id);\nif (!inserted) return res.status(200).end();',
  },
  {
    id: 'berry:billing-incomplete-lifecycle',
    category: 'Billing & Revenue Integrity',
    defaultSeverity: 'high',
    title: 'Checkout handler detected without subscription cancellation/renewal lifecycle events',
    why: 'Listening only to checkout.session.completed leaves canceled, refunded, or past_due users with permanent paid access.',
    fix: 'Handle customer.subscription.updated, customer.subscription.deleted, and invoice.payment_failed to sync entitlement status.',
    exampleBad: 'switch (event.type) { case "checkout.session.completed": activatePlan(); }',
    exampleGood: 'case "customer.subscription.deleted": case "invoice.payment_failed": revokePlan();',
  },
  {
    id: 'berry:billing-client-trusted-price',
    category: 'Billing & Revenue Integrity',
    defaultSeverity: 'critical',
    title: 'Client-supplied price, amount, or credit value used directly on server',
    why: 'A user can intercept the HTTP request and pass amount: 1 or credits: 9999999 to buy paid tiers for pennies.',
    fix: 'Accept only a plan key or Price ID from the client and look up the canonical amount/credits from server-side configuration.',
    exampleBad: 'const amount = req.body.amount;',
    exampleGood: 'const plan = PLANS[req.body.planId]; if (!plan) return res.status(400).end();',
  },
  {
    id: 'berry:ai-unbounded-tokens',
    category: 'AI Cost & Agent Safety',
    defaultSeverity: 'medium',
    title: 'LLM invocation lacks max_tokens / max_output_tokens cap',
    why: 'Unbounded completions let a single prompt loop or verbose hallucination consume maximum context tokens and spike API spend (OWASP LLM10).',
    fix: 'Specify max_output_tokens / max_tokens and an AbortController / request timeout on every LLM call.',
    exampleBad: 'await openai.chat.completions.create({ model: "gpt-4o", messages });',
    exampleGood: 'await openai.chat.completions.create({ model: "gpt-4o", messages, max_tokens: 1024 });',
  },
  {
    id: 'berry:ai-route-no-ratelimit',
    category: 'AI Cost & Agent Safety',
    defaultSeverity: 'high',
    title: 'HTTP AI endpoint lacks visible rate limiting or per-user spend quota',
    why: 'Exposing an LLM endpoint without RPM/TPM rate limits or user credit checks enables automated denial-of-wallet attacks.',
    fix: 'Enforce per-user/IP rate limits and check/decrement credit quotas before invoking upstream model APIs.',
    exampleBad: 'app.post("/api/chat", async (req, res) => res.json(await callLlm(req.body)));',
    exampleGood: 'app.post("/api/chat", rateLimitMiddleware, requireCredits, chatHandler);',
  },
  {
    id: 'berry:ai-unbounded-agent-loop',
    category: 'AI Cost & Agent Safety',
    defaultSeverity: 'high',
    title: 'Agentic tool-calling loop lacks explicit max-steps/iteration cap',
    why: 'An agent stuck in a tool retry loop can burn thousands of dollars in API tokens and execute unintended actions (OWASP LLM06).',
    fix: 'Add an explicit step counter (steps < MAX_STEPS) and wall-clock timeout around every agent loop.',
    exampleBad: 'while (response.tool_calls?.length) { response = await step(); }',
    exampleGood: 'for (let step = 0; step < MAX_STEPS && response.tool_calls?.length; step++) { ... }',
  },
  {
    id: 'berry:ai-unsafe-output-sink',
    category: 'AI Cost & Agent Safety',
    defaultSeverity: 'critical',
    title: 'Dangerous code/HTML execution sink in LLM-handling module',
    why: 'Prompt injection can coerce an LLM into emitting malicious JS, shell commands, or XSS payloads executed by eval/exec/dangerouslySetInnerHTML (OWASP LLM05).',
    fix: 'Treat model output as untrusted input: parse with strict Zod/Pydantic schemas and avoid eval/exec/shell=True.',
    exampleBad: 'eval(modelResponse.output_text);',
    exampleGood: 'const action = AllowedActionSchema.parse(JSON.parse(modelResponse.output_text));',
  },
  {
    id: 'berry:ai-prompt-logging',
    category: 'AI Cost & Agent Safety',
    defaultSeverity: 'medium',
    title: 'Raw LLM prompt or user message logged directly',
    why: 'Dumping raw prompts into stdout or log aggregators leaks user PII, API keys, and proprietary system prompts (OWASP LLM02).',
    fix: 'Log only structural metadata (requestId, model, tokenUsage, latencyMs) and redact user payloads.',
    exampleBad: 'console.log("Prompt:", userMessage);',
    exampleGood: 'logger.info({ requestId, model, promptLength: userMessage.length });',
  },
  {
    id: 'berry:mcp-invalid-manifest',
    category: 'MCP & Tool Boundaries',
    defaultSeverity: 'high',
    title: 'server.json is not valid JSON',
    why: 'Malformed server.json prevents MCP registries and clients from discovering or validating your server.',
    fix: 'Validate server.json syntax and conform to the official MCP server schema.',
    exampleBad: '{ name: "my-mcp", }',
    exampleGood: '{ "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json", "name": "io.github.org/my-mcp", "version": "1.0.0" }',
  },
  {
    id: 'berry:mcp-manifest-name',
    category: 'MCP & Tool Boundaries',
    defaultSeverity: 'medium',
    title: 'server.json name missing or not in reverse-DNS owner/name format',
    why: 'MCP Registry indexing requires reverse-DNS naming (e.g. io.github.owner/server) to prove namespace ownership.',
    fix: 'Set "name" in server.json to reverse-DNS owner/name format.',
    exampleBad: '"name": "my-server"',
    exampleGood: '"name": "io.github.acme/my-server"',
  },
  {
    id: 'berry:mcp-manifest-version',
    category: 'MCP & Tool Boundaries',
    defaultSeverity: 'medium',
    title: 'server.json missing valid SemVer version',
    why: 'MCP clients rely on SemVer strings to pin and audit server upgrades against tool-poisoning rug pulls.',
    fix: 'Include a SemVer "version" string such as "1.0.0".',
    exampleBad: '"version": "latest"',
    exampleGood: '"version": "1.0.0"',
  },
  {
    id: 'berry:mcp-env-secret-flag',
    category: 'MCP & Tool Boundaries',
    defaultSeverity: 'high',
    title: 'MCP environment variable missing "isSecret": true',
    why: 'MCP hosts may echo or persist non-secret env vars in plaintext configuration files.',
    fix: 'Mark all API keys, tokens, and passwords with "isSecret": true in server.json.',
    exampleBad: '{ "name": "OPENAI_API_KEY", "isRequired": true }',
    exampleGood: '{ "name": "OPENAI_API_KEY", "isRequired": true, "isSecret": true }',
  },
  {
    id: 'berry:mcp-stdio-stdout-pollution',
    category: 'MCP & Tool Boundaries',
    defaultSeverity: 'high',
    title: 'console.log() or print() writes to stdout in MCP stdio server',
    why: 'Stdio MCP servers reserve stdout strictly for JSON-RPC messages; any stray log line corrupts the protocol stream and disconnects the host client.',
    fix: 'Write all logs to stderr (console.error() in Node, logging or print(..., file=sys.stderr) in Python).',
    exampleBad: 'console.log("MCP server started");',
    exampleGood: 'console.error("MCP server started");',
  },
  {
    id: 'berry:mcp-unauthenticated-bind',
    category: 'MCP & Tool Boundaries',
    defaultSeverity: 'critical',
    title: 'MCP HTTP/SSE server binds 0.0.0.0 without visible authentication',
    why: 'Binding 0.0.0.0 without OAuth 2.1 or Bearer auth allows any machine on the network to invoke MCP tools.',
    fix: 'Bind 127.0.0.1 for local servers or enforce OAuth/Bearer token verification on remote HTTP/SSE transports.',
    exampleBad: 'app.listen(8080, "0.0.0.0");',
    exampleGood: 'app.use(requireBearerAuth); app.listen(8080, "0.0.0.0");',
  },
  {
    id: 'berry:db-missing-rls',
    category: 'Database & Data Safety',
    defaultSeverity: 'high',
    title: 'SQL migration creates user/tenant table without Row Level Security (RLS)',
    why: 'In Postgres/Supabase setups, tables without RLS expose every tenant row to any client holding the public anon key.',
    fix: 'Enable RLS immediately in the migration (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY;`) and add explicit auth.uid() policies.',
    exampleBad: 'create table user_memories (id uuid primary key, content text);',
    exampleGood: 'create table user_memories (id uuid primary key, user_id uuid, content text);\nalter table user_memories enable row level security;',
  },
  {
    id: 'berry:auth-weak-jwt-secret',
    category: 'Auth & Access Control',
    defaultSeverity: 'critical',
    title: 'Hardcoded or fallback JWT/session signing secret detected',
    why: 'A hardcoded signing literal or fallback string (`process.env.JWT_SECRET || "dev"`) allows anyone reading source or guessing defaults to forge valid auth tokens.',
    fix: 'Read signing keys strictly from environment secrets and fail fast on startup if missing.',
    exampleBad: 'const secret = process.env.JWT_SECRET || "dev-secret";',
    exampleGood: 'const secret = process.env.JWT_SECRET; if (!secret) throw new Error("JWT_SECRET required");',
  },
  {
    id: 'berry:auth-cors-wildcard-credentials',
    category: 'Auth & Access Control',
    defaultSeverity: 'high',
    title: 'CORS configured with wildcard origin ("*") and credentials enabled',
    why: 'Combining wildcard origins with `credentials: true` exposes authenticated API responses to untrusted cross-origin sites.',
    fix: 'Restrict CORS `origin` / `allow_origins` to an explicit allowlist of trusted domains when credentials are enabled.',
    exampleBad: 'cors({ origin: "*", credentials: true })',
    exampleGood: 'cors({ origin: [env.APP_URL], credentials: true })',
  },
  {
    id: 'berry:auth-tls-disabled',
    category: 'Auth & Access Control',
    defaultSeverity: 'high',
    title: 'TLS certificate verification explicitly disabled',
    why: 'Disabling TLS verification exposes auth tokens, webhooks, and API keys to trivial man-in-the-middle interception.',
    fix: 'Remove `NODE_TLS_REJECT_UNAUTHORIZED="0"`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, or `verify=False`.',
    exampleBad: 'https.request({ rejectUnauthorized: false })',
    exampleGood: 'https.request({ rejectUnauthorized: true })',
  },
  {
    id: 'berry:compliance-no-account-deletion',
    category: 'Privacy & Compliance',
    defaultSeverity: 'medium',
    title: 'User registration detected without an account/data deletion pathway',
    why: 'GDPR, CCPA, and Apple/Google app guidelines require users to be able to delete their account and personal data.',
    fix: 'Provide an authenticated account deletion route that removes or anonymizes user PII across tables and third-party services.',
    exampleBad: '// Only POST /signup exists',
    exampleGood: 'app.delete("/api/account", requireAuth, deleteAccountAndCascade);',
  },
  {
    id: 'berry:privacy-sentry-pii',
    category: 'Privacy & Compliance',
    defaultSeverity: 'medium',
    title: 'Sentry initialized with sendDefaultPii: true',
    why: 'Automatically shipping IP addresses, cookies, and auth headers into third-party error trackers creates GDPR/compliance exposure.',
    fix: 'Set sendDefaultPii: false and scrub authorization headers in beforeSend.',
    exampleBad: 'Sentry.init({ dsn, sendDefaultPii: true });',
    exampleGood: 'Sentry.init({ dsn, sendDefaultPii: false });',
  },
  {
    id: 'berry:ops-hardcoded-localhost-url',
    category: 'Operations & Distribution',
    defaultSeverity: 'high',
    title: 'Hardcoded localhost URL in billing/OAuth callback or canonical link',
    why: 'Hardcoded localhost URLs silently break Stripe checkout redirects and OAuth flows once deployed.',
    fix: 'Read callback and canonical URLs from a validated APP_URL / SITE_URL environment variable.',
    exampleBad: 'success_url: "http://localhost:3000/success"',
    exampleGood: 'success_url: `${env.APP_URL}/success`',
  },
  {
    id: 'berry:pkg-missing-files-allowlist',
    category: 'Operations & Distribution',
    defaultSeverity: 'medium',
    title: 'npm package lacks "files" allowlist or .npmignore',
    why: 'Publishing without a strict "files" array risks shipping local .env files, test fixtures, or scratch artifacts to npm.',
    fix: 'Add `"files": ["dist", "docs", "README.md", "LICENSE"]` to package.json.',
    exampleBad: '{ "name": "my-cli", "version": "1.0.0" }',
    exampleGood: '{ "name": "my-cli", "version": "1.0.0", "files": ["dist", "README.md", "LICENSE"] }',
  },
];

export function explainRule(ruleId: string): string {
  const normalized = ruleId.trim();
  const exact = NATIVE_RULES.find(
    (r) => r.id === normalized || r.id === `berry:${normalized}`
  );

  if (exact) {
    return [
      `${exact.id}  [${exact.defaultSeverity.toUpperCase()} · ${exact.category}]`,
      `${exact.title}`,
      '',
      `Why it matters:`,
      `  ${exact.why}`,
      '',
      `How to fix:`,
      `  ${exact.fix}`,
      '',
      `Vulnerable:`,
      `  ${exact.exampleBad}`,
      '',
      `Secure:`,
      `  ${exact.exampleGood}`,
    ].join('\n');
  }

  if (normalized.startsWith('ai-shipcheck:')) {
    const sub = normalized.slice('ai-shipcheck:'.length);
    return `External ai-shipcheck rule (${sub}). Run \`npx ai-shipcheck explain ${sub}\` for full rule documentation.`;
  }
  if (normalized.startsWith('ruff:')) {
    const code = normalized.slice('ruff:'.length);
    return `External Ruff rule (${code}). Run \`ruff rule ${code}\` for official Ruff explanation and examples.`;
  }
  if (normalized.startsWith('gitleaks:') || normalized.startsWith('semgrep:') || normalized.startsWith('opengrep:')) {
    return `External scanner rule (${normalized}). Refer to the adapter output remediation and source snippet in the scan report.`;
  }

  return `Unknown rule "${ruleId}". Run \`npx berry-check rules\` to list all built-in BerryCheck rules.`;
}

export function formatRulesListPretty(): string {
  const lines: string[] = [];
  lines.push(`BerryCheck Native Rules (${NATIVE_RULES.length} rules — plus orchestrated external adapters)`);
  lines.push('');
  for (const r of NATIVE_RULES) {
    lines.push(`  ${r.id.padEnd(36)} ${r.defaultSeverity.toUpperCase().padEnd(9)} ${r.category}`);
    lines.push(`    ${r.title}`);
  }
  lines.push('');
  lines.push('Run `npx berry-check explain <rule-id>` for examples and remediation.');
  return lines.join('\n');
}
