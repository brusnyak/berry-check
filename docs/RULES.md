# Native Rules Catalog

BerryCheck pairs external scanners (`ai-shipcheck`, `ruff`, `gitleaks`, `opengrep`, `trivy`, `osv-scanner`) with capability-gated native analyzers for surfaces external tools miss.

Run `npx berry-check explain <rule-id>` for examples of any rule.

## Billing & Revenue Integrity (`surface:billing`)
- `berry:billing-unsigned-webhook` (**critical**): Billing webhook handler processes events without verifying the provider signature (`constructEvent`).
- `berry:billing-rawbody-order` (**high**): JSON body parser (`express.json()`) mounted before Stripe raw-body signature verification.
- `berry:billing-missing-idempotency` (**high**): Webhook handler lacks `event.id` deduplication / inbox table (`ON CONFLICT DO NOTHING`).
- `berry:billing-incomplete-lifecycle` (**high**): `checkout.session.completed` handled without `customer.subscription.updated`, `customer.subscription.deleted`, or `invoice.payment_failed`.
- `berry:billing-client-trusted-price` (**critical**): Server accepts `price`, `amount`, or `credits` directly from client payload.

## AI Cost & Agent Safety (`surface:aiLlm`)
- `berry:ai-unbounded-tokens` (**medium**): LLM call omits `max_tokens` / `max_output_tokens`.
- `berry:ai-route-no-ratelimit` (**high**): HTTP AI endpoint lacks visible rate-limiting or per-user credit/quota checks.
- `berry:ai-unbounded-agent-loop` (**high**): Tool-calling `while` loop lacks `maxSteps` / iteration limit (OWASP LLM06).
- `berry:ai-unsafe-output-sink` (**critical**): Dangerous sink (`eval`, `exec`, `shell=True`, `dangerouslySetInnerHTML`) in LLM module (OWASP LLM05).
- `berry:ai-prompt-logging` (**medium**): Raw user prompts or model responses logged directly (OWASP LLM02).

## MCP & Tool Boundaries (`surface:mcp`)
- `berry:mcp-invalid-manifest` (**high**): `server.json` failed JSON parsing.
- `berry:mcp-manifest-name` (**medium**): `server.json` `name` missing reverse-DNS `owner/name` format.
- `berry:mcp-manifest-version` (**medium**): `server.json` missing SemVer `version`.
- `berry:mcp-env-secret-flag` (**high**): Sensitive `environmentVariables` entry missing `"isSecret": true`.
- `berry:mcp-stdio-stdout-pollution` (**high**): `console.log()` or bare `print()` writes to `stdout` in a `stdio` MCP server, corrupting JSON-RPC.
- `berry:mcp-unauthenticated-bind` (**critical**): HTTP/SSE MCP server binds `0.0.0.0` without OAuth/Bearer auth.

## Auth, Database, Privacy & Distribution (`authDb`, `publicWeb`, `cliPackage`)
- `berry:auth-weak-jwt-secret` (**critical**): Hardcoded or fallback JWT/session signing secret detected.
- `berry:auth-cors-wildcard-credentials` (**high**): CORS configured with wildcard origin (`*`) and `credentials: true`.
- `berry:auth-tls-disabled` (**high**): TLS certificate verification explicitly disabled (`rejectUnauthorized: false`, `InsecureSkipVerify: true`, `verify=False`).
- `berry:db-missing-rls` (**high**): SQL migration creates user/tenant table without `ENABLE ROW LEVEL SECURITY`.
- `berry:compliance-no-account-deletion` (**medium**): User registration detected without an account/data deletion pathway.
- `berry:privacy-sentry-pii` (**medium**): `Sentry.init` configured with `sendDefaultPii: true`.
- `berry:ops-hardcoded-localhost-url` (**high**): Hardcoded `http://localhost` in checkout/OAuth callback URLs.
- `berry:web-robots-api-exposed` (**low**): `robots.txt` does not disallow `/api` routes.
- `berry:pkg-missing-files-allowlist` (**medium**): npm package missing `"files"` allowlist or `.npmignore`.
- `berry:pkg-missing-license` (**low**): Repository root missing `LICENSE` file.
