# berry-check

Multi-language code governance, AI/MCP safety, and business readiness ship-gate CLI.

## Quick Start

```bash
npx berry-check .
npx berry-check doctor
npx berry-check . --full --format json
npx berry-check . --audit-pack
npx berry-check . --audit-pack --ai-review
```

## Exit Codes

- `0`: `GO` or `CONDITIONAL GO` (unless `--strict` is set)
- `1`: `NO-GO` (findings >= `--fail-on`, or `CONDITIONAL GO` with `--strict`)
- `2`: Configuration, argument, or runtime error
