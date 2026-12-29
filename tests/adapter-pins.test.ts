import { describe, it, expect } from 'vitest';
import { ADAPTER_CATALOG } from '../src/adapters/catalog.ts';
import { fallbackAllowed } from '../src/adapters/runner.ts';

/**
 * Supply-chain gate: every adapter fallback spec must be pinned to an exact
 * version. `@latest`, bare `npx --yes pkg`, bare `uvx pkg`, and
 * `go run ...@latest` are floating specs — they violate berry's own
 * berry:supplychain-floating-npx rule and can silently pull new (possibly
 * malicious) releases on every run.
 *
 * Pinned shapes enforced here:
 *   npm:    npx --yes [-p] pkg@x.y.z
 *   uvx:    uvx pkg@x.y.z
 *   go:     go run <module>/cmd/<bin>@vX.Y.Z
 *
 * Pinned versions (each verified against npm / PyPI / Go module proxy before
 * pinning — see NEXT_STEPS/worker report):
 *   ai-shipcheck@1.0.1 · ruff@0.17.7 · pip-audit@2.10.1 ·
 *   govulncheck@v1.11.0 · gosec@v2.31.0 · gitleaks@v8.30.1 · trivy@v0.77.0 ·
 *   osv-scanner@v2.8.1 · semgrep@1.190.0 · bearer@v1.53.0 ·
 *   typescript@7.1.2 · pnpm@12.31.0 · snyk-agent-scan@0.7.5 ·
 *   agents-shipgate@1.3.0 · pytest@9.2.0 · promptfoo@0.128.0 · garak@0.18.0 ·
 *   @biomejs/biome@2.6.12 · kubeconform@v0.8.0 · oxlint@1.100.0 ·
 *   lockfile-lint@5.1.2 · secretlint@15.4.0
 */

const LATEST = /@latest/;

function isFloating(cmd: string): boolean {
  if (LATEST.test(cmd)) return true;
  // npm: npx --yes [-p] <pkg> must carry a @<version> pin
  if (/^npx --yes( -p)? /.test(cmd) && !/@(?!latest\b)\d/.test(cmd)) return true;
  // uvx <pkg> must carry a @<version> pin
  if (/^uvx /.test(cmd) && !/@\d/.test(cmd)) return true;
  // pipx run <pkg> must carry a @<version> pin
  if (/^pipx run /.test(cmd) && !/@\d/.test(cmd)) return true;
  // go run <module>/cmd/<bin> must carry a @v<version> pin
  if (/^go run /.test(cmd) && !/@v\d/.test(cmd)) return true;
  return false;
}

describe('adapter fallback pins', () => {
  it('every npxCommand and fallbackCommand is pinned to an exact version (zero floating/@latest specs)', () => {
    const floating: string[] = [];
    let pinned = 0;
    for (const entry of ADAPTER_CATALOG) {
      const specs = [entry.npxCommand, ...(entry.fallbackCommands ?? [])].filter(
        (cmd): cmd is string => Boolean(cmd && cmd.trim())
      );
      for (const cmd of specs) {
        pinned += 1;
        if (isFloating(cmd)) {
          floating.push(`${entry.id}: ${cmd}`);
        }
      }
    }
    // eslint-disable-next-line no-console
    console.log(`adapter fallback specs: ${pinned} total, ${floating.length} floating`);
    expect(floating).toEqual([]);
  });
});

/**
 * Final-review fix: `--offline` must fail closed — tier-3 fallback runners
 * (npx/uvx/pipx/go run) download missing adapters, so offline disables
 * fallbackAllowed even when allowNpx/config permit it. Local binaries and
 * the verified cache are unaffected (they don't pass through this helper).
 */
describe('fallbackAllowed (--offline fails closed)', () => {
  it('offline disables fallbacks even when allowNpx is set', () => {
    expect(fallbackAllowed({ allowNpx: true, offline: true }, { allowNpx: true })).toBe(false);
    expect(fallbackAllowed({ offline: true }, { allowNpx: true })).toBe(false);
  });

  it('explicit --no-allow-npx still disables fallbacks', () => {
    expect(fallbackAllowed({ allowNpx: false }, { allowNpx: true })).toBe(false);
  });

  it('defaults follow allowNpx/config when not offline', () => {
    // Enterprise precedence: project config `allowNpx:false` beats the
    // non-explicit CLI default; only an explicit flag overrides config.
    expect(fallbackAllowed({ allowNpx: true }, { allowNpx: false })).toBe(false);
    expect(fallbackAllowed({ allowNpx: true, allowNpxExplicit: true }, { allowNpx: false })).toBe(true);
    expect(fallbackAllowed({}, { allowNpx: true })).toBe(true);
    expect(fallbackAllowed({}, { allowNpx: false })).toBe(false);
    expect(fallbackAllowed({}, {})).toBe(false);
  });
});
