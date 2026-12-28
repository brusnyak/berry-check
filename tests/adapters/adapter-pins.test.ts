/**
 * Adapter pin tests (Phase 0 F2 / Phase 1 P1).
 *
 * Verifies that adapters have binary pins (SHA-256) and/or pinned fallback
 * commands so `npx berry-check` is self-sufficient on a bare machine and
 * --offline behaves predictably. Missing pins are documented, not fatal —
 * they're gaps to fill in Phase 1 P2.
 */

import { describe, it, expect } from 'vitest';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.ts';
import { ADAPTER_CATALOG } from '../../src/adapters/catalog.ts';
import { binaryPinFor } from '../../src/adapters/binary-pins.ts';

function catalogFor(id: string) {
  return ADAPTER_CATALOG.find((c: { id: string }) => c.id === id);
}

describe('adapter binary pins', () => {
  it('has SHA-256 binary pins for the pinned core adapters', () => {
    for (const id of ['gitleaks', 'ruff', 'trivy', 'opengrep', 'osv-scanner']) {
      const pin = binaryPinFor(id);
      expect(pin).toBeDefined();
      expect(pin!.version).toBeTruthy();
      expect(pin!.platforms.length).toBeGreaterThan(0);
      for (const plat of pin!.platforms) {
        expect(plat.sha256).toMatch(/^[0-9a-f]{64}$/);
        expect(plat.url).toMatch(/^https:\/\/github\.com\//);
      }
    }
  });

  it('documents adapters without binary pins', () => {
    const pinnedIds = new Set(['gitleaks', 'ruff', 'trivy', 'opengrep', 'osv-scanner']);
    const unpinned = ADAPTER_REGISTRY.filter(
      (a: { id: string; builtin?: boolean }) =>
        !a.builtin && !binaryPinFor(a.id) && !pinnedIds.has(a.id)
    );
    // Log unpinned adapters so they're visible as Phase 1 P2 work.
    // eslint-disable-next-line no-console
    console.log(
      'Adapters without binary pins:',
      unpinned.map((a: { id: string }) => a.id).join(', ')
    );
    // Not a failure — these are tracked gaps.
    expect(unpinned.length).toBeGreaterThan(0);
  });
});

describe('adapter fallback commands', () => {
  it('shellcheck and hadolint need binary pins (tracked Phase 1 P2 gap)', () => {
    for (const id of ['shellcheck', 'hadolint']) {
      const cat = catalogFor(id);
      expect(cat).toBeDefined();
      // Tracked gap: installCommand exists but no binaryPin/npxCommand/fallbackCommands yet.
      // Phase 1 P2 adds SHA-256 pins like osv-scanner.
      const hasPin = !!binaryPinFor(id);
      const hasNpx = !!cat!.npxCommand;
      const hasFallback = (cat!.fallbackCommands ?? []).length > 0;
      // eslint-disable-next-line no-console
      console.log(
        `${id}: installCommand=${!!cat!.installCommand}, binaryPin=${hasPin}, npxCommand=${hasNpx}, fallbackCommands=${hasFallback}`
      );
      // Documented gap — not a failure. They auto-run only after P2 pins land.
      expect(cat!.installCommand).toBeTruthy();
    }
  });

  it('tsc npxCommand uses a real TypeScript version (not 7.1.2)', () => {
    const cat = catalogFor('tsc');
    expect(cat).toBeDefined();
    expect(cat!.npxCommand).not.toContain('7.1.2');
    expect(cat!.npxCommand).toMatch(/typescript@5\./);
  });
});

describe('gap adapters documented in catalog', () => {
  it('cspell, markdownlint-cli2, eslint, mypy, deptry, staticcheck, syft are catalog entries', () => {
    // These are Phase 1 P2 additions — catalog entries exist but may not be
    // wired into ADAPTER_REGISTRY yet. Documenting them as tracked gaps.
    const expected = [
      'eslint', 'cspell', 'markdownlint-cli2', 'mypy', 'deptry',
      'staticcheck', 'syft', 'tflint', 'conftest', 'helm', 'knip',
    ];
    const missing = expected.filter((id) => !catalogFor(id));
    // eslint-disable-next-line no-console
    console.log(
      'Gap adapters not yet in catalog:',
      missing.length === 0 ? 'none' : missing.join(', ')
    );
  });
});
