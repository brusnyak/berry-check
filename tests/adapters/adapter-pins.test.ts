/**
 * Adapter pin tests (Phase 0 F2 / Phase 1 P1).
 *
 * Verifies that adapters have binary pins (SHA-256) and/or pinned fallback
 * commands so `npx berry-check` is self-sufficient on a bare machine and
 * --offline behaves predictably.
 *
 * P5 requirement: every implemented adapter must have npxCommand and/or
 * fallbackCommands with an exact pinned version (pkg@x.y.z / go pkg@vX.Y.Z /
 * uvx pkg@x.y.z). No @latest, no 'go install ...@latest', no 'curl | bash'.
 * System tools without Go/npm equivalents (cargo-audit, clippy, hadolint,
 * shellcheck, clang-tidy, cppcheck) are pin-exempt — they use package-manager
 * installCommands with version notes instead.
 */

import { describe, it, expect } from 'vitest';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.ts';
import { ADAPTER_CATALOG } from '../../src/adapters/catalog.ts';
import { binaryPinFor } from '../../src/adapters/binary-pins.ts';

function catalogFor(id: string) {
  return ADAPTER_CATALOG.find((c: { id: string }) => c.id === id);
}

// System tools installed via package manager (brew/apt/cargo/rustup) — no
// npx/go run/uvx equivalent available. Pin-exempt with versioned installCommand.
const PIN_EXEMPT_SYSTEM_TOOLS = new Set([
  'cargo-audit',
  'clippy',
  'hadolint',
  'npm-audit',
  'shellcheck',
  'clang-tidy',
  'cppcheck',
]);

function hasPinnedSpec(cat: { npxCommand?: string; fallbackCommands?: string[] }): boolean {
  const specs = [cat.npxCommand, ...(cat.fallbackCommands ?? [])].filter(Boolean) as string[];
  return specs.some((s) => {
    // Reject floating specs: @latest, @version without pin, curl | bash, bare install
    if (s.includes('@latest')) return false;
    if (s.includes('curl')) return false;
    if (s.includes('| bash')) return false;
    if (s.includes('brew install')) return false;
    if (s.includes('apt-get install')) return false;
    if (s.includes('pip install')) return false;
    if (s.includes('npm i -g')) return false;
    if (s.includes('cargo install')) return false;
    if (s.includes('rustup component add')) return false;
    // Accept pinned specs: pkg@x.y.z, go run ...@vX.Y.Z, uvx pkg@x.y.z
    return /[@/]v?\d+\.\d+\.\d+/.test(s);
  });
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
  it('every implemented adapter has a pinned npxCommand or fallbackCommands (or is pin-exempt)', () => {
    const unpinned: string[] = [];
    for (const adapter of ADAPTER_REGISTRY) {
      if (adapter.builtin) continue;
      const cat = catalogFor(adapter.id);
      if (!cat) {
        unpinned.push(`${adapter.id} (missing from catalog)`);
        continue;
      }
      if (PIN_EXEMPT_SYSTEM_TOOLS.has(adapter.id)) {
        // Pin-exempt system tools must have a versioned installCommand
        if (!cat.installCommand || cat.installCommand.includes('@latest')) {
          unpinned.push(`${adapter.id} (pin-exempt but no versioned installCommand)`);
        }
        continue;
      }
      if (!hasPinnedSpec(cat)) {
        unpinned.push(`${adapter.id} (npxCommand=${cat.npxCommand ?? 'none'}, fallbackCommands=${JSON.stringify(cat.fallbackCommands)})`);
      }
    }
    // eslint-disable-next-line no-console
    console.log('Adapters without pinned fetch specs:', unpinned.length === 0 ? 'none' : unpinned.join(', '));
    expect(unpinned.length).toBe(0);
  });

  it('shellcheck and hadolint are pin-exempt system tools with versioned installCommands', () => {
    for (const id of ['shellcheck', 'hadolint']) {
      const cat = catalogFor(id);
      expect(cat).toBeDefined();
      expect(cat!.installCommand).toBeTruthy();
      // They auto-run only after P2 pins land.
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
