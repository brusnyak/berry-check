/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Adapter pin refresh.
 *
 * Queries the official GitHub Releases API for each pinned prebuilt binary
 * (gitleaks, ruff, trivy, opengrep), resolves the latest version and its
 * per-platform SHA-256 checksums, and prints an updated binary-pins.ts manifest.
 *
 * Intended for maintainer use: `npx berry-check . --refresh-pins` prints the
 * refreshed manifest to stdout for review and manual application.
 */

import { createHash } from 'node:crypto';
import type { BinaryPin } from './bin-cache.ts';

interface GitHubAsset {
  name: string;
  browser_download_url: string;
  size: number;
}

interface GitHubRelease {
  tag_name: string;
  assets: GitHubAsset[];
}

const PINNED_TOOLS = [
  { id: 'gitleaks', repo: 'gitleaks/gitleaks' },
  { id: 'ruff', repo: 'astral-sh/ruff' },
  { id: 'trivy', repo: 'aquasecurity/trivy' },
  { id: 'opengrep', repo: 'opengrep/opengrep' },
];

function mapPlatformToAssetName(_pinId: string, assetName: string): { os: string; arch: string } | null {
  const lower = assetName.toLowerCase();
  const osMap: Record<string, string> = {
    darwin: 'darwin',
    macos: 'darwin',
    osx: 'darwin',
    apple: 'darwin',
    linux: 'linux',
    win: 'win32',
    windows: 'win32',
    msys: 'win32',
    mingw: 'win32',
  };
  const archMap: Record<string, string> = {
    aarch64: 'arm64',
    arm64: 'arm64',
    armv8: 'arm64',
    x86_64: 'x64',
    x64: 'x64',
    amd64: 'x64',
    i686: 'ia32',
    x32: 'ia32',
    ia32: 'ia32',
    i386: 'ia32',
  };
  let os: string | undefined;
  for (const [k, v] of Object.entries(osMap)) {
    if (lower.includes(k)) { os = v; break; }
  }
  if (!os) return null;
  let arch = 'x64';
  for (const [k, v] of Object.entries(archMap)) {
    if (lower.includes(k)) { arch = v; break; }
  }
  return { os, arch };
}

/** Whether an asset filename is an executable/installable binary (not checksums, source, sig, etc.). */
function isBinaryAsset(name: string): boolean {
  const lower = name.toLowerCase();
  if (
    /checksums|sha256|sha512|dist-manifest|sbom|bom\.json|\.sig$|\.cert$|\.asc$|\.json$/i.test(lower)
  ) {
    return false;
  }
  if (/source|\.tar\b|\.tar\.gz|\.tgz|\.zip|\.exe|\.msi|\.deb|\.rpm|\.dmg|\.pkg$/i.test(lower)) {
    return true;
  }
  // No-extension binaries (e.g. opengrep raw executable, trivy macOS tarball without ext handled above).
  return !/\.\w+$/.test(lower);
}

/** Fetch latest release + checksums from GitHub for one pinned tool. */
async function refreshPin(
  tool: { id: string; repo: string },
  fetchImpl: typeof fetch
): Promise<BinaryPin | null> {
  const releaseRes = await fetchImpl(
    `https://api.github.com/repos/${tool.repo}/releases/latest`,
    { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'berry-check' } }
  );
  if (!releaseRes.ok) return null;
  const release = (await releaseRes.json()) as GitHubRelease;
  const version = release.tag_name.replace(/^v/, '');

  // Try to find a checksums file to extract per-asset SHA-256s.
  const checksumAsset = release.assets.find((a) =>
    /checksums|sha256\.sum|dist-manifest/i.test(a.name)
  );
  let checksumsText: string | undefined;
  if (checksumAsset) {
    const csRes = await fetchImpl(checksumAsset.browser_download_url);
    if (csRes.ok) checksumsText = await csRes.text();
  }

  const platforms: BinaryPin['platforms'] = [];
  const seen = new Set<string>();
  for (const asset of release.assets) {
    const name = asset.name;
    if (!isBinaryAsset(name)) continue;
    const pf = mapPlatformToAssetName(tool.id, name);
    if (!pf) continue;
    const key = `${pf.os}|${pf.arch}`;
    if (seen.has(key)) continue;
    seen.add(key);

    // Derive SHA-256: prefer checksums file, else hash the asset download.
    let sha256: string | undefined;
    if (checksumsText) {
      const m = checksumsText.match(new RegExp(`([0-9a-f]{64})\\s+\\*?${name.replace(/[.+^${}()|[\]\\]/g, '\\$&')}`));
      if (m) sha256 = m[1];
    }
    if (!sha256) {
      // No checksums file: download and hash, but skip assets > 50MB to stay fast.
      if (asset.size > 50 * 1024 * 1024) continue;
      const dlRes = await fetchImpl(asset.browser_download_url);
      if (!dlRes.ok) continue;
      const ab = await dlRes.arrayBuffer();
      sha256 = createHash('sha256').update(Buffer.from(ab)).digest('hex');
    }

    platforms.push({
      os: pf.os,
      arch: pf.arch,
      url: asset.browser_download_url,
      sha256,
    });
  }

  return {
    id: tool.id,
    name: tool.id[0].toUpperCase() + tool.id.slice(1),
    version,
    binaryName: tool.id === 'opengrep' ? 'opengrep' : tool.id === 'trivy' ? 'trivy' : tool.id === 'gitleaks' ? 'gitleaks' : 'ruff',
    platforms,
    executableExtensions: tool.id === 'opengrep' && process.platform === 'win32' ? ['.exe'] : undefined,
  };
}

export interface RefreshPinsResult {
  pins: Record<string, BinaryPin>;
  manifest: string;
}

export async function refreshPins(
  options: { fetchImpl?: typeof fetch } = {}
): Promise<RefreshPinsResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const pins: Record<string, BinaryPin> = {};

  for (const tool of PINNED_TOOLS) {
    try {
      const pin = await refreshPin(tool, fetchImpl);
      if (pin) pins[tool.id] = pin;
    } catch {
      // skip tool on error
    }
  }

  const manifest = `/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Pinned prebuilt binary manifest for BerryCheck's on-demand binary cache.
 *
 * REGENERATED by \`berry-check . --refresh-pins\`. Review and commit changes.
 * Every entry is pinned to an exact version with a SHA-256 checksum per OS/arch
 * taken from the projects' official GitHub Releases.
 */

import type { BinaryPin } from './bin-cache.ts';

const GITLEAKS = 'https://github.com/gitleaks/gitleaks/releases/download/v${pins.gitleaks?.version ?? '0.0.0'}';
const RUFF = 'https://github.com/astral-sh/ruff/releases/download/${pins.ruff?.version ?? '0.0.0'}';
const TRIVY = 'https://github.com/aquasecurity/trivy/releases/download/v${pins.trivy?.version ?? '0.0.0'}';
const OPENGREP = 'https://github.com/opengrep/opengrep/releases/download/v${pins.opengrep?.version ?? '0.0.0'}';

export const BINARY_PINS: Record<string, BinaryPin> = {
${Object.entries(pins)
  .map(([id, pin]) => {
    const plat = pin.platforms
      .map((p) => `    { os: '${p.os}', arch: '${p.arch}', url: '${p.url}', sha256: '${p.sha256}' }`)
      .join(',\n');
    return `  ${id}: {
    id: '${id}',
    name: '${pin.name}',
    version: '${pin.version}',
    binaryName: '${pin.binaryName}',
    platforms: [\n${plat}\n  ],
  }`;
  })
  .join(',\n')};
`;

  return { pins, manifest };
}
