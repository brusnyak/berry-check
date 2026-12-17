/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * On-demand, SHA-256-verified prebuilt binary cache.
 *
 * Downloads official GitHub Release binaries (gitleaks, ruff, opengrep, trivy)
 * into ~/.cache/berry-check/bin/<tool>/<version>/ (or XDG_CACHE_HOME), verifies
 * SHA-256 before executing, and honors --offline / --no-download for air-gapped CI.
 *
 * Kept dependency-free: uses node:fetch + system tar/unzip for extraction.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';

const execFileAsync = promisify(execFile);

export interface Platform {
  os: 'darwin' | 'linux' | 'win32';
  arch: 'arm64' | 'x64' | 'ia32';
}

export interface BinaryPlatformEntry {
  os: string;
  arch: string;
  url: string;
  sha256: string;
}

export interface BinaryPin {
  id: string;
  name: string;
  version: string;
  binaryName: string;
  platforms: BinaryPlatformEntry[];
  // File extensions recognized inside the archive for the executable.
  executableExtensions?: string[];
}

export interface ResolveCachedBinaryOptions {
  offline?: boolean;
  noDownload?: boolean;
  cacheDir?: string;
  // Test seam: override fetch (default globalThis.fetch).
  fetchImpl?: typeof fetch;
}

interface DownloadResult {
  path: string;
}

const DEFAULT_CACHE_SUBDIR = 'berry-check/bin';

function getCacheDir(options: ResolveCachedBinaryOptions): string {
  if (options.cacheDir) return options.cacheDir;
  const base = process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache');
  return path.join(base, DEFAULT_CACHE_SUBDIR);
}

function currentPlatform(): Platform {
  const osMap: Record<string, Platform['os']> = {
    darwin: 'darwin',
    linux: 'linux',
    win32: 'win32',
  };
  const archMap: Record<string, Platform['arch']> = {
    arm64: 'arm64',
    x64: 'x64',
    ia32: 'ia32',
    x86_64: 'x64',
    aarch64: 'arm64',
  };
  return {
    os: osMap[os.platform()] ?? 'linux',
    arch: archMap[os.arch()] ?? 'x64',
  };
}

function platformMatches(entry: BinaryPlatformEntry, p: Platform): boolean {
  return entry.os === p.os && entry.arch === p.arch;
}

function sha256Hex(buffer: Buffer): string {
  return createHash('sha256').update(buffer).digest('hex');
}

async function downloadToTemp(url: string, fetchImpl: typeof fetch): Promise<string> {
  const tmp = path.join(os.tmpdir(), `berrycheck-dl-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 30000);
  try {
    const res = await fetchImpl(url, { signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} fetching ${url}`);
    }
    const body = Buffer.from(await res.arrayBuffer());
    await fs.promises.writeFile(tmp, body);
    return tmp;
  } finally {
    clearTimeout(timeoutId);
  }
}

const ARCHIVE_EXTENSIONS = ['.tar.gz', '.tgz', '.zip'];

async function extractArchive(archive: string, destDir: string): Promise<void> {
 await fs.promises.mkdir(destDir, { recursive: true });
 const lower = archive.toLowerCase();
 try {
  // Modern tar (GNU/BSD) auto-detects gzip compression with -xf.
  await execFileAsync('tar', ['-xf', archive, '-C', destDir], { maxBuffer: 100 * 1024 * 1024 });
  return;
 } catch {
  // Fallback: explicit gzip decompression.
 }
 if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
  await execFileAsync('sh', ['-c', `gzip -dc "${archive}" | tar -xf - -C "${destDir}"`], { maxBuffer: 100 * 1024 * 1024 });
 } else if (lower.endsWith('.zip')) {
  await execFileAsync('unzip', ['-o', archive, '-d', destDir], { maxBuffer: 100 * 1024 * 1024 });
 } else {
  await fs.promises.copyFile(archive, path.join(destDir, path.basename(archive)));
 }
}

async function findExecutable(destDir: string, pin: BinaryPin): Promise<string | null> {
  const exts = pin.executableExtensions ?? (process.platform === 'win32' ? ['.exe', '.cmd', '.bat'] : []);
  // Top-level candidates first (covers direct-binary assets like opengrep).
  const top: string[] = [];
  try {
    for (const name of await fs.promises.readdir(destDir)) {
      const full = path.join(destDir, name);
      const stat = await fs.promises.stat(full);
      if (stat.isFile()) top.push(full);
    }
  } catch {
    // ignore
  }
  if (top.length === 1) {
    const stat = await fs.promises.stat(top[0]);
    // A single extracted asset is the binary; we chmod it to 0o755 right after,
    // so don't require the exec bit here (temp extracts may not carry it).
    if (stat.isFile()) return top[0];
  }
  const exact = top.find((f) => path.basename(f) === pin.binaryName);
  if (exact) return exact;
  const prefixed = top.find((f) => path.basename(f).startsWith(pin.binaryName));
  if (prefixed) return prefixed;
  const withExt = top.find((f) => exts.some((e) => path.basename(f).endsWith(e)));
  if (withExt) return withExt;

  // Recursive shallow search.
  const found: string[] = [];
  async function walk(dir: string, depth: number): Promise<void> {
    if (depth > 3) return;
    const entries = await fs.promises.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full, depth + 1);
      } else if (entry.name === pin.binaryName || exts.some((e) => entry.name.endsWith(e))) {
        found.push(full);
      }
    }
  }
  await walk(destDir, 0);
  if (found.length === 0) return null;
  const exactMatch = found.find((f) => path.basename(f) === pin.binaryName);
  return exactMatch ?? found[0];
}

export async function resolveCachedBinary(
  pin: BinaryPin,
  options: ResolveCachedBinaryOptions = {}
): Promise<string | null> {
  const { offline = false, noDownload = false } = options;
  const cacheDir = getCacheDir(options);
  const platform = currentPlatform();
  const entry = pin.platforms.find((e) => platformMatches(e, platform));
  if (!entry) {
    return null; // No prebuilt for this platform.
  }

  const installDir = path.join(cacheDir, pin.id, pin.version);
  const binaryPath = path.join(installDir, pin.binaryName);

  // Fast path: already installed.
  try {
    const stat = await fs.promises.stat(binaryPath);
    if (stat.isFile()) return binaryPath;
  } catch {
    // not installed yet
  }

  if (offline || noDownload) {
    return null;
  }

  // Download + verify + extract.
  try {
    await fs.promises.mkdir(installDir, { recursive: true });
    const archive = await downloadToTemp(entry.url, options.fetchImpl ?? globalThis.fetch);
    try {
      const actual = sha256Hex(await fs.promises.readFile(archive));
      if (actual.toLowerCase() !== entry.sha256.toLowerCase()) {
        throw new Error(`SHA-256 mismatch for ${pin.id}: expected ${entry.sha256}, got ${actual}`);
      }
      const extractDir = path.join(installDir, 'extract');
      await fs.promises.mkdir(extractDir, { recursive: true });
      await extractArchive(archive, extractDir);
      const exe = await findExecutable(extractDir, pin);
      if (!exe) {
        throw new Error(`Could not locate ${pin.binaryName} inside ${pin.id} archive`);
      }
      await fs.promises.chmod(exe, 0o755);
      // Move into place (flatten). Copy binaryName to installDir/<binaryName>.
      await fs.promises.copyFile(exe, binaryPath);
      await fs.promises.chmod(binaryPath, 0o755);
      return binaryPath;
    } finally {
      try {
        await fs.promises.unlink(archive);
      } catch {
        // ignore
      }
    }
  } catch (err) {
    // On any download/extract failure, surface as unavailable rather than crashing
    // the whole scan; the caller falls back to npx/uvx or reports missing.
    return null;
  }
}
