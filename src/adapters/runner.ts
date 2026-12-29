/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';

export interface ExecBinaryResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
  spawnError?: string;
}

function getOwnBinDirs(): string[] {
  const dirs: string[] = [];
  try {
    let cur = path.dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 4; i++) {
      const binDir = path.join(cur, 'node_modules', '.bin');
      if (fs.existsSync(binDir)) {
        dirs.push(binDir);
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  } catch {
    // ignore
  }
  return dirs;
}

export interface ResolvedBinary {
  command: string;
  prefixArgs: string[];
  viaFallback: boolean;
  runnerCommand?: string;
}

export interface ResolveFallbackOptions {
  allowFallback?: boolean;
  npxCommand?: string;
  fallbackCommands?: string[];
}

/**
 * Whether tier-3 fallback runners (npx/uvx/pipx/go run) may execute to fetch
 * missing adapters. `--offline` fails closed: no fallback downloads at all
 * (local PATH/project binaries and the verified cache still run), matching
 * the documented "never download missing binaries" contract. `--no-download`
 * intentionally does NOT disable fallbacks (npx fallbacks are its point);
 * `--no-allow-npx` disables them explicitly.
 */
export function fallbackAllowed(
  options: { allowNpx?: boolean; allowNpxExplicit?: boolean; offline?: boolean },
  config: { allowNpx?: boolean }
): boolean {
  if (options.offline) return false;
  // Explicit CLI flag wins; then project config (.berrycheck.json allowNpx);
  // then the enterprise no-npx environment switch; then the CLI default.
  // (Previously CLI default `true` silently overrode config `false`.)
  if (options.allowNpxExplicit) return options.allowNpx !== false;
  if (options.allowNpx === false || config.allowNpx === false) return false;
  if (process.env.BERRYCHECK_NO_NPX === '1' || process.env.BERRYCHECK_ALLOW_NPX === '0') return false;
  return Boolean(options.allowNpx || config.allowNpx);
}

function findLocalBinary(binary: string, rootDir: string): string | null {
  const home = os.homedir();
  const candidates: string[] = [
    path.join(rootDir, 'node_modules', '.bin', binary),
    ...getOwnBinDirs().map((dir) => path.join(dir, binary)),
    path.join(rootDir, '.venv', 'bin', binary),
    path.join(rootDir, 'venv', 'bin', binary),
  ];

  const envPath = process.env.PATH ?? '';
  for (const dir of envPath.split(path.delimiter)) {
    if (dir) candidates.push(path.join(dir, binary));
  }

  const goPath = process.env.GOPATH;
  if (goPath) {
    candidates.push(path.join(goPath, 'bin', binary));
  }
  candidates.push(
    path.join(home, 'go', 'bin', binary),
    path.join(home, '.local', 'bin', binary),
    path.join(home, '.cargo', 'bin', binary),
    path.join('/usr/local/go/bin', binary),
    path.join('/opt/homebrew/bin', binary)
  );

  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      const stat = fs.statSync(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // continue searching
    }
  }
  return null;
}

export function resolveBinary(binary: string, rootDir: string): string | null;
export function resolveBinary(
  binary: string,
  rootDir: string,
  options: ResolveFallbackOptions
): ResolvedBinary | null;
export function resolveBinary(
  binary: string,
  rootDir: string,
  options?: ResolveFallbackOptions
): string | null | ResolvedBinary {
  const local = findLocalBinary(binary, rootDir);
  if (!options) {
    return local;
  }

  if (local) {
    return {
      command: local,
      prefixArgs: [],
      viaFallback: false,
    };
  }

  if (!options.allowFallback) {
    return null;
  }

  const fallbackSpecs = [options.npxCommand, ...(options.fallbackCommands ?? [])].filter(
    (cmd): cmd is string => Boolean(cmd && cmd.trim())
  );

  for (const cmdStr of fallbackSpecs) {
    const parts = cmdStr.trim().split(/\s+/);
    const [runnerBin, ...prefixArgs] = parts;
    if (!runnerBin) continue;
    const runnerPath = findLocalBinary(runnerBin, rootDir);
    if (runnerPath) {
      return {
        command: runnerPath,
        prefixArgs,
        viaFallback: true,
        runnerCommand: cmdStr.trim(),
      };
    }
  }

  return null;
}

export function execBinary(
  resolvedPath: string,
  args: string[],
  cwd: string,
  timeoutMs: number
): Promise<ExecBinaryResult> {
  const start = Date.now();
  return new Promise((resolve) => {
    let timedOut = false;
    const child = execFile(
      resolvedPath,
      args,
      {
        cwd,
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
        env: {
          ...process.env,
          CI: 'true',
          NO_COLOR: '1',
        },
      },
      (error, stdout, stderr) => {
        const durationMs = Date.now() - start;
        if (error) {
          const errAny = error as NodeJS.ErrnoException & {
            killed?: boolean;
            signal?: NodeJS.Signals | null;
            code?: number | string;
          };
          if (errAny.killed || errAny.signal === 'SIGTERM') {
            timedOut = true;
          }
          const numericCode = typeof errAny.code === 'number' ? errAny.code : null;
          resolve({
            exitCode: numericCode,
            stdout: stdout ?? '',
            stderr: stderr ?? '',
            timedOut,
            durationMs,
            spawnError: numericCode === null && !timedOut ? error.message : undefined,
          });
          return;
        }
        resolve({
          exitCode: 0,
          stdout: stdout ?? '',
          stderr: stderr ?? '',
          timedOut: false,
          durationMs,
        });
      }
    );

    child.on('error', (err) => {
      resolve({
        exitCode: null,
        stdout: '',
        stderr: '',
        timedOut: false,
        durationMs: Date.now() - start,
        spawnError: err.message,
      });
    });
  });
}

export async function probeVersion(resolvedPath: string, cwd: string): Promise<string | undefined> {
  const res = await execBinary(resolvedPath, ['--version'], cwd, 2500);
  const raw = (res.stdout || res.stderr).trim();
  if (!raw) return undefined;
  const firstLine = raw.split(/\r?\n/)[0]?.trim();
  return firstLine ? firstLine.slice(0, 80) : undefined;
}

export function redactSecretSnippet(raw: string): string {
  if (!raw) return '';
  if (raw.length <= 8) return '***REDACTED***';
  return raw.slice(0, 4) + '***REDACTED***' + raw.slice(-2);
}
