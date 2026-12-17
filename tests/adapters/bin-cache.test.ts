/**
 * Unit tests for the SHA-256-verified prebuilt binary cache.
 */

import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { resolveCachedBinary, type BinaryPin, type ResolveCachedBinaryOptions } from '../../src/adapters/bin-cache.ts';

const tempPaths: string[] = [];
afterEach(() => {
  while (tempPaths.length > 0) {
    fs.rmSync(tempPaths.pop()!, { recursive: true, force: true });
  }
});

function sha256(buffer: Buffer): string {
  return createHash('sha256').update(buffer).digest('hex');
}

function makePin(sha: string, url = 'https://example.com/bin'): BinaryPin {
  return {
    id: 'testtool',
    name: 'TestTool',
    version: '1.0.0',
    binaryName: 'testtool',
    platforms: [{ os: 'darwin', arch: 'arm64', url, sha256: sha }],
  };
}

async function downloadToBuffer(_input: string | Request | URL): Promise<Response> {
  return new Response(Buffer.from('#!/bin/sh\necho cached-binary\n'), {
    status: 200,
    headers: { 'content-type': 'application/octet-stream' },
  });
}

describe('resolveCachedBinary', () => {
  it('downloads, verifies SHA-256, and caches a direct-binary asset', async () => {
    const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bincache-'));
    tempPaths.push(cacheDir);
    const buffer = Buffer.from('#!/bin/sh\necho cached-binary\n');
    const sha = sha256(buffer);

    let calls = 0;
    const fetchImpl = async () => {
      calls++;
      return downloadToBuffer('https://example.com/bin');
    };

    const pin = makePin(sha);
    const res = await resolveCachedBinary(pin, {
      cacheDir,
      fetchImpl,
      offline: false,
      noDownload: false,
    });

    expect(calls).toBe(1);
    expect(res).not.toBeNull();
    expect(res!).toBe(path.join(cacheDir, 'testtool', '1.0.0', 'testtool'));
    expect(fs.existsSync(res!)).toBe(true);
    // Executable bit set.
    expect((fs.statSync(res!).mode & 0o111) !== 0).toBe(true);

    // Second call hits cache, no re-download.
    const res2 = await resolveCachedBinary(pin, { cacheDir, fetchImpl, offline: false, noDownload: false });
    expect(calls).toBe(1);
    expect(res2).toBe(res);
  });

  it('returns null under --offline when not yet cached', async () => {
    const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bincache-offline-'));
    tempPaths.push(cacheDir);
    const pin = makePin(sha256(Buffer.from('x')));
    const res = await resolveCachedBinary(pin, { cacheDir, fetchImpl: downloadToBuffer, offline: true });
    expect(res).toBeNull();
  });

  it('returns null under --no-download when not yet cached', async () => {
    const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bincache-nodl-'));
    tempPaths.push(cacheDir);
    const pin = makePin(sha256(Buffer.from('x')));
    const res = await resolveCachedBinary(pin, { cacheDir, fetchImpl: downloadToBuffer, noDownload: true });
    expect(res).toBeNull();
  });

  it('returns null when no platform entry matches the current machine', async () => {
    const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bincache-platform-'));
    tempPaths.push(cacheDir);
    const pin: BinaryPin = {
      id: 'testtool',
      name: 'TestTool',
      version: '1.0.0',
      binaryName: 'testtool',
      platforms: [{ os: 'linux', arch: 'x64', url: 'https://example.com/bin', sha256: 'deadbeef' }],
    };
    const res = await resolveCachedBinary(pin, { cacheDir, fetchImpl: downloadToBuffer });
    expect(res).toBeNull();
  });

  it('returns null when SHA-256 does not match', async () => {
    const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bincache-sha-'));
    tempPaths.push(cacheDir);
    const buffer = Buffer.from('#!/bin/sh\necho wrong-sha\n');
    let calls = 0;
    const fetchImpl = async () => {
      calls++;
      return new Response(buffer, { status: 200 });
    };
    const pin = makePin('0000000000000000000000000000000000000000000000000000000000000000');
    const res = await resolveCachedBinary(pin, { cacheDir, fetchImpl });
    expect(calls).toBe(1);
    expect(res).toBeNull();
  });
});
