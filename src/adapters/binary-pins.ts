/**
 * @license SPDX-License-Identifier: Apache-2.0
 *
 * Pinned prebuilt binary manifest for BerryCheck's on-demand binary cache.
 *
 * Every entry is pinned to an exact version with a SHA-256 checksum per OS/arch.
 * URLs and checksums were taken from the projects' official GitHub Releases
 * (not third-party wrappers), so downloads are supply-chain safe.
 *
 * Binaries are downloaded on demand into ~/.cache/berry-check/bin/<tool>/<version>/
 * and verified against sha256 before execution. Honor --offline / --no-download.
 */

import type { BinaryPin } from './bin-cache.ts';

const GITLEAKS = 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1';
const RUFF = 'https://github.com/astral-sh/ruff/releases/download/0.17.7';
const TRIVY = 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0';
const OPENGREP = 'https://github.com/opengrep/opengrep/releases/download/v2.2.0';
const OSV = 'https://github.com/google/osv-scanner/releases/download/v2.8.1';

export const BINARY_PINS: Record<string, BinaryPin> = {
  gitleaks: {
    id: 'gitleaks',
    name: 'Gitleaks',
    version: '8.30.1',
    binaryName: 'gitleaks',
    platforms: [
      { os: 'darwin', arch: 'arm64', url: `${GITLEAKS}/gitleaks_8.30.1_darwin_arm64.tar.gz`, sha256: 'b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5' },
      { os: 'darwin', arch: 'x64', url: `${GITLEAKS}/gitleaks_8.30.1_darwin_x64.tar.gz`, sha256: 'dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709' },
      { os: 'linux', arch: 'arm64', url: `${GITLEAKS}/gitleaks_8.30.1_linux_arm64.tar.gz`, sha256: 'e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080' },
      { os: 'linux', arch: 'x64', url: `${GITLEAKS}/gitleaks_8.30.1_linux_x64.tar.gz`, sha256: '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb' },
      { os: 'win32', arch: 'arm64', url: `${GITLEAKS}/gitleaks_8.30.1_windows_arm64.zip`, sha256: 'b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f' },
      { os: 'win32', arch: 'x64', url: `${GITLEAKS}/gitleaks_8.30.1_windows_x64.zip`, sha256: 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e' },
    ],
  },
  ruff: {
    id: 'ruff',
    name: 'Ruff',
    version: '0.17.7',
    binaryName: 'ruff',
    platforms: [
      { os: 'darwin', arch: 'arm64', url: `${RUFF}/ruff-aarch64-apple-darwin.tar.gz`, sha256: '85eeaf4bebec0a151e030f923096612a2a4eb6b55c676a8842f407ad2fac5ccf' },
      { os: 'darwin', arch: 'x64', url: `${RUFF}/ruff-x86_64-apple-darwin.tar.gz`, sha256: 'bc02f80afc48d0ff3d07c1eab066901f5119283eda815a315ac0c6cfbfb604a3' },
      { os: 'linux', arch: 'arm64', url: `${RUFF}/ruff-aarch64-unknown-linux-musl.tar.gz`, sha256: '884bfa9e9b31a667ae92354a9ed8726db026202dd7e4acc8796c705c288793e9' },
      { os: 'linux', arch: 'x64', url: `${RUFF}/ruff-x86_64-unknown-linux-musl.tar.gz`, sha256: 'f1be1196d663ca7cb4809fdb9fa1739987e6b4bde5a34b3b699d489199cdc212' },
      { os: 'win32', arch: 'arm64', url: `${RUFF}/ruff-aarch64-pc-windows-msvc.zip`, sha256: '291b2b6f17d5e539e105bf617e9aa19a232b4df2eed7e0d9365a67a02bf3864f' },
      { os: 'win32', arch: 'x64', url: `${RUFF}/ruff-x86_64-pc-windows-msvc.zip`, sha256: 'e19951c2aaa3df1a94259d2f56e02e3e7eeffa4d275c094b559d1adf9dd0d7a1' },
    ],
  },
  trivy: {
    id: 'trivy',
    name: 'Trivy',
    version: '0.77.0',
    binaryName: 'trivy',
    platforms: [
      { os: 'darwin', arch: 'arm64', url: `${TRIVY}/trivy_0.77.0_macOS-ARM64.tar.gz`, sha256: '83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5' },
      { os: 'darwin', arch: 'x64', url: `${TRIVY}/trivy_0.77.0_macOS-64bit.tar.gz`, sha256: '80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7' },
      { os: 'linux', arch: 'arm64', url: `${TRIVY}/trivy_0.77.0_Linux-ARM64.tar.gz`, sha256: 'fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595' },
      { os: 'linux', arch: 'x64', url: `${TRIVY}/trivy_0.77.0_Linux-64bit.tar.gz`, sha256: 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6' },
      { os: 'win32', arch: 'x64', url: `${TRIVY}/trivy_0.77.0_windows-64bit.zip`, sha256: 'a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb' },
    ],
  },
  opengrep: {
    id: 'opengrep',
    name: 'Opengrep',
    version: '2.2.0',
    // opengrep ships a raw executable (not an archive) on macOS/Linux; a .zip on Windows.
    binaryName: 'opengrep',
    platforms: [
      { os: 'darwin', arch: 'arm64', url: `${OPENGREP}/opengrep_osx_arm64`, sha256: 'd7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618' },
      { os: 'darwin', arch: 'x64', url: `${OPENGREP}/opengrep_osx_x86`, sha256: '764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc' },
      { os: 'linux', arch: 'arm64', url: `${OPENGREP}/opengrep_linux_aarch64`, sha256: '135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca' },
      { os: 'linux', arch: 'x64', url: `${OPENGREP}/opengrep_linux_x86`, sha256: 'c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74' },
      { os: 'win32', arch: 'x64', url: `${OPENGREP}/opengrep_windows_x86.zip`, sha256: '2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c' },
    ],
  },
  'osv-scanner': {
    id: 'osv-scanner',
    name: 'OSV-Scanner',
    version: '2.8.1',
    // Raw executables (no archive) on macOS/Linux; .exe on Windows.
    binaryName: 'osv-scanner',
    platforms: [
      { os: 'darwin', arch: 'arm64', url: `${OSV}/osv-scanner_darwin_arm64`, sha256: '93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5' },
      { os: 'darwin', arch: 'x64', url: `${OSV}/osv-scanner_darwin_amd64`, sha256: 'a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45' },
      { os: 'linux', arch: 'arm64', url: `${OSV}/osv-scanner_linux_arm64`, sha256: '883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc' },
      { os: 'linux', arch: 'x64', url: `${OSV}/osv-scanner_linux_amd64`, sha256: '57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f' },
      { os: 'win32', arch: 'arm64', url: `${OSV}/osv-scanner_windows_arm64.exe`, sha256: 'b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9' },
      { os: 'win32', arch: 'x64', url: `${OSV}/osv-scanner_windows_amd64.exe`, sha256: 'aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af' },
    ],
  },
};

export function binaryPinFor(adapterId: string): BinaryPin | undefined {
  return BINARY_PINS[adapterId];
}
