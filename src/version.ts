/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export const BERRYCHECK_VERSION = (() => {
  for (const rel of ['../package.json', './package.json']) {
    try {
      const pkgPath = fileURLToPath(new URL(rel, import.meta.url));
      if (fs.existsSync(pkgPath)) {
        const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
        if (parsed.version) return parsed.version;
      }
    } catch {
      // continue
    }
  }
  return '0.0.0-dev';
})();
