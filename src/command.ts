/**
 * @license SPDX-License-Identifier: Apache-2.0
 * How to invoke berry-check in user-facing instructions. Enterprises that
 * ban `npx` (no implicit fetching/execution) set BERRYCHECK_NO_NPX=1 or
 * BERRYCHECK_ALLOW_NPX=0; instructions then use the installed `berry-check`
 * binary directly. Default keeps the zero-install `npx berry-check` form.
 */
export function berryDisplayCommand(env: NodeJS.ProcessEnv = process.env): string {
  if (env.BERRYCHECK_NO_NPX === '1' || env.BERRYCHECK_ALLOW_NPX === '0') return 'berry-check';
  return 'npx berry-check';
}

export function noNpxMode(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.BERRYCHECK_NO_NPX === '1' || env.BERRYCHECK_ALLOW_NPX === '0';
}
