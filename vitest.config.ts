import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts'],
    exclude: ['tests/fixtures/**'],
    testTimeout: 15000,
    // Files share dist/ (compare-tool build-missing test renames it) and the
    // adapter bin-cache; parallel files race and flake. Run files serially.
    fileParallelism: false,
  },
  resolve: {
    conditions: ['types', 'import'],
  },
});
