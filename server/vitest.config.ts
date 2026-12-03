import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Unit tier only in Phase 0 — no I/O beyond fixture reads.
    include: ['tests/**/*.test.ts'],
    hookTimeout: 5000,
  },
});
